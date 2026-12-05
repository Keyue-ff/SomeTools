"""执行一条 snippet。

默认 argv 模式：命令和参数各自作为独立 argv 传给系统，**不经过 shell**，
所以文件名里的 & " % 都只是普通字符，没有注入面。
需要管道/重定向时才用 shell 模式，界面上会标出来。
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

IS_WINDOWS = sys.platform.startswith("win")
CREATE_NO_WINDOW = 0x08000000
MAX_OUTPUT = 400_000          # 超过就截断，避免一条命令把内存打满

DANGER_RE = re.compile(
    r"(?i)(^|[\\/\s\"'])(rm|rmdir|rd|del|erase|format|diskpart|shutdown|"
    r"reg\s+delete|sc\s+delete|takeown|icacls|mklink|bcdedit)([\s\"']|$)"
)


def is_dangerous(cmd: list[str]) -> bool:
    return bool(DANGER_RE.search(" ".join(cmd)))


def _shell_quote(token: str) -> str:
    if not token:
        return '""'
    if re.fullmatch(r"[A-Za-z0-9_\-.:/\\=%]+", token):
        return token
    return '"' + token.replace('"', '\\"') + '"'


def build_command(snippet: dict, params: dict) -> list[str]:
    values = {}
    for item in snippet.get("params") or []:
        key = item["key"]
        values[key] = str(params.get(key, item.get("default") or ""))

    def fill(token: str) -> str:
        for key, value in values.items():
            token = token.replace("{" + key + "}", value)
        return token

    tokens = [fill(t) for t in snippet["cmd"]]
    if snippet.get("mode") == "shell":
        # 走 cmd /c：先把 chcp 拉成 65001，中文输出才不是乱码
        return ["cmd", "/c", "chcp 65001>nul & " + " ".join(_shell_quote(t) for t in tokens)]
    return tokens


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        text = raw.decode("gbk")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")
    return text


class RunJob:
    def __init__(self):
        self.lock = threading.RLock()
        self.proc: subprocess.Popen | None = None
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.state = "idle"
            self.snippet_id = ""
            self.name = ""
            self.buffer = bytearray()
            self.code: int | None = None
            self.started = 0.0
            self.finished = 0.0
            self.error = ""
            self.command = ""
            self.cwd = ""
            self.truncated = False
            self.stop_requested = False

    def snapshot(self) -> dict:
        with self.lock:
            text = _decode(bytes(self.buffer))
            return {
                "state": self.state,
                "snippetId": self.snippet_id,
                "name": self.name,
                "output": text,
                "code": self.code,
                "command": self.command,
                "cwd": self.cwd,
                "elapsed": round(((self.finished or time.time()) - self.started), 1) if self.started else 0,
                "error": self.error,
                "truncated": self.truncated,
                "running": self.state == "running",
            }

    def stop(self) -> None:
        with self.lock:
            self.stop_requested = True
            proc = self.proc
        if proc and proc.poll() is None:
            _kill_tree(proc.pid)

    def start(self, snippet: dict, params: dict) -> None:
        with self.lock:
            if self.state == "running":
                raise RuntimeError("还有一条命令在跑，先等它结束或者停掉")
            self.reset()
            self.state = "running"
            self.snippet_id = snippet["id"]
            self.name = snippet["name"]
            self.started = time.time()

        from .store import resolve_cwd

        cwd = resolve_cwd(snippet.get("cwd"))
        if not os.path.isdir(cwd):
            with self.lock:
                self.state = "error"
                self.error = f"工作目录不存在：{cwd}"
                self.finished = time.time()
            return

        with self.lock:
            self.cwd = str(cwd)

        argv = build_command(snippet, params)
        with self.lock:
            self.command = " ".join(_shell_quote(a) for a in argv)

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"

        try:
            proc = subprocess.Popen(
                argv,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0,
            )
        except FileNotFoundError:
            with self.lock:
                self.state = "error"
                self.error = f"找不到命令：{argv[0]}"
                self.finished = time.time()
            return
        except OSError as exc:
            with self.lock:
                self.state = "error"
                self.error = f"启动失败：{exc}"
                self.finished = time.time()
            return

        with self.lock:
            self.proc = proc

        threading.Thread(target=self._pump, args=(proc,), daemon=True).start()
        threading.Thread(target=self._watch, args=(proc, snippet), daemon=True).start()

    def _pump(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read1(4096)
            if not chunk:
                break
            with self.lock:
                if len(self.buffer) < MAX_OUTPUT:
                    self.buffer.extend(chunk)
                else:
                    self.truncated = True
        try:
            proc.stdout.close()
        except Exception:
            pass

    def _watch(self, proc: subprocess.Popen, snippet: dict) -> None:
        timeout = float(snippet.get("timeout") or 30)
        try:
            code = proc.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            _kill_tree(proc.pid)
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                code = -1
            timed_out = True

        time.sleep(0.05)  # 让 _pump 把最后一点输出读完
        from . import store

        with self.lock:
            self.state = "done"
            self.code = code
            self.finished = time.time()
            if timed_out:
                self.error = f"超过 {int(timeout)} 秒，已中止"
            elif self.stop_requested:
                self.error = "已手动停止"
        try:
            store.remember(snippet["id"], code, self.finished - self.started, self.cwd)
        except Exception:
            pass


def _kill_tree(pid: int) -> None:
    if IS_WINDOWS:
        try:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(pid)],
                           capture_output=True, timeout=8,
                           creationflags=CREATE_NO_WINDOW)
            return
        except Exception:
            pass
    try:
        os.kill(pid, 9)
    except Exception:
        pass


def export_bat(snippet: dict) -> str:
    """把一条 snippet 摊成 .bat，丢到桌面双击就能跑，不需要常驻进程。

    带参数的卡片会变成交互式输入：双击后先问你条数，再执行。
    """
    from .store import resolve_cwd

    argv = list(snippet["cmd"])
    params = snippet.get("params") or []

    for item in params:
        key = item["key"]
        argv = [t.replace("{" + key + "}", f"%{key}%") for t in argv]

    if snippet.get("mode") == "shell":
        body = " ".join(argv)
    else:
        body = " ".join(_shell_quote(a) for a in argv)

    lines = [
        "@echo off",
        "chcp 65001 >nul",
        f'title {snippet["name"]}',
        f'cd /d "{resolve_cwd(snippet.get("cwd"))}" || (echo [ERROR] 目录不存在 & pause & exit /b 1)',
    ]
    for item in params:
        key = item["key"]
        default = item.get("default") or ""
        hint = f"set /p {key}={item.get('label') or key}"
        if default:
            hint += f" [{default}]"
        lines.append(hint + ": ")
        lines.append(f"if not defined {key} set {key}={default}")

    lines += [
        "echo.",
        f"echo $ {snippet['name']}",
        "echo.",
        body,
        "echo.",
        "pause",
    ]
    return "\r\n".join(lines) + "\r\n"
