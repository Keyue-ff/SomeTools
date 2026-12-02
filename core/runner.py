"""执行器：启动、停止、重启，以及把「现在到底什么状态」算清楚。

停止优先走工具自己的退出通道（HTTP 退出接口 / WM_CLOSE），
实在不听话才强杀进程树——强杀会丢内存里的数据，能避就避。
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import probe
from .manifest import LOG_DIR, Manifest, read_state, write_state

IS_WINDOWS = sys.platform.startswith("win")
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
LOG_LIMIT = 4 * 1024 * 1024


class ToolError(RuntimeError):
    """可以直接展示给用户的失败原因。"""


def log_path(tid: str) -> Path:
    return LOG_DIR / f"{tid}.log"


def _rotate(path: Path) -> None:
    try:
        if path.exists() and path.stat().st_size > LOG_LIMIT:
            keep = path.with_suffix(".log.1")
            if keep.exists():
                keep.unlink()
            path.replace(keep)
    except OSError:
        pass


def tail(path: Path, lines: int = 200, max_bytes: int = 240_000) -> str:
    try:
        size = path.stat().st_size
    except OSError:
        return ""
    try:
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                fh.readline()  # 丢掉被截断的半行
            data = fh.read()
    except OSError:
        return ""
    text = data.decode("utf-8", "replace")
    rows = text.splitlines()
    if lines > 0:
        rows = rows[-lines:]
    return "\n".join(rows)


def _fmt_bytes(value: int) -> str:
    step = 1024.0
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < step or unit == "GB":
            return f"{size:.0f} {unit}" if unit in ("B", "KB") else f"{size:.1f} {unit}"
        size /= step
    return f"{size:.1f} GB"


class Runner:
    def __init__(self, manifest: Manifest):
        self.manifest = manifest
        self._locks: dict[str, threading.RLock] = {}
        self._pending: dict[str, tuple[str, float]] = {}
        self.errors: dict[str, str] = {}
        self._guard = threading.RLock()
        self._snap_cache: tuple[float, list[dict]] | None = None
        self.state = read_state()

    # -- 基础设施 -----------------------------------------------------
    def _lock(self, tid: str) -> threading.RLock:
        with self._guard:
            return self._locks.setdefault(tid, threading.RLock())

    def _mark(self, tid: str, state: str, ttl: float = 60) -> None:
        self._pending[tid] = (state, time.time() + ttl)

    def _pending_state(self, tid: str) -> str:
        item = self._pending.get(tid)
        if not item:
            return ""
        state, deadline = item
        if time.time() > deadline:
            self._pending.pop(tid, None)
            return ""
        return state

    def _clear(self, tid: str) -> None:
        self._pending.pop(tid, None)

    def _remember(self, tid: str, pid: int, command: list[str]) -> None:
        self._snap_cache = None
        self.state[tid] = {
            "pid": pid,
            "startedAt": time.time(),
            "command": command,
            "log": str(log_path(tid)),
        }
        write_state(self.state)

    def _names(self) -> set[str] | None:
        """所有工具可能出现的进程名。任何一个是猜不出来的就退回全量。"""
        names: set[str] = set()
        for tool in self.manifest.tools:
            detect = tool.get("detect") or {}
            images = [str(i).lower() for i in detect.get("image") or []]
            if images:
                names.update(images)
                continue
            first = Path(tool["command"][0]).name.lower()
            if first.endswith(".exe"):
                names.add(first)
            else:
                return None
        return names or None

    def _snapshot(self) -> list[dict]:
        now = time.time()
        cached = getattr(self, "_snap_cache", None)
        if cached and now - cached[0] < 1.0:
            return cached[1]
        rows = probe.snapshot(self._names())
        self._snap_cache = (now, rows)
        return rows

    def _forget(self, tid: str) -> None:
        self._snap_cache = None
        if self.state.pop(tid, None) is not None:
            write_state(self.state)

    # -- 状态 ---------------------------------------------------------
    def status(self, tool: dict, procs: list[dict] | None = None) -> dict:
        tid = tool["id"]
        hits = probe.find(tool, procs if procs is not None else self._snapshot())
        pids = [p["pid"] for p in hits]
        port_up = probe.port_open(tool.get("port"))
        health = tool.get("health") or (tool.get("open") if tool.get("kind") == "web" else "")
        # 端口没开就没必要再发 HTTP：那只会白等一个超时
        http_up, http_code = (False, 0)
        if health and (port_up or not tool.get("port")):
            http_up, http_code = probe.http_alive(health)

        tracked = self.state.get(tid) or {}
        tracked_pid = int(tracked.get("pid") or 0)
        if not pids and tracked_pid and probe.alive(tracked_pid):
            pids = [tracked_pid]

        running = bool(pids) or port_up or http_up
        if not running:
            source = ""
        elif pids:
            source = "process"
        elif port_up:
            source = "port"
        else:
            source = "http"

        started_at = 0.0
        if hits and hits[0].get("started"):
            started_at = float(hits[0]["started"])
        elif tracked.get("startedAt"):
            started_at = float(tracked["startedAt"])

        memory = sum(int(p.get("memory") or 0) for p in hits)
        pending = self._pending_state(tid)
        if pending:
            state = pending
        else:
            state = "running" if running else "stopped"

        names = []
        for p in hits:
            label = f"{p['name']}({p['pid']})"
            if label not in names:
                names.append(label)

        return {
            "id": tid,
            "state": state,
            "running": running,
            "source": source,
            "pids": pids,
            "processes": names,
            "port": tool.get("port"),
            "portOpen": port_up,
            "httpCode": http_code,
            "startedAt": started_at or None,
            "uptime": int(time.time() - started_at) if running and started_at else 0,
            "memory": memory,
            "memoryText": _fmt_bytes(memory) if memory else "",
            "log": str(log_path(tid)),
            "error": self.errors.get(tid, ""),
        }

    def _safe_status(self, tool: dict, procs: list[dict]) -> dict:
        try:
            return self.status(tool, procs)
        except Exception as exc:  # 单个工具探测失败不该拖垮整页
            return {"id": tool["id"], "state": "error", "running": False,
                    "error": f"状态探测失败：{exc}", "pids": [], "processes": []}

    def status_all(self) -> list[dict]:
        procs = self._snapshot()
        tools = list(self.manifest.tools)
        if not tools:
            return []
        # 端口/HTTP 探测是 IO 等待，串行 5 个工具要 0.6 秒，并发后只剩一个超时的时间
        with ThreadPoolExecutor(max_workers=min(8, len(tools))) as pool:
            return list(pool.map(lambda t: self._safe_status(t, procs), tools))

    # -- 启动 ---------------------------------------------------------
    def _command(self, tool: dict) -> tuple[list[str], str]:
        """解析启动命令，返回 (命令行, 给用户看的备注)。"""
        workdir = Path(tool["dir"])
        if not workdir.exists():
            raise ToolError(f"工作目录不存在：{workdir}")

        command = list(tool["command"])
        note = ""
        first = command[0]
        target = Path(first)
        if not target.is_absolute():
            target = workdir / first
        if not target.exists():
            if first.lower() in ("python", "python.exe", "py", "py.exe"):
                # 用系统解释器占位，属正常写法，不必提示
                command = [sys.executable] + command[1:]
            elif first.lower().endswith((".py",)) or "python" in first.lower():
                note = f"没找到 {first}，改用控制台自带 Python（{Path(sys.executable).name}）"
                command = [sys.executable] + command[1:]
            else:
                raise ToolError(f"启动程序不存在：{target}")
        else:
            command[0] = str(target)
        return command, note

    def start(self, tool: dict) -> dict:
        tid = tool["id"]
        with self._lock(tid):
            if self.status(tool)["running"]:
                raise ToolError(f"「{tool['name']}」已经在运行了")
            command, note = self._command(tool)
            path = log_path(tid)
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            _rotate(path)

            env = os.environ.copy()
            env.setdefault("PYTHONUNBUFFERED", "1")
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONUTF8"] = "1"

            self._mark(tid, "starting", tool.get("readyTimeout", 15) + 30)
            self.errors.pop(tid, None)
            with path.open("ab") as fh:
                fh.write(
                    f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')} 控制台启动 =====\n".encode("utf-8")
                )
                fh.write(("$ " + " ".join(command) + f"\n").encode("utf-8"))
                fh.flush()
                try:
                    proc = subprocess.Popen(
                        command,
                        cwd=str(Path(tool["dir"])),
                        stdin=subprocess.DEVNULL,
                        stdout=fh,
                        stderr=subprocess.STDOUT,
                        env=env,
                        creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP if IS_WINDOWS else 0,
                    )
                except OSError as exc:
                    self._clear(tid)
                    raise ToolError(f"启动失败：{exc}")

            self._remember(tid, proc.pid, command)

            # 就绪判定：有端口的看端口，没端口的看进程有没有被认出来。
            # 注意不能用 status()["running"]——它把「我自己 spawn 的进程还活着」也算运行，
            # 会在工具刚开始 import 的时候就误判为已就绪。
            ready = float(tool.get("readyTimeout") or 15)
            deadline = time.time() + ready
            port = tool.get("port")
            is_ready = False

            while time.time() < deadline:
                time.sleep(0.3)
                if port:
                    is_ready = probe.port_open(port)
                else:
                    is_ready = bool(probe.find(tool, self._snapshot()))

                if is_ready:
                    break

                if not probe.alive(proc.pid):
                    snippet = tail(path, lines=18).strip()
                    self._clear(tid)
                    self._forget(tid)
                    self.errors[tid] = snippet or "进程启动后立即退出"
                    raise ToolError(
                        f"「{tool['name']}」启动后立刻退出了。日志末尾：\n{snippet or '（没有输出）'}"
                    )

            self._clear(tid)
            snapshot = self.status(tool)
            snapshot["note"] = note if is_ready else (note or "启动较慢，仍在等待就绪")
            return snapshot

    # -- 停止 ---------------------------------------------------------
    def _graceful_quit(self, tool: dict) -> bool:
        stop = tool.get("stop") or {}
        base = tool.get("open") or ""
        endpoint = stop.get("endpoint") or "/api/quit"
        if not base:
            port = tool.get("port")
            if not port:
                return False
            base = f"http://127.0.0.1:{port}/"
        if not base.endswith("/"):
            base += "/"
        token = ""
        meta = stop.get("meta") or "app-token"
        if meta:
            token = probe.page_token(base)
        url = base.rstrip("/") + endpoint
        ok, _detail = probe.http_post(url, token)
        return ok

    def stop(self, tool: dict) -> dict:
        tid = tool["id"]
        with self._lock(tid):
            snapshot = self.status(tool)
            if not snapshot["running"]:
                self._forget(tid)
                self._clear(tid)
                raise ToolError(f"「{tool['name']}」没有在运行")

            pids = list(snapshot["pids"])
            stop = tool.get("stop") or {}
            mode = stop.get("mode") or "close"
            timeout = float(stop.get("timeout") or 8)
            self._mark(tid, "stopping", timeout + 25)
            notes: list[str] = []

            # 1) 工具自己的退出接口
            if mode == "quit":
                if self._graceful_quit(tool):
                    gone = probe.wait_gone(pids, timeout) if pids else self._wait_port_closed(tool, timeout)
                    if gone:
                        # 进程没了，但监听套接字可能还挂着几十毫秒，等它真正释放再判定
                        if tool.get("port"):
                            self._wait_port_closed(tool, 2.0)
                        self._clear(tid)
                        self._forget(tid)
                        result = self.status(tool)
                        result["note"] = "已通过工具自带接口退出"
                        return result
                    notes.append("退出接口没反应")
                else:
                    notes.append("退出接口不可用")

            # 2) 请求窗口关闭（GUI 程序走 WM_CLOSE，等同点右上角 ×）
            if mode in ("quit", "close") and pids:
                for pid in pids:
                    probe.request_close(pid)
                if probe.wait_gone(pids, min(4.0, timeout)):
                    if tool.get("port"):
                        self._wait_port_closed(tool, 2.0)
                    self._clear(tid)
                    self._forget(tid)
                    result = self.status(tool)
                    result["note"] = "已请求窗口关闭"
                    return result
                notes.append("窗口没关掉")

            # 3) 最后手段：结束进程树
            for pid in pids:
                probe.kill_pid(pid, force=True)
            gone = probe.wait_gone(pids, 6) if pids else True
            if not gone or (not pids and not self._wait_port_closed(tool, 4)):
                self._clear(tid)
                raise ToolError("停止失败：进程仍然活着（可能需要管理员权限）")

            self._clear(tid)
            self._forget(tid)
            result = self.status(tool)
            result["note"] = "已强制结束进程" + ("（" + "；".join(notes) + "）" if notes else "")
            return result

    def _wait_port_closed(self, tool: dict, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not probe.port_open(tool.get("port")):
                return True
            time.sleep(0.2)
        return not probe.port_open(tool.get("port"))

    def restart(self, tool: dict) -> dict:
        with self._lock(tool["id"]):
            try:
                self.stop(tool)
            except ToolError:
                pass
            for _ in range(20):
                if not self.status(tool)["running"]:
                    break
                time.sleep(0.2)
            result = self.start(tool)
            result["note"] = "已重启"
            return result

    def stop_all(self) -> list[dict]:
        results = []
        for tool in self.manifest.tools:
            if not tool.get("enabled", True):
                continue
            if not self.status(tool)["running"]:
                continue
            try:
                results.append(self.stop(tool))
            except ToolError as exc:
                results.append({"id": tool["id"], "state": "error", "error": str(exc), "running": False})
        return results

    def start_all(self) -> list[dict]:
        results = []
        for tool in self.manifest.tools:
            if not tool.get("enabled", True):
                continue
            try:
                if self.status(tool)["running"]:
                    continue
                results.append(self.start(tool))
            except ToolError as exc:
                results.append({"id": tool["id"], "state": "error", "error": str(exc), "running": False})
        return results
