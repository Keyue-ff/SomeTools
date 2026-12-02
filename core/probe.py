"""探测：这台机器上某个工具到底跑没跑。

三种信号互相印证：
  1. 进程（psutil 优先；没有 psutil 时降级为 Win32 进程快照，只能拿到进程名）
  2. 端口（TCP 连得上就说明在监听）
  3. HTTP（健康接口有响应就算活着，401 也算——那是鉴权拦的，不是没起）

进程信号最强，端口/HTTP 用来兜住「从控制台外启动」的实例。
"""

from __future__ import annotations

import ctypes
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

try:  # 可选依赖：装上就能按命令行/内存/CPU 精确识别
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

HAS_PSUTIL = psutil is not None
IS_WINDOWS = sys.platform.startswith("win")

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def norm_path(path: str | None) -> str:
    if not path:
        return ""
    return str(path).replace("\\", "/").rstrip("/").lower()


# --------------------------------------------------------------------------
# 进程快照
# --------------------------------------------------------------------------
def _from_psutil(names: set[str] | None = None) -> list[dict]:
    """names 给定时只对名字命中的进程取 exe/cmdline/内存。

    这台机器上 400+ 进程逐个读 PEB 要 4 秒多，而真正关心的往往只有十来个
    （python.exe、某个 .exe……），按名字预筛之后能压到 0.1 秒级。
    """
    rows: list[dict] = []
    for proc in psutil.process_iter(["pid", "name", "create_time", "status"]):
        info = proc.info
        name = info.get("name") or ""
        if names is not None and name.lower() not in names:
            continue
        row = {
            "pid": info.get("pid") or 0,
            "name": name,
            "exe": "",
            "cmdline": "",
            "started": float(info.get("create_time") or 0),
            "memory": 0,
            "status": info.get("status") or "",
        }
        try:
            row["exe"] = proc.exe() or ""
        except Exception:
            pass
        try:
            row["cmdline"] = " ".join(proc.cmdline() or [])
        except Exception:
            pass
        try:
            row["memory"] = int(proc.memory_info().rss or 0)
        except Exception:
            pass
        rows.append(row)
    return rows


class _PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_ulong),
        ("cntUsage", ctypes.c_ulong),
        ("th32ProcessID", ctypes.c_ulong),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", ctypes.c_ulong),
        ("cntThreads", ctypes.c_ulong),
        ("th32ParentProcessID", ctypes.c_ulong),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_ulong),
        ("szExeFile", ctypes.c_char * 260),
    ]


def _from_winapi() -> list[dict]:
    """只有进程名和 PID 的降级快照（无第三方依赖）。"""
    TH32CS_SNAPPROCESS = 0x00000002
    INVALID = ctypes.c_void_p(-1).value
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (None, INVALID):
        return []
    rows: list[dict] = []
    try:
        entry = _PROCESSENTRY32()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32)
        ok = kernel32.Process32First(ctypes.c_void_p(snap), ctypes.byref(entry))
        while ok:
            rows.append(
                {
                    "pid": int(entry.th32ProcessID),
                    "name": entry.szExeFile.decode("mbcs" if IS_WINDOWS else "utf-8", "replace"),
                    "exe": "",
                    "cmdline": "",
                    "started": 0.0,
                    "memory": 0,
                    "status": "",
                }
            )
            ok = kernel32.Process32Next(ctypes.c_void_p(snap), ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(snap))
    return rows


def _enrich(rows: list[dict]) -> list[dict]:
    """对少量候选进程补 exe / cmdline / 内存。"""
    out = []
    for row in rows:
        try:
            proc = psutil.Process(row["pid"])
            row["exe"] = proc.exe() or ""
            row["cmdline"] = " ".join(proc.cmdline() or [])
            row["memory"] = int(proc.memory_info().rss or 0)
            row["started"] = float(proc.create_time())
        except Exception:
            # 进程可能在枚举和补细节之间退出了，保留名字即可
            pass
        out.append(row)
    return out


def snapshot(names: set[str] | None = None) -> list[dict]:
    # Windows 上先用 Toolhelp32 拿全量 pid+name（毫秒级），再只补关心的那几个
    if IS_WINDOWS:
        try:
            base = _from_winapi()
            if names is not None:
                base = [r for r in base if (r.get("name") or "").lower() in names]
            if HAS_PSUTIL:
                return _enrich(base)
            return base
        except Exception:
            pass
    if HAS_PSUTIL:
        try:
            return _from_psutil(names)
        except Exception:
            pass
    return []


# --------------------------------------------------------------------------
# 识别某个工具的实例
# --------------------------------------------------------------------------
def _matches(tool: dict, proc: dict) -> bool:
    detect = tool.get("detect") or {}
    path = norm_path(detect.get("path"))
    images = detect.get("image") or []
    cmd_hint = (detect.get("cmdline") or "").lower()

    checks: list[bool] = []
    if path:
        exe = norm_path(proc.get("exe"))
        cmdline = norm_path(proc.get("cmdline"))
        checks.append(bool(exe.startswith(path) or path in cmdline))
    if images:
        checks.append((proc.get("name") or "").lower() in images)
    if cmd_hint:
        checks.append(cmd_hint in (proc.get("cmdline") or "").lower())

    if not checks:
        # 没配识别规则：退回「命令行里出现启动程序的名字」
        first = Path(tool["command"][0]).name.lower()
        return bool(first) and first in (proc.get("cmdline") or proc.get("exe") or "").lower()

    return all(checks)


def find(tool: dict, procs: list[dict] | None = None) -> list[dict]:
    procs = snapshot() if procs is None else procs
    hits = [p for p in procs if p["pid"] and _matches(tool, p)]
    hits.sort(key=lambda p: p.get("started") or 0)
    return hits


# --------------------------------------------------------------------------
# 端口 / HTTP
# --------------------------------------------------------------------------
def port_open(port: int | None, host: str = "127.0.0.1", timeout: float = 0.15) -> bool:
    if not port:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def http_alive(url: str, timeout: float = 0.5) -> tuple[bool, int]:
    if not url:
        return False, 0
    try:
        with _NO_PROXY.open(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
            resp.read(1)
            return True, resp.status
    except urllib.error.HTTPError as exc:  # 401/403 也代表服务活着
        return exc.code < 500, exc.code
    except Exception:
        return False, 0


def http_text(url: str, timeout: float = 1.2) -> str:
    try:
        with _NO_PROXY.open(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
            return resp.read(200_000).decode("utf-8", "replace")
    except Exception:
        return ""


_TOKEN_META = re.compile(r'<meta\s+name="app-token"\s+content="([^"]+)"', re.I)


def page_token(url: str) -> str:
    """从服务端渲染的页面里取访问令牌（本地工具常见做法）。"""
    match = _TOKEN_META.search(http_text(url))
    return match.group(1) if match else ""


def http_post(url: str, token: str = "", timeout: float = 2.0) -> tuple[bool, str]:
    data = b"{}"
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Auth-Token", token)
    try:
        with _NO_PROXY.open(req, timeout=timeout) as resp:
            return True, resp.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)


# --------------------------------------------------------------------------
# 进程结束
# --------------------------------------------------------------------------
def request_close(pid: int) -> bool:
    """发 WM_CLOSE（等同点窗口右上角的 ×）。没有窗口的进程会失败，属正常。"""
    import subprocess

    try:
        flags = 0x08000000 if IS_WINDOWS else 0
        done = subprocess.run(
            ["taskkill", "/PID", str(pid)],
            capture_output=True,
            creationflags=flags,
            timeout=10,
        )
        return done.returncode == 0
    except Exception:
        return False


def kill_pid(pid: int, force: bool = True) -> bool:
    if HAS_PSUTIL:
        try:
            proc = psutil.Process(pid)
            children = proc.children(recursive=True)
            for child in children:
                try:
                    child.kill() if force else child.terminate()
                except Exception:
                    pass
            proc.kill() if force else proc.terminate()
            psutil.wait_procs([proc] + children, timeout=4)
            return True
        except Exception:
            pass
    import subprocess

    args = ["taskkill", "/PID", str(pid), "/T"]
    if force:
        args.append("/F")
    try:
        flags = 0x08000000 if IS_WINDOWS else 0
        subprocess.run(args, capture_output=True, creationflags=flags, timeout=15)
        return True
    except Exception:
        return False


def alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if HAS_PSUTIL:
        try:
            return psutil.pid_exists(pid) and psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
        except Exception:
            return False
    try:
        probe = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if probe:
            ctypes.windll.kernel32.CloseHandle(probe)
            return True
        return False
    except Exception:
        return False


def wait_gone(pids: list[int], timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not any(alive(pid) for pid in pids):
            return True
        time.sleep(0.15)
    return not any(alive(pid) for pid in pids)
