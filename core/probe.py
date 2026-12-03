"""探测：这台机器上某个工具到底跑没跑。

三种信号互相印证：
  1. 进程（psutil 优先；没有 psutil 时降级为 Win32 进程快照，只能拿到进程名）
  2. 端口（TCP 连得上就说明在监听）
  3. HTTP（健康接口有响应就算活着，401 也算——那是鉴权拦的，不是没起）

进程信号最强，端口/HTTP 用来兜住「从控制台外启动」的实例。
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path

try:  # 可选依赖：装上就能按命令行/内存/CPU 精确识别
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

HAS_PSUTIL = psutil is not None
IS_WINDOWS = sys.platform.startswith("win")

CREATE_NO_WINDOW = 0x08000000

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def norm_path(path: str | None) -> str:
    if not path:
        return ""
    return str(path).replace("\\", "/").rstrip("/").lower()


# --------------------------------------------------------------------------
# 进程快照
# --------------------------------------------------------------------------
def _from_psutil(names: set[str] | None = None) -> list[dict]:
    """names 给定时只对名字命中的进程取身份信息。

    这台机器上 400+ 进程逐个读 PEB 要 4 秒多，而真正关心的往往只有十来个
    （python.exe、某个 .exe……），按名字预筛之后能压到 0.1 秒级。
    身份信息命中缓存后连这一步都能省掉。
    """
    rows: list[dict] = []
    for proc in psutil.process_iter(["pid", "name", "status"]):
        info = proc.info
        name = info.get("name") or ""
        if names is not None and name.lower() not in names:
            continue
        pid = info.get("pid") or 0
        ident = _identity_of(pid, proc)
        rows.append({
            "pid": pid,
            "name": name,
            "exe": ident["exe"],
            "cmdline": ident["cmdline"],
            "started": ident["started"],
            "memory": 0,
            "status": info.get("status") or "",
        })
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


# --------------------------------------------------------------------------
# 进程身份缓存
# --------------------------------------------------------------------------
# exe / 命令行 / 启动时间在进程活着期间不会变。
# 不缓存的话，每轮轮询都要为每个候选进程问 psutil 四次——
# 实测本机 275 个进程要 700 毫秒，而控制台每 2.5 秒就要轮询一轮。
# 缓存之后，只有新出现的进程才需要真去问系统。
_IDENTITY: dict[int, dict] = {}
_IDENTITY_MAX = 8192


@contextmanager
def _win_process(pid: int):
    if pid <= 0:
        yield None
        return
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    try:
        yield handle
    finally:
        if handle:
            kernel32.CloseHandle(ctypes.c_void_p(handle))


def _win_started(handle) -> float:
    if not handle:
        return 0.0
    created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
    if not ctypes.windll.kernel32.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(created),
                                                 ctypes.byref(exited), ctypes.byref(kernel), ctypes.byref(user)):
        return 0.0
    if exited.dwHighDateTime or exited.dwLowDateTime:
        return 0.0
    ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
    return (ticks - 116444736000000000) / 10_000_000


def _win_image(handle) -> str:
    buffer = ctypes.create_unicode_buffer(32768)
    length = wintypes.DWORD(len(buffer))
    if ctypes.windll.kernel32.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0,
                                                       buffer, ctypes.byref(length)):
        return buffer.value
    return ""


def process_started(pid: int) -> float:
    """向系统查询活进程的创建时间，不复用按 PID 缓存的身份。"""
    if pid <= 0:
        return 0.0
    if IS_WINDOWS:
        with _win_process(pid) as handle:
            return _win_started(handle)
    if HAS_PSUTIL:
        try:
            return float(psutil.Process(pid).create_time())
        except (psutil.Error, OSError):
            pass
    return 0.0


def same_process(pid: int, started: float) -> bool:
    return bool(started) and process_started(pid) == started


@contextmanager
def pin_process(pid: int, started: float):
    """Windows 进程句柄存续期间，系统不会把该 PID 分配给新进程。"""
    if not IS_WINDOWS:
        yield same_process(pid, started)
        return
    with _win_process(pid) as handle:
        yield bool(started) and _win_started(handle) == started


def _win_image_of(pid: int) -> str:
    """可执行文件的完整路径。只在缓存未命中时调用。"""
    with _win_process(pid) as handle:
        if not handle:
            return ""
        return _win_image(handle)


def _identity_of(pid: int, proc) -> dict:
    """创建时间匹配时复用进程的可执行文件与命令行。

    创建时间走 Win32 而不是 psutil 的 `Process.create_time()`：
    后者对没权限的进程会退回到 `proc_info`，实测一次 1.6 毫秒——
    全机 264 个进程就是 234 毫秒。Win32 的 GetProcessTimes 只要 1.3 毫秒，
    而且没有那条慢路。
    """
    started = process_started(pid)
    cached = _IDENTITY.get(pid)
    if started and cached is not None and cached["started"] == started:
        return cached
    row = {"exe": "", "cmdline": "", "started": started}
    if not started:
        return row
    try:
        row["exe"] = _win_image_of(pid) if IS_WINDOWS else (proc.exe() or "")
    except Exception:
        pass
    if proc is not None:
        try:
            row["cmdline"] = " ".join(proc.cmdline() or [])
        except (OSError, psutil.Error):
            pass
    if len(_IDENTITY) >= _IDENTITY_MAX:
        _IDENTITY.clear()
    _IDENTITY[pid] = row
    return row


def prune_identity(live_pids: set[int]) -> None:
    """把已经消失的进程从缓存里剔掉，别让它无限长。"""
    if len(_IDENTITY) < _IDENTITY_MAX // 2:
        return
    for pid in [pid for pid in _IDENTITY if pid not in live_pids]:
        _IDENTITY.pop(pid, None)


# 快照枚举出来的**全部**活着的进程号。
# 判断「某个 PID 还在不在」直接查这里，不用去问系统——
# psutil 问一次要 1.4 毫秒，进程刚退出、句柄未释放时最慢。
_LIVE_PIDS: set[int] = set()


def live_pids() -> set[int]:
    """最近一次快照里活着的全部进程号。"""
    return _LIVE_PIDS


def memory_of(pids) -> dict[int, int]:
    """读这几个进程的常驻内存。

    只给**真正关心的**进程读内存——一个工具通常就一两个进程，
    比给上百个候选进程挨个读一遍省得多。
    """
    out: dict[int, int] = {}
    if not HAS_PSUTIL:
        return out
    for pid in pids:
        try:
            out[int(pid)] = int(psutil.Process(int(pid)).memory_info().rss or 0)
        except Exception:
            continue
    return out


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
    """对候选进程补上 exe / cmdline / 启动时间。

    这三样是**身份**——进程活着就不会变。缓存起来之后，
    只有刚出现的进程才需要去问系统，反复轮询的开销一下子降下来。

    内存是活的，不在这里读：等匹配出真正关心的那几个进程再说
    （见 `memory_of`），免得给上百个不相干的进程白读一遍。
    """
    out = []
    for row in rows:
        pid = row["pid"]
        proc = None
        if HAS_PSUTIL:
            try:
                proc = psutil.Process(pid)
            except (psutil.Error, OSError):
                pass
        ident = _identity_of(pid, proc)
        row["exe"] = ident["exe"]
        row["cmdline"] = ident["cmdline"]
        if ident["exe"]:
            row["name"] = Path(ident["exe"]).name
            row["started"] = ident["started"]
        out.append(row)
    return out


def snapshot(names: set[str] | None = None) -> list[dict]:
    # Windows 上先用 Toolhelp32 拿全量 pid+name（毫秒级），再只补关心的那几个
    global _LIVE_PIDS
    if IS_WINDOWS:
        try:
            base = _from_winapi()
            _LIVE_PIDS = {row["pid"] for row in base}
            prune_identity(_LIVE_PIDS)
            if names is not None:
                base = [r for r in base if (r.get("name") or "").lower() in names]
            return _enrich(base)
        except Exception:
            pass
    if HAS_PSUTIL:
        try:
            rows = _from_psutil(names)
            _LIVE_PIDS = {row["pid"] for row in rows}
            return rows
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
# 端口归属：谁在监听这个端口
# --------------------------------------------------------------------------
# 清单里写的 port 只是「期望值」。端口被占时工具会自己顺延，
# 这时还按清单端口去探测，就会打到别的程序身上——甚至误杀。
# 所以端口归属必须能回答：「这个端口到底是谁的进程占着？」

_NETSTAT_TTL = 2.0
_netstat_cache: tuple[float, dict[int, int]] | None = None
_netstat_lock = threading.Lock()


def _port_of(addr: str) -> int:
    """从 "0.0.0.0:8890" / "[::]:8890" 里取出端口号。"""
    idx = addr.rfind(":")
    if idx < 0:
        return 0
    try:
        return int(addr[idx + 1:])
    except ValueError:
        return 0


def invalidate_ports() -> None:
    """端口表缓存作废。刚发生过绑定 / 释放端口的事时用。"""
    global _netstat_cache
    with _netstat_lock:
        _netstat_cache = None


def _read_ports_psutil() -> dict[int, int]:
    """全机监听端口 -> 持有它的 PID。

    psutil 一次调用就能拿到整张连接表，实测 0.6 毫秒；
    起一个 netstat 子进程要 18 毫秒——慢三十倍。
    """
    mapping: dict[int, int] = {}
    if not HAS_PSUTIL:
        return mapping
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                continue
            port = getattr(conn.laddr, "port", 0)
            pid = conn.pid or 0
            if port and pid:
                mapping.setdefault(port, pid)
    except Exception:
        return {}
    return mapping


def _read_netstat() -> dict[int, int]:
    """解析 netstat -ano，拿到「监听端口 -> 持有它的 PID」。

    只在没装 psutil 时用——它是 psutil 方案慢三十倍的退路。
    """
    mapping: dict[int, int] = {}
    if not IS_WINDOWS:
        return mapping
    try:
        done = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        text = done.stdout.decode("mbcs", "replace")
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].upper() != "TCP":
                continue
            local, remote = parts[1], parts[2]
            # 监听中的套接字，远端是 0.0.0.0:0。
            # 用这个特征判断，可以绕开 netstat 的本地化措辞
            if _port_of(remote) != 0:
                continue
            port = _port_of(local)
            try:
                pid = int(parts[4])
            except ValueError:
                continue
            if port and pid:
                mapping.setdefault(port, pid)
    except Exception:
        mapping = {}
    return mapping


def port_pids(fresh: bool = False) -> dict[int, int]:
    """全机监听端口 -> 持有它的 PID。

    结果缓存一小会儿（轮询用），但涉及绑定 / 释放端口的关键动作
    要传 fresh=True 拿最新的，否则会拿着旧表判断端口归属。
    """
    global _netstat_cache
    now = time.time()
    cached = _netstat_cache
    if not fresh and cached and now - cached[0] < _NETSTAT_TTL:
        return cached[1]
    with _netstat_lock:
        cached = _netstat_cache
        if not fresh and cached and time.time() - cached[0] < _NETSTAT_TTL:
            return cached[1]
        mapping = _read_ports_psutil() or _read_netstat()
        _netstat_cache = (time.time(), mapping)
        return mapping


def ports_of(pid: int, fresh: bool = False) -> list[int]:
    """这个进程实际监听的端口（升序）。

    Windows 上以 netstat 为准：它一次给出全机的端口归属，
    而 psutil 的 net_connections 在 Windows 上要重建整张连接表——
    实测一次 1.4 毫秒起步，问几次就把一轮轮询吃光了。
    """
    if pid <= 0:
        return []
    owned = sorted(port for port, owner in port_pids(fresh=fresh).items() if owner == pid)
    if owned or IS_WINDOWS:
        return owned
    if HAS_PSUTIL:
        try:
            proc = psutil.Process(pid)
            ports: list[int] = []
            for conn in proc.net_connections(kind="inet"):
                if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                    continue
                port = conn.laddr.port
                if port and port not in ports:
                    ports.append(port)
            return sorted(ports)
        except Exception:
            pass
    return owned


def port_owner(port: int, procs: list[dict] | None = None, fresh: bool = False) -> dict:
    """谁占着这个端口。返回 {pid, name, cmdline, exe}，没人占就返回空字典。"""
    if not port:
        return {}
    pid = port_pids(fresh=fresh).get(int(port))
    if not pid:
        return {}
    row: dict = {"pid": pid, "name": "", "cmdline": "", "exe": ""}
    for proc in procs if procs is not None else snapshot():
        if proc.get("pid") == pid:
            row["name"] = proc.get("name") or ""
            row["cmdline"] = proc.get("cmdline") or ""
            row["exe"] = proc.get("exe") or ""
            break
    if not row["name"] and HAS_PSUTIL:
        try:
            proc = psutil.Process(pid)
            row["name"] = proc.name()
            row["cmdline"] = " ".join(proc.cmdline() or [])
            row["exe"] = proc.exe() or ""
        except Exception:
            pass
    return row


# --------------------------------------------------------------------------
# 端口 / HTTP
# --------------------------------------------------------------------------
def port_open(port: int | None, host: str = "127.0.0.1", timeout: float = 0.15) -> bool:
    """这个端口有没有在监听。

    本机的监听情况 netstat 早就知道，查表是零成本的；而真去连一次——
    连**没监听**的端口在这台机器上要等满超时（回环把 SYN 丢了），
    一次就是 150 毫秒。所以优先查表。

    但表是有缓存的：刚绑上的端口还不在里面。所以查不到时刷新一次再看，
    还是没有才说它没开。
    """
    if not port:
        return False
    if IS_WINDOWS and host in ("127.0.0.1", "localhost"):
        表 = port_pids()
        if int(port) in 表:
            return True
        # 可能是刚绑上的、缓存还没更新——刷新一次再看
        表 = port_pids(fresh=True)
        if int(port) in 表:
            return True
        if 表:
            return False
        # 表是空的：netstat 拿不到，退回真连一次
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


def http_identity(url: str, timeout: float = 0.6) -> dict:
    """读状态接口里的身份信息：name / pid / port。

    工具的 /api/status 会自报家门（名字、进程号、真实端口）。
    控制台用它回答「这个端口上的服务确实是那个工具吗」，
    而不是「端口通着就算数」——后者会把同端口的无关程序认成工具。
    """
    if not url:
        return {}
    try:
        with _NO_PROXY.open(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
            if resp.status >= 500:
                return {}
            raw = resp.read(200_000).decode("utf-8", "replace")
    except Exception:
        return {}
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(payload, dict):
        return {}
    data = payload.get("data")
    if not isinstance(data, dict):
        data = payload
    out: dict = {}
    for key in ("name", "pid", "port", "version"):
        if key in data:
            out[key] = data[key]
    return out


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
def _taskkill(pid: int, *flags: str) -> bool:
    try:
        done = subprocess.run(
            ["taskkill", "/PID", str(pid), *flags],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0,
            timeout=10,
        )
        return done.returncode == 0
    except Exception:
        return False


def request_close(pid: int, started: float) -> bool:
    """向仍属于原进程的窗口发送关闭请求。"""
    with pin_process(pid, started) as matched:
        return IS_WINDOWS and matched and _taskkill(pid)


def kill_pid(pid: int, started: float, force: bool = True) -> bool:
    with pin_process(pid, started) as matched:
        if not matched:
            return False
        if HAS_PSUTIL:
            try:
                proc = psutil.Process(pid)
                children = proc.children(recursive=True)
                # 不用再核对创建时间：句柄一直握着，PID 不可能被复用
                for child in children:
                    try:
                        child.kill() if force else child.terminate()
                    except (psutil.Error, OSError):
                        pass
                proc.kill() if force else proc.terminate()
                psutil.wait_procs([proc] + children, timeout=4)
                return True
            except (psutil.Error, OSError):
                pass
        if not IS_WINDOWS:
            return False
        return _taskkill(pid, "/T", "/F") if force else _taskkill(pid, "/T")


def alive(pid: int, exact: bool = False) -> bool:
    """这个进程还活着吗。

    `exact=False`（默认）走快照捷径：快照枚举的是**全部活着的进程**，
    不在里面就是没了。问 psutil 一次要 1.4 毫秒（进程刚退出、
    句柄还没释放时最慢），而控制台每轮要为好几个工具各问一次。

    `exact=True` 不走捷径——判断「刚启动的进程退出了没有」时，
    快照可能还没更新，必须问系统本身。
    """
    if pid <= 0:
        return False
    if not exact and _LIVE_PIDS and pid not in _LIVE_PIDS:
        return False
    if HAS_PSUTIL:
        try:
            return psutil.Process(pid).is_running()
        except Exception:
            return False
    try:
        return bool(process_started(pid))
    except Exception:
        return False


def wait_gone(identities: dict[int, float], timeout: float) -> bool:
    """等待原进程退出，复用其 PID 的新进程不计入结果。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not any(same_process(pid, started) for pid, started in identities.items()):
            return True
        time.sleep(0.15)
    return not any(same_process(pid, started) for pid, started in identities.items())
