"""系统类工具的共用底座：进程枚举、详情、结束、端口、窗口。

**这是母本。** 系统类工具（ZombieSweep / StartupAudit / FileUnlock / PortLens）
的 `core/_syskit.py` 是它的分发副本：

    python _meta/sync_kit.py --check    # 看有没有漂移
    python _meta/sync_kit.py            # 把母本同步下去

为什么要有它：这四个工具都在做同一批事——枚举进程、读详情、结束进程。
四份各写一遍的话，「动手前核对创建时间」这种要命的逻辑迟早只改了三处。

## 几条用实测换来的规矩

1. **采集走 Win32 原生，不走 psutil。**
   实测 283 个进程：psutil 全表 566.77 毫秒，Toolhelp 快照 4.20 毫秒——快 134 倍。
   和「psutil 的 create_time() 在无权限进程上退到慢路径」是同一类坑：
   看着方便的 API 藏着慢路径。psutil 留作退路（也是 Unix 上的唯一实现）。

2. **`ProcessIdToSessionId` 收的是进程号，不是句柄。**
   传句柄给它会一律失败——曾经因为这个把会话号全读成 None，
   结果 Session 0 的系统进程全混进了残留列表。

3. **OpenProcess 打不开 = 它是系统进程。**
   `csrss` / `wininit` / `services` / `lsass` 这些，普通用户根本碰不到。
   这是一个可靠的「别去动它」信号。

4. **进程一退出，进程表条目立刻消失。**
   Windows 没有 Unix 那种 `state=Z` 僵尸。已退出但句柄没释放的进程
   不在任何枚举里（Toolhelp 和 psutil 都看不到），只能遍历 PID 空间去问。

5. **结束进程前必须核对创建时间。**
   PID 会被复用：从扫描到用户点「结束」之间，原进程可能已经退出、
   PID 被新进程继承了，那时候按 PID 杀会杀掉无辜的那个。
   核对不上就跳过那一个，不影响其余的——守卫要有退路。
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

IS_WINDOWS = sys.platform.startswith("win")

# 无论在哪里出现都不许结束的进程号
PROTECTED_PIDS = {0, 4}

# Session 0 是系统会话：那里的进程是系统服务，不是「没人管的残留」
SYSTEM_SESSION = 0

# 父进程是这些，说明是系统拉起来的
SYSTEM_PARENTS = {0, 4}

# 优雅退出等多久（秒）
GRACE_SECONDS = 2.5

# PID 空间上界。Windows 的 PID 是 4 的倍数，实际用不满 65536。
PID_SPACE = 65536

try:
    import psutil
except Exception:            # noqa: BLE001 —— 没装 psutil 是正常情况，不是错误
    psutil = None


# ==========================================================================
# 采集：进程全表
# ==========================================================================
def _collect_win32() -> list[dict] | None:
    """Windows 原生：Toolhelp 快照拿进程表，顺手问一次退出码。

    退出码问不出来（权限不足）就当它还活着——宁可漏报，不可错杀。
    """
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        TH32CS_SNAPPROCESS = 0x00000002
        PROCESS_QUERY_INFORMATION = 0x0400
        STILL_ACTIVE = 259

        snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snapshot in (0, ctypes.c_void_p(-1).value):
            return None

        rows: list[dict] = []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
            while ok:
                pid = int(entry.th32ProcessID)
                status = "running"
                denied = False
                handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
                if handle:
                    try:
                        code = wintypes.DWORD()
                        if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                            status = "terminated" if code.value != STILL_ACTIVE else "running"
                    finally:
                        kernel32.CloseHandle(ctypes.c_void_p(handle))
                else:
                    # 句柄都打不开：系统进程，普通用户碰不到
                    denied = True

                rows.append({
                    "pid": pid,
                    "ppid": int(entry.th32ParentProcessID),
                    "name": str(entry.szExeFile),
                    "status": status,
                    "session": session_of(pid),
                    "denied": denied,
                })
                ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(snapshot))
        return rows
    except Exception:
        return None


def _collect_psutil() -> list[dict] | None:
    """psutil 走一遍进程表。拿不到就返回 None，交给另一套实现。"""
    if psutil is None:
        return None
    rows: list[dict] = []
    try:
        for proc in psutil.process_iter(["pid", "ppid", "name", "status"]):
            info = proc.info
            pid = int(info.get("pid") or 0)
            rows.append({
                "pid": pid,
                "ppid": int(info.get("ppid") or 0),
                "name": str(info.get("name") or ""),
                "status": str(info.get("status") or ""),
                "session": session_of(pid),
                "denied": False,
            })
    except Exception:
        return None
    return rows


def collect() -> tuple[list[dict], str]:
    """拿一次进程全表。返回 (进程表, 采集方式)。

    Windows 上优先走原生（快 134 倍），没有原生实现时用 psutil。
    每项：pid / ppid / name / status / session / denied。
    """
    rows = _collect_win32()
    if rows is not None:
        return rows, "win32"
    rows = _collect_psutil()
    if rows is not None:
        return rows, "psutil"
    return [], "none"


# ==========================================================================
# 单个进程的零碎事实
# ==========================================================================
def session_of(pid: int):
    """进程在哪个会话里。读不到返回 None。

    注意：`ProcessIdToSessionId` 收的是**进程号**，不是句柄。
    """
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        sid = wintypes.DWORD()
        if ctypes.windll.kernel32.ProcessIdToSessionId(int(pid), ctypes.byref(sid)):
            return int(sid.value)
        return None
    except Exception:
        return None


def exe_of(pid: int) -> str:
    """读一个进程的可执行文件路径。读不到返回空串。

    注意：`QueryFullProcessImageNameW` 会**跟着改名走**——
    运行中的 exe 被文件锁锁住、删不掉，所以「路径还在不在」在 Windows 上
    判不出「卸载残留」，别拿它当判据。
    """
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, int(pid))   # QUERY_LIMITED
            if not handle:
                return ""
            try:
                buffer = ctypes.create_unicode_buffer(32768)
                length = wintypes.DWORD(len(buffer))
                if kernel32.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0, buffer,
                                                       ctypes.byref(length)):
                    return buffer.value
                return ""
            finally:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
        except Exception:
            return ""
    try:
        return str(psutil.Process(pid).exe())
    except Exception:
        return ""


def started_of(pid: int) -> float:
    """进程当前的创建时间（Unix 时间戳）。读不到返回 0.0。

    **这是结束进程前核对身份的唯一依据**，必须准。
    """
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x0400, False, int(pid))
            if not handle:
                return 0.0
            try:
                created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
                if not kernel32.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(created),
                                                ctypes.byref(exited), ctypes.byref(kernel),
                                                ctypes.byref(user)):
                    return 0.0
                if exited.dwHighDateTime or exited.dwLowDateTime:
                    return 0.0            # 已经退出了
                ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
                return (ticks - 116444736000000000) / 10_000_000
            finally:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
        except Exception:
            return 0.0
    try:
        return float(psutil.Process(pid).create_time())
    except Exception:
        return 0.0


def times_of(pid: int) -> tuple[float, float]:
    """进程的 (创建时间, 退出时间)，都是 Unix 时间戳。没退出时后者为 0.0。

    和 `started_of` 的区别：`started_of` 对已退出的进程返回 0.0
    （它是给「核对身份」用的，进程没了就不该认），而这个函数要拿到退出时间。
    """
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x0400, False, int(pid))
            if not handle:
                return 0.0, 0.0
            try:
                created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
                if not kernel32.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(created),
                                                ctypes.byref(exited), ctypes.byref(kernel),
                                                ctypes.byref(user)):
                    return 0.0, 0.0
                base = 116444736000000000
                started = ((created.dwHighDateTime << 32) | created.dwLowDateTime)
                finished = ((exited.dwHighDateTime << 32) | exited.dwLowDateTime)
                return ((started - base) / 10_000_000 if started else 0.0,
                        (finished - base) / 10_000_000 if finished else 0.0)
            finally:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
        except Exception:
            return 0.0, 0.0
    try:
        # Unix 上拿不到「退出时间」，只有创建时间
        return float(psutil.Process(pid).create_time()), 0.0
    except Exception:
        return 0.0, 0.0


def exit_code_of(pid: int):
    """进程的退出码。还活着返回 None；读不到也返回 None（不猜）。"""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, int(pid))
        if not handle:
            return None
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return None
            if code.value == 259:          # STILL_ACTIVE
                return None
            return int(code.value)
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        return None


def alive(pid: int) -> bool:
    """这个 pid 现在还活着吗。"""
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, int(pid))
            if not handle:
                return False
            try:
                code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return True
                return code.value == 259      # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
        except Exception:
            return False
    try:
        return bool(psutil.pid_exists(pid))
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


def details(pid: int) -> dict:
    """补一个进程的详情：创建时间 / 内存 / 命令行 / 可执行文件路径。

    **只在真正关心的那几个进程上调用**——psutil 的 create_time() 在无权限
    进程上会退到慢路径，264 个进程全读一遍要 234 毫秒。

    读不到就留空，不猜。
    """
    out: dict = {"started": 0.0, "memory": 0, "cmdline": "", "exe": ""}
    if psutil is not None:
        try:
            proc = psutil.Process(pid)
            out["started"] = float(proc.create_time())
            try:
                out["memory"] = int(proc.memory_info().rss)
            except Exception:
                out["memory"] = 0
            try:
                out["cmdline"] = " ".join(proc.cmdline())
            except Exception:
                out["cmdline"] = ""
            try:
                out["exe"] = proc.exe()
            except Exception:
                out["exe"] = ""
            return out
        except Exception:
            pass

    if IS_WINDOWS:
        out["started"] = started_of(pid)
        out["exe"] = exe_of(pid)
    return out


# ==========================================================================
# 端口与窗口
# ==========================================================================
def port_map(listening_only: bool = True) -> dict[int, list[int]]:
    """pid -> 它占着的端口。

    用 netstat 解析：纯标准库，不给工具加依赖，而且够快。

    **不能带 `-p tcp`**：实测 `netstat -ano -p tcp` 会把 IPv6 监听**整个漏掉**
    （起一个 `[::1]` 监听，`-p tcp` 命中 0 行，不带 `-p` 才看得到）。
    所以不带 `-p`，自己按第一列是不是 TCP 来筛。
    """
    out: dict[int, list[int]] = {}
    if not IS_WINDOWS:
        return out
    try:
        done = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True, timeout=20, creationflags=0x08000000,
        )
    except Exception:
        return out
    text = (done.stdout or b"").decode("utf-8", "replace")
    for line in text.splitlines():
        parts = line.split()
        # TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    1234
        # TCP    [::1]:51271    [::]:0       LISTENING    25588
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        if listening_only and parts[3].upper() != "LISTENING":
            continue
        try:
            port = int(parts[1].rsplit(":", 1)[-1])
            pid = int(parts[4])
        except (ValueError, IndexError):
            continue
        out.setdefault(pid, []).append(port)
    return out


def window_owners() -> dict[int, list[int]]:
    """哪些进程拥有顶层窗口，窗口句柄是哪些。一遍 EnumWindows 就够。"""
    out: dict[int, list[int]] = {}
    if not IS_WINDOWS:
        return out
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def on_window(hwnd, _lparam):
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value:
                out.setdefault(int(pid.value), []).append(int(hwnd))
            return True

        user32.EnumWindows(callback_type(on_window), 0)
    except Exception:
        pass
    return out


# ==========================================================================
# 结束进程
# ==========================================================================
def _close_window(pid: int) -> bool:
    """给有窗口的进程发 WM_CLOSE，让它自己收工。"""
    if not IS_WINDOWS:
        return False
    targets = window_owners().get(int(pid), [])
    if not targets:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        for hwnd in targets:
            user32.PostMessageW(wintypes.HWND(hwnd), 0x0010, 0, 0)   # WM_CLOSE
        return True
    except Exception:
        return False


def _terminate(pid: int) -> bool:
    """强制结束。"""
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x0001, False, int(pid))   # PROCESS_TERMINATE
            if not handle:
                return False
            try:
                return bool(kernel32.TerminateProcess(ctypes.c_void_p(handle), 1))
            finally:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
        except Exception:
            return False
    try:
        import signal
        os.kill(int(pid), signal.SIGKILL)
        return True
    except OSError:
        return False


def end_one(pid: int, started: float, graceful: bool = True) -> dict:
    """结束一个进程。返回 {ok, pid, message, forced}。

    **核对不上就跳过这一个**，不影响其余的——守卫要有退路。
    """
    pid = int(pid)
    if pid in PROTECTED_PIDS:
        return {"ok": False, "pid": pid, "message": "系统关键进程，不处理", "forced": False}

    if not alive(pid):
        return {"ok": False, "pid": pid, "message": "进程已经不在了", "forced": False}

    # 核对身份：创建时间必须一模一样
    now = started_of(pid)
    if not started or not now:
        return {"ok": False, "pid": pid, "message": "读不到创建时间，无法确认身份，跳过",
                "forced": False}
    if abs(now - float(started)) > 0.002:
        return {"ok": False, "pid": pid,
                "message": "这个 PID 已经被别的进程复用了，跳过（怕杀错人）",
                "forced": False}

    forced = True
    if graceful and _close_window(pid):
        deadline = time.time() + GRACE_SECONDS
        while time.time() < deadline:
            time.sleep(0.15)
            if not alive(pid):
                return {"ok": True, "pid": pid, "message": "已让它自己退出", "forced": False}

    if _terminate(pid):
        deadline = time.time() + 3.0
        while time.time() < deadline:
            time.sleep(0.1)
            if not alive(pid):
                return {"ok": True, "pid": pid, "message": "已结束", "forced": forced}
        return {"ok": True, "pid": pid, "message": "已发出结束指令，它还没完全退出",
                "forced": forced}

    return {"ok": False, "pid": pid, "message": "结束失败（权限不足或进程正忙）", "forced": False}


def system_info() -> dict:
    """给界面顶部显示的机器信息。"""
    return {
        "os": f"{os.name} {sys.version.split()[0]}",
        "psutil": psutil.__version__ if psutil is not None else "",
        "source": "win32" if IS_WINDOWS else ("psutil" if psutil is not None else "none"),
    }
