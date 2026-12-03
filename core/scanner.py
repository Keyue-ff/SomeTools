"""进程快照：找出没有主人的进程。

**两类**：

  僵尸 zombie    进程已经退出，但句柄没释放，PID 和进程对象还占着
  残留 orphan    进程还活着，父进程已经退出、没人管它了

## 「僵尸」在 Windows 上的真实长相

Unix 的僵尸是「进程退出了但父进程没 wait()，内核还留着条目」。
Windows 没有这个机制——**进程一退出，进程表里的条目立刻消失**，
Toolhelp 快照和 psutil 都再也看不到它。

但 Windows 有同一个问题的另一种长相：**句柄没释放的已退出进程**。
进程对象和它的 PID 会一直占着，直到最后一个句柄被关掉。这种进程：

  · 不在任何进程枚举里，只能遍历 PID 空间逐个 OpenProcess 去问
  · 退出码不再是 STILL_ACTIVE —— 这是唯一能认出它的特征
  · **结束不了**（已经死了，TerminateProcess 直接失败）

实测本机 135 个这样的 PID，最早的已经退出两个多小时。
它们占着 PID 和内存，要回收得关掉握着它句柄的那个进程。

## 「残留」的一句实话

**在 Windows 上，父进程退出是常态而不是异常。**
任何短命启动器（双击一个 exe、跑一条命令）退出后，它拉起来的孩子就变成孤儿了——
`explorer.exe` 每次重启后父进程都是已退出的。所以「父进程没了」本身**不是**异常信号，
只是一条线索。

## 为什么没有「卸载残留」这一类

曾经有过：进程还活着，但可执行文件已从磁盘上消失。**在 Windows 上这是不可能的**——
运行中的 exe 被文件锁锁住，`os.remove` 直接拒绝，改名后也删不掉，
`MoveFileEx(延迟到重启)` 同样失败；而 `QueryFullProcessImageNameW` 会跟着改名走，
文件始终「在」。实测确认：这一类在 Windows 上永远不触发，是死代码，已经删掉。
（Unix 上 unlink 一个正在跑的二进制是可以的，所以那一类只在 Unix 上有意义。）

## 这个模块做什么

  1. 把**确定是垃圾**的挑出来（僵尸）——零误报
  2. 把「残留」挑出来，同时**滤掉三类明显不该管的**：
       句柄打不开的进程   系统进程（csrss / wininit / services…），普通用户碰不到
       Session 0 的进程   系统服务，杀了系统会拉起，用户也管不着
       有子进程的进程     它是别人的父进程，杀它会牵连一串后代
  3. 给每一条附上能自己判断的信息：占多少内存、还占不占端口、有没有窗口

**采集走 Win32 原生而不是 psutil**：实测 283 个进程，
psutil 全表 566.77 毫秒，Win32 Toolhelp 快照 4.20 毫秒——**快 134 倍**。
psutil 留作没有原生实现时的退路（以及 Unix 上的唯一实现）。

判定逻辑**只有一份**——采集层负责把两种来源归一成同一种结构，判定层不关心数据从哪来。
两份实现各判一次，早晚会长歪。
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

IS_WINDOWS = sys.platform.startswith("win")

# Session 0 是系统会话：那里的进程是系统服务，不是「没人管的残留」
SYSTEM_SESSION = 0

# 无论在哪里出现都不许结束的进程号
PROTECTED_PIDS = {0, 4}

# 父进程是这些，说明是系统拉起来的，不算残留
SYSTEM_PARENTS = {0, 4}

try:
    import psutil
except Exception:            # noqa: BLE001 —— 没装 psutil 是正常情况，不是错误
    psutil = None


# --------------------------------------------------------------------------
# 采集：全表
# --------------------------------------------------------------------------
def _collect_win32() -> list[dict] | None:
    """Windows 原生：Toolhelp 快照拿进程表，顺手问一次退出码与会话号。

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
                            # 退出码不是 STILL_ACTIVE —— 早就死了，只是实体还挂着
                            status = "terminated" if code.value != STILL_ACTIVE else "running"
                    finally:
                        kernel32.CloseHandle(ctypes.c_void_p(handle))
                else:
                    # 句柄都打不开：这是系统进程（csrss / wininit / services…），
                    # 普通用户碰不到，也不该由这个工具去动
                    denied = True

                # ProcessIdToSessionId 收的是**进程号**，不是句柄
                sid = wintypes.DWORD()
                session = int(sid.value) if kernel32.ProcessIdToSessionId(pid, ctypes.byref(sid)) else None

                rows.append({
                    "pid": pid,
                    "ppid": int(entry.th32ParentProcessID),
                    "name": str(entry.szExeFile),
                    "status": status,
                    "session": session,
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


def session_of(pid: int):
    """进程在哪个会话里。读不到返回 None。

    Session 0 是系统会话，那里的进程是系统服务，不是「没人管的残留」。
    """
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        # 注意：收的是**进程号**，不是句柄
        sid = wintypes.DWORD()
        if kernel32.ProcessIdToSessionId(int(pid), ctypes.byref(sid)):
            return int(sid.value)
        return None
    except Exception:
        return None


def collect() -> tuple[list[dict], str]:
    """拿一次进程全表。返回 (进程表, 采集方式)。

    Windows 上优先走原生（快 134 倍），没有原生实现时用 psutil。
    每项：pid / ppid / name / status / session。
    """
    rows = _collect_win32()
    if rows is not None:
        return rows, "win32"
    rows = _collect_psutil()
    if rows is not None:
        return rows, "psutil"
    return [], "none"


# --------------------------------------------------------------------------
# 端口：谁占着哪些端口
# --------------------------------------------------------------------------
def port_map() -> dict[int, list[int]]:
    """pid -> 它占着的端口。

    用 netstat 解析：纯标准库，不给工具加依赖，而且够快。
    """
    out: dict[int, list[int]] = {}
    if not IS_WINDOWS:
        return out
    try:
        done = subprocess.run(
            ["netstat", "-ano", "-p", "tcp"],
            capture_output=True, timeout=20, creationflags=0x08000000,
        )
    except Exception:
        return out
    text = (done.stdout or b"").decode("utf-8", "replace")
    for line in text.splitlines():
        parts = line.split()
        # TCP  0.0.0.0:135  0.0.0.0:0  LISTENING  1234
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        if parts[3].upper() != "LISTENING":
            continue
        try:
            port = int(parts[1].rsplit(":", 1)[-1])
            pid = int(parts[4])
        except (ValueError, IndexError):
            continue
        out.setdefault(pid, []).append(port)
    return out


def window_owners() -> dict[int, list[int]]:
    """哪些进程拥有顶层窗口，窗口句柄是哪些。

    一遍 EnumWindows 就够，不用逐个进程问。
    """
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


# --------------------------------------------------------------------------
# 详情（只对可疑的那些读）
# --------------------------------------------------------------------------
def details(pid: int) -> dict:
    """补一个进程的详情：创建时间 / 内存 / 命令行 / 可执行文件路径。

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
            return out

    if IS_WINDOWS:
        out.update(_win_details(pid))
    return out


def _win_details(pid: int) -> dict:
    """没有 psutil 时的 Windows 详情。"""
    out = {"started": 0.0, "memory": 0, "cmdline": "", "exe": ""}
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x0400, False, pid)
        if not handle:
            return out
        try:
            created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
            if kernel32.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(created),
                                         ctypes.byref(exited), ctypes.byref(kernel),
                                         ctypes.byref(user)):
                ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
                if not (exited.dwHighDateTime or exited.dwLowDateTime):
                    out["started"] = (ticks - 116444736000000000) / 10_000_000

            buffer = ctypes.create_unicode_buffer(32768)
            length = wintypes.DWORD(len(buffer))
            if kernel32.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0, buffer,
                                                   ctypes.byref(length)):
                out["exe"] = buffer.value
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        pass
    return out


# --------------------------------------------------------------------------
# 判定
# --------------------------------------------------------------------------
def _is_zombie(status: str) -> bool:
    """已终止但实体还挂着。Windows 是 terminated，Unix 是 zombie。"""
    return status in ("zombie", "terminated")


def classify(rows: list[dict]) -> list[dict]:
    """判定哪些是僵尸 / 卸载残留 / 残留。

    这段逻辑**不关心数据从哪来**，两种采集方式的结果都走这里——
    两份实现各判一次，早晚会长歪。

    滤掉三类不该管的：
      句柄打不开的进程   系统进程（csrss / wininit / services…），普通用户碰不到
      Session 0 的进程   系统服务，杀了系统会拉起，用户也管不着
      有子进程的进程     它是别人的父进程，杀它会牵连一串后代
    """
    live = {int(r.get("pid") or 0) for r in rows}
    names = {int(r.get("pid") or 0): str(r.get("name") or "") for r in rows}
    children: dict[int, int] = {}
    for r in rows:
        ppid = int(r.get("ppid") or 0)
        if ppid:
            children[ppid] = children.get(ppid, 0) + 1

    out: list[dict] = []
    for row in rows:
        pid = int(row.get("pid") or 0)
        ppid = int(row.get("ppid") or 0)
        status = str(row.get("status") or "")
        session = row.get("session")

        if pid in PROTECTED_PIDS:
            continue

        item = dict(row)
        item["childCount"] = children.get(pid, 0)

        if _is_zombie(status):
            # 死了但实体还在：确定是垃圾，不看父进程也不看会话
            item["kind"] = "zombie"
            item["reason"] = "进程已经终止，但实体还挂着（句柄没释放），白占内存"
            item["parentAlive"] = ppid in live
            item["parentName"] = names.get(ppid, "") if ppid in live else ""
            out.append(item)
            continue

        if item.get("denied"):
            continue                      # 系统进程，普通用户碰不到
        if session == SYSTEM_SESSION:
            continue                      # 系统服务，用户管不着
        if item["childCount"] > 0:
            continue                      # 它是别人的父进程

        if ppid > 0 and ppid != pid and ppid not in live and ppid not in SYSTEM_PARENTS:
            item["kind"] = "orphan"
            item["reason"] = f"父进程 {ppid}（{names.get(ppid) or '已退出'}）已经退出，它还在跑"
            item["parentAlive"] = False
            item["parentName"] = ""
            out.append(item)

    # 僵尸排前面（确定的垃圾），然后残留按内存从大到小
    order = {"zombie": 0, "unlinked": 1, "orphan": 2}
    out.sort(key=lambda r: (order.get(r["kind"], 9), -int(r.get("memory") or 0), int(r.get("pid") or 0)))
    return out


# --------------------------------------------------------------------------
# 僵尸：进程已退出，但句柄没释放，PID 和进程对象还占着
# --------------------------------------------------------------------------
PID_SPACE = 65536


def ghosts_of(rows: list[dict]) -> list[dict]:
    """僵尸：进程已经退出，但还有句柄开着，PID 与进程对象都没回收。

    **它们不在任何进程枚举里**——Toolhelp 快照和 psutil 都看不到，
    只能遍历 PID 空间逐个去问：能 OpenProcess、退出码又不是 STILL_ACTIVE，
    就是它。实测扫 16383 个 PID 只要 8 毫秒。

    这类进程**结束不了**（已经死了，TerminateProcess 直接失败），
    所以 canEnd 恒为 False。唯一的处置是关掉握着它句柄的那个进程。
    """
    if not IS_WINDOWS:
        return []
    live = {int(r.get("pid") or 0) for r in rows}
    out: list[dict] = []
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        QUERY_LIMITED = 0x1000
        STILL_ACTIVE = 259
        for pid in range(4, PID_SPACE, 4):
            if pid in live:
                continue
            handle = kernel32.OpenProcess(QUERY_LIMITED, False, pid)
            if not handle:
                continue
            try:
                code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    continue
                if code.value == STILL_ACTIVE:
                    continue

                created, exited, _k, _u = (wintypes.FILETIME() for _ in range(4))
                started_at = 0.0
                exited_at = 0.0
                if kernel32.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(created),
                                            ctypes.byref(exited), ctypes.byref(_k),
                                            ctypes.byref(_u)):
                    ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
                    if ticks:
                        started_at = (ticks - 116444736000000000) / 10_000_000
                    ticks = (exited.dwHighDateTime << 32) | exited.dwLowDateTime
                    if ticks:
                        exited_at = (ticks - 116444736000000000) / 10_000_000
            finally:
                kernel32.CloseHandle(ctypes.c_void_p(handle))

            out.append({
                "pid": pid,
                "ppid": 0,
                "name": "(已退出)",
                "status": "terminated",
                "session": None,
                "denied": False,
                "kind": "zombie",
                "reason": f"已退出（码 {code.value}），句柄没释放，PID 还占着",
                "exitCode": int(code.value),
                "started": started_at,
                "exited": exited_at,
                "memory": 0,
                "cmdline": "",
                "exe": "",
                "ports": [],
                "hasWindow": False,
                "exeExists": None,
                "childCount": 0,
                "parentAlive": False,
                "parentName": "",
                # 已经死了，结束不了
                "canEnd": False,
            })
    except Exception:
        pass
    return out


# --------------------------------------------------------------------------
# 扫描
# --------------------------------------------------------------------------
def scan() -> dict:
    """扫一遍，返回给前端的结果。"""
    started = time.time()
    rows, source = collect()
    total = len(rows)

    suspects = classify(rows)          # 无主残留
    ghosts = ghosts_of(rows)           # 僵尸（遍历 PID 空间）

    ports = port_map()
    windows = window_owners()

    # 只给活着的可疑进程补详情（僵尸已经死了，读不到也不用读）
    for item in suspects:
        det = details(int(item["pid"]))
        for key in ("started", "memory", "cmdline", "exe"):
            if det.get(key):
                item[key] = det[key]
        item["exeExists"] = bool(item.get("exe")) and os.path.exists(item["exe"])
        item["ports"] = sorted(ports.get(int(item["pid"]), []))
        item["hasWindow"] = int(item["pid"]) in windows
        # 读不到创建时间就没法核对身份，这个进程不许被结束
        item["canEnd"] = bool(item.get("started"))

    suspects += ghosts

    counts = {"zombie": 0, "orphan": 0}
    for item in suspects:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1

    order = {"zombie": 0, "orphan": 1}
    suspects.sort(key=lambda r: (order.get(r["kind"], 9), -int(r.get("memory") or 0),
                                 int(r.get("pid") or 0)))

    return {
        "source": source,
        "total": total,
        "duration": round(time.time() - started, 3),
        "scannedAt": time.time(),
        "counts": counts,
        "processes": suspects,
    }


def system_info() -> dict:
    """给界面顶部显示的机器信息。"""
    return {
        "os": f"{os.name} {os.sys.version.split()[0]}",
        "psutil": psutil.__version__ if psutil is not None else "",
        "source": "win32" if IS_WINDOWS else ("psutil" if psutil is not None else "none"),
    }
