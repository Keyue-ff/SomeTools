"""结束进程：动手前先核对身份。

**PID 会被复用。** 从扫描到用户点「结束」之间隔了几秒到几分钟，
这段时间里原来那个进程可能已经退出、它的 PID 被别的进程继承了。
这时候按 PID 去杀，杀掉的是**新来的那个无辜进程**。

所以这里的规矩是：

  1. 目标进程的**创建时间**必须和扫描时记下的完全一致，对不上就跳过这一个
  2. 核对不上的、读不到创建时间的，都**跳过**——不是整体拒绝，是跳过那一个
  3. 扫描时就没读��创建时间的进程，压根不该出现在「可结束」列表里
  4. 有窗口的先发 WM_CLOSE 让它自己退出，等一会儿不行再强制

第 2 条是关键：**守卫要有退路**。一个 PID 对不上，不该让整批操作都失败。
"""

from __future__ import annotations

import os
import sys
import time

IS_WINDOWS = sys.platform.startswith("win")

# 无论在哪里出现都不许结束
PROTECTED_PIDS = {0, 4}

# 优雅退出等多久（秒）
GRACE_SECONDS = 2.5


def _started_of(pid: int) -> float:
    """读进程当前的创建时间。读不到返回 0.0。"""
    if IS_WINDOWS:
        return _win_started(pid)
    try:
        import psutil
        return float(psutil.Process(pid).create_time())
    except Exception:
        return 0.0


def _win_started(pid: int) -> float:
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x0400, False, pid)
        if not handle:
            return 0.0
        try:
            created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
            if not kernel32.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(created),
                                            ctypes.byref(exited), ctypes.byref(kernel),
                                            ctypes.byref(user)):
                return 0.0
            if exited.dwHighDateTime or exited.dwLowDateTime:
                return 0.0
            ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
            return (ticks - 116444736000000000) / 10_000_000
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        return 0.0


def _alive(pid: int) -> bool:
    """这个 pid 现在还活着吗。"""
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, pid)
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
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


def _close_window(pid: int) -> bool:
    """给有窗口的进程发 WM_CLOSE，让它自己收工。"""
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        targets: list[int] = []

        def on_window(hwnd, _lparam):
            owner = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            if owner.value == pid:
                targets.append(int(hwnd))
            return True

        user32.EnumWindows(callback_type(on_window), 0)
        for hwnd in targets:
            user32.PostMessageW(wintypes.HWND(hwnd), 0x0010, 0, 0)   # WM_CLOSE
        return bool(targets)
    except Exception:
        return False


def _terminate(pid: int) -> bool:
    """强制结束。"""
    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x0001, False, pid)      # PROCESS_TERMINATE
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
        os.kill(pid, signal.SIGKILL)
        return True
    except OSError:
        return False


def end_one(pid: int, started: float, graceful: bool = True) -> dict:
    """结束一个进程。

    返回 {ok, pid, message, forced}。
    ok=False 时 message 说清为什么没动。
    """
    pid = int(pid)
    if pid in PROTECTED_PIDS:
        return {"ok": False, "pid": pid, "message": "系统关键进程，不处理", "forced": False}

    if not _alive(pid):
        return {"ok": False, "pid": pid, "message": "进程已经不在了", "forced": False}

    # 核对身份：创建时间必须一模一样
    now = _started_of(pid)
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
            if not _alive(pid):
                return {"ok": True, "pid": pid, "message": "已让它自己退出", "forced": False}

    if _terminate(pid):
        # 等它真的消失
        deadline = time.time() + 3.0
        while time.time() < deadline:
            time.sleep(0.1)
            if not _alive(pid):
                return {"ok": True, "pid": pid, "message": "已结束", "forced": forced}
        return {"ok": True, "pid": pid, "message": "已发出结束指令，它还没完全退出",
                "forced": forced}

    return {"ok": False, "pid": pid, "message": "结束失败（权限不足或进程正忙）", "forced": False}
