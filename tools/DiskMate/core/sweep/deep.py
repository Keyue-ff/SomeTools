"""深度复核：在扫描给出的候选之上，再逐个文件判一次「这一条到底能不能放心删」。

`rules.classify` 是**基础判定**，管的是「能不能删」——系统目录、程序目录、版本库、
盘根散文件、资料目录都在那里锁着或标黄。基础判定不动，这里只在它**之上加一层**，
管的是「删了有没有危害」。

三档：

    safe   可以放心删
    risky  有风险——理由写在 reason 里，由用户自己决定
    keep   不该删——界面不给勾选，清理接口也直接拒绝

每条结论都带一句依据，依据全都是从文件本身读出来的事实，不是拍脑袋：

    · 扫描之后变过没有    比对扫描时记下的签名（大小 / 修改时间 / 创建时间）
    · 现在有没有被占用   独占方式打开一次，打不开就是有别的进程在用
    · 能不能打开         权限不足 / 受保护的（系统拒绝访问）同样算「不该删」
    · 最近才被写过没有   修改时间距今多少天
    · 是不是用户内容      文档 / 桌面 / 图片 / 视频 / 音乐 / 下载
    · 是不是程序文件      版本信息里读得出公司名 / 产品名

「位于 Program Files」这一条没有单独实现：程序安装目录在基础判定里已经锁死，
根本不会进候选列表，写一遍就是永远不触发的死代码。
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys
import threading
import time
import uuid
from ctypes import wintypes

from ..common import set_background_priority
from . import rules

IS_WINDOWS = sys.platform.startswith("win")

TIER_SAFE = "safe"
TIER_RISKY = "risky"
TIER_KEEP = "keep"

TIER_LABELS = {
    TIER_SAFE: "可以放心删",
    TIER_RISKY: "有风险",
    TIER_KEEP: "不该删",
}

# 最近多少天里改过的算「刚动过」
RECENT_DAYS = 7

# 用户内容目录：落进去就不是「随手可删」的缓存。
# 英文名和中文名都收——中文系统上这几个目录是本地化过的（文档 / 桌面 / …）。
CONTENT_DIRS = {
    "documents": "文档",
    "desktop": "桌面",
    "pictures": "图片",
    "videos": "视频",
    "music": "音乐",
    "downloads": "下载",
    "favorites": "收藏夹",
    "onedrive": "OneDrive",
    "文档": "文档",
    "桌面": "桌面",
    "图片": "图片",
    "视频": "视频",
    "音乐": "音乐",
    "下载": "下载",
    "收藏夹": "收藏夹",
}

# 只有这些扩展名可能有版本信息，只对它们去读，省时间
PROGRAM_EXTS = {".exe", ".dll", ".ocx", ".sys", ".drv", ".cpl", ".scr", ".msi", ".com", ".mui", ".ax"}

ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32
ERROR_LOCK_VIOLATION = 33

# 只申请「读数据」这一项：Windows 判共享冲突时看的是访问权的大类，
# FILE_READ_DATA 已经算读，能测出占用（FILE_READ_ATTRIBUTES 不算，测不出来）。
FILE_READ_DATA = 0x0001
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_kernel32 = None
_version = None


# --------------------------------------------------------------------------
# Windows 底层：独占打开 + 版本信息
# --------------------------------------------------------------------------
def _kernel32_api():
    global _kernel32
    if _kernel32 is None:
        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        dll.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        dll.CreateFileW.restype = wintypes.HANDLE
        dll.CloseHandle.argtypes = [wintypes.HANDLE]
        dll.CloseHandle.restype = wintypes.BOOL
        _kernel32 = dll
    return _kernel32


def _version_api():
    global _version
    if _version is None:
        dll = ctypes.WinDLL("version", use_last_error=True)
        dll.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        dll.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        dll.GetFileVersionInfoW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        ]
        dll.GetFileVersionInfoW.restype = wintypes.BOOL
        dll.VerQueryValueW.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT),
        ]
        dll.VerQueryValueW.restype = wintypes.BOOL
        _version = dll
    return _version


def _try_open_exclusive(path: str) -> tuple[int | None, int]:
    """以独占方式打开文件（dwShareMode=0，谁都不许共享）。

    返回 (句柄, 错误码)：成功时句柄有效、错误码 0；失败时句柄为 None、错误码是 GetLastError。
    """
    if not IS_WINDOWS:
        return None, 0
    dll = _kernel32_api()
    handle = dll.CreateFileW(
        path,
        # 要读类权限才能测出占用：只要属性（FILE_READ_ATTRIBUTES）的话，
        # Windows 的共享冲突判定根本不触发。
        FILE_READ_DATA,
        0,                    # 不共享：别的进程只要开着这个文件，我们就会失败
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        return None, ctypes.get_last_error()
    return handle, 0


def open_exclusive(path: str):
    """独占打开一个文件，返回句柄（调用方负责 close_handle）。

    测试用它把文件「占住」，模拟别的进程正在使用。
    """
    handle, _err = _try_open_exclusive(path)
    return handle


def close_handle(handle) -> None:
    if handle is None or not IS_WINDOWS:
        return
    try:
        _kernel32_api().CloseHandle(handle)
    except Exception:
        pass


def open_state(path: str) -> str:
    """这个文件现在能不能被独占打开。

    free     没人占着
    locked   有别的进程占着（ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION）
    denied   系统拒绝访问（权限不足或受保护）
    missing  文件已经不在

    判据是能不能以「独占、不共享」的方式打开：只要还有别的进程开着它，
    打开就会失败。注意边界：别的进程若是以「允许共享读」的方式打开的，
    这里测不出来（那种情况删它多半也会失败，清理接口会如实报错）。
    """
    handle, err = _try_open_exclusive(path)
    if handle is not None:
        close_handle(handle)
        return "free"
    if not IS_WINDOWS:
        return "free"
    if err in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
        return "locked"
    if err == ERROR_ACCESS_DENIED:
        return "denied"
    if err == 2:      # ERROR_FILE_NOT_FOUND
        return "missing"
    return "free"


def _ver_query(buffer, sub: str) -> str:
    dll = _version_api()
    ptr = ctypes.c_void_p()
    length = wintypes.UINT(0)
    if not dll.VerQueryValueW(ctypes.cast(buffer, ctypes.c_void_p), sub,
                              ctypes.byref(ptr), ctypes.byref(length)):
        return ""
    if not ptr.value:
        return ""
    try:
        return ctypes.wstring_at(ptr.value)
    except Exception:
        return ""


def program_info(path: str) -> dict:
    """读 PE 版本信息：{company, product, description}。

    读不到（不是程序文件、没有版本资源）就是空字典。
    """
    if not IS_WINDOWS:
        return {}
    if os.path.splitext(path)[1].lower() not in PROGRAM_EXTS:
        return {}
    try:
        dll = _version_api()
        size = dll.GetFileVersionInfoSizeW(path, None)
        if not size:
            return {}
        buffer = ctypes.create_string_buffer(size)
        if not dll.GetFileVersionInfoW(path, 0, size, ctypes.cast(buffer, ctypes.c_void_p)):
            return {}
        ptr = ctypes.c_void_p()
        length = wintypes.UINT(0)
        if not dll.VerQueryValueW(ctypes.cast(buffer, ctypes.c_void_p),
                                  "\\VarFileInfo\\Translation",
                                  ctypes.byref(ptr), ctypes.byref(length)):
            return {}
        raw = ctypes.string_at(ptr.value, length.value)
        # Translation 里是 (语言 ID, 代码页) 的组合，字符串表按「语言在前、代码页在后」拼名字
        prefixes: list[str] = []
        for offset in range(0, len(raw) - 3, 4):
            lang, codepage = struct.unpack("<HH", raw[offset:offset + 4])
            prefixes.append(f"\\StringFileInfo\\{lang:04x}{codepage:04x}")
        if not prefixes:
            return {}
        for prefix in prefixes:
            found: dict[str, str] = {}
            for key, short in (("CompanyName", "company"), ("ProductName", "product"),
                               ("FileDescription", "description")):
                text = _ver_query(buffer, f"{prefix}\\{key}")
                if text:
                    found[short] = text
            if found:
                return found
        return {}
    except Exception:
        return {}


# --------------------------------------------------------------------------
# 判定
# --------------------------------------------------------------------------
def user_content_dir(path: str) -> str:
    """落在用户内容目录里就返回该目录的中文名，没落就返回空串。

    认的是目录名（和基础判定 rules.classify 一个路子），
    不查系统的「已知文件夹」位置，所以搬过家的目录也可能命中——
    命中只是标成「有风险」，不会误判成「可以放心删」。
    """
    parts = os.path.normcase(os.path.abspath(path)).replace("/", "\\").split("\\")
    for part in parts[:-1]:
        label = CONTENT_DIRS.get(part.lower())
        if label:
            return label
    return ""


def review(path: str, item: dict, *, now: float | None = None,
           recent_days: int = RECENT_DAYS) -> dict:
    """复核一个文件。

    item 是本次扫描记录的那一条（要拿它的签名和 risky 标记）。
    返回 {tier, reason, signals}，reason 是一句话依据，signals 是原始证据。
    """
    now = time.time() if now is None else now
    signals: dict = {}
    blocking: list[str] = []
    warnings: list[str] = []

    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return {"tier": TIER_KEEP, "reason": "文件已经不在了（扫描之后被移走）",
                "signals": {"missing": True}}
    except OSError as exc:
        return {"tier": TIER_KEEP, "reason": f"读不到文件状态：{exc}", "signals": {}}

    signals["size"] = info.st_size
    signals["mtime"] = info.st_mtime

    # 1. 扫描之后变过没有（大小 / 修改时间 / 创建时间）
    recorded = item.get("signature")
    if recorded and tuple(recorded) != rules.file_signature(info):
        blocking.append("扫描之后被改动过（大小 / 修改时间 / 创建时间与扫描时对不上）")

    # 2. 现在有没有被别的进程占着
    state = open_state(path)
    if state == "locked":
        blocking.append("正被别的进程占用（独占打开失败，说明还在用）")
    elif state == "denied":
        blocking.append("系统拒绝访问（权限不足或受保护）")
    elif state == "missing":
        blocking.append("文件已经不在了（扫描之后被移走）")

    # 3. 是不是程序文件（版本信息里有公司名 / 产品名）
    prog = program_info(path)
    if prog:
        who = prog.get("company") or prog.get("product") or prog.get("description") or ""
        signals["program"] = who
        blocking.append(f"是程序文件（版本信息：{who}）")

    # 4. 是不是用户内容目录
    content = user_content_dir(path)
    if content:
        warnings.append(f"在用户内容目录里（{content}）")
    elif item.get("risky"):
        warnings.append("位于资料目录（AppData\\Roaming 之类）")

    # 5. 最近才被写过没有
    age_days = (now - info.st_mtime) / 86400.0
    signals["ageDays"] = round(age_days, 2)
    if age_days <= recent_days:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(info.st_mtime))
        warnings.append(f"最近才改过（{when}）")

    if blocking:
        return {"tier": TIER_KEEP, "reason": "；".join(blocking), "signals": signals}
    if warnings:
        return {"tier": TIER_RISKY, "reason": "；".join(warnings), "signals": signals}

    when = time.strftime("%Y-%m-%d", time.localtime(info.st_mtime))
    return {
        "tier": TIER_SAFE,
        "reason": f"扫描后未变动、未被占用、不在资料目录，最后修改于 {when}（{int(age_days)} 天前）",
        "signals": signals,
    }


# --------------------------------------------------------------------------
# 任务
# --------------------------------------------------------------------------
class DeepScanJob:
    """深度复核任务：把本次扫描的候选逐个复核一遍，可轮询、可取消。"""

    def __init__(self):
        self.lock = threading.RLock()
        self.thread: threading.Thread | None = None
        self.reset()

    def reset(self) -> None:
        with self.lock:
            old = getattr(self, "cancel", None)
            if old is not None:
                old.set()
            self.cancel = threading.Event()
            self.token = ""
            self.state = "idle"
            self.scan_id = ""
            self.index = 0
            self.total = 0
            self.current = ""
            self.error = ""
            self.elapsed = 0.0
            self.results: dict[str, dict] = {}
            self.counts = {TIER_SAFE: 0, TIER_RISKY: 0, TIER_KEEP: 0}

    def start(self, items: list[dict], scan_id: str = "", options: dict | None = None,
              on_done=None) -> None:
        """开始复核。items 是本次扫描的候选条目。"""
        options = options or {}
        with self.lock:
            if self.state == "running":
                raise RuntimeError("深度复核正在进行中")
            self.reset()
            self.token = uuid.uuid4().hex
            token = self.token
            self.state = "running"
            self.scan_id = scan_id
            self.total = len(items)
        self.thread = threading.Thread(
            target=self._run, args=(list(items), token, on_done), daemon=True
        )
        self.thread.start()

    def stop(self) -> None:
        with self.lock:
            self.cancel.set()

    def _run(self, items: list[dict], token: str, on_done) -> None:
        set_background_priority(True)
        started = time.time()
        results: dict[str, dict] = {}
        counts = {TIER_SAFE: 0, TIER_RISKY: 0, TIER_KEEP: 0}
        cancelled = False
        try:
            total = len(items)
            for index, item in enumerate(items, 1):
                if self.cancel.is_set():
                    cancelled = True
                    break
                verdict = review(item["path"], item)
                results[item["path"]] = verdict
                counts[verdict["tier"]] = counts.get(verdict["tier"], 0) + 1
                if index % 25 == 0 or index == total:
                    with self.lock:
                        if self.token != token:
                            return
                        self.index = index
                        self.current = item.get("path") or ""
        except Exception as exc:
            with self.lock:
                if self.token == token:
                    self.error = f"深度复核异常：{exc}"
        finally:
            set_background_priority(False)
            with self.lock:
                fresh = self.token == token
                if fresh:
                    self.results = results
                    self.counts = counts
                    self.index = len(results)
                    self.elapsed = round(time.time() - started, 2)
                    if cancelled:
                        self.state = "cancelled"
                    else:
                        self.state = "error" if self.error else "done"
            if fresh and not cancelled and on_done is not None and results:
                on_done(results)

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "state": self.state,
                "index": self.index,
                "total": self.total,
                "current": self.current,
                "error": self.error,
                "counts": dict(self.counts),
                "elapsed": self.elapsed,
                "scanId": self.scan_id,
            }
