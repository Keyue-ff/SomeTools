"""Restart Manager 封装：给一个文件或目录，找出是哪些进程占着它。

## 为什么是 Restart Manager

Windows 没有「按文件反查进程」的公开 API。Restart Manager（`rstrtmgr.dll`）
是微软给「装完软件要不要重启」准备的，它内部已经把这件事做掉了，
而且纯 ctypes 就能调，不加任何依赖。

## 实测得到的几条事实（改之前先重测）

1. **目录不能直接注册，递归得自己走。**
   `RmRegisterResources` 传目录：路径不带尾分隔符返回 5（ERROR_ACCESS_DENIED）；
   带尾分隔符返回 0，但**一个占用都查不出来**——实测目录里两个文件都被锁着
   （一个在顶层、一个在三层子目录里），注册目录拿到 0 行。
   改成自己 `os.walk` 把文件列出来再注册：302 个文件一批，两个占用都抓到了。

2. **路径到 259 字符为止。** 实测 250 / 255 / 258 / 259 字符都能注册，
   260 / 261 / 262 / 270 字符 `RmRegisterResources` 一律返回 29。
   带 `\\\\?\\` 前缀也一样（实测 331 字符的带前缀路径同样返回 29）。
   所以输入路径的长度上限就是 259，超了直接说明原因，别让用户等一个 500。

3. **一批里只要有一个读不到的文件，整批 `RmGetList` 都失败**（返回 5 或 6）。
   实测「200 个正常文件 + 1 个 SAM」整批返回 5。
   所以失败的批次要**二分拆开**再查，拆到单个文件还失败就把那一个跳过——
   守卫要有退路：一个坏文件不该让整批都查不出来。
   实测 `C:\\Windows\\System32` 的 4591 个文件拆到 373 次调用，
   其中 27 个单文件确实读不到，其余的都查到了。

4. **批量注册大约 0.6 毫秒一个文件**，而且和文件类型有关：
   2000 个普通文件 1158 毫秒；`System32` 的 400 个文件 2232 毫秒。
   拆批会把工作量放大到「文件数 × 拆分层数」——实测最坏情况跑了 219 秒。
   所以目录查询要**限量 + 限时**：超过上限只查前 N 个，超时就把结果标成不全。

5. **同一个 pid 会被报多行。** 实测 `lsass.exe` 报 3 行、3 个不同的服务名，
   ApplicationType 都是 1000（RmCritical）。所以要按 pid 合并，服务名拼起来。

6. **`RM_UNIQUE_PROCESS.ProcessStartTime` 就是进程的创建时间**，
   和 `_syskit.started_of()` 读出来的**完全一致**（实测差 0.000 毫秒）。
   所以把它交给 `_syskit.end_one(pid, started)`，「动手前核对创建时间、
   PID 被复用就跳过」这条规矩是白捡的，不用自己再写一遍。

7. **结构体对齐。** `FILETIME` 是两个 DWORD，对齐是 4 而不是 8，
   所以 `RM_UNIQUE_PROCESS` 是 12 字节、`RM_PROCESS_INFO` 是 668 字节，
   和 C 头文件一致（`tests/test_locker.py` 里量过）。
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import time
from ctypes import wintypes

from ._syskit import IS_WINDOWS, alive, collect, details

# --------------------------------------------------------------------------
# 常量（都是实测出来的，别凭感觉改）
# --------------------------------------------------------------------------
CCH_RM_SESSION_KEY = 32          # RmStartSession 要一个 33 个 WCHAR 的缓冲区
ERROR_SUCCESS = 0
ERROR_MORE_DATA = 234

MAX_PATH_CHARS = 259             # 实测 259 能注册，260 起返回 29
MAX_FILES = 2000                 # 一次查询最多注册多少个文件
BATCH = 200                      # 每批注册多少个文件
MAX_CALLS = 60                   # 最多调多少次 RmGetList（挡住拆批爆炸）
TIME_BUDGET = 12.0               # 整个查询的时限（秒）

# RM_APP_TYPE：Restart Manager 自己的分类，**它不区分驱动**
APP_TYPES = {
    0: "未知",
    1: "主窗口应用",
    2: "其它窗口应用",
    3: "服务",
    4: "资源管理器",
    5: "控制台",
    1000: "关键进程",
}

RC_REASON = {
    5: "有文件读不到（权限不足）",
    6: "Restart Manager 不认这批文件",
    29: "路径太长，Restart Manager 注册失败",
    32: "文件正被独占，Restart Manager 读不了",
    1223: "操作被取消",
    234: "缓冲区不够",
}

# 会话计数：给「重复查询不漏句柄」当证据
_STATS = {"started": 0, "ended": 0, "endFailed": 0}


class PathRejected(Exception):
    """路径不合用。消息直接给用户看，所以要说人话。"""


class RestartManagerError(Exception):
    """Restart Manager 本身起不来（不是「没查到」）。"""


# --------------------------------------------------------------------------
# 结构体与 DLL
# --------------------------------------------------------------------------
class RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwProcessId", wintypes.DWORD),
        ("ProcessStartTime", wintypes.FILETIME),
    ]


class RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("Process", RM_UNIQUE_PROCESS),
        ("strAppName", wintypes.WCHAR * 256),          # CCH_RM_MAX_APP_NAME + 1
        ("strServiceShortName", wintypes.WCHAR * 64),  # CCH_RM_MAX_SVC_NAME + 1
        ("ApplicationType", ctypes.c_int),             # RM_APP_TYPE 是 enum，按 int 收
        ("AppStatus", wintypes.DWORD),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    ]


_DLL = None


def _dll():
    """懒加载 rstrtmgr.dll，并把 argtypes / restype 一次声明清楚。

    `LPCWSTR*` 数组要声明成 `POINTER(LPCWSTR)`，否则 64 位上指针会被截断；
    `rgApplications` / `rgsServiceNames` 传 None 时必须同时把对应的个数传 0。
    """
    global _DLL
    if _DLL is None:
        if not IS_WINDOWS:
            raise RestartManagerError("Restart Manager 只在 Windows 上有")
        dll = ctypes.WinDLL("rstrtmgr.dll")
        dll.RmStartSession.argtypes = [
            ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.LPWSTR,
        ]
        dll.RmStartSession.restype = wintypes.DWORD
        dll.RmRegisterResources.argtypes = [
            wintypes.DWORD, wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR),
            wintypes.UINT, ctypes.POINTER(RM_UNIQUE_PROCESS),
            wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR),
        ]
        dll.RmRegisterResources.restype = wintypes.DWORD
        dll.RmGetList.argtypes = [
            wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
            ctypes.POINTER(RM_PROCESS_INFO), ctypes.POINTER(wintypes.DWORD),
        ]
        dll.RmGetList.restype = wintypes.DWORD
        dll.RmEndSession.argtypes = [wintypes.DWORD]
        dll.RmEndSession.restype = wintypes.DWORD
        _DLL = dll
    return _DLL


def reason_of(rc: int) -> str:
    """把 Win32 返回码翻成人话。"""
    return RC_REASON.get(int(rc), f"返回码 {rc}")


def session_stats() -> dict:
    """开了几个会话、关了几个、关失败几个。"""
    return dict(_STATS)


@contextlib.contextmanager
def _session():
    """开一个 Restart Manager 会话，用完一定 `RmEndSession`。

    **句柄只有这一处能开、也只有这一处能关**——所以漏句柄只可能是这里写错，
    `tests/test_locker.py` 会重复查 100 次核对这个计数和进程句柄数。
    """
    dll = _dll()
    handle = wintypes.DWORD()
    key = ctypes.create_unicode_buffer(CCH_RM_SESSION_KEY + 1)
    rc = dll.RmStartSession(ctypes.byref(handle), 0, key)
    if rc != ERROR_SUCCESS:
        raise RestartManagerError(f"RmStartSession 失败（{rc}）：{reason_of(rc)}")
    _STATS["started"] += 1
    try:
        yield int(handle.value)
    finally:
        end_rc = dll.RmEndSession(int(handle.value))
        _STATS["ended"] += 1
        if end_rc != ERROR_SUCCESS:
            _STATS["endFailed"] += 1


def _register(handle: int, files: list[str]) -> int:
    """注册一批文件。只注册文件——目录 RM 不认（见模块开头的第 1 条）。"""
    array = (wintypes.LPCWSTR * len(files))(*files)
    return int(_dll().RmRegisterResources(handle, len(files), array, 0, None, 0, None))


def _row(info) -> dict:
    """把一条 RM_PROCESS_INFO 收成普通字典。"""
    stamp = info.Process.ProcessStartTime
    ticks = (int(stamp.dwHighDateTime) << 32) | int(stamp.dwLowDateTime)
    return {
        "pid": int(info.Process.dwProcessId),
        # FILETIME（100 纳秒，1601 起）转 Unix 时间戳
        "started": (ticks - 116444736000000000) / 10_000_000 if ticks else 0.0,
        "appName": str(info.strAppName),
        "serviceName": str(info.strServiceShortName),
        "type": int(info.ApplicationType),
        "restartable": bool(info.bRestartable),
        "session": int(info.TSSessionId),
    }


def _get_list(handle: int) -> tuple[int, list[dict]]:
    """`RmGetList` 的两段往返：先传 0 探大小，再按需分配。

    第一次几乎总是 234（ERROR_MORE_DATA）；两次调用之间有进程新占上文件时，
    第二次还会再要一个更大的缓冲区，所以这里转个圈，最多 3 次。
    """
    dll = _dll()
    needed = wintypes.UINT(0)
    got = wintypes.UINT(0)
    reasons = wintypes.DWORD(0)
    rc = int(dll.RmGetList(handle, ctypes.byref(needed), ctypes.byref(got),
                           None, ctypes.byref(reasons)))
    rows: list[dict] = []
    for _ in range(3):
        if rc != ERROR_MORE_DATA:
            break
        count = max(int(needed.value), 1)
        buffer = (RM_PROCESS_INFO * count)()
        got = wintypes.UINT(count)
        rc = int(dll.RmGetList(handle, ctypes.byref(needed), ctypes.byref(got),
                               buffer, ctypes.byref(reasons)))
        if rc == ERROR_SUCCESS:
            rows = [_row(buffer[i]) for i in range(int(got.value))]
            break
    return rc, rows


def _query_batch(files: list[str]) -> tuple[int, list[dict]]:
    """查一批文件。每批一个会话——批次之间不能共用会话，
    否则一个读不到的文件会把后面所有批次一起拖下水。"""
    with _session() as handle:
        rc = _register(handle, files)
        if rc != ERROR_SUCCESS:
            return rc, []
        return _get_list(handle)


def _scan(files: list[str], deadline: float) -> tuple[list[dict], dict]:
    """分批查完所有文件。返回（原始行, 统计）。

    失败的批次**二分拆开**再查：整批失败只说明「这批里至少有一个读不到」，
    拆到单个文件还失败就把那一个记进 `skippedFiles`，其余照查。
    """
    queue = [files[i:i + BATCH] for i in range(0, len(files), BATCH)]
    rows: list[dict] = []
    calls = 0
    skipped = 0
    last_error = ""

    while queue:
        if calls >= MAX_CALLS or time.time() >= deadline:
            break
        batch = queue.pop(0)
        rc, batch_rows = _query_batch(batch)
        calls += 1
        if rc == ERROR_SUCCESS:
            rows.extend(batch_rows)
            continue
        last_error = f"{reason_of(rc)}（{rc}）"
        if len(batch) > 1:
            middle = len(batch) // 2
            queue.insert(0, batch[middle:])
            queue.insert(0, batch[:middle])
        else:
            skipped += 1

    return rows, {
        "calls": calls,
        "skippedFiles": skipped,
        "partial": bool(queue),
        "lastError": last_error,
    }


# --------------------------------------------------------------------------
# 路径
# --------------------------------------------------------------------------
def check_path(raw: str) -> str:
    """把用户给的路径验一遍，返回规范化后的绝对路径。

    不合用就抛 `PathRejected`，消息直接给用户看——
    「路径不存在 / 网络路径 / 太长」都要明说，不能变成一个 500。
    """
    text = (raw or "").strip().strip('"')      # 从资源管理器复制过来常带引号
    if not text:
        raise PathRejected("先给一个文件或目录路径")

    # \\?\C:\... 是本地长路径写法，不是网络路径；\\?\UNC\ 和 \\server\share 才是
    if text[:8].upper() == "\\\\?\\UNC\\" or text.startswith("//"):
        raise PathRejected("网络路径不支持：Restart Manager 只能查本机上的文件")
    if text.startswith("\\\\?\\"):
        text = text[4:]
    if text.startswith("\\\\"):
        raise PathRejected("网络路径不支持：Restart Manager 只能查本机上的文件")

    if len(text) > MAX_PATH_CHARS:
        raise PathRejected(
            f"路径太长：{len(text)} 字符，上限 {MAX_PATH_CHARS}。"
            f"实测超过 {MAX_PATH_CHARS} 字符 Restart Manager 就注册不上了"
        )
    if not os.path.exists(text):
        raise PathRejected(f"路径不存在：{text}")
    return os.path.abspath(text)


def collect_targets(path: str) -> tuple[list[str], dict]:
    """把路径变成要注册的文件列表。目录自己走一遍（RM 不扫目录）。"""
    if not os.path.isdir(path):
        return [path], {"isDir": False, "truncated": False}

    files: list[str] = []
    truncated = False
    for root, _dirs, names in os.walk(path):
        for name in names:
            files.append(os.path.join(root, name))
            if len(files) >= MAX_FILES:
                truncated = True
                break
        if truncated:
            break
    return files, {"isDir": True, "truncated": truncated}


# --------------------------------------------------------------------------
# 归一
# --------------------------------------------------------------------------
def merge_rows(rows: list[dict]) -> list[dict]:
    """按 pid 合并：同一个进程会被报多行（实测 lsass 报 3 行、3 个服务名）。"""
    merged: dict[int, dict] = {}
    for row in rows:
        pid = int(row.get("pid") or 0)
        if not pid:
            continue
        item = merged.get(pid)
        if item is None:
            item = dict(row)
            item["serviceNames"] = [row["serviceName"]] if row.get("serviceName") else []
            merged[pid] = item
            continue
        service = row.get("serviceName") or ""
        if service and service not in item["serviceNames"]:
            item["serviceNames"].append(service)
        if not item.get("appName") and row.get("appName"):
            item["appName"] = row["appName"]
        if not item.get("started") and row.get("started"):
            item["started"] = row["started"]
        item["restartable"] = bool(item.get("restartable") or row.get("restartable"))

    for item in merged.values():
        item["serviceName"] = " / ".join(item.pop("serviceNames"))
    return list(merged.values())


def _enrich(items: list[dict]) -> None:
    """补上 RM 不给的东西：进程名兜底、内存、命令行、还活着吗、能不能结束。"""
    if not items:
        return
    names = {int(row["pid"]): str(row.get("name") or "") for row in collect()[0]}

    for item in items:
        pid = int(item["pid"])
        detail = details(pid)
        item["alive"] = alive(pid)
        item["memory"] = int(detail.get("memory") or 0)
        item["cmdline"] = str(detail.get("cmdline") or "")
        item["exe"] = str(detail.get("exe") or "")
        # 服务类进程的 strAppName 常是空串，得有兜底
        item["name"] = (item.get("appName") or names.get(pid)
                        or os.path.basename(item["exe"]) or "(未知)")
        item["typeLabel"] = APP_TYPES.get(item["type"], f"类型 {item['type']}")
        # **创建时间用 RM 给的那一份**（它就是核对身份的依据），
        # 不用 details() 里 psutil 的——两个来源实测一致，但身份核对只能认一个。
        item["canEnd"] = bool(item.get("started")) and item["alive"]
        if item["canEnd"]:
            item["endBlocked"] = ""
        elif not item["alive"]:
            item["endBlocked"] = "进程已经不在了"
        else:
            item["endBlocked"] = "读不到创建时间，没法确认身份，不能安全结束"


def sorted_for_display(items: list[dict]) -> list[dict]:
    """已经退出的排后面，其余按内存从大到小。"""
    return sorted(items, key=lambda r: (not r.get("alive"), -int(r.get("memory") or 0),
                                        int(r.get("pid") or 0)))


# --------------------------------------------------------------------------
# 对外
# --------------------------------------------------------------------------
def query(raw_path: str) -> dict:
    """查一次：这个路径被哪些进程占着。"""
    began = time.time()
    target = check_path(raw_path)
    files, meta = collect_targets(target)

    rows: list[dict] = []
    scan = {"calls": 0, "skippedFiles": 0, "partial": False, "lastError": ""}
    if files:
        rows, scan = _scan(files, began + TIME_BUDGET)

    holders = merge_rows(rows)
    _enrich(holders)
    holders = sorted_for_display(holders)

    notes: list[str] = []
    if meta["isDir"] and not files:
        notes.append("这个目录里没有文件可查")
    if meta["truncated"]:
        notes.append(f"目录里的文件超过 {MAX_FILES} 个，只查了前 {MAX_FILES} 个")
    if scan["skippedFiles"]:
        notes.append(f"有 {scan['skippedFiles']} 个文件读不到，跳过了"
                     f"（{scan['lastError']}）")
    if scan["partial"]:
        notes.append("读不到的文件太多，拆批查到上限就停了，结果可能不全")

    error = ""
    if not rows and scan["lastError"]:
        error = f"Restart Manager 查不出来：{scan['lastError']}"

    return {
        "path": target,
        "isDir": meta["isDir"],
        "filesScanned": len(files),
        "truncated": meta["truncated"],
        "skippedFiles": scan["skippedFiles"],
        "partial": scan["partial"],
        "calls": scan["calls"],
        "notes": notes,
        "error": error,
        "duration": round(time.time() - began, 3),
        "queriedAt": time.time(),
        "holders": holders,
        "counts": {
            "holders": len(holders),
            "canEnd": sum(1 for item in holders if item.get("canEnd")),
        },
    }
