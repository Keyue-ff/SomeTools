r"""Restart Manager 封装：给一个文件或目录，找出是哪些进程占着它。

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
   带 `\\?\` 前缀也一样（实测 331 字符的带前缀路径同样返回 29）。
   所以输入路径的长度上限就是 259，超了直接说明原因，别让用户等一个 500。
   **超长的路径留在批里会拖垮整批**：实测 200 个正常文件 + 1 个 260 字符的路径，
   整批返回 29、0 行。走路的时候就把超长的剔掉。

3. **失败出在 `RmGetList`，不是注册；而且一批里有一个坏文件整批都完。**
   实测：`advapi32.dll`（正被当成映像加载）注册返回 **0**，`RmGetList` 返回 **6**；
   它的**副本**（没人加载）两个都返回 0。
   也就是说只要这一批里有一个「已经被某个进程当成映像加载」的文件，
   整个 `RmGetList` 就返回 6、0 行——同一批里的其它文件一个都查不出来。
   所以隔离只能靠拆批：拆开，一个一个试出那个坏文件，
   拆到单个文件还失败就把它记成「读不了」跳过。
   守卫要有退路：一个坏文件不该让整批都查不出来。

4. **`RmGetList` 的固定开销约 4 毫秒，每个文件约 0.046 毫秒。**
   实测 4000 个文件（取 3 次最小值）：
   batch=100 → 12.3 ms（0.123 ms 每文件）；250 → 18.3 ms（0.073）；
   500 → 30.9 ms（0.062）；1000 → 50.2 ms（0.050）；2000 → 97.4 ms（0.049）。
   批越大越省那点固定开销。**但代价很不均匀**：实测 F:\\Project 里
   第 25 批只要 164 毫秒，第 50 批却要 8910 毫秒——同一目录不同子目录差 50 倍。

5. **多个会话可以并发查，而且很值。** 实测（F:\\Project 的 8000 个文件，8 批 x 1000）：
   workers=1 → 0.49 s（16243 文件/秒）；2 → 0.28 s；4 → 0.20 s；
   8 → 0.14 s（**56527 文件/秒，3.5 倍**）。并发查出来的结果和串行一致。
   并发最值的地方不是「快的目录」，而是**慢的目录**——
   把「一个批卡 9 秒」摊平，靠的就是并发。

6. **同一个 pid 会被报多行。** 实测 `lsass.exe` 报 3 行、3 个不同的服务名，
   ApplicationType 都是 1000（RmCritical）。所以要按 pid 合并，服务名拼起来。

7. **`RM_UNIQUE_PROCESS.ProcessStartTime` 就是进程的创建时间**，
   和 `_syskit.started_of()` 读出来的**完全一致**（实测差 0.000 毫秒）。
   所以把它交给 `_syskit.end_one(pid, started)`，「动手前核对创建时间、
   PID 被复用就跳过」这条规矩是白捡的，不用自己再写一遍。

8. **结构体对齐。** `FILETIME` 是两个 DWORD，对齐是 4 而不是 8，
   所以 `RM_UNIQUE_PROCESS` 是 12 字节、`RM_PROCESS_INFO` 是 668 字节，
   和 C 头文件一致（`tests/test_locker.py` 里量过）。

## 「查得全」比「查得快」重要

用户查一个目录，问的是「**有没有人占着它**」。只查前 N 个文件再回一句
「没查到占用」是**假结论**——占用者可能就在第 N+1 个文件上。
所以这里的规矩是：**没查全就必须说没查全**，
把「查了多少 / 跳过了多少 / 为什么停」一并返回给界面。
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import ctypes
import os
import threading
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

# 每批注册多少个文件。实测（4000 个文件，取 3 次最小值）：
#   batch= 100  12.3 ms / 0.123 ms每文件
#   batch= 250  18.3 ms / 0.073
#   batch= 500  30.9 ms / 0.062
#   batch=1000  50.2 ms / 0.050
#   batch=2000  97.4 ms / 0.049
# 固定开销约 4 毫秒（一个会话），每个文件约 0.046 毫秒。
# 批越大越省那点固定开销，但代价很不均匀：实测 F:\\Project 里
# 第 25 批只要 164 毫秒，第 50 批却要 8910 毫秒——同一目录不同子目录差 50 倍。
# 所以批要小一点：一批卡 9 秒的话，截止时间会被它一个人吃掉。
# 500 是两头兼顾的点。
BATCH = 500

# 同时查几批。并发度要看目录的「难度」，两头的数据不一样：
#
#   快的目录（F:\Project 前 8000 个文件，8 批 x 1000）
#     workers=1  0.49 s  16243 文件/秒
#     workers=2  0.28 s  29050 文件/秒
#     workers=4  0.20 s  40488 文件/秒
#     workers=8  0.14 s  56527 文件/秒（这里就打满了，瓶颈是 rmSvc 本身）
#
#   整棵 F:\Project（157346 个文件 / 315 批）——代价很不均匀的目录。
#   交错跑两轮、每档取最小值（这台机器负载波动很大，单次测量能差一倍）：
#     workers= 8  74.79 s   2104 文件/秒
#     workers=12  88.51 s   1778 文件/秒
#     workers=16  46.47 s   3386 文件/秒   <- 最快，且两轮分别 46.47 / 47.32 s，很稳
#     workers=24  66.27 s   2374 文件/秒
#
# 选 16：快的目录 8 个就够，慢的目录 16 个才吃得饱，而慢的目录才是大目录的常态
# （同一目录里第 25 批只要 164 毫秒、第 50 批却要 8910 毫秒，差 50 倍）。
# 24 个反而变慢（会话太多，rmSvc 抢锁抢得自己都慢了），所以 16 是实测出来的拐点。
# 16 路并发不算超订：实测本进程 CPU 只占墙钟时间的 11~15%（一个核都不到），
# 大部分时间是在等 rmSvc，不是在烧 CPU。
WORKERS = 16

# 拆批切成几份。同一层的几份是并发查的：
# 二分的话一层只有 2 块，8 个线程用不满。
SPLIT_PARTS = 4

# 一次查询默认查多少个文件 / 花多久。界面上可以改（见 `query` 的参数）。
# 默认值按「常见机器上能接受」定：F:\Project 有 15.6 万个文件，
# 实测本机 4 线程查完约 10 秒，所以默认给足，别一上来就截断。
MAX_FILES = 200_000
TIME_BUDGET = 60.0

# 界面上给用户选的几档。**由服务端给，前端不写死一份**。
# `maxFiles` 里 0 表示「不限文件数，只看时间」。
FILE_PRESETS = [20_000, 100_000, MAX_FILES, 500_000, 0]
TIME_PRESETS = [10.0, 30.0, TIME_BUDGET, 300.0]

# 硬上限：别人传一个离谱的值进来，也不许把机器拖死。
MAX_FILES_CEILING = 5_000_000
TIME_BUDGET_CEILING = 900.0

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
    6: "这一批里有某个文件已经被当成映像加载了，Restart Manager 读不了",
    29: "路径太长，Restart Manager 注册失败",
    32: "文件正被独占，Restart Manager 读不了",
    1223: "操作被取消",
    234: "缓冲区不够",
}

# 会话计数：给「重复查询不漏句柄」当证据
_STATS = {"started": 0, "ended": 0, "endFailed": 0}
_STATS_LOCK = threading.Lock()

# 会话序号：每个 Restart Manager 会话配一个独一无二的键。
# 文档要求会话键逐个不同——全都用空串虽然实测不出差别，
# 但那是「碰巧没事」，不是「本来就该这样」。
_SESSION_SEQ = 0
_SESSION_SEQ_LOCK = threading.Lock()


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
_DLL_LOCK = threading.Lock()


def _dll():
    """懒加载 rstrtmgr.dll，并把 argtypes / restype 一次声明清楚。

    `LPCWSTR*` 数组要声明成 `POINTER(LPCWSTR)`，否则 64 位上指针会被截断；
    `rgApplications` / `rgsServiceNames` 传 None 时必须同时把对应的个数传 0。

    加载加锁：查询是并发的，两个线程同时进来各加载一次不算错，
    但没必要，而且 `_DLL` 的赋值不是原子的。
    """
    global _DLL
    if _DLL is None:
        with _DLL_LOCK:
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
    with _STATS_LOCK:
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
    with _SESSION_SEQ_LOCK:
        global _SESSION_SEQ
        _SESSION_SEQ += 1
        key.value = f"FU{os.getpid()}-{_SESSION_SEQ}"
    rc = dll.RmStartSession(ctypes.byref(handle), 0, key)
    if rc != ERROR_SUCCESS:
        raise RestartManagerError(f"RmStartSession 失败（{rc}）：{reason_of(rc)}")
    with _STATS_LOCK:
        _STATS["started"] += 1
    try:
        yield int(handle.value)
    finally:
        end_rc = dll.RmEndSession(int(handle.value))
        with _STATS_LOCK:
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


# --------------------------------------------------------------------------
# 并发扫描
# --------------------------------------------------------------------------
class _Counters:
    """几个线程一起写的计数。加锁的代价可以忽略（每批才碰几次）。"""

    def __init__(self):
        self._lock = threading.Lock()
        self.calls = 0             # 开过多少个 RM 会话
        self.filesScanned = 0      # 真正注册进 RM 的文件数
        self.skippedFiles = 0      # RM 读不到、拆出来跳过的
        self.skippedUnusable = 0   # 走路时就剔掉的（RM 根本处理不了）
        self.lastError = ""

    def add(self, name: str, n: int = 1) -> None:
        with self._lock:
            setattr(self, name, getattr(self, name) + n)

    def fail(self, text: str) -> None:
        with self._lock:
            if text and not self.lastError:
                self.lastError = text


def _split(batch: list[str], parts: int) -> list[list[str]]:
    """把一批切成 `parts` 份。

    **切几份而不是二分**，是为了让同一层的几份**并发**查：
    二分的话一层只有 2 块，4 个线程用不满；切成 4 块，一层就占满了。
    份数一样多，总调用次数也一样（隔离 k 个坏文件至少要 k×log(S/k) 次试探），
    但墙钟时间能差 4 倍。
    """
    parts = max(1, min(parts, len(batch)))
    size = (len(batch) + parts - 1) // parts
    return [batch[i:i + size] for i in range(0, len(batch), size)]


def _walk_batches(root: str, deadline: float, max_files: int, walk: dict):
    """走目录，一批一批地吐文件路径。

    走到上限或超时就停，并且记下「没查全」——
    用户必须知道结果只是一部分，不能当成「没人占用」。

    **超长路径在这里就剔掉**：RM 注册不了 260 字符以上的路径（返回 29），
    而一个这样的文件会把**整批**打成失败，再触发一轮拆批。
    它本来也查不出任何占用，剔掉不丢信息。
    """
    batch: list[str] = []
    stop = False
    for dirpath, _dirs, names in os.walk(root):
        if stop:
            break
        for name in names:
            if walk["filesFound"] >= max_files:
                walk["truncated"] = True
                stop = True
                break
            if time.time() >= deadline:
                walk["timedOut"] = True
                walk["truncated"] = True
                stop = True
                break
            full = os.path.join(dirpath, name)
            walk["filesFound"] += 1
            if len(full) > MAX_PATH_CHARS:
                walk["skippedUnusable"] += 1
                continue
            batch.append(full)
            if len(batch) >= BATCH:
                yield batch
                batch = []
    # 最后不满一批的也要交出去——早退的时候最容易把它漏掉，
    # 漏了就变成「查了 0 个文件」。
    if batch:
        yield batch


def _scan(batches, deadline: float, counters: _Counters, walk: dict) -> list[dict]:
    r"""把批并发地交给 Restart Manager；整批失败就拆开重查。

    ## 失败是怎么发生的

    实测 `RmRegisterResources` 对所有文件都返回 0（注册从来不失败），
    **失败发生在 `RmGetList`**：只要这一批里有**一个**文件是「已经被某个
    进程当成映像加载」的（实测 `advapi32.dll`、`kernel32.dll` 都是 rc=6），
    整个 `RmGetList` 就返回 6、0 行——同一批里的其它文件一个都查不出来。

    所以隔离的办法只有一个：把批拆开，一个一个试出那个坏文件。

    ## 拆批为什么是并发做的

    坏文件越多的目录，拆批越贵（隔离 k 个坏文件至少要 k×log(S/k) 次试探，
    每次试探是一次 `RmGetList`，固定开销几毫秒到二十几毫秒，看目录而定）。
    所以同一层切出来的几块是**并发**查的，墙钟时间能差几倍。

    同时在飞的批不超过 `WORKERS * 2`——目录特别大时（实测 F:\Project 有
    15.6 万个文件）不能把几十万条路径全攥在内存里。

    `walk` 是「走目录」那部分的账本：这里提前收工时必须往里写「没查全」，
    不写的话会给出「查完了」这种假结论。
    """
    rows: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=WORKERS, thread_name_prefix="rm") as pool:
        pending: list = []      # [(批, future)] —— 在飞的
        todo: list = []         # 失败后拆出来、要重查的批
        source = iter(batches)     # 目录走出来的批（生成器或列表）
        source_done = False

        while True:
            # 先把在飞的填满：拆出来的优先，新批其次。
            while len(pending) < WORKERS * 2:
                from_source = False
                if todo:
                    batch = todo.pop(0)
                elif not source_done:
                    try:
                        batch = next(source)
                    except StopIteration:
                        source_done = True
                        break
                    from_source = True
                else:
                    break
                if time.time() >= deadline:
                    # 目录还没走完就停了——**必须**记成「没查全」。
                    # 不记的话会给出「查完了」这种假结论。
                    walk["truncated"] = True
                    walk["timedOut"] = True
                    source_done = True
                    break
                if from_source:
                    # 只算真正送出去查过的：上面那个 deadline 分支里
                    # 拿到的批并没有提交，不能算成「查过了」。
                    counters.add("filesScanned", len(batch))
                counters.add("calls")

                pending.append((batch, pool.submit(_query_batch, batch)))

            if not pending:
                break

            batch, future = pending.pop(0)
            rc, batch_rows = future.result()
            if rc == ERROR_SUCCESS:
                rows.extend(batch_rows)
                continue

            counters.fail(f"{reason_of(rc)}（{rc}）")
            if len(batch) == 1:
                # 拆到单个文件还是失败——它就是 RM 处理不了的那个，记下来跳过。
                # 守卫要有退路：一个坏文件不该让整批都查不出来。
                counters.add("skippedFiles")
                continue
            todo.extend(_split(batch, SPLIT_PARTS))

    return rows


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


def clamp_limits(max_files, time_budget) -> dict:
    """把用户给的预算夹到能接受的范围内。"""
    try:
        n = int(max_files)
    except (TypeError, ValueError):
        n = MAX_FILES
    if n <= 0:
        n = MAX_FILES_CEILING          # 界面上「不限」就是 0
    n = max(1, min(n, MAX_FILES_CEILING))
    try:
        t = float(time_budget)
    except (TypeError, ValueError):
        t = TIME_BUDGET
    t = max(1.0, min(t, TIME_BUDGET_CEILING))
    return {"maxFiles": n, "timeBudget": t}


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
def query(raw_path: str, max_files: int = MAX_FILES,
          time_budget: float = TIME_BUDGET) -> dict:
    """查一次：这个路径被哪些进程占着。

    `max_files` / `time_budget` 是这次查询的预算。超出预算就停，
    并且**明说没查全**——不能给一个看着像「没有进程占用」的假结论。
    """
    began = time.time()
    target = check_path(raw_path)
    limits = clamp_limits(max_files, time_budget)
    deadline = began + limits["timeBudget"]

    counters = _Counters()
    walk = {"filesFound": 0, "skippedUnusable": 0, "truncated": False, "timedOut": False}

    if os.path.isdir(target):
        rows = _scan(_walk_batches(target, deadline, limits["maxFiles"], walk),
                     deadline, counters, walk)
    else:
        rows = _scan([[target]], deadline, counters, walk)
        walk["filesFound"] = 1

    holders = merge_rows(rows)
    _enrich(holders)
    holders = sorted_for_display(holders)

    skipped = counters.skippedFiles + walk["skippedUnusable"]
    complete = not walk["truncated"] and skipped == 0
    is_dir = os.path.isdir(target)

    notes: list[str] = []
    if walk["truncated"]:
        if walk["timedOut"]:
            notes.append(f"到达 {limits['timeBudget']:g} 秒的时间上限就停了，"
                         f"只查了 {counters.filesScanned} 个文件，"
                         f"目录还没走完——结果可能不全")
        else:
            notes.append(f"目录里的文件超过 {limits['maxFiles']} 个，只查了前 "
                         f"{counters.filesScanned} 个")
    if walk["skippedUnusable"]:
        notes.append(f"有 {walk['skippedUnusable']} 个文件路径超过 {MAX_PATH_CHARS} 字符，"
                     f"Restart Manager 注册不了，没查")
    if counters.skippedFiles:
        notes.append(f"有 {counters.skippedFiles} 个文件 Restart Manager 读不了，跳过了"
                     f"（{counters.lastError}）")

    error = ""
    if not rows and counters.lastError and not is_dir:
        error = f"Restart Manager 查不出来：{counters.lastError}"

    holders_count = len(holders)
    if error:
        verdict = {"state": "failed", "text": f"这个路径没法查：{error}"}
    elif complete:
        说法 = "查完了" if holders_count else "查完了，没有任何进程占用它们"
        verdict = {"state": "complete",
                   "text": f"{说法}：{counters.filesScanned} 个文件"
                           + (f"，{holders_count} 个进程占着它们" if holders_count else "")}
    else:
        # 目录没走完的时候**不能说「目录里共 N 个」**——那个 N 只是走到的部分，
        # 目录里到底有多少个文件并不知道。
        if walk["truncated"] and walk["timedOut"]:
            范围 = f"，目录还没走完（已经看到 {walk['filesFound']} 个文件）"
        elif walk["truncated"]:
            范围 = f"，目录里的文件超过 {limits['maxFiles']} 个，只查了前 {counters.filesScanned} 个"
        else:
            范围 = f"（目录里共 {walk['filesFound']} 个文件）" if is_dir else ""
        verdict = {"state": "partial",
                   "text": f"只查到一部分：查了 {counters.filesScanned} 个文件{范围}"
                           + (f"，{skipped} 个文件读不了" if skipped else "")
                           + "——不能当成「没人占用」"}

    return {
        "path": target,
        "isDir": is_dir,
        "filesScanned": counters.filesScanned,
        "filesFound": walk["filesFound"],
        "skippedFiles": skipped,
        "truncated": walk["truncated"],
        "complete": complete,
        "partial": not complete,
        "calls": counters.calls,
        "notes": notes,
        "error": error,
        "verdict": verdict,
        "duration": round(time.time() - began, 3),
        "queriedAt": time.time(),
        "holders": holders,
        "limits": limits,
        "counts": {
            "holders": len(holders),
            "canEnd": sum(1 for item in holders if item.get("canEnd")),
        },
    }
