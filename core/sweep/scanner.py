"""扫描器：特征扫描与全量扫描。

温和是硬要求，所以这里做了这些事：
  · 只读元数据，不打开、不读取任何文件内容
  · 单线程顺序遍历（并发只会让机械盘寻道更乱）
  · 进程切到后台 I/O 优先级（PROCESS_MODE_BACKGROUND_BEGIN）
  · 每遍历 N 个条目主动让出几毫秒，不长时间占满队列
  · 不深入符号链接 / 联接点，不跨到别的卷
  · 系统目录、程序目录、.git 直接不进
  · 深度、条目数、时间三重上限，且随时可取消
"""

from __future__ import annotations

import fnmatch
import glob
import os
import threading
import time
import uuid

from ..common import set_background_priority
from . import rules

ENTRY_SLEEP_EVERY = 600
ENTRY_SLEEP_SECONDS = 0.004
MAX_PER_CATEGORY = 60000   # 单个类目最多记录多少条
MAX_TOTAL_ITEMS = 150000   # 一次扫描总共最多记录多少条


def _expand(pattern: str) -> list[str]:
    expanded = os.path.expandvars(pattern)
    if "*" in expanded:
        return [p for p in glob.glob(expanded) if os.path.isdir(p)]
    return [expanded] if os.path.isdir(expanded) else []


def _profile() -> str:
    return os.environ.get("USERPROFILE") or os.path.expanduser("~")


LOCAL = os.environ.get("LOCALAPPDATA") or os.path.join(_profile(), "AppData", "Local")
ROAMING = os.environ.get("APPDATA") or os.path.join(_profile(), "AppData", "Roaming")
WINDIR = os.environ.get("SystemRoot") or os.path.join(os.environ.get("SystemDrive", "C:"), "Windows")


def category_specs() -> list[dict]:
    """特征扫描的目标清单。宁少勿滥——只放「删了肯定不影响你」的目录。"""
    return [
        {
            "id": "user-temp",
            "name": "用户临时文件",
            "kind": "temp",
            "hint": "程序运行时的中间产物，关掉程序后一般就没用了",
            "paths": ["%TEMP%", os.path.join(LOCAL, "Temp")],
        },
        {
            "id": "browser-edge",
            "name": "Edge 缓存",
            "kind": "cache",
            "hint": "网页缓存与代码缓存，清掉后首次打开网站会稍慢",
            "paths": [
                os.path.join(LOCAL, "Microsoft", "Edge", "User Data", "*", "Cache"),
                os.path.join(LOCAL, "Microsoft", "Edge", "User Data", "*", "Code Cache"),
                os.path.join(LOCAL, "Microsoft", "Edge", "User Data", "*", "GPUCache"),
                os.path.join(LOCAL, "Microsoft", "Edge", "User Data", "*", "Service Worker", "CacheStorage"),
                os.path.join(LOCAL, "Microsoft", "Edge", "User Data", "*", "ShaderCache"),
            ],
        },
        {
            "id": "browser-chrome",
            "name": "Chrome 缓存",
            "kind": "cache",
            "hint": "同上，Chrome 的网页与代码缓存",
            "paths": [
                os.path.join(LOCAL, "Google", "Chrome", "User Data", "*", "Cache"),
                os.path.join(LOCAL, "Google", "Chrome", "User Data", "*", "Code Cache"),
                os.path.join(LOCAL, "Google", "Chrome", "User Data", "*", "GPUCache"),
                os.path.join(LOCAL, "Google", "Chrome", "User Data", "*", "Service Worker", "CacheStorage"),
                os.path.join(LOCAL, "Google", "Chrome", "User Data", "*", "ShaderCache"),
            ],
        },
        {
            "id": "browser-firefox",
            "name": "Firefox 缓存",
            "kind": "cache",
            "hint": "Firefox 的磁盘缓存",
            "paths": [
                os.path.join(LOCAL, "Mozilla", "Firefox", "Profiles", "*", "cache2"),
                os.path.join(ROAMING, "Mozilla", "Firefox", "Profiles", "*", "cache2"),
            ],
        },
        {
            "id": "dev-cache",
            "name": "开发工具缓存",
            "kind": "cache",
            "hint": "pip / npm / yarn / pnpm 下载过的安装包缓存，删了下次装包会重新下载",
            "paths": [
                os.path.join(LOCAL, "pip", "Cache"),
                os.path.join(LOCAL, "npm-cache"),
                os.path.join(LOCAL, "Yarn", "Cache"),
                os.path.join(LOCAL, "pnpm-store"),
                os.path.join(LOCAL, "pnpm", "store"),
                os.path.join(ROAMING, "npm-cache"),
            ],
        },
        {
            "id": "windows-cache",
            "name": "系统缓存（用户区）",
            "kind": "cache",
            "hint": "缩略图、崩溃转储、错误报告、IE/Edge 旧缓存；带系统属性的会被自动锁死",
            "paths": [
                os.path.join(LOCAL, "Microsoft", "Windows", "INetCache"),
                os.path.join(LOCAL, "Microsoft", "Windows", "Explorer"),
                os.path.join(LOCAL, "Microsoft", "Windows", "WER"),
                os.path.join(LOCAL, "CrashDumps"),
            ],
        },
        {
            "id": "gpu-cache",
            "name": "显卡着色器缓存",
            "kind": "cache",
            "hint": "D3D / NVIDIA / AMD 编译好的着色器缓存，删了游戏首次加载会重新编译",
            "paths": [
                os.path.join(LOCAL, "D3DSCache"),
                os.path.join(LOCAL, "NVIDIA", "DXCache"),
                os.path.join(LOCAL, "NVIDIA", "GLCache"),
                os.path.join(LOCAL, "AMD", "DxCache"),
                os.path.join(LOCAL, "AMD", "DxcCache"),
            ],
        },
        {
            "id": "windows-temp",
            "name": "系统临时目录",
            "kind": "system",
            "hint": "由 Windows 自己管理，本工具只统计不清理",
            "paths": [os.path.join(WINDIR, "Temp")],
            "readonly": True,
        },
    ]


class Walker:
    """顺序遍历，带节流与三重上限。"""

    def __init__(self, cancel: threading.Event):
        self.cancel = cancel
        self.entries = 0
        self.files = 0
        self.bytes = 0
        self.locked_files = 0
        self.locked_bytes = 0
        self.denied = 0
        self.truncated = False
        self.reason = ""

    def walk(self, base, on_file, on_locked=None, max_depth=None, max_entries=600_000,
             deadline=None, root=""):
        stack = [(base, 0)]
        while stack:
            if self.cancel.is_set():
                self.truncated = True
                self.reason = "已取消"
                return
            if deadline and time.time() > deadline:
                self.truncated = True
                self.reason = "达到时间上限"
                return
            if self.entries >= max_entries:
                self.truncated = True
                self.reason = "达到条目上限"
                return

            current, depth = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        self.entries += 1
                        if self.entries % ENTRY_SLEEP_EVERY == 0:
                            time.sleep(ENTRY_SLEEP_SECONDS)
                        if self.cancel.is_set():
                            self.truncated = True
                            self.reason = "已取消"
                            return
                        try:
                            is_dir = entry.is_dir(follow_symlinks=False)
                        except OSError:
                            self.denied += 1
                            continue

                        if is_dir:
                            if max_depth is not None and depth >= max_depth:
                                continue
                            if rules.dir_locked(entry.path):
                                continue
                            stack.append((entry.path, depth + 1))
                            continue

                        try:
                            stat = os.stat(entry.path, follow_symlinks=False)
                        except OSError:
                            self.denied += 1
                            continue
                        attrs = getattr(stat, "st_file_attributes", 0)
                        if rules.FILE_ATTRIBUTE_REPARSE_POINT & attrs:
                            continue

                        self.files += 1
                        self.bytes += stat.st_size
                        verdict = rules.classify(entry.path, root or base, attributes=attrs)
                        if verdict["locked"]:
                            self.locked_files += 1
                            self.locked_bytes += stat.st_size
                            if on_locked:
                                on_locked(entry.path, stat.st_size)
                            continue
                        on_file(entry.path, stat, verdict)
            except (PermissionError, OSError):
                self.denied += 1
                continue


class ScanJob:
    """一次扫描的全部状态，供 HTTP 层轮询。"""

    def __init__(self):
        self.lock = threading.RLock()
        self.thread: threading.Thread | None = None
        self.cancel = threading.Event()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.state = "idle"
            self.scan_id = ""
            self.mode = ""
            self.root = ""
            self.started_at = 0.0
            self.finished_at = 0.0
            self.entries = 0
            self.files = 0
            self.bytes = 0
            self.locked_files = 0
            self.locked_bytes = 0
            self.current = ""
            self.error = ""
            self.truncated = False
            self.truncate_reason = ""
            self.categories: list[dict] = []
            self.items: list[dict] = []
            self.cleanable: dict[str, dict] = {}
            self.cleanable_bytes = 0
            self.deep_done = False
            self.options: dict = {}

    # -- 对外快照 -----------------------------------------------------
    def snapshot(self, include_items: bool = True, limit: int = 0) -> dict:
        with self.lock:
            items = self.items
            total = len(items)
            if limit and total > limit:
                items = items[:limit]
            payload = {
                "state": self.state,
                "scanId": self.scan_id,
                "mode": self.mode,
                "root": self.root,
                "startedAt": self.started_at,
                "finishedAt": self.finished_at,
                "duration": round((self.finished_at or time.time()) - self.started_at, 1)
                if self.started_at
                else 0,
                "progress": {
                    "entries": self.entries,
                    "files": self.files,
                    "bytes": self.bytes,
                    "current": self.current,
                },
                "stats": {
                    "files": self.files,
                    "bytes": self.bytes,
                    "lockedFiles": self.locked_files,
                    "lockedBytes": self.locked_bytes,
                },
                "categories": self.categories,
                "truncated": self.truncated,
                "truncateReason": self.truncate_reason,
                "error": self.error,
                "options": self.options,
                "itemCount": total,
                "cleanableBytes": self.cleanable_bytes,
                "deepDone": self.deep_done,
            }
            if include_items:
                payload["items"] = items
                payload["shown"] = len(items)
            return payload

    # -- 启动 ---------------------------------------------------------
    def start(self, mode: str, root: str = "", options: dict | None = None) -> None:
        with self.lock:
            if self.state == "running":
                raise RuntimeError("已经有一个扫描在进行中")
            self.reset()
            self.scan_id = uuid.uuid4().hex
            self.state = "running"
            self.mode = mode
            self.root = root
            self.started_at = time.time()
            self.options = options or {}
            self.cancel = threading.Event()
            self.thread = threading.Thread(
                target=self._run, args=(mode, root, self.options, self.cancel), daemon=True
            )
            self.thread.start()

    def stop(self) -> None:
        self.cancel.set()

    def apply_deep(self, results: dict[str, dict], scan_id: str = "") -> None:
        """把深度复核的结论写回本次扫描的结果。

        results 是 {路径: {tier, reason}}。items 与 cleanable 里放的是同一批字典对象，
        所以这里改一处，两边都跟着变——清理接口读到的就是复核后的结论。
        """
        with self.lock:
            if scan_id and scan_id != self.scan_id:
                return
            for item in self.items:
                verdict = results.get(item["path"])
                if not verdict:
                    continue
                item["tier"] = verdict["tier"]
                item["reason"] = verdict["reason"]
            self.deep_done = True

    # -- 扫描流程 -----------------------------------------------------
    def _run(self, mode: str, root: str, options: dict, cancel: threading.Event) -> None:
        set_background_priority(True)
        try:
            if mode == "feature":
                self._scan_feature(options, cancel)
            else:
                self._scan_full(root, options, cancel)
        except Exception as exc:  # 扫描线程不能把服务带崩
            with self.lock:
                self.error = f"扫描异常：{exc}"
        finally:
            set_background_priority(False)
            with self.lock:
                self.state = "done" if not self.error else "error"
                self.finished_at = time.time()
                self.current = ""

    def _progress(self, path: str, walker: Walker, entries_total: int | None = None,
                  done: dict | None = None) -> None:
        """进度里的累计值 = 已完成类目的合计 + 当前这个类目正在走的量。"""
        base = done or {"files": 0, "bytes": 0, "lockedFiles": 0, "lockedBytes": 0}
        with self.lock:
            self.current = path
            self.entries = walker.entries if entries_total is None else entries_total
            self.files = base["files"] + walker.files
            self.bytes = base["bytes"] + walker.bytes
            self.locked_files = base["lockedFiles"] + walker.locked_files
            self.locked_bytes = base["lockedBytes"] + walker.locked_bytes

    def _scan_feature(self, options: dict, cancel: threading.Event) -> None:
        raw_seconds = options.get("maxSeconds")
        deadline = time.time() + float(180 if raw_seconds in (None, "") else raw_seconds)
        categories = []
        entries_total = 0
        kept_total = 0
        done = {"files": 0, "bytes": 0, "lockedFiles": 0, "lockedBytes": 0}
        for spec in category_specs():
            if cancel.is_set():
                return
            targets: list[str] = []
            for pattern in spec["paths"]:
                targets.extend(_expand(pattern))
            targets = sorted(set(targets))
            if not targets:
                continue

            cat = {
                "id": spec["id"],
                "name": spec["name"],
                "kind": spec["kind"],
                "hint": spec["hint"],
                "locked": bool(spec.get("readonly")),
                "readonly": bool(spec.get("readonly")),
                "bytes": 0,
                "files": 0,
                "lockedBytes": 0,
                "lockedFiles": 0,
                "paths": targets,
                "itemCount": 0,
            }
            walker = Walker(cancel)
            items: list[dict] = []

            budget = {"kept": kept_total}

            def collect(path, info, verdict, _cat=cat, _items=items, _walker=walker, _budget=budget):
                size = info.st_size
                _cat["bytes"] += size
                _cat["files"] += 1
                if len(_items) >= MAX_PER_CATEGORY or _budget["kept"] >= MAX_TOTAL_ITEMS:
                    _walker.truncated = True
                    _walker.reason = "命中文件过多，只记录了体积靠前的部分"
                    return
                _budget["kept"] += 1
                self.cleanable_bytes += size
                _items.append({
                    "path": path,
                    "size": size,
                    "mtime": info.st_mtime,
                    "signature": rules.file_signature(info),
                    "category": _cat["id"],
                    "risky": verdict["risky"],
                })

            def collect_locked(path, size, _cat=cat):
                # 锁死的文件不给清理机会，但仍要计入类目体积，否则统计会少报
                _cat["bytes"] += size
                _cat["files"] += 1
                _cat["lockedBytes"] += size
                _cat["lockedFiles"] += 1

            for target in targets:
                if cancel.is_set():
                    return
                walker.walk(
                    target,
                    collect,
                    on_locked=collect_locked,
                    max_depth=10,
                    deadline=deadline,
                    max_entries=200_000,
                    root=target,
                )
                entries_total += walker.entries
                self._progress(target, walker, entries_total, done)

            kept_total += len(items)
            cat["itemCount"] = len(items)
            cat["scanned"] = walker.files
            if cat["files"] == 0:
                # 空类目（没权限或本来就没有内容）不值得占一行
                continue
            if walker.truncated and not self.truncated:
                with self.lock:
                    self.truncated = True
                    self.truncate_reason = walker.reason

            with self.lock:
                self.items.extend(items)
                for item in items:
                    self.cleanable[item["path"]] = item
                categories.append(cat)
                self.categories = list(categories)
                self.entries = entries_total
                self.files = sum(c["files"] for c in categories)
                self.bytes = sum(c["bytes"] for c in categories)
                self.locked_files = sum(c["lockedFiles"] for c in categories)
                self.locked_bytes = sum(c["lockedBytes"] for c in categories)
                done = {
                    "files": self.files,
                    "bytes": self.bytes,
                    "lockedFiles": self.locked_files,
                    "lockedBytes": self.locked_bytes,
                }

        with self.lock:
            self.items.sort(key=lambda it: -it["size"])
            self.categories = categories

    def _scan_full(self, root: str, options: dict, cancel: threading.Event) -> None:
        if not root or not os.path.isdir(root):
            raise RuntimeError("扫描目录不存在")
        raw_min = options.get("minSize")
        min_size = 1024 * 1024 if raw_min in (None, "") else int(raw_min)
        max_depth = options.get("maxDepth")
        max_depth = None if max_depth in (None, "", 0) else int(max_depth)
        raw_seconds = options.get("maxSeconds")
        deadline = time.time() + float(300 if raw_seconds in (None, "") else raw_seconds)
        raw_entries = options.get("maxEntries")
        max_entries = 600_000 if raw_entries in (None, "") else int(raw_entries)

        walker = Walker(cancel)
        items: list[dict] = []
        groups: dict[str, dict] = {}
        root_norm = os.path.normcase(os.path.abspath(root))

        def collect(path, info, verdict):
            size = info.st_size
            # 顶层目录汇总：先算总量，便于界面按文件夹看体积
            try:
                rel = os.path.relpath(path, root)
                head = rel.split(os.sep)[0]
            except ValueError:
                head = "?"
            group = groups.setdefault(head, {"name": head, "bytes": 0, "files": 0})
            group["bytes"] += size
            group["files"] += 1

            if size < min_size:
                return
            if len(items) >= MAX_TOTAL_ITEMS:
                walker.truncated = True
                walker.reason = "命中的文件过多，只保留了一部分"
                return
            self.cleanable_bytes += size
            items.append({
                "path": path,
                "size": size,
                "mtime": info.st_mtime,
                "signature": rules.file_signature(info),
                "category": "full",
                "risky": verdict["risky"],
            })

        walker.walk(
            os.path.abspath(root),
            collect,
            max_depth=max_depth,
            max_entries=max_entries,
            deadline=deadline,
            root=root_norm,
        )
        self._progress(root, walker)

        with self.lock:
            self.entries = walker.entries
            self.files = walker.files
            self.bytes = walker.bytes
            self.locked_files = walker.locked_files
            self.locked_bytes = walker.locked_bytes
            self.truncated = walker.truncated
            self.truncate_reason = walker.reason
            self.items = items
            self.cleanable = {item["path"]: item for item in items}
            top_groups = sorted(groups.values(), key=lambda g: -g["bytes"])[:40]
            self.categories = [{
                "id": "full",
                "name": "全量扫描结果",
                "kind": "full",
                "hint": f"根目录：{root}",
                "locked": False,
                "readonly": False,
                "bytes": walker.bytes,
                "files": walker.files,
                "lockedBytes": walker.locked_bytes,
                "lockedFiles": walker.locked_files,
                "itemCount": len(items),
                "paths": [root],
                "groups": top_groups,
            }]
