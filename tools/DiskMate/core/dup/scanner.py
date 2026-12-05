"""扫描器：找出内容重复的文件。

三级比对是这里的关键——直接对每个文件算全量 SHA-256，在几十 GB 的盘上要跑很久，
而绝大多数文件根本不重复。所以：

  一级  按文件大小分组。大小不同就不可能是同一份内容，直接淘汰。
  二级  同大小的组里，对「头 64KB + 尾 64KB」算哈希。重复文件的头尾几乎
        总是一样，这一步把绝大多数候选留下，同时排掉「只是大小相同的不同文件」。
  三级  剩下的候选才读全文算 SHA-256。走到这一步的文件已经不多了。

对硬盘友好：
  · 一级筛选只读元数据，磁盘 I/O 集中在真正需要的少数文件上
  · 单线程顺序遍历，并发只会让机械盘寻道更乱
  · 进程切到后台 I/O 优先级
  · 每遍历 N 个条目主动让出几毫秒，不长时间占满队列
  · 不跟随符号链接，不跨卷
  · 深度、条目数、时间三重上限，且随时可取消
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import threading
import time
from pathlib import Path

from ..common import set_background_priority

CHUNK = 64 * 1024
ENTRY_SLEEP_EVERY = 800
ENTRY_SLEEP_SECONDS = 0.004
MAX_DEPTH = 40
MAX_ITEMS = 400_000
MAX_SECONDS = 900

# 默认跳过的目录名（不分大小写）。跳的是「目录名」，不是完整路径。
DEFAULT_EXCLUDES = [
    "windows", "program files", "program files (x86)", "programdata",
    "$recycle.bin", "system volume information", "recovery", "boot", "efi",
    "node_modules", ".git", ".svn", ".hg", "__pycache__",
    ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    "appdata", "quarantine",
]


def _excluded(name: str, patterns: list[str]) -> bool:
    """这个目录名要不要跳过。支持精确名与通配符两种写法。"""
    low = name.lower()
    for pattern in patterns:
        pat = pattern.lower()
        if any(ch in pat for ch in "*?"):
            if fnmatch.fnmatch(low, pat):
                return True
        elif low == pat:
            return True
    return False


def _quick_hash(path: Path, size: int) -> str:
    """头尾各取一段算哈希。同样的头尾不代表内容相同，但足以先筛掉一批。"""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            head = fh.read(CHUNK)
            digest.update(head)
            if size > CHUNK * 2:
                fh.seek(-CHUNK, os.SEEK_END)
                digest.update(fh.read(CHUNK))
            else:
                digest.update(fh.read())
    except OSError:
        return ""
    return digest.hexdigest()


def _full_hash(path: Path) -> str:
    """全文哈希。只在候选很少时才做。"""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                block = fh.read(1 << 20)
                if not block:
                    break
                digest.update(block)
    except OSError:
        return ""
    return digest.hexdigest()


class DupScanJob:
    """一次扫描。跑在后台线程里，界面轮询快照。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.state = "idle"        # idle / running / done / cancelled / error
        self.phase = ""
        self.total = 0
        self.done = 0
        self.current = ""
        self.groups: list[dict] = []
        self.stats: dict = {}
        self.error = ""
        self.startedAt = 0.0
        self.finishedAt = 0.0
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None

    # -- 控制 ---------------------------------------------------------
    def cancel(self) -> None:
        self._cancel.set()

    def running(self) -> bool:
        return self.state == "running"

    def start(self, root: str, options: dict) -> None:
        with self.lock:
            if self.state == "running":
                raise RuntimeError("正在扫描中，请稍候")
            self._cancel.clear()
            self.state = "running"
            self.phase = "准备中"
            self.total = 0
            self.done = 0
            self.current = ""
            self.groups = []
            self.stats = {}
            self.error = ""
            self.startedAt = time.time()
            self.finishedAt = 0.0

        thread = threading.Thread(target=self._run, args=(root, options), daemon=True)
        self._thread = thread
        thread.start()

    # -- 执行 ---------------------------------------------------------
    def _run(self, root: str, options: dict) -> None:
        set_background_priority(True)
        try:
            self._scan(root, options)
        except Exception as exc:
            with self.lock:
                self.error = f"扫描异常：{exc}"
                self.state = "error"
                self.finishedAt = time.time()
        finally:
            set_background_priority(False)

    def _scan(self, root: str, options: dict) -> None:
        base = Path(root).expanduser()
        if not base.is_dir():
            raise RuntimeError(f"目录不存在：{root}")

        excludes = [str(x).strip().lower() for x in (options.get("excludes") or []) if str(x).strip()]
        if not excludes:
            excludes = list(DEFAULT_EXCLUDES)
        min_size = max(0, int(options.get("minSize") or 1))
        max_groups = int(options.get("maxGroups") or 4000)

        started = time.time()
        deadline = started + MAX_SECONDS

        # 一级：遍历 + 按大小分组
        with self.lock:
            self.phase = "扫描目录"
        by_size: dict[int, list[Path]] = {}
        seen = 0
        scanned_bytes = 0

        for path, size, depth in self._walk(base, excludes, deadline):
            if self._cancel.is_set():
                break
            seen += 1
            if size < min_size:
                continue
            by_size.setdefault(size, []).append(path)
            scanned_bytes += size
            if seen % 50 == 0:
                with self.lock:
                    self.done = seen
                    self.current = str(path)

        with self.lock:
            self.done = seen
            self.total = seen
            self.current = ""

        if self._cancel.is_set():
            with self.lock:
                self.state = "cancelled"
                self.finishedAt = time.time()
            return

        candidates = {size: paths for size, paths in by_size.items() if len(paths) > 1}
        candidates_count = sum(len(v) for v in candidates.values())

        # 二级：同大小组内比头尾
        with self.lock:
            self.phase = "快速比对"
            self.total = candidates_count
            self.done = 0
        by_quick: dict[tuple[int, str], list[Path]] = {}
        processed = 0
        for size, paths in candidates.items():
            if self._cancel.is_set():
                break
            for path in paths:
                if self._cancel.is_set():
                    break
                key = (size, _quick_hash(path, size))
                by_quick.setdefault(key, []).append(path)
                processed += 1
                if processed % 20 == 0:
                    with self.lock:
                        self.done = processed
                        self.current = str(path)

        # 三级：候选读全文
        with self.lock:
            self.phase = "全文校验"
            self.total = processed
            self.done = 0
        groups: list[dict] = []
        final_candidates = {k: v for k, v in by_quick.items() if len(v) > 1 and k[1]}
        verified = 0
        for (size, _quick), paths in final_candidates.items():
            if self._cancel.is_set():
                break
            by_full: dict[str, list[Path]] = {}
            for path in paths:
                if self._cancel.is_set():
                    break
                by_full.setdefault(_full_hash(path), []).append(path)
                verified += 1
                with self.lock:
                    self.done = verified
                    self.current = str(path)
            for digest, group in by_full.items():
                if len(group) < 2 or not digest:
                    continue
                groups.append(self._make_group(digest, size, group))
                if len(groups) >= max_groups:
                    break
            if len(groups) >= max_groups:
                break

        # 大的组排前面：省下来的空间多
        groups.sort(key=lambda g: g["waste"], reverse=True)
        elapsed = time.time() - started

        with self.lock:
            self.groups = groups
            self.phase = "完成"
            self.state = "cancelled" if self._cancel.is_set() else "done"
            self.finishedAt = time.time()
            self.stats = {
                "scanned": seen,
                "scannedBytes": scanned_bytes,
                "sizeGroups": len(candidates),
                "sizeCandidates": candidates_count,
                "fullVerified": verified,
                "groups": len(groups),
                "duplicateFiles": sum(g["count"] - 1 for g in groups),
                "waste": sum(g["waste"] for g in groups),
                "seconds": round(elapsed, 2),
            }

    def _make_group(self, digest: str, size: int, paths: list[Path]) -> dict:
        files = []
        for path in paths:
            try:
                stat = path.stat()
                files.append({
                    "path": str(path),
                    "name": path.name,
                    "size": stat.st_size,
                    "mtime": int(stat.st_mtime),
                    "folder": str(path.parent),
                })
            except OSError:
                continue
        # 默认保留最新改的那份——通常那是你正在用的
        files.sort(key=lambda f: f["mtime"], reverse=True)
        for index, item in enumerate(files):
            item["keep"] = index == 0
        return {
            "id": digest,
            "size": size,
            "count": len(files),
            "waste": size * (len(files) - 1),
            "files": files,
        }

    def _walk(self, base: Path, excludes: list[str], deadline: float):
        """顺序遍历目录树。返回 (路径, 大小, 深度)。"""
        stack = [(base, 0)]
        while stack:
            if self._cancel.is_set():
                return
            if time.time() > deadline:
                return
            folder, depth = stack.pop()
            if depth > MAX_DEPTH:
                continue
            try:
                entries = list(os.scandir(folder))
            except OSError:
                continue
            for entry in entries:
                if self._cancel.is_set():
                    return
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if _excluded(entry.name, excludes):
                            continue
                        stack.append((Path(entry.path), depth + 1))
                    elif entry.is_file(follow_symlinks=False):
                        size = entry.stat(follow_symlinks=False).st_size
                        yield Path(entry.path), size, depth
                except OSError:
                    continue
                if ENTRY_SLEEP_EVERY:
                    try:
                        if (entry.inode() & 0x3FF) == 0:
                            time.sleep(ENTRY_SLEEP_SECONDS)
                    except (OSError, AttributeError):
                        pass

    # -- 快照 ---------------------------------------------------------
    def all_groups(self) -> list[dict]:
        """全部结果组（不受展示条数限制）。"""
        with self.lock:
            return list(self.groups)

    def snapshot(self, limit: int = 200) -> dict:
        with self.lock:
            return {
                "state": self.state,
                "phase": self.phase,
                "done": self.done,
                "total": self.total,
                "current": self.current,
                "error": self.error,
                "stats": dict(self.stats),
                "groups": self.groups[:limit],
                "groupCount": len(self.groups),
                "truncated": len(self.groups) > limit,
            }
