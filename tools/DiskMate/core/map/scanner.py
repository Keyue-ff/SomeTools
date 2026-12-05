"""扫描：把一棵目录树压成「父索引 + 名称 + 体积」的紧凑数组。

为什么不用 dict-of-dict：整盘扫下来十万到几十万个节点，
用嵌套字典光路径字符串就要吃掉上百 MB。这里只存 parent 下标，
路径按需回溯拼出来，内存能压到三分之一左右。

温和策略和 FileSweep 一脉相承：
  · 只读元数据，不打开文件
  · 单线程顺序遍历
  · 进程降到后台 I/O 优先级
  · 每 N 个条目让出几毫秒
  · 不跟符号链接/联接点，不跨卷
"""

from __future__ import annotations

import os
import threading
import time

from ..common import set_background_priority

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

SLEEP_EVERY = 800
SLEEP_SECONDS = 0.004

MAX_NODES = 400_000          # 节点总上限，超了就只累计体积不再建节点
MIN_FILE_NODE = 100 * 1024   # 小于 100 KB 的文件不单独建节点，只计入所在目录


class Node:
    """下标即 id。字段用 __slots__ 压内存。"""

    __slots__ = ("parent", "name", "direct", "files", "total", "is_dir", "collapsed")

    def __init__(self, parent: int, name: str, is_dir: bool):
        self.parent = parent
        self.name = name
        self.direct = 0      # 未单独建节点的文件字节数
        self.files = 0       # 本级文件数，节点达到上限后包括汇总进来的文件
        self.total = 0       # 含子树的字节数，扫描结束后自底向上累加
        self.is_dir = is_dir
        self.collapsed = False


class TreeScanJob:
    def __init__(self):
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.state = "idle"
            self.root = ""
            self.nodes: list[Node] = []
            self.children: dict[int, list[int]] = {}
            self.top_files: list[int] = []
            self.entries = 0
            self.files = 0
            self.bytes = 0
            self.denied = 0
            self.current = ""
            self.error = ""
            self.truncated = False
            self.truncate_reason = ""
            self.started_at = 0.0
            self.finished_at = 0.0

    # -- 查询 ---------------------------------------------------------
    def path_of(self, idx: int, nodes: list[Node] | None = None) -> str:
        chain = []
        nodes = nodes if nodes is not None else self.nodes
        cur = idx
        while 0 <= cur < len(nodes) and nodes[cur].name:
            chain.append(nodes[cur].name)
            cur = nodes[cur].parent
        return os.path.join(*reversed(chain)) if chain else ""

    def node_payload(self, idx: int, limit: int = 80) -> dict:
        with self.lock:
            nodes = self.nodes
            if not (0 <= idx < len(nodes)):
                raise ValueError("节点不存在")
            node = nodes[idx]
            full = self.path_of(idx, nodes)
            kids = sorted(self.children.get(idx, []), key=lambda i: -nodes[i].total)
            items = []
            hidden = kids[limit:]
            unlisted = node.direct + sum(nodes[child].total for child in hidden)

            for cid in kids[:limit]:
                child = nodes[cid]
                items.append({
                    "id": cid,
                    "name": child.name,
                    "size": child.total,
                    "files": child.files,
                    "isDir": child.is_dir,
                })
            if unlisted > 0:
                label = "未展开的文件和目录" if node.collapsed or hidden else "其它小文件"
                items.append({"id": -1, "name": label, "size": unlisted, "files": 0, "isDir": False})

            total = node.total or 1
            for item in items:
                item["ratio"] = item["size"] / total

            return {
                "id": idx,
                "path": full,
                "name": node.name or full,
                "size": node.total,
                "files": node.files,
                "isDir": node.is_dir,
                "parent": node.parent,
                "childCount": len(kids),
                "children": items,
                "hiddenChildren": max(0, len(kids) - limit),
            }

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "state": self.state,
                "root": self.root,
                "duration": round((self.finished_at or time.time()) - self.started_at, 1)
                if self.started_at else 0,
                "progress": {"entries": self.entries, "files": self.files, "bytes": self.bytes, "current": self.current},
                "nodes": len(self.nodes),
                "denied": self.denied,
                "truncated": self.truncated,
                "truncateReason": self.truncate_reason,
                "error": self.error,
            }

    # -- 启动 ---------------------------------------------------------
    def start(self, root: str, options: dict | None = None) -> None:
        with self.lock:
            if self.state == "running":
                raise RuntimeError("已经有一次扫描在进行")
            self.reset()
            self.state = "running"
            self.root = os.path.abspath(root)
            self.started_at = time.time()
            self.cancel = threading.Event()
            threading.Thread(target=self._run, args=(self.root, options or {}, self.cancel), daemon=True).start()

    def stop(self) -> None:
        self.cancel.set()

    # -- 扫描 ---------------------------------------------------------
    def _run(self, root: str, options: dict, cancel: threading.Event) -> None:
        set_background_priority(True)
        try:
            # 根目录不存在要明说。os.scandir 抛的 FileNotFoundError 会被
            # 下面当成「没权限」吞掉，扫完报「完成，0 个文件」——
            # 用户会以为那儿是空的，其实是路径打错了。
            if not os.path.isdir(root):
                raise RuntimeError(f"目录不存在：{root}")
            max_seconds = float(options.get("maxSeconds") or 300)
            deadline = time.time() + max_seconds
            self._walk(root, deadline, cancel)
            self._finish()
        except Exception as exc:
            with self.lock:
                self.error = f"扫描异常：{exc}"
                self.state = "error"
                self.finished_at = time.time()
        finally:
            set_background_priority(False)
            with self.lock:
                if self.state == "running":
                    self.state = "done"
                self.finished_at = time.time()
                self.current = ""

    def _walk(self, root: str, deadline: float, cancel: threading.Event) -> None:
        root_node = Node(-1, root, True)
        nodes = [root_node]
        children: dict[int, list[int]] = {}
        top: list[int] = []
        entries = files = total_bytes = denied = 0

        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            if cancel.is_set():
                self.truncated = True
                self.truncate_reason = "已取消"
                break
            if time.time() > deadline:
                self.truncated = True
                self.truncate_reason = "达到时间上限"
                break

            current, parent = stack.pop()
            try:
                it = os.scandir(current)
            except (PermissionError, OSError):
                denied += 1
                continue

            with it:
                for entry in it:
                    entries += 1
                    if entries % SLEEP_EVERY == 0:
                        time.sleep(SLEEP_SECONDS)
                        with self.lock:
                            self.entries = entries
                            self.files = files
                            self.bytes = total_bytes
                            self.current = current
                    if cancel.is_set():
                        break
                    try:
                        stat = entry.stat(follow_symlinks=False)
                    except OSError:
                        denied += 1
                        continue

                    attrs = getattr(stat, "st_file_attributes", 0)
                    is_dir = entry.is_dir(follow_symlinks=False)
                    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                        continue  # 联接点/符号链接：不深入也不统计，避免重复计入

                    size = stat.st_size if not is_dir else 0
                    total_bytes += size
                    room = len(nodes) < MAX_NODES
                    if not room and (is_dir or size >= MIN_FILE_NODE):
                        self.truncated = True
                        self.truncate_reason = "树图达到节点上限，未展开的内容已计入目录体积"
                        nodes[parent].collapsed = True
                    if is_dir:
                        idx = parent
                        if room:
                            idx = len(nodes)
                            nodes.append(Node(parent, entry.name, True))
                            children.setdefault(parent, []).append(idx)
                            children.setdefault(idx, [])
                        stack.append((entry.path, idx))
                        continue

                    files += 1
                    nodes[parent].files += 1
                    if size >= MIN_FILE_NODE and room:
                        # 大文件单独成节点，便于在图上点中它
                        idx = len(nodes)
                        node = Node(parent, entry.name, False)
                        node.direct = size
                        node.total = size
                        node.files = 1
                        nodes.append(node)
                        children.setdefault(parent, []).append(idx)
                        top.append(idx)
                    else:
                        # 小文件只计入目录直属体积，避免几十万个节点
                        nodes[parent].direct += size

        with self.lock:
            self.nodes = nodes
            self.children = children
            self.entries = entries
            self.files = files
            self.bytes = total_bytes
            self.denied = denied
            self.current = ""

        # 目录的 total 先等于自己的直属文件，再加上子树
        for node in nodes:
            if node.is_dir:
                node.total = node.direct
        # 自底向上累加：子节点下标一定大于父节点，反序一遍即可
        for i in range(len(nodes) - 1, 0, -1):
            node = nodes[i]
            nodes[node.parent].total += node.total

        top.sort(key=lambda i: -nodes[i].total)
        with self.lock:
            self.top_files = top[:200]

    def _finish(self) -> None:
        with self.lock:
            self.finished_at = time.time()
