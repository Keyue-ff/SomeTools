"""DiskMate 磁盘管家 —— 本地 HTTP 服务。

四个能力合并进一个进程一个端口：

    sweep  清扫     缓存/临时文件扫描 → 进回收站（源 FileSweep）
    map    空间图   目录树体积图，点方块下钻（源 SpaceMap）
    dup    重复文件 三级比对 → 隔离区，可撤销（源 DupFinder）
    sort   下载归档 按类型整理下载夹，可撤销（源 DownloadSorter）

四个源工具各有 `/api/scan`、`/api/status` 等同名接口，合并后一律加命名空间前缀，
通用接口（status / pick-folder / reveal / quit）保持原名。

鉴权与静态服务在 `_kit.py`（由 _meta/kit.py 分发），这里只管路由和业务。
"""

from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import platform
import secrets
import shutil
import socket
import threading
import time
from pathlib import Path

from ._kit import BaseHandler, create_server as _create_server, pick_folder
from .dup import quarantine
from .dup.scanner import DEFAULT_EXCLUDES, DupScanJob
from .map.scanner import TreeScanJob
from .sort import config, ops
from .sweep import cleaner, deep, rules
from .sweep.deep import DeepScanJob
from .sweep.scanner import ScanJob, category_specs

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
BASE_DIR = Path(__file__).resolve().parent.parent
VERSION = "1.0"

MAX_CLEAN_PATHS = 20000
MAX_MOVE_PATHS = 20000
MAX_SORT_PATHS = 2000

DRIVE_TYPES = {0: "未知", 1: "无效", 2: "可移动", 3: "本地磁盘", 4: "网络", 5: "光驱", 6: "内存盘"}


# --------------------------------------------------------------------------
# 清扫
# --------------------------------------------------------------------------
class CleanJob:
    """清理是耗时操作（每个文件一次系统调用），同样做成可轮询的后台任务。"""

    def __init__(self):
        self.lock = threading.RLock()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.state = "idle"
            self.total = 0
            self.index = 0
            self.current = ""
            self.result: dict | None = None
            self.error = ""

    def start(self, paths: list[str], allowed: dict) -> None:
        with self.lock:
            if self.state == "running":
                raise RuntimeError("正在清理中，请稍候")
            self.reset()
            self.state = "running"
            self.total = len(paths)
            threading.Thread(target=self._run, args=(paths, allowed), daemon=True).start()

    def _run(self, paths: list[str], allowed: dict) -> None:
        try:
            def progress(index, total, path):
                with self.lock:
                    self.index = index
                    self.total = total
                    self.current = path

            result = cleaner.clean(paths, allowed, on_progress=progress)
            with self.lock:
                self.result = result
                self.state = "done"
        except Exception as exc:
            with self.lock:
                self.error = f"清理异常：{exc}"
                self.state = "error"

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "state": self.state,
                "index": self.index,
                "total": self.total,
                "current": self.current,
                "error": self.error,
                "result": self.result,
            }


# --------------------------------------------------------------------------
# 空间图
# --------------------------------------------------------------------------
def list_drives() -> list[dict]:
    drives = []
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        kind = ctypes.windll.kernel32.GetDriveTypeW
    except Exception:
        return drives
    for i in range(26):
        if not mask & (1 << i):
            continue
        letter = f"{chr(65 + i)}:\\"
        try:
            dtype = kind(ctypes.c_wchar_p(letter))
            usage = shutil.disk_usage(letter)
        except OSError:
            continue
        drives.append({
            "path": letter,
            "type": DRIVE_TYPES.get(dtype, "未知"),
            "total": usage.total,
            "free": usage.free,
            "used": usage.total - usage.free,
        })
    return drives


# --------------------------------------------------------------------------
# 应用
# --------------------------------------------------------------------------
class DiskApp:
    def __init__(self, port: int = 8950, host: str = "127.0.0.1"):
        self.port = port
        self.host = host
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.started = time.time()
        self.server = None

        self.sweep = ScanJob()       # 清扫扫描
        self.clean = CleanJob()      # 清扫清理
        self.deep = DeepScanJob()    # 清扫深度复核
        self.map = TreeScanJob()     # 空间图扫描
        self.dup = DupScanJob()      # 重复文件扫描

        self._lock = threading.RLock()
        # 本次重复文件扫描见过的路径。只有这些路径允许被挪走。
        self.dup_allowed: set[str] = set()

        self.sorter_busy = False
        self.sorter_lock = threading.Lock()

    # -- 状态 ---------------------------------------------------------
    def status(self) -> dict:
        sweep_snap = self.sweep.snapshot(include_items=False)
        map_snap = self.map.snapshot()
        dup_snap = self.dup.snapshot(limit=0)
        cfg = config.load()
        return {
            "name": "DiskMate 磁盘管家",
            "version": VERSION,
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "home": os.environ.get("USERPROFILE") or "",
            "modules": {
                "sweep": {
                    "state": sweep_snap["state"],
                    "cleanState": self.clean.snapshot()["state"],
                    "deepState": self.deep.snapshot()["state"],
                },
                "map": {"state": map_snap["state"], "root": map_snap["root"]},
                "dup": {"state": dup_snap["state"], "quarantine": quarantine.stats(BASE_DIR)},
                "sort": {
                    "watch": cfg.get("watch"),
                    "rules": len(cfg.get("rules") or []),
                    "runs": len(cfg.get("runs") or []),
                },
            },
        }

    # -- 清扫 ---------------------------------------------------------
    def categories(self) -> list[dict]:
        """扫描前告诉用户「会去哪些目录翻」，透明一点。"""
        import glob as _glob

        out = []
        for spec in category_specs():
            targets = []
            for pattern in spec["paths"]:
                expanded = os.path.expandvars(pattern)
                if "*" in expanded:
                    targets.extend(g for g in _glob.glob(expanded) if os.path.isdir(g))
                elif os.path.isdir(expanded):
                    targets.append(expanded)
            out.append({
                "id": spec["id"],
                "name": spec["name"],
                "kind": spec["kind"],
                "hint": spec["hint"],
                "readonly": bool(spec.get("readonly")),
                "paths": sorted(set(targets)),
            })
        return out

    # -- 重复文件 -----------------------------------------------------
    def remember_dup(self, groups: list[dict]) -> None:
        with self._lock:
            self.dup_allowed = {
                str(item["path"])
                for group in groups
                for item in group.get("files") or []
                if item.get("path")
            }

    def may_move(self, path: str) -> bool:
        with self._lock:
            return path in self.dup_allowed


class Handler(BaseHandler):
    server_version = "DiskMate/" + VERSION

    # -- GET ----------------------------------------------------------
    def route_get(self, path: str, query: dict) -> None:
        if path == "/api/status":
            self._ok(self.app.status())

        # 清扫
        elif path == "/api/sweep/categories":
            self._ok(self.app.categories())
        elif path == "/api/sweep/scan":
            try:
                limit = int((query.get("limit") or ["3000"])[0])
            except ValueError:
                limit = 3000
            self._ok(self.app.sweep.snapshot(limit=max(50, min(30000, limit))))
        elif path == "/api/sweep/clean":
            self._ok(self.app.clean.snapshot())
        elif path == "/api/sweep/deep":
            self._ok(self.app.deep.snapshot())
        elif path == "/api/sweep/export":
            fmt = (query.get("format") or ["json"])[0].lower()
            self._serve_export(fmt)

        # 空间图
        elif path == "/api/map/drives":
            self._ok(list_drives())
        elif path == "/api/map/scan":
            self._ok(self.app.map.snapshot())
        elif path == "/api/map/tree":
            node_id = int((query.get("id") or ["0"])[0])
            limit = int((query.get("limit") or ["80"])[0])
            self._ok(self.app.map.node_payload(node_id, max(10, min(300, limit))))
        elif path == "/api/map/top":
            limit = int((query.get("limit") or ["100"])[0])
            self._ok(self._top_files(max(10, min(300, limit))))

        # 重复文件
        elif path == "/api/dup/excludes":
            self._ok({"default": list(DEFAULT_EXCLUDES)})
        elif path == "/api/dup/quarantine":
            # 隔离区抽屉要靠它列批次，才能整批放回或整批删除
            self._ok({
                "batches": quarantine.batches(BASE_DIR),
                "stats": quarantine.stats(BASE_DIR),
            })
        elif path == "/api/dup/scan":
            snapshot = self.app.dup.snapshot(limit=300)
            if snapshot.get("state") == "done":
                # 扫描结束，把「哪些文件允许被挪走」记下来
                self.app.remember_dup(self.app.dup.all_groups())
            self._ok(snapshot)

        # 下载归档
        elif path == "/api/sort/config":
            cfg = config.load()
            cfg.pop("runs", None)
            self._ok(cfg)
        elif path == "/api/sort/history":
            self._ok(ops.history())

        else:
            self._fail("未找到该接口", 404)

    def _top_files(self, limit: int) -> list[dict]:
        job = self.app.map
        with job.lock:
            nodes = job.nodes
            out = []
            for idx in job.top_files[:limit]:
                node = nodes[idx]
                out.append({
                    "id": idx,
                    "path": job.path_of(idx, nodes),
                    "size": node.total,
                })
            return out

    # -- POST ---------------------------------------------------------
    def route_post(self, path: str, payload: dict) -> None:
        if path == "/api/pick-folder":
            self._ok({"path": pick_folder("选择目录")})
        elif path == "/api/reveal":
            self._do_reveal(payload)
        elif path == "/api/quit":
            self._ok({"message": "正在退出"})
            threading.Thread(target=self._shutdown, daemon=True).start()

        # 清扫
        elif path == "/api/sweep/scan":
            self._do_sweep_scan(payload)
        elif path == "/api/sweep/scan/cancel":
            self.app.sweep.stop()
            self._ok({"state": "cancelling"})
        elif path == "/api/sweep/clean":
            self._do_clean(payload)
        elif path == "/api/sweep/deep":
            self._do_deep(payload)
        elif path == "/api/sweep/deep/cancel":
            self.app.deep.stop()
            self._ok({"state": "cancelling"})

        # 空间图
        elif path == "/api/map/scan":
            self._do_map_scan(payload)
        elif path == "/api/map/scan/cancel":
            self.app.map.stop()
            self._ok({"state": "cancelling"})

        # 重复文件
        elif path == "/api/dup/scan":
            self._do_dup_scan(payload)
        elif path == "/api/dup/scan/cancel":
            self.app.dup.cancel()
            self._ok({"state": "cancelling"})
        elif path == "/api/dup/quarantine":
            self._do_dup_move(payload)
        elif path == "/api/dup/quarantine/undo":
            self._do_dup_undo(payload)
        elif path == "/api/dup/quarantine/clear":
            self._do_dup_clear(payload)

        # 下载归档
        elif path == "/api/sort/config":
            self._save_sorter_config(payload)
        elif path == "/api/sort/plan":
            self._ok(ops.plan())
        elif path == "/api/sort/apply":
            self._do_sort_apply(payload)
        elif path == "/api/sort/undo":
            run_id = str(payload.get("runId") or payload.get("run") or "")
            if not run_id:
                self._fail("缺少 runId")
                return
            self._ok(ops.undo(run_id))

        else:
            self._fail("未找到该接口", 404)

    # -- 清扫 ---------------------------------------------------------
    def _do_sweep_scan(self, payload: dict) -> None:
        mode = str(payload.get("mode") or "feature")
        if mode not in ("feature", "full"):
            self._fail("扫描模式只能是 feature 或 full")
            return
        root = str(payload.get("root") or "")
        options = payload.get("options") or {}
        if mode == "full":
            if not root:
                root = os.environ.get("USERPROFILE") or "C:////"
            if not os.path.isdir(root):
                self._fail(f"目录不存在：{root}")
                return
        try:
            self.app.sweep.start(mode, root, options)
        except RuntimeError as exc:
            self._fail(str(exc))
            return
        # 新扫描一开，上一次的深度复核结论就作废了
        self.app.deep.reset()
        self._ok({"state": "running"})

    def _do_deep(self, payload: dict) -> None:
        """深度复核：在本次扫描给出的候选之上，逐个文件再判一次能不能放心删。"""
        job = self.app.sweep
        with job.lock:
            scan_id = job.scan_id
            state = job.state
            items = list(job.items)
        if state == "running":
            self._fail("扫描还在进行，等它结束再复核")
            return
        if not items:
            self._fail("还没有扫描结果，先扫描一次")
            return
        given = str(payload.get("scanId") or "")
        if not given or given != scan_id:
            self._fail("扫描结果已更新，请重新扫描并确认")
            return
        options = payload.get("options") or {}
        if not isinstance(options, dict):
            options = {}

        def 写回(results: dict) -> None:
            job.apply_deep(results, scan_id)

        try:
            self.app.deep.start(items, scan_id, options, on_done=写回)
        except RuntimeError as exc:
            self._fail(str(exc))
            return
        self._ok({"state": "running", "total": len(items)})

    def _do_clean(self, payload: dict) -> None:
        if payload.get("confirm") is not True:
            self._fail("必须带上明确确认（confirm=true）才会执行清理")
            return
        paths = payload.get("paths")
        if not isinstance(paths, list) or not paths:
            self._fail("没有选择任何文件")
            return
        if len(paths) > MAX_CLEAN_PATHS:
            self._fail(f"一次最多清理 {MAX_CLEAN_PATHS} 个文件，请分批操作")
            return
        job = self.app.sweep
        with job.lock:
            if not job.scan_id or payload.get("scanId") != job.scan_id:
                self._fail("扫描结果已更新，请重新扫描并确认")
                return
            allowed = dict(job.cleanable)
            state = job.state
        if state == "running":
            self._fail("扫描还在进行，等它结束再清理")
            return
        if not allowed:
            self._fail("还没有扫描结果，先扫描一次")
            return
        try:
            self.app.clean.start([str(p) for p in paths], allowed)
        except RuntimeError as exc:
            self._fail(str(exc))
            return
        self._ok({"state": "running"})

    def _serve_export(self, fmt: str) -> None:
        """把这次扫描的结果原样导出，方便留档或拿去比对。"""
        if fmt not in ("json", "csv"):
            self._fail("只支持 json 或 csv")
            return
        job = self.app.sweep
        with job.lock:
            if not job.items:
                self._fail("还没有扫描结果，先扫描一次")
                return
            items = list(job.items)
            categories = [dict(c) for c in job.categories]
            mode = job.mode
            root = job.root
            stats = {
                "files": job.files,
                "bytes": job.bytes,
                "lockedFiles": job.locked_files,
                "lockedBytes": job.locked_bytes,
                "items": len(items),
            }

        stamp = time.strftime("%Y%m%d-%H%M%S")
        if fmt == "json":
            payload = {
                "tool": f"DiskMate {VERSION} (sweep)",
                "exportedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
                "mode": mode,
                "root": root,
                "stats": stats,
                "categories": [
                    {
                        "id": c.get("id"),
                        "name": c.get("name"),
                        "bytes": c.get("bytes"),
                        "files": c.get("files"),
                        "lockedBytes": c.get("lockedBytes"),
                        "lockedFiles": c.get("lockedFiles"),
                        "readonly": c.get("readonly", False),
                    }
                    for c in categories
                ],
                "files": [
                    {
                        "path": it["path"],
                        "size": it["size"],
                        "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(it["mtime"])),
                        "category": it["category"],
                        "risky": it.get("risky", False),
                        "verdict": deep.TIER_LABELS.get(it.get("tier"), ""),
                        "reason": it.get("reason", ""),
                    }
                    for it in items
                ],
            }
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            ctype = "application/json; charset=utf-8"
            filename = f"diskmate-sweep-{stamp}.json"
        else:
            buf = io.StringIO()
            writer = csv.writer(buf, lineterminator="\r\n")
            writer.writerow(["路径", "大小(字节)", "大小", "修改时间", "类目", "标记", "深度复核", "复核依据"])
            for it in items:
                writer.writerow([
                    it["path"],
                    it["size"],
                    rules.human_size(it["size"]),
                    time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(it["mtime"])),
                    it["category"],
                    "可能是资料" if it.get("risky") else "",
                    deep.TIER_LABELS.get(it.get("tier"), ""),
                    it.get("reason", ""),
                ])
            # 带 BOM，Excel 打开不乱码
            body = ("\ufeff" + buf.getvalue()).encode("utf-8")
            ctype = "text/csv; charset=utf-8"
            filename = f"diskmate-sweep-{stamp}.csv"

        self._send(200, body, ctype, extra={
            "Content-Disposition": f'attachment; filename="{filename}"',
        })

    # -- 空间图 ---------------------------------------------------------
    def _do_map_scan(self, payload: dict) -> None:
        root = str(payload.get("root") or "").strip()
        if not root:
            root = os.environ.get("USERPROFILE") or "C:\\"
        if not os.path.isdir(root):
            self._fail(f"目录不存在：{root}")
            return
        try:
            self.app.map.start(root, payload.get("options") or {})
        except RuntimeError as exc:
            self._fail(str(exc))
            return
        self._ok({"state": "running", "root": root})

    # -- 重复文件 -------------------------------------------------------
    def _do_dup_scan(self, payload: dict) -> None:
        root = str(payload.get("root") or "").strip()
        if not root:
            self._fail("请先选择要查找的目录")
            return
        if not os.path.isdir(root):
            self._fail(f"目录不存在：{root}")
            return
        options = payload.get("options") or {}
        if not isinstance(options, dict):
            options = {}
        try:
            self.app.dup.start(root, options)
        except RuntimeError as exc:
            self._fail(str(exc))
            return
        self._ok({"state": "running"})

    def _do_dup_move(self, payload: dict) -> None:
        if payload.get("confirm") is not True:
            self._fail("必须带上明确确认（confirm=true）才会执行")
            return
        paths = payload.get("paths")
        if not isinstance(paths, list) or not paths:
            self._fail("没有选择任何文件")
            return
        if len(paths) > MAX_MOVE_PATHS:
            self._fail(f"一次最多处理 {MAX_MOVE_PATHS} 个文件")
            return

        # 只允许挪走本次扫描结果里的文件
        allowed = []
        rejected = []
        for raw in paths:
            text = str(raw)
            if self.app.may_move(text):
                allowed.append(text)
            else:
                rejected.append(text)
        if not allowed:
            self._fail("选中的文件都不在本次扫描结果里，已放弃")
            return

        try:
            result = quarantine.move(BASE_DIR, allowed)
        except RuntimeError as exc:
            self._fail(str(exc))
            return
        result["rejected"] = rejected
        self._ok(result)

    def _do_dup_undo(self, payload: dict) -> None:
        batch = str(payload.get("batch") or "")
        if not batch:
            self._fail("缺少批次号")
            return
        try:
            self._ok(quarantine.undo(BASE_DIR, batch))
        except RuntimeError as exc:
            self._fail(str(exc))

    def _do_dup_clear(self, payload: dict) -> None:
        batch = str(payload.get("batch") or "")
        if not batch:
            self._fail("缺少批次号")
            return
        if payload.get("confirm") is not True:
            self._fail("彻底删除不可撤销，必须带上明确确认（confirm=true）")
            return
        try:
            self._ok(quarantine.clear(BASE_DIR, batch))
        except RuntimeError as exc:
            self._fail(str(exc))

    # -- 下载归档 -------------------------------------------------------
    def _save_sorter_config(self, payload: dict) -> None:
        cfg = config.load()
        if "watch" in payload:
            watch = str(payload["watch"]).strip()
            if watch and not os.path.isdir(watch):
                self._fail(f"目录不存在：{watch}")
                return
            if watch:
                cfg["watch"] = watch.replace("\\", "/")
        if "minAgeMinutes" in payload:
            try:
                cfg["minAgeMinutes"] = max(0, min(1440, int(payload["minAgeMinutes"])))
            except (TypeError, ValueError):
                pass
        if "default" in payload:
            cfg["default"] = str(payload["default"]).strip() or "其它"
        if "rules" in payload:
            rules_out = []
            for raw in payload["rules"] or []:
                try:
                    rules_out.append(config.normalize_rule(raw))
                except ValueError as exc:
                    self._fail(str(exc))
                    return
            cfg["rules"] = rules_out
        with config.LOCK:
            cfg["runs"] = config.load()["runs"]
            config.save(cfg)
        out = dict(cfg)
        out.pop("runs", None)
        self._ok(out)

    def _do_sort_apply(self, payload: dict) -> None:
        if payload.get("confirm") is not True:
            self._fail("需要明确确认（confirm=true）才会移动文件")
            return
        paths = payload.get("paths")
        if not isinstance(paths, list) or not paths:
            self._fail("没有选择任何文件")
            return
        if len(paths) > MAX_SORT_PATHS:
            self._fail(f"一次最多 {MAX_SORT_PATHS} 个文件")
            return

        with self.app.sorter_lock:
            if self.app.sorter_busy:
                self._fail("正在执行上一次归档")
                return
            self.app.sorter_busy = True
        try:
            self._ok(ops.apply([str(p) for p in paths]))
        finally:
            with self.app.sorter_lock:
                self.app.sorter_busy = False

    # -- 通用 ----------------------------------------------------------
    def _do_reveal(self, payload: dict) -> None:
        target = str(payload.get("path") or "")
        if not target or not os.path.exists(target):
            self._fail("路径不存在")
            return
        try:
            if os.path.isdir(target):
                os.startfile(target)  # noqa: S606
            else:
                ctypes.windll.shell32.ShellExecuteW(
                    None, "open", "explorer.exe", f'/select,"{os.path.normpath(target)}"', None, 1
                )
            self._ok({"path": target})
        except Exception as exc:
            self._fail(f"打开失败：{exc}")


def create_server(app: DiskApp, host: str, port: int, retries: int = 8):
    return _create_server(app, host, port, Handler, WEB_DIR, retries=retries)
