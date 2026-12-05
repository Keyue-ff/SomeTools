"""本地 HTTP 服务：扫描 / 结束 API + 单页界面。

一条硬规矩：**只允许结束本次扫描结果里出现过的进程，而且要核对身份**。

结束接口要带 scanId——扫描到用户点「结束」之间隔了几秒到几分钟，
原来的进程可能已经退出、PID 被新进程继承了，这时候按 PID 杀会杀错人。
所以 scanId 对不上就整批拒绝；scanId 对上了，服务器自己拿记录下来的
创建时间去核对每一个 pid，对不上的**跳过那一个**，其余照做。

鉴权与静态服务在 `_kit.py`（由 _meta/kit.py 分发），这里只管路由和业务。
"""

from __future__ import annotations

import os
import platform
import secrets
import socket
import threading
import time
import uuid
from pathlib import Path

from ._kit import BaseHandler, create_server as _create_server
from . import killer, scanner

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
VERSION = "1.0"

MAX_END_TARGETS = 200


class SweepApp:
    def __init__(self, port: int = 8960, host: str = "127.0.0.1",
                 retention: int | None = None):
        self.port = port
        self.host = host
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.started = time.time()
        self.server = None
        self.lock = threading.RLock()
        # 最近一次扫描的**完整**结果。结束操作只认这里面的进程。
        self.full: dict = {}
        # 当前按多长的保留期限在显示
        self.retention: int = (scanner.normalize_retention(retention)
                               if retention is not None
                               else scanner.DEFAULT_RETENTION)
        # 界面上该看到的那份（已经按期限筛过）
        self.result: dict = {}
        self.scan_id = ""

    def status(self) -> dict:
        with self.lock:
            counts = dict((self.result or {}).get("counts") or {})
            total = (self.result or {}).get("total") or 0
            scanned_at = (self.result or {}).get("scannedAt") or 0
            retention = self.retention
        return {
            "name": "ZombieSweep 僵尸扫描",
            "version": VERSION,
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "home": os.environ.get("USERPROFILE") or "",
            "scannedAt": scanned_at,
            "total": total,
            "counts": counts,
            "retention": retention,
            "retentionLabel": scanner.retention_label(retention),
            "system": scanner.system_info(),
        }

    def do_scan(self, retention=None) -> dict:
        """扫一遍，并按保留期限生成界面上看到的那份。

        `retention` 为 None 表示沿用当前设定。
        """
        full = scanner.scan()
        if retention is not None:
            self.retention = scanner.normalize_retention(retention)
        with self.lock:
            self.scan_id = uuid.uuid4().hex
            self.full = full
            self.result = scanner.view(full, self.retention)
            result = dict(self.result)
        result["scanId"] = self.scan_id
        return result

    def set_retention(self, retention) -> dict:
        """只改保留期限，**不重扫**。

        完整结果还在手上，改个期限只要重新过一遍筛——
        重扫要遍历 PID 空间，为了换个下拉框重来一遍不值当。
        """
        with self.lock:
            self.retention = scanner.normalize_retention(retention)
            # 还没扫过也照样给一份结构完整的空视图——
            # 前端拿到什么形状的字段，不该取决于有没有扫过。
            self.result = scanner.view(self.full or {"counts": {}, "processes": []},
                                       self.retention)
            result = dict(self.result)
        result["scanId"] = self.scan_id
        return result

    def lookup(self, pid: int) -> dict | None:
        """本次扫描里有没有这个 pid。"""
        with self.lock:
            for item in (self.full or {}).get("processes") or []:
                if int(item.get("pid") or 0) == int(pid):
                    return item
        return None


class Handler(BaseHandler):
    server_version = "ZombieSweep/" + VERSION

    # -- GET ----------------------------------------------------------
    def route_get(self, path: str, query: dict) -> None:
        if path == "/api/status":
            self._ok(self.app.status())
        elif path == "/api/scan":
            # 结果和它的 scanId 必须一起读——分两次读会拿到「A 的结果 + B 的 id」，
            # 拿这个组合去结束进程会认错人
            with self.app.lock:
                result = dict(self.app.result or {})
                scan_id = self.app.scan_id
            if result:
                result["scanId"] = scan_id
            self._ok(result)
        else:
            self._fail("未找到该接口", 404)

    # -- POST ---------------------------------------------------------
    def route_post(self, path: str, payload: dict) -> None:
        if path == "/api/scan":
            try:
                self._ok(self.app.do_scan(payload.get("retention")))
            except Exception as exc:
                self._fail(f"扫描失败：{exc}")
        elif path == "/api/filter":
            # 只改保留期限，不重扫
            self._ok(self.app.set_retention(payload.get("retention")))
        elif path == "/api/end":
            self._do_end(payload)
        elif path == "/api/reveal":
            self._do_reveal(payload)
        elif path == "/api/quit":
            self._ok({"message": "正在退出"})
            threading.Thread(target=self._shutdown, daemon=True).start()
        else:
            self._fail("未找到该接口", 404)

    # -- 具体动作 -----------------------------------------------------
    def _do_end(self, payload: dict) -> None:
        if payload.get("confirm") is not True:
            self._fail("必须带上明确确认（confirm=true）才会结束进程")
            return

        scan_id = str(payload.get("scanId") or "")
        if not scan_id or scan_id != self.app.scan_id:
            self._fail("扫描结果已经变了，请重新扫描再确认")
            return

        pids = payload.get("pids")
        if not isinstance(pids, list) or not pids:
            self._fail("没有选择任何进程")
            return
        if len(pids) > MAX_END_TARGETS:
            self._fail(f"一次最多处理 {MAX_END_TARGETS} 个进程")
            return

        graceful = payload.get("graceful") is not False
        results = []
        ended = 0
        for raw in pids:
            try:
                pid = int(raw)
            except (TypeError, ValueError):
                results.append({"ok": False, "pid": 0, "message": "进程号不合法", "forced": False})
                continue

            item = self.app.lookup(pid)
            if item is None:
                results.append({"ok": False, "pid": pid,
                                "message": "不在本次扫描结果里，跳过", "forced": False})
                continue
            if not item.get("canEnd"):
                results.append({"ok": False, "pid": pid,
                                "message": "读不到创建时间，没法确认身份，跳过",
                                "forced": False})
                continue

            # 服务器用自己记下来的创建时间去核对，客户端传什么都不算数
            outcome = killer.end_one(pid, float(item.get("started") or 0.0), graceful=graceful)
            results.append(outcome)
            if outcome.get("ok"):
                ended += 1

        self._ok({
            "ended": ended,
            "total": len(results),
            "results": results,
        })

    def _do_reveal(self, payload: dict) -> None:
        target = str(payload.get("path") or "")
        if not target or not os.path.exists(target):
            self._fail("路径不存在")
            return
        try:
            if os.path.isdir(target):
                os.startfile(target)  # noqa: S606
            else:
                os.startfile(os.path.dirname(target))  # noqa: S606
            self._ok({"path": target})
        except Exception as exc:
            self._fail(f"打开失败：{exc}")


def create_server(app: SweepApp, host: str, port: int, retries: int = 8):
    return _create_server(app, host, port, Handler, WEB_DIR, retries=retries)
