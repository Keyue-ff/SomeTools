"""本地 HTTP 服务：查询 / 结束 API + 单页界面。

一条硬规矩：**只允许结束本次查询结果里出现过的进程，而且要核对身份**。

结束接口要带 queryId——从查到用户点「结束」之间隔了几秒到几分钟，
原来的进程可能已经退出、PID 被新进程继承了，这时候按 PID 杀会杀错人。
所以 queryId 对不上就整批拒绝；queryId 对上了，服务器自己拿 Restart Manager
记下来的创建时间去核对每一个 pid，对不上的**跳过那一个**，其余照做。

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

from ._kit import BaseHandler, create_server as _create_server, pick_folder
from ._syskit import end_one
from . import locker

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
VERSION = "1.0"

MAX_END_TARGETS = 200


class UnlockApp:
    def __init__(self, port: int = 8980, host: str = "127.0.0.1"):
        self.port = port
        self.host = host
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.started = time.time()
        self.server = None
        self.lock = threading.RLock()
        # 最近一次**成功**查询的结果。结束操作只认这里面的进程。
        self.result: dict = {}
        self.query_id = ""

    def status(self) -> dict:
        with self.lock:
            result = dict(self.result or {})
        return {
            "name": "FileUnlock 文件解锁",
            "version": VERSION,
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "home": os.environ.get("USERPROFILE") or "",
            "path": result.get("path") or "",
            "queriedAt": result.get("queriedAt") or 0,
            "counts": dict(result.get("counts") or {}),
            "limits": {
                "maxPathChars": locker.MAX_PATH_CHARS,
                "maxFiles": locker.MAX_FILES,
                "timeBudget": locker.TIME_BUDGET,
                "maxFilesCeiling": locker.MAX_FILES_CEILING,
                "timeBudgetCeiling": locker.TIME_BUDGET_CEILING,
                "workers": locker.WORKERS,
                "batch": locker.BATCH,
            },
            # 界面上那两档选择由服务端给，前端不写死一份
            "presets": {
                "maxFiles": list(locker.FILE_PRESETS),
                "timeBudget": list(locker.TIME_PRESETS),
            },
            "sessions": locker.session_stats(),
        }

    def do_query(self, path: str, max_files=None, time_budget=None) -> dict:
        """查一次。路径不合用时**把旧结果清掉**——界面上已经看不到那份结果了，
        就不该还留着能结束它的 queryId。"""
        try:
            result = locker.query(path, max_files, time_budget)
        except (locker.PathRejected, locker.RestartManagerError):
            with self.lock:
                self.result = {}
                self.query_id = ""
            raise
        with self.lock:
            self.query_id = uuid.uuid4().hex
            self.result = result
        result["queryId"] = self.query_id
        return result

    def lookup(self, pid: int) -> dict | None:
        """本次查询里有没有这个 pid。"""
        with self.lock:
            for item in (self.result or {}).get("holders") or []:
                if int(item.get("pid") or 0) == int(pid):
                    return item
        return None


class Handler(BaseHandler):
    server_version = "FileUnlock/" + VERSION

    # -- GET ----------------------------------------------------------
    def route_get(self, path: str, query: dict) -> None:
        if path == "/api/status":
            self._ok(self.app.status())
        elif path == "/api/query":
            # 结果和它的 queryId 必须一起读——分两次读会拿到「A 的结果 + B 的 id」，
            # 拿这个组合去结束进程会认错人
            with self.app.lock:
                result = dict(self.app.result or {})
                query_id = self.app.query_id
            if result:
                result["queryId"] = query_id
            self._ok(result)
        else:
            self._fail("未找到该接口", 404)

    # -- POST ---------------------------------------------------------
    def route_post(self, path: str, payload: dict) -> None:
        if path == "/api/query":
            self._do_query(payload)
        elif path == "/api/end":
            self._do_end(payload)
        elif path == "/api/pick":
            # 弹系统对话框选目录；文件路径直接粘。取消时返回空串。
            self._ok({"path": pick_folder("选择要查的目录")})
        elif path == "/api/quit":
            self._ok({"message": "正在退出"})
            threading.Thread(target=self._shutdown, daemon=True).start()
        else:
            self._fail("未找到该接口", 404)

    # -- 具体动作 -----------------------------------------------------
    def _do_query(self, payload: dict) -> None:
        try:
            self._ok(self.app.do_query(
                str(payload.get("path") or ""),
                payload.get("maxFiles"),
                payload.get("timeBudget"),
            ))
        except (locker.PathRejected, locker.RestartManagerError) as exc:
            # 路径不存在 / 网络路径 / 太长：明说原因，别报 500
            self._fail(str(exc), 400)
        except Exception as exc:
            self._fail(f"查询失败：{exc}", 500)

    def _do_end(self, payload: dict) -> None:
        if payload.get("confirm") is not True:
            self._fail("必须带上明确确认（confirm=true）才会结束进程")
            return

        query_id = str(payload.get("queryId") or "")
        if not query_id or query_id != self.app.query_id:
            self._fail("查询结果已经变了，请重新查询再确认")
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
                                "message": "不在本次查询结果里，跳过", "forced": False})
                continue
            if not item.get("canEnd"):
                results.append({"ok": False, "pid": pid,
                                "message": item.get("endBlocked")
                                or "读不到创建时间，没法确认身份，跳过",
                                "forced": False})
                continue

            # 服务器用自己记下来的创建时间去核对，客户端传什么都不算数
            outcome = end_one(pid, float(item.get("started") or 0.0), graceful=graceful)
            results.append(outcome)
            if outcome.get("ok"):
                ended += 1

        self._ok({
            "ended": ended,
            "total": len(results),
            "results": results,
        })


def create_server(app: UnlockApp, host: str, port: int, retries: int = 8):
    return _create_server(app, host, port, Handler, WEB_DIR, retries=retries)
