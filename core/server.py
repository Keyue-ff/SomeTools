"""本地 HTTP 服务：命令卡片 + 单页界面。

鉴权、Host/Origin 校验、静态服务这些外壳在 `_kit.py`（由 _meta/kit.py 分发），
这里只管路由和业务。
"""

from __future__ import annotations

import os
import platform
import re
import secrets
import socket
import threading
import time
import urllib.parse
from pathlib import Path

from . import runner, store
from ._kit import BaseHandler, create_server as _create_server, pick_folder

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
VERSION = "1.2"


def _public(snippet: dict) -> dict:
    """给前端看的那份：多带一个算好的绝对路径。

    界面不用自己拼路径，「上次跑在哪个目录」也直接能显示。
    """
    return {**snippet, "cwdPath": str(store.resolve_cwd(snippet.get("cwd")))}


class BoxApp:
    def __init__(self, port: int = 8920, host: str = "127.0.0.1"):
        self.port = port
        self.host = host
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.job = runner.RunJob()
        self.started = time.time()
        self.server = None
        # 清单里新增的内置命令补进 snippets.json（用户改过的那份不动）
        try:
            added = store.sync_builtins()
        except Exception:
            added = 0
        if added:
            print(f"[INFO] 补进 {added} 条新的内置命令", flush=True)

    def status(self) -> dict:
        data = store.load()
        return {
            "name": "SnippetBox 命令面板",
            "version": VERSION,
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "count": len(store.cards(data)),
            "workspace": str(store.WORKSPACE),
            "running": self.job.snapshot()["running"],
        }


class Handler(BaseHandler):
    server_version = "SnippetBox/" + VERSION

    # -- GET ----------------------------------------------------------
    def route_get(self, path: str, query: dict) -> None:
        if path == "/api/status":
            self._ok(self.app.status())
        elif path == "/api/snippets":
            data = store.load()
            self._ok({
                "snippets": [_public(s) for s in store.cards(data)],
                "history": data["history"],
            })
        elif path == "/api/run":
            self._ok(self.app.job.snapshot())
        else:
            match = re.fullmatch(r"/api/snippets/([^/]+)/bat", path)
            if match:
                self._serve_bat(urllib.parse.unquote(match.group(1)))
                return
            self._fail("未找到该接口", 404)

    def _serve_bat(self, tid: str) -> None:
        snippet = store.get(tid)
        if not snippet:
            self._fail("没有这条命令", 404)
            return
        body = runner.export_bat(snippet)
        self._download(body.encode("utf-8"), f"{tid}.bat".replace("/", "_"),
                       "application/octet-stream")

    # -- POST ---------------------------------------------------------
    def route_post(self, path: str, payload: dict) -> None:
        if path == "/api/snippets":
            snippet = store.upsert(payload)
            self._ok({"snippet": _public(snippet)})
        elif path == "/api/run/stop":
            self.app.job.stop()
            self._ok({"state": "stopping"})
        elif path == "/api/pick-folder":
            self._ok({"path": pick_folder("选择命令的工作目录")})
        elif path == "/api/reveal":
            self._do_reveal(payload)
        elif path == "/api/quit":
            self._ok({"message": "正在退出"})
            threading.Thread(target=self._shutdown, daemon=True).start()
        else:
            match = re.fullmatch(r"/api/snippets/([^/]+)/(run|delete|cwd)", path)
            if not match:
                self._fail("未找到该接口", 404)
                return
            tid, action = urllib.parse.unquote(match.group(1)), match.group(2)
            if action == "delete":
                if not store.delete(tid):
                    self._fail("没有这条命令", 404)
                    return
                self._ok({"deleted": tid})
                return
            if action == "cwd":
                self._do_set_cwd(tid, payload)
                return
            self._do_run(tid, payload)

    def _do_set_cwd(self, tid: str, payload: dict) -> None:
        """卡片上直接改工作目录——不用进「编辑」弹窗。"""
        cwd = str(payload.get("cwd") or "").strip()
        if not cwd:
            self._fail("工作目录不能为空")
            return
        try:
            snippet = store.set_cwd(tid, cwd)
        except KeyError:
            self._fail("没有这条命令", 404)
            return
        except ValueError as exc:
            self._fail(str(exc))
            return
        self._ok({"snippet": _public(snippet)})

    def _do_run(self, tid: str, payload: dict) -> None:
        snippet = store.get(tid)
        if not snippet:
            self._fail("没有这条命令", 404)
            return
        if snippet.get("danger") and payload.get("confirm") is not True:
            self._fail("这条命令被标记为危险操作，需要明确确认")
            return
        try:
            self.app.job.start(snippet, payload.get("params") or {})
        except RuntimeError as exc:
            self._fail(str(exc))
            return
        self._ok({"state": "running"})

    def _do_reveal(self, payload: dict) -> None:
        target = str(payload.get("path") or "")
        if not target or not os.path.exists(target):
            self._fail("路径不存在")
            return
        try:
            os.startfile(target)  # noqa: S606
            self._ok({"path": target})
        except Exception as exc:
            self._fail(f"打开失败：{exc}")


def create_server(app: BoxApp, host: str, port: int, retries: int = 8):
    return _create_server(app, host, port, Handler, WEB_DIR, retries=retries)
