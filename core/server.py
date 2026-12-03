"""本地 HTTP 服务：体检报告、软件源与环境创建。

鉴权与静态服务在 `_kit.py`（由 _meta/kit.py 分发），这里只管路由和业务。
"""

from __future__ import annotations

import json
import os
import platform
import secrets
import socket
import threading
import time
from pathlib import Path

from . import checks, envops, mirrors
from ._kit import BaseHandler, create_server as _create_server, pick_folder

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.json"
VERSION = "1.2"


def load_config() -> dict:
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def save_config(data: dict) -> None:
    try:
        CONFIG_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


class ReportJob:
    def __init__(self):
        self.lock = threading.RLock()
        self.state = "idle"
        self.report: dict | None = None
        self.error = ""
        self.started = 0.0
        self.roots = []

    def start(self, roots: list[str]) -> None:
        with self.lock:
            if self.state == "running":
                raise RuntimeError("正在体检中")
            self.state = "running"
            self.error = ""
            self.started = time.time()
            self.roots = roots
            threading.Thread(target=self._run, args=(roots,), daemon=True).start()

    def _run(self, roots: list[str]) -> None:
        try:
            report = checks.build_report(roots)
            with self.lock:
                self.report = report
                self.state = "done"
        except Exception as exc:
            with self.lock:
                self.error = f"体检异常：{exc}"
                self.state = "error"

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "state": self.state,
                "error": self.error,
                "roots": self.roots,
                "elapsed": round(time.time() - self.started, 1) if self.started else 0,
                "report": self.report,
            }


class VenvJob:
    """建虚拟环境是耗时操作（可能要装依赖），做成可轮询的后台任务。"""

    def __init__(self):
        self.lock = threading.RLock()
        self.state = "idle"
        self.log: list[str] = []
        self.result: dict | None = None
        self.error = ""
        self.started = 0.0
        self.target = ""

    def start(self, parent: str, name: str, python: str, system_site: bool, requirements: str) -> None:
        with self.lock:
            if self.state == "running":
                raise RuntimeError("正在创建环境，请稍候")
            self.state = "running"
            self.log = []
            self.result = None
            self.error = ""
            self.started = time.time()
            self.target = str(Path(parent) / (name or ".venv"))
            threading.Thread(
                target=self._run, args=(parent, name, python, system_site, requirements), daemon=True
            ).start()

    def _run(self, parent, name, python, system_site, requirements) -> None:
        def on_log(text: str) -> None:
            with self.lock:
                self.log.append(text)

        try:
            result = envops.create_venv(parent, name, python, system_site, requirements, on_log=on_log)
            with self.lock:
                self.result = result
                self.state = "done" if result.get("ok") else "error"
                self.error = result.get("error", "")
        except Exception as exc:
            with self.lock:
                self.error = f"创建异常：{exc}"
                self.state = "error"

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "state": self.state,
                "log": "\n".join(self.log),
                "result": self.result,
                "error": self.error,
                "target": self.target,
                "elapsed": round(time.time() - self.started, 1) if self.started else 0,
            }


class DoctorApp:
    def __init__(self, port: int = 8910, host: str = "127.0.0.1"):
        self.port = port
        self.host = host
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.job = ReportJob()
        self.venv_job = VenvJob()
        self.started = time.time()
        self.server = None
        config = load_config()
        self.roots = [r for r in (config.get("roots") or []) if isinstance(r, str)]
        if not self.roots:
            self.roots = checks.default_roots()

    def status(self) -> dict:
        return {
            "name": "DevDoctor 开发环境体检",
            "version": VERSION,
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "roots": self.roots,
            "state": self.job.snapshot()["state"],
        }

    def set_roots(self, roots: list[str]) -> dict:
        cleaned = []
        for raw in roots:
            path = str(raw).strip()
            if path and os.path.isdir(path) and path not in cleaned:
                cleaned.append(path)
        self.roots = cleaned or checks.default_roots()
        cfg = load_config()
        cfg["roots"] = self.roots
        save_config(cfg)
        return {"roots": self.roots}


class Handler(BaseHandler):
    server_version = "DevDoctor/" + VERSION

    # -- GET ----------------------------------------------------------
    def route_get(self, path: str, query: dict) -> None:
        if path == "/api/status":
            self._ok(self.app.status())
        elif path == "/api/report":
            self._ok(self.app.job.snapshot())
        elif path == "/api/mirrors":
            self._ok(mirrors.current())
        elif path == "/api/interpreters":
            self._ok(envops.interpreters())
        elif path == "/api/venvs":
            self._ok(envops.list_venvs(self.app.roots))
        elif path == "/api/venv/status":
            self._ok(self.app.venv_job.snapshot())
        else:
            self._fail("未找到该接口", 404)

    # -- POST ---------------------------------------------------------
    def route_post(self, path: str, payload: dict) -> None:
        if path == "/api/report/run":
            roots = payload.get("roots")
            if isinstance(roots, list):
                self.app.set_roots(roots)
            try:
                self.app.job.start(self.app.roots)
            except RuntimeError as exc:
                self._fail(str(exc))
                return
            self._ok({"state": "running", "roots": self.app.roots})
        elif path == "/api/mirrors/test":
            kind = str(payload.get("kind") or "pip")
            if kind not in ("pip", "npm"):
                self._fail("kind 只能是 pip 或 npm")
                return
            self._ok({"kind": kind, "results": mirrors.probe_all(kind)})
        elif path == "/api/mirrors/apply":
            self._apply_mirror(payload)
        elif path == "/api/venv/create":
            try:
                self.app.venv_job.start(
                    str(payload.get("parent") or ""),
                    str(payload.get("name") or ".venv"),
                    str(payload.get("python") or ""),
                    bool(payload.get("systemSite")),
                    str(payload.get("requirements") or ""),
                )
            except RuntimeError as exc:
                self._fail(str(exc))
                return
            self._ok({"state": "running"})
        elif path == "/api/roots":
            self._ok(self.app.set_roots(payload.get("roots") or []))
        elif path == "/api/pick-folder":
            self._ok({"path": pick_folder("选择要体检的项目目录")})
        elif path == "/api/reveal":
            self._do_reveal(payload)
        elif path == "/api/quit":
            self._ok({"message": "正在退出"})
            threading.Thread(target=self._shutdown, daemon=True).start()
        else:
            self._fail("未找到该接口", 404)

    def _apply_mirror(self, payload: dict) -> None:
        kind = str(payload.get("kind") or "pip")
        url = str(payload.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            self._fail("源地址必须是 http(s) 链接")
            return
        if kind == "pip":
            result = mirrors.apply_pip(url)
        elif kind == "npm":
            result = mirrors.apply_npm(url)
        else:
            self._fail("kind 只能是 pip 或 npm")
            return
        result["current"] = mirrors.current()
        self._ok(result)

    def _do_reveal(self, payload: dict) -> None:
        target = str(payload.get("path") or "")
        if not target or not os.path.exists(target):
            self._fail("路径不存在")
            return
        try:
            if os.path.isdir(target):
                os.startfile(target)  # noqa: S606
            else:
                import ctypes

                ctypes.windll.shell32.ShellExecuteW(
                    None, "open", "explorer.exe", f'/select,"{os.path.normpath(target)}"', None, 1
                )
            self._ok({"path": target})
        except Exception as exc:
            self._fail(f"打开失败：{exc}")


def create_server(app: DoctorApp, host: str, port: int, retries: int = 8):
    return _create_server(app, host, port, Handler, WEB_DIR, retries=retries)
