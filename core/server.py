"""本地 HTTP 服务：命令卡片 + 单页界面。"""

from __future__ import annotations

import json
import os
import platform
import secrets
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import runner, store

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'"
)
VERSION = "1.0"


class BoxApp:
    def __init__(self, port: int = 8920, host: str = "127.0.0.1"):
        self.port = port
        self.host = host
        self.base = f"http://{host}:{port}"
        self.token = secrets.token_urlsafe(24)
        self.job = runner.RunJob()
        self.started = time.time()
        self.server: ThreadingHTTPServer | None = None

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
            "count": len(data["snippets"]),
            "workspace": str(store.WORKSPACE),
            "running": self.job.snapshot()["running"],
        }


class Handler(BaseHTTPRequestHandler):
    server_version = "SnippetBox/" + VERSION
    protocol_version = "HTTP/1.1"
    app: BoxApp

    def log_message(self, fmt: str, *args) -> None:
        if os.environ.get("SBOX_VERBOSE"):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _ok(self, data=None, **extra) -> None:
        payload = {"ok": True}
        if data is not None:
            payload["data"] = data
        payload.update(extra)
        self._json(200, payload)

    def _fail(self, message: str, status: int = 400) -> None:
        self._json(status, {"ok": False, "error": message})

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        if not host:
            return True
        name = host.split(":")[0]
        return name in ("127.0.0.1", "localhost", "[::1]", "::1") or name == self.app.host.lower()

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return origin.rstrip("/").lower() == self.app.base.lower()

    def _auth_ok(self) -> bool:
        provided = self.headers.get("X-Auth-Token") or ""
        return bool(provided) and secrets.compare_digest(provided, self.app.token)

    def _drain(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return
        if 0 < length <= 4_000_000:
            try:
                self.rfile.read(length)
            except Exception:
                pass

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > 4_000_000:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

    # -- GET ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._fail("主机名不合法", 403)
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)

        if path in ("/", "/index.html"):
            self._serve_index()
            return
        if path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return
        if not path.startswith("/api/"):
            self._fail("未找到该资源", 404)
            return
        if not self._auth_ok():
            self._fail("鉴权失败：缺少或错误的 X-Auth-Token", 401)
            return

        try:
            if path == "/api/status":
                self._ok(self.app.status())
            elif path == "/api/snippets":
                data = store.load()
                self._ok({"snippets": data["snippets"], "history": data["history"]})
            elif path == "/api/run":
                self._ok(self.app.job.snapshot())
            else:
                m = __import__("re").fullmatch(r"/api/snippets/([^/]+)/(bat|run)", path)
                if m and m.group(2) == "bat":
                    self._serve_bat(urllib.parse.unquote(m.group(1)))
                    return
                self._fail("未找到该接口", 404)
        except Exception as exc:
            self._fail(f"服务端异常：{exc}", 500)

    def _serve_bat(self, tid: str) -> None:
        snippet = store.get(tid)
        if not snippet:
            self._fail("没有这条命令", 404)
            return
        body = runner.export_bat(snippet)
        name = f"{tid}.bat".replace("/", "_")
        self._send(200, body.encode("utf-8"), "application/octet-stream", extra={
            "Content-Disposition": f'attachment; filename="{name}"',
        })

    # -- POST ---------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok() or not self._origin_ok():
            self._drain()
            self._fail("请求来源校验失败", 403)
            return
        if not self._auth_ok():
            self._drain()
            self._fail("鉴权失败：缺少或错误的 X-Auth-Token", 401)
            return

        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        payload = self._read_json()

        try:
            if path == "/api/snippets":
                try:
                    snippet = store.upsert(payload)
                except ValueError as exc:
                    self._fail(str(exc))
                    return
                self._ok({"snippet": snippet})
            elif path == "/api/run/stop":
                self.app.job.stop()
                self._ok({"state": "stopping"})
            elif path == "/api/pick-folder":
                self._ok({"path": pick_folder()})
            elif path == "/api/reveal":
                self._do_reveal(payload)
            elif path == "/api/quit":
                self._ok({"message": "正在退出"})
                threading.Thread(target=self._shutdown, daemon=True).start()
            else:
                import re

                m = re.fullmatch(r"/api/snippets/([^/]+)/(run|delete)", path)
                if not m:
                    self._fail("未找到该接口", 404)
                    return
                tid, action = urllib.parse.unquote(m.group(1)), m.group(2)
                if action == "delete":
                    if not store.delete(tid):
                        self._fail("没有这条命令", 404)
                        return
                    self._ok({"deleted": tid})
                    return
                self._do_run(tid, payload)
        except Exception as exc:
            self._fail(f"操作失败：{exc}", 500)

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

    # -- 静态 ---------------------------------------------------------
    def _serve_index(self) -> None:
        try:
            html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        except OSError:
            self._fail("界面文件缺失：web/index.html", 500)
            return
        html = html.replace("{{APP_TOKEN}}", self.app.token).replace("{{APP_BASE}}", self.app.base)
        self._send(200, html.encode("utf-8"), CONTENT_TYPES[".html"], extra={"Content-Security-Policy": CSP})

    def _serve_static(self, name: str) -> None:
        target = (WEB_DIR / Path(name).name).resolve()
        if not str(target).startswith(str(WEB_DIR.resolve())) or not target.is_file():
            self._fail("未找到该资源", 404)
            return
        try:
            body = target.read_bytes()
        except OSError:
            self._fail("读取资源失败", 500)
            return
        self._send(200, body, CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream"))

    def _shutdown(self) -> None:
        time.sleep(0.25)
        if self.app.server is not None:
            self.app.server.shutdown()


def pick_folder() -> str:
    if sys.platform != "win32":
        raise RuntimeError("当前系统不支持目录选择")
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "$d=New-Object System.Windows.Forms.FolderBrowserDialog;"
        "$d.Description='选择命令的工作目录';"
        "if($d.ShowDialog() -eq 'OK'){Write-Output $d.SelectedPath}"
    )
    import subprocess

    try:
        done = subprocess.run(["powershell", "-NoProfile", "-STA", "-Command", script],
                              capture_output=True, timeout=180, creationflags=0x08000000)
    except Exception as exc:
        raise RuntimeError(f"打开目录选择失败：{exc}")
    return done.stdout.decode("utf-8", "replace").strip()


def create_server(app: BoxApp, host: str, port: int, retries: int = 8) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"app": app})
    last: Exception | None = None
    for _ in range(retries):
        try:
            server = ThreadingHTTPServer((host, port), handler)
            server.daemon_threads = True
            app.server = server
            app.port = port
            app.base = f"http://{host}:{port}"
            return server
        except OSError as exc:
            last = exc
            port += 1
            time.sleep(0.2)
    raise RuntimeError(f"无法监听 {host}:{port} — {last}")
