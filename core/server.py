"""本地 HTTP 服务：体检报告 + 单页界面。"""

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

from . import checks, envops, mirrors

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.json"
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
        self.server: ThreadingHTTPServer | None = None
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


class Handler(BaseHTTPRequestHandler):
    server_version = "DevDoctor/" + VERSION
    protocol_version = "HTTP/1.1"
    app: DoctorApp

    def log_message(self, fmt: str, *args) -> None:
        if os.environ.get("DEVDOCTOR_VERBOSE"):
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
        if 0 < length <= 1_000_000:
            try:
                self.rfile.read(length)
            except Exception:
                pass

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > 1_000_000:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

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
        except Exception as exc:
            self._fail(f"服务端异常：{exc}", 500)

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
                self._ok({"path": pick_folder()})
            elif path == "/api/reveal":
                self._do_reveal(payload)
            elif path == "/api/quit":
                self._ok({"message": "正在退出"})
                threading.Thread(target=self._shutdown, daemon=True).start()
            else:
                self._fail("未找到该接口", 404)
        except Exception as exc:
            self._fail(f"操作失败：{exc}", 500)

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
        "$d.Description='选择要体检的项目目录';"
        "if($d.ShowDialog() -eq 'OK'){Write-Output $d.SelectedPath}"
    )
    import subprocess

    try:
        done = subprocess.run(["powershell", "-NoProfile", "-STA", "-Command", script],
                              capture_output=True, timeout=180, creationflags=0x08000000)
    except Exception as exc:
        raise RuntimeError(f"打开目录选择失败：{exc}")
    return done.stdout.decode("utf-8", "replace").strip()


def create_server(app: DoctorApp, host: str, port: int, retries: int = 8) -> ThreadingHTTPServer:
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
