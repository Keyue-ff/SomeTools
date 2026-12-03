"""toolbox kit —— 工具箱各工具共用的本地服务外壳。

每个工具都是「绑 127.0.0.1、令牌鉴权、校验 Host/Origin、服务静态页」，
这套东西以前在 5 个 server.py 里各抄一份（约 67% 逐字重复）。
改一处安全策略要改 5 处，漏一个就有一个工具带着旧策略跑，而且不会报错。

**这是母本**。各工具 `core/_kit.py` 是它的分发副本：

    python _meta/sync_kit.py --check    # 看有没有漂移
    python _meta/sync_kit.py            # 把母本同步下去

故意用「复制分发」而不是「共享导入」——工具必须能单独拷走运行，
不能依赖 `../_kit` 这种上一级路径。
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

IS_WINDOWS = sys.platform.startswith("win")
CREATE_NO_WINDOW = 0x08000000

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'"
)

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}

MAX_JSON_BODY = 4_000_000


class BaseHandler(BaseHTTPRequestHandler):
    """路由之外的东西全在这里。

    子类只需要实现 route_get(path, query) 和 route_post(path, payload)，
    并用 self._ok / self._fail / self._send 回包。
    """

    protocol_version = "HTTP/1.1"
    server_version = "ToolboxTool/1.0"

    app = None            # create_server 注入：需要 .token / .host / .base
    web_dir: Path | None = None
    csp: str = CSP

    # -- 子类实现 -----------------------------------------------------
    def route_get(self, path: str, query: dict) -> None:
        self._fail("未找到该接口", 404)

    def route_post(self, path: str, payload: dict) -> None:
        self._fail("未找到该接口", 404)

    # -- 日志 ---------------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:
        verbose = os.environ.get("TOOLBOX_VERBOSE") or os.environ.get("SBOX_VERBOSE")
        if verbose:
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # -- 回包 ---------------------------------------------------------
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
            # 浏览器刷新/切页会提前断开，属正常，别打栈
            self.close_connection = True

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _ok(self, data=None, **extra) -> None:
        payload = {"ok": True}
        if data is not None:
            payload["data"] = data
        extra.pop("ok", None)
        payload.update(extra)
        self._json(200, payload)

    def _fail(self, message: str, status: int = 400) -> None:
        self._json(status, {"ok": False, "error": message})

    def _download(self, body: bytes, filename: str, ctype: str = "application/octet-stream") -> None:
        self._send(200, body, ctype, extra={"Content-Disposition": f'attachment; filename="{filename}"'})

    # -- 安全 ---------------------------------------------------------
    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        if not host:
            return True
        name = host.split(":")[0]
        local = ("127.0.0.1", "localhost", "[::1]", "::1")
        return name in local or (self.app is not None and name == self.app.host.lower())

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return self.app is not None and origin.rstrip("/").lower() == self.app.base.lower()

    def _auth_ok(self) -> bool:
        provided = self.headers.get("X-Auth-Token") or ""
        return bool(provided) and self.app is not None and secrets.compare_digest(provided, self.app.token)

    # -- 请求体 -------------------------------------------------------
    def _drain(self) -> None:
        """提前拒绝时把请求体读掉，否则 Windows 会以 RST 丢掉错误响应。"""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return
        if 0 < length <= MAX_JSON_BODY:
            try:
                self.rfile.read(length)
            except Exception:
                pass

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > MAX_JSON_BODY:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

    # -- 分发 ---------------------------------------------------------
    def _split(self) -> tuple[str, dict]:
        parsed = urllib.parse.urlsplit(self.path)
        return urllib.parse.unquote(parsed.path), urllib.parse.parse_qs(parsed.query)

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._fail("主机名不合法", 403)
            return

        path, query = self._split()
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
            self.route_get(path, query)
        except ValueError as exc:
            self._fail(str(exc), 404)
        except RuntimeError as exc:
            self._fail(str(exc), 400)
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

        path, _query = self._split()
        payload = self._read_json()
        try:
            self.route_post(path, payload)
        except ValueError as exc:
            self._fail(str(exc), 404)
        except RuntimeError as exc:
            self._fail(str(exc), 400)
        except Exception as exc:
            self._fail(f"操作失败：{exc}", 500)

    # -- 静态 ---------------------------------------------------------
    def _serve_index(self) -> None:
        if self.web_dir is None:
            self._fail("界面目录未配置", 500)
            return
        try:
            html = (self.web_dir / "index.html").read_text(encoding="utf-8")
        except OSError:
            self._fail("界面文件缺失：web/index.html", 500)
            return
        html = html.replace("{{APP_TOKEN}}", self.app.token).replace("{{APP_BASE}}", self.app.base)
        self._send(200, html.encode("utf-8"), CONTENT_TYPES[".html"],
                   extra={"Content-Security-Policy": self.csp})

    def _serve_static(self, name: str) -> None:
        if self.web_dir is None:
            self._fail("界面目录未配置", 500)
            return
        root = self.web_dir.resolve()
        target = (root / Path(name).name).resolve()
        if not str(target).startswith(str(root)) or not target.is_file():
            self._fail("未找到该资源", 404)
            return
        try:
            body = target.read_bytes()
        except OSError:
            self._fail("读取资源失败", 500)
            return
        self._send(200, body, CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream"))

    def _shutdown(self) -> None:
        import threading

        time.sleep(0.25)
        if self.app is not None and getattr(self.app, "server", None) is not None:
            self.app.server.shutdown()


def pick_folder(title: str = "选择目录") -> str:
    """弹系统的选择文件夹对话框，省得手打路径。"""
    if not IS_WINDOWS:
        raise RuntimeError("当前系统不支持目录选择")
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "$d=New-Object System.Windows.Forms.FolderBrowserDialog;"
        f"$d.Description='{title}';"
        "if($d.ShowDialog() -eq 'OK'){Write-Output $d.SelectedPath}"
    )
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-Command", script],
            capture_output=True, timeout=180, creationflags=CREATE_NO_WINDOW,
        )
    except Exception as exc:
        raise RuntimeError(f"打开目录选择失败：{exc}")
    return done.stdout.decode("utf-8", "replace").strip()


class ToolboxServer(ThreadingHTTPServer):
    """本地服务基类：禁掉端口复用。

    Windows 上 SO_REUSEADDR 的语义和 Unix 不一样：**两个** socket 都设了
    SO_REUSEADDR 时，后来的那个能绑到已经被占用的端口上——两个进程同时监听
    一个端口，请求随机落到其中一个。Python 的 HTTPServer 默认
    allow_reuse_address = 1，正好踩这个坑。

    关掉之后，端口被占会老老实实报 WSAEADDRINUSE（10048），
    由 create_server 顺延到相邻端口，而不是和别人「共享」一个端口。
    """

    allow_reuse_address = False
    daemon_threads = True


def create_server(app, host: str, port: int, handler_cls, web_dir, retries: int = 8):
    """端口被占就顺延，并把最终的 host/port/base 写回 app。

    顺延不是静默的：会往 stdout 与 stderr 各打一行 WARN，
    控制台那边（看 logs/<id>.log）能直接看到「端口从 8890 改到了 8891」，
    不会变成一个「界面上打不开、面板上还显示已停止」的死局。
    """
    handler = type("BoundHandler", (handler_cls,), {"app": app, "web_dir": Path(web_dir)})
    last: Exception | None = None
    first = port
    for _ in range(retries):
        try:
            server = ToolboxServer((host, port), handler)
            app.server = server
            app.port = port
            app.base = f"http://{host}:{port}"
            if port != first:
                msg = (
                    f"[WARN] 端口 {first} 已被占用，本工具改用 {port}"
                    f"（实际地址 {app.base}/）"
                )
                print(msg, flush=True)
                print(msg, file=sys.stderr, flush=True)
            return server
        except OSError as exc:
            last = exc
            port += 1
            time.sleep(0.2)
    raise RuntimeError(f"无法监听 {host}:{first}（已顺延试过 {retries} 个端口）— {last}")
