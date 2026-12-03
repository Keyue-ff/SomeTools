"""本地 HTTP 服务：REST API + 单页界面。

只绑 127.0.0.1，并且：
  * 页面里的令牌由服务端注入，所有 /api 请求都要带 X-Auth-Token
  * 校验 Host / Origin，挡掉 DNS 重绑定与跨站表单提交
控制台能启动任意命令，这两道闸门不能省。
"""

from __future__ import annotations

import json
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import logscope, probe, vault
from .manifest import LOG_DIR, ROOT, WEB_DIR, Manifest, ManifestError, project_path, project_relative
from .runner import Runner, ToolError, log_path, tail

IS_WINDOWS = sys.platform.startswith("win")
HAS_STARTFILE = hasattr(os, "startfile")
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}
CONSOLE_NAME = "SomeToolsConsole"
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'"
)


# --------------------------------------------------------------------------
# 自动发现：给个目录，猜出怎么启动
# --------------------------------------------------------------------------
def _relative(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


PORT_PATTERNS = (
    re.compile(r'"port"\s*:\s*"?(\d{2,5})'),
    re.compile(r"\bPORT\s*=\s*(\d{2,5})"),
    re.compile(r"--port\s+(\d{2,5})"),
    re.compile(r"\bport\s*[:=]\s*(\d{2,5})", re.I),
)


def _guess_port(workdir: Path) -> int | None:
    """只看「启动脚本 / 环境变量 / package.json」这类显式声明，
    不去翻业务配置文件——那里的数字往往不是服务端口，猜错了反而误导。"""
    candidates = [workdir / name for name in ("start.bat", "start.cmd", "start.ps1", ".env", ".env.local", "package.json")]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > 200_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pattern in PORT_PATTERNS:
            match = pattern.search(text)
            if match:
                port = int(match.group(1))
                if 80 <= port <= 65535:
                    return port
    return None


def discover(raw_dir: str) -> dict:
    workdir = project_path(raw_dir)
    if not workdir.is_dir():
        raise ToolError(f"目录不存在：{raw_dir}")

    command: list[str] = []
    kind = "app"
    note = ""

    exes: list[Path] = [p for p in workdir.glob("*.exe")]
    exes += [p for p in (workdir / "dist").glob("*.exe")] if (workdir / "dist").is_dir() else []
    venv_python = workdir / ".venv/Scripts/python.exe"
    entry_py = next(
        (workdir / name for name in ("run_desktop.py", "run.py", "main.py", "app.py")
         if (workdir / name).is_file()),
        None,
    )

    if exes:
        exes.sort(key=lambda p: -p.stat().st_size)
        command = [_relative(exes[0], workdir)]
        note = "找到可执行文件"
    elif entry_py is not None and venv_python.is_file():
        command = [_relative(venv_python, workdir), _relative(entry_py, workdir)]
        note = "找到 .venv 与 Python 入口"
    elif entry_py is not None:
        command = ["python", _relative(entry_py, workdir)]
        note = "只有 Python 入口，用系统 Python 启动"
    elif (workdir / "package.json").is_file():
        command = ["cmd", "/c", "npm", "run", "dev"]
        note = "Node 项目，暂按 npm run dev 启动"
    elif (workdir / "start.bat").is_file():
        command = ["cmd", "/c", "start.bat"]
        note = "只有批处理入口，注意它会自己再开窗口"

    port = _guess_port(workdir)
    if command and "cmd" in command[0] and "/c" in command:
        pass

    open_url = f"http://127.0.0.1:{port}/" if port else ""
    if open_url:
        kind = "web"

    notes = [note] if note else []
    if port:
        notes.append(f"端口 {port} 是从启动脚本推断的，请核对")
    if not command:
        notes.append("没找到明显的启动入口，需要手动填写启动程序")

    return {
        "name": workdir.name,
        "dir": project_relative(workdir),
        "command": command,
        "kind": kind,
        "port": port,
        "open": open_url,
        "health": f"{open_url}api/status" if open_url else "",
        "tags": [],
        "note": "；".join(notes),
    }


# --------------------------------------------------------------------------
# 开机自启（HKCU Run）
# --------------------------------------------------------------------------
def _pythonw() -> str:
    exe = Path(sys.executable)
    candidate = exe.with_name("pythonw.exe")
    return str(candidate if candidate.is_file() else exe)


def autostart_command() -> str:
    script = Path(__file__).resolve().parent.parent / "console.py"
    return f'"{_pythonw()}" "{script}" --no-browser'


def autostart_enabled() -> bool:
    if not IS_WINDOWS:
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            value, _ = winreg.QueryValueEx(key, CONSOLE_NAME)
            return bool(value)
    except OSError:
        return False


def set_autostart(enabled: bool) -> dict:
    if not IS_WINDOWS:
        raise ToolError("只有 Windows 支持开机自启")
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        if enabled:
            winreg.SetValueEx(key, CONSOLE_NAME, 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(key, CONSOLE_NAME)
            except FileNotFoundError:
                pass
    return {"enabled": enabled, "command": autostart_command() if enabled else ""}


# --------------------------------------------------------------------------
# 宿主
# --------------------------------------------------------------------------
class ConsoleApp:
    def __init__(self, manifest: Manifest):
        self.manifest = manifest
        self.runner = Runner(manifest)
        self.token = secrets.token_urlsafe(24)
        self.started = time.time()
        self.port = int(manifest.console.get("port") or 7788)
        self.host = manifest.console.get("host") or "127.0.0.1"
        self.base = f"http://{self.host}:{self.port}"
        self.server: ThreadingHTTPServer | None = None
        self._shutdown = threading.Event()

    # -- 载荷 ---------------------------------------------------------
    def system_info(self) -> dict:
        return {
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "port": self.port,
            "url": self.base + "/",
            "psutil": probe.HAS_PSUTIL,
            "autostart": autostart_enabled(),
            "logDir": str(LOG_DIR),
        }

    def state_payload(self) -> dict:
        statuses = {row["id"]: row for row in self.runner.status_all()}
        tools = []
        for tool in self.manifest.tools:
            tools.append({
                "tool": tool,
                "status": statuses.get(tool["id"]) or {"id": tool["id"], "state": "error", "running": False},
            })
        return {"console": self.system_info(), "tools": tools}

    def vault_state(self) -> dict:
        """配置中心：当前有哪些配置文件管着、过去留了哪些快照。"""
        return {
            "files": vault.collect(self.manifest),
            "snapshots": vault.snapshots(),
            "dir": str(vault.VAULT_DIR),
        }


# --------------------------------------------------------------------------
# Handler
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "SomeTools/1.0"
    protocol_version = "HTTP/1.1"
    app: ConsoleApp  # 由 create_server 注入

    # -- 工具方法 -----------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:  # 安静一点
        if os.environ.get("SOMETOOLS_VERBOSE"):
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
            # 浏览器提前断开（刷新、切页）很正常，别把栈打出来
            self.close_connection = True

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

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
        if name in ("127.0.0.1", "localhost", "[::1]", "::1"):
            return True
        return name == self.app.host.lower()

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return origin.rstrip("/").lower() == self.app.base.lower()

    def _auth_ok(self) -> bool:
        provided = self.headers.get("X-Auth-Token") or ""
        return bool(provided) and secrets.compare_digest(provided, self.app.token)

    def _drain(self) -> None:
        """提前拒绝时把请求体读掉，否则 Windows 会以 RST 丢掉错误响应。"""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return
        if 0 < length <= 2_000_000:
            try:
                self.rfile.read(length)
            except Exception:
                pass

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > 2_000_000:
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
        query = urllib.parse.parse_qs(parsed.query)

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
            if path == "/api/state":
                self._ok(self.app.state_payload())
            elif path == "/api/system":
                self._ok(self.app.system_info())
            elif path == "/api/config/export":
                self._serve_config_export()
            elif path == "/api/vault/state":
                self._ok(self.app.vault_state())
            elif path == "/api/vault/diff":
                self._ok(vault.diff(
                    (query.get("a") or [""])[0],
                    (query.get("b") or [""])[0],
                ))
            elif path == "/api/logs/sources":
                self._ok(logscope.sources(self.app.manifest))
            elif path == "/api/logs/tail":
                self._ok(logscope.collect(
                    self.app.manifest,
                    (query.get("sources") or [""])[0].split(",") if (query.get("sources") or [""])[0] else None,
                    (query.get("filter") or [""])[0],
                    int((query.get("limit") or ["400"])[0]),
                ))
            elif path == "/api/logs/export":
                self._serve_log_export(
                    (query.get("sources") or [""])[0].split(",") if (query.get("sources") or [""])[0] else None,
                    (query.get("filter") or [""])[0],
                )
            elif (match := re.fullmatch(r"/api/tools/([^/]+)/logs", path)):
                self._serve_logs(match.group(1), query)
            else:
                self._fail("未找到该接口", 404)
        except Exception as exc:  # pragma: no cover
            self._fail(f"服务端异常：{exc}", 500)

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
        manifest = self.app.manifest
        runner = self.app.runner

        try:
            if path == "/api/config/import":
                self._import_config(payload)
                return

            if path == "/api/vault/snapshot":
                self._ok(vault.snapshot(manifest))
                return

            if path == "/api/vault/restore":
                self._ok(vault.restore(
                    str(payload.get("snapshot") or ""),
                    str(payload.get("arc") or ""),
                    manifest,
                ))
                return

            if path == "/api/logs/sources":
                self._ok(logscope.add_source(str(payload.get("path") or "")))
                return

            if path == "/api/logs/sources/remove":
                self._ok({"removed": logscope.remove_source(str(payload.get("id") or ""))})
                return

            if path in ("/api/tools/all/start", "/api/tools/all/stop"):
                results = runner.start_all() if path.endswith("start") else runner.stop_all()
                self._ok(results)
                return

            if path == "/api/tools":
                tool = manifest.upsert(payload)
                self._ok({"tool": tool, "status": runner.status(tool)})
                return

            if path == "/api/discover":
                self._ok(discover(str(payload.get("dir") or "")))
                return

            if path == "/api/pick-folder":
                self._ok({"path": pick_folder()})
                return

            if path == "/api/console/autostart":
                self._ok(set_autostart(bool(payload.get("enabled"))))
                return

            if path == "/api/console/quit":
                self._ok({"message": "控制台正在退出"})
                threading.Thread(target=self._shutdown_console, daemon=True).start()
                return

            match = re.fullmatch(r"/api/tools/([^/]+)(?:/(start|stop|restart|update|delete|autostart|reveal))?", path)
            if not match:
                self._fail("未找到该接口", 404)
                return
            tid, action = match.group(1), match.group(2) or ""
            tool = manifest.get(tid)
            if tool is None:
                self._fail(f"没有这个工具：{tid}", 404)
                return

            if action == "reveal":
                target = Path(tool["dir"])
                if not target.is_dir():
                    self._fail(f"目录不存在：{target}")
                    return
                if HAS_STARTFILE:
                    os.startfile(str(target))  # noqa: S606
                else:
                    subprocess.Popen(["explorer", str(target)])
                self._ok({"path": str(target)})
            elif action == "start":
                self._ok({"status": runner.start(tool)})
            elif action == "stop":
                self._ok({"status": runner.stop(tool)})
            elif action == "restart":
                self._ok({"status": runner.restart(tool)})
            elif action == "update":
                merged = dict(payload)
                updated = manifest.upsert(merged, tid)
                self._ok({"tool": updated, "status": runner.status(updated)})
            elif action == "autostart":
                tool["autoStart"] = bool(payload.get("autoStart"))
                manifest.save()
                self._ok({"tool": tool})
            elif action == "delete":
                if runner.status(tool)["running"]:
                    self._fail("请先停止这个工具再删除")
                    return
                manifest.delete(tid)
                self._ok({"id": tid})
            else:
                self._fail("未找到该接口", 404)
        except (ManifestError, ToolError, vault.VaultError) as exc:
            self._fail(str(exc))
        except Exception as exc:  # pragma: no cover
            self._fail(f"操作失败：{exc}", 500)

    # -- 具体响应 -----------------------------------------------------
    # -- 配置打包 -----------------------------------------------------
    CONFIG_FILES = ("config.json", "snippets.json", "sorter.json")

    def _serve_config_export(self) -> None:
        """把控制台清单和各工具自己的配置打成 zip。只收录工具箱自有组件。"""
        import base64
        import io
        import zipfile

        buf = io.BytesIO()
        included = []
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            manifest_path = ROOT / "config" / "tools.json"
            if manifest_path.is_file():
                zf.write(manifest_path, "tools.json")
                included.append("tools.json")

            for tool in self.app.manifest.tools:
                if tool.get("origin") == "external":
                    continue           # 外部项目的配置不碰，可能有密钥
                folder = Path(tool["dir"])
                for name in self.CONFIG_FILES:
                    path = folder / name
                    if path.is_file():
                        arc = f"{tool['id']}/{name}"
                        zf.write(path, arc)
                        included.append(arc)

            readme = (
                "SomeTools 工具箱配置备份\n"
                f"导出时间：{time.strftime('%Y-%m-%d %H:%M:%S')}\n\n"
                "包含：\n  tools.json（工具清单）\n" +
                "".join(f"  {x}\n" for x in included if x != "tools.json") +
                "\n不包含：外部项目的配置、日志、扫描结果、任何密钥。\n"
            )
            zf.writestr("README.txt", readme)

        body = buf.getvalue()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self._send(200, body, "application/zip", extra={
            "Content-Disposition": f'attachment; filename="sometools-config-{stamp}.zip"',
        })

    def _serve_log_export(self, selected: list[str] | None, pattern: str) -> None:
        """把聚合出来的日志导成一份纯文本。"""
        try:
            body = logscope.export(self.app.manifest, selected, pattern)
        except logscope.LogScopeError as exc:
            self._fail(str(exc))
            return
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self._send(200, body.encode("utf-8"), "text/plain; charset=utf-8", extra={
            "Content-Disposition": f'attachment; filename="sometools-logs-{stamp}.txt"',
        })

    def _import_config(self, payload: dict) -> None:
        """只接受白名单内的条目：<工具id>/<config|snippets|sorter>.json。"""
        import base64
        import io
        import zipfile

        raw = payload.get("data")
        if not isinstance(raw, str) or not raw:
            self._fail("缺少文件内容")
            return
        try:
            blob = base64.b64decode(raw, validate=True)
        except Exception:
            self._fail("内容不是合法的 base64")
            return
        if len(blob) > 8 * 1024 * 1024:
            self._fail("压缩包太大（上限 8 MB）")
            return

        known = {t["id"]: t for t in self.app.manifest.tools if t.get("origin") != "external"}
        allowed = set(self.CONFIG_FILES)
        written, skipped = [], []

        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                names = zf.namelist()
                if "tools.json" in names:
                    self._fail("清单本身不在导入范围内，请手动替换 config/tools.json 后重启")
                    return
                for name in names:
                    parts = name.replace("\\", "/").split("/")
                    if len(parts) != 2 or parts[1] not in allowed:
                        skipped.append(name)
                        continue
                    tool = known.get(parts[0])
                    if not tool:
                        skipped.append(name)
                        continue
                    folder = Path(tool["dir"])
                    if not folder.is_dir():
                        skipped.append(name)
                        continue
                    target = folder / parts[1]
                    data = zf.read(name)
                    try:
                        json.loads(data.decode("utf-8"))
                    except Exception:
                        skipped.append(f"{name}（不是合法 JSON）")
                        continue
                    if target.is_file():
                        backup = target.with_suffix(target.suffix + ".bak")
                        try:
                            backup.write_bytes(target.read_bytes())
                        except OSError:
                            pass
                    target.write_bytes(data)
                    written.append(f"{parts[0]}/{parts[1]}")
        except zipfile.BadZipFile:
            self._fail("这不是一个有效的 zip 文件")
            return

        self._ok({"written": written, "skipped": skipped})

    def _serve_index(self) -> None:
        path = WEB_DIR / "index.html"
        try:
            html = path.read_text(encoding="utf-8")
        except OSError:
            self._fail("界面文件缺失：web/index.html", 500)
            return
        html = html.replace("{{APP_TOKEN}}", self.app.token).replace("{{APP_BASE}}", self.app.base)
        self._send(200, html.encode("utf-8"), CONTENT_TYPES[".html"],
                   extra={"Content-Security-Policy": CSP})

    def _serve_static(self, name: str) -> None:
        safe = Path(name).name
        target = (WEB_DIR / safe).resolve()
        if not str(target).startswith(str(WEB_DIR.resolve())) or not target.is_file():
            self._fail("未找到该资源", 404)
            return
        try:
            body = target.read_bytes()
        except OSError:
            self._fail("读取资源失败", 500)
            return
        self._send(200, body, CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream"))

    def _serve_logs(self, tid: str, query: dict) -> None:
        if self.app.manifest.get(tid) is None:
            self._fail("没有这个工具", 404)
            return
        try:
            lines = int((query.get("lines") or ["300"])[0])
        except ValueError:
            lines = 300
        lines = max(20, min(3000, lines))
        path = log_path(tid)
        self._ok({
            "id": tid,
            "path": str(path),
            "text": tail(path, lines),
            "size": path.stat().st_size if path.exists() else 0,
        })

    def _shutdown_console(self) -> None:
        time.sleep(0.25)
        if self.app.server is not None:
            self.app.server.shutdown()


def pick_folder() -> str:
    """弹系统的选择文件夹对话框（在服务进程里跑，本机使用时体验最好）。"""
    if not IS_WINDOWS:
        raise ToolError("当前系统不支持目录选择")
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "$d=New-Object System.Windows.Forms.FolderBrowserDialog;"
        "$d.Description='选择工具的目录';"
        "if($d.ShowDialog() -eq 'OK'){Write-Output $d.SelectedPath}"
    )
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-Command", script],
            capture_output=True,
            timeout=180,
            creationflags=0x08000000,
        )
    except Exception as exc:
        raise ToolError(f"打开目录选择失败：{exc}")
    text = done.stdout.decode("utf-8", "replace").strip()
    return text


def create_server(app: ConsoleApp, host: str, port: int, retries: int = 8) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"app": app})
    last: Exception | None = None
    for attempt in range(retries):
        try:
            server = ThreadingHTTPServer((host, port), handler)
            server.daemon_threads = True
            app.server = server
            app.port = port
            app.base = f"http://{host}:{port}"
            return server
        except OSError as exc:
            last = exc
            if port == 0:
                break
            port += 1
            time.sleep(0.2)
    raise ToolError(f"无法监听 {host}:{port} — {last}")
