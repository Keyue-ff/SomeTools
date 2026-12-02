#!/usr/bin/env python
"""SomeTools 总控制台 —— 启动入口。

    python console.py                 # 起服务并打开控制台页面
    python console.py --no-browser    # 只起服务（开机自启用这个）
    python console.py --port 7799     # 换端口
"""

from __future__ import annotations

import argparse
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser

from core.manifest import Manifest, ManifestError, ensure_dirs
from core.runner import ToolError
from core.server import ConsoleApp, create_server

BANNER = """
  SomeTools · 总控制台
  ────────────────────────────────────────────
  控制台地址   {url}
  工具数量     {count} 个（运行中 {running} 个）
  日志目录     {logs}
  按 Ctrl+C 退出（工具会继续在后台运行）
"""


def _stdout(text: str = "") -> None:
    try:
        print(text, flush=True)
    except Exception:
        pass


def _already_running(host: str, port: int) -> bool:
    url = f"http://{host}:{port}/"
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(url, method="GET"), timeout=0.8) as resp:
            body = resp.read(4096).decode("utf-8", "replace")
            return resp.status == 200 and "SomeTools" in body
    except Exception:
        return False


def _autostart_tools(app: ConsoleApp) -> None:
    time.sleep(0.8)
    for tool in list(app.manifest.tools):
        if not tool.get("autoStart") or not tool.get("enabled", True):
            continue
        try:
            if not app.runner.status(tool)["running"]:
                app.runner.start(tool)
                _stdout(f"  · 已随控制台启动：{tool['name']}")
        except ToolError as exc:
            _stdout(f"  · 随控制台启动失败（{tool['name']}）：{exc}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SomeTools 总控制台")
    parser.add_argument("--host", default=None, help="监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=None, help="监听端口，默认取 config/tools.json")
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    parser.add_argument("--force", action="store_true", help="忽略已有实例，强行再起一个")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        # 终端里跟随控制台代码页（中文不乱码），重定向到文件时统一用 UTF-8
        for stream in (sys.stdout, sys.stderr):
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
    except Exception:
        pass

    args = build_parser().parse_args(argv)
    ensure_dirs()

    try:
        manifest = Manifest()
    except ManifestError as exc:
        _stdout(f"清单读取失败：{exc}")
        return 2

    host = args.host or manifest.console.get("host") or "127.0.0.1"
    port = args.port or int(manifest.console.get("port") or 7788)

    if not args.force and _already_running(host, port):
        url = f"http://{host}:{port}/"
        _stdout(f"控制台已经在运行：{url}")
        if not args.no_browser:
            webbrowser.open(url)
        return 0

    app = ConsoleApp(manifest)
    try:
        server = create_server(app, host, port)
    except ToolError as exc:
        _stdout(str(exc))
        return 2

    url = f"http://{app.host}:{app.port}/"
    running = sum(1 for row in app.runner.status_all() if row.get("running"))
    _stdout(BANNER.format(url=url, count=len(manifest.tools), running=running, logs=str(app.system_info()["logDir"])))
    threading.Thread(target=_autostart_tools, args=(app,), daemon=True).start()

    open_browser = manifest.console.get("openBrowser", True) and not args.no_browser
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        _stdout("\n控制台已退出（工具仍在后台运行）。")
    finally:
        try:
            server.server_close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
