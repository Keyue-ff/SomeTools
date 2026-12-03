#!/usr/bin/env python
"""SnippetBox · 命令面板 —— 启动入口。

    python snippetbox.py                 # 起服务并打开页面
    python snippetbox.py --no-browser
    python snippetbox.py --port 8921
"""

from __future__ import annotations

import argparse
import sys
import threading
import urllib.request
import webbrowser

from core.server import BoxApp, create_server

BANNER = """
  SnippetBox · 命令面板
  ────────────────────────────────────────────
  界面地址   {url}
  执行方式   默认直接 exec（不经过 shell）
  数据文件   snippets.json（和本文件同目录）
  按 Ctrl+C 退出
"""


def _out(text: str = "") -> None:
    try:
        print(text, flush=True)
    except Exception:
        pass


def _already_running(host: str, port: int) -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://{host}:{port}/", timeout=0.8) as resp:
            body = resp.read(4096).decode("utf-8", "replace")
            return resp.status == 200 and "SnippetBox" in body
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    try:
        for stream in (sys.stdout, sys.stderr):
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="SnippetBox 命令面板")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8920)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    if _already_running(args.host, args.port):
        url = f"http://{args.host}:{args.port}/"
        _out(f"SnippetBox 已经在运行：{url}")
        if not args.no_browser:
            webbrowser.open(url)
        return 0

    app = BoxApp(port=args.port, host=args.host)
    try:
        server = create_server(app, args.host, args.port)
    except RuntimeError as exc:
        _out(str(exc))
        return 2

    url = f"http://{app.host}:{app.port}/"
    _out(BANNER.format(url=url))
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        _out("\n已退出。")
    finally:
        try:
            server.server_close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
