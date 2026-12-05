#!/usr/bin/env python
"""FileUnlock · 文件解锁 —— 启动入口。

    python fileunlock.py                  # 起服务并打开页面
    python fileunlock.py --no-browser     # 只起服务
    python fileunlock.py --port 8971      # 换端口
"""

from __future__ import annotations

import argparse
import sys
import threading
import urllib.request
import webbrowser

from core.server import UnlockApp, create_server

BANNER = """
  FileUnlock · 文件解锁
  ────────────────────────────────────────────
  界面地址   {url}
  找什么     是哪些进程占着这个文件 / 目录（Restart Manager 反查）
  动手底线   只结束本次查询结果里的进程；动手前核对创建时间，PID 被复用的跳过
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
            return resp.status == 200 and "FileUnlock" in body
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

    parser = argparse.ArgumentParser(description="FileUnlock 文件解锁")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8980)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    if _already_running(args.host, args.port):
        url = f"http://{args.host}:{args.port}/"
        _out(f"FileUnlock 已经在运行：{url}")
        if not args.no_browser:
            webbrowser.open(url)
        return 0

    app = UnlockApp(port=args.port, host=args.host)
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
