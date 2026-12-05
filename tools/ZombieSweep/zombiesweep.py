#!/usr/bin/env python
"""ZombieSweep · 僵尸扫描 —— 启动入口。

    python zombiesweep.py                  # 起服务并打开页面
    python zombiesweep.py --no-browser     # 只起服务
    python zombiesweep.py --port 8961      # 换端口
"""

from __future__ import annotations

import argparse
import sys
import threading
import urllib.request
import webbrowser

from core import scanner
from core.server import SweepApp, create_server

BANNER = """
  ZombieSweep · 僵尸扫描
  ────────────────────────────────────────────
  界面地址   {url}
  找什么     已终止未回收的进程 / 卸载没卸干净的残留 / 父进程已退出的残留
  保留期限   {retention}（还在跑的进程一直保留）
  动手底线   结束前核对创建时间，PID 被复用的跳过；有窗口的先让它自己退出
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
            return resp.status == 200 and "ZombieSweep" in body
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

    parser = argparse.ArgumentParser(description="ZombieSweep 僵尸扫描")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8960)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--retention", type=int, default=None,
                        help="已退出进程的保留期限（秒）。0 = 全部保留，默认 2 天")
    args = parser.parse_args(argv)

    if _already_running(args.host, args.port):
        url = f"http://{args.host}:{args.port}/"
        _out(f"ZombieSweep 已经在运行：{url}")
        if not args.no_browser:
            webbrowser.open(url)
        return 0

    app = SweepApp(port=args.port, host=args.host, retention=args.retention)
    try:
        server = create_server(app, args.host, args.port)
    except RuntimeError as exc:
        _out(str(exc))
        return 2

    url = f"http://{app.host}:{app.port}/"
    _out(BANNER.format(url=url, retention=scanner.retention_label(app.retention)))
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
