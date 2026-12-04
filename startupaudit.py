#!/usr/bin/env python
"""StartupAudit · 启动项审计 —— 启动入口。

    python startupaudit.py                  # 起服务并打开页面
    python startupaudit.py --no-browser     # 只起服务
    python startupaudit.py --port 8971      # 换端口
"""

from __future__ import annotations

import argparse
import sys
import threading
import urllib.request
import webbrowser

from core.server import AuditApp, create_server

BANNER = """
  StartupAudit · 启动项审计
  ────────────────────────────────────────────
  界面地址   {url}
  找什么     注册表 Run/RunOnce · 启动文件夹 · 登录/开机触发的计划任务 · 自动启动的服务
  动手底线   只动本次扫描里出现过的；禁用必须可逆，原值记不清的不给动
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
            return resp.status == 200 and "StartupAudit" in body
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

    parser = argparse.ArgumentParser(description="StartupAudit 启动项审计")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8970)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    if _already_running(args.host, args.port):
        url = f"http://{args.host}:{args.port}/"
        _out(f"StartupAudit 已经在运行：{url}")
        if not args.no_browser:
            webbrowser.open(url)
        return 0

    app = AuditApp(port=args.port, host=args.host)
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
