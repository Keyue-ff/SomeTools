"""命令行入口。"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import webbrowser
from typing import Any

from .capture import CaptureError
from .config import ConfigStore
from .desktop import cleanup_desktop, launch_desktop
from .elevation import (
    BIND_GRACE_SECONDS,
    DEFAULT_MODE,
    ELEVATION_MODES,
    admin_only_features,
    already_elevated,
    elevate,
    is_admin,
)
from .policy import parse_endpoint
from .server import AppConfig, TrafficApp, create_server

_NULL_STREAMS: list[object] = []


def _ensure_streams() -> None:
    """windowed 打包程序没有标准输出时避免 print 失败。"""
    if sys.stdout is None:
        stream = open(os.devnull, "w", encoding="utf-8")
        sys.stdout = stream  # type: ignore[assignment]
        _NULL_STREAMS.append(stream)
    if sys.stderr is None:
        stream = open(os.devnull, "w", encoding="utf-8")
        sys.stderr = stream  # type: ignore[assignment]
        _NULL_STREAMS.append(stream)


def _fatal_error(message: str) -> None:
    print(message, file=sys.stderr)
    if sys.platform == "win32" and getattr(sys, "frozen", False):
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, message, "本地流量分析", 0x10)
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="轻量本地流量检测与代理分析（Scapy + Npcap，Web 界面）",
    )
    parser.add_argument("--mcp", action="store_true",
                        help="以 MCP 服务端方式运行，供 Codex / Claude Code / WorkBuddy 等 Agent 接入")
    parser.add_argument("--attach", default="", metavar="URL",
                        help="配合 --mcp：接入已在运行的 Web 界面实例，例如 http://127.0.0.1:8791")
    parser.add_argument("--mcp-token", default=os.environ.get("LTA_TOKEN", ""),
                        help="配合 --mcp --attach：访问令牌（也可用环境变量 LTA_TOKEN）")
    parser.add_argument("--host", default="127.0.0.1",
                        help="监听地址，默认仅 127.0.0.1；设为 0.0.0.0 会暴露到局域网")
    parser.add_argument("--port", type=int, default=0,
                        help="监听端口，默认 0 表示随机空闲端口")
    parser.add_argument("--buffer-size", type=int, default=20000,
                        help="内存中保留的数据包数量上限（默认 20000，可在界面运行时调整）")
    parser.add_argument("--raw-limit", type=int, default=4096,
                        help="每个数据包保留的原始字节上限（默认 4096）")
    parser.add_argument("--no-browser", action="store_true",
                        help="启动后不自动打开界面")
    ui_group = parser.add_mutually_exclusive_group()
    ui_group.add_argument("--desktop", action="store_true",
                          help="使用 Edge/Chrome 应用窗口启动（独立程序外观）")
    ui_group.add_argument("--browser", action="store_true",
                          help="使用系统默认浏览器标签页打开")
    parser.add_argument("--interface", default=None,
                        help="启动后立即开始抓包的网卡名称；填 auto 表示按当前流量自动选择")
    parser.add_argument("--interfaces", default="",
                        help="同时抓取的多块网卡名，用英文逗号分隔；指定后忽略 --interface")
    parser.add_argument("--bpf", default="",
                        help="启动时使用的 BPF 抓包过滤表达式")
    parser.add_argument("--snaplen", type=int, default=262144,
                        help="抓包长度 snaplen（默认 262144）")
    parser.add_argument("--promisc", action=argparse.BooleanOptionalAction, default=True,
                        help="是否开启混杂模式（默认开启）")
    admin = parser.add_argument_group("管理员权限")
    admin.add_argument("--admin-mode", choices=ELEVATION_MODES, default=None,
                       help="权限模式：auto 自动请求管理员权限（被拒绝则降级运行）、"
                            "require 必须以管理员身份启动（被拒绝就退出）、"
                            "off 完全不提权（只跑不需要权限的功能）。"
                            "不指定则沿用上次保存的设置")
    # 提权后的实例带上这个标记：已经提过一次就不再重复弹 UAC
    admin.add_argument("--elevated", action="store_true",
                       help=argparse.SUPPRESS)
    guard = parser.add_argument_group("代理合规防护")
    guard.add_argument("--guard-mode", choices=("off", "alert", "enforce"), default=None,
                       help="出口合规模式：off 关闭、alert 仅告警、enforce 强制截断。"
                            "不指定则沿用上次保存的设置")
    guard.add_argument("--guard-dry-run", action=argparse.BooleanOptionalAction, default=None,
                       help="演练模式：只记录越界事件，不改动系统。"
                            "不指定则沿用上次保存的设置")
    guard.add_argument("--proxy-egress", action="append", default=[], metavar="HOST[:PORT]",
                       help="代理出口，可重复指定；例如 --proxy-egress 127.0.0.1:7890")
    return parser


def _display_url(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{port}/"


def _resolve_admin_mode(args: Any) -> tuple[str, bool]:
    """决定这次要不要提权。

    返回 ``(模式, 是否由命令行显式指定)``。命令行只在**显式指定**时
    覆盖已保存的设置，避免每次启动都把界面里调好的配置冲掉。
    """
    store = ConfigStore()
    stored = store.get("elevation")
    saved = ""
    if isinstance(stored, dict):
        saved = str(stored.get("mode") or "").strip().lower()
    if saved not in ELEVATION_MODES:
        saved = DEFAULT_MODE
    if args.admin_mode:
        mode = str(args.admin_mode)
        explicit = True
    else:
        mode = saved
        explicit = False
    if explicit:
        try:
            store.set("elevation", {"mode": mode})
        except Exception:
            pass
    return mode, explicit


def _request_elevation(mode: str) -> tuple[str, int]:
    """弹出 UAC 请求管理员权限。

    返回 ``(动作, 退出码)``，动作是 ``exit`` 或 ``continue``。

    ``exit`` 的含义是"提权实例已经接手，本进程该退出了" —— 旧进程还占着
    监听端口，不退出来子进程就绑不上。
    """
    print("抓包、防火墙截断与 hosts 域名阻断都需要管理员权限。")
    print("正在请求管理员权限，请在弹出的 UAC 对话框中点击「是」…")
    result = elevate(wait=False)
    if result.get("ok"):
        print("  已启动管理员实例，这个窗口可以关闭。")
        return "exit", 0
    detail = (
        "你拒绝了管理员授权" if result.get("declined")
        else str(result.get("detail") or "提权失败")
    )
    if mode == "require":
        print(f"  {detail}，无法以管理员模式启动。", file=sys.stderr)
        return "exit", 2
    print(f"  {detail}，将以普通权限继续运行。")
    print("  以下功能不可用：")
    for item in admin_only_features():
        print(f"    - {item}")
    return "continue", 0


def main(argv: list[str] | None = None) -> int:
    _ensure_streams()
    args = build_parser().parse_args(argv)

    # MCP 模式：把能力暴露给 Agent，不启动 Web 界面
    if args.mcp:
        from .mcp_server import main as mcp_main

        # MCP 走 stdio 管道，提权会另起进程、切断管道，因此这里只提示不提权
        if not is_admin():
            print(
                "提示：当前不是管理员权限，抓包与截断类操作会失败。"
                "如需完整功能，请以管理员身份运行本程序。",
                file=sys.stderr,
            )
        mcp_argv: list[str] = []
        if args.attach:
            mcp_argv += ["--attach", args.attach]
        if args.mcp_token:
            mcp_argv += ["--token", args.mcp_token]
        return mcp_main(mcp_argv)

    if not 0 <= args.port <= 65535:
        print("端口必须在 0-65535 之间", file=sys.stderr)
        return 2
    if args.buffer_size < 10:
        print("--buffer-size 不能小于 10", file=sys.stderr)
        return 2
    if args.raw_limit < 64:
        print("--raw-limit 不能小于 64", file=sys.stderr)
        return 2
    if not 64 <= args.snaplen <= 262144:
        print("--snaplen 必须在 64 到 262144 之间", file=sys.stderr)
        return 2

    # 管理员权限：抓包、防火墙截断、hosts 写入都要管理员，先把权限要过来
    admin_mode, _explicit = _resolve_admin_mode(args)
    if admin_mode != "off" and not is_admin():
        if args.elevated:
            # 已经提过一次还是没权限，再弹一次 UAC 只会没完没了
            print("提示：已经请求过管理员授权但仍未获得权限，继续以普通权限运行。")
            print("  以下功能不可用：")
            for item in admin_only_features():
                print(f"    - {item}")
        else:
            action, code = _request_elevation(admin_mode)
            if action == "exit":
                return code

    config = AppConfig(
        host=args.host,
        port=args.port,
        buffer_size=args.buffer_size,
        raw_limit=args.raw_limit,
        interface=args.interface,
        bpf=args.bpf,
        promiscuous=args.promisc,
        snaplen=args.snaplen,
    )
    app = TrafficApp(config)
    # 命令行只在**显式指定**时覆盖已保存的策略，避免每次启动都把界面里的
    # 设置冲掉；覆盖后立即落盘，保证下次启动仍然生效。
    policy = app.guard.policy()
    changed = False
    if args.guard_mode is not None:
        policy["mode"] = args.guard_mode
        changed = True
    if args.guard_dry_run is not None:
        policy["dry_run"] = bool(args.guard_dry_run)
        changed = True
    if args.proxy_egress:
        endpoints = []
        for item in args.proxy_egress:
            endpoint = parse_endpoint(item)
            if endpoint is not None:
                endpoints.append(endpoint.to_dict())
        if endpoints:
            policy["proxy_egress"] = endpoints
            changed = True
    if changed:
        app.guard.reset_policy(policy)
        app._persist_guard()
    try:
        # 提权实例接手时旧实例可能还没退干净，端口要等一小会儿
        bind_timeout = BIND_GRACE_SECONDS if already_elevated() else 0.0
        server = create_server(app, bind_timeout=bind_timeout)
    except OSError as exc:
        _fatal_error(f"无法监听 {args.host}:{args.port}：{exc}")
        return 2

    url = _display_url("127.0.0.1" if args.host in ("0.0.0.0", "::", "") else args.host, app.port)
    print("本地流量分析已启动")
    print(f"  界面地址: {url}")
    print(f"  访问令牌: 已随机生成并注入页面（API 需要 X-Auth-Token 请求头）")
    print(f"  缓冲上限: {app.store.capacity} 个数据包，单包保留 {app.store.raw_limit} 字节")
    if is_admin():
        print("  管理员权限: 是（抓包、防火墙截断、hosts 域名阻断均可用）")
    else:
        print("  管理员权限: 否 —— 以下功能不可用：")
        for item in admin_only_features():
            print(f"    - {item}")
    print(f"  代理合规防护: {policy.get('mode')}"
          + ("（演练模式，只记录不改动系统）" if policy.get("dry_run") else "（会实际截断未过代理的出口流量）"))
    if policy.get("proxy_egress"):
        endpoints = ", ".join(
            f"{item.get('host')}{':' + str(item['port']) if item.get('port') else ''}"
            for item in policy["proxy_egress"]
        )
        print(f"  代理出口: {endpoints}")
    print("  按 Ctrl+C 或界面中的“退出应用”停止")
    if args.host in ("0.0.0.0", "::"):
        print("  警告: 当前绑定到所有网卡，局域网内其他设备可访问页面，请确认网络环境可信。", file=sys.stderr)

    desktop_holder: dict[str, object] = {"process": None, "profile": ""}
    shutdown_state = {"requested": False}
    shutdown_lock = threading.Lock()

    def request_shutdown() -> None:
        with shutdown_lock:
            if shutdown_state["requested"]:
                return
            shutdown_state["requested"] = True
        try:
            server.shutdown()
        except Exception:
            pass

    def launch_ui() -> None:
        if args.desktop:
            process, profile = launch_desktop(url, request_shutdown)
            desktop_holder["process"] = process
            desktop_holder["profile"] = profile
            if process is None:
                print("  未找到可用的 Edge/Chrome 应用窗口，改用默认浏览器。")
                try:
                    webbrowser.open(url)
                except Exception:
                    pass
            return
        try:
            webbrowser.open(url)
        except Exception:
            pass

    if not args.no_browser:
        timer = threading.Timer(0.35, launch_ui)
        timer.daemon = True
        timer.start()

    if args.interfaces or args.interface:
        # 多网卡：--interfaces 优先；--interface 里的 "auto" 是自动选择的哨兵值，
        # 不能混进网卡名数组。
        interfaces = [
            item.strip() for item in (args.interfaces or "").split(",") if item.strip()
        ]
        try:
            info = app.start_capture(
                args.interface, args.bpf, args.promisc, args.snaplen, interfaces
            )
            details = info.get("interfaces") or []
            if len(details) > 1:
                labels = "、".join(
                    str(item.get("description") or item.get("name") or "") for item in details
                )
                print(f"  已开始同时抓包 {len(details)} 块网卡: {labels}")
                print("  提示: 同一台设备的流量可能在多块网卡上各出现一次")
            else:
                label = info.get("interface_description") or info.get("interface") or "默认网卡"
                if info.get("selected_by") == "auto" and info.get("auto"):
                    print(f"  已自动选择网卡: {label}（{info['auto'].get('reason', '')}）")
                else:
                    print(f"  已开始抓包: {label}")
        except CaptureError as exc:
            print(f"  自动抓包失败: {exc}", file=sys.stderr)

    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print("\n正在停止…")
    finally:
        cleanup_desktop(
            desktop_holder.get("process"),  # type: ignore[arg-type]
            str(desktop_holder.get("profile") or ""),
        )
        try:
            app.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
    return 0
