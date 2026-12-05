"""验证默认策略能否抓住"直连 AI 服务"这一典型绕过场景。

模拟 Claude Code 直连 api.anthropic.com / claude.ai（不经代理），
使用**内置默认规则**（AI 服务、AI 开发工具），不添加任何自定义规则。

用法：.venv/Scripts/python.exe .verify/e2e_claude.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from traffic_analyzer.policy import MODE_ALERT, default_policy  # noqa: E402
from traffic_analyzer.server import AppConfig, TrafficApp  # noqa: E402

EDGE = os.path.join(
    os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
    "Microsoft", "Edge", "Application", "msedge.exe",
)
TARGETS = [
    ("https://api.anthropic.com/v1/messages", "api.anthropic.com"),
    ("https://claude.ai/", "claude.ai"),
]
INTERFACE = "WLAN"


def log(message: str) -> None:
    print(f"[claude] {message}", flush=True)


def launch_edge(profile: str, url: str) -> subprocess.Popen:
    return subprocess.Popen([
        EDGE, f"--user-data-dir={profile}", "--headless=new", "--disable-gpu",
        "--no-first-run", "--no-default-browser-check",
        "--disable-background-networking", "--window-size=1280,900", url,
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=20000))
    failures: list[str] = []
    try:
        listing = app.interfaces()
        iface = next(
            (i["name"] for i in listing.get("interfaces") or [] if i.get("name") == INTERFACE),
            None,
        ) or next(
            (i["name"] for i in listing.get("interfaces") or []
             if i.get("kind") in ("wireless", "ethernet") and i.get("addresses")),
            "",
        )
        log(f"抓包网卡: {iface}")

        # 关键：完全使用默认策略，不加任何自定义规则
        policy = default_policy()
        policy["mode"] = MODE_ALERT
        policy["dry_run"] = True
        app.guard.reset_policy(policy)
        log("默认规则: " + "、".join(r["id"] for r in policy["rules"]))

        app.start_capture(iface, "", True, 262144)
        profile = tempfile.mkdtemp(prefix="lta-claude-")

        for url, expect in TARGETS:
            log(f"访问 {url} …")
            edge = launch_edge(profile, url)
            time.sleep(12)
            try:
                edge.terminate()
            except Exception:
                pass
            time.sleep(1.5)

            items = app.guard_violations(200)["violations"]
            hit = next((i for i in items if expect in (i.get("domain") or "")), None)
            if hit:
                log(f"  ✔ 捕获: domain={hit['domain']} ip={hit['remote_ip']} "
                    f"proc={hit.get('process')} pid={hit.get('pid')} "
                    f"route={hit['route']} reason={hit['reason']}")
            else:
                log(f"  ✘ 未捕获 {expect}；当前事件: "
                    f"{[(i.get('domain'), i.get('route')) for i in items]}")
                failures.append(f"默认策略未捕获直连 {expect}")

        # 汇总
        items = app.guard_violations(200)["violations"]
        log(f"共 {len(items)} 条越界事件")
        for item in items:
            log(f"  {item['time']} {item['domain']} → {item['remote_ip']} "
                f"({item.get('process')}) {item['route_label']}")
    finally:
        try:
            app.shutdown()
        except Exception:
            pass

    if failures:
        print("\n=== FAIL ===")
        for item in failures:
            print(" -", item)
        return 1
    print("\n=== PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
