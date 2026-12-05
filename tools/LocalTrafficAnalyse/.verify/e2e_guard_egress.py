"""代理出口配置的端到端验证。

场景
----
把代理出口设成一个**本机网络里不存在的**公网 IP，然后**直连** baidu.com ——
流量没有经过那个出口，应当被判定为"绕过代理出口"并被防火墙截断，连接失败。

三个容易踩空的点
----------------
1. **必须绕过系统代理**。本机可能配了本地代理（127.0.0.1:7890 之类），
   走代理的流量会被判成"经过代理"，根本不会触发截断。
2. **必须固定目标 IP**。baidu 是 CDN，DNS 会轮询出多个 IP；防火墙规则是按
   remoteip 建的，IP 变了规则就拦不住。这里直接对解析出来的 IP 建 TLS 连接。
3. **需要管理员权限**写防火墙规则。没有时会自动通过 UAC 提权重跑 ——
   子进程把结果写进临时文件，父进程读回后再打印。

用法：``.venv\\Scripts\\python.exe .verify\\e2e_guard_egress.py``
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from traffic_analyzer.elevation import elevate, is_admin  # noqa: E402
from traffic_analyzer.policy import ACTION_FIREWALL  # noqa: E402
from traffic_analyzer.server import AppConfig, TrafficApp  # noqa: E402

#: 测试目标
TARGET_HOST = "www.baidu.com"
TARGET_PORT = 443
#: 代理出口设成这个地址：TEST-NET-3，保留段，公网上不可路由，本机也不存在
BOGUS_EGRESS = "203.0.113.77"
BOGUS_EGRESS_PORT = 7890

#: 抓包看到违规到防火墙规则落地之间的等待（秒）
ENFORCE_WAIT = 4.0
#: 单次连接超时
CONNECT_TIMEOUT = 8.0

failures: list[str] = []


def log(message: str) -> None:
    print(message, flush=True)


def check(label: str, condition: bool, detail: str = "") -> bool:
    mark = "✓" if condition else "✘"
    log(f"  {mark} {label}" + (f"  —— {detail}" if detail else ""))
    if not condition:
        failures.append(label)
    return condition


def resolve_target() -> list[str]:
    try:
        infos = socket.getaddrinfo(TARGET_HOST, TARGET_PORT, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    result: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in result:
            result.append(address)
    return result


def tls_probe(ip: str, host: str, port: int = TARGET_PORT) -> tuple[bool, str]:
    """对固定 IP 建立 TLS 连接并发一个 HTTP 请求。

    返回 (是否成功, 说明)。被防火墙拦掉时通常是连接超时或被重置。
    """
    try:
        raw = socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT)
    except OSError as exc:
        return False, f"连接失败：{exc.__class__.__name__} {exc}"
    try:
        context = ssl.create_default_context()
        with context.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(CONNECT_TIMEOUT)
            tls.sendall(
                f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: egress-probe\r\n"
                "Connection: close\r\n\r\n".encode("ascii")
            )
            data = tls.recv(256)
        head = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        return True, head or "连接成功"
    except (OSError, ssl.SSLError) as exc:
        return False, f"{exc.__class__.__name__}: {exc}"
    finally:
        try:
            raw.close()
        except OSError:
            pass


def firewall_rules(prefix: str = "LocalTrafficAnalyse-Block-") -> list[str]:
    """列出本工具创建的出站阻断规则名。

    netsh 的输出是**本地化**的：中文系统显示"规则名称:"，英文系统显示
    "Rule Name:"。所以这里不按固定标签解析，直接找带前缀的行。
    """
    try:
        proc = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=25,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    names: list[str] = []
    for line in (proc.stdout or "").splitlines():
        text = line.strip()
        if ":" not in text:
            continue
        # 取冒号后面的值 —— 规则名在值里，不在行首
        value = text.split(":", 1)[1].strip()
        if value.startswith(prefix) and value not in names:
            names.append(value)
    return names


def run_test() -> dict:
    steps: list[dict] = []

    def record(label: str, ok: bool, detail: str = "") -> bool:
        steps.append({"label": label, "ok": bool(ok), "detail": detail})
        return check(label, ok, detail)

    log("=== 环境 ===")
    record("以管理员身份运行", is_admin())
    addresses = resolve_target()
    record(f"解析 {TARGET_HOST}", bool(addresses), "、".join(addresses[:3]))
    if not addresses:
        return {"ok": False, "steps": steps}
    target_ip = addresses[0]

    app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=500))
    try:
        log("=== 基线（未设代理出口）===")
        ok, detail = tls_probe(target_ip, TARGET_HOST)
        record("直连 baidu.com 应当通", ok, detail)

        log("=== 设置代理出口为一个不存在的地址 ===")
        policy = app.guard.policy()
        policy["enabled"] = True
        policy["mode"] = "enforce"
        policy["dry_run"] = False
        policy["proxy_egress"] = [
            {"host": BOGUS_EGRESS, "port": BOGUS_EGRESS_PORT, "label": "测试出口（不存在）"}
        ]
        app.guard.reset_policy(policy)
        record(
            "代理出口已设为不存在的地址",
            bool(app.guard.policy().get("proxy_egress")),
            f"{BOGUS_EGRESS}:{BOGUS_EGRESS_PORT}",
        )

        log("=== 开始抓包 ===")
        try:
            info = app.start_capture(None, "", True, 262144)
            record(
                "抓包已启动",
                bool(info.get("running")),
                str(info.get("interface_description") or info.get("interface")),
            )
        except Exception as exc:
            record("抓包已启动", False, str(exc))
            return {"ok": False, "steps": steps}

        log("=== 直连（应当被判为绕过代理出口）===")
        ok1, detail1 = tls_probe(target_ip, TARGET_HOST)
        log(f"  第一次直连：{'通' if ok1 else '不通'}（{detail1}）")

        # 等防护判定 + 防火墙规则落地
        deadline = time.time() + ENFORCE_WAIT + 6
        rules: list[str] = []
        while time.time() < deadline:
            rules = firewall_rules()
            if rules:
                break
            time.sleep(0.5)
        record("防火墙规则已生效", bool(rules), "、".join(rules[:2]) or "无规则")
        if rules:
            # 规则进了规则库不等于防火墙服务已经开始拦 —— 留一点生效时间
            time.sleep(3.0)

        log("=== 再次直连（应当被截断）===")
        blocked = False
        detail2 = ""
        for _attempt in range(6):
            ok2, detail2 = tls_probe(target_ip, TARGET_HOST)
            if not ok2:
                blocked = True
                break
            time.sleep(2.0)
        record("直连 baidu.com 已被截断", blocked, detail2)

        violations = app.guard.violations(50)
        record("记录到越界事件", bool(violations), f"{len(violations)} 条")
        if violations:
            # 看最后一条：最早那条可能还停在"等待截断"，后面才真正执行
            latest = violations[-1]
            record(
                "事件判定为直连出口",
                str(latest.get("route") or "") == "direct",
                f"route={latest.get('route')} 目标={latest.get('remote_ip') or latest.get('domain')}",
            )
            enforced = [v for v in violations if v.get("enforced")]
            record(
                "事件已实际执行截断",
                bool(enforced),
                str((enforced[0] if enforced else latest).get("detail") or "")[:90],
            )
        targets = app.enforcer.backend(ACTION_FIREWALL).applied_targets()
        record("截断目标已登记", bool(targets), "、".join(targets[:3]))
    finally:
        log("=== 清理 ===")
        try:
            app.enforcer.rollback()
        except Exception:
            pass
        try:
            app.stop_capture()
        except Exception:
            pass
        try:
            app.shutdown()
        except Exception:
            pass
        left = firewall_rules()
        record("防火墙规则已回滚", not left, "、".join(left[:2]) or "已清理干净")

    return {"ok": not failures, "steps": steps, "failures": failures}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default="")
    parser.add_argument("--elevated", action="store_true")
    args, _unknown = parser.parse_known_args(argv)

    report_path = Path(args.report) if args.report else Path(
        tempfile.gettempdir()) / "lta-egress-report.json"

    def publish(data: dict) -> int:
        try:
            report_path.write_text(
                json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8"
            )
        except OSError:
            pass
        return 0 if data.get("ok") else 1

    if not is_admin():
        if args.elevated:
            # 已经提过一次还是拿不到权限 —— 别再递归提权了，直接跑，
            # 把"没有管理员权限"如实报出来。
            log("提权后仍未获得管理员权限，直接执行（防火墙规则会写不进去）。")
            data = run_test()
            publish(data)
            log("")
            log("=== 全部通过 ===" if data.get("ok")
                else f"=== 有 {len(data.get('failures') or [])} 项未通过 ===")
            return 0 if data.get("ok") else 1

        log("需要管理员权限才能写防火墙规则，正在请求授权。")
        log("请在弹出的 UAC 对话框中点击「是」。")
        try:
            report_path.unlink()
        except OSError:
            pass
        result = elevate(args=[*sys.argv[1:], "--report", str(report_path)], wait=True)
        if report_path.is_file():
            try:
                data = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = {"ok": False, "steps": []}
            log("")
            for step in data.get("steps") or []:
                mark = "✓" if step.get("ok") else "✘"
                log(f"  {mark} {step.get('label')}"
                    + (f"  —— {step.get('detail')}" if step.get("detail") else ""))
            log("")
            if data.get("ok"):
                log("=== 全部通过 ===")
                return 0
            log(f"=== 有 {len(data.get('failures') or [])} 项未通过 ===")
            return 1
        detail = result.get("detail") if isinstance(result, dict) else ""
        log(f"提权实例没有产出结果（{detail or '未知原因'}）")
        return 2

    data = run_test()
    publish(data)
    log("")
    if data.get("ok"):
        log("=== 全部通过 ===")
        return 0
    log(f"=== 有 {len(data.get('failures') or [])} 项未通过 ===")
    return 1


if __name__ == "__main__":
    sys.exit(main())
