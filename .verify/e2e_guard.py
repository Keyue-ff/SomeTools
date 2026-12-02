"""端到端验证：Edge 访问 www.baidu.com，检查绕过代理检测与截断。

阶段 1：演练模式（只记录）—— 验证直连 www.baidu.com 被判定为绕过代理，
         并且能关联到 msedge.exe 进程。
阶段 2：进程截断 —— 验证 ProcessEnforcer 真的能终止越界进程。
阶段 3：回滚 —— 验证清理逻辑。

用法：.venv/Scripts/python.exe .verify/e2e_guard.py [--process]
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from traffic_analyzer.policy import (  # noqa: E402
    ACTION_ALERT,
    ACTION_PROCESS,
    MODE_ALERT,
    MODE_ENFORCE,
    default_policy,
)
from traffic_analyzer.elevation import elevate, is_admin  # noqa: E402
from traffic_analyzer.server import AppConfig, TrafficApp  # noqa: E402

EDGE = os.path.join(
    os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
    "Microsoft", "Edge", "Application", "msedge.exe",
)
TARGET_URL = "https://www.baidu.com"
TARGET_DOMAIN = "www.baidu.com"
INTERFACE = "WLAN"


def log(message: str) -> None:
    print(f"[e2e] {message}", flush=True)


def pick_interface(app: TrafficApp) -> str:
    """选一块真正有流量的网卡。"""
    listing = app.interfaces()
    for item in listing.get("interfaces") or []:
        if item.get("name") == INTERFACE:
            return item["name"]
    for item in listing.get("interfaces") or []:
        if item.get("kind") in ("wireless", "ethernet") and item.get("addresses"):
            return item["name"]
    raise RuntimeError("没有可用的上网网卡")


def baidu_rule(action: str) -> dict:
    return {
        "id": "test-baidu",
        "label": "测试规则：百度",
        "description": "端到端验证用规则",
        "enabled": True,
        "domains": ["baidu.com"],
        "processes": [],
        "action": action,
    }


def launch_edge(profile: str) -> subprocess.Popen:
    args = [
        EDGE,
        f"--user-data-dir={profile}",
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--window-size=1280,900",
        TARGET_URL,
    ]
    return subprocess.Popen(
        args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def wait_for_violation(app: TrafficApp, timeout: float, want_process: bool = False) -> list[dict]:
    """等待越界事件；want_process=True 时额外等待进程信息回填完成。

    域名通常在 TLS ClientHello 里可见，而进程关联要到后面的包才能确定，
    因此事件先落地、进程随后回填，这里必须等回填完成再断言。
    """
    deadline = time.time() + timeout
    items: list[dict] = []
    while time.time() < deadline:
        items = app.guard_violations(200)["violations"]
        if items:
            if not want_process:
                return items
            target = next(
                (item for item in items
                 if TARGET_DOMAIN in (item.get("domain") or "")), items[0],
            )
            if target.get("process"):
                return items
        time.sleep(0.5)
    return items


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--process", action="store_true",
                        help="额外执行进程截断阶段（会真的关闭 Edge）")
    args = parser.parse_args(argv)

    app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=20000))
    failures: list[str] = []

    try:
        iface = pick_interface(app)
        log(f"使用网卡: {iface}")

        policy = default_policy()
        policy["mode"] = MODE_ALERT
        policy["dry_run"] = True
        policy["rules"] = [baidu_rule(ACTION_ALERT)]
        app.guard.reset_policy(policy)

        log("启动抓包…")
        app.start_capture(iface, "", True, 262144)

        profile = tempfile.mkdtemp(prefix="lta-e2e-")
        log(f"启动 Edge 访问 {TARGET_URL}")
        edge = launch_edge(profile)

        violations = wait_for_violation(app, 30.0, want_process=True)
        if not violations:
            failures.append("阶段 1：30 秒内没有记录到任何越界事件")
            log("阶段 1 失败：没有越界事件")
        else:
            hit = next(
                (item for item in violations
                 if TARGET_DOMAIN in (item.get("domain") or "")),
                violations[0],
            )
            log("阶段 1 越界事件: " + repr(hit))
            if hit.get("route") != "direct":
                failures.append(f"阶段 1：路由判定应为 direct，实际 {hit.get('route')}")
            if TARGET_DOMAIN not in (hit.get("domain") or ""):
                failures.append(f"阶段 1：域名应为 {TARGET_DOMAIN}，实际 {hit.get('domain')}")
            if not hit.get("process"):
                failures.append("阶段 1：未能关联到进程名")
            if not hit.get("remote_ip"):
                failures.append("阶段 1：缺少目标 IP")
            if failures:
                log("阶段 1 存在问题: " + "; ".join(failures))

        # 负向检查：经过代理的流量不应被判为绕过
        proxied = app.guard.evaluate({
            "direction": "outbound",
            "remote_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "dst_port": 7890,
            "dst_domain": TARGET_DOMAIN,
            "service_domain": TARGET_DOMAIN,
            "proxy_type": "HTTP CONNECT",
            "proxy_confidence": "confirmed",
            "proxy_target": f"{TARGET_DOMAIN}:443",
            "process": "msedge.exe",
        })
        if proxied is None or proxied.get("matched"):
            failures.append("负向检查：经代理流量被误判为绕过")
        else:
            log("负向检查通过：经代理流量未被误判")

        # 负向检查：代理进程自己的直连不应被判为绕过
        proxy_egress = app.guard.evaluate({
            "direction": "outbound",
            "remote_ip": "36.152.44.132",
            "dst_ip": "36.152.44.132",
            "dst_port": 443,
            "dst_domain": TARGET_DOMAIN,
            "service_domain": TARGET_DOMAIN,
            "process": "clash.exe",
        })
        if proxy_egress is None or proxy_egress.get("matched"):
            failures.append("负向检查：代理进程出站被误判为绕过")
        else:
            log("负向检查通过：代理进程出站未被误判")

        # 阶段 2：进程截断
        if args.process:
            log("阶段 2：切换到进程截断模式并重新访问")
            policy2 = default_policy()
            policy2["mode"] = MODE_ENFORCE
            policy2["dry_run"] = False
            policy2["rules"] = [baidu_rule(ACTION_PROCESS)]
            app.guard.reset_policy(policy2)

            try:
                edge.terminate()
            except Exception:
                pass
            time.sleep(1.5)
            edge2 = launch_edge(profile)

            # Edge 是多进程浏览器：被截断的是发起网络访问的子进程，
            # 主浏览器进程通常会继续存活，因此这里检查"越界 PID 是否消失"。
            deadline = time.time() + 40
            killed_pid = None
            while time.time() < deadline:
                items = app.guard_violations(200)["violations"]
                enforced = [i for i in items if i.get("enforced")]
                if enforced:
                    killed_pid = enforced[-1].get("pid")
                    break
                time.sleep(0.5)

            if killed_pid:
                gone = False
                check_deadline = time.time() + 10
                while time.time() < check_deadline:
                    alive = True
                    try:
                        import psutil
                        alive = psutil.pid_exists(int(killed_pid))
                    except Exception:
                        alive = False
                    if not alive:
                        gone = True
                        break
                    time.sleep(0.5)
                if gone:
                    log(f"阶段 2 成功：越界进程 PID {killed_pid} 已被终止")
                else:
                    failures.append(f"阶段 2：PID {killed_pid} 仍存活")
                    log(f"阶段 2 失败：PID {killed_pid} 仍存活")
            else:
                failures.append("阶段 2：没有记录到已截断的越界事件")
                log("阶段 2 失败：没有 enforced 事件")

            try:
                edge2.terminate()
            except Exception:
                pass

        # 阶段 3：回滚
        log("阶段 3：回滚截断目标")
        result = app.guard_enforce({"action": "rollback"})
        log(f"回滚结果: ok={result.get('ok')} detail={result.get('detail')}")
        if not result.get("ok"):
            failures.append("阶段 3：回滚失败")

        shutil.rmtree(profile, ignore_errors=True)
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


def _main_guarded() -> int:
    """没有管理员权限时先提权。

    **关联进程需要管理员权限**：Windows 上读其它进程的连接表要提权，
    否则 Edge 的外连连不到 PID，"未能关联到进程"就误判成产品缺陷了。
    """
    argv = list(sys.argv[1:])
    report = ""
    user_args: list[str] = []
    index = 0
    while index < len(argv):
        item = argv[index]
        if item == "--report":
            report = argv[index + 1] if index + 1 < len(argv) else ""
            index += 2
            continue
        if item.startswith("--report="):
            report = item.split("=", 1)[1]
            index += 1
            continue
        if item == "--elevated":
            index += 1
            continue
        user_args.append(item)
        index += 1

    if is_admin():
        # 提权实例的输出写进报告文件，由父进程读回后打印
        # （提权后会另起控制台，直接打印父进程看不到）
        if report:
            try:
                sys.stdout = open(report, "w", encoding="utf-8")
            except OSError:
                pass
        return main(user_args)

    report_path = Path(report) if report else (
        Path(tempfile.gettempdir()) / "lta-guard-report.txt")
    log("需要管理员权限才能关联到进程，正在请求授权…")
    log("请在弹出的 UAC 对话框中点击「是」。")
    try:
        report_path.unlink()
    except OSError:
        pass
    result = elevate(
        args=[*user_args, "--report", str(report_path)], wait=True
    )
    if report_path.is_file():
        print(report_path.read_text(encoding="utf-8", errors="replace"))
        return 0
    detail = result.get("detail") if isinstance(result, dict) else ""
    log(f"提权实例没有产出结果（{detail or '未知原因'}）")
    return 2


if __name__ == "__main__":
    raise SystemExit(_main_guarded())