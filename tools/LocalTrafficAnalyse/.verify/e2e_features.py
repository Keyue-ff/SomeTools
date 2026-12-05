"""本轮五项新功能的端到端验证。

起一个真实服务进程，走 HTTP 把新接口全部打一遍，检查返回结构是否可用。

安全边界：
- 只读系统 hosts 文件，**不写入**（写入需要管理员权限，也会影响整机）；
- 告警只配"终端"渠道与本地文件渠道，**不向外网发请求**；
- 不启动抓包，不产生任何网络流量。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = os.path.join(ROOT, ".venv", "Scripts", "python.exe")
PORT = 8797
#: 告警配置落在真实目录里，脚本跑完必须还原，不能把测试渠道留给用户
ALERTS_CONFIG = os.path.join(ROOT, "config", "alerts.json")

failures: list[str] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    mark = "✓" if condition else "✘"
    print(f"  {mark} {label}" + (f"  —— {detail}" if detail else ""))
    if not condition:
        failures.append(label)


def get(path: str, token: str) -> dict:
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}")
    req.add_header("X-Auth-Token", token)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post(path: str, payload: dict, token: str) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}{path}", data=data, method="POST"
    )
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Auth-Token", token)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_token() -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/", timeout=15) as resp:
        html = resp.read().decode("utf-8")
    marker = 'name="app-token" content="'
    start = html.find(marker)
    if start < 0:
        raise RuntimeError("页面里找不到 app-token")
    start += len(marker)
    return html[start:html.find('"', start)]


def start() -> subprocess.Popen:
    proc = subprocess.Popen(
        [PY, "run.py", "--no-browser", "--port", str(PORT)],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        time.sleep(0.4)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/", timeout=5) as resp:
                resp.read()
            return proc
        except urllib.error.HTTPError:
            return proc
        except Exception:
            continue
    proc.terminate()
    raise RuntimeError("服务启动超时")


def main() -> int:
    # 备份真实告警配置，脚本结束后还原
    backup = None
    if os.path.exists(ALERTS_CONFIG):
        with open(ALERTS_CONFIG, "rb") as handle:
            backup = handle.read()
        os.remove(ALERTS_CONFIG)

    proc = start()
    try:
        token = get_token()

        print("=== ① 流重组统计 ===")
        status = get("/api/status", token)
        check("/api/status 带 reassembly 段", "reassembly" in status)
        reassembly = get("/api/reassembly", token)
        for key in ("connections", "messages", "h2_connections", "out_of_order",
                    "retransmits", "resyncs", "dropped"):
            check(f"reassembly 含 {key}", key in reassembly, str(reassembly.get(key)))

        print("=== ② 跨访客关联 ===")
        clusters = get("/api/visitors/clusters?limit=20", token)
        check("clusters 结构完整",
              "clusters" in clusters and "stats" in clusters,
              f"共 {len(clusters.get('clusters') or [])} 组")

        print("=== ③ hosts 域名级阻断（只读）===")
        hosts = get("/api/hosts", token)
        check("返回 hosts 路径", bool(hosts.get("path")), str(hosts.get("path")))
        check("返回条目列表", isinstance(hosts.get("entries"), list),
              f"{hosts.get('count')} 条")
        check("返回权限状态", "admin" in hosts,
              "有管理员权限" if hosts.get("admin") else "无管理员权限（写入会被拒绝）")

        print("=== ④ 多网卡抓包参数 ===")
        status = get("/api/status", token)
        capture = status.get("capture") or {}
        check("capture 含 interfaces 字段", "interfaces" in capture)

        print("=== ⑤ 告警推送 ===")
        log_path = os.path.join(ROOT, "cache", "e2e-alerts.jsonl")
        config = post("/api/alerts/config", {
            "enabled": True,
            "dedup_seconds": 60,
            "channels": [
                {"type": "console", "name": "终端"},
                {"type": "file", "name": "本地日志", "path": log_path},
            ],
            "rules": {"guard": True, "visitor": True, "cluster": True,
                      "hosts": True, "system": True},
        }, token)
        check("配置已生效", bool(config.get("ok")), str(config.get("detail")))
        check("两个渠道都在", len(config.get("channels") or []) == 2)

        alerts = get("/api/alerts?limit=20", token)
        check("总开关已打开", bool(alerts.get("enabled")))
        check("规则已保存", bool((alerts.get("rules") or {}).get("guard")))

        test = post("/api/alerts/test", {}, token)
        check("测试告警已发出", bool(test.get("ok")), str(test.get("reason") or ""))

        time.sleep(0.8)
        alerts = get("/api/alerts?limit=20", token)
        history = alerts.get("history") or []
        check("历史里有测试告警", any(h.get("kind") == "system" for h in history),
              f"{len(history)} 条")
        check("本地文件渠道写出了内容", os.path.exists(log_path))

        print("=== 错误处理 ===")
        try:
            post("/api/hosts/block", {"domains": []}, token)
            check("空域名列表被拒绝", False, "居然通过了")
        except urllib.error.HTTPError as exc:
            check("空域名列表被拒绝", exc.code == 400, f"HTTP {exc.code}")
        try:
            post("/api/alerts/config", {"channels": [{"type": "sms", "url": "x"}]}, token)
            check("非法渠道类型被忽略而不是崩溃", True)
        except urllib.error.HTTPError as exc:
            check("非法渠道类型被忽略而不是崩溃", exc.code == 400, f"HTTP {exc.code}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        try:
            if os.path.exists(log_path):
                os.remove(log_path)
        except Exception:
            pass
        # 还原用户原有的告警配置
        try:
            if os.path.exists(ALERTS_CONFIG):
                os.remove(ALERTS_CONFIG)
            if backup is not None:
                with open(ALERTS_CONFIG, "wb") as handle:
                    handle.write(backup)
        except Exception:
            pass

    print()
    if failures:
        print(f"=== 有 {len(failures)} 项未通过: {', '.join(failures)} ===")
        return 1
    print("=== 全部通过 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
