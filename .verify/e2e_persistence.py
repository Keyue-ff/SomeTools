"""端到端：防护策略在真实重启后仍然保留。

启动一个真实进程 → 通过 HTTP 改策略 → 关掉 → 再启动 → 读回策略。
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = os.path.join(ROOT, ".venv", "Scripts", "python.exe")
CONFIG = os.path.join(ROOT, "config", "config.json")


def get(port: int, path: str, token: str = "") -> dict:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    if token:
        req.add_header("X-Auth-Token", token)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_token(port: int) -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as resp:
        html = resp.read().decode("utf-8")
    # 注意：页面里还有 viewport 的 content=，必须按 app-token 定位
    marker = 'name="app-token" content="'
    start = html.find(marker)
    if start < 0:
        raise RuntimeError("页面里找不到 app-token")
    start += len(marker)
    return html[start:html.find('"', start)]


def post(port: int, path: str, payload: dict, token: str) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method="POST"
    )
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Auth-Token", token)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def start(port: int) -> subprocess.Popen:
    proc = subprocess.Popen(
        [PY, "run.py", "--no-browser", "--port", str(port)],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        time.sleep(0.4)
        try:
            # 根页面不需要 token；拿到 401 也说明服务已经起来了
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                resp.read()
            return proc
        except urllib.error.HTTPError:
            return proc
        except Exception:
            continue
    proc.terminate()
    raise RuntimeError("服务启动超时")


def main() -> int:
    port = 8795
    # 这个脚本要写自己的测试策略，会**覆盖**真实配置。
    # 所以先备份，跑完还原 —— 不能把用户调好的设置冲掉。
    backup: bytes | None = None
    if os.path.exists(CONFIG):
        with open(CONFIG, "rb") as handle:
            backup = handle.read()
        os.remove(CONFIG)

    try:
        return _run(port)
    finally:
        if backup is not None:
            with open(CONFIG, "wb") as handle:
                handle.write(backup)
            print(f"  已还原原有配置: {CONFIG}")
        elif os.path.exists(CONFIG):
            os.remove(CONFIG)


def _run(port: int) -> int:
    print("=== 第一次启动 ===")
    proc = start(port)
    try:
        token = get_token(port)
        policy = post(port, "/api/guard/policy", {
            "enabled": True,
            "mode": "alert",
            "dry_run": True,
            "proxy_egress": [{"host": "127.0.0.1", "port": 7890, "label": "我的代理"}],
            "rules": [{
                "id": "my-rule", "label": "我的规则", "enabled": True,
                "scope_domains": ["chatgpt.com"], "action": "firewall",
            }],
        }, token)
        print(f"  已保存: mode={policy['policy']['mode']} "
              f"egress={policy['policy']['proxy_egress']}")
        post(port, "/api/attribution/config", {"auto_lookup": True}, token)
        print("  已保存: auto_lookup=True")
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    print(f"=== 配置文件 ===")
    if not os.path.exists(CONFIG):
        print("  ✘ 配置文件没有生成")
        return 1
    size = os.path.getsize(CONFIG)
    print(f"  {CONFIG} ({size} 字节)")

    print("=== 第二次启动（模拟重启）===")
    proc = start(port)
    try:
        token = get_token(port)
        status = get(port, "/api/guard", token)
        policy = status["policy"]
        print(f"  恢复 mode       : {policy['mode']}")
        print(f"  恢复 dry_run    : {policy['dry_run']}")
        print(f"  恢复 proxy_egress: {policy['proxy_egress']}")
        print(f"  恢复 rules      : {[r['id'] for r in policy['rules']]}")
        attribution = get(port, "/api/attribution/config", token)
        print(f"  恢复 auto_lookup: {attribution['auto_lookup']}")

        ok = (
            policy["mode"] == "alert"
            and policy["dry_run"] is True
            and policy["proxy_egress"]
            and policy["proxy_egress"][0]["port"] == 7890
            and any(r["id"] == "my-rule" for r in policy["rules"])
            and attribution["auto_lookup"] is True
        )
        if not ok:
            print("\n=== FAIL: 重启后策略没有完整恢复 ===")
            return 1
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    print("\n=== PASS: 重启后策略完整保留 ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
