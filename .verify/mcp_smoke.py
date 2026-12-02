"""MCP 协议自检：用标准输入喂 JSON-RPC，检查握手、工具列表与一次调用。

这不是功能测试，只是确认协议层能正常应答（不发起抓包、不联网）。
用法：.venv/Scripts/python.exe .verify/mcp_smoke.py
"""
from __future__ import annotations

import json
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = os.path.join(ROOT, ".venv", "Scripts", "python.exe")

REQUESTS = [
    {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-smoke", "version": "1.0"},
        },
    },
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
     "params": {"name": "capture_status", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
     "params": {"name": "list_interfaces", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
     "params": {"name": "get_guard_status", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
     "params": {"name": "list_visitors", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
     "params": {"name": "get_attribution_status", "arguments": {}}},
]


def main() -> int:
    payload = "\n".join(json.dumps(item, ensure_ascii=False) for item in REQUESTS) + "\n"
    proc = subprocess.run(
        [PY, "-m", "traffic_analyzer", "--mcp"],
        input=payload, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
        cwd=ROOT, timeout=90,
    )
    print("=== stderr ===")
    print((proc.stderr or "").strip()[:800])
    print("=== stdout ===")
    lines = [line for line in (proc.stdout or "").splitlines() if line.strip()]
    if not lines:
        print("(无输出)")
        return 1

    by_id: dict[int, dict] = {}
    for line in lines:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            print("非 JSON 行:", line[:200])
            continue
        if "id" in msg:
            by_id[msg["id"]] = msg

    ok = True
    init = by_id.get(1)
    if not init or "result" not in init:
        print("✘ initialize 没有正常返回")
        ok = False
    else:
        r = init["result"]
        print(f"✓ initialize: protocol={r.get('protocolVersion')} "
              f"server={r.get('serverInfo', {}).get('name')} "
              f"v{r.get('serverInfo', {}).get('version')}")
        print(f"  capabilities={list((r.get('capabilities') or {}).keys())}")

    tools = by_id.get(2)
    if not tools or "result" not in tools:
        print("✘ tools/list 没有正常返回")
        ok = False
    else:
        items = tools["result"].get("tools") or []
        print(f"✓ tools/list: {len(items)} 个工具")
        for item in items:
            print(f"   - {item['name']}: {item['description'][:52]}…")

    for mid, label in ((3, "capture_status"), (4, "list_interfaces"), (5, "get_guard_status")):
        msg = by_id.get(mid)
        if not msg:
            print(f"✘ {label} 没有返回")
            ok = False
            continue
        if "error" in msg:
            print(f"✘ {label} 返回错误: {msg['error'].get('message')}")
            ok = False
            continue
        content = (msg.get("result") or {}).get("content") or []
        text = content[0].get("text", "") if content else ""
        print(f"✓ {label}: isError={(msg.get('result') or {}).get('isError')} "
              f"长度={len(text)}")
        print("   " + text.replace("\n", " ")[:180])

    print()
    print("=== 全部通过 ===" if ok else "=== 存在问题 ===")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
