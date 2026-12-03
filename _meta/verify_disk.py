"""DiskMate 磁盘管家回归验证：四个模块各验一遍。

跑法：python _meta/verify_disk.py

验什么：
  空间图   列磁盘 → 扫一个目录 → 取树的一层 → 取大文件列表
  清扫     列类目 → 扫一个沙箱目录 → 确认扫描结果能勾选、清理要凭 scanId
  重复文件 造重复文件 → 扫描 → 隔离 → 撤销（确认只允许挪本次扫描结果里的路径）
  下载归档 配规则 → 试算 → 执行 → 撤销

破坏性测试的沙箱在仓库根的 test/ 下面，用完自动清掉。
"""

from __future__ import annotations

import json
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "_meta" / "tests"))

from harness import Client, free_port, sandbox, tool_client   # noqa: E402

TOOL = ROOT / "tools" / "DiskMate"

# 本地回环要直连，不能走代理
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

failures: list[str] = []


def check(label: str, passed: bool, detail: str = "") -> None:
    print(("  [OK] " if passed else "  [!!] ") + label + (f"  -- {detail}" if detail else ""))
    if not passed:
        failures.append(label)


def post(client: Client, path: str, payload: dict | None = None) -> dict:
    """发 POST 并拿回响应体。

    4xx 也是有效回答（服务端用 400 表达「你少带了 confirm」），不能当异常抛掉——
    恰恰是这些 400 才说明守卫生效了。
    """
    data = json.dumps(payload or {}).encode("utf-8")
    request = urllib.request.Request(
        client.base + path, data=data, method="POST",
        headers={"X-Auth-Token": client.token, "Content-Type": "application/json"},
    )
    try:
        with _OPENER.open(request, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return {"ok": False, "error": body}


def wait_scan(client: Client, path: str, timeout: float = 90.0) -> dict:
    """轮询到扫描结束。"""
    deadline = time.time() + timeout
    snap: dict = {}
    while time.time() < deadline:
        snap = client.data(path)
        if snap.get("state") in ("done", "error"):
            return snap
        time.sleep(0.25)
    return snap


# --------------------------------------------------------------------------
def 验状态(client: Client) -> None:
    print("\n--- 状态 ---")
    st = client.data("/api/status")
    check("工具名字是 DiskMate", st.get("name") == "DiskMate 磁盘管家", str(st.get("name")))
    check("四个模块都在状态里",
          set((st.get("modules") or {}).keys()) == {"sweep", "map", "dup", "sort"},
          json.dumps(list((st.get("modules") or {}).keys()), ensure_ascii=False))
    check("端口对得上", int(st.get("port") or 0) == int(client.base.rsplit(":", 1)[-1]),
          f"status={st.get('port')} base={client.base}")


def 验空间图(client: Client, box: Path) -> None:
    print("\n--- 空间图 ---")
    drives = client.data("/api/map/drives")
    check("能列出磁盘", isinstance(drives, list) and len(drives) > 0, f"{len(drives)} 个")

    (box / "big").mkdir(parents=True, exist_ok=True)
    (box / "big" / "data.bin").write_bytes(b"\0" * 200_000)
    (box / "small.txt").write_text("x", encoding="utf-8")

    out = client.post_data("/api/map/scan", {"root": str(box)})
    check("空间图扫描已启动", out.get("state") == "running", json.dumps(out, ensure_ascii=False))
    snap = wait_scan(client, "/api/map/scan")
    check("空间图扫描完成", snap.get("state") == "done",
          f"state={snap.get('state')} err={snap.get('error')}")

    tree = client.data("/api/map/tree?id=0&limit=50")
    check("能取到根节点", tree.get("id") == 0, json.dumps(tree, ensure_ascii=False)[:120])
    check("根节点有子项", len(tree.get("children") or []) > 0, f"{len(tree.get('children') or [])} 项")
    check("根节点路径对得上", tree.get("path") == str(box), f"{tree.get('path')} vs {box}")

    top = client.data("/api/map/top?limit=10")
    check("能取到大文件列表", isinstance(top, list), f"{len(top)} 项")


def 验清扫(client: Client, box: Path) -> None:
    print("\n--- 清扫 ---")
    cats = client.data("/api/sweep/categories")
    check("能列出扫描类目", isinstance(cats, list) and len(cats) > 0, f"{len(cats)} 个")

    out = client.post_data("/api/sweep/scan", {"mode": "full", "root": str(box)})
    check("全量扫描已启动", out.get("state") == "running", json.dumps(out, ensure_ascii=False))
    snap = wait_scan(client, "/api/sweep/scan?limit=5000")
    check("清扫扫描完成", snap.get("state") == "done",
          f"state={snap.get('state')} err={snap.get('error')}")
    files = (snap.get("stats") or {}).get("files")
    check("扫到了文件", (files or 0) > 0, f"files={files}")
    check("扫描带 scanId（清理要靠它对账）", bool(snap.get("scanId")), str(snap.get("scanId")))

    # 没带 confirm 必须被拒
    denied = post(client, "/api/sweep/clean", {"paths": [str(box / "small.txt")]})
    check("没确认就清理会被拒", denied.get("ok") is False, str(denied.get("error")))

    # scanId 对不上也必须被拒
    bad = post(client, "/api/sweep/clean",
               {"confirm": True, "scanId": "不对的", "paths": [str(box / "small.txt")]})
    check("scanId 对不上会被拒", bad.get("ok") is False, str(bad.get("error")))


def 验重复文件(client: Client, box: Path) -> None:
    print("\n--- 重复文件 ---")
    src = box / "dup"
    src.mkdir(parents=True, exist_ok=True)
    payload = b"hello duplicate world\n" * 100
    (src / "a1.txt").write_bytes(payload)
    (src / "a2.txt").write_bytes(payload)
    (src / "sub").mkdir(exist_ok=True)
    (src / "sub" / "a3.txt").write_bytes(payload)
    (src / "c1.txt").write_bytes(b"X" * 900)
    (src / "c2.txt").write_bytes(b"Y" * 900)

    client.post_data("/api/dup/scan", {"root": str(src), "options": {"minSize": 1}})
    snap = wait_scan(client, "/api/dup/scan")
    check("重复文件扫描完成", snap.get("state") == "done",
          f"state={snap.get('state')} err={snap.get('error')}")

    groups = snap.get("groups") or []
    check("找到 1 组重复", len(groups) == 1, f"groups={len(groups)}")
    check("大小相同但内容不同的没算重复",
          not any(g.get("size") == 900 for g in groups), "c1/c2 未出现")

    if not groups:
        return
    group = groups[0]
    check("组里是 3 份", group.get("count") == 3, f"count={group.get('count')}")
    check("默认保留一份", sum(1 for f in group["files"] if f.get("keep")) == 1)
    keep = next((f["path"] for f in group["files"] if f.get("keep")), None)
    targets = [f["path"] for f in group["files"] if f["path"] != keep]

    # 没在扫描结果里的路径不许挪走
    outside = post(client, "/api/dup/quarantine", {"confirm": True, "paths": [str(src / "c1.txt")]})
    check("不在扫描结果里的路径会被拒", outside.get("ok") is False, str(outside.get("error")))

    # 没 confirm 不许挪
    noconfirm = post(client, "/api/dup/quarantine", {"paths": targets})
    check("没确认就隔离会被拒", noconfirm.get("ok") is False, str(noconfirm.get("error")))

    moved = post(client, "/api/dup/quarantine", {"confirm": True, "paths": targets})
    check("重复文件已移入隔离区", (moved.get("data") or {}).get("moved") == 2,
          json.dumps((moved.get("data") or {}).get("failed") or [], ensure_ascii=False))
    check("保留的那份还在原处", bool(keep) and Path(keep).is_file())

    batch = ((moved.get("data") or {}).get("batch") or {}).get("id")
    check("隔离区有批次号", bool(batch), str(batch))

    undo = post(client, "/api/dup/quarantine/undo", {"batch": batch})
    check("撤销后文件都放回去了", len((undo.get("data") or {}).get("restored") or []) == 2,
          json.dumps(undo, ensure_ascii=False))
    check("原路径下文件回来了", all(Path(t).is_file() for t in targets))


def 验下载归档(client: Client, box: Path) -> None:
    print("\n--- 下载归档 ---")
    watch = box / "downloads"
    watch.mkdir(parents=True, exist_ok=True)
    (watch / "文档.txt").write_text("hello", encoding="utf-8")
    (watch / "setup.exe").write_bytes(b"MZ" + b"\0" * 100)

    cfg = client.data("/api/sort/config")
    check("能读到归档配置", isinstance(cfg, dict), json.dumps(list(cfg.keys()), ensure_ascii=False))

    # minAgeMinutes 设 0：默认是 10 分钟，太新的文件不算「就绪」，测不到归档本身
    saved = post(client, "/api/sort/config", {"watch": str(watch), "minAgeMinutes": 0})
    check("能保存监听目录", (saved.get("data") or {}).get("watch") == str(watch).replace("\\", "/"),
          str((saved.get("data") or {}).get("watch")))
    check("能保存最小文件年龄", (saved.get("data") or {}).get("minAgeMinutes") == 0,
          str((saved.get("data") or {}).get("minAgeMinutes")))

    plan = post(client, "/api/sort/plan", {})
    pdata = plan.get("data") or {}
    check("试算能出结果", isinstance(pdata, dict), json.dumps(plan, ensure_ascii=False)[:200])

    items = pdata.get("items") or []
    ready = [i for i in items if i.get("status") == "ready"]
    check("试算列出了文件", len(items) >= 2, f"{len(items)} 个（就绪 {len(ready)} 个）")

    srcs = [i["src"] for i in ready]
    noconfirm = post(client, "/api/sort/apply", {"paths": srcs})
    check("没确认就归档会被拒", noconfirm.get("ok") is False, str(noconfirm.get("error")))

    applied = post(client, "/api/sort/apply", {"confirm": True, "paths": srcs})
    adata = applied.get("data") or {}
    check("归档执行了", (adata.get("summary") or {}).get("moved") == len(srcs),
          json.dumps(adata.get("summary") or {}, ensure_ascii=False))
    check("文件确实不在下载夹里了", not (watch / "文档.txt").exists())

    run_id = (adata.get("run") or {}).get("id")
    check("拿到归档批次号", bool(run_id), str(run_id))

    undone = post(client, "/api/sort/undo", {"runId": run_id})
    check("撤销成功", undone.get("ok") is True, json.dumps(undone, ensure_ascii=False)[:200])
    check("文件放回来了", (watch / "文档.txt").exists())


# --------------------------------------------------------------------------
def 备份运行时数据(tool: Path, box: Path) -> dict:
    """把工具的运行时数据挪到沙箱里，测完原样放回去。

    验证会改 sorter.json 的监听目录、会在 quarantine/ 里落批次记录——
    这些是用户的数据，验证完必须回到原样。
    """
    saved: dict = {}
    cfg = tool / "sorter.json"
    if cfg.is_file():
        saved["sorter.json"] = cfg.read_bytes()
    quarantine = tool / "quarantine"
    if quarantine.is_dir():
        moved = box / "_quarantine-backup"
        shutil.move(str(quarantine), str(moved))
        saved["quarantine"] = moved
    return saved


def 还原运行时数据(tool: Path, saved: dict) -> None:
    cfg = tool / "sorter.json"
    if "sorter.json" in saved:
        cfg.write_bytes(saved["sorter.json"])
    if "quarantine" in saved:
        shutil.move(str(saved["quarantine"]), str(tool / "quarantine"))


# --------------------------------------------------------------------------
def main() -> int:
    if not (TOOL / "diskmate.py").is_file():
        print(f"找不到工具：{TOOL}")
        return 2

    port = free_port()
    with sandbox("verify-disk") as box:
        saved = 备份运行时数据(TOOL, box)
        try:
            with tool_client(TOOL, entry="diskmate.py", port=port) as client:
                验状态(client)
                验空间图(client, box)
                验清扫(client, box)
                验重复文件(client, box)
                验下载归档(client, box)
        finally:
            还原运行时数据(TOOL, saved)

    print()
    if failures:
        print(f"[FAIL] {len(failures)} 项未通过：" + " / ".join(failures))
        return 1
    print("[PASS] DiskMate 全部通过：空间图 / 清扫 / 重复文件 / 下载归档")
    return 0


if __name__ == "__main__":
    sys.exit(main())
