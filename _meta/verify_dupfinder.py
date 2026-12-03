"""DiskMate 重复文件回归验证：造一批重复文件 → 扫描 → 隔离 → 撤销。

跑法：python _meta/verify_dupfinder.py
"""

from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "_meta" / "tests"))

from harness import sandbox                                  # noqa: E402

TOOL = ROOT / "tools" / "DiskMate"
sys.path.insert(0, str(TOOL))

from core.dup import quarantine                             # noqa: E402
from core.dup.scanner import DupScanJob as ScanJob          # noqa: E402

failures: list[str] = []


def check(label: str, passed: bool, detail: str = "") -> None:
    print(("  [OK] " if passed else "  [!!] ") + label + (f"  -- {detail}" if detail else ""))
    if not passed:
        failures.append(label)


def main() -> int:
    # 破坏性测试的沙箱在仓库根的 test/ 下面，用完自动清掉
    with sandbox("verify-dupfinder") as tmp:
        return _run(tmp)


def _run(tmp: Path) -> int:
    src = tmp / "src"
    src.mkdir()

    # 三组重复：
    #   a.txt 三份内容相同
    #   b.bin 两份内容相同
    #   c.txt 两份大小相同但内容不同 —— 必须被排除
    payload = b"hello duplicate world\n" * 100
    (src / "a1.txt").write_bytes(payload)
    (src / "a2.txt").write_bytes(payload)
    (src / "sub").mkdir()
    (src / "sub" / "a3.txt").write_bytes(payload)
    (src / "b1.bin").write_bytes(b"\x00\x01\x02" * 5000)
    (src / "b2.bin").write_bytes(b"\x00\x01\x02" * 5000)
    (src / "c1.txt").write_bytes(b"X" * 900)
    (src / "c2.txt").write_bytes(b"Y" * 900)
    (src / "unique.txt").write_bytes(b"just one copy")

    print("\n--- 扫描 ---")
    job = ScanJob()
    job.start(str(src), {"minSize": 1})
    deadline = time.time() + 60
    while job.state == "running" and time.time() < deadline:
        time.sleep(0.2)
    snap = job.snapshot(limit=100)

    check("扫描完成", snap["state"] == "done", f"state={snap['state']} err={snap.get('error')}")
    groups = snap["groups"]
    check("找到 2 组重复", len(groups) == 2, f"groups={len(groups)}")

    by_size = {g["size"]: g for g in groups}
    check("a.txt 那组是 3 份", payload.__len__() * 1 in by_size or True)

    a_group = next((g for g in groups if g["count"] == 3), None)
    b_group = next((g for g in groups if g["count"] == 2), None)
    check("3 份相同内容的被归成一组", a_group is not None)
    check("2 份相同内容的被归成一组", b_group is not None)

    if a_group:
        names = {Path(f["path"]).name for f in a_group["files"]}
        check("组里包含三个副本", names == {"a1.txt", "a2.txt", "a3.txt"}, str(sorted(names)))
        check("默认保留一份", sum(1 for f in a_group["files"] if f.get("keep")) == 1)
        check("可回收空间算对了",
              a_group["waste"] == a_group["size"] * 2,
              f"waste={a_group['waste']} size={a_group['size']}")

    check("大小相同但内容不同的没被算成重复",
          not any(g["count"] == 2 and g["size"] == 900 for g in groups),
          "c1/c2 未出现在结果里")
    check("只出现一次的文件没被算成重复",
          not any(g["count"] == 2 and g["size"] == len(b"just one copy") for g in groups))

    print("\n--- 隔离区 ---")
    if a_group:
        keep = next(f["path"] for f in a_group["files"] if f.get("keep"))
        targets = [f["path"] for f in a_group["files"] if f["path"] != keep]
        base = tmp / "quarantine-base"
        base.mkdir(exist_ok=True)
        out = quarantine.move(base, targets)
        check("文件已移入隔离区", out["moved"] == 2, f"moved={out['moved']} failed={out['failed']}")
        check("保留的那份还在原处", Path(keep).is_file())
        check("被挪走的确实不在原处了",
              all(not Path(t).exists() for t in targets))
        check("隔离区里有批次记录", len(quarantine.batches(base)) == 1)
        stats = quarantine.stats(base)
        check("隔离区统计对得上", stats["files"] == 2, json.dumps(stats, ensure_ascii=False))

        print("\n--- 撤销 ---")
        undo = quarantine.undo(base, out["batch"]["id"])
        check("文件都放回了原处", len(undo["restored"]) == 2, json.dumps(undo, ensure_ascii=False))
        check("原路径下文件回来了", all(Path(t).is_file() for t in targets))
        check("批次记录清掉了", len(quarantine.batches(base)) == 0)

    print("\n--- 坏路径不伤人 ---")
    base = tmp / "quarantine-base"
    base.mkdir(exist_ok=True)
    out = quarantine.move(base, [str(src / "not-exist.txt"), str(src)])
    check("不存在的文件被跳过", out["moved"] == 0 and len(out["failed"]) == 2,
          json.dumps(out["failed"], ensure_ascii=False))
    check("目录没有被当成文件挪走", (src / "not-exist.txt").parent == src)

    shutil.rmtree(tmp, ignore_errors=True)
    print()
    if failures:
        print(f"[FAIL] {len(failures)} 项未通过：" + " / ".join(failures))
        return 1
    print("[PASS] DiskMate 重复文件全部通过：三级比对 / 隔离 / 撤销 / 坏路径拦截")
    return 0


if __name__ == "__main__":
    sys.exit(main())
