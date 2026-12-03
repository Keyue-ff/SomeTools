"""把 _meta/kit.py 分发到各工具的 core/_kit.py，并检查有没有漂移。

    python _meta/sync_kit.py           # 同步
    python _meta/sync_kit.py --check   # 只检查，不一致时退出码 1

为什么要复制而不是共享导入：工具必须能单独拷走运行。
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

META = Path(__file__).resolve().parent
ROOT = META.parent
MASTER = META / "kit.py"


def targets() -> list[Path]:
    return sorted(p for p in (ROOT / "tools").glob("*/core") if p.is_dir())


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="分发/检查 kit")
    parser.add_argument("--check", action="store_true", help="只检查，不写入")
    args = parser.parse_args(argv)

    if not MASTER.is_file():
        print(f"[x] 找不到母本：{MASTER}")
        return 2

    master_hash = digest(MASTER)
    drift = []

    for folder in targets():
        target = folder / "_kit.py"
        current = digest(target)
        name = folder.parent.name

        if current == master_hash:
            print(f"  = {name:<20} 一致")
            continue

        if args.check:
            state = "缺失" if not target.is_file() else "不一致"
            print(f"  ! {name:<20} {state}")
            drift.append(name)
            continue

        shutil.copy2(MASTER, target)
        print(f"  > {name:<20} 已同步")

    if args.check:
        if drift:
            print(f"\n有 {len(drift)} 个工具需要同步：python _meta\\sync_kit.py")
            return 1
        print("\n全部一致。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
