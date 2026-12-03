"""一次跑完全部回归验证。

    python _meta/verify_all.py

每个验证脚本都是独立的，单独跑也可以（加 --only 名字可以只跑一个）。
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

META = Path(__file__).resolve().parent

SUITES = [
    ("port", "verify_port.py", "端口归属：探活 / 停止 / 界面地址都指向真实进程"),
    ("vault", "verify_vault.py", "配置中心：快照 / 对比 / 还原"),
    ("disk", "verify_disk.py", "磁盘管家：空间图 / 清扫 / 重复文件 / 下载归档"),
    ("dupfinder", "verify_dupfinder.py", "重复文件：三级比对 / 隔离 / 撤销"),
    ("logscope", "verify_logscope.py", "日志聚合：时间线 / 高亮 / 筛选 / 导出"),
]


def main(argv: list[str]) -> int:
    only = ""
    for index, item in enumerate(argv):
        if item == "--only" and index + 1 < len(argv):
            only = argv[index + 1]

    results = []
    for name, script, desc in SUITES:
        if only and only != name:
            continue
        print(f"\n{'=' * 62}")
        print(f"  {name}  —  {desc}")
        print("=" * 62)
        started = time.time()
        done = subprocess.run(
            [sys.executable, str(META / script)],
            cwd=str(META.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        elapsed = time.time() - started
        sys.stdout.write(done.stdout or "")
        if done.returncode != 0:
            sys.stdout.write(done.stderr or "")
        results.append((name, done.returncode == 0, elapsed))
        print(f"  ({elapsed:.1f}s)")

    print(f"\n{'=' * 62}")
    for name, ok, elapsed in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name:<12} {elapsed:.1f}s")
    failed = [name for name, ok, _ in results if not ok]
    print("=" * 62)
    if failed:
        print(f"  失败：{', '.join(failed)}")
        return 1
    print("  全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
