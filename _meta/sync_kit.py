"""把母本分发到各工具，并检查有没有漂移。

    python _meta/sync_kit.py           # 同步
    python _meta/sync_kit.py --check   # 只检查，不一致时退出码 1

要分发的东西：

    _meta/kit.py      ->  各工具 core/_kit.py    （后端外壳：鉴权、静态服务、退出）
    _meta/webkit.js  ->  各工具 web/webkit.js  （前端底座：取令牌、发请求、弹提示）
    _meta/webkit.css ->  各工具 web/webkit.css （前端底座：配色变量、通用零件）
    _meta/syskit.py  ->  系统类工具 core/_syskit.py （进程枚举 / 详情 / 结束 / 端口 / 窗口）

为什么要复制而不是共享导入：工具必须能单独拷走运行，
不能依赖 `../_kit` 这种上一级路径。
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

META = Path(__file__).resolve().parent
ROOT = META.parent

# (母本, 目标文件名, 目标目录模板, 只发给哪些工具)
# LocalTrafficAnalyse 与 WatchProgress 是收纳进来的既有项目，界面风格不是一套，
# 不往它们那儿塞工具箱的前端底座。
DISTRIBUTIONS = [
    (META / "kit.py", "_kit.py", "tools/{tool}/core", "toolkit"),
    (META / "webkit.js", "webkit.js", "tools/{tool}/web", "toolkit"),
    (META / "webkit.css", "webkit.css", "tools/{tool}/web", "toolkit"),
    (META / "syskit.py", "_syskit.py", "tools/{tool}/core", "syskit"),
]

# 控制台自己也用前端底座（它的界面是自己一套设计，只借零件）
CONSOLE_DISTRIBUTIONS = [
    (META / "webkit.js", "webkit.js", "web"),
    (META / "webkit.css", "webkit.css", "web"),
]

# 收纳进来的既有项目，不参与分发
EXTERNAL = {"LocalTrafficAnalyse", "WatchProgress"}

# 系统类工具才需要进程底座（枚举 / 详情 / 结束 / 端口 / 窗口）。
# 磁盘、诊断、命令面板那几个不碰进程，别给它们塞。
SYSKIT = {"ZombieSweep", "StartupAudit", "FileUnlock", "PortLens"}


def tool_dirs() -> list[Path]:
    return sorted(p for p in (ROOT / "tools").glob("*") if p.is_dir())


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def targets_for(master: Path, name: str, template: str, kind: str,
                tools: list[Path]) -> list[tuple[Path, str]]:
    """母本 -> [(目标文件, 说明)]"""
    out = []
    for tool in tools:
        if kind == "toolkit" and tool.name in EXTERNAL:
            continue
        if kind == "syskit" and tool.name not in SYSKIT:
            continue
        if "{tool}" in template:
            folder = ROOT / template.format(tool=tool.name)
            out.append((folder / name, f"{tool.name}/{folder.name}/{name}"))
        else:
            folder = ROOT / template
            out.append((folder / name, f"{folder.as_posix()}/{name}"))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="分发/检查母本")
    parser.add_argument("--check", action="store_true", help="只检查，不写入")
    args = parser.parse_args(argv)

    if not META.joinpath("kit.py").is_file():
        print(f"[x] 找不到母本：{META / 'kit.py'}")
        return 2

    tools = tool_dirs()
    if not tools:
        print("[x] tools/ 下没有工具目录")
        return 2

    drift: list[str] = []
    for master, name, template, kind in DISTRIBUTIONS:
        if not master.is_file():
            print(f"  ! 母本不存在，跳过：{master.name}")
            continue
        master_hash = digest(master)
        for target, label in targets_for(master, name, template, kind, tools):
            current = digest(target)
            if current == master_hash:
                print(f"  = {label:<42} 一致")
                continue
            if args.check:
                state = "缺失" if not target.is_file() else "不一致"
                print(f"  ! {label:<42} {state}")
                drift.append(label)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(master, target)
            print(f"  > {label:<42} 已同步")

    # 控制台自己的前端底座
    for master, name, template in CONSOLE_DISTRIBUTIONS:
        if not master.is_file():
            continue
        master_hash = digest(master)
        target = ROOT / template / name
        label = f"控制台/{template}/{name}"
        if digest(target) == master_hash:
            print(f"  = {label:<42} 一致")
            continue
        if args.check:
            state = "缺失" if not target.is_file() else "不一致"
            print(f"  ! {label:<42} {state}")
            drift.append(label)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(master, target)
        print(f"  > {label:<42} 已同步")

    if args.check:
        if drift:
            print(f"\n有 {len(drift)} 处需要同步：python _meta\\sync_kit.py")
            return 1
        print("\n全部一致。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
