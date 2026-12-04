"""一次跑完全部检查——本地和 CI 用的是同一套。

    python _meta/ci.py            跑全部
    python _meta/ci.py --fast     跳过慢的（回归验证）

检查项：

    1 编译      所有 Python 文件能编过
    2 母本漂移  各工具的 _kit.py / webkit.* 与母本一致
    3 声明撞名  前端顶层声明不和 webkit 撞名（撞了整页白屏）
    4 前端冒烟  真的把 webkit.js + app.js 加载一遍，看会不会炸
    5 单元测试  控制台 + 各工具的 pytest
    6 回归验证  端口 / 配置中心 / 重复文件 / 日志聚合 四套

破坏性测试的沙箱在 `test/` 下面。
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
META = ROOT / "_meta"

# 工具箱自研组件（外部项目不参与前端母本与测试）
TOOLS = ["DevDoctor", "DiskMate", "FileUnlock", "PortLens", "SnippetBox",
         "StartupAudit", "ZombieSweep"]


class 汇总:
    def __init__(self):
        self.行: list[tuple[str, bool, str]] = []

    def 记(self, 名称: str, 通过: bool, 说明: str = "") -> None:
        self.行.append((名称, 通过, 说明))
        标记 = "PASS" if 通过 else "FAIL"
        print(f"  [{标记}] {名称}" + (f"  —— {说明}" if 说明 else ""))

    @property
    def 全过(self) -> bool:
        return all(ok for _, ok, _ in self.行)


def 跑(命令: list[str], 说明: str, cwd: Path | None = None) -> tuple[bool, str]:
    try:
        完 = subprocess.run(
            命令, cwd=str(cwd or ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=900,
        )
    except subprocess.TimeoutExpired:
        return False, "超时"
    except FileNotFoundError as exc:
        return False, f"找不到可执行文件：{exc}"
    if 完.returncode == 0:
        return True, ""
    输出 = (完.stdout or "") + (完.stderr or "")
    尾巴 = "\n".join(输出.strip().splitlines()[-12:])
    return False, 尾巴


def 有工具代码() -> bool:
    return (ROOT / "tools" / "DiskMate" / "core" / "_kit.py").is_file()


# --------------------------------------------------------------------------
def 检查编译(结果: 汇总) -> None:
    目标 = [str(ROOT / "core"), str(ROOT / "_meta"), str(ROOT / "tests")]
    工具目录 = [str(ROOT / "tools" / t) for t in TOOLS if (ROOT / "tools" / t).is_dir()]
    通过, 说明 = 跑([sys.executable, "-m", "compileall", "-q", *目标, *工具目录], "编译")
    结果.记("编译检查", 通过, 说明)


def 检查母本(结果: 汇总) -> None:
    通过, 说明 = 跑([sys.executable, str(META / "sync_kit.py"), "--check"], "母本漂移")
    结果.记("母本漂移检查", 通过, 说明)


def 检查声明(结果: 汇总) -> None:
    通过, 说明 = 跑([sys.executable, str(META / "check_dup_decls.py")], "声明撞名")
    结果.记("前端声明撞名检查", 通过, 说明)


def 检查前端冒烟(结果: 汇总) -> None:
    node = shutil.which("node")
    if not node:
        结果.记("前端冒烟测试", True, "没装 node，跳过")
        return
    通过, 说明 = 跑([node, str(META / "tests" / "frontend_smoke.mjs")], "前端冒烟")
    结果.记("前端冒烟测试", 通过, 说明)


def 检查单元测试(结果: 汇总) -> None:
    通过, 说明 = 跑([sys.executable, "-m", "pytest", "tests", "-q"], "控制台单测", cwd=ROOT)
    结果.记("控制台单元测试", 通过, 说明)

    for 工具 in TOOLS:
        目录 = ROOT / "tools" / 工具
        if not (目录 / "tests").is_dir():
            continue
        通过, 说明 = 跑([sys.executable, "-m", "pytest", "tests", "-q"], f"{工具} 单测", cwd=目录)
        结果.记(f"{工具} 单元测试", 通过, 说明)


def 检查回归(结果: 汇总) -> None:
    通过, 说明 = 跑([sys.executable, str(META / "verify_all.py")], "回归验证")
    结果.记("回归验证", 通过, 说明)


# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="跑完全部检查")
    parser.add_argument("--fast", action="store_true", help="跳过慢的回归验证")
    args = parser.parse_args(argv)

    print("\n检查环境")
    print(f"  仓库      {ROOT}")
    print(f"  工具代码  {'在' if 有工具代码() else '不在（工具相关的检查会跳过）'}")
    print(f"  沙箱      {ROOT / 'test'}")

    结果 = 汇总()
    开始 = time.time()

    print("\n[1/6] 编译")
    检查编译(结果)
    print("\n[2/6] 母本漂移")
    if 有工具代码():
        检查母本(结果)
    else:
        结果.记("母本漂移检查", True, "tools/ 不在，跳过")
    print("\n[3/6] 声明撞名")
    if 有工具代码():
        检查声明(结果)
    else:
        结果.记("前端声明撞名检查", True, "tools/ 不在，跳过")
    print("\n[4/6] 前端冒烟")
    if 有工具代码():
        检查前端冒烟(结果)
    else:
        结果.记("前端冒烟测试", True, "tools/ 不在，跳过")
    print("\n[5/6] 单元测试")
    检查单元测试(结果)
    print("\n[6/6] 回归验证")
    if args.fast:
        结果.记("回归验证", True, "--fast 跳过")
    else:
        检查回归(结果)

    用时 = time.time() - 开始
    print(f"\n{'=' * 58}")
    for 名称, 通过, 说明 in 结果.行:
        print(f"  {'PASS' if 通过 else 'FAIL'}  {名称}" + (f"  —— {说明}" if 说明 and not 通过 else ""))
    print("=" * 58)
    print(f"  用时 {用时:.1f} 秒")
    if 结果.全过:
        print("  全部通过")
        return 0
    print("  有没过的地方")
    return 1


if __name__ == "__main__":
    sys.exit(main())
