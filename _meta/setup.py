#!/usr/bin/env python
"""启动前的就绪自检与准备。

    python _meta/setup.py                     检查 + 把能自动补的补上（默认）
    python _meta/setup.py --check             只检查，什么都不动
    python _meta/setup.py --quick             只列没准备好的工具（start.bat 用这个）
    python _meta/setup.py --tool watch-progress   只处理某一个工具
    python _meta/setup.py --yes               跳过确认，直接编译

为什么要单独有这个脚本：

控制台和工具现在在**同一个仓库**里，但编译产物和虚拟环境**不入库**——
新克隆一份下来，WatchProgress 缺 dist/WatchProgress.exe，
本地流量分析缺 .venv/。控制台里卡片会变灰，可它不告诉你为什么。

「这个工具在这台机器上能不能跑」只有一条判据，而且**已经有共享实现**了：
`_meta/toolstate.py` —— 清单里 command[0] 解出来的东西在不在。
这里直接用它，**不再另写一套判断**：两套判断早晚会对不上，
到时候「自检说好了、启动却失败」是最难查的那种问题。
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
META = ROOT / "_meta"

# core 在仓库根、toolstate 在 _meta 下面——两个都得能 import 到
for _路径 in (ROOT, META):
    if str(_路径) not in sys.path:
        sys.path.insert(0, str(_路径))

from core.manifest import Manifest, ManifestError  # noqa: E402
from toolstate import 汇总, 逐个检查  # noqa: E402

# 控制台要 Python 3.10+（core/manifest.py 用了 3.10 的语法）
最低Python = (3, 10)

# 编译 WatchProgress 的超时：dotnet 首次还原依赖可能很慢，给足时间
编译超时 = 900


def 找命令(名字: str) -> str:
    """在 PATH 里找命令，找不到就返回空串。

    单独包一层是为了让测试能替换它——
    monkeypatch shutil.which 会波及整个进程，这里只影响本模块。
    """
    return shutil.which(名字) or ""


# --------------------------------------------------------------------------
# 环境
# --------------------------------------------------------------------------
def 环境检查() -> list[dict]:
    """机器上的前置条件。

    返回 [{名称, 通过, 必需, 说明}]：
        必需  缺了这件事就做不成（Python）
        非必需 缺了只是少一项能力（git 只在更新时用得上）
    """
    行: list[dict] = []

    版本 = sys.version_info
    行.append({
        "名称": "Python 3.10+",
        "通过": (版本.major, 版本.minor) >= 最低Python,
        "必需": True,
        "说明": f"{版本.major}.{版本.minor}.{版本.micro}（{sys.executable}）",
    })

    git = 找命令("git")
    行.append({
        "名称": "git",
        "通过": bool(git),
        "必需": False,
        "说明": git or "没找到（更新工具时要用到，不影响启动）",
    })

    dotnet = 找命令("dotnet")
    行.append({
        "名称": ".NET SDK",
        "通过": bool(dotnet),
        "必需": False,
        "说明": dotnet or "没找到（只有编译 WatchProgress 才需要它）",
    })

    return 行


# --------------------------------------------------------------------------
# 工具就绪
# --------------------------------------------------------------------------
def 工具状态(工具清单: list[dict]) -> list[dict]:
    """逐个工具的就绪状态。

    这里**只调 toolstate**，判断标准永远只有一条：
    清单里 command[0] 解出来的东西在不在。
    """
    return 逐个检查(工具清单)


def 相对仓库(路径: Path) -> str:
    """尽量给出能直接复制执行的相对路径。"""
    try:
        return Path(路径).resolve().relative_to(ROOT).as_posix()
    except (ValueError, OSError):
        return str(路径)


def 显示路径(文本: str) -> str:
    """把绝对路径缩成仓库里的相对路径，给用户看的时候短得多。"""
    try:
        return Path(文本).resolve().relative_to(ROOT).as_posix()
    except (ValueError, OSError):
        return 文本


def 发布参数() -> list[str]:
    """dotnet publish 的参数（不含 dotnet 自己）。

    和 tools/WatchProgress/README.md 里写的命令保持一致——
    照着 README 手动敲一遍，结果必须一样。
    """
    return [
        "publish", "-c", "Release", "-r", "win-x64",
        "--self-contained", "false", "-p:PublishSingleFile=true", "-o", "../dist",
    ]


def 发布命令文本() -> str:
    """给用户看的发布命令（一行，可直接复制）。"""
    return "dotnet " + " ".join(发布参数())


def 补救方案(工具: dict, 状态: dict) -> dict:
    """给一个没准备好的工具找出补救办法。

    返回 {能自动: bool, 说明: str, 步骤: [str]}。

    只有一种情况能自动补：**WatchProgress 缺编译产物**。
    其余的缺的是虚拟环境和第三方依赖——装依赖要联网、要下载、
    还要动用户的环境，属于「太重」的动作，所以只给确切命令让用户自己跑。
    """
    目录 = Path(状态.get("工具目录") or "")
    缺项 = [str(x) for x in (状态.get("缺") or [])]

    # 清单里的启动程序是个系统命令 → 装好并加进 PATH
    系统命令缺 = [x for x in 缺项 if "/" not in x and "\\" not in x]
    if 系统命令缺:
        return {
            "能自动": False,
            "说明": f"系统里找不到 {系统命令缺[0]}，装好并加进 PATH（上面的环境检查有说）",
            "步骤": [],
        }

    # 缺编译产物 → 能自己造出来
    if 工具.get("id") == "watch-progress":
        return {
            "能自动": True,
            "说明": "缺编译产物 dist/WatchProgress.exe，setup.bat 能直接编译出来",
            "步骤": [
                f"cd {相对仓库(目录 / 'src')}",
                发布命令文本(),
            ],
        }

    # 缺工具自己的虚拟环境 → 给建 venv + 装依赖的命令
    if 目录 and any(".venv" in x for x in 缺项):
        步骤 = [f"cd {相对仓库(目录)}", "python -m venv .venv"]
        if (目录 / "requirements.txt").is_file():
            步骤.append(r".venv\Scripts\python.exe -m pip install -r requirements.txt")
            说明 = "缺虚拟环境，建好并装上依赖就能跑"
        else:
            说明 = "缺虚拟环境，建好即可（该工具没有 requirements.txt，依赖看它自己的 README）"
        return {"能自动": False, "说明": 说明, "步骤": 步骤}

    # 兜底：启动程序不在，说清是哪条路径
    return {
        "能自动": False,
        "说明": "启动程序不在——确认这个工具目录是完整的（拉取没拉全？），或按它自己的 README 重建",
        "步骤": [],
    }


# --------------------------------------------------------------------------
# 构建
# --------------------------------------------------------------------------
def 构建输出目录(工具目录: Path) -> Path:
    """构建产物最终落在哪儿。

    发布命令用的是 `-o ../dist`，而它是在 <工具目录>/src 下执行的，
    所以真实落点是 <工具目录>/dist。这里算出来是为了**核对**，
    算得对不上就拒绝构建——安全底线：只写 dist/，不写别处。
    """
    return (Path(工具目录) / "src" / "../dist").resolve()


def 构建WatchProgress(工具目录: Path) -> dict:
    """编译 WatchProgress，产出 dist/WatchProgress.exe。

    返回 {成功: bool, 耗时: float, 说明: str, 产物: str, 输出: str}。

    安全底线：产物只写 tools/WatchProgress/dist/ 和 src/{obj,bin}/，
    这两个目录都在工具自己的 .gitignore 里，不入库；
    不删任何文件，不动仓库里别的地方。
    """
    开始 = time.time()
    工具目录 = Path(工具目录)
    源码目录 = 工具目录 / "src"
    目标 = 工具目录 / "dist" / "WatchProgress.exe"

    def 失败(说明: str, 输出: str = "") -> dict:
        return {"成功": False, "耗时": time.time() - 开始, "说明": 说明,
                "产物": "", "输出": 输出}

    if not 源码目录.is_dir():
        return 失败(f"找不到源码目录：{源码目录}")
    if not list(源码目录.glob("*.csproj")):
        return 失败(f"{源码目录} 里没有 .csproj，不是能编译的 .NET 工程")

    dotnet = 找命令("dotnet")
    if not dotnet:
        return 失败("没装 .NET SDK，装了才能编译（https://dotnet.microsoft.com/download/dotnet/9.0）")

    # 安全底线：产物目录必须正好是 <工具目录>/dist
    if 构建输出目录(工具目录) != (工具目录 / "dist").resolve():
        return 失败(f"产物目录算错了（{构建输出目录(工具目录)}），拒绝构建")

    命令 = [dotnet] + 发布参数()
    print(f"    执行：{发布命令文本()}")
    print(f"    目录：{相对仓库(源码目录)}")
    print("    （首次编译要还原依赖，可能要几分钟）")

    try:
        完 = subprocess.run(
            命令, cwd=str(源码目录), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=编译超时,
        )
    except subprocess.TimeoutExpired:
        return 失败(f"编译超时（{编译超时 // 60} 分钟）")
    except OSError as exc:
        return 失败(f"起不来 dotnet：{exc}")

    用时 = time.time() - 开始
    输出 = ((完.stdout or "") + (完.stderr or "")).strip()
    尾巴 = "\n".join(输出.splitlines()[-15:])

    if 完.returncode != 0:
        return {"成功": False, "耗时": 用时, "说明": f"编译失败（退出码 {完.returncode}）",
                "产物": "", "输出": 尾巴}

    if not 目标.exists():
        return {"成功": False, "耗时": 用时,
                "说明": f"编译跑完了，但没找到产物：{显示路径(str(目标))}", "输出": 尾巴}

    大小 = 目标.stat().st_size
    return {
        "成功": True,
        "耗时": 用时,
        "说明": f"编译完成：{显示路径(str(目标))}（{大小 / 1024:.0f} KB）",
        "产物": str(目标),
        "输出": 尾巴,
    }


# --------------------------------------------------------------------------
# 确认
# --------------------------------------------------------------------------
def 确认(问题: str, 自动同意: bool) -> bool:
    """要不要现在动手。

    没有交互终端（CI、脚本、自动化）时没法问，就直接做——
    但会先把话说清楚，免得看的人以为卡住了。
    """
    if 自动同意:
        return True
    try:
        交互 = bool(sys.stdin) and sys.stdin.isatty()
    except Exception:
        交互 = False
    if not 交互:
        print("    （当前不是交互终端，无法询问，直接开始）")
        return True
    try:
        答 = input(f"    {问题} [Y/n] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return 答 in ("", "y", "yes", "是", "好")


# --------------------------------------------------------------------------
# 输出
# --------------------------------------------------------------------------
def 显示宽度(文本: str) -> int:
    """终端里中文占两列，对齐要按显示宽度算，不能按 len()。"""
    return sum(2 if unicodedata.east_asian_width(字) in ("W", "F") else 1 for 字 in 文本)


def 填充(文本: str, 宽度: int) -> str:
    """按显示宽度右侧补空格。"""
    return 文本 + " " * max(0, 宽度 - 显示宽度(文本))


def 打印环境(行: list[dict]) -> None:
    print()
    print("[1/3] 环境")
    for 项 in 行:
        标记 = "[OK]" if 项["通过"] else "[!!]"
        标记 += "*" if 项["必需"] else " "
        print(f"  {标记} {填充(项['名称'], 14)} {项['说明']}")
    if not all(项["通过"] for 项 in 行 if 项["必需"]):
        print("      （带 * 的是必需的，没过就得先解决）")


def 打印缺失(工具: dict, 状态: dict, 方案: dict | None = None) -> None:
    """把「缺什么、怎么补」说清楚。"""
    缺项 = [显示路径(str(x)) for x in (状态.get("缺") or [])]
    if 缺项:
        print(f"       缺：{'、'.join(缺项)}")
    if 方案:
        print(f"       补：{方案['说明']}")
        for 步 in 方案["步骤"]:
            print(f"           {步}")


def 打印工具(工具清单: list[dict], 状态清单: list[dict], 缩进: str = "  ",
           只要没就绪: bool = False) -> None:
    for 工具 in 工具清单:
        状态 = 下一状态(状态清单, 工具.get("id", ""))
        if 只要没就绪 and 状态["ready"]:
            continue
        名称 = 工具.get("name") or 工具.get("id", "")
        目录 = 相对仓库(Path(工具.get("dir") or ""))
        if 状态["ready"]:
            print(f"{缩进}[OK] {填充(名称, 20)} {目录}")
        else:
            print(f"{缩进}[!!] {填充(名称, 20)} {目录}")
            方案 = 补救方案(工具, 状态)
            打印缺失(工具, 状态, 方案)


def 下一状态(状态清单: list[dict], 工具id: str) -> dict:
    for 状态 in 状态清单:
        if 状态.get("id") == 工具id:
            return 状态
    return {"ready": False, "原因": "没查到状态", "缺": [], "工具目录": "",
            "入口": "", "id": 工具id, "name": 工具id, "dir": ""}


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def 解析参数(argv: list[str] | None) -> argparse.Namespace:
    解析器 = argparse.ArgumentParser(
        prog="setup.py",
        description="SomeTools 启动前的就绪自检与准备",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "默认动作：检查 + 把能自动补的补上（编译 WatchProgress）。\n"
            "  --check   只检查，什么都不动\n"
            "  --quick   只列没准备好的工具（start.bat 用这个）\n"
            "  --tool ID 只处理这一个工具\n"
            "  --yes     跳过确认，直接编译"
        ),
    )
    解析器.add_argument("--check", action="store_true", help="只检查，不动手")
    解析器.add_argument("--quick", action="store_true", help="只列没准备好的工具")
    解析器.add_argument("--tool", default="", metavar="ID", help="只处理这一个工具")
    解析器.add_argument("--yes", action="store_true", help="跳过确认，直接动手")
    return 解析器.parse_args(argv)


def 主(argv: list[str] | None = None, *, 清单路径: Path | None = None,
      构建器=None) -> int:
    """跑一遍自检（必要时把能补的补上）。

    返回码：0 全就绪 / 1 还有没就绪的 / 2 参数或清单有问题。
    """
    参数 = 解析参数(argv)
    只检查 = 参数.check or 参数.quick
    构建 = 构建器 or 构建WatchProgress

    # 终端里跟随控制台代码页（中文不乱码），重定向到文件时统一 UTF-8
    for 流 in (sys.stdout, sys.stderr):
        try:
            if not 流.isatty():
                流.reconfigure(encoding="utf-8", errors="replace")
            else:
                流.reconfigure(errors="replace")
        except Exception:
            pass

    try:
        清单 = Manifest(清单路径) if 清单路径 else Manifest()
    except ManifestError as exc:
        print(f"[错误] 清单读取失败：{exc}")
        return 2

    工具清单 = list(清单.tools)
    if 参数.tool:
        工具清单 = [t for t in 工具清单 if t.get("id") == 参数.tool]
        if not 工具清单:
            print(f"[错误] 没有这个工具：{参数.tool}")
            print("       可用的 id：" + "、".join(t.get("id", "") for t in 清单.tools))
            return 2

    状态清单 = 工具状态(工具清单)

    # -- 快速模式：start.bat 用。少说点话，重点是「缺什么、怎么补」 ----
    if 参数.quick:
        未就绪 = [c for c in 状态清单 if not c["ready"]]
        if not 未就绪:
            print("  [OK] 所有工具都已就绪")
            return 0
        print(f"  有 {len(未就绪)} 个工具还没准备好：")
        打印工具(工具清单, 状态清单, 只要没就绪=True)
        return 1

    print("=" * 58)
    print("  SomeTools · 启动前自检")
    print("=" * 58)
    print(f"  仓库  {ROOT}")
    print(f"  模式  {'只检查' if 只检查 else '检查 + 准备（能自动补的自动补）'}"
          + (f" · 只看 {参数.tool}" if 参数.tool else ""))

    打印环境(环境检查())

    print()
    print(f"[2/3] 工具就绪（清单里 {len(工具清单)} 个）")
    打印工具(工具清单, 状态清单)

    # -- 准备：只对能自动补的工具动手 -------------------------------
    if not 只检查:
        for 工具 in 工具清单:
            状态 = 下一状态(状态清单, 工具.get("id", ""))
            if 状态["ready"]:
                continue
            方案 = 补救方案(工具, 状态)
            if not 方案["能自动"]:
                continue

            print()
            print(f"  准备 {工具.get('name') or 工具.get('id')} —— {方案['说明']}")
            if not 确认("要现在编译吗？（可能要几分钟）", 参数.yes):
                print("    已跳过。")
                continue

            结果 = 构建(Path(状态["工具目录"]))
            print(f"    用时 {结果['耗时']:.1f} 秒")
            print(f"    {结果['说明']}")
            if not 结果["成功"] and 结果.get("输出"):
                print("    —— dotnet 最后的输出 ——")
                for 行 in 结果["输出"].splitlines():
                    print(f"    {行}")
            # 编译完重新判定一次，用的是同一份 toolstate
            状态清单 = 工具状态(工具清单)

    # -- 总结 --------------------------------------------------------
    总 = 汇总(状态清单)
    未就绪 = 总["未就绪"]
    print()
    print("[3/3] 总结")
    print(f"  就绪 {len(总['就绪'])} 个，未就绪 {len(未就绪)} 个（共 {总['总数']} 个）")

    if 未就绪:
        print("  还没准备好的：")
        for 状态 in 未就绪:
            工具 = next((t for t in 工具清单 if t.get("id") == 状态.get("id")), {})
            print(f"    · {状态.get('name') or 状态.get('id')}")
            方案 = 补救方案(工具, 状态)
            打印缺失(工具, 状态, 方案)
    else:
        print("  所有工具都已就绪。")

    print()
    if 未就绪:
        print("  控制台照样能用（那几张卡会是灰的）；要补齐就跑 setup.bat。")
    else:
        print("  可以双击 start.bat 启动控制台了。")

    return 0 if not 未就绪 else 1


if __name__ == "__main__":
    sys.exit(主())
