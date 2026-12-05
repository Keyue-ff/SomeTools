"""setup.py 的自检与准备逻辑。

两条铁律：

1. **不许碰真实的工具目录。**
   所有用例都在 test/ 下面的沙箱里造假的工具目录和假的清单，
   跑完沙箱自动清掉（见 tests/conftest.py 的 sandbox fixture）。

2. **不许真的跑 dotnet publish。**
   构建那一步用假实现替换掉——真编译要几分钟，而且测试机上未必装了 SDK。
   这里只测「判断」和「报告」这两层。
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# setup.py 在 _meta/ 下面、不是包，用文件路径直接加载
_路径 = ROOT / "_meta" / "setup.py"
_规格 = importlib.util.spec_from_file_location("setup_under_test", _路径)
assert _规格 and _规格.loader
setup = importlib.util.module_from_spec(_规格)
sys.modules["setup_under_test"] = setup
_规格.loader.exec_module(setup)


# --------------------------------------------------------------------------
# 造假的东西
# --------------------------------------------------------------------------
def 造工具目录(sandbox: Path, 名字: str, 文件: dict[str, str] | None = None) -> Path:
    """在沙箱里造一个假的工具目录。

    文件是「相对目录里的路径 → 内容」，路径里可以带目录和点号。
    """
    目录 = sandbox / "tools" / 名字
    目录.mkdir(parents=True, exist_ok=True)
    for 文件名, 内容 in (文件 or {}).items():
        路径 = 目录 / 文件名
        路径.parent.mkdir(parents=True, exist_ok=True)
        路径.write_text(内容, encoding="utf-8")
    return 目录


def 造清单(sandbox: Path, 工具列表: list[dict]) -> Path:
    """在沙箱里造一份假的 config/tools.json。"""
    路径 = sandbox / "tools.json"
    路径.write_text(
        json.dumps({"version": 1, "console": {"port": 7788, "host": "127.0.0.1"},
                    "tools": 工具列表}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return 路径


def 一条工具(目录: Path, **改) -> dict:
    底 = {
        "id": "demo-tool",
        "name": "演示工具",
        "dir": str(目录),
        "command": ["python", "run.py"],
        "open": "http://127.0.0.1:9000/",
        "port": 9000,
    }
    底.update(改)
    return 底


def 假构建器(记录: list, 成功: bool = True):
    """替代真的 dotnet publish。

    只在沙箱里造一个 exe，绝对不碰真实工具目录。
    """

    def 跑(工具目录: Path) -> dict:
        记录.append(Path(工具目录))
        if not 成功:
            return {"成功": False, "耗时": 1.0, "说明": "编译失败（退出码 1）",
                    "产物": "", "输出": "error CS1002: ; expected"}
        产物 = Path(工具目录) / "dist" / "WatchProgress.exe"
        产物.parent.mkdir(parents=True, exist_ok=True)
        产物.write_bytes(b"MZ")
        return {"成功": True, "耗时": 1.0,
                "说明": f"编译完成：{产物}（1 KB）", "产物": str(产物), "输出": ""}

    return 跑


# --------------------------------------------------------------------------
# 环境
# --------------------------------------------------------------------------
def test_环境检查认出缺dotnet(monkeypatch):
    def 假的找命令(名字: str) -> str:
        return "" if 名字 == "dotnet" else r"C:\fake\git.exe"

    monkeypatch.setattr(setup, "找命令", 假的找命令)
    行 = {项["名称"]: 项 for 项 in setup.环境检查()}

    assert 行["Python 3.10+"]["通过"] is True
    assert 行[".NET SDK"]["通过"] is False
    assert "没找到" in 行[".NET SDK"]["说明"]
    # dotnet 只在编译时才用得上，不该算成「必需」
    assert 行[".NET SDK"]["必需"] is False


def test_环境检查在有dotnet时是通过的():
    行 = {项["名称"]: 项 for 项 in setup.环境检查()}
    assert 行[".NET SDK"]["通过"] is bool(setup.找命令("dotnet"))


# --------------------------------------------------------------------------
# 就绪判断
# --------------------------------------------------------------------------
def test_就绪判断照清单里的启动程序来(sandbox):
    好目录 = 造工具目录(sandbox, "Alpha")
    坏目录 = 造工具目录(sandbox, "Beta")
    清单路径 = 造清单(sandbox, [
        一条工具(好目录, id="alpha", name="好工具"),
        一条工具(坏目录, id="beta", name="坏工具",
                 command=[".venv/Scripts/python.exe", "run.py"]),
    ])

    清单 = setup.Manifest(清单路径)
    状态 = setup.工具状态(清单.tools)
    按id = {s["id"]: s for s in 状态}

    assert 按id["alpha"]["ready"] is True
    assert 按id["beta"]["ready"] is False
    # 缺的是具体的路径，不是「工具不可用」这种空话
    assert any(".venv" in 缺 for 缺 in 按id["beta"]["缺"])


def test_目录不存在也算没就绪(sandbox):
    清单路径 = 造清单(sandbox, [
        一条工具(sandbox / "tools" / "根本没这个", id="ghost", name="幽灵工具"),
    ])
    清单 = setup.Manifest(清单路径)
    状态 = setup.工具状态(清单.tools)[0]
    assert 状态["ready"] is False
    assert "不存在" in 状态["原因"]


# --------------------------------------------------------------------------
# 补救方案
# --------------------------------------------------------------------------
def test_缺虚拟环境给出确切命令(sandbox):
    目录 = 造工具目录(sandbox, "Traffic", {"requirements.txt": "scapy>=2.5.0\n"})
    清单路径 = 造清单(sandbox, [
        一条工具(目录, id="traffic", name="流量工具",
                 command=[".venv/Scripts/python.exe", "run.py"]),
    ])
    清单 = setup.Manifest(清单路径)
    工具 = 清单.tools[0]
    状态 = setup.工具状态(清单.tools)[0]

    方案 = setup.补救方案(工具, 状态)
    assert 方案["能自动"] is False
    assert any("python -m venv .venv" in 步 for 步 in 方案["步骤"])
    assert any("pip install -r requirements.txt" in 步 for 步 in 方案["步骤"])


def test_缺编译产物算能自动补(sandbox):
    目录 = 造工具目录(sandbox, "WatchProgress")
    清单路径 = 造清单(sandbox, [
        一条工具(目录, id="watch-progress", name="WatchProgress",
                 command=["dist/WatchProgress.exe"]),
    ])
    清单 = setup.Manifest(清单路径)
    工具 = 清单.tools[0]
    状态 = setup.工具状态(清单.tools)[0]

    方案 = setup.补救方案(工具, 状态)
    assert 方案["能自动"] is True
    assert any("dotnet publish" in 步 for 步 in 方案["步骤"])


def test_缺系统命令只让用户去装(sandbox, monkeypatch):
    """清单里的启动程序是系统命令而 PATH 上没有 → 让用户去装，不自动装。"""
    import shutil as _shutil

    # toolstate 用 shutil.which 找系统命令；这里假装 PATH 上什么都没有
    monkeypatch.setattr(_shutil, "which", lambda 名: None)

    目录 = 造工具目录(sandbox, "Gamma")
    清单路径 = 造清单(sandbox, [
        一条工具(目录, id="gamma", name="伽马工具", command=["python", "run.py"]),
    ])
    清单 = setup.Manifest(清单路径)
    工具 = 清单.tools[0]
    状态 = setup.工具状态(清单.tools)[0]

    assert 状态["ready"] is False
    方案 = setup.补救方案(工具, 状态)
    assert 方案["能自动"] is False
    assert "PATH" in 方案["说明"]


# --------------------------------------------------------------------------
# --check / --quick
# --------------------------------------------------------------------------
def test_只检查不动手(sandbox):
    目录 = 造工具目录(sandbox, "WatchProgress")
    清单路径 = 造清单(sandbox, [
        一条工具(目录, id="watch-progress", name="WatchProgress",
                 command=["dist/WatchProgress.exe"]),
    ])
    记录: list = []
    码 = setup.主(["--check", "--yes"], 清单路径=清单路径, 构建器=假构建器(记录))

    assert 记录 == []
    assert 码 == 1  # 还有没就绪的


def test_快速模式只列没准备好的(sandbox, capsys):
    好目录 = 造工具目录(sandbox, "Alpha")
    坏目录 = 造工具目录(sandbox, "Beta")
    清单路径 = 造清单(sandbox, [
        一条工具(好目录, id="alpha", name="好工具"),
        一条工具(坏目录, id="beta", name="坏工具",
                 command=[".venv/Scripts/python.exe", "run.py"]),
    ])
    码 = setup.主(["--quick"], 清单路径=清单路径)
    输出 = capsys.readouterr().out

    assert 码 == 1
    assert "还没准备好" in 输出
    assert "坏工具" in 输出
    assert "好工具" not in 输出


def test_快速模式全就绪时说一声就够(sandbox, capsys):
    目录 = 造工具目录(sandbox, "Alpha")
    清单路径 = 造清单(sandbox, [一条工具(目录, id="alpha", name="好工具")])
    码 = setup.主(["--quick"], 清单路径=清单路径)
    输出 = capsys.readouterr().out

    assert 码 == 0
    assert "所有工具都已就绪" in 输出


# --------------------------------------------------------------------------
# 准备
# --------------------------------------------------------------------------
def test_默认会准备并重新判定(sandbox, capsys):
    目录 = 造工具目录(sandbox, "WatchProgress")
    清单路径 = 造清单(sandbox, [
        一条工具(目录, id="watch-progress", name="WatchProgress",
                 command=["dist/WatchProgress.exe"]),
    ])
    记录: list = []
    码 = setup.主(["--yes"], 清单路径=清单路径, 构建器=假构建器(记录))
    输出 = capsys.readouterr().out

    assert len(记录) == 1
    assert 记录[0] == 目录
    # 假构建把 exe 造出来了，重新判定之后应该变成就绪
    assert 码 == 0
    assert "所有工具都已就绪" in 输出


def test_构建失败如实报告(sandbox, capsys):
    目录 = 造工具目录(sandbox, "WatchProgress")
    清单路径 = 造清单(sandbox, [
        一条工具(目录, id="watch-progress", name="WatchProgress",
                 command=["dist/WatchProgress.exe"]),
    ])
    记录: list = []
    码 = setup.主(["--yes"], 清单路径=清单路径, 构建器=假构建器(记录, 成功=False))
    输出 = capsys.readouterr().out

    assert 码 == 1
    assert "编译失败" in 输出


def test_构建产物只落在dist目录(sandbox):
    目录 = 造工具目录(sandbox, "WatchProgress")
    assert setup.构建输出目录(目录) == (目录 / "dist").resolve()


def test_没装dotnet就如实说没装(sandbox, monkeypatch):
    目录 = 造工具目录(sandbox, "WatchProgress",
                     {"src/WatchProgress.csproj": "<Project/>"})
    monkeypatch.setattr(setup, "找命令", lambda 名字: "")
    结果 = setup.构建WatchProgress(目录)
    assert 结果["成功"] is False
    assert "没装 .NET SDK" in 结果["说明"]


# --------------------------------------------------------------------------
# --tool
# --------------------------------------------------------------------------
def test_只处理一个工具(sandbox, capsys):
    甲目录 = 造工具目录(sandbox, "Alpha")
    乙目录 = 造工具目录(sandbox, "Beta")
    清单路径 = 造清单(sandbox, [
        一条工具(甲目录, id="alpha", name="甲工具"),
        一条工具(乙目录, id="beta", name="乙工具",
                 command=[".venv/Scripts/python.exe", "run.py"]),
    ])
    码 = setup.主(["--tool", "alpha"], 清单路径=清单路径)
    输出 = capsys.readouterr().out

    assert 码 == 0
    assert "甲工具" in 输出
    assert "乙工具" not in 输出


def test_未知工具id报错(sandbox, capsys):
    目录 = 造工具目录(sandbox, "Alpha")
    清单路径 = 造清单(sandbox, [一条工具(目录, id="alpha", name="甲工具")])
    码 = setup.主(["--tool", "没有这个"], 清单路径=清单路径)
    输出 = capsys.readouterr().out

    assert 码 == 2
    assert "没有这个工具" in 输出
    assert "alpha" in 输出  # 要告诉用户有哪些 id 可选


# --------------------------------------------------------------------------
# 安全底线：真实工具目录一个字都不许动
# --------------------------------------------------------------------------
def _快照() -> list[tuple]:
    真实 = ROOT / "tools"
    快照 = []
    for 路径 in sorted(真实.rglob("*")):
        try:
            统计 = 路径.stat()
            快照.append((str(路径.relative_to(真实)), 统计.st_mtime_ns, 统计.st_size))
        except OSError:
            快照.append((str(路径.relative_to(真实)), 0, 0))
    return 快照


def test_自检全过程不碰真实工具目录(sandbox):
    """跑一遍完整的「检查 + 准备」，真实 tools/ 下的东西必须一模一样。

    沙箱里的假清单 + 假构建器都不该越界到真实的 tools/ 目录。
    """
    before = _快照()

    目录 = 造工具目录(sandbox, "WatchProgress")
    清单路径 = 造清单(sandbox, [
        一条工具(目录, id="watch-progress", name="WatchProgress",
                 command=["dist/WatchProgress.exe"]),
        一条工具(sandbox / "tools" / "Never", id="never", name="另一个工具",
                 command=[".venv/Scripts/python.exe", "run.py"]),
    ])
    记录: list = []
    setup.主(["--yes"], 清单路径=清单路径, 构建器=假构建器(记录))
    setup.主(["--check"], 清单路径=清单路径)
    setup.主(["--quick"], 清单路径=清单路径)

    assert _快照() == before


def test_沙箱跑完自动清掉(sandbox):
    """沙箱里的东西用完就没了——这是仓库对破坏性测试的约定。"""
    目录 = 造工具目录(sandbox, "Temp")
    断言 = sandbox / "tools" / "Temp"
    assert 断言.is_dir()
    # fixture 退出后由 harness 清空，这里只确认它在 test/ 下面
    assert 断言.is_relative_to(ROOT / "test")
