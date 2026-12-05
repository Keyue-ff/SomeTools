"""更新流程的测试。

**不碰真仓库。** 所有 git 操作都发生在 `test/` 下面的沙箱里：
远端是一个本地裸仓库，推送、拉取、分叉全在沙箱内闭环，
真仓库一次 git pull 都不会发生。

清单也是沙箱里现造的——真 `config/tools.json` 和真 `tools/` 一个字节都不碰。
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

真实仓库 = Path(__file__).resolve().parents[1]
沙箱根 = 真实仓库 / "test"


def _删干净(目录: Path) -> None:
    """删掉一个目录，连只读文件一起删。

    harness 的 sandbox() 用 shutil.rmtree(ignore_errors=True) 清理，
    而 git 的 .git/objects 里全是**只读**文件——Windows 上 rmtree 删不掉，
    ignore_errors 又把错误吞了，结果目录留着，下一个用例 mkdir 直接撞车。
    这里自己删一遍：碰到只读文件先 chmod 再删。
    """

    def 放开(func, 路径, _exc):
        try:
            os.chmod(路径, stat.S_IWRITE)
            func(路径)
        except Exception:
            pass

    if not 目录.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(目录, onexc=放开)
    else:
        shutil.rmtree(目录, onerror=放开)


@pytest.fixture
def 清沙箱(request):
    """用例跑之前先清掉同名沙箱，跑完再清一次。

    必须排在 sandbox 前面：harness 的 sandbox() 只会「删（失败就当没删）+ 建」，
    目录还在的话它会直接 FileExistsError。
    """
    目录 = 沙箱根 / request.node.name
    _删干净(目录)
    yield
    _删干净(目录)


# 被测模块按路径加载：它自己的 ROOT 指向真仓库，
# 所以每个用例都显式把「仓库」传进去，不能靠它自己认。
_spec = importlib.util.spec_from_file_location("update_被测", 真实仓库 / "_meta" / "update.py")
update = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(update)


# 母本和脚本：从真仓库抄一份进沙箱（它们本来就是仓库的一部分）
母本文件 = ["kit.py", "webkit.js", "webkit.css", "syskit.py"]
脚本文件 = ["toolstate.py", "sync_kit.py"]

# 沙箱清单：两个工具，一个纯 Python，一个要编译产物
清单 = {
    "version": 1,
    "console": {"port": 7788, "host": "127.0.0.1"},
    "tools": [
        {
            "id": "demo",
            "name": "演示工具",
            "dir": "tools/DemoTool",
            "command": ["run.py"],
            "port": None,
            "detect": {"path": "", "image": [], "cmdline": ""},
        },
        {
            "id": "watch-progress",
            "name": "WatchProgress",
            "dir": "tools/WatchProgress",
            "command": ["dist/WatchProgress.exe"],
            "port": None,
            "detect": {"path": "tools/WatchProgress", "image": [], "cmdline": ""},
        },
    ],
}


def 写(路径: Path, 内容: str) -> None:
    路径.parent.mkdir(parents=True, exist_ok=True)
    路径.write_text(内容, encoding="utf-8")


def 跑_git(参数: list[str], 仓库: Path) -> str:
    完成 = subprocess.run(
        ["git", "-C", str(仓库), *参数],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert 完成.returncode == 0, f"git {' '.join(参数)} 失败：\n{完成.stderr}"
    return 完成.stdout


def 建仓库(沙箱: Path) -> dict:
    """建「远端裸库 + 源仓库 + 本地克隆」。

    往「源」里提交并推送，「本地」就能拉——和真的一模一样，
    只是远端在磁盘上而不是 GitHub 上。
    """
    远端 = 沙箱 / "远端.git"
    源 = 沙箱 / "源"
    本地 = 沙箱 / "本地"

    subprocess.run(
        ["git", "init", "--bare", "-b", "main", str(远端)],
        check=True, capture_output=True,
    )
    源.mkdir(parents=True)
    subprocess.run(
        ["git", "init", "-b", "main", str(源)],
        check=True, capture_output=True,
    )
    跑_git(["config", "user.email", "test@example.com"], 源)
    跑_git(["config", "user.name", "测试"], 源)
    跑_git(["config", "core.autocrlf", "false"], 源)

    for 名 in 母本文件 + 脚本文件:
        写(源 / "_meta" / 名, (真实仓库 / "_meta" / 名).read_text(encoding="utf-8"))
    写(源 / "_meta" / "update.py", (真实仓库 / "_meta" / "update.py").read_text(encoding="utf-8"))

    # 演示工具：入口在，清单里指向它 → 就绪
    写(源 / "tools" / "DemoTool" / "run.py", "# 演示工具\n")
    # 这几个是母本的分发副本，故意留空 → 同步前是「漂移」的。
    # 真仓库里它们都是**被跟踪**的文件：同步会改写它们，
    # 所以沙箱也照抄这个结构，行为才和真的一样。
    写(源 / "tools" / "DemoTool" / "core" / "_kit.py", "")
    写(源 / "tools" / "DemoTool" / "web" / "webkit.js", "")
    写(源 / "tools" / "DemoTool" / "web" / "webkit.css", "")
    # 控制台自己也借前端底座（sync_kit 的 CONSOLE_DISTRIBUTIONS）
    写(源 / "web" / "webkit.js", "")
    写(源 / "web" / "webkit.css", "")
    # WatchProgress：源码 + 编译产物
    写(源 / "tools" / "WatchProgress" / "dist" / "WatchProgress.exe", "假 exe\n")
    写(源 / "tools" / "WatchProgress" / "src" / "Program.cs", "// 源码\n")
    写(源 / "config" / "tools.json", json.dumps(清单, ensure_ascii=False, indent=2))

    跑_git(["add", "-A"], 源)
    跑_git(["commit", "-m", "初始提交"], 源)
    跑_git(["remote", "add", "origin", str(远端)], 源)
    跑_git(["push", "-u", "origin", "main"], 源)

    跑_git(["-c", "core.autocrlf=false", "clone", str(远端), str(本地)], 沙箱)
    跑_git(["config", "user.email", "test@example.com"], 本地)
    跑_git(["config", "user.name", "测试"], 本地)
    跑_git(["config", "core.autocrlf", "false"], 本地)
    跑_git(["config", "pull.rebase", "false"], 本地)
    return {"远端": 远端, "源": 源, "本地": 本地}


def 推一个提交(仓库: dict, 相对路径: str, 内容: str, 说明: str) -> None:
    """在「源」里改一个文件并推到远端。"""
    源 = 仓库["源"]
    写(源 / 相对路径, 内容)
    跑_git(["add", "-A"], 源)
    跑_git(["commit", "-m", 说明], 源)
    跑_git(["push", "origin", "main"], 源)


# --------------------------------------------------------------------------
# ① 更新前检查
# --------------------------------------------------------------------------
def test_本地有未提交改动就停下(清沙箱, sandbox):
    """有未提交的改动必须停下来并报出来，不能自作主张 stash 或丢弃。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]

    写(本地 / "tools" / "DemoTool" / "run.py", "# 我改过了\n")
    前 = 跑_git(["rev-parse", "HEAD"], 本地).strip()

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 1
    assert "本地有未提交的改动" in 报告
    assert "tools/DemoTool/run.py" in 报告
    # 什么都没动：HEAD 没变，改动还在
    assert 跑_git(["rev-parse", "HEAD"], 本地).strip() == 前
    assert (本地 / "tools" / "DemoTool" / "run.py").read_text(encoding="utf-8") == "# 我改过了\n"


def test_未跟踪文件不拦更新(清沙箱, sandbox):
    """未跟踪文件（比如新写的脚本）不该挡住更新——只是提一句。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/DemoTool/run.py", "# v2\n", "改演示工具")
    写(本地 / "我的笔记.txt", "随手写的\n")
    前 = 跑_git(["rev-parse", "HEAD"], 本地).strip()

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "未跟踪" in 报告
    # 更新照常进行了：HEAD 前进，没有被未跟踪文件挡住
    assert 跑_git(["rev-parse", "HEAD"], 本地).strip() != 前
    assert (本地 / "tools" / "DemoTool" / "run.py").read_text(encoding="utf-8") == "# v2\n"


# --------------------------------------------------------------------------
# ② 拉取
# --------------------------------------------------------------------------
def test_fast_forward_正常更新(清沙箱, sandbox):
    """远端有新提交 → 干净地快进过去。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/DemoTool/run.py", "# 演示工具 v2\n", "改一下演示工具")
    前 = 跑_git(["rev-parse", "HEAD"], 本地).strip()

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "拉了 1 个提交" in 报告
    assert "改一下演示工具" in 报告
    assert (本地 / "tools" / "DemoTool" / "run.py").read_text(encoding="utf-8") == "# 演示工具 v2\n"
    # HEAD 确实前进了（只快进，不改写历史）
    assert 跑_git(["rev-parse", "HEAD"], 本地).strip() != 前
    跑_git(["merge-base", "--is-ancestor", 前, "HEAD"], 本地)


def test_同步后副本有改动_报告提示提交(清沙箱, sandbox):
    """重新分发会改写被跟踪的副本，报告要说清楚「这些改动还没提交」。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    母本 = (真实仓库 / "_meta" / "kit.py").read_text(encoding="utf-8")
    推一个提交(仓库, "_meta/kit.py", 母本 + "\n# 母本改了一行\n", "改母本")

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "git commit" in 报告
    状态 = 跑_git(["status", "--porcelain"], 本地)
    assert "tools/DemoTool/core/_kit.py" in 状态


def test_分叉就停下不动任何东西(清沙箱, sandbox):
    """本地和远端各有一个提交 → 停下来报告，绝不 reset 也不 force。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]

    # 本地自己提交一个（不推）
    写(本地 / "tools" / "DemoTool" / "run.py", "# 本地的改动\n")
    跑_git(["add", "-A"], 本地)
    跑_git(["commit", "-m", "本地提交"], 本地)
    前 = 跑_git(["rev-parse", "HEAD"], 本地).strip()

    # 远端提交一个不同的
    推一个提交(仓库, "tools/DemoTool/run.py", "# 远端的改动\n", "远端提交")

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 1
    assert "分叉" in 报告
    # 什么也没动：HEAD 还是本地那个提交，本地内容没被覆盖
    assert 跑_git(["rev-parse", "HEAD"], 本地).strip() == 前
    assert (本地 / "tools" / "DemoTool" / "run.py").read_text(encoding="utf-8") == "# 本地的改动\n"


def test_拉取失败如实报错(清沙箱, sandbox):
    """远端拉不到时如实说失败，不假装成功。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]

    # 把远端指到一个不存在的目录 → fetch 必然失败
    跑_git(["remote", "set-url", "origin", str(sandbox / "没有这个远端.git")], 本地)
    前 = 跑_git(["rev-parse", "HEAD"], 本地).strip()

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 1
    assert "失败" in 报告
    assert 跑_git(["rev-parse", "HEAD"], 本地).strip() == 前


# --------------------------------------------------------------------------
# ③ 母本重新分发
# --------------------------------------------------------------------------
def test_母本变了会重新分发(清沙箱, sandbox):
    """母本变了，工具里的副本必须跟着更新。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    母本 = (真实仓库 / "_meta" / "kit.py").read_text(encoding="utf-8")
    推一个提交(仓库, "_meta/kit.py", 母本 + "\n# 母本改了一行\n", "改母本")

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "已重新分发" in 报告
    副本 = (本地 / "tools" / "DemoTool" / "core" / "_kit.py").read_text(encoding="utf-8")
    assert "# 母本改了一行" in 副本


def test_no_sync_不重新分发(清沙箱, sandbox):
    """--no-sync 只拉取，副本保持原样。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    母本 = (真实仓库 / "_meta" / "kit.py").read_text(encoding="utf-8")
    推一个提交(仓库, "_meta/kit.py", 母本 + "\n# 母本改了一行\n", "改母本")

    码, 报告 = update.主流程(update.解析参数(["--no-sync"]), 本地)

    assert 码 == 0
    assert (本地 / "tools" / "DemoTool" / "core" / "_kit.py").read_text(encoding="utf-8") == ""


# --------------------------------------------------------------------------
# ④ 哪些东西需要重新准备
# --------------------------------------------------------------------------
def test_更新后工具跑不了_报告给出补救命令(清沙箱, sandbox):
    """产物没了 → 工具跑不起来，报告里必须点名并给出补救命令。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    # 远端把编译产物删了（相当于这次更新后没有可用的 exe）
    (仓库["源"] / "tools" / "WatchProgress" / "dist" / "WatchProgress.exe").unlink()
    跑_git(["add", "-A"], 仓库["源"])
    跑_git(["commit", "-m", "去掉旧的 exe"], 仓库["源"])
    跑_git(["push", "origin", "main"], 仓库["源"])

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "WatchProgress" in 报告
    assert "启动程序不存在" in 报告
    assert "dotnet publish" in 报告


def test_源码变了_提示重新发布(清沙箱, sandbox):
    """源码变了但 exe 还在 → 产物是旧的，必须提示重新 publish。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/WatchProgress/src/Program.cs", "// 新源码\n", "改源码")

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "WatchProgress" in 报告
    assert "dotnet publish" in 报告
    assert "重建" in 报告


def test_纯python工具源码变了_提示重启(清沙箱, sandbox):
    """纯 Python 工具不用重新构建，重启就能用上新代码。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/DemoTool/run.py", "# v2\n", "改演示工具")

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "演示工具" in 报告
    assert "重启" in 报告


# --------------------------------------------------------------------------
# 参数
# --------------------------------------------------------------------------
def test_check_不动任何东西(清沙箱, sandbox):
    """--check 只看不动：HEAD 不变，工作区不变。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/DemoTool/run.py", "# v2\n", "改演示工具")

    前 = 跑_git(["rev-parse", "HEAD"], 本地).strip()
    前状态 = 跑_git(["status", "--porcelain"], 本地)

    码, 报告 = update.主流程(update.解析参数(["--check"]), 本地)

    assert 码 == 0
    assert "新提交" in 报告
    assert 跑_git(["rev-parse", "HEAD"], 本地).strip() == 前
    assert 跑_git(["status", "--porcelain"], 本地) == 前状态


def test_dry_不写任何东西(清沙箱, sandbox):
    """--dry 全程不写：既不拉也不同步，副本还是原样。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/DemoTool/run.py", "# v2\n", "改演示工具")
    # 手工 fetch 一下，让 --dry 能看到「会拉什么」（--dry 自己不联网）
    跑_git(["fetch", "--quiet"], 本地)

    前 = 跑_git(["rev-parse", "HEAD"], 本地).strip()

    码, 报告 = update.主流程(update.解析参数(["--dry"]), 本地)

    assert 码 == 0
    assert "会 fast-forward 拉 1 个提交" in 报告
    assert 跑_git(["rev-parse", "HEAD"], 本地).strip() == 前
    assert 跑_git(["status", "--porcelain"], 本地).strip() == ""
    # 母本副本没被动过
    assert (本地 / "tools" / "DemoTool" / "core" / "_kit.py").read_text(encoding="utf-8") == ""


def test_dry_能看出更新后要重新构建(清沙箱, sandbox):
    """--dry 不写，但「更新完哪个工具要重新构建」得说清楚。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/WatchProgress/src/Program.cs", "// 新源码\n", "改源码")
    跑_git(["fetch", "--quiet"], 本地)  # 让 --dry 看得到远端状态

    码, 报告 = update.主流程(update.解析参数(["--dry"]), 本地)

    assert 码 == 0
    assert "会 fast-forward 拉 1 个提交" in 报告
    assert "dotnet publish" in 报告


def test_报告分三段(清沙箱, sandbox):
    """报告是三段式的：更新了什么 / 现在什么状态 / 接下来该做什么。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]
    推一个提交(仓库, "tools/DemoTool/run.py", "# v2\n", "改演示工具")

    码, 报告 = update.主流程(update.解析参数([]), 本地)

    assert 码 == 0
    assert "更新了什么" in 报告
    assert "现在什么状态" in 报告
    assert "接下来该做什么" in 报告


# --------------------------------------------------------------------------
# 正在运行的工具
# --------------------------------------------------------------------------
def test_端口在监听_算工具在跑(清沙箱, sandbox):
    """工具的端口有人在听 → 当成「正在运行」，更新前要提醒。"""
    import socket

    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]

    监听 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    监听.bind(("127.0.0.1", 0))
    监听.listen(1)
    端口 = 监听.getsockname()[1]
    try:
        # 把端口写进清单，模拟「这个工具开着」
        清单副本 = json.loads((本地 / "config" / "tools.json").read_text(encoding="utf-8"))
        for t in 清单副本["tools"]:
            if t["id"] == "demo":
                t["port"] = 端口
        (本地 / "config" / "tools.json").write_text(
            json.dumps(清单副本, ensure_ascii=False, indent=2), encoding="utf-8")

        命中 = update.找在跑的(本地, update.取清单(本地))
        assert any(项["id"] == "demo" for 项 in 命中)
    finally:
        监听.close()


def test_没有工具在跑_就别说在跑(清沙箱, sandbox):
    """没有进程、没有端口在听 → 报告里不能说「正在运行」。"""
    仓库 = 建仓库(sandbox)
    本地 = 仓库["本地"]

    命中 = update.找在跑的(本地, update.取清单(本地))
    assert 命中 == []

    码, 报告 = update.主流程(update.解析参数([]), 本地)
    assert 码 == 0
    assert "正在运行：没有" in 报告
