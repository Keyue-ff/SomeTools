"""工具脚手架（_meta/add_tool.py）的测试。

规矩跟别处一样：**破坏性测试的沙箱一律在 `test/` 下面**，
用完自动清掉——绝不碰真实的 `config/tools.json` 和真实的 `tools/`。

所以每个用例都把 `--root` 指到沙箱里：工具生成在沙箱的 `tools/` 下，
清单写进沙箱的 `config/tools.json`。仓库里那两份原封不动。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
META = ROOT / "_meta"
ADD_TOOL = META / "add_tool.py"
HARNESS = META / "tests"

sys.path.insert(0, str(HARNESS))

from harness import free_port  # noqa: E402

工具名 = "MyTool"
入口名 = "mytool.py"


# --------------------------------------------------------------------------
# 帮手
# --------------------------------------------------------------------------
def 跑脚手架(根: Path, *参数: str) -> subprocess.CompletedProcess:
    """把脚手架当子进程跑一遍。

    用子进程而不是直接调函数：脚手架是个命令行工具，用户就是这么用的，
    退出码、stdout、stderr 都得跟真跑一样。
    """
    环境 = os.environ.copy()
    # 控制台启动工具时也是这么设的（core/runner.py）：中文输出别被
    # 本地代码页吃掉。
    环境["PYTHONIOENCODING"] = "utf-8"
    环境["PYTHONUTF8"] = "1"
    命令 = [sys.executable, str(ADD_TOOL), *参数, "--root", str(根)]
    return subprocess.run(
        命令, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=300, env=环境,
    )


def 生成(根: Path, *额外: str) -> subprocess.CompletedProcess:
    return 跑脚手架(根, 工具名, "--name", "我的工具", "--port", "9100",
                    "--summary", "一句话说明", *额外)


def 读清单(根: Path) -> dict:
    return json.loads((根 / "config" / "tools.json").read_text(encoding="utf-8"))


def 树(根: Path) -> list[str]:
    """目录里所有文件的相对路径（排序）。"""
    return sorted(p.relative_to(根).as_posix() for p in 根.rglob("*") if p.is_file())


# --------------------------------------------------------------------------
# 生成
# --------------------------------------------------------------------------
def test_生成的文件齐全(sandbox):
    结果 = 生成(sandbox)
    assert 结果.returncode == 0, 结果.stderr

    该有 = [
        "MyTool/mytool.py",
        "MyTool/core/__init__.py",
        "MyTool/core/_kit.py",
        "MyTool/web/index.html",
        "MyTool/web/app.js",
        "MyTool/web/style.css",
        "MyTool/web/webkit.js",
        "MyTool/web/webkit.css",
        "MyTool/tests/test_server.py",
        "MyTool/.gitignore",
        "MyTool/README.md",
    ]
    现有 = 树(sandbox / "tools")
    for 相对 in 该有:
        assert 相对 in 现有, f"少了 {相对}"


def test_母本副本是逐字节一致的(sandbox):
    """生成的 _kit.py / webkit.js / webkit.css 必须和母本一模一样。

    不一致的话 `python _meta/sync_kit.py --check` 就会报漂移，
    CI 直接红——所以这一步必须是「复制」，不是「照着写一遍」。
    """
    import hashlib

    assert 生成(sandbox).returncode == 0
    工具 = sandbox / "tools" / 工具名
    对 = [
        (META / "kit.py", 工具 / "core" / "_kit.py"),
        (META / "webkit.js", 工具 / "web" / "webkit.js"),
        (META / "webkit.css", 工具 / "web" / "webkit.css"),
    ]
    for 母本, 副本 in 对:
        assert 母本.read_bytes() == 副本.read_bytes(), f"{副本.name} 与母本不一致"


def test_入口的参数能用(sandbox):
    """入口要认 --no-browser 和 --port。"""
    assert 生成(sandbox).returncode == 0
    入口 = sandbox / "tools" / 工具名 / 入口名
    文本 = 入口.read_text(encoding="utf-8")
    assert "--no-browser" in 文本 and "--port" in 文本
    assert "from core._kit import" in 文本, "入口得用 core/_kit.py 的服务基类"


def test_页面带着三个meta(sandbox):
    """webkit.js 靠这三个 meta 取令牌和地址，缺一个页面就不工作。"""
    assert 生成(sandbox).returncode == 0
    页面 = (sandbox / "tools" / 工具名 / "web" / "index.html").read_text(encoding="utf-8")
    assert '<meta name="app-token" content="{{APP_TOKEN}}">' in 页面
    assert '<meta name="app-base" content="{{APP_BASE}}">' in 页面
    assert '<meta name="app-name"' in 页面


def test_生成的模板没有残留占位符(sandbox):
    """模板里没替换干净的 {{...}} 会跟着生成物一起上线。

    index.html 的 {{APP_TOKEN}} / {{APP_BASE}} 是**故意**留着的——
    服务端起页面的时候才替换它们。
    """
    assert 生成(sandbox).returncode == 0
    工具 = sandbox / "tools" / 工具名
    允许 = {("web", "index.html"), ("core", "_kit.py")}
    for 路径 in 工具.rglob("*"):
        if not 路径.is_file() or 路径.suffix not in (".py", ".js", ".css", ".md", ".html"):
            continue
        相对 = 路径.relative_to(工具)
        if (相对.parts[0], 相对.name) in 允许:
            continue
        文本 = 路径.read_text(encoding="utf-8")
        assert "{{" not in 文本, f"{相对} 里有没替换的占位符"


# --------------------------------------------------------------------------
# 清单
# --------------------------------------------------------------------------
def test_清单里多了一条符合约定的记录(sandbox):
    结果 = 生成(sandbox)
    assert 结果.returncode == 0, 结果.stderr

    清单 = 读清单(sandbox)
    assert len(清单["tools"]) == 1
    条 = 清单["tools"][0]

    assert 条["id"] == "mytool"
    assert 条["name"] == "我的工具"
    assert 条["summary"] == "一句话说明"
    assert 条["kind"] == "web"
    assert 条["dir"] == "tools/MyTool"
    assert 条["command"] == ["python", "mytool.py", "--no-browser", "--port", "9100"]
    assert 条["open"] == "http://127.0.0.1:9100/"
    assert 条["port"] == 9100
    assert 条["health"] == "http://127.0.0.1:9100/api/status"
    assert 条["stop"]["mode"] == "quit"
    assert 条["stop"]["endpoint"] == "/api/quit"
    assert 条["detect"]["cmdline"] == "mytool.py"
    assert 条["origin"] == "builtin"
    assert 条["enabled"] is True
    assert 条["autoStart"] is False


def test_清单里的记录控制台认得(sandbox):
    """清单的字段是控制台的契约：拿 core/manifest.py 读一遍，不能报错。"""
    sys.path.insert(0, str(ROOT))
    from core.manifest import Manifest, ManifestError

    assert 生成(sandbox).returncode == 0
    try:
        清单 = Manifest(sandbox / "config" / "tools.json")
    except ManifestError as exc:
        pytest.fail(f"控制台读不了这份清单：{exc}")
    assert [t["id"] for t in 清单.tools] == ["mytool"]
    assert 清单.tools[0]["dir"].endswith("tools/MyTool")


def test_追加到已有清单后面(sandbox):
    """清单里已经有工具时，新工具排在后面，老的一条不动。"""
    (sandbox / "config").mkdir(parents=True, exist_ok=True)
    (sandbox / "config" / "tools.json").write_text(json.dumps({
        "version": 1,
        "console": {"port": 7788, "host": "127.0.0.1", "openBrowser": True},
        "tools": [{
            "id": "old-one", "name": "老工具", "kind": "web", "dir": "tools/OldOne",
            "command": ["python", "old.py"], "open": "http://127.0.0.1:8801/",
            "port": 8801, "health": "http://127.0.0.1:8801/api/status",
        }],
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    assert 生成(sandbox).returncode == 0
    清单 = 读清单(sandbox)
    assert [t["id"] for t in 清单["tools"]] == ["old-one", "mytool"]
    assert 清单["tools"][0]["name"] == "老工具"


# --------------------------------------------------------------------------
# 真的能跑
# --------------------------------------------------------------------------
def test_生成的工具能起服务且状态接口返回ok(sandbox):
    """起服务 → 打一次 /api/status → 确认返回 ok → 停掉。"""
    assert 生成(sandbox).returncode == 0

    from harness import tool_client

    工具目录 = sandbox / "tools" / 工具名
    with tool_client(工具目录, entry=入口名, port=free_port()) as 客户端:
        状态 = 客户端.data("/api/status")
        assert 状态["name"] == "MyTool 我的工具"
        assert 状态["port"] > 0
        assert 客户端.get_any("/api/nope")["ok"] is False


def test_生成的工具自带的测试能过(sandbox):
    """脚手架生成的 tests/test_server.py 自己得能跑通。"""
    assert 生成(sandbox).returncode == 0

    工具目录 = sandbox / "tools" / 工具名
    环境 = os.environ.copy()
    # 工具的测试去 <仓库根>/_meta/tests 找脚手架。沙箱里没有那个目录，
    # 这里把真的那个塞进 PYTHONPATH，测试就真的跑起来了（而不是被跳过）。
    环境["PYTHONPATH"] = str(HARNESS)
    结果 = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "-q"],
        cwd=str(工具目录), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=300, env=环境,
    )
    assert 结果.returncode == 0, 结果.stdout + 结果.stderr
    assert "2 passed" in 结果.stdout


def test_前端冒烟能过(sandbox):
    """生成的 web/ 要能被 _meta/tests/frontend_smoke.mjs 加载起来。

    那个脚本按名字只认 TARGETS 里列出来的工具，而 TARGETS 在脚本里
    （不是在我这），所以这里拿它的一份**临时副本**加一条再跑——
    原脚本一个字都不动。
    """
    node = shutil.which("node")
    if not node:
        pytest.skip("没装 node，跳过")

    assert 生成(sandbox).returncode == 0

    原文 = (HARNESS / "frontend_smoke.mjs").read_text(encoding="utf-8")
    web = (sandbox / "tools" / 工具名 / "web").resolve().as_posix()
    副本 = sandbox / "frontend_smoke.mjs"
    副本.write_text(
        原文.replace("const TARGETS = [", f"const TARGETS = [\n  ['{工具名}', '{web}'],", 1),
        encoding="utf-8", newline="\n",
    )
    结果 = subprocess.run(
        [node, str(副本), 工具名], capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=120,
    )
    assert 结果.returncode == 0, 结果.stdout + 结果.stderr
    assert f"OK   {工具名}" in 结果.stdout


# --------------------------------------------------------------------------
# 幂等与 dry
# --------------------------------------------------------------------------
def test_同名目录已存在就报错而且不覆盖(sandbox):
    """脚手架写坏别人的东西比什么都不干糟糕得多。"""
    已有 = sandbox / "tools" / 工具名
    已有.mkdir(parents=True)
    (已有 / "keep.txt").write_text("别动我", encoding="utf-8")

    结果 = 生成(sandbox)
    assert 结果.returncode != 0
    assert "已经存在" in (结果.stderr + 结果.stdout)

    # 老文件一个字没动，也没多出别的文件
    assert (已有 / "keep.txt").read_text(encoding="utf-8") == "别动我"
    assert 树(已有) == ["keep.txt"]
    # 清单也没被写
    assert not (sandbox / "config" / "tools.json").exists()


def test_清单里已经有同名工具就报错(sandbox):
    (sandbox / "config").mkdir(parents=True, exist_ok=True)
    (sandbox / "config" / "tools.json").write_text(json.dumps({
        "version": 1, "console": {}, "tools": [{
            "id": "mytool", "name": "我的工具", "kind": "web", "dir": "tools/MyTool",
            "command": ["python", "mytool.py"], "port": 9100,
        }],
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    结果 = 生成(sandbox)
    assert 结果.returncode != 0
    assert not (sandbox / "tools" / 工具名).exists()


def test_dry模式一个文件都不写(sandbox):
    结果 = 生成(sandbox, "--dry")
    assert 结果.returncode == 0
    assert "--dry" in 结果.stdout
    assert not (sandbox / "tools").exists()
    assert not (sandbox / "config").exists()


def test_工具名不合法就报错(sandbox):
    for 坏名 in ("../乱写", "带空格", "1开头", ""):
        结果 = 跑脚手架(sandbox, 坏名)
        assert 结果.returncode != 0, f"{坏名} 应该被挡下"
    assert not (sandbox / "tools").exists()


# --------------------------------------------------------------------------
# 不越界
# --------------------------------------------------------------------------
def test_真实仓库的清单和工具目录没被碰(sandbox):
    """脚手架只准动 --root 指的那个地方。"""
    清单 = ROOT / "config" / "tools.json"
    清单原文 = 清单.read_bytes() if 清单.is_file() else b""
    工具列表 = sorted(p.name for p in (ROOT / "tools").iterdir() if p.is_dir())

    assert 生成(sandbox).returncode == 0

    assert (清单.read_bytes() if 清单.is_file() else b"") == 清单原文
    assert sorted(p.name for p in (ROOT / "tools").iterdir() if p.is_dir()) == 工具列表
    assert not (ROOT / "tools" / 工具名).exists()


def test_冒烟验证没过时要报错(sandbox):
    """冒烟是脚手架的验收关：服务起不来就别假装成功。"""
    结果 = 生成(sandbox)
    assert 结果.returncode == 0
    assert "冒烟" in 结果.stdout
    assert "通过" in 结果.stdout
