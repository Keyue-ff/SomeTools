"""接口层：卡片上直接改工作目录、危险命令的二次确认。

起的是真的服务，走真的 HTTP。数据文件指到沙箱里，绝不碰真的 snippets.json。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "_meta" / "tests"))

try:
    from harness import free_port, tool_client
except Exception:      # 工具仓库单独克隆下来跑时没有脚手架
    free_port = None
    tool_client = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

pytestmark = pytest.mark.skipif(tool_client is None, reason="没有测试脚手架")


@pytest.fixture
def 客户端(monkeypatch, sandbox):
    工具目录 = Path(__file__).resolve().parents[1]
    数据文件 = sandbox / "snippets.json"
    monkeypatch.setenv("SNIPPETBOX_DATA", str(数据文件))
    with tool_client(工具目录, entry="snippetbox.py", port=free_port()) as client:
        yield client


# ---------------------------------------------------------------- 基本
def test_状态(客户端):
    st = 客户端.data("/api/status")
    assert st["name"] == "SnippetBox 命令面板"
    assert st["count"] >= 20


def test_卡片都带着工作目录(客户端):
    """工作目录得直接摆在卡片上——前端不用自己拼路径。"""
    卡片 = 客户端.data("/api/snippets")["snippets"]
    assert len(卡片) >= 20
    for item in 卡片:
        assert item["cwd"], item["id"]
        assert item["cwdPath"], item["id"]


def test_内置命令都带着标记(客户端):
    卡片 = 客户端.data("/api/snippets")["snippets"]
    assert all(item["builtin"] for item in 卡片)


def test_编辑保存后也带着算好的路径(客户端):
    """走「编辑」弹窗保存，卡片上的工作目录还得是绝对路径。"""
    回复 = 客户端.post_data("/api/snippets", {
        "id": "git-status", "name": "看仓库状态", "group": "Git",
        "cmd": ["git", "status", "-sb"], "mode": "argv", "cwd": "..",
    })
    assert 回复["snippet"]["cwdPath"]
    assert 回复["snippet"]["builtin"] is True


def test_没这个接口(客户端):
    assert 客户端.get_any("/api/nope")["ok"] is False


# ---------------------------------------------------------------- 改工作目录
def test_直接改工作目录(客户端, sandbox):
    改后 = sandbox / "新目录"
    改后.mkdir()

    回复 = 客户端.post_data("/api/snippets/git-status/cwd", {"cwd": str(改后)})
    assert 回复["snippet"]["cwdPath"] == str(改后)

    卡片 = {s["id"]: s for s in 客户端.data("/api/snippets")["snippets"]}
    assert 卡片["git-status"]["cwdPath"] == str(改后)


def test_相对路径相对工具目录(客户端):
    工具目录 = Path(__file__).resolve().parents[1]
    回复 = 客户端.post_data("/api/snippets/git-status/cwd", {"cwd": ".."})
    assert 回复["snippet"]["cwdPath"] == str(工具目录.parent)


def test_改到不存在的目录被拒(客户端):
    回复 = 客户端.post_any("/api/snippets/git-status/cwd", {"cwd": r"F:\根本没有这个目录"})
    assert 回复["ok"] is False
    assert "目录不存在" in 回复["error"]


def test_改不存在的命令被拒(客户端):
    回复 = 客户端.post_any("/api/snippets/no-such-id/cwd", {"cwd": ".."})
    assert 回复["ok"] is False


# ---------------------------------------------------------------- 危险命令
def test_危险命令没有确认不跑(客户端):
    """二次确认是硬规矩：没带 confirm 就不许跑。"""
    新建 = 客户端.post_data("/api/snippets", {
        "name": "临时危险命令", "group": "临时",
        "cmd": ["echo", "danger-test"], "mode": "argv", "cwd": "..", "danger": True,
    })
    tid = 新建["snippet"]["id"]

    回复 = 客户端.post_any(f"/api/snippets/{tid}/run", {"params": {}})
    assert 回复["ok"] is False
    assert "危险" in 回复["error"]


def test_危险命令带确认才跑(客户端):
    新建 = 客户端.post_data("/api/snippets", {
        "name": "临时危险命令", "group": "临时",
        "cmd": ["echo", "danger-test"], "mode": "argv", "cwd": "..", "danger": True,
    })
    tid = 新建["snippet"]["id"]
    assert 客户端.post_data(f"/api/snippets/{tid}/run", {"params": {}, "confirm": True})


def test_内置的清理命令都标了危险(客户端):
    卡片 = {s["id"]: s for s in 客户端.data("/api/snippets")["snippets"]}
    for tid in ("git-clean", "empty-recycle", "clean-temp"):
        assert 卡片[tid]["danger"] is True, tid
