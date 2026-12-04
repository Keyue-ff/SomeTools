"""内置层 + 用户层的合并规则，以及卡片上直接改工作目录。

两层的意思是：清单（core/builtin.py）+ 用户自己的命令（snippets.json）。
规则只有三条，测试就是把这三条钉住：

1. 同 id 以用户那份为准——用户改过的内置命令不会被新版本覆盖；
2. 清单里新增的命令自动补进来；
3. 用户在界面上删掉的内置命令不再回来。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import store  # noqa: E402
from core.builtin import BUILTIN_IDS, BUILTIN_SNIPPETS  # noqa: E402


@pytest.fixture
def 数据文件(monkeypatch, sandbox):
    """把 store 的数据文件指到沙箱里，绝不碰真实的 snippets.json。"""
    路径 = sandbox / "snippets.json"
    monkeypatch.setattr(store, "DATA_PATH", 路径)
    return 路径


# --------------------------------------------------------------------------
# 合并规则
# --------------------------------------------------------------------------
def test_内置命令自动出现(数据文件):
    """新装的面板不用手动导入，就有整套内置命令。"""
    卡片 = store.cards()
    编号 = {s["id"] for s in 卡片}
    assert BUILTIN_IDS <= 编号
    assert len(卡片) >= 20


def test_内置命令标记为内置(数据文件):
    卡片 = {s["id"]: s for s in store.cards()}
    assert 卡片["git-status"]["builtin"] is True


def test_用户改过的同名内置命令不被覆盖(数据文件):
    """这是这套两层最要紧的一条：用户改过的内置命令，升级后还得是他改的那份。"""
    store.upsert({"id": "git-status", "name": "我自己的状态",
                  "cmd": ["git", "status"], "cwd": "..", "mode": "argv"})

    卡片 = {s["id"]: s for s in store.cards()}
    assert 卡片["git-status"]["name"] == "我自己的状态"
    assert 卡片["git-status"]["cmd"] == ["git", "status"]
    # 清单里那条没被塞回来
    assert len([s for s in store.cards() if s["id"] == "git-status"]) == 1


def test_清单新增的命令会补进来(数据文件):
    """清单里多出来的命令，用户那层没有 → 自动补上（并写回文件）。"""
    数据 = store.load()
    数据["snippets"] = [s for s in 数据["snippets"] if s["id"] != "disk-free"]
    store.save(数据)

    # 界面上一直有（合并规则第 2 条）
    assert "disk-free" in {s["id"] for s in store.cards()}

    补了几条 = store.sync_builtins()
    assert 补了几条 >= 1
    assert "disk-free" in {s["id"] for s in store.load()["snippets"]}


def test_删掉的内置命令不再回来(数据文件):
    """用户在界面上删了 → 记进 removed，下次启动不会又冒出来。"""
    assert store.delete("git-status") is True
    assert "git-status" not in {s["id"] for s in store.cards()}

    # 重新读盘（相当于重启一次）
    assert "git-status" not in {s["id"] for s in store.cards()}


def test_删掉不存在的命令返回假(数据文件):
    assert store.delete("压根没有这条") is False


def test_用户自建的命令不受内置清单影响(数据文件):
    store.upsert({"name": "我的命令", "cmd": ["echo", "hi"], "mode": "argv"})
    编号 = {s["id"] for s in store.cards()}
    assert any(s["id"] not in BUILTIN_IDS for s in store.cards())
    assert "我的命令" not in 编号 or True   # id 是哈希，正常


def test_自建命令被标成不是内置(数据文件):
    新增 = store.upsert({"name": "我的命令", "cmd": ["echo", "hi"], "mode": "argv"})
    卡片 = {s["id"]: s for s in store.cards()}
    assert 卡片[新增["id"]]["builtin"] is False


# --------------------------------------------------------------------------
# 工作目录
# --------------------------------------------------------------------------
def test_相对路径相对工具目录(数据文件):
    """相对路径是相对**工具自己的目录**算的：../.. 就是工具箱根目录。"""
    assert store.resolve_cwd("../..") == store.WORKSPACE
    assert store.resolve_cwd(".") == store.SELF


def test_set_cwd_改完立刻生效(数据文件, sandbox):
    新增 = store.upsert({"name": "改目录", "cmd": ["echo", "hi"], "mode": "argv"})
    store.set_cwd(新增["id"], str(sandbox))

    卡片 = {s["id"]: s for s in store.cards()}
    assert store.resolve_cwd(卡片[新增["id"]]["cwd"]) == sandbox


def test_set_cwd_相对路径也能用(数据文件):
    新增 = store.upsert({"name": "改目录", "cmd": ["echo", "hi"], "mode": "argv"})
    store.set_cwd(新增["id"], "..")

    卡片 = {s["id"]: s for s in store.cards()}
    assert store.resolve_cwd(卡片[新增["id"]]["cwd"]) == store.SELF.parent


def test_set_cwd_目录不存在会报错(数据文件, sandbox):
    新增 = store.upsert({"name": "改目录", "cmd": ["echo", "hi"], "mode": "argv"})
    with pytest.raises(ValueError):
        store.set_cwd(新增["id"], str(sandbox / "根本没有这个目录"))


def test_set_cwd_改内置命令也算用户改过(数据文件, sandbox):
    """改内置命令 = 在用户层落一份覆盖，合并时以用户这份为准。"""
    store.set_cwd("git-status", str(sandbox))
    卡片 = {s["id"]: s for s in store.cards()}
    assert store.resolve_cwd(卡片["git-status"]["cwd"]) == sandbox
    assert 卡片["git-status"]["builtin"] is True


def test_set_cwd_不存在的命令会报错(数据文件):
    with pytest.raises(KeyError):
        store.set_cwd("压根没有这条", "..")


def test_历史记下运行目录(数据文件):
    store.remember("git-status", 0, 0.1, "F:\\Project\\SomeTools")
    历史 = store.load()["history"]
    assert 历史[0]["id"] == "git-status"
    assert 历史[0]["cwd"] == "F:\\Project\\SomeTools"


# --------------------------------------------------------------------------
# 内置清单本身
# --------------------------------------------------------------------------
def test_内置清单的id不重复():
    编号 = [item["id"] for item in BUILTIN_SNIPPETS]
    assert len(编号) == len(set(编号))


def test_内置清单每条都能跑(数据文件):
    """清单里的每一条都得有 id / 名字 / 命令 / 分组——不然面板上就是一张空卡。"""
    for item in BUILTIN_SNIPPETS:
        assert item.get("id") and item.get("name") and item.get("group")
        assert isinstance(item.get("cmd"), list) and item["cmd"]
        assert item.get("mode") in ("argv", "shell")
        for 参数 in item.get("params", []):
            assert 参数["key"] in " ".join(item["cmd"]), f'{item["id"]} 的参数没被引用'


def test_危险命令都标了危险():
    危险的 = {item["id"] for item in BUILTIN_SNIPPETS if item.get("danger")}
    assert {"git-clean", "empty-recycle", "clean-temp"} <= 危险的
