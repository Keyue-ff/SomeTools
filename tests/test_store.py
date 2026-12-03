"""命令卡片的存取。

store.py 的数据文件在工具自己的目录里——测试里把它指到沙箱去，
绝不碰真实的 snippets.json。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import store  # noqa: E402


@pytest.fixture
def 数据文件(monkeypatch, sandbox):
    """把 store 的数据文件指到沙箱里。"""
    路径 = sandbox / "snippets.json"
    monkeypatch.setattr(store, "DATA_PATH", 路径)
    return 路径


# --------------------------------------------------------------------------
# 标识
# --------------------------------------------------------------------------
@pytest.mark.parametrize("原文,期望", [
    ("Git 提交", "git"),          # 非 ASCII 字母数字一律换成横杠
    ("a/b\\c", "a-b-c"),
    ("Hello World", "hello-world"),
    ("  前后空格  ", "s-546728"),  # 纯中文留不住，退化成哈希
])
def test_slugify(原文, 期望):
    assert store.slugify(原文) == 期望


def test_slugify_留不住名字时用哈希():
    """纯中文的名字也得有个稳定 id——同样的名字得给同样的 id。"""
    第一次 = store.slugify("重复文件")
    第二次 = store.slugify("重复文件")
    assert 第一次 == 第二次
    assert 第一次.startswith("s-")
    assert len(第一次) == 8


def test_slugify_空名不崩():
    结果 = store.slugify("")
    assert isinstance(结果, str) and 结果


# --------------------------------------------------------------------------
# 存取
# --------------------------------------------------------------------------
def test_没有文件时返回默认结构(数据文件):
    数据 = store.load()
    assert "snippets" in 数据
    assert isinstance(数据["snippets"], list)


def test_坏文件不崩(数据文件):
    数据文件.write_text("{ 这不是 JSON", encoding="utf-8")
    数据 = store.load()
    assert isinstance(数据.get("snippets"), list)


def test_存取往返(数据文件):
    数据 = store.load()
    数据["snippets"] = [{"id": "x1", "name": "测试", "cmd": ["echo", "hi"], "mode": "argv"}]
    store.save(数据)

    读回 = store.load()
    assert len(读回["snippets"]) == 1
    assert 读回["snippets"][0]["name"] == "测试"


def test_保存是原子的(数据文件):
    """写坏了不能留个半截文件——临时文件 + 替换。"""
    数据 = store.load()
    数据["snippets"] = [{"id": "x1", "name": "a", "cmd": ["x"], "mode": "argv"}]
    store.save(数据)
    assert not 数据文件.with_suffix(".json.tmp").exists()


# --------------------------------------------------------------------------
# 增删改
# --------------------------------------------------------------------------
def test_upsert_新增(数据文件):
    结果 = store.upsert({"name": "新命令", "cmd": ["echo", "hi"], "mode": "argv"})
    assert 结果.get("id")
    assert 结果["name"] == "新命令"
    assert any(s["id"] == 结果["id"] for s in store.load()["snippets"])


def test_upsert_同名更新不新增(数据文件):
    第一次 = store.upsert({"name": "同一条", "cmd": ["a"], "mode": "argv"})
    第二次 = store.upsert({"id": 第一次["id"], "name": "同一条", "cmd": ["b"], "mode": "argv"})
    assert 第一次["id"] == 第二次["id"]
    列表 = store.load()["snippets"]
    assert len([s for s in 列表 if s["name"] == "同一条"]) == 1


def test_delete(数据文件):
    新增 = store.upsert({"name": "待删", "cmd": ["x"], "mode": "argv"})
    assert store.delete(新增["id"]) is True
    assert not any(s["id"] == 新增["id"] for s in store.load()["snippets"])


def test_delete_不存在的返回假(数据文件):
    assert store.delete("根本没有这个 id") is False


def test_get(数据文件):
    新增 = store.upsert({"name": "找得到", "cmd": ["x"], "mode": "argv"})
    assert store.get(新增["id"]) is not None
    assert store.get("不存在的 id") is None
