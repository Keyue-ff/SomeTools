"""接口层：真的起服务，走真的 HTTP。

只验证「守卫」和「只读的查询」——
这些用例**不写**用户的 pip.ini / .npmrc，也不改仓库里的 config.json。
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
def 客户端():
    工具目录 = Path(__file__).resolve().parents[1]
    with tool_client(工具目录, entry="doctor.py", port=free_port()) as client:
        yield client


# ---------------------------------------------------------------- 基本
def test_状态(客户端):
    st = 客户端.data("/api/status")
    assert st["name"] == "DevDoctor 开发环境体检"
    assert st["port"] > 0


def test_没这个接口(客户端):
    assert 客户端.get_any("/api/nope")["ok"] is False


# ---------------------------------------------------------------- 软件源
def test_软件源接口带着候选源和用途说明(客户端):
    数据 = 客户端.data("/api/mirrors")
    for kind in ("pip", "npm"):
        assert 数据[kind]["effective"]
        assert 数据[kind]["candidates"]
        for 候选 in 数据[kind]["candidates"]:
            assert 候选["name"] and 候选["url"]
            assert 候选["use"], "每个候选源都得说清楚是干什么用的"


def test_没测过的源不能应用(客户端):
    """这条是「先测后用」的核心守卫：没测过就敢用，等于没测。"""
    回复 = 客户端.post_any("/api/mirrors/apply", {
        "kind": "pip", "url": "https://pypi.org/simple"})
    assert 回复["ok"] is False
    assert "测试" in 回复["error"]


def test_测源接口要认kind(客户端):
    回复 = 客户端.post_any("/api/mirrors/test", {"kind": "cargo"})
    assert 回复["ok"] is False
    assert "kind" in 回复["error"]


# ---------------------------------------------------------------- 配置
def test_配置接口列得出模板和说明(客户端):
    数据 = 客户端.data("/api/config")
    assert len(数据["templates"]) >= 3
    for tpl in 数据["templates"]:
        assert tpl["name"] and tpl["desc"]
        预览 = tpl["preview"]
        assert "included" in 预览 and "excluded" in 预览
    assert 数据["schema"], "配置项得有说明"
    for row in 数据["schema"]:
        assert row["key"] and row["desc"] and row["type"]
    assert 数据["active"]["included"]


def test_套用不存在的模板要报错(客户端):
    回复 = 客户端.post_any("/api/config/template", {"id": "根本没有这套"})
    assert 回复["ok"] is False
    assert "模板" in 回复["error"]
