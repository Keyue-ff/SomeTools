"""配置：模板、说明、预览。

模板里的分组 id 必须是真的存在的分组——不然「套用」完体检就少了一组，
用户还以为是程序坏了。这里把这条钉死。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import checks, config  # noqa: E402


# --------------------------------------------------------------------------
# 模板
# --------------------------------------------------------------------------
def test_模板至少三套():
    assert len(config.TEMPLATES) >= 3
    名字 = [t["name"] for t in config.TEMPLATES]
    assert "最小检查" in 名字
    assert "开发环境全查" in 名字
    assert "只看网络与镜像" in 名字


def test_每个模板都写清楚了是干什么的():
    for tpl in config.TEMPLATES:
        assert tpl["id"] and tpl["name"]
        assert len(tpl["desc"]) > 10, f"{tpl['id']} 的说明太含糊"
        assert isinstance(tpl["config"], dict) and tpl["config"]


def test_模板里的分组都是真实存在的():
    已知 = {gid for gid, _name in checks.group_list()}
    for tpl in config.TEMPLATES:
        for gid in tpl["config"].get("groups") or []:
            assert gid in 已知, f"{tpl['id']} 引用了不存在的分组 {gid}"


def test_最小检查确实少查东西():
    已知 = checks.group_list()
    预览 = config.preview("quick", {}, 已知)
    assert "Python 解释器" in 预览["included"]
    assert "虚拟环境" in 预览["excluded"]
    assert 预览["venvScan"] is False


def test_全查模板不排除任何一组():
    已知 = checks.group_list()
    预览 = config.preview("full", {}, 已知)
    assert 预览["excluded"] == []
    assert len(预览["included"]) == len(已知)
    assert 预览["venvScan"] is True


def test_只看网络与镜像那套只查两组():
    已知 = checks.group_list()
    预览 = config.preview("network", {}, 已知)
    assert set(预览["included"]) == {"代理与网络", "软件源与镜像"}
    assert len(预览["included"]) == 2


def test_预览说得清会查什么():
    已知 = checks.group_list()
    预览 = config.preview("network", {"roots": ["D:/work"]}, 已知)
    assert 预览["included"]
    assert 预览["excluded"]
    assert 预览["rootsKept"] == ["D:/work"]


def test_套模板不动项目目录():
    当前 = {"roots": ["D:/work/keepme"], "groups": ["python"], "venvScanDepth": 4}
    新 = config.apply_template("network", 当前)
    assert 新["roots"] == ["D:/work/keepme"], "套模板把用户的项目目录冲掉了"
    assert 新["groups"] == ["network", "mirror"]
    assert 新["venvScanDepth"] == 0


def test_套不存在的模板要报错():
    with pytest.raises(RuntimeError):
        config.apply_template("根本没有这套", {})


# --------------------------------------------------------------------------
# 配置项说明
# --------------------------------------------------------------------------
def test_每个配置项都有说明():
    说明过的 = {row["key"] for row in config.SCHEMA}
    assert 说明过的 == set(config.DEFAULTS), (说明过的, set(config.DEFAULTS))
    for row in config.SCHEMA:
        assert row["type"], row
        assert row["default"] != "", row
        assert len(row["desc"]) > 10, f"{row['key']} 的说明太含糊"
        assert row["example"], f"{row['key']} 少了例子"


# --------------------------------------------------------------------------
# 读写
# --------------------------------------------------------------------------
def test_配置能存能取(tmp_path):
    路径 = tmp_path / "config.json"
    写入 = config.save({"roots": ["D:/a"], "groups": ["path"], "venvScanDepth": 3}, path=路径)
    assert 写入["venvScanDepth"] == 3
    读回 = config.load(path=路径)
    assert 读回["roots"] == ["D:/a"]
    assert 读回["groups"] == ["path"]
    assert 读回["autoDetectRoots"] is True


def test_配置写坏了也能读(tmp_path):
    路径 = tmp_path / "config.json"
    路径.write_text("{这不是 json", encoding="utf-8")
    读回 = config.load(path=路径)
    assert 读回 == config.DEFAULTS


def test_配置里类型不对要被收拾干净():
    收拾 = config.normalize({
        "roots": ["D:/a", 123, ""],
        "groups": "不是数组",
        "venvScanDepth": "abc",
        "venvScanBudgetSeconds": -5,
        "autoDetectRoots": "false",
    })
    assert 收拾["roots"] == ["D:/a"]
    assert 收拾["groups"] == []
    assert 收拾["venvScanDepth"] == config.DEFAULTS["venvScanDepth"]
    assert 收拾["venvScanBudgetSeconds"] == 0
    assert 收拾["autoDetectRoots"] is False, '"false" 字符串不该被当成 True'


def test_仓库里的config_json是合法的():
    数据 = json.loads(config.CONFIG_PATH.read_text(encoding="utf-8"))
    assert isinstance(数据, dict)
    assert config.normalize(数据) == 数据, "仓库里的 config.json 不是规范形态"
