"""归档规则：扩展名怎么归类、目标目录怎么拼、同名怎么处理。

config.py 的配置文件在工具自己的目录里——测试里把它指到沙箱去，
绝不碰真实的 sorter.json。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.sort import config  # noqa: E402


@pytest.fixture
def 配置文件(monkeypatch, sandbox):
    路径 = sandbox / "sorter.json"
    monkeypatch.setattr(config, "CONFIG_PATH", 路径)
    return 路径


# --------------------------------------------------------------------------
# 规则
# --------------------------------------------------------------------------
def test_扩展名统一小写并补点():
    规则 = config.normalize_rule({"name": "图片", "ext": ["PNG", "jpg"], "to": "图片"})
    assert 规则["ext"] == [".png", ".jpg"]


def test_扩展名写成字符串也能认():
    规则 = config.normalize_rule({"name": "图片", "ext": ".png .jpg", "to": "图片"})
    assert 规则["ext"] == [".png", ".jpg"]


def test_没有目标目录要报错():
    with pytest.raises(ValueError):
        config.normalize_rule({"name": "空的", "ext": [".x"], "to": ""})


def test_没有名字给个默认():
    规则 = config.normalize_rule({"ext": [".x"], "to": "目标"})
    assert 规则["name"] == "未命名规则"


def test_目标目录用正斜杠():
    规则 = config.normalize_rule({"name": "x", "ext": [".x"], "to": r"子\目录"})
    assert 规则["to"] == "子/目录"


def test_按扩展名匹配():
    规则们 = config.defaults()["rules"]
    命中 = config.match_rule(规则们, "安装程序.exe")
    assert 命中 is not None and 命中["id"] == "setup"

    命中 = config.match_rule(规则们, "报告.PDF")
    assert 命中 is not None and 命中["id"] == "doc"


def test_没有扩展名不匹配():
    规则们 = config.defaults()["rules"]
    assert config.match_rule(规则们, "README") is None


def test_没匹配上返回空():
    规则们 = config.defaults()["rules"]
    assert config.match_rule(规则们, "文件.xyz") is None


# --------------------------------------------------------------------------
# 目标目录
# --------------------------------------------------------------------------
def test_时间占位():
    时刻 = time.mktime((2026, 12, 3, 12, 0, 0, 0, 0, -1))
    assert config.expand_target("文档/{yyyy}-{MM}", 时刻) == "文档/2026-12"
    assert config.expand_target("文档/{yyyy}-{MM}-{dd}", 时刻) == "文档/2026-12-03"


def test_没有占位就原样返回():
    时刻 = time.mktime((2026, 12, 3, 12, 0, 0, 0, 0, -1))
    assert config.expand_target("图片", 时刻) == "图片"


# --------------------------------------------------------------------------
# 同名不覆盖
# --------------------------------------------------------------------------
def test_目标不存在就原样(sandbox):
    目标 = sandbox / "a.txt"
    assert config.unique_path(目标) == 目标


def test_同名另起一个不覆盖(sandbox):
    目标 = sandbox / "a.txt"
    目标.write_text("原", encoding="utf-8")
    新目标 = config.unique_path(目标)
    assert 新目标 != 目标
    assert 新目标.name == "a (1).txt"
    assert 目标.read_text(encoding="utf-8") == "原", "原文件不能被动"


def test_连着好几个同名都另起编号(sandbox):
    for i in range(3):
        (sandbox / f"a{i}.txt").write_text("x", encoding="utf-8")
    # 同一个目标连撞三次
    目标 = sandbox / "a0.txt"
    assert config.unique_path(目标).name == "a0 (1).txt"


# --------------------------------------------------------------------------
# 越界检查
# --------------------------------------------------------------------------
def test_inside_自己家里算在里面(sandbox):
    assert config.inside(str(sandbox), str(sandbox / "子" / "x.txt")) is True


def test_inside_外面算在外面(sandbox):
    assert config.inside(str(sandbox), str(sandbox.parent / "别处.txt")) is False


def test_inside_前缀相同但不是子目录(sandbox):
    """C:\\a 不是 C:\\ab 的父目录——前缀相同不等于在里面。"""
    assert config.inside(str(sandbox), str(sandbox) + "-别的") is False


# --------------------------------------------------------------------------
# 半成品文件
# --------------------------------------------------------------------------
@pytest.mark.parametrize("名字", ["文件.crdownload", "文件.part", "文件.tmp"])
def test_半成品不归档(名字):
    assert config.is_partial(名字) is True


def test_正常文件不是半成品():
    assert config.is_partial("报告.pdf") is False


# --------------------------------------------------------------------------
# 配置文件
# --------------------------------------------------------------------------
def test_没有配置文件时给默认(配置文件):
    数据 = config.load()
    assert "rules" in 数据 and "watch" in 数据


def test_配置文件坏了不崩(配置文件):
    配置文件.write_text("{ 坏了", encoding="utf-8")
    数据 = config.load()
    assert isinstance(数据.get("rules"), list)


def test_存取往返(配置文件):
    数据 = config.load()
    数据["minAgeMinutes"] = 42
    config.save(数据)
    assert config.load()["minAgeMinutes"] == 42
