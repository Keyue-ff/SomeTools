"""日志聚合：来源、时间线、高亮、筛选、导出。"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import logscope  # noqa: E402


class 假工具(dict):
    def __init__(self, tid: str, name: str):
        super().__init__(id=tid, name=name)


class 假清单:
    def __init__(self, tools):
        self.tools = tools


@pytest.fixture
def 环境(monkeypatch, sandbox):
    """工具日志 + 一个用户自己加的来源。"""
    日志目录 = sandbox / "logs"
    日志目录.mkdir()
    工具日志 = 日志目录 / "demo.log"
    工具日志.write_text(
        "2026-12-03 10:00:01 一切正常\n"
        "2026-12-03 10:00:02 ERROR 出了点问题\n"
        "2026-12-03 10:00:03 WARNING 有点悬\n"
        "2026-12-03 10:00:04 收工\n",
        encoding="utf-8",
    )
    自定义 = 日志目录 / "别的.log"
    自定义.write_text(
        "2026-12-03 09:59:58 另一个来源 ERROR 更早发生\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(logscope, "LOG_DIR", 日志目录)
    monkeypatch.setattr(logscope, "SOURCES_FILE", sandbox / "logsources.json")

    清单 = 假清单([假工具("demo", "演示工具")])
    return 清单, 日志目录, 自定义


# --------------------------------------------------------------------------
# 来源
# --------------------------------------------------------------------------
def test_工具日志是来源(环境):
    清单, _, _ = 环境
    来源 = logscope.sources(清单)
    工具项 = [s for s in 来源 if s["kind"] == "tool"]
    assert 工具项 and 工具项[0]["name"] == "演示工具"
    assert 工具项[0]["exists"] is True


def test_加进来的来源也在(环境):
    清单, _, 自定义 = 环境
    logscope.add_source(str(自定义))
    来源 = logscope.sources(清单)
    assert any(s["path"] == str(自定义) for s in 来源)


def test_同一个来源不会加两遍(环境):
    清单, _, 自定义 = 环境
    logscope.add_source(str(自定义))
    第一次 = len(logscope.sources(清单))
    logscope.add_source(str(自定义))
    assert len(logscope.sources(清单)) == 第一次


def test_加不存在的路径要报错(环境):
    清单, 日志目录, _ = 环境
    with pytest.raises(logscope.LogScopeError):
        logscope.add_source(str(日志目录 / "根本没有这个.log"))


def test_来源能移除(环境):
    清单, _, 自定义 = 环境
    加的 = logscope.add_source(str(自定义))
    assert logscope.remove_source(加的["id"]) is True
    assert not any(s["id"] == 加的["id"] for s in logscope.sources(清单))
    assert logscope.remove_source("根本没有这个") is False


# --------------------------------------------------------------------------
# 聚合
# --------------------------------------------------------------------------
def test_多来源合成一条时间线(环境):
    清单, _, 自定义 = 环境
    logscope.add_source(str(自定义))
    数据 = logscope.collect(清单)

    assert 数据["total"] >= 5, 数据["total"]
    时间 = [行["stamp"] for 行 in 数据["lines"]]
    assert 时间 == sorted(时间), "时间线没排好"


def test_带时区的日志按实际时间排序(环境):
    清单, 日志目录, 自定义 = 环境
    (日志目录 / "demo.log").write_text("2026-12-03T08:00:01Z later\n", encoding="utf-8")
    自定义.write_text("2026-12-03 17:00:00.5 +0900 earlier\n", encoding="utf-8")
    logscope.add_source(str(自定义))

    前, 后 = logscope.collect(清单)["lines"]
    assert 前["text"].endswith("earlier") and 后["text"].endswith("later")
    assert 前["time"] == "17:00:00.5 +0900" and 后["time"] == "08:00:01Z"
    assert 后["stamp"] - 前["stamp"] == 0.5


def test_消息开头的Z不是时区(环境):
    清单, 日志目录, _ = 环境
    (日志目录 / "demo.log").write_text("2026-12-03 09:00:00 Zip finished\n", encoding="utf-8")
    行, = logscope.collect(清单)["lines"]
    assert 行["time"] == "09:00:00"


def test_早的在前(环境):
    清单, _, 自定义 = 环境
    logscope.add_source(str(自定义))
    数据 = logscope.collect(清单)
    首行 = 数据["lines"][0]
    assert "更早发生" in 首行["text"], 首行


def test_错误与警告能认出来(环境):
    清单, _, _ = 环境
    数据 = logscope.collect(清单)
    assert 数据["levels"]["错误"] >= 1, 数据["levels"]
    assert 数据["levels"]["警告"] >= 1, 数据["levels"]


def test_正常行不标级别(环境):
    清单, _, _ = 环境
    数据 = logscope.collect(清单)
    for 行 in 数据["lines"]:
        if "一切正常" in 行["text"]:
            assert 行["level"] == "", 行


def test_正则筛选(环境):
    清单, _, _ = 环境
    数据 = logscope.collect(清单, pattern="ERROR")
    assert 数据["matched"] >= 1
    assert all("ERROR" in 行["text"] for 行 in 数据["lines"])


def test_坏正则要报错(环境):
    清单, _, _ = 环境
    with pytest.raises(logscope.LogScopeError):
        logscope.collect(清单, pattern="[没闭合")


def test_只选一部分来源(环境):
    清单, _, 自定义 = 环境
    logscope.add_source(str(自定义))
    全选 = logscope.collect(清单)
    少选 = logscope.collect(清单, selected=[])
    assert 少选["total"] <= 全选["total"]


def test_导出有内容(环境):
    清单, _, 自定义 = 环境
    logscope.add_source(str(自定义))
    文本 = logscope.export(清单)
    assert "SomeTools 日志聚合" in 文本
    assert "演示工具" in 文本
    assert "ERROR" in 文本
