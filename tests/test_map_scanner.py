"""空间地图的扫描：目录树与体积算得对不对。

扫描会在沙箱里造一棵小树，验完就清掉。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.map import scanner  # noqa: E402
from core.map.scanner import TreeScanJob  # noqa: E402


def _等扫描完(任务: TreeScanJob, 超时: float = 30.0) -> dict:
    截止 = time.time() + 超时
    while 任务.state == "running" and time.time() < 截止:
        time.sleep(0.1)
    快照 = 任务.snapshot()
    assert 快照["state"] != "running", "扫描超时了"
    return 快照


@pytest.fixture
def 小树(sandbox):
    """一棵有层次、知道大小的树。"""
    根 = sandbox / "树"
    (根 / "子目录" / "更深").mkdir(parents=True)
    (根 / "文件A.txt").write_text("a" * 100, encoding="utf-8")
    (根 / "子目录" / "文件B.txt").write_text("b" * 200, encoding="utf-8")
    (根 / "子目录" / "更深" / "文件C.txt").write_text("c" * 300, encoding="utf-8")
    return 根


def test_扫描跑得完(小树):
    任务 = TreeScanJob()
    任务.start(str(小树))
    快照 = _等扫描完(任务)
    assert 快照["state"] == "done", 快照
    assert 快照["error"] == ""


def test_根的体积是所有文件的和(小树):
    任务 = TreeScanJob()
    任务.start(str(小树))
    _等扫描完(任务)
    根 = 任务.node_payload(0)
    assert 根["size"] == 600, f"总大小应该是 100+200+300，实际 {根.get('size')}"


def test_目录的体积是里面文件的和(小树):
    任务 = TreeScanJob()
    任务.start(str(小树))
    _等扫描完(任务)
    根 = 任务.node_payload(0)
    子 = [c for c in 根["children"] if c["name"] == "子目录"]
    assert 子, f"根下面应该有「子目录」：{[c['name'] for c in 根['children']]}"
    assert 子[0]["size"] == 500, 子[0]


def test_文件也在树里(小树):
    """小文件会被归并成「其它小文件」——体积得算进去，名字不一定单列。"""
    任务 = TreeScanJob()
    任务.start(str(小树))
    _等扫描完(任务)
    根 = 任务.node_payload(0)
    名字 = [c["name"] for c in 根["children"]]
    assert "子目录" in 名字, 名字
    体积 = sum(c["size"] for c in 根["children"])
    assert 体积 == 600, f"根下面所有子项的体积加起来要是 600，实际 {体积}"


def test_子目录能往下钻(小树):
    任务 = TreeScanJob()
    任务.start(str(小树))
    _等扫描完(任务)
    根 = 任务.node_payload(0)
    子 = next(c for c in 根["children"] if c["name"] == "子目录")
    子节点 = 任务.node_payload(子["id"])
    名字 = [c["name"] for c in 子节点["children"]]
    assert "更深" in 名字, 名字
    assert 子节点["size"] == 500, 子节点
    体积 = sum(c["size"] for c in 子节点["children"])
    assert 体积 == 500, f"子目录下面加起来该是 500，实际 {体积}"


def test_限制节点后仍累计深层目录体积(小树, monkeypatch):
    monkeypatch.setattr(scanner, "MAX_NODES", 2)
    任务 = TreeScanJob()
    任务.start(str(小树))
    快照 = _等扫描完(任务)
    assert 快照["truncated"] and 快照["nodes"] == 2
    assert 快照["progress"]["files"] == 3 and 快照["progress"]["bytes"] == 600
    根 = 任务.node_payload(0)
    子 = next(c for c in 根["children"] if c["name"] == "子目录")
    assert 根["size"] == 600 and 子["size"] == 500
    assert 任务.node_payload(子["id"])["children"][0]["name"] == "未展开的文件和目录"
    汇总 = 任务.node_payload(0, limit=0)["children"][0]
    assert 汇总["name"] == "未展开的文件和目录" and 汇总["size"] == 600


def test_空目录不崩(sandbox):
    空 = sandbox / "空的"
    空.mkdir()
    任务 = TreeScanJob()
    任务.start(str(空))
    快照 = _等扫描完(任务)
    assert 快照["state"] == "done", 快照
    assert 任务.node_payload(0)["size"] == 0


def test_目录不存在会报出来(sandbox):
    任务 = TreeScanJob()
    任务.start(str(sandbox / "根本没有这个"))
    快照 = _等扫描完(任务)
    assert 快照["state"] == "error", 快照
    assert 快照["error"]


def test_同时只能扫一个(小树):
    任务 = TreeScanJob()
    任务.start(str(小树))
    with pytest.raises(RuntimeError):
        任务.start(str(小树))
    任务.stop()
