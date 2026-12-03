"""重复文件的三级比对。

关键在于「不能误判」：大小一样但内容不同的，不能算重复；
内容一样但大小不同的，那本来也不可能重复。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.dup.scanner import DupScanJob, _excluded, _full_hash, _quick_hash  # noqa: E402


def _等扫描完(任务: DupScanJob, 超时: float = 30.0) -> dict:
    截止 = time.time() + 超时
    while 任务.state == "running" and time.time() < 截止:
        time.sleep(0.1)
    快照 = 任务.snapshot()
    assert 快照["state"] != "running", "扫描超时了"
    return 快照


@pytest.fixture
def 样本(sandbox):
    """两份一样的 + 一份大小相同但内容不同的。"""
    根 = sandbox / "样本"
    根.mkdir()
    内容 = "重复的内容" * 50
    (根 / "a.txt").write_text(内容, encoding="utf-8")
    (根 / "b.txt").write_text(内容, encoding="utf-8")
    (根 / "c.txt").write_text("X" * len(内容), encoding="utf-8")   # 大小一样，内容不同
    (根 / "唯一.txt").write_text("就这一份", encoding="utf-8")
    return 根


# --------------------------------------------------------------------------
# 排除规则
# --------------------------------------------------------------------------
@pytest.mark.parametrize("名字,模式,期望", [
    ("node_modules", ["node_modules"], True),
    ("Node_Modules", ["node_modules"], True),      # 大小写不敏感
    ("src", ["node_modules"], False),
    ("build-x", ["build-*"], True),                # 通配符
    ("build", ["build-*"], False),
    (".git", [".git"], True),
])
def test_excluded(名字, 模式, 期望):
    assert _excluded(名字, 模式) is 期望


def test_excluded_模式是空的就不排除():
    assert _excluded("随便什么", []) is False


# --------------------------------------------------------------------------
# 哈希
# --------------------------------------------------------------------------
def test_同样的内容哈希一样(sandbox):
    甲 = sandbox / "甲"
    乙 = sandbox / "乙"
    甲.write_bytes(b"hello world" * 100)
    乙.write_bytes(b"hello world" * 100)
    assert _quick_hash(甲, 600) == _quick_hash(乙, 600)
    assert _full_hash(甲) == _full_hash(乙)


def test_内容不同哈希不同(sandbox):
    甲 = sandbox / "甲"
    乙 = sandbox / "乙"
    甲.write_bytes(b"A" * 600)
    乙.write_bytes(b"B" * 600)
    assert _quick_hash(甲, 600) != _quick_hash(乙, 600)
    assert _full_hash(甲) != _full_hash(乙)


def test_读不到文件时哈希是空(sandbox):
    assert _quick_hash(sandbox / "根本没有这个", 100) == ""
    assert _full_hash(sandbox / "根本没有这个") == ""


# --------------------------------------------------------------------------
# 扫描
# --------------------------------------------------------------------------
def test_扫描找出一组重复(样本):
    任务 = DupScanJob()
    任务.start(str(样本), {})
    快照 = _等扫描完(任务)
    assert 快照["state"] == "done", 快照

    组 = 快照["groups"]
    assert len(组) == 1, f"只该有一组重复，实际 {len(组)} 组：{组}"
    assert 组[0]["count"] == 2, 组[0]
    名字 = {Path(f["path"]).name for f in 组[0]["files"]}
    assert 名字 == {"a.txt", "b.txt"}, 名字


def test_大小相同内容不同不算重复(样本):
    任务 = DupScanJob()
    任务.start(str(样本), {})
    快照 = _等扫描完(任务)
    for 组 in 快照["groups"]:
        名字 = {Path(f["path"]).name for f in 组["files"]}
        assert "c.txt" not in 名字, f"c.txt 只是大小一样，不该算重复：{名字}"


def test_只出现一次的不算重复(样本):
    任务 = DupScanJob()
    任务.start(str(样本), {})
    快照 = _等扫描完(任务)
    for 组 in 快照["groups"]:
        名字 = {Path(f["path"]).name for f in 组["files"]}
        assert "唯一.txt" not in 名字, 名字


def test_可回收空间算得对(样本):
    任务 = DupScanJob()
    任务.start(str(样本), {})
    快照 = _等扫描完(任务)
    组 = 快照["groups"][0]
    assert 组["waste"] == 组["size"], "两份一样的，多出来的一份就是可回收的"


def test_默认保留一份(样本):
    任务 = DupScanJob()
    任务.start(str(样本), {})
    _等扫描完(任务)
    组 = 任务.all_groups()[0]
    assert sum(1 for f in 组["files"] if f.get("keep")) == 1, 组["files"]


def test_排除目录不进去(sandbox):
    根 = sandbox / "带排除"
    (根 / "node_modules").mkdir(parents=True)
    (根 / "node_modules" / "x.txt").write_text("x" * 100, encoding="utf-8")
    (根 / "y.txt").write_text("x" * 100, encoding="utf-8")

    任务 = DupScanJob()
    任务.start(str(根), {"excludes": ["node_modules"]})
    快照 = _等扫描完(任务)
    for 组 in 快照["groups"]:
        for f in 组["files"]:
            assert "node_modules" not in f["path"], f


def test_最小文件大小能过滤掉小的(sandbox):
    根 = sandbox / "大小过滤"
    根.mkdir()
    (根 / "小.txt").write_text("x" * 10, encoding="utf-8")
    (根 / "大.txt").write_text("x" * 500, encoding="utf-8")
    (根 / "大2.txt").write_text("x" * 500, encoding="utf-8")

    任务 = DupScanJob()
    任务.start(str(根), {"minSize": 100})
    快照 = _等扫描完(任务)
    for 组 in 快照["groups"]:
        for f in 组["files"]:
            assert f["size"] >= 100, f
