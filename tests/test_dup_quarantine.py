"""隔离区：挪走、撤销、彻底删除。

**这些测试会真的挪文件**——所以沙箱一律在 `test/` 下面，
用完自动清掉。真实文件一秒都不碰。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.dup import quarantine  # noqa: E402


@pytest.fixture
def 环境(sandbox):
    """一个放文件的目录 + 一个当隔离区根的目录。"""
    源 = sandbox / "源"
    源.mkdir()
    隔离根 = sandbox / "隔离根"
    隔离根.mkdir()
    return 源, 隔离根


def _造(目录: Path, 名字: str, 内容: str = "内容") -> Path:
    路径 = 目录 / 名字
    路径.write_text(内容, encoding="utf-8")
    return 路径


# --------------------------------------------------------------------------
# 挪走
# --------------------------------------------------------------------------
def test_move_文件挪走了(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt")

    结果 = quarantine.move(隔离根, [str(文件)])
    assert 结果["moved"] == 1, 结果
    assert not 文件.exists(), "原位置不该留着"
    assert not 结果["failed"]


def test_move_内容没变(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt", "重要的内容")

    结果 = quarantine.move(隔离根, [str(文件)])
    条目 = 结果["batch"]["entries"][0]
    存好的 = quarantine.quarantine_root(隔离根) / 结果["batch"]["dir"] / 条目["stored"]
    assert 存好的.is_file(), f"文件该在 {存好的}"
    assert 存好的.read_text(encoding="utf-8") == "重要的内容"


def test_move_记下了原路径(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt")

    结果 = quarantine.move(隔离根, [str(文件)])
    条目 = 结果["batch"]["entries"][0]
    assert 条目["original"] == str(文件)
    assert 条目["size"] > 0


def test_move_文件没了要报错不是崩(环境):
    源, 隔离根 = 环境
    结果 = quarantine.move(隔离根, [str(源 / "根本没有这个.txt")])
    assert 结果["moved"] == 0
    assert 结果["failed"], "挪不动的要说清楚"


def test_move_目录不挪(环境):
    源, 隔离根 = 环境
    子 = 源 / "子目录"
    子.mkdir()
    结果 = quarantine.move(隔离根, [str(子)])
    assert 结果["moved"] == 0
    assert 子.exists(), "目录不该被当文件挪走"


def test_move_空列表要报错(环境):
    源, 隔离根 = 环境
    with pytest.raises(RuntimeError):
        quarantine.move(隔离根, [])


def test_两次挪是分开的两批(环境):
    源, 隔离根 = 环境
    第一个 = _造(源, "a.txt")
    第二批 = quarantine.move(隔离根, [str(第一个)])
    第二个 = _造(源, "b.txt")
    第三批 = quarantine.move(隔离根, [str(第二个)])

    assert 第三批["batch"]["id"] != 第二批["batch"]["id"], "两批不能撞号"
    assert len(quarantine.batches(隔离根)) == 2


# --------------------------------------------------------------------------
# 撤销
# --------------------------------------------------------------------------
def test_undo_文件放回原处(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt", "内容")

    结果 = quarantine.move(隔离根, [str(文件)])
    撤销 = quarantine.undo(隔离根, 结果["batch"]["id"])

    assert len(撤销["restored"]) == 1, 撤销
    assert not 撤销["skipped"]
    assert 文件.exists(), "文件应该回到原处"
    assert 文件.read_text(encoding="utf-8") == "内容"


def test_undo_原位置有东西不覆盖(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt", "原来的")

    结果 = quarantine.move(隔离根, [str(文件)])
    文件.write_text("后来的人", encoding="utf-8")

    撤销 = quarantine.undo(隔离根, 结果["batch"]["id"])
    assert not 撤销["restored"]
    assert 撤销["skipped"], "跳过的要报出来"
    assert 文件.read_text(encoding="utf-8") == "后来的人", "原位置不能被覆盖"


def test_undo_不认识的批次要报错(环境):
    源, 隔离根 = 环境
    with pytest.raises(RuntimeError):
        quarantine.undo(隔离根, "batch-根本没有这个")


def test_undo_完了批次就没了(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt")
    结果 = quarantine.move(隔离根, [str(文件)])
    quarantine.undo(隔离根, 结果["batch"]["id"])
    assert not quarantine.batches(隔离根), "全放回去了，批次记录就不该留着"


# --------------------------------------------------------------------------
# 彻底删除
# --------------------------------------------------------------------------
def test_clear_批次连文件一起没了(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt")
    结果 = quarantine.move(隔离根, [str(文件)])
    批次目录 = quarantine.quarantine_root(隔离根) / 结果["batch"]["dir"]

    quarantine.clear(隔离根, 结果["batch"]["id"])
    assert not 批次目录.exists(), "批次目录应该被清掉"
    assert not quarantine.batches(隔离根)


def test_clear_不认识的批次要报错(环境):
    源, 隔离根 = 环境
    with pytest.raises(RuntimeError):
        quarantine.clear(隔离根, "batch-根本没有这个")


# --------------------------------------------------------------------------
# 统计
# --------------------------------------------------------------------------
def test_stats_只算被挪走的文件(环境):
    源, 隔离根 = 环境
    文件 = _造(源, "a.txt", "12345")
    quarantine.move(隔离根, [str(文件)])

    统计 = quarantine.stats(隔离根)
    assert 统计["files"] == 1, f"记账文件不该算进去：{统计}"
    assert 统计["bytes"] == 5, 统计
    assert 统计["batches"] == 1


def test_stats_空的时候是零(环境):
    源, 隔离根 = 环境
    统计 = quarantine.stats(隔离根)
    assert 统计["files"] == 0 and 统计["batches"] == 0
