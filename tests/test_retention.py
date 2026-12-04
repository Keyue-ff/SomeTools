"""保留期限：还在跑的永远留着，已退出的按用户说的期限算。

用户原话是「未退出一直保留，已退出可以根据用户的具体需求指定保留期限为
2 小时或 2 天等」——所以这两条规则是硬要求，不是偏好：

  还在跑的       期限管不到它，一直显示
  已退出的       只显示最近 N 内退出的
  退出时间读不出 读不准的东西不藏，照样显示

还有一条是这工具的教训：**少显示了几条必须写出来**。
静悄悄地筛掉一批僵尸、界面上只显示剩下的，用户会以为系统里就这么多。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import scanner  # noqa: E402


def 造条目(kind: str, exited: float = 0.0, pid: int = 0) -> dict:
    return {
        "pid": pid,
        "kind": kind,
        "exited": exited,
        "started": exited - 60 if exited else 0.0,
        "canEnd": kind != "zombie",
        "reason": "测试用",
    }


# ---------------------------------------------------------------- 纯函数
def test_期限为零就是全留():
    """0 = 全部保留，不筛。"""
    现在 = time.time()
    条目 = [造条目("zombie", 现在 - 999999), 造条目("orphan", 0.0)]
    留下, 统计 = scanner.apply_retention(条目, 0, now=现在)
    assert len(留下) == 2
    assert 统计["hidden"] == 0


def test_还在跑的一直留着():
    """用户明确要求：未退出的一直保留，期限管不到它。"""
    现在 = time.time()
    条目 = [造条目("orphan", 0.0), 造条目("orphan", 0.0)]
    留下, 统计 = scanner.apply_retention(条目, 3600, now=现在)
    assert len(留下) == 2, "残留进程不受期限影响"
    assert 统计["hidden"] == 0


def test_退出太久的僵尸被筛掉():
    现在 = time.time()
    条目 = [
        造条目("zombie", 现在 - 7200),      # 2 小时前退出的
        造条目("zombie", 现在 - 60),        # 刚退出的
    ]
    留下, 统计 = scanner.apply_retention(条目, 3600, now=现在)
    assert len(留下) == 1
    assert 留下[0]["exited"] == 现在 - 60
    assert 统计["hidden"] == 1, "藏了几条要报出来"


def test_两小时期限留两小时内的():
    现在 = time.time()
    条目 = [
        造条目("zombie", 现在 - 7199),      # 差 1 秒也留着
        造条目("zombie", 现在 - 7201),      # 多 1 秒就藏掉
    ]
    留下, 统计 = scanner.apply_retention(条目, 7200, now=现在)
    assert len(留下) == 1
    assert 统计["hidden"] == 1


def test_退出时间读不出来的照样留着():
    """读不准的东西不藏——宁可多显示，不能让人以为已经清干净了。"""
    现在 = time.time()
    条目 = [造条目("zombie", 0.0), 造条目("zombie", 0.0)]
    留下, 统计 = scanner.apply_retention(条目, 3600, now=现在)
    assert len(留下) == 2, "退出时间读不出来的必须留着"
    assert 统计["hidden"] == 0


def test_读不出退出时间的不会被连累():
    """一个读得出、一个读不出——只藏读得出的那个。"""
    现在 = time.time()
    条目 = [造条目("zombie", 0.0), 造条目("zombie", 现在 - 999999)]
    留下, 统计 = scanner.apply_retention(条目, 3600, now=现在)
    assert len(留下) == 1
    assert 留下[0]["exited"] == 0.0, "留下的是那个读不出退出时间的"
    assert 统计["hidden"] == 1, "只藏了那个读得出退出时间的"


def test_期限越长留得越多():
    现在 = time.time()
    条目 = [造条目("zombie", 现在 - 7200)]
    短, _ = scanner.apply_retention(条目, 3600, now=现在)
    长, _ = scanner.apply_retention(条目, 172800, now=现在)
    assert len(短) == 0
    assert len(长) == 1


def test_收拾期限值():
    assert scanner.normalize_retention(None) == scanner.DEFAULT_RETENTION
    assert scanner.normalize_retention("") == scanner.DEFAULT_RETENTION
    assert scanner.normalize_retention("瞎写的") == scanner.DEFAULT_RETENTION
    assert scanner.normalize_retention(7200) == 7200
    assert scanner.normalize_retention("7200") == 7200
    assert scanner.normalize_retention(-5) == 0, "负数没有意义，当成全部保留"


def test_期限配人话():
    assert scanner.retention_label(0) == "全部"
    assert scanner.retention_label(7200) == "2 小时"
    assert scanner.retention_label(172800) == "2 天"
    assert scanner.retention_label(999) == "999 秒"


# ---------------------------------------------------------------- 视图
def test_视图同时报出找到和显示():
    现在 = time.time()
    完整 = {
        "source": "测试",
        "total": 100,
        "duration": 0.1,
        "scannedAt": 现在,
        "counts": {"zombie": 5, "orphan": 2},
        "processes": [造条目("zombie", 现在 - 999999)] * 5
                     + [造条目("orphan", 0.0)] * 2,
    }
    视图 = scanner.view(完整, 3600, now=现在)
    assert 视图["found"]["total"] == 7, "找到 7 个"
    assert 视图["shown"] == 2, "只显示 2 个（2 个残留 + 读不出退出时间的那个僵尸）"
    assert 视图["hidden"] == 5
    assert 视图["counts"]["orphan"] == 2
    assert 视图["retention"] == 3600
    assert 视图["retentionLabel"] == "1 小时"


def test_视图带着选项清单():
    """下拉框的选项由服务端给，前端不再抄一份。"""
    视图 = scanner.view({"processes": [], "counts": {}}, 0)
    清单 = 视图["retentionOptions"]
    assert len(清单) >= 5
    assert {"value", "label"} == set(清单[0])
    assert any(o["value"] == 7200 and o["label"] == "2 小时" for o in 清单)
    assert any(o["value"] == 172800 for o in 清单), "默认的 2 天得在清单里"


def test_视图不改动原始结果():
    """完整结果要留着给用户改期限时重筛——不能被筛坏了。"""
    现在 = time.time()
    完整 = {
        "counts": {"zombie": 2, "orphan": 0},
        "processes": [造条目("zombie", 现在 - 999999)] * 2,
    }
    视图 = scanner.view(完整, 3600, now=现在)
    assert 视图["shown"] == 0
    assert len(完整["processes"]) == 2, "完整结果不能被改"
