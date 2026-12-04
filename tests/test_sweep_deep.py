"""深度复核的判定——判错了就删错东西，和基础判定一样要紧。

只测纯逻辑与元数据读取，不删任何文件。
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.sweep import cleaner, deep, rules  # noqa: E402


def _条目(path: str) -> dict:
    """造一条扫描结果那样的条目。"""
    info = os.stat(path, follow_symlinks=False)
    return {
        "path": path,
        "size": info.st_size,
        "mtime": info.st_mtime,
        "signature": rules.file_signature(info),
        "category": "test",
        "risky": False,
    }


def _旧文件(路径: Path, 天数: int = 30) -> Path:
    """造一个「天前就在、之后没动过」的文件。"""
    路径.write_text("x" * 32, encoding="utf-8")
    当时 = time.time() - 天数 * 86400
    os.utime(路径, (当时, 当时))
    return 路径


# --------------------------------------------------------------------------
# 三档
# --------------------------------------------------------------------------
def test_旧的普通文件可以放心删(sandbox):
    文件 = _旧文件(sandbox / "cache.tmp")
    结论 = deep.review(str(文件), _条目(str(文件)))
    assert 结论["tier"] == deep.TIER_SAFE, 结论
    assert 结论["reason"], "每条都得说清凭什么这么判"


def test_最近改过的算有风险(sandbox):
    文件 = sandbox / "刚写.tmp"
    文件.write_text("x", encoding="utf-8")
    结论 = deep.review(str(文件), _条目(str(文件)))
    assert 结论["tier"] == deep.TIER_RISKY, 结论
    assert "最近才改过" in 结论["reason"]


def test_用户内容目录里的算有风险(sandbox):
    目录 = sandbox / "Documents"
    目录.mkdir()
    文件 = _旧文件(目录 / "工作稿.docx")
    结论 = deep.review(str(文件), _条目(str(文件)))
    assert 结论["tier"] == deep.TIER_RISKY, 结论
    assert "用户内容目录" in 结论["reason"]


def test_中文名的资料目录也算有风险(sandbox):
    """中文系统上这几个目录是本地化的，名字一样要认。"""
    目录 = sandbox / "文档"
    目录.mkdir()
    文件 = _旧文件(目录 / "工作稿.docx")
    结论 = deep.review(str(文件), _条目(str(文件)))
    assert 结论["tier"] == deep.TIER_RISKY, 结论
    assert "用户内容目录" in 结论["reason"]


def test_扫描之后变过的判为不该删(sandbox):
    """大小或时间变了就不能按老记录删。"""
    文件 = _旧文件(sandbox / "变了.tmp")
    条目 = _条目(str(文件))
    文件.write_text("y" * 99, encoding="utf-8")
    结论 = deep.review(str(文件), 条目)
    assert 结论["tier"] == deep.TIER_KEEP, 结论
    assert "改动过" in 结论["reason"]


def test_正被占用的判为不该删(sandbox):
    文件 = _旧文件(sandbox / "占着.tmp")
    句柄 = deep.open_exclusive(str(文件))
    try:
        assert 句柄, "独占打开应该成功"
        结论 = deep.review(str(文件), _条目(str(文件)))
    finally:
        deep.close_handle(句柄)
    assert 结论["tier"] == deep.TIER_KEEP, 结论
    assert "占用" in 结论["reason"]


def test_程序文件判为不该删(sandbox, monkeypatch):
    monkeypatch.setattr(deep, "program_info", lambda _p: {"company": "某某软件公司"})
    文件 = _旧文件(sandbox / "setup.exe")
    结论 = deep.review(str(文件), _条目(str(文件)))
    assert 结论["tier"] == deep.TIER_KEEP, 结论
    assert "程序文件" in 结论["reason"]


def test_文件不在了判为不该删(sandbox):
    文件 = _旧文件(sandbox / "没了.tmp")
    条目 = _条目(str(文件))
    文件.unlink()
    结论 = deep.review(str(文件), 条目)
    assert 结论["tier"] == deep.TIER_KEEP, 结论
    assert "不在了" in 结论["reason"]


def test_资料目录标记也算有风险(sandbox):
    """基础判定标过的资料目录，深度复核不能把它当成可以放心删。"""
    文件 = _旧文件(sandbox / "配置.dat")
    条目 = _条目(str(文件))
    条目["risky"] = True
    结论 = deep.review(str(文件), 条目)
    assert 结论["tier"] == deep.TIER_RISKY, 结论
    assert "资料目录" in 结论["reason"]


def test_每一档都要有依据(sandbox):
    普通 = _旧文件(sandbox / "a.tmp")
    结论们 = [
        deep.review(str(普通), _条目(str(普通))),
        deep.review(str(普通), {**_条目(str(普通)), "risky": True}),
    ]
    for 结论 in 结论们:
        assert 结论["tier"] in (deep.TIER_SAFE, deep.TIER_RISKY, deep.TIER_KEEP)
        assert 结论["reason"].strip(), "没给依据就等于没说"


# --------------------------------------------------------------------------
# 清理接口的底线
# --------------------------------------------------------------------------
def test_不该删的清理接口会拒绝(sandbox, monkeypatch):
    """界面上勾不上，接口层同样要挡住。"""
    删了 = []
    monkeypatch.setattr(cleaner, "to_recycle_bin", lambda p: (删了.append(p), (True, ""))[1])
    文件 = _旧文件(sandbox / "别删.tmp")
    条目 = _条目(str(文件))
    条目["tier"] = deep.TIER_KEEP
    条目["reason"] = "是程序文件"
    结果 = cleaner.clean([str(文件)], {str(文件): 条目})
    assert 结果["summary"]["deleted"] == 0
    assert "不该删" in 结果["results"][0]["error"]
    assert not 删了, "不该删的文件不能真的动"


def test_可以放心删的照常清理(sandbox, monkeypatch):
    删了 = []
    monkeypatch.setattr(cleaner, "to_recycle_bin", lambda p: (删了.append(p), (True, ""))[1])
    monkeypatch.setattr(rules, "classify", lambda *_a, **_k: {"locked": False, "risky": False})
    文件 = _旧文件(sandbox / "能删.tmp")
    条目 = _条目(str(文件))
    条目["tier"] = deep.TIER_SAFE
    结果 = cleaner.clean([str(文件)], {str(文件): 条目})
    assert 结果["summary"]["deleted"] == 1, 结果
    assert 删了 == [str(文件)]


# --------------------------------------------------------------------------
# 任务本身
# --------------------------------------------------------------------------
def test_复核任务会把结论写回扫描结果(monkeypatch, sandbox):
    from core.sweep import scanner

    monkeypatch.setattr(rules, "classify", lambda *_a, **_k: {"locked": False, "risky": False})
    monkeypatch.setattr(rules, "dir_locked", lambda _p: None)
    monkeypatch.setattr(scanner, "set_background_priority", lambda _b: None)
    monkeypatch.setattr(deep, "set_background_priority", lambda _b: None)

    旧 = _旧文件(sandbox / "旧.tmp")
    新 = sandbox / "新.tmp"
    新.write_text("x", encoding="utf-8")

    扫描 = scanner.ScanJob()
    扫描.start("full", str(sandbox), {"minSize": 0})
    扫描.thread.join(timeout=10)
    assert 扫描.state == "done", 扫描.error
    assert len(扫描.cleanable) == 2

    复核 = deep.DeepScanJob()
    复核.start(list(扫描.items), 扫描.scan_id, on_done=lambda r: 扫描.apply_deep(r, 扫描.scan_id))
    复核.thread.join(timeout=20)
    assert 复核.state == "done", 复核.error
    assert 复核.counts["safe"] + 复核.counts["risky"] + 复核.counts["keep"] == 2

    档位 = {item["path"]: item.get("tier") for item in 扫描.items}
    assert 档位[str(旧)] == deep.TIER_SAFE, 档位
    assert 档位[str(新)] == deep.TIER_RISKY, 档位
    # 结论也写进了 cleanable——清理接口读的就是它
    assert 扫描.cleanable[str(旧)]["tier"] == deep.TIER_SAFE


def test_复核任务可以取消(monkeypatch, sandbox):
    monkeypatch.setattr(deep, "set_background_priority", lambda _b: None)
    文件 = _旧文件(sandbox / "a.tmp")
    复核 = deep.DeepScanJob()
    复核.start([_条目(str(文件))] * 50, "scan-1")
    复核.stop()
    复核.thread.join(timeout=10)
    assert 复核.state in ("cancelled", "done")


def test_复核完之前不出结论(sandbox):
    """没复核过的条目不能带档位——界面要能分清「没复核」和「复核过」。"""
    复核 = deep.DeepScanJob()
    assert 复核.snapshot()["state"] == "idle"
    assert 复核.snapshot()["counts"] == {"safe": 0, "risky": 0, "keep": 0}


# --------------------------------------------------------------------------
# 服务层
# --------------------------------------------------------------------------
def test_服务层_复核要对得上_scanId():
    """scanId 对不上就拒绝复核——复核的是哪一批文件必须说清楚。"""
    from types import SimpleNamespace
    from unittest.mock import Mock

    from core.server import Handler
    from core.sweep import scanner

    当前 = scanner.ScanJob()
    当前.scan_id = "scan-1"
    当前.state = "done"
    当前.items = [{"path": "x", "size": 1, "mtime": 0, "signature": (),
                   "category": "c", "risky": False}]
    处理器 = SimpleNamespace(app=SimpleNamespace(sweep=当前, deep=Mock()),
                             _fail=Mock(), _ok=Mock())
    Handler._do_deep(处理器, {"scanId": "瞎写的"})
    处理器._fail.assert_called_once()
    处理器.app.deep.start.assert_not_called()


def test_服务层_扫描还没完不能复核():
    from types import SimpleNamespace
    from unittest.mock import Mock

    from core.server import Handler
    from core.sweep import scanner

    当前 = scanner.ScanJob()
    当前.scan_id = "scan-1"
    当前.state = "running"
    当前.items = [{"path": "x", "size": 1, "mtime": 0, "signature": (),
                   "category": "c", "risky": False}]
    处理器 = SimpleNamespace(app=SimpleNamespace(sweep=当前, deep=Mock()),
                             _fail=Mock(), _ok=Mock())
    Handler._do_deep(处理器, {"scanId": "scan-1"})
    处理器._fail.assert_called_once()
    处理器.app.deep.start.assert_not_called()


# --------------------------------------------------------------------------
# 速度
# --------------------------------------------------------------------------
def test_一千个文件的复核耗时(sandbox):
    """深度复核要能扛住大列表——一千个文件应该在几秒内跑完。"""
    条目们 = []
    for 序号 in range(1000):
        文件 = sandbox / f"f{序号}.tmp"
        文件.write_bytes(b"0" * 16)
        条目们.append(_条目(str(文件)))

    开始 = time.perf_counter()
    for 条目 in 条目们:
        deep.review(条目["path"], 条目)
    耗时 = (time.perf_counter() - 开始) * 1000

    print(f"\n深度复核 1000 个文件：{耗时:.0f} 毫秒")
    assert 耗时 < 10000, f"太慢了：{耗时:.0f} 毫秒"
