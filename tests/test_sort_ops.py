"""归档的执行：预览、移动、撤销。

**这些测试会真的挪文件**——所以沙箱一律在 `test/` 下面，
用完自动清掉，真实的下载夹一秒都不碰。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.sort import config, ops  # noqa: E402


@pytest.fixture
def 环境(monkeypatch, sandbox):
    """一个下载夹 + 指向沙箱的配置。"""
    下载夹 = sandbox / "下载"
    下载夹.mkdir()
    配置文件 = sandbox / "sorter.json"
    monkeypatch.setattr(config, "CONFIG_PATH", 配置文件)

    规则 = config.defaults()["rules"]
    设置 = {
        "version": 1,
        "watch": str(下载夹).replace("\\", "/"),
        "minAgeMinutes": 0,
        "default": "其它",
        "rules": 规则,
    }
    return 下载夹, 设置


def _造文件(夹: Path, 名字: str, 内容: str = "x") -> Path:
    路径 = 夹 / 名字
    路径.write_text(内容, encoding="utf-8")
    # minAgeMinutes = 0，但保险起见把修改时间往前推一点
    旧 = time.time() - 3600
    import os

    os.utime(路径, (旧, 旧))
    return 路径


# --------------------------------------------------------------------------
# 预览
# --------------------------------------------------------------------------
def test_plan_只看不碰(环境):
    下载夹, 设置 = 环境
    文件 = _造文件(下载夹, "安装包.exe")

    计划 = ops.plan(设置)
    assert 计划, "应该能看出有东西可归档"
    assert any(文件.name in str(item) for item in 计划.get("items", 计划))
    assert 文件.exists(), "预览阶段不许动文件"


def test_plan_空的目录没有计划(环境):
    下载夹, 设置 = 环境
    assert not ops.plan(设置)["items"]


def test_plan_半成品标成还在写(环境):
    """半成品会被列出来，但状态不是 ready——只有 ready 的才会被挪走。"""
    下载夹, 设置 = 环境
    _造文件(下载夹, "还在下.crdownload")
    条目 = ops.plan(设置)["items"]
    assert 条目, "半成品也要列出来，让人知道有个东西没下完"
    assert 条目[0]["status"] == "writing"
    assert 条目[0]["status"] != "ready"


# --------------------------------------------------------------------------
# 移动
# --------------------------------------------------------------------------
def test_apply_把文件挪到目标目录(环境):
    下载夹, 设置 = 环境
    文件 = _造文件(下载夹, "安装包.exe")

    结果 = ops.apply([str(文件)], 设置)
    assert 结果["summary"]["moved"] == 1, 结果
    assert not 文件.exists(), "原位置不该留着"
    找到 = list(下载夹.rglob("安装包.exe"))
    assert 找到, "文件应该到了目标目录"
    assert "软件" in str(找到[0]) or "安装包" in str(找到[0])


def test_apply_同名不覆盖(环境):
    下载夹, 设置 = 环境
    第一个 = _造文件(下载夹, "a.exe", "原")
    ops.apply([str(第一个)], 设置)

    # 再造一个同名的
    第二个 = _造文件(下载夹, "a.exe", "新")
    ops.apply([str(第二个)], 设置)

    内容 = sorted(p.read_text(encoding="utf-8") for p in 下载夹.rglob("a*.exe"))
    assert 内容 == ["原", "新"], f"两个都要在，且互不覆盖：{内容}"


def test_apply_没勾选就不动(环境):
    下载夹, 设置 = 环境
    文件 = _造文件(下载夹, "x.exe")
    结果 = ops.apply([], 设置)
    assert 结果["summary"]["moved"] == 0
    assert 文件.exists()


# --------------------------------------------------------------------------
# 撤销
# --------------------------------------------------------------------------
def test_undo_把文件放回原处(环境):
    下载夹, 设置 = 环境
    文件 = _造文件(下载夹, "报告.pdf", "内容")

    结果 = ops.apply([str(文件)], 设置)
    assert not 文件.exists()

    运行号 = 结果["run"]["id"]
    ops.undo(运行号)
    assert 文件.exists(), "撤销后文件应该回到下载夹"
    assert 文件.read_text(encoding="utf-8") == "内容"


def test_undo_原位置被占了就不覆盖(环境):
    下载夹, 设置 = 环境
    文件 = _造文件(下载夹, "报告.pdf", "原")
    结果 = ops.apply([str(文件)], 设置)
    运行号 = 结果["run"]["id"]

    # 原位置又出现了一个同名文件
    文件.write_text("后来的人", encoding="utf-8")

    ops.undo(运行号)
    assert 文件.read_text(encoding="utf-8") == "后来的人", "原位置有东西就不能覆盖"


def test_undo_不认识的批次要报错(环境):
    下载夹, 设置 = 环境
    with pytest.raises(RuntimeError):
        ops.undo("run-根本没有这个")


@pytest.mark.parametrize("旧版记录", [False, True])
def test_部分撤销后保留明细并允许续做(环境, 旧版记录):
    下载夹, 设置 = 环境
    待恢复 = _造文件(下载夹, "a.txt", "原 A")
    可恢复 = _造文件(下载夹, "b.txt", "原 B")
    批次 = ops.apply([str(待恢复), str(可恢复)], 设置)["run"]
    待恢复.write_text("重名文件", encoding="utf-8")
    if 旧版记录:
        数据 = config.load()
        数据["runs"][0]["undone"] = True
        已还原路径 = next(条目["to"] for 条目 in 批次["entries"] if 条目["from"] == str(可恢复))
        Path(已还原路径).rename(可恢复)
        config.save(数据)
    else:
        首次 = ops.undo(批次["id"])
        assert 首次["restored"] == 1 and 首次["remaining"] == 1
        明细 = {Path(条目["original"]).name: 条目 for 条目 in 首次["results"]}
        assert 明细["b.txt"]["state"] == "restored"
        assert 明细["a.txt"]["state"] == "pending" and "占用" in 明细["a.txt"]["error"]

    进度 = ops.history()[0]
    assert 进度["restoredCount"] == 1 and not 进度["undone"]
    待恢复.unlink()
    重试 = ops.undo(批次["id"])
    assert 重试["restored"] == 重试["alreadyRestored"] == 1
    assert 重试["remaining"] == 0 and ops.history()[0]["undone"]
    assert 待恢复.read_text(encoding="utf-8") == "原 A"
    assert 可恢复.read_text(encoding="utf-8") == "原 B"


def test_保存结果失败后能核对已恢复文件(环境, monkeypatch):
    下载夹, 设置 = 环境
    原文件 = _造文件(下载夹, "a.txt", "原文件")
    批次 = ops.apply([str(原文件)], 设置)["run"]
    保存 = config.save
    写入次数 = 0

    def 保存失败一次(数据):
        nonlocal 写入次数
        写入次数 += 1
        if 写入次数 == 2:
            raise PermissionError("测试使用的写入错误")
        保存(数据)

    monkeypatch.setattr(config, "save", 保存失败一次)
    结果 = ops.undo(批次["id"])
    assert 结果["restored"] == 1 and 结果.get("warning")
    assert 原文件.read_text(encoding="utf-8") == "原文件"
    assert ops.history()[0]["undone"] and ops.history()[0]["restoredCount"] == 1


def test_旧记录不能还原被新批次复用的归档路径(环境):
    下载夹, 设置 = 环境
    一次恢复 = _造文件(下载夹, "a.exe", "第一次")
    等待恢复 = _造文件(下载夹, "b.exe", "另一份")
    旧批次 = ops.apply([str(一次恢复), str(等待恢复)], 设置)["run"]
    旧路径 = Path(旧批次["entries"][0]["to"])
    旧路径.rename(一次恢复)
    数据 = config.load()
    数据["runs"][0]["undone"] = True
    for 条目 in 数据["runs"][0]["entries"]:
        条目.pop("identity")
    config.save(数据)

    一次恢复.write_text("第二次", encoding="utf-8")
    新批次 = ops.apply([str(一次恢复)], 设置)["run"]
    assert Path(新批次["entries"][0]["to"]) == 旧路径
    结果 = ops.undo(旧批次["id"])
    assert 结果["restored"] == 1 and 结果["remaining"] == 1
    assert any("较新的批次" in row.get("error", "") for row in 结果["results"])
    assert 旧路径.read_text(encoding="utf-8") == "第二次"
    assert not 一次恢复.exists()
