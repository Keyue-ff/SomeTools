"""删除规则的判定——这是最要紧的一段：判错了就删错东西。

只测纯逻辑，不碰磁盘。路径用假路径 + 沙箱里的真文件混着来：
系统目录用真路径（那是规则表里写死的），普通文件用沙箱里现造的。
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.sweep import rules  # noqa: E402


# --------------------------------------------------------------------------
# 一定要锁住的
# --------------------------------------------------------------------------
@pytest.mark.parametrize("path,expect", [
    (r"C:\Windows\notepad.exe", "系统目录"),
    (r"C:\Program Files\app\app.exe", "程序安装目录"),
    (r"C:\Program Files (x86)\app\app.exe", "程序安装目录"),
    (r"C:\ProgramData\some\data", "系统公用数据"),
    (r"C:\$Recycle.Bin\S-1-5-21-123\$RXYZ.tmp", "回收站"),
])
def test_系统目录必须锁住(path, expect):
    结论 = rules.classify(path)
    assert 结论["locked"] is True, f"{path} 应该被锁住，却判定为可删"
    assert 结论["reason"], "锁住时必须说清原因"


@pytest.mark.parametrize("name", ["pagefile.sys", "hiberfil.sys", "NTUSER.DAT", "bootmgr"])
def test_核心系统文件必须锁住(name):
    结论 = rules.classify(os.path.join("C:\\", name))
    assert 结论["locked"] is True


def test_版本库内部必须锁住():
    结论 = rules.classify(r"C:\Projects\app\.git\objects\ab\cdef")
    assert 结论["locked"] is True
    assert "版本库" in 结论["reason"]


def test_磁盘根目录下的散文件不给删():
    """<盘符>\\xxx.txt 来路不明，不能因为在根目录就当成垃圾。

    盘符取模块里的 DRIVE——规则表是按本机的盘推导的，写死 C: 会在
    装在别的盘上的机器上测错。
    """
    结论 = rules.classify(rules.DRIVE + "随手丢.txt")
    assert 结论["locked"] is True, 结论


def test_网络路径不处理():
    结论 = rules.classify(r"\\server\share\file.txt")
    assert 结论["locked"] is True
    assert "网络路径" in 结论["reason"]


def test_相对路径不给删():
    结论 = rules.classify("relative/path.txt")
    assert 结论["locked"] is True
    assert "绝对路径" in 结论["reason"]


def test_越界的路径不给删(sandbox):
    """本次扫描的根之外的路径，哪怕在用户目录里也不能删。"""
    根 = sandbox
    assert 根.is_dir()
    结论 = rules.classify(str(根.parent / "别处.txt"), root=str(根))
    assert 结论["locked"] is True
    assert "范围" in 结论["reason"]


def test_工具箱自己的目录不给删(sandbox):
    """沙箱在工具箱目录里——工具必须把它也锁住。"""
    文件 = sandbox / "缓存.tmp"
    文件.write_text("x", encoding="utf-8")
    结论 = rules.classify(str(文件))
    assert 结论["locked"] is True, 结论
    assert "SomeTools" in 结论["reason"]


def test_根之内的普通文件可以删():
    """普通临时目录里的文件判为可删。

    这里只调用判定，不建也不删文件，所以用系统临时目录的路径即可
    （沙箱在工具箱目录里，工具会正确地把它锁住）。
    """
    路径 = os.path.join(tempfile.gettempdir(), "某缓存.tmp")
    结论 = rules.classify(路径)
    assert 结论["locked"] is False, 结论


# --------------------------------------------------------------------------
# 资料目录：可以删，但要标出来让人看见
# --------------------------------------------------------------------------
@pytest.mark.parametrize("folder", ["Documents", "Desktop", "Pictures", "Videos"])
def test_资料目录要标成有风险(folder):
    结论 = rules.classify(rf"C:\Users\某人\{folder}\随手拍的照片.jpg")
    assert 结论["risky"] is True


def test_普通临时目录不算有风险(sandbox):
    根 = sandbox
    文件 = 根 / "a.tmp"
    文件.write_text("x", encoding="utf-8")
    结论 = rules.classify(str(文件))
    assert 结论["risky"] is False


# --------------------------------------------------------------------------
# 遍历时该不该往下走
# --------------------------------------------------------------------------
def test_版本库目录不进去():
    assert rules.dir_locked(r"C:\Projects\app\.git") is not None


def test_普通目录要进去():
    assert rules.dir_locked(r"C:\Users\某人\AppData\Local\Temp") is None


def test_重解析点不进去(sandbox):
    """符号链接 / 联接点不深入——跟着进去可能绕出扫描范围。"""
    根 = sandbox
    目标 = 根 / "real"
    目标.mkdir()
    链接 = 根 / "link"
    try:
        os.symlink(目标, 链接, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("当前系统不允许建符号链接")
    assert rules.dir_locked(str(链接)) is not None


# --------------------------------------------------------------------------
# 显示
# --------------------------------------------------------------------------
@pytest.mark.parametrize("value,expect", [
    (0, "0 B"),
    (512, "512 B"),
    (1024, "1 KB"),
    (1024 * 1024, "1.0 MB"),
    (1024 ** 3, "1.0 GB"),
])
def test_大小显示(value, expect):
    assert rules.human_size(value) == expect
