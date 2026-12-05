"""结束进程：身份核对 + 「结束占用 → 文件能删了」的往返。

结束只有一条路：`_syskit.end_one(pid, started)`（server.py 也是这么调的），
它动手前会核对创建时间。核对不上就**跳过那一个**，不影响其余的。
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import locker  # noqa: E402
from core._syskit import alive, end_one, started_of  # noqa: E402

pytestmark = pytest.mark.skipif(not locker.IS_WINDOWS, reason="Restart Manager 只在 Windows 上有")


def 占住(路径: Path, 秒: int = 300) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c",
         f"import sys, time; f = open(sys.argv[1], 'rb'); time.sleep({秒})", str(路径)],
        creationflags=0x08000000,
    )


def 等到锁住(路径: Path, 超时: float = 10.0) -> None:
    截止 = time.time() + 超时
    while time.time() < 截止:
        try:
            os.remove(路径)
        except OSError:
            return
        路径.write_bytes(b"x" * 1024)
        time.sleep(0.2)
    raise AssertionError("等不到文件被锁住")


def 等它没了(pid: int, 超时: float = 5.0) -> bool:
    截止 = time.time() + 超时
    while time.time() < 截止:
        if not alive(pid):
            return True
        time.sleep(0.1)
    return False


def 收尾(进程: subprocess.Popen) -> None:
    try:
        进程.kill()
        进程.wait(timeout=5)
    except Exception:
        pass


@pytest.fixture
def 占着的文件(sandbox):
    目标 = sandbox / "locked.bin"
    目标.write_bytes(b"x" * 1024)
    进程 = 占住(目标)
    try:
        等到锁住(目标)
        yield 目标, 进程
    finally:
        收尾(进程)


# ---------------------------------------------------------------- 往返
def test_结束占用后文件能删了(占着的文件):
    """真往返：文件被锁 → 查到占用 → 结束它 → 文件删得掉。"""
    目标, 进程 = 占着的文件
    with pytest.raises(OSError):
        os.remove(目标)                       # 结束前：删不掉

    结果 = locker.query(str(目标))
    占用 = 结果["holders"][0]
    assert 占用["pid"] == 进程.pid

    结局 = end_one(占用["pid"], 占用["started"], graceful=False)
    assert 结局["ok"] is True, 结局
    assert 等它没了(进程.pid), "进程还在"
    os.remove(目标)                           # 结束后：删得掉
    assert not 目标.exists()


def test_创建时间对不上就跳过_绝不误杀(占着的文件):
    """PID 被复用的场景：装作这个 PID 已经换人了。"""
    目标, 进程 = 占着的文件
    开始 = started_of(进程.pid)
    assert 开始 > 0

    结局 = end_one(进程.pid, 开始 + 500)
    assert 结局["ok"] is False
    assert "复用" in 结局["message"] or "跳过" in 结局["message"]
    assert alive(进程.pid), "身份没核对上，不该动它"
    with pytest.raises(OSError):
        os.remove(目标)                       # 文件还锁着


def test_读不到创建时间就跳过(占着的文件):
    目标, 进程 = 占着的文件
    结局 = end_one(进程.pid, 0.0)
    assert 结局["ok"] is False
    assert alive(进程.pid)
    with pytest.raises(OSError):
        os.remove(目标)


def test_进程已经不在了(占着的文件):
    目标, 进程 = 占着的文件
    开始 = started_of(进程.pid)
    收尾(进程)

    结局 = end_one(进程.pid, 开始)
    assert 结局["ok"] is False
    assert "不在" in 结局["message"]
    os.remove(目标)                           # 它退了，文件自然能删


def test_系统关键进程不许结束():
    for pid in (0, 4):
        结局 = end_one(pid, 12345.0)
        assert 结局["ok"] is False
        assert "关键" in 结局["message"] or "不在" in 结局["message"]


def test_不存在的进程():
    assert end_one(999999, 0.0)["ok"] is False
