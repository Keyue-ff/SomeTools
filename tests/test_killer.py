"""结束进程：身份核对是这一层的全部重点。

**PID 会被复用**——从扫描到用户点「结束」之间，原进程可能已经退出、
PID 被别的进程继承了，这时候按 PID 去杀会杀掉无辜的那个。

所以这里测的是：核对不上就**跳过那一个**，核对得上才动手。
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import killer, scanner  # noqa: E402


def 起一个睡着的进程(秒: int = 300):
    """起一个会一直睡着的 python 进程。"""
    return subprocess.Popen(
        [sys.executable, "-c", f"import time; time.sleep({秒})"],
        creationflags=0x08000000 if sys.platform.startswith("win") else 0,
    )


def 等它没了(pid: int, 超时: float = 5.0) -> bool:
    截止 = time.time() + 超时
    while time.time() < 截止:
        if not killer._alive(pid):
            return True
        time.sleep(0.1)
    return False


@pytest.fixture
def 睡着的进程():
    proc = 起一个睡着的进程()
    yield proc
    try:
        proc.kill()
        proc.wait(timeout=5)
    except Exception:
        pass


# ---------------------------------------------------------------- 基本
def test_结束一个真进程(睡着的进程):
    pid = 睡着的进程.pid
    开始 = killer._started_of(pid)
    assert 开始 > 0, "读不到创建时间，后面的核对就没意义了"

    结果 = killer.end_one(pid, 开始)
    assert 结果["ok"] is True, 结果
    assert 等它没了(pid), "进程还在"


def test_创建时间对不上就跳过_绝不误杀(睡着的进程):
    pid = 睡着的进程.pid
    开始 = killer._started_of(pid)

    # 装作这个 PID 已经被别的进程占用了
    结果 = killer.end_one(pid, 开始 + 500)
    assert 结果["ok"] is False
    assert "复用" in 结果["message"] or "跳过" in 结果["message"]
    assert killer._alive(pid), "进程不该被动 —— 身份没核对上"


def test_读不到创建时间就跳过(睡着的进程):
    结果 = killer.end_one(睡着的进程.pid, 0.0)
    assert 结果["ok"] is False
    assert killer._alive(睡着的进程.pid)


def test_进程已经不在了(睡着的进程):
    pid = 睡着的进程.pid
    开始 = killer._started_of(pid)
    睡着的进程.kill()
    睡着的进程.wait(timeout=5)

    结果 = killer.end_one(pid, 开始)
    assert 结果["ok"] is False
    assert "不在" in 结果["message"]


def test_系统关键进程不许结束():
    for pid in (0, 4):
        结果 = killer.end_one(pid, 12345.0)
        assert 结果["ok"] is False
        assert "关键" in 结果["message"] or "不在" in 结果["message"]


def test_不存在的进程():
    结果 = killer.end_one(999999, 0.0)
    assert 结果["ok"] is False


# ---------------------------------------------------------------- 孤儿
@pytest.mark.skipif(not scanner.IS_WINDOWS, reason="Windows 专属")
def test_真孤儿能被扫出来并结束():
    """造一个真孤儿：启动器拉起子进程后自己立刻退出。"""
    启动器 = subprocess.Popen(
        [sys.executable, "-c",
         "import subprocess,sys,os;"
         "subprocess.Popen([sys.executable,'-c','import time;time.sleep(300)']);"
         "os._exit(0)"],
        creationflags=0x08000000,
    )
    启动器.wait(timeout=10)
    启动器pid = 启动器.pid
    time.sleep(1.2)          # 让子进程确实被记成孤儿

    结果 = scanner.scan()
    孤儿 = [p for p in 结果["processes"] if p["ppid"] == 启动器pid]
    try:
        assert 孤儿, "没扫到这个孤儿进程"
        目标 = 孤儿[0]
        assert 目标["kind"] == "orphan"

        开始 = 目标["started"]
        assert 开始 > 0
        结束 = killer.end_one(目标["pid"], 开始)
        assert 结束["ok"] is True, 结束
        assert 等它没了(目标["pid"])
    finally:
        for p in 孤儿:
            try:
                killer.end_one(p["pid"], p["started"])
            except Exception:
                pass
