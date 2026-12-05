"""真僵尸：进程已退出，但句柄没释放，PID 和进程对象还占着。

**这一类之前从来没被真实验证过**——最初的实现靠 `status == "terminated"` 判，
而 Windows 上进程一退出就从进程表里消失，那个分支永远不触发。
所以这里必须造一个真的出来验。
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import scanner  # noqa: E402

pytestmark = pytest.mark.skipif(not scanner.IS_WINDOWS, reason="Windows 专属")


@pytest.fixture
def 真僵尸():
    """起一个立刻退出的进程，但**不 wait()**——句柄还开着，它就成了僵尸。"""
    proc = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(7)"],
                            creationflags=0x08000000)
    time.sleep(1.5)
    try:
        yield proc
    finally:
        try:
            proc.wait(timeout=5)
        except Exception:
            pass


def test_僵尸不在进程表里(真僵尸):
    """这是最初的实现栽的地方：它压根看不见已退出的进程。"""
    行, _ = scanner.collect()
    assert not any(r["pid"] == 真僵尸.pid for r in 行), "它已经退出了，不该在进程表里"


def test_僵尸能被遍历pid空间找出来(真僵尸):
    行, _ = scanner.collect()
    幽灵 = scanner.ghosts_of(行)
    命中 = next((g for g in 幽灵 if g["pid"] == 真僵尸.pid), None)
    assert 命中 is not None, "遍历 PID 空间应该能找到它"
    assert 命中["kind"] == "zombie"
    assert 命中["exitCode"] == 7, f"退出码应该是 7，实际 {命中['exitCode']}"
    assert 命中["started"] > 0
    assert 命中["exited"] > 0
    assert 命中["exited"] >= 命中["started"]


def test_僵尸结束不了(真僵尸):
    """已经死了，TerminateProcess 直接失败——所以 canEnd 必须是 False。"""
    行, _ = scanner.collect()
    幽灵 = next(g for g in scanner.ghosts_of(行) if g["pid"] == 真僵尸.pid)
    assert 幽灵["canEnd"] is False


def test_整轮扫描把僵尸算进去(真僵尸):
    结果 = scanner.scan()
    命中 = next((p for p in 结果["processes"] if p["pid"] == 真僵尸.pid), None)
    assert 命中 is not None, "整轮扫描应该带上它"
    assert 命中["kind"] == "zombie"
    assert 结果["counts"]["zombie"] >= 1


def test_僵尸不会把活着的进程算进去():
    行, _ = scanner.collect()
    活着 = {r["pid"] for r in 行}
    for g in scanner.ghosts_of(行):
        assert g["pid"] not in 活着, f"pid={g['pid']} 明明在进程表里，不该算僵尸"


def test_遍历pid空间够快():
    行, _ = scanner.collect()
    开始 = time.perf_counter()
    scanner.ghosts_of(行)
    用时 = (time.perf_counter() - 开始) * 1000
    assert 用时 < 1500, f"遍历 PID 空间用了 {用时:.0f} 毫秒，太慢了"
