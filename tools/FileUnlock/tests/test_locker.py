"""Restart Manager 封装：路径校验、真实占用、合并、限量、句柄。

**真的造占用再验**：起一个进程把文件打开不关（`open(path,'rb')` 拿着不 close），
用「文件删不掉」当被占用的证据，再跑 `locker.query` 看抓到的 pid 对不对。
不用手写假数据当端到端。
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import locker  # noqa: E402

pytestmark = pytest.mark.skipif(not locker.IS_WINDOWS, reason="Restart Manager 只在 Windows 上有")


# ---------------------------------------------------------------- 造占用
def 占住(路径: Path, 秒: int = 300) -> subprocess.Popen:
    """起一个进程把文件打开不关。"""
    return subprocess.Popen(
        [sys.executable, "-c",
         f"import sys, time; f = open(sys.argv[1], 'rb'); time.sleep({秒})", str(路径)],
        creationflags=0x08000000,
    )


def 等到锁住(路径: Path, 超时: float = 10.0) -> None:
    """等到文件真的删不掉 —— 这是「被占着」最直接的证据。"""
    截止 = time.time() + 超时
    while time.time() < 截止:
        try:
            os.remove(路径)
        except OSError:
            return
        路径.write_bytes(b"x" * 1024)      # 还没锁住：补回来再等
        time.sleep(0.2)
    raise AssertionError("等不到文件被锁住")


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


def _句柄数() -> int:
    kernel32 = ctypes.windll.kernel32
    kernel32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetProcessHandleCount.restype = wintypes.BOOL
    count = wintypes.DWORD(0)
    kernel32.GetProcessHandleCount(ctypes.c_void_p(-1), ctypes.byref(count))
    return int(count.value)


# ---------------------------------------------------------------- 结构体
def test_结构体大小和C头文件一致():
    """量过的数：`FILETIME` 对齐是 4 不是 8，所以这两个结构体没有额外填充。"""
    assert ctypes.sizeof(locker.RM_UNIQUE_PROCESS) == 12
    assert ctypes.sizeof(locker.RM_PROCESS_INFO) == 668
    assert ctypes.alignment(locker.RM_PROCESS_INFO) == 4


# ---------------------------------------------------------------- 路径校验
def test_空路径():
    with pytest.raises(locker.PathRejected) as 错:
        locker.check_path("   ")
    assert "路径" in str(错.value)


def test_路径不存在(sandbox):
    with pytest.raises(locker.PathRejected) as 错:
        locker.check_path(str(sandbox / "没有这个文件.bin"))
    assert "不存在" in str(错.value)


def test_网络路径():
    for 路径 in ("\\\\server\\share\\a.txt", "//server/share/a.txt", "\\\\?\\UNC\\server\\share\\a.txt"):
        with pytest.raises(locker.PathRejected) as 错:
            locker.check_path(路径)
        assert "网络路径" in str(错.value)


def test_路径太长():
    """实测 259 字符能注册、260 字符起 `RmRegisterResources` 返回 29。"""
    超长 = "C:\\" + "n" * 300
    assert len(超长) > locker.MAX_PATH_CHARS
    with pytest.raises(locker.PathRejected) as 错:
        locker.check_path(超长)
    assert "太长" in str(错.value)

    # 边界：259 字符不该被长度拦下（它会因为「不存在」被拦）
    刚好 = "C:\\" + "n" * (locker.MAX_PATH_CHARS - 3)
    assert len(刚好) == locker.MAX_PATH_CHARS
    with pytest.raises(locker.PathRejected) as 错:
        locker.check_path(刚好)
    assert "不存在" in str(错.value)


def test_带引号和长路径前缀的路径能用(sandbox):
    目标 = sandbox / "plain.bin"
    目标.write_bytes(b"x")
    assert locker.check_path(f'"{目标}"') == str(目标)
    assert locker.check_path("\\\\?\\" + str(目标)) == str(目标)


# ---------------------------------------------------------------- 真实占用
def test_单个文件被抓到(占着的文件):
    目标, 进程 = 占着的文件
    结果 = locker.query(str(目标))

    assert 结果["isDir"] is False
    assert 结果["filesScanned"] == 1
    assert 结果["error"] == ""
    assert len(结果["holders"]) == 1, 结果

    占用 = 结果["holders"][0]
    assert 占用["pid"] == 进程.pid
    assert "python" in 占用["name"].lower()
    assert 占用["alive"] is True
    assert 占用["started"] > 0
    assert 占用["canEnd"] is True
    assert 占用["endBlocked"] == ""
    assert 结果["counts"] == {"holders": 1, "canEnd": 1}


def test_目录递归抓到子目录里的占用(sandbox):
    """RM 自己不扫目录（注册目录返回 0 行），递归是这里自己走的。"""
    深 = sandbox / "a" / "b" / "c"
    深.mkdir(parents=True)
    目标 = 深 / "deep.bin"
    目标.write_bytes(b"x" * 1024)
    (sandbox / "顶层.txt").write_text("占位", encoding="utf-8")

    进程 = 占住(目标)
    try:
        等到锁住(目标)
        结果 = locker.query(str(sandbox))
        assert 结果["isDir"] is True
        assert 结果["filesScanned"] == 2
        assert [item["pid"] for item in 结果["holders"]] == [进程.pid]
    finally:
        收尾(进程)


def test_没人占就是空(sandbox):
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    结果 = locker.query(str(目标))
    assert 结果["holders"] == []
    assert 结果["counts"] == {"holders": 0, "canEnd": 0}
    assert 结果["error"] == ""
    assert 结果["notes"] == []


def test_读不到创建时间的不给勾选(占着的文件):
    _目标, 进程 = 占着的文件
    item = {"pid": 进程.pid, "started": 0.0, "appName": "", "type": 5, "restartable": False}
    locker._enrich([item])
    assert item["canEnd"] is False
    assert "创建时间" in item["endBlocked"]


# ---------------------------------------------------------------- 归一
def test_同一个pid的多行会合并():
    """实测 lsass 会被报 3 行、3 个服务名，所以必须按 pid 合并。"""
    行 = [
        {"pid": 2016, "started": 1.0, "appName": "CNG Key Isolation",
         "serviceName": "KeyIso", "type": 1000, "restartable": False},
        {"pid": 2016, "started": 1.0, "appName": "Security Accounts Manager",
         "serviceName": "SamSrv", "type": 1000, "restartable": False},
        {"pid": 2016, "started": 1.0, "appName": "", "serviceName": "", "type": 1000,
         "restartable": False},
        {"pid": 4321, "started": 2.0, "appName": "记事本", "serviceName": "", "type": 1,
         "restartable": True},
    ]
    合并 = locker.merge_rows(行)
    assert [item["pid"] for item in 合并] == [2016, 4321]
    assert 合并[0]["serviceName"] == "KeyIso / SamSrv"
    assert 合并[0]["appName"] == "CNG Key Isolation"      # 空串不覆盖已有的
    assert 合并[1]["serviceName"] == ""


def test_合并时保留创建时间():
    行 = [
        {"pid": 7, "started": 0.0, "appName": "", "serviceName": "", "type": 0, "restartable": False},
        {"pid": 7, "started": 123.5, "appName": "", "serviceName": "", "type": 0, "restartable": False},
    ]
    assert locker.merge_rows(行)[0]["started"] == 123.5


# ---------------------------------------------------------------- 限量与句柄
def test_目录文件太多会限量并明说(sandbox):
    """上限到了就停，而且**明说**只查了前面一部分。

    上限默认很大（`locker.MAX_FILES`），这里显式给一个小值，
    不然造几万个文件太慢——验的是行为，不是那个数字。
    """
    for 序号 in range(11):
        (sandbox / f"f{序号}.bin").write_bytes(b"")
    结果 = locker.query(str(sandbox), max_files=10)
    assert 结果["truncated"] is True
    assert 结果["complete"] is False
    assert 结果["filesScanned"] == 10
    assert 结果["filesFound"] == 10
    assert 结果["verdict"]["state"] == "partial"
    assert any("只查了前" in note for note in 结果["notes"])


def test_重复查询100次不漏句柄(sandbox):
    """`RmEndSession` 漏一次就漏一个会话。

    实测：100 个会话不关，进程句柄数多 128 个；正常查 100 次只多 4 个（噪声）。
    所以这里既核会话计数，也核句柄数——阈值 20 远小于漏 100 个会话的 128。
    """
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")

    locker.query(str(目标))          # 先查一次，把 DLL 加载之类的一次性开销摊掉
    之前 = locker.session_stats()
    句柄前 = _句柄数()

    for _ in range(100):
        assert locker.query(str(目标))["holders"] == []

    之后 = locker.session_stats()
    assert 之后["started"] - 之前["started"] == 100
    assert 之后["ended"] - 之前["ended"] == 100
    assert 之后["endFailed"] == 0
    差 = _句柄数() - 句柄前
    assert 差 <= 20, f"100 次查询漏了 {差} 个句柄"
