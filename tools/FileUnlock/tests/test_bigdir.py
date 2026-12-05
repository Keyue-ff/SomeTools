"""大目录：分片并行能不能把深处的占用者查出来，以及查不全时会不会说清楚。

**真的造一个大目录再查**：3000 多个文件分在多个子目录里，
其中两个真被进程占着（分别落在不同的分片里——这正是分片最容易漏的地方）。
用「文件删不掉」当被占用的证据，不造假数据。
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

pytestmark = pytest.mark.skipif(not locker.IS_WINDOWS, reason="Restart Manager 只在 Windows 上有")

文件数 = 3200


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
        路径.write_bytes(b"x" * 1024)
        time.sleep(0.2)
    raise AssertionError("等不到文件被锁住")


def 收尾(进程: subprocess.Popen) -> None:
    try:
        进程.kill()
        进程.wait(timeout=5)
    except Exception:
        pass


def 造大目录(根: Path, 数量: int = 文件数) -> list[Path]:
    """造一个分了好几层子目录的大目录，返回全部文件路径。"""
    根.mkdir(parents=True, exist_ok=True)
    路径们 = []
    for i in range(数量):
        子 = 根 / f"d{i // 200:02d}"
        子.mkdir(exist_ok=True)
        p = 子 / f"f{i:05d}.bin"
        p.write_bytes(b"x" * 32)
        路径们.append(p)
    return 路径们


@pytest.fixture
def 大目录(sandbox):
    return 造大目录(sandbox / "big")


def test_大目录能查到分散在各个分片里的占用(大目录):
    """分片并行的核心：占用者落在第 2001 个文件之后也必须查得到。

    两个占用分别放在第 0 个和第 1599 个文件——
    正好落在不同的分片里，所以「只查前面一部分」的实现一定漏掉第二个。
    """
    目标1 = 大目录[0]
    目标2 = 大目录[1599]
    进程1 = 占住(目标1)
    进程2 = 占住(目标2)
    try:
        等到锁住(目标1)
        等到锁住(目标2)

        结果 = locker.query(str(大目录[0].parent.parent))

        抓到的 = {item["pid"] for item in 结果["holders"]}
        assert 进程1.pid in 抓到的, "第一个占用者没抓到"
        assert 进程2.pid in 抓到的, "第二个占用者没抓到"
    finally:
        收尾(进程1)
        收尾(进程2)


def test_大目录查完了要说查完了(大目录):
    """查全了和没查全是两回事，界面上必须分得清。"""
    结果 = locker.query(str(大目录[0].parent.parent))
    assert 结果["isDir"] is True
    assert 结果["filesFound"] == 文件数
    assert 结果["filesScanned"] == 文件数
    assert 结果["truncated"] is False
    assert 结果["complete"] is True
    assert 结果["verdict"]["state"] == "complete"
    assert "查完了" in 结果["verdict"]["text"]
    assert 结果["skippedFiles"] == 0


def test_查的大目录要报告查了多少和用了多久(大目录):
    结果 = locker.query(str(大目录[0].parent.parent))
    assert 结果["filesScanned"] == 文件数
    assert 结果["duration"] > 0
    assert 结果["calls"] >= 1
    # 分片并发：批数应该明显少于文件数
    assert 结果["calls"] < 文件数


def test_文件太多会停而且明说只查了前面一部分(sandbox):
    """截断必须说清楚，不能给一个看着像「没人占用」的结论。"""
    for i in range(11):
        (sandbox / f"f{i}.bin").write_bytes(b"")
    结果 = locker.query(str(sandbox), max_files=10)
    assert 结果["truncated"] is True
    assert 结果["complete"] is False
    assert 结果["filesScanned"] == 10
    assert 结果["verdict"]["state"] == "partial"
    assert "只查了前" in " ".join(结果["notes"])
    assert "部分" in 结果["verdict"]["text"]


def 硬删(path: str) -> None:
    r"""用 `\\?\` 前缀逐层删——普通 API 删不掉超长路径。

    不清理的话，沙箱里会留下一个 `shutil.rmtree` 删不掉的目录，
    下一次跑这个用例就会在建沙箱时直接报 FileExistsError。
    """
    try:
        entries = os.listdir(path)
    except OSError:
        return
    for name in entries:
        full = path + "\\" + name
        try:
            if os.path.isdir(full):
                硬删(full)
                os.rmdir(full)
            else:
                os.remove(full)
        except OSError:
            pass
    try:
        os.rmdir(path)
    except OSError:
        pass


def test_超长路径被剔掉而且记账(sandbox):
    """RM 注册不了 260 字符以上的路径（实测返回 29）。

    这样的文件留在批里会把**整批**打成失败——所以走路时就得剔掉，
    而且要告诉用户剔掉了几个。
    """
    根 = sandbox / "deep"
    根.mkdir()
    # `\\?\` 前缀只认反斜杠，沙箱路径是带正斜杠的，得先换掉。
    # 目录本身要留在 259 字符以内——再长连 `os.walk` 都下不去，
    # 那样就变成「根本没看见这个文件」，测不到剔长路径这件事了。
    # 要的是「文件路径超长、但目录还进得去」。
    当前 = str(根).replace("/", "\\")
    while len(当前) < 205:
        当前 = 当前 + "\\" + ("d" + "x" * 40)
        os.mkdir("\\\\?\\" + 当前)
    超长 = 当前 + "\\" + ("f" + "y" * 58 + ".bin")
    assert len(超长) > locker.MAX_PATH_CHARS
    with open("\\\\?\\" + 超长, "wb") as fh:
        fh.write(b"x")
    # 旁边放一个正常的文件，确认它还是查得到
    (根 / "normal.bin").write_bytes(b"x")

    try:
        结果 = locker.query(str(根))
        assert 结果["filesFound"] == 2            # 正常的 + 超长的
        assert 结果["filesScanned"] == 1            # 只有那个正常的
        assert 结果["skippedFiles"] == 1             # 超长的那个被剔了
        assert any("259" in note for note in 结果["notes"])
    finally:
        硬删("\\\\?\\" + str(根))


def test_预算用完了就停而且账本要写成没查全(sandbox):
    """截止时间过了以后必须停，而且**必须**把「没查全」记到账本上。

    这一条专门盯 `_scan` 里那个提前收工的分支——它一旦漏记，
    界面上就会给出「查完了」这种假结论，而平时根本走不到。
    """
    根 = sandbox / "some"
    根.mkdir()
    (根 / "a.bin").write_bytes(b"x")
    (根 / "b.bin").write_bytes(b"x")

    walk = {"filesFound": 0, "skippedUnusable": 0, "truncated": False, "timedOut": False}
    counters = locker._Counters()
    过期 = time.time() - 1
    locker._scan([[str(根 / "a.bin")], [str(根 / "b.bin")]], 过期, counters, walk)

    assert walk["truncated"] is True
    assert walk["timedOut"] is True
    assert counters.filesScanned == 0       # 一个都没查


def test_预算夹在能接受的范围内():
    """界面上传进来的值不能把机器拖死。"""
    assert locker.clamp_limits(0, 0)["maxFiles"] == locker.MAX_FILES_CEILING
    assert locker.clamp_limits(10 ** 9, 0)["maxFiles"] == locker.MAX_FILES_CEILING
    assert locker.clamp_limits("瞎写", "瞎写") == {"maxFiles": locker.MAX_FILES,
                                                   "timeBudget": locker.TIME_BUDGET}
    assert locker.clamp_limits(100, 99999)["timeBudget"] == locker.TIME_BUDGET_CEILING
    assert locker.clamp_limits(100, 5) == {"maxFiles": 100, "timeBudget": 5.0}
