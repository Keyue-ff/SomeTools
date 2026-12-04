"""判定逻辑：谁该被报出来，谁不该。

这一层是纯函数——喂一批进程表进去，看判定结果对不对，不碰真系统。
真系统那一侧（采集、结束）在别的文件里测。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import scanner  # noqa: E402


def 进程(pid, ppid=0, name="app.exe", status="running", session=1, denied=False, memory=0):
    return {"pid": pid, "ppid": ppid, "name": name, "status": status,
            "session": session, "denied": denied, "memory": memory}


def 按pid(结果, pid):
    for item in 结果:
        if item["pid"] == pid:
            return item
    return None


# ---------------------------------------------------------------- 僵尸
def test_windows_已终止未回收算僵尸():
    行 = [进程(100, ppid=1), 进程(200, ppid=1, status="terminated")]
    结果 = scanner.classify(行)
    assert 按pid(结果, 200)["kind"] == "zombie"
    assert 按pid(结果, 200) is not None


def test_unix_真僵尸也算僵尸():
    行 = [进程(100, ppid=1), 进程(200, ppid=1, status="zombie")]
    结果 = scanner.classify(行)
    assert 按pid(结果, 200)["kind"] == "zombie"


def test_僵尸不看父进程也不看会话():
    """死了就是死了，父进程没了、会话是 0 都照样是僵尸。"""
    行 = [进程(200, ppid=999, status="terminated", session=0)]
    结果 = scanner.classify(行)
    assert 按pid(结果, 200)["kind"] == "zombie"


def test_僵尸排在最前面():
    """排序发生在补完详情之后，所以单独测 sorted_for_display。"""
    items = [
        {"kind": "orphan", "pid": 300, "memory": 999_999},
        {"kind": "zombie", "pid": 200, "memory": 0},
    ]
    assert [i["pid"] for i in scanner.sorted_for_display(items)] == [200, 300]


def test_classify_不排序_它只负责挑出来():
    """classify 那一趟还没有内存，那时按内存排等于按 pid 排。"""
    行 = [进程(300, ppid=999), 进程(200, ppid=999)]
    assert [i["pid"] for i in scanner.classify(行)] == [300, 200]


# ---------------------------------------------------------------- 残留
def test_父进程不在了就报残留():
    行 = [进程(100, ppid=999, name="left.exe")]
    结果 = scanner.classify(行)
    item = 按pid(结果, 100)
    assert item is not None
    assert item["kind"] == "orphan"
    assert item["parentAlive"] is False
    assert "999" in item["reason"]


def test_父进程还在就不报():
    行 = [进程(100, ppid=999), 进程(999, ppid=1)]
    assert scanner.classify(行) == []


def test_父进程是自己就不报():
    行 = [进程(100, ppid=100)]
    assert scanner.classify(行) == []


def test_父进程是系统那几个就不报():
    for 父 in (0, 4):
        行 = [进程(100, ppid=父)]
        assert scanner.classify(行) == [], f"父进程 {父} 不该判成残留"


def test_有子进程的不报_它是别人的父():
    """它自己还养着一串后代，杀它会牵连别人。"""
    行 = [进程(100, ppid=999), 进程(200, ppid=100)]
    结果 = scanner.classify(行)
    assert 按pid(结果, 100) is None
    assert 按pid(结果, 200) is None      # 200 的父进程 100 还在表里


def test_session0_的不报():
    行 = [进程(100, ppid=999, session=0)]
    assert scanner.classify(行) == []


def test_句柄打不开的不报():
    """系统进程普通用户碰不到，也不该由这个工具去动。"""
    行 = [进程(100, ppid=999, denied=True)]
    assert scanner.classify(行) == []


def test_pid0和pid4不报():
    行 = [进程(0, ppid=999), 进程(4, ppid=999)]
    assert scanner.classify(行) == []


def test_父进程pid被复用时不报_宁可漏不可错杀():
    """父 PID 被新进程继承了 —— 那它不是孤儿，是别人的孩子。"""
    行 = [进程(100, ppid=999), 进程(999, ppid=1)]
    结果 = scanner.classify(行)
    assert 按pid(结果, 100) is None


# ---------------------------------------------------------------- 排序
def test_残留按内存从大到小排():
    items = [
        {"kind": "orphan", "pid": 100, "memory": 1024},
        {"kind": "orphan", "pid": 200, "memory": 999_999},
    ]
    assert [i["pid"] for i in scanner.sorted_for_display(items)] == [200, 100]


def test_分类计数对得上():
    # 进程 1 是根（父进程 0 是系统），100 的父在表里所以是正常的，
    # 300 的父 999 不在表里所以是残留，200 已经终止所以是僵尸。
    行 = [
        进程(1, ppid=0),
        进程(100, ppid=1),
        进程(200, ppid=1, status="terminated"),
        进程(300, ppid=999),
    ]
    结果 = scanner.classify(行)
    计数 = {}
    for item in 结果:
        计数[item["kind"]] = 计数.get(item["kind"], 0) + 1
    assert 计数.get("orphan", 0) == 1
    assert 计数.get("zombie", 0) == 1
    assert len(结果) == 2


# ---------------------------------------------------------------- 真系统
@pytest.mark.skipif(not scanner.IS_WINDOWS, reason="Windows 专属")
def test_真机上扫得出东西_且不误伤系统进程():
    结果 = scanner.scan()
    assert 结果["total"] > 10
    assert 结果["source"] in ("win32", "psutil")
    名字 = {item["name"].lower() for item in 结果["processes"]}
    for 系统 in ("csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe"):
        assert 系统 not in 名字, f"{系统} 是系统进程，不该出现在残留列表里"


@pytest.mark.skipif(not scanner.IS_WINDOWS, reason="Windows 专属")
def test_真机上扫描够快():
    import time
    开始 = time.perf_counter()
    scanner.scan()
    用时 = (time.perf_counter() - 开始) * 1000
    assert 用时 < 3000, f"扫一遍用了 {用时:.0f} 毫秒，太慢了"
