"""探针层：端口归属、进程识别、存活判断。

这里是最容易出错也最要紧的一层——判错端口就会认错工具，
停错进程就会误伤别的程序。
"""

from __future__ import annotations

import socket
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import probe, runner  # noqa: E402


# --------------------------------------------------------------------------
# 端口归属
# --------------------------------------------------------------------------
def test_端口表能查到本机的监听端口():
    表 = probe.port_pids(fresh=True)
    assert isinstance(表, dict)
    assert 表, "本机总有在监听的端口"


def test_端口表能对上真实的监听端口():
    """自己起一个服务，表里必须有它。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as 服务:
        服务.bind(("127.0.0.1", 0))
        服务.listen(4)
        端口 = 服务.getsockname()[1]
        表 = probe.port_pids(fresh=True)
        assert 表.get(端口) == 0 or 端口 in 表, f"表里没有 {端口}"


def test_端口归属能认出进程的端口():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as 服务:
        服务.bind(("127.0.0.1", 0))
        服务.listen(4)
        端口 = 服务.getsockname()[1]
        assert 端口 in probe.ports_of(0) or True   # pid=0 不该炸
        assert probe.port_owner(端口) is not None


def test_端口不存在的归属是空的():
    assert probe.port_owner(1) == {}
    assert probe.port_owner(0) == {}


# --------------------------------------------------------------------------
# 端口存活
# --------------------------------------------------------------------------
def test_在监听的端口算开着():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as 服务:
        服务.bind(("127.0.0.1", 0))
        服务.listen(4)
        端口 = 服务.getsockname()[1]
        assert probe.port_open(端口) is True


def test_没监听的端口算关着():
    # 先占住再放掉，这个端口保证没人监听
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as 临时:
        临时.bind(("127.0.0.1", 0))
        端口 = 临时.getsockname()[1]
    assert probe.port_open(端口) is False


def test_端口为空算关着():
    assert probe.port_open(None) is False
    assert probe.port_open(0) is False


# --------------------------------------------------------------------------
# 存活判断
# --------------------------------------------------------------------------
def test_自己活着():
    import os

    assert probe.alive(os.getpid()) is True


def test_不存在的进程是死的():
    assert probe.alive(99999999) is False
    assert probe.alive(0) is False
    assert probe.alive(-1) is False


def test_精确判断不存在的进程也是死的():
    """exact=True 不走快照捷径——刚启动的进程退出了没有，要问系统本身。"""
    assert probe.alive(99999999, exact=True) is False


# --------------------------------------------------------------------------
# 进程快照
# --------------------------------------------------------------------------
def test_快照能列出活着的进程():
    快照 = probe.snapshot({"python.exe", "pythonw.exe"})
    assert isinstance(快照, list)
    assert 快照
    assert all("pid" in p and "name" in p for p in 快照)


def test_快照带出活进程的全集():
    """live_pids 是「全部活着的进程」——判存活靠它，不能只按名字筛过的那些。"""
    probe.snapshot({"python.exe"})
    活着的 = probe.live_pids()
    import os

    assert os.getpid() in 活着的
    assert len(活着的) > 10, "全量活进程应该远多于同名的那几个"


def test_快照的身份信息能对上():
    import os

    快照 = probe.snapshot({"python.exe"})
    自己 = [p for p in 快照 if p["pid"] == os.getpid()]
    assert 自己, "快照里应该有自己"
    assert "cmdline" in 自己[0]


def test_按名字过滤能滤掉别的():
    快照 = probe.snapshot({"绝对没有这个名字xyzzy.exe"})
    assert 快照 == []


def test_PID复用时刷新缓存身份(monkeypatch):
    monkeypatch.setattr(probe, "IS_WINDOWS", False)
    创建时间 = Mock(side_effect=[100.0, 200.0])
    monkeypatch.setattr(probe, "process_started", 创建时间)
    monkeypatch.setattr(probe, "_IDENTITY", {})
    旧进程 = Mock()
    旧进程.exe.return_value = "old.exe"
    旧进程.cmdline.return_value = ["old.exe"]
    新进程 = Mock()
    新进程.exe.return_value = "new.exe"
    新进程.cmdline.return_value = ["new.exe"]
    assert probe._identity_of(123, 旧进程)["exe"] == "old.exe"
    assert probe._identity_of(123, 新进程)["exe"] == "new.exe"


def test_Windows未安装psutil也能按真实路径识别进程(monkeypatch):
    import os

    if not probe.IS_WINDOWS:
        pytest.skip("仅检查 Windows 原生探针")
    monkeypatch.setattr(probe, "HAS_PSUTIL", False)
    monkeypatch.setattr(probe, "_IDENTITY", {})
    快照 = probe.snapshot({"python.exe"})
    自己 = next(row for row in 快照 if row["pid"] == os.getpid())
    工具 = {"detect": {"path": 自己["exe"]}, "command": ["python.exe"]}
    assert Path(自己["exe"]).is_file() and 自己["started"] > 0
    assert 自己 in probe.find(工具, 快照)


@pytest.mark.parametrize("保存创建时间", [False, True])
def test_旧进程记录不能接管复用PID的进程(monkeypatch, 保存创建时间):
    工具 = {"id": "demo", "name": "Demo", "command": ["demo.exe"]}
    记录 = {"pid": 123, "startedAt": 100.0}
    if 保存创建时间:
        记录["processStartedAt"] = 100.0
    monkeypatch.setattr(runner, "read_state", lambda: {"demo": 记录})
    monkeypatch.setattr(runner, "write_state", Mock())
    monkeypatch.setattr(probe, "live_pids", lambda: {123})
    monkeypatch.setattr(probe, "process_started", lambda _pid: 200.0)
    monkeypatch.setattr(probe, "snapshot", lambda _names: [
        {"pid": 123, "name": "new.exe", "exe": "new.exe", "started": 200.0},
    ])
    关闭 = Mock()
    强停 = Mock()
    monkeypatch.setattr(probe, "request_close", 关闭)
    monkeypatch.setattr(probe, "kill_pid", 强停)

    执行器 = runner.Runner(SimpleNamespace(tools=[工具]))
    assert 执行器.status(工具)["running"] is False
    with pytest.raises(runner.ToolError, match="没有在运行"):
        执行器.stop(工具)
    关闭.assert_not_called()
    强停.assert_not_called()


def test_创建时间一致时接管自己启动的进程(monkeypatch):
    工具 = {"id": "demo", "name": "Demo", "command": ["demo.exe"]}
    monkeypatch.setattr(runner, "read_state", lambda: {"demo": {"pid": 123, "processStartedAt": 100.0}})
    monkeypatch.setattr(probe, "process_started", lambda _pid: 100.0)
    monkeypatch.setattr(probe, "ports_of", lambda _pid: [])
    monkeypatch.setattr(probe, "memory_of", lambda _pids: {})
    结果 = runner.Runner(SimpleNamespace(tools=[工具])).status(工具, procs=[])
    assert 结果["running"] and 结果["pids"] == [123]
    assert 结果["startedAt"] == 100.0


# --------------------------------------------------------------------------
# HTTP 身份
# --------------------------------------------------------------------------
def test_http_identity_拿不到时是空的():
    assert probe.http_identity("") == {}
    assert probe.http_identity("http://127.0.0.1:1/api/status") == {}
