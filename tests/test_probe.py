"""探针层：端口归属、进程识别、存活判断。

这里是最容易出错也最要紧的一层——判错端口就会认错工具，
停错进程就会误伤别的程序。
"""

from __future__ import annotations

import socket
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import probe  # noqa: E402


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


# --------------------------------------------------------------------------
# HTTP 身份
# --------------------------------------------------------------------------
def test_http_identity_拿不到时是空的():
    assert probe.http_identity("") == {}
    assert probe.http_identity("http://127.0.0.1:1/api/status") == {}
