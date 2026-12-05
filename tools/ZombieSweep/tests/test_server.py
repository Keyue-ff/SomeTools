"""接口层：路由、参数校验，以及「只让结束本次扫描结果里的进程」这条硬规矩。

起的是真的服务，走真的 HTTP。
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "_meta" / "tests"))

try:
    from harness import free_port, tool_client
except Exception:      # 工具仓库单独克隆下来跑时没有脚手架
    free_port = None
    tool_client = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import scanner  # noqa: E402

pytestmark = pytest.mark.skipif(tool_client is None, reason="没有测试脚手架")


@pytest.fixture
def 客户端():
    工具目录 = Path(__file__).resolve().parents[1]
    with tool_client(工具目录, entry="zombiesweep.py", port=free_port()) as client:
        yield client


# ---------------------------------------------------------------- 基本
def test_状态(客户端):
    st = 客户端.data("/api/status")
    assert st["name"] == "ZombieSweep 僵尸扫描"
    assert st["port"] > 0
    assert st["system"]["source"] in ("win32", "psutil")


def test_扫描返回结构(客户端):
    结果 = 客户端.post_data("/api/scan", {})
    assert 结果["total"] > 10
    assert 结果["scanId"]
    assert isinstance(结果["processes"], list)
    assert set(结果["counts"]) == {"zombie", "orphan"}
    for item in 结果["processes"]:
        assert item["kind"] in ("zombie", "orphan")
        assert item["reason"], "每条都得说清凭什么判它"
        assert "canEnd" in item
        # 僵尸已经死了，结束不了
        if item["kind"] == "zombie":
            assert item["canEnd"] is False


def test_扫描结果能再取回来(客户端):
    客户端.post_data("/api/scan", {})
    结果 = 客户端.data("/api/scan")
    assert 结果["total"] > 10
    assert 结果["scanId"]


def test_没这个接口(客户端):
    assert 客户端.get_any("/api/nope")["ok"] is False


# ---------------------------------------------------------------- 保留期限
def test_扫描默认带期限(客户端):
    结果 = 客户端.post_data("/api/scan", {})
    assert 结果["retention"] == scanner.DEFAULT_RETENTION
    assert 结果["retentionLabel"]
    assert 结果["retentionOptions"], "下拉框的选项得由服务端给"
    assert "found" in 结果 and "shown" in 结果 and "hidden" in 结果


def test_扫描能指定期限(客户端):
    结果 = 客户端.post_data("/api/scan", {"retention": 0})
    assert 结果["retention"] == 0
    assert 结果["retentionLabel"] == "全部"
    # 期限为 0 = 全部保留，显示数必须等于找到数
    assert 结果["shown"] == 结果["found"]["total"]
    assert 结果["hidden"] == 0


def test_改期限不重扫(客户端):
    """改期限只是重新过一遍筛——scanId 不该变，也不该重新扫系统。"""
    第一次 = 客户端.post_data("/api/scan", {})
    第二次 = 客户端.post_data("/api/filter", {"retention": 0})
    assert 第二次["scanId"] == 第一次["scanId"], "换期限不该换掉这次扫描的身份"
    assert 第二次["retention"] == 0
    assert 第二次["shown"] >= 第一次["shown"], "放宽期限只会多显示，不会少显示"


def test_改期限不需要先扫描(客户端):
    """没扫过就改期限，不该崩，返回空结果就行。"""
    回复 = 客户端.post_data("/api/filter", {"retention": 3600})
    assert 回复["processes"] == []
    assert 回复["shown"] == 0
    assert 回复["retention"] == 3600


def test_状态里有期限(客户端):
    st = 客户端.data("/api/status")
    assert st["retention"] == scanner.DEFAULT_RETENTION
    assert st["retentionLabel"]


# ---------------------------------------------------------------- 结束
def test_没确认不结束(客户端):
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/end", {"pids": [1]})
    assert 回复["ok"] is False
    assert "确认" in 回复["error"]


def test_scanId不对不结束(客户端):
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/end", {"confirm": True, "scanId": "瞎写的", "pids": [1]})
    assert 回复["ok"] is False
    assert "重新扫描" in 回复["error"]


def test_没选进程(客户端):
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/end", {"confirm": True, "pids": []})
    assert 回复["ok"] is False


def test_不在扫描结果里的进程会被跳过_但不影响其余(客户端):
    """守卫要有退路：一个不在列表里，不该让整批都失败。"""
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_data("/api/end", {
        "confirm": True,
        "scanId": 客户端.data("/api/scan")["scanId"],
        "pids": [999999],
    })
    assert 回复["ended"] == 0
    assert 回复["total"] == 1
    assert 回复["results"][0]["ok"] is False
    assert "扫描结果" in 回复["results"][0]["message"]


def test_结束一个真孤儿(客户端):
    """端到端：造孤儿 → 扫出来 → 通过接口结束掉。"""
    启动器 = subprocess.Popen(
        [sys.executable, "-c",
         "import subprocess,sys,os;"
         "subprocess.Popen([sys.executable,'-c','import time;time.sleep(300)']);"
         "os._exit(0)"],
        creationflags=0x08000000,
    )
    启动器.wait(timeout=10)
    启动器pid = 启动器.pid
    time.sleep(1.2)

    结果 = 客户端.post_data("/api/scan", {})
    孤儿 = [p for p in 结果["processes"] if p["ppid"] == 启动器pid]
    try:
        assert 孤儿, "没扫到这个孤儿进程"
        目标 = 孤儿[0]

        回复 = 客户端.post_data("/api/end", {
            "confirm": True,
            "scanId": 结果["scanId"],
            "pids": [目标["pid"]],
        })
        assert 回复["ended"] == 1, 回复
        assert 回复["results"][0]["ok"] is True

        # 它应该真的没了
        截止 = time.time() + 5
        while time.time() < 截止:
            if not scanner.details(目标["pid"]).get("exe") and not _还活着(目标["pid"]):
                break
            time.sleep(0.2)
        assert not _还活着(目标["pid"]), "进程还在，没结束掉"
    finally:
        for p in 孤儿:
            try:
                from core import killer
                killer.end_one(p["pid"], p["started"])
            except Exception:
                pass


def _还活着(pid: int) -> bool:
    from core import killer
    return killer.alive(pid)
