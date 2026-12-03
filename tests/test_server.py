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
    return killer._alive(pid)
