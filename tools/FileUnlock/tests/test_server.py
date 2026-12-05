"""接口层：路由、路径校验，以及「只让结束本次查询结果里的进程」这条硬规矩。

起的是真的服务，走真的 HTTP；占用也是真的造出来的。
"""

from __future__ import annotations

import os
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

from core import locker  # noqa: E402
from core._syskit import alive  # noqa: E402

pytestmark = pytest.mark.skipif(tool_client is None, reason="没有测试脚手架")


@pytest.fixture
def 客户端():
    工具目录 = Path(__file__).resolve().parents[1]
    with tool_client(工具目录, entry="fileunlock.py", port=free_port()) as client:
        yield client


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


def 收尾(进程: subprocess.Popen) -> None:
    try:
        进程.kill()
        进程.wait(timeout=5)
    except Exception:
        pass


def 查到占用(客户端, 路径: Path, 超时: float = 10.0) -> dict:
    """轮询到真的抓到占用为止——服务是另一个进程，起进程要时间。"""
    截止 = time.time() + 超时
    结果: dict = {}
    while time.time() < 截止:
        结果 = 客户端.post_data("/api/query", {"path": str(路径)})
        if 结果["holders"]:
            return 结果
        time.sleep(0.3)
    raise AssertionError(f"等不到占用：{结果}")


# ---------------------------------------------------------------- 基本
def test_状态(客户端):
    st = 客户端.data("/api/status")
    assert st["name"] == "FileUnlock 文件解锁"
    assert st["port"] > 0
    assert st["limits"]["maxPathChars"] == locker.MAX_PATH_CHARS
    assert st["limits"]["maxFiles"] == locker.MAX_FILES


def test_状态里有给界面的预算档位(客户端):
    """档位由服务端给，前端不写死一份。"""
    st = 客户端.data("/api/status")
    assert st["presets"]["maxFiles"], st
    assert st["presets"]["timeBudget"], st
    assert locker.MAX_FILES in st["presets"]["maxFiles"]
    assert locker.TIME_BUDGET in st["presets"]["timeBudget"]


def test_查询可以带预算(客户端, sandbox):
    """预算从接口传进来，不合用的值由服务端夹住。"""
    for i in range(6):
        (sandbox / f"f{i}.bin").write_bytes(b"x")
    结果 = 客户端.post_data("/api/query", {"path": str(sandbox), "maxFiles": 3})
    assert 结果["filesScanned"] == 3
    assert 结果["truncated"] is True
    assert 结果["verdict"]["state"] == "partial"


def test_预算里的怪值不会把服务搞挂(客户端, sandbox):
    """传垃圾值也只会被夹住，不能变成 500。"""
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    for 坏值 in ("瞎写", -1, None, 10 ** 12):
        回复 = 客户端.post_any("/api/query",
                               {"path": str(目标), "maxFiles": 坏值, "timeBudget": 坏值})
        assert 回复["ok"] is True, 回复
        assert 回复["data"]["limits"]["maxFiles"] <= locker.MAX_FILES_CEILING
        assert 回复["data"]["limits"]["timeBudget"] <= locker.TIME_BUDGET_CEILING


def test_查询返回结构(客户端, sandbox):
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    结果 = 客户端.post_data("/api/query", {"path": str(目标)})
    assert 结果["queryId"]
    assert 结果["isDir"] is False
    assert 结果["filesScanned"] == 1
    assert 结果["holders"] == []
    assert 结果["counts"] == {"holders": 0, "canEnd": 0}


def test_查询结果能再取回来(客户端, sandbox):
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    客户端.post_data("/api/query", {"path": str(目标)})
    结果 = 客户端.data("/api/query")
    assert 结果["path"] == str(目标)
    assert 结果["queryId"]


def test_没这个接口(客户端):
    assert 客户端.get_any("/api/nope")["ok"] is False


# ---------------------------------------------------------------- 路径校验
def test_路径不存在不是500(客户端):
    回复 = 客户端.post_any("/api/query", {"path": "Z:\\没有这个文件.bin"})
    assert 回复["ok"] is False
    assert "不存在" in 回复["error"]


def test_网络路径不是500(客户端):
    回复 = 客户端.post_any("/api/query", {"path": "\\\\server\\share\\a.txt"})
    assert 回复["ok"] is False
    assert "网络路径" in 回复["error"]


def test_路径太长不是500(客户端):
    回复 = 客户端.post_any("/api/query", {"path": "C:\\" + "n" * 300})
    assert 回复["ok"] is False
    assert "太长" in 回复["error"]


def test_空路径不是500(客户端):
    回复 = 客户端.post_any("/api/query", {"path": "  "})
    assert 回复["ok"] is False
    assert "路径" in 回复["error"]


# ---------------------------------------------------------------- 结束
def test_没确认不结束(客户端, sandbox):
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    客户端.post_data("/api/query", {"path": str(目标)})
    回复 = 客户端.post_any("/api/end", {"pids": [1]})
    assert 回复["ok"] is False
    assert "确认" in 回复["error"]


def test_queryId不对不结束(客户端, sandbox):
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    客户端.post_data("/api/query", {"path": str(目标)})
    回复 = 客户端.post_any("/api/end", {"confirm": True, "queryId": "瞎写的", "pids": [1]})
    assert 回复["ok"] is False
    assert "重新查询" in 回复["error"]


def test_没选进程(客户端, sandbox):
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    结果 = 客户端.post_data("/api/query", {"path": str(目标)})
    回复 = 客户端.post_any("/api/end", {"confirm": True, "queryId": 结果["queryId"], "pids": []})
    assert 回复["ok"] is False


def test_不在查询结果里的进程会被跳过_但不影响其余(客户端, sandbox):
    """守卫要有退路：一个不在列表里，不该让整批都失败。"""
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    结果 = 客户端.post_data("/api/query", {"path": str(目标)})
    回复 = 客户端.post_data("/api/end", {
        "confirm": True,
        "queryId": 结果["queryId"],
        "pids": [999999],
    })
    assert 回复["ended"] == 0
    assert 回复["total"] == 1
    assert 回复["results"][0]["ok"] is False
    assert "查询结果" in 回复["results"][0]["message"]


def test_查询失败后旧结果作废(客户端, sandbox):
    """界面上已经看不到那份结果了，就不该还能用它结束进程。"""
    目标 = sandbox / "free.bin"
    目标.write_bytes(b"x")
    旧的 = 客户端.post_data("/api/query", {"path": str(目标)})
    assert 客户端.post_any("/api/query", {"path": "Z:\\没有这个文件.bin"})["ok"] is False

    回复 = 客户端.post_any("/api/end", {
        "confirm": True, "queryId": 旧的["queryId"], "pids": [999999],
    })
    assert 回复["ok"] is False
    assert "重新查询" in 回复["error"]


def test_端到端_结束占用后文件能删了(客户端, sandbox):
    """真往返：造占用 → 接口查到 → 接口结束 → 文件删得掉。"""
    目标 = sandbox / "locked.bin"
    目标.write_bytes(b"x" * 1024)
    进程 = 占住(目标)
    try:
        等到锁住(目标)
        with pytest.raises(OSError):
            os.remove(目标)                     # 结束前：删不掉

        结果 = 查到占用(客户端, 目标)
        占用 = 结果["holders"][0]
        assert 占用["pid"] == 进程.pid
        assert 占用["canEnd"] is True

        回复 = 客户端.post_data("/api/end", {
            "confirm": True,
            "queryId": 结果["queryId"],
            "pids": [占用["pid"]],
            "graceful": False,
        })
        assert 回复["ended"] == 1, 回复
        assert 回复["results"][0]["ok"] is True

        截止 = time.time() + 5
        while time.time() < 截止 and alive(占用["pid"]):
            time.sleep(0.1)
        assert not alive(占用["pid"]), "进程还在，没结束掉"
        os.remove(目标)                         # 结束后：删得掉
    finally:
        收尾(进程)
