"""接口层：路由、参数校验，以及「只让动本次扫描结果里的启动项」这条硬规矩。

起的是真的服务，走真的 HTTP。

**动手的测试只碰自己造的测试项**（HKCU\\...\\Run 下一个名字叫
`StartupAuditSelfTest` 的值，命令是无害的 `cmd /c exit`），用完在 finally 里删掉，
绝不碰机器上真实的启动项。账本和备份目录用 `STARTUPAUDIT_DATA_DIR` 指到临时目录。
"""

from __future__ import annotations

import json
import sys
import winreg
from pathlib import Path
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "_meta" / "tests"))

try:
    from harness import free_port, tool_client
except Exception:      # 工具仓库单独克隆下来跑时没有脚手架
    free_port = None
    tool_client = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import audit  # noqa: E402

pytestmark = pytest.mark.skipif(tool_client is None, reason="没有测试脚手架")

测试值名 = "StartupAuditSelfTest"
测试值数据 = r'"C:\Windows\System32\cmd.exe" /c exit'
测试键 = audit.RUN_BASE + r"\Run"


@pytest.fixture
def 客户端(tmp_path, monkeypatch):
    """起真服务；账本和备份目录指到临时目录，绝不碰工具目录里的 startup.json。"""
    monkeypatch.setenv("STARTUPAUDIT_DATA_DIR", str(tmp_path / "data"))
    工具目录 = Path(__file__).resolve().parents[1]
    with tool_client(工具目录, entry="startupaudit.py", port=free_port()) as client:
        yield client


@pytest.fixture
def 账本文件(tmp_path):
    return tmp_path / "data" / "startup.json"


def _写测试值() -> None:
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, 测试键, 0,
                         winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
    winreg.SetValueEx(key, 测试值名, 0, winreg.REG_SZ, 测试值数据)
    winreg.CloseKey(key)


def _读测试值():
    """返回 (数据, 类型)；不在了返回 None。"""
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, 测试键, 0,
                             winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except OSError:
        return None
    try:
        return winreg.QueryValueEx(key, 测试值名)
    except OSError:
        return None
    finally:
        winreg.CloseKey(key)


def _删测试值() -> None:
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, 测试键, 0,
                             winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
        winreg.DeleteValue(key, 测试值名)
        winreg.CloseKey(key)
    except OSError:
        pass


def _找测试项(结果: dict) -> dict | None:
    for item in 结果["items"]:
        if item["source"] == "registry" and item["name"] == 测试值名:
            return item
    return None


# ---------------------------------------------------------------- 基本
def test_状态(客户端):
    st = 客户端.data("/api/status")
    assert st["name"] == "StartupAudit 启动项审计"
    assert st["port"] > 0
    assert st["ledger"]


def test_扫描返回结构(客户端):
    结果 = 客户端.post_data("/api/scan", {})
    assert 结果["total"] > 0
    assert 结果["scanId"]
    assert set(结果["counts"]) == {"registry", "folder", "task", "service"}
    assert 结果["disabled"] >= 0
    for item in 结果["items"]:
        assert item["source"] in ("registry", "folder", "task", "service")
        assert "canDisable" in item and "note" in item
        # 不能禁用的必须说清为什么
        if not item["canDisable"]:
            assert item["note"]


def test_扫描结果能再取回来(客户端):
    客户端.post_data("/api/scan", {})
    结果 = 客户端.data("/api/scan")
    assert 结果["total"] > 0
    assert 结果["scanId"]


def test_没这个接口(客户端):
    assert 客户端.get_any("/api/nope")["ok"] is False


# ---------------------------------------------------------------- 搜索
def _搜(客户端, q="", source=None, enabled_only=False) -> dict:
    """打一次搜索接口（中文要转义，不然拼进 URL 会出事）。"""
    参数 = []
    if q:
        参数.append("q=" + quote(q))
    if source:
        参数.append("source=" + quote(source))
    if enabled_only:
        参数.append("enabledOnly=1")
    return 客户端.data("/api/search?" + "&".join(参数))


def test_还没扫描时搜不到东西(客户端):
    结果 = _搜(客户端, "docker")
    assert 结果["scanned"] is False
    assert 结果["shown"] == 0
    assert 结果["items"] == []
    assert "还没扫描" in 结果["message"]


def test_按名称能搜到(客户端):
    _写测试值()
    try:
        客户端.post_data("/api/scan", {})
        结果 = _搜(客户端, 测试值名)
        assert 结果["shown"] >= 1
        assert any(item["name"] == 测试值名 for item in 结果["items"])
        assert 结果["shown"] == len(结果["items"])
        assert 结果["total"] >= 结果["shown"]
    finally:
        _删测试值()


def test_搜名字不区分大小写(客户端):
    _写测试值()
    try:
        客户端.post_data("/api/scan", {})
        结果 = _搜(客户端, 测试值名.lower())
        assert any(item["name"] == 测试值名 for item in 结果["items"])
    finally:
        _删测试值()


def test_按命令和位置能搜到(客户端):
    _写测试值()
    try:
        客户端.post_data("/api/scan", {})
        按命令 = _搜(客户端, "cmd.exe")
        assert any(item["name"] == 测试值名 for item in 按命令["items"])
        按位置 = _搜(客户端, "CurrentVersion")
        assert any(item["name"] == 测试值名 for item in 按位置["items"])
    finally:
        _删测试值()


def test_搜不到就是零条_而且文案里带搜索词(客户端):
    客户端.post_data("/api/scan", {})
    词 = "绝对不存在的启动项zzz"
    结果 = _搜(客户端, 词)
    assert 结果["shown"] == 0
    assert 结果["items"] == []
    assert 词 in 结果["message"], 结果["message"]


def test_搜索不重新扫(客户端):
    """搜索只过滤已扫到的结果，不该顺手再扫一遍。"""
    客户端.post_data("/api/scan", {})
    扫完 = 客户端.data("/api/status")["scanId"]
    _搜(客户端, "docker")
    _搜(客户端, "cmd")
    assert 客户端.data("/api/status")["scanId"] == 扫完


def test_搜索和来源筛选叠在一起(客户端):
    _写测试值()
    try:
        客户端.post_data("/api/scan", {})
        结果 = _搜(客户端, 测试值名, source="registry")
        assert 结果["shown"] >= 1
        assert all(item["source"] == "registry" for item in 结果["items"])

        别的 = _搜(客户端, 测试值名, source="task")
        assert 别的["shown"] == 0
        assert "计划任务" in 别的["message"]
    finally:
        _删测试值()


def test_搜索和只看已启用叠在一起(客户端):
    客户端.post_data("/api/scan", {})
    全部 = _搜(客户端, "")
    只启用 = _搜(客户端, "", enabled_only=True)
    assert 只启用["shown"] <= 全部["shown"]
    assert all(item["enabled"] for item in 只启用["items"])
    assert 只启用["shown"] == len(只启用["items"])


def test_搜索词里的正则元字符按普通文本(客户端):
    """`.*` 是普通字符，不能把服务打挂，也不能当成「匹配一切」。"""
    客户端.post_data("/api/scan", {})
    结果 = _搜(客户端, ".*")
    assert 结果["shown"] == 0
    assert 结果["items"] == []


def test_搜索词里有空格按与处理(客户端):
    _写测试值()
    try:
        客户端.post_data("/api/scan", {})
        两段 = _搜(客户端, "StartupAuditSelfTest cmd")
        assert any(item["name"] == 测试值名 for item in 两段["items"])
        缺一个 = _搜(客户端, "StartupAuditSelfTest 绝对不会有的词")
        assert 缺一个["shown"] == 0
    finally:
        _删测试值()


# ---------------------------------------------------------------- 守卫
def test_没确认不禁用(客户端):
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/disable", {"ids": ["x"]})
    assert 回复["ok"] is False
    assert "确认" in 回复["error"]


def test_scanId不对不禁用(客户端):
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/disable", {"confirm": True, "scanId": "瞎写的", "ids": ["x"]})
    assert 回复["ok"] is False
    assert "重新扫描" in 回复["error"]


def test_没选任何项(客户端):
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/disable", {"confirm": True, "ids": []})
    assert 回复["ok"] is False


def test_恢复也要确认(客户端):
    客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/restore", {"ids": ["x"]})
    assert 回复["ok"] is False
    assert "确认" in 回复["error"]


def test_一次最多两百个(客户端):
    结果 = 客户端.post_data("/api/scan", {})
    回复 = 客户端.post_any("/api/disable", {
        "confirm": True, "scanId": 结果["scanId"], "ids": [str(i) for i in range(201)],
    })
    assert 回复["ok"] is False
    assert "最多" in 回复["error"]


def test_不在扫描结果里的会被跳过_但不影响其余(客户端):
    """守卫要有退路：一个不在列表里，不该让整批都失败。"""
    _写测试值()
    try:
        结果 = 客户端.post_data("/api/scan", {})
        目标 = _找测试项(结果)
        assert 目标 and 目标["canDisable"] is True

        回复 = 客户端.post_data("/api/disable", {
            "confirm": True,
            "scanId": 结果["scanId"],
            "ids": ["根本不存在的id", 目标["id"]],
        })
        assert 回复["total"] == 2
        assert 回复["disabled"] == 1, 回复
        assert [r["ok"] for r in 回复["results"]] == [False, True]
        assert "扫描结果" in 回复["results"][0]["message"]
        assert _读测试值() is None, "测试值应该真的被删掉了"
    finally:
        _删测试值()


def test_不能禁用的条目会被跳过(客户端):
    """原值记不清 / 权限不够的条目，接口这边再挡一道。"""
    结果 = 客户端.post_data("/api/scan", {})
    候选 = [item for item in 结果["items"] if not item["canDisable"]]
    if not 候选:
        pytest.skip("这台机器上每一条都能禁用（多半是管理员），没有可测的样本")
    目标 = 候选[0]
    回复 = 客户端.post_data("/api/disable", {
        "confirm": True, "scanId": 结果["scanId"], "ids": [目标["id"]],
    })
    assert 回复["disabled"] == 0
    assert 回复["results"][0]["ok"] is False
    assert 回复["results"][0]["message"] == 目标["note"]


def test_账本里没有备份记录的_不给恢复(客户端):
    """机器上本来就禁用的条目不是本工具禁的，没有备份记录就不许「恢复」。"""
    结果 = 客户端.post_data("/api/scan", {})
    候选 = [item for item in 结果["items"] if not item["enabled"] and not item["canRestore"]]
    if not 候选:
        pytest.skip("这台机器上没有本来就禁用的启动项")
    回复 = 客户端.post_data("/api/restore", {
        "confirm": True, "scanId": 结果["scanId"], "ids": [候选[0]["id"]],
    })
    assert 回复["restored"] == 0
    assert 回复["results"][0]["ok"] is False
    assert "备份记录" in 回复["results"][0]["message"]


# ---------------------------------------------------------------- 往返
def test_禁用再恢复_注册表值原样回来(客户端, 账本文件):
    _写测试值()
    try:
        assert _读测试值() == (测试值数据, winreg.REG_SZ)
        结果 = 客户端.post_data("/api/scan", {})
        目标 = _找测试项(结果)
        assert 目标 is not None, "自己造的测试项没被扫到"
        assert 目标["canDisable"] is True

        # 禁用
        回复 = 客户端.post_data("/api/disable", {
            "confirm": True, "scanId": 结果["scanId"], "ids": [目标["id"]],
        })
        assert 回复["disabled"] == 1, 回复
        assert _读测试值() is None, "禁用之后值应该不在了"
        账本 = json.loads(账本文件.read_text(encoding="utf-8"))
        assert 目标["id"] in 账本["items"]
        记录 = 账本["items"][目标["id"]]
        assert 记录["action"]["valueData"] == 测试值数据
        assert 记录["action"]["valueType"] == winreg.REG_SZ

        # 重新扫描：它应该以「已禁用」的样子出现，而且能恢复
        结果2 = 客户端.post_data("/api/scan", {})
        已禁用 = _找测试项(结果2)
        assert 已禁用 is not None
        assert 已禁用["enabled"] is False
        assert 已禁用["canRestore"] is True
        assert 已禁用["disabledByTool"] is True

        # 恢复
        回复2 = 客户端.post_data("/api/restore", {
            "confirm": True, "scanId": 结果2["scanId"], "ids": [目标["id"]],
        })
        assert 回复2["restored"] == 1, 回复2
        assert _读测试值() == (测试值数据, winreg.REG_SZ), "恢复之后必须和禁用前一模一样"
        账本2 = json.loads(账本文件.read_text(encoding="utf-8"))
        assert 目标["id"] not in 账本2["items"], "恢复后账本里不该还留着这条"
    finally:
        _删测试值()


def test_扫描之后值被改过就跳过(客户端):
    """扫描到点「禁用」之间值被改了：不能删，更不能拿旧值去恢复。"""
    _写测试值()
    try:
        结果 = 客户端.post_data("/api/scan", {})
        目标 = _找测试项(结果)
        assert 目标 is not None

        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, 测试键, 0,
                             winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
        winreg.SetValueEx(key, 测试值名, 0, winreg.REG_SZ, "被别人改了")
        winreg.CloseKey(key)

        回复 = 客户端.post_data("/api/disable", {
            "confirm": True, "scanId": 结果["scanId"], "ids": [目标["id"]],
        })
        assert 回复["disabled"] == 0
        assert "被改过" in 回复["results"][0]["message"]
        assert _读测试值()[0] == "被别人改了", "不该动它"
    finally:
        _删测试值()


def test_已经不在的值会被跳过(客户端):
    _写测试值()
    try:
        结果 = 客户端.post_data("/api/scan", {})
        目标 = _找测试项(结果)
        assert 目标 is not None
        _删测试值()
        回复 = 客户端.post_data("/api/disable", {
            "confirm": True, "scanId": 结果["scanId"], "ids": [目标["id"]],
        })
        assert 回复["disabled"] == 0
        assert "已经不在了" in 回复["results"][0]["message"]
    finally:
        _删测试值()
