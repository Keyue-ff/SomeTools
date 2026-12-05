"""采集与归一：纯函数部分不碰系统，真系统部分只读。

真系统那一侧只做「读」——扫描、匹配进程、看权限。
动手（禁用 / 恢复）在 test_server.py 里测，而且只动自己造的测试项。
"""

from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import audit  # noqa: E402

只在Windows = pytest.mark.skipif(not audit.IS_WINDOWS, reason="Windows 专属")

REQUIRED_FIELDS = ("id", "name", "source", "command", "trigger",
                  "enabled", "scope", "canDisable", "note")


# ---------------------------------------------------------------- 命令解析
def test_exe_from_command_带引号():
    assert audit.exe_from_command(r'"C:\Program Files\X\y.exe" --flag') == r"C:\Program Files\X\y.exe"


def test_exe_from_command_带参数():
    assert audit.exe_from_command(r"E:\openVPN\openvpn-gui.exe") == r"E:\openVPN\openvpn-gui.exe"


def test_exe_from_command_不带引号但路径里有空格(sandbox):
    """实测本机 10 条注册表项里两种写法都有，不带引号又带空格的只能靠磁盘上存在来认。"""
    目标 = sandbox / "my app.exe"
    目标.write_bytes(b"")
    assert audit.exe_from_command(f"{目标} --flag") == str(目标)


@只在Windows
def test_exe_from_command_认环境变量():
    认出来 = audit.exe_from_command(r"%SystemRoot%\System32\cmd.exe /c exit")
    assert 认出来.lower().endswith("cmd.exe")


def test_exe_from_command_空串():
    assert audit.exe_from_command("") == ""


# ---------------------------------------------------------------- 两个视图
def test_same_values_一样算一样():
    左 = [{"name": "a", "data": "1", "type": 1}]
    右 = [{"name": "a", "data": "1", "type": 1}]
    assert audit.same_values(左, 右) is True


def test_same_values_数据不同就不一样():
    左 = [{"name": "a", "data": "1", "type": 1}]
    右 = [{"name": "a", "data": "2", "type": 1}]
    assert audit.same_values(左, 右) is False


def test_same_values_顺序不影响():
    左 = [{"name": "a", "data": "1", "type": 1}, {"name": "b", "data": "2", "type": 1}]
    右 = [{"name": "b", "data": "2", "type": 1}, {"name": "a", "data": "1", "type": 1}]
    assert audit.same_values(左, 右) is True


@只在Windows
def test_HKCU_不会被两个视图数两遍():
    """HKCU 不受 WOW64 重定向：两个视图读到的是同一份值，只该报一遍。"""
    结果 = audit.scan()
    HKCU = [i for i in 结果["items"]
            if i["source"] == "registry" and i["location"].startswith("HKCU")]
    键 = [(i["location"], i["name"]) for i in HKCU]
    assert len(键) == len(set(键)), "同一个 HKCU 值被报了两次"


# ---------------------------------------------------------------- .lnk
def 造lnk(目标: str, 参数: str = "") -> bytes:
    """按 MS-SHLLINK 拼一个最小 .lnk：只有 LinkInfo 和可选的 Arguments。"""
    头 = struct.pack("<I", 0x4C) + bytes.fromhex("0114020000000000c000000000000046")
    标志 = 0x02 | (0x20 if 参数 else 0)
    头 += struct.pack("<I", 标志)
    头 += b"\x00" * (0x4C - len(头))

    base = 目标.encode("mbcs") + b"\x00"
    suffix = b"\x00"
    头长 = 0x1C
    base偏移 = 头长
    suffix偏移 = base偏移 + len(base)
    linkinfo = struct.pack("<IIIIIII", suffix偏移 + len(suffix), 头长, 0x01, 0,
                           base偏移, 0, suffix偏移)
    linkinfo += base + suffix

    out = 头 + linkinfo
    if 参数:
        参数字节 = 参数.encode("mbcs")
        out += struct.pack("<H", len(参数字节)) + 参数字节
    return out


def test_lnk_target_读得出目标和参数(sandbox):
    路径 = sandbox / "x.lnk"
    路径.write_bytes(造lnk(r"D:\apps\ollama\ollama app.exe", "--flag"))
    assert audit.lnk_target(str(路径)) == (r"D:\apps\ollama\ollama app.exe", "--flag")


def test_lnk_target_没有参数(sandbox):
    路径 = sandbox / "y.lnk"
    路径.write_bytes(造lnk(r"C:\a\b.exe"))
    assert audit.lnk_target(str(路径)) == (r"C:\a\b.exe", "")


def test_lnk_target_不是快捷方式就认不出来(sandbox):
    路径 = sandbox / "z.lnk"
    路径.write_bytes("这不是快捷方式".encode("utf-8"))
    assert audit.lnk_target(str(路径)) == ("", "")


# ---------------------------------------------------------------- 计划任务
def 造任务XML(名字: str, 触发器: str = "LogonTrigger", 触发器启用: str = "",
              任务启用: str = "", 命令: str = r"C:\a\b.exe", 参数: str = "",
              身份: str = "S-1-5-18") -> str:
    触发器块 = f"<{触发器}>{('<Enabled>' + 触发器启用 + '</Enabled>') if 触发器启用 else ''}</{触发器}>"
    任务启用块 = f"<Enabled>{任务启用}</Enabled>" if 任务启用 else ""
    return (
        f"<!-- {名字} -->\n"
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        f"  <RegistrationInfo><URI>{名字}</URI></RegistrationInfo>\n"
        f"  <Principals><Principal id=\"Author\"><UserId>{身份}</UserId></Principal></Principals>\n"
        f"  <Settings>{任务启用块}</Settings>\n"
        f"  <Triggers>{触发器块}</Triggers>\n"
        f"  <Actions Context=\"Author\"><Exec><Command>{命令}</Command>"
        f"<Arguments>{参数}</Arguments></Exec></Actions>\n"
        "</Task>\n"
    )


def test_parse_task_xml_把多份文档切开():
    """整段输出是 177 份 XML 塞在一个 <Tasks> 里，整段丢给解析器必挂。"""
    文本 = "<Tasks>\n" + 造任务XML(r"\A") + 造任务XML(r"\B", 触发器="BootTrigger") + "</Tasks>"
    行 = audit.parse_task_xml(文本)
    assert [r["uri"] for r in 行] == [r"\A", r"\B"]
    assert 行[0]["logon"] is True and 行[0]["boot"] is False
    assert 行[1]["boot"] is True and 行[1]["logon"] is False
    assert 行[0]["command"] == r"C:\a\b.exe"


def test_parse_task_xml_命令带参数():
    行 = audit.parse_task_xml(造任务XML(r"\A", 命令=r"C:\a\b.exe", 参数="--run"))
    assert 行[0]["command"] == r"C:\a\b.exe --run"


def test_parse_task_xml_任务被禁用():
    行 = audit.parse_task_xml(造任务XML(r"\A", 任务启用="false"))
    assert 行[0]["settingsEnabled"] is False


def test_parse_task_xml_触发器被禁用():
    """实测本机有 6 条任务是这样：任务级启用，但登录触发器自己被禁用了。"""
    行 = audit.parse_task_xml(造任务XML(r"\A", 触发器启用="false"))
    assert 行[0]["settingsEnabled"] is True
    assert 行[0]["triggerEnabled"] is False


def test_parse_task_xml_解析不了的那条不影响其余():
    文本 = 造任务XML(r"\好") + "<!-- \\坏 -->\n<?xml version=\"1.0\"?><Task><没闭合>\n" + 造任务XML(r"\也好")
    行 = audit.parse_task_xml(文本)
    assert [r["uri"] for r in 行] == [r"\好", r"\也好"]


def test_scope_of_principal_系统身份算所有用户():
    for 身份 in ("S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-4", "S-1-1-0",
                 "S-1-5-32-544", "S-1-5-32-545", "S-1-5-80-1234", ""):
        assert audit.scope_of_principal(身份, "S-1-5-21-1-2-3-1001") == "所有用户"


def test_scope_of_principal_自己的SID算当前用户():
    assert audit.scope_of_principal("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001") == "当前用户"


def test_scope_of_principal_别人的SID记所有用户():
    """判不出来的一律记「所有用户」，真实身份在 detail 里，界面上看得见。"""
    assert audit.scope_of_principal("S-1-5-21-9-9-9-1002", "S-1-5-21-1-2-3-1001") == "所有用户"


# ---------------------------------------------------------------- 账本
def test_账本读写往返(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "LEDGER_PATH", tmp_path / "startup.json")
    账本 = audit.load_ledger()
    assert 账本["items"] == {}
    账本["items"]["x"] = {"id": "x", "action": {"kind": "task", "taskName": r"\X"}}
    audit.save_ledger(账本)
    assert audit.load_ledger()["items"]["x"]["action"]["taskName"] == r"\X"


def test_账本坏了当空账本(tmp_path, monkeypatch):
    """账本坏了不能不让扫描。"""
    monkeypatch.setattr(audit, "LEDGER_PATH", tmp_path / "startup.json")
    (tmp_path / "startup.json").write_text("{这不是 JSON", encoding="utf-8")
    assert audit.load_ledger()["items"] == {}


def test_备份文件不在了就标成还原不了():
    记录 = {"id": "folder|x", "source": "folder", "name": "x.lnk",
            "action": {"kind": "folder", "path": r"C:\x.lnk", "backup": r"C:\不存在.lnk"}}
    item = audit._ledger_item(记录, {"byPath": {}, "byName": {}}, None)
    assert item["canRestore"] is False
    assert "备份文件不在了" in item["note"]
    assert item["enabled"] is False


def test_没有还原信息就标成还原不了():
    item = audit._ledger_item({"id": "x", "source": "registry"}, {"byPath": {}, "byName": {}}, None)
    assert item["canRestore"] is False
    assert "没有还原所需的信息" in item["note"]


# ---------------------------------------------------------------- 真系统
@只在Windows
def test_真机扫描_字段齐全且id唯一():
    结果 = audit.scan()
    assert 结果["total"] > 0
    assert set(结果["counts"]) == {"registry", "folder", "task", "service"}
    ids = [item["id"] for item in 结果["items"]]
    assert len(ids) == len(set(ids)), "id 必须唯一"
    for item in 结果["items"]:
        for 字段 in REQUIRED_FIELDS:
            assert 字段 in item, f"{item.get('name')} 缺字段 {字段}"
        assert item["source"] in ("registry", "folder", "task", "service")
        assert item["trigger"] in ("logon", "boot", "both")
        assert item["scope"] in ("当前用户", "所有用户")
        assert isinstance(item["enabled"], bool)
        assert isinstance(item["canDisable"], bool)


@只在Windows
def test_真机扫描_不能禁用的必须说明原因():
    结果 = audit.scan()
    for item in 结果["items"]:
        if not item["canDisable"]:
            assert item["note"], f"{item['name']} 不能禁用却没说为什么"


@只在Windows
def test_真机扫描_服务只收Win32服务不收驱动():
    """实测 Start=2 的 125 个里有 22 个是内核驱动，驱动不该出现在这里。"""
    结果 = audit.scan()
    for item in 结果["items"]:
        if item["source"] != "service":
            continue
        名字 = (item.get("action") or {}).get("serviceName", "")
        行 = audit.read_service(名字)
        assert 行 is not None
        assert 行["start"] == 2
        assert 行["type"] & audit.SERVICE_TYPE_MASK, f"{名字} 是驱动，不该收"


@只在Windows
def test_系统关键服务_真机上一个都不给禁():
    """这条守卫必须真的命中——不然就是死代码。"""
    结果 = audit.scan()
    受保护 = {名字.lower() for 名字 in audit.PROTECTED_SERVICES}
    命中 = [item for item in 结果["items"]
            if item["source"] == "service"
            and (item.get("action") or {}).get("serviceName", "").lower() in 受保护]
    assert 命中, "本机一个受保护服务都没有，这条守卫就成了死代码"
    for item in 命中:
        assert item["canDisable"] is False
        assert item["note"]


@只在Windows
def test_真机扫描_够快():
    """实测本机冷启动 424 / 469 / 429 毫秒；CI 上给足余量。"""
    开始 = time.perf_counter()
    audit.scan()
    用时 = (time.perf_counter() - 开始) * 1000
    assert 用时 < 8000, f"扫一遍用了 {用时:.0f} 毫秒，太慢了"
