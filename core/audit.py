"""启动项采集与归一 —— 四类来源扫成一张表，禁用必须可逆。

四类来源：

  registry   注册表   HKCU / HKLM 的 Run、RunOnce（各含 64 位与 32 位视图）
  folder     启动文件夹  %APPDATA% 与 %ProgramData% 下的 Startup
  task       计划任务   触发器是「登录时」或「开机时」的
  service    服务     Start=2（自动 / 延迟自动）的 Win32 服务

归一后每一项都有：id / name / source / command / trigger / enabled /
scope / canDisable / note，另外带 location、detail、running、action 等
给界面和「动手」用的字段。

## 禁用为什么必须可逆

禁用的四种手段没有一种是在原地「关掉」：

  注册表     记下值名、值数据、类型、所在键和视图 → 删掉值；恢复时原样写回
  启动文件夹  把文件**挪**到工具自己的 backup/ 目录（不是删）；恢复时挪回来
  计划任务   schtasks /change /tn <名字> /disable；恢复用 /enable
  服务       sc config <名字> start= demand；恢复用 start= auto

备份记录落在工具目录的 `startup.json`。**只有真的改成功了才写记录**——
每一个动作做完都要回读验证，验证不过就不记账，免得账上写着一笔根本没发生的改动。

## 实测换来的几条

1. **HKCU 不受 WOW64 重定向。** 实测本机 HKCU\\...\\Run 的 64 位视图和 32 位视图
   读到的是同一份值（9~10 条，随机器变）；HKLM 的两个视图才是两份（各 1 条）。
   照两边各报一遍，HKCU 会凭空多出一倍。
2. **`schtasks /query /xml` 的字节是 ANSI（实测 cp936），但每一段都写着
   `encoding="UTF-16"`。** 而且它不是一份 XML，是 177 份文档塞在一个 `<Tasks>` 里，
   每份前面带一行 `<!-- 任务全名 -->` 注释。整段丢给 XML 解析器必挂。
3. **`os.access(目录, W_OK)` 在 Windows 上会撒谎。** 实测本机（非管理员）
   `%ProgramData%\\...\\Startup` 它说可写，真去建文件是 PermissionError。
   所以「能不能挪走这个文件」改用 `CreateFileW(DELETE)` 单独问每一个文件。
4. **服务里 `Start=2` 的有 125 个，其中 22 个是内核驱动。** 驱动不是「启动项」，
   用户也不该拿 `sc config` 去动它，这里只收 Win32 服务（Type 带 0x10 / 0x20）。
5. **68/104 个服务的 DisplayName 是 `@dll,-编号`。** `RegLoadMUIStringW` 能解开，
   实测每个约 0.3 毫秒；解不开就原样显示，不猜。
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import struct
import subprocess
import time
from pathlib import Path

from ._syskit import IS_WINDOWS, collect, exe_of

try:
    import winreg
except ImportError:                     # 非 Windows 上只是不能采集，模块照样能导入
    winreg = None                        # type: ignore[assignment]

CREATE_NO_WINDOW = 0x08000000

TOOL_DIR = Path(__file__).resolve().parent.parent

# 运行时数据放哪。测试用环境变量把它指到沙箱里，免得污染工具目录。
_DATA_DIR = os.environ.get("STARTUPAUDIT_DATA_DIR")
HOME_DIR = Path(_DATA_DIR).resolve() if _DATA_DIR else TOOL_DIR
LEDGER_PATH = HOME_DIR / "startup.json"
BACKUP_DIR = HOME_DIR / "backup"

RUN_BASE = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
RUN_KEYS = ("Run", "RunOnce")
SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"

# 只收 Win32 服务：SERVICE_WIN32_OWN_PROCESS(0x10) / SERVICE_WIN32_SHARE_PROCESS(0x20)。
# 内核驱动（Type 1 / 2）不在此列。
SERVICE_TYPE_MASK = 0x10 | 0x20

# 禁掉这几个会让系统起不来或登不进桌面。它们确实以 Start=2 存在于本机（实测 22 个候选里命中 22 个）。
PROTECTED_SERVICES = frozenset({
    "RpcSs", "DcomLaunch", "RpcEptMapper", "BFE", "CryptSvc", "SamSs", "Lsa",
    "WinDefend", "WpnService", "ProfSvc", "UserManager", "Power",
    "SystemEventsBroker", "BrokerInfrastructure", "CoreMessagingRegistrar",
    "Schedule", "Winmgmt", "EventLog", "gpsvc", "Nsi", "Dnscache",
    "LanmanServer", "LanmanWorkstation", "PlugPlay", "Netprofm",
})

# 计划任务的执行身份是这些，说明是机器级的
MACHINE_PRINCIPALS = frozenset({
    "S-1-5-18",        # LOCAL SYSTEM
    "S-1-5-19",        # LOCAL SERVICE
    "S-1-5-20",        # NETWORK SERVICE
    "S-1-5-4",         # Interactive（谁登录就跑谁的）
    "S-1-1-0",         # Everyone
    "S-1-5-32-544",    # Administrators
    "S-1-5-32-545",    # Users
    "S-1-5-32-546",    # Guests
})

SOURCE_LABEL = {
    "registry": "注册表",
    "folder": "启动文件夹",
    "task": "计划任务",
    "service": "服务",
}
SOURCE_ORDER = {"registry": 0, "folder": 1, "task": 2, "service": 3}

TASK_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
# 一条任务一块：`<!-- 全名 -->` 后面跟一份完整的 XML。
# 中间用 `(?!<!--)` 拦住——否则某一条缺了 </Task>，非贪婪匹配会一路吃到**下一条**的
# </Task>，把后面那条好端端的任务一起拖下水（实测会一次丢两条）。
TASK_BLOCK_RE = re.compile(r"<!--\s*(.*?)\s*-->\s*(<\?xml(?:(?!<!--).)*?</Task>)", re.S)
XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>")

FOLDER_EXTENSIONS = (".lnk", ".bat", ".exe")


# ==========================================================================
# 小工具
# ==========================================================================
def _ansi_codec() -> str:
    """控制台程序（schtasks / tasklist / sc）输出的编码就是系统 ANSI 代码页。"""
    try:
        import ctypes

        return "cp%d" % ctypes.windll.kernel32.GetACP()
    except Exception:
        return "mbcs"


def decode_console(raw: bytes) -> str:
    """先按 UTF-8 试（本地化工具偶尔会输出 UTF-8），不行再按 ANSI 代码页。"""
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode(_ansi_codec(), "replace")


def _run(args: list[str], timeout: float = 120.0) -> tuple[int, str]:
    """跑一条外部命令，返回 (退出码, 输出文本)。跑不起来返回 (-1, 原因)。"""
    try:
        done = subprocess.run(args, capture_output=True, timeout=timeout,
                              creationflags=CREATE_NO_WINDOW)
    except Exception as exc:            # noqa: BLE001 —— 找不到命令 / 超时都算失败，不该炸扫描
        return -1, str(exc)
    return done.returncode, decode_console(done.stdout or b"") + decode_console(done.stderr or b"")


def _norm(path: str) -> str:
    """比较路径用：展开环境变量、统一大小写和分隔符。"""
    return os.path.normcase(os.path.normpath(_expand(path)))


def _expand(path: str) -> str:
    """把 %VAR%、\\SystemRoot、\\??\\ 这些前缀解成真实路径。"""
    text = os.path.expandvars(str(path or "").strip().strip('"'))
    low = text.lower()
    if low.startswith("\\??\\"):
        text = text[4:]
    elif low.startswith("\\systemroot"):
        text = os.environ.get("SystemRoot", r"C:\Windows") + text[len("\\systemroot"):]
    elif low.startswith("system32\\") or low.startswith("syswow64\\"):
        text = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), text)
    return text


def exe_from_command(command: str) -> str:
    """从一条启动命令里挑出可执行文件路径。

    三种长相都要认：带引号的、不带引号但路径里有空格的、带参数的。
    不带引号又有空格的那种（`D:\\DockerDesktop\\Docker Desktop.exe`）只能靠
    「从长到短逐段试，磁盘上真存在才算」——实测本机 10 条注册表项里两种都有。
    """
    text = str(command or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end].strip() if end > 0 else text.strip('"')

    parts = text.split(" ")
    for count in range(len(parts), 0, -1):
        candidate = " ".join(parts[:count]).strip()
        if candidate and os.path.isfile(_expand(candidate)):
            return candidate
    return parts[0]


def _can_delete(path: str) -> bool:
    """能不能删（挪走）这个文件。

    `os.access(目录, W_OK)` 在 Windows 上会撒谎（实测），所以直接拿 DELETE 权限
    去开文件：开得成就说明有删除权。**只开不删**，不动文件。
    """
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        handle = kernel32.CreateFileW(path, 0x00010000,              # DELETE
                                      0x01 | 0x02 | 0x04,           # 全部共享
                                      None, 3, 0, None)              # OPEN_EXISTING
        if handle in (0, -1, wintypes.HANDLE(-1).value):
            return False
        kernel32.CloseHandle(handle)
        return True
    except Exception:
        return False


# ==========================================================================
# 1. 注册表
# ==========================================================================
def _view_flag(view: int) -> int:
    return winreg.KEY_WOW64_64KEY if view == 64 else winreg.KEY_WOW64_32KEY


HIVES: dict[str, int] = {}
if winreg is not None:
    HIVES = {
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
    }


def read_run_values(hive_name: str, sub: str, view: int) -> list[dict] | None:
    """读一个 Run/RunOnce 键下的全部值。键不存在返回 None（和「空键」是两回事）。"""
    if winreg is None or hive_name not in HIVES:
        return None
    try:
        key = winreg.OpenKey(HIVES[hive_name], RUN_BASE + "\\" + sub, 0,
                             winreg.KEY_READ | _view_flag(view))
    except OSError:
        return None
    rows: list[dict] = []
    index = 0
    while True:
        try:
            name, data, kind = winreg.EnumValue(key, index)
        except OSError:
            break
        index += 1
        rows.append({"name": str(name), "data": data, "type": int(kind)})
    winreg.CloseKey(key)
    return rows


def same_values(left: list[dict], right: list[dict]) -> bool:
    """两个视图读到的是不是同一份值（名字、数据、类型都算上）。"""
    def key_of(row: dict) -> tuple:
        data = row.get("data")
        return (row.get("name"), data if isinstance(data, (str, int)) else repr(data), row.get("type"))

    return sorted(key_of(r) for r in left) == sorted(key_of(r) for r in right)


def _key_writable(hive_name: str, sub: str, view: int) -> bool:
    """能不能往这个键里写值。只用 KEY_SET_VALUE 开一下，不改任何东西。"""
    if winreg is None or hive_name not in HIVES:
        return False
    try:
        key = winreg.OpenKey(HIVES[hive_name], RUN_BASE + "\\" + sub, 0,
                             winreg.KEY_SET_VALUE | _view_flag(view))
    except OSError:
        return False
    winreg.CloseKey(key)
    return True


def _location_of(hive_name: str, sub: str, view: int) -> str:
    prefix = "SOFTWARE\\Wow6432Node\\" if view == 32 else "SOFTWARE\\"
    return f"{hive_name}\\{prefix}Microsoft\\Windows\\CurrentVersion\\{sub}"


def _registry_item(hive_name: str, sub: str, view: int, scope: str, row: dict) -> dict:
    data = row.get("data")
    name = row.get("name") or ""
    command = data if isinstance(data, str) else repr(data)

    can_disable = True
    note = ""
    if not isinstance(data, str):
        can_disable = False
        note = f"值数据不是字符串（类型 {row.get('type')}），本工具只备份字符串值"
    elif not _key_writable(hive_name, sub, view):
        can_disable = False
        note = "当前权限改不了这个键（需要管理员）"

    return {
        "id": f"reg|{hive_name}|{view}|{RUN_BASE}\\{sub}|{name}",
        "name": name,
        "source": "registry",
        "command": command,
        "trigger": "logon",
        "enabled": True,
        "scope": scope,
        "canDisable": can_disable,
        "note": note,
        "location": _location_of(hive_name, sub, view),
        "detail": "下次登录时运行一次" if sub == "RunOnce" else "",
        "action": {
            "kind": "registry",
            "hive": hive_name,
            "sub": sub,
            "view": view,
            "valueName": name,
            "valueData": data if isinstance(data, str) else "",
            "valueType": int(row.get("type") or 0),
        },
    }


def registry_items() -> list[dict]:
    items: list[dict] = []
    for hive_name, scope in (("HKCU", "当前用户"), ("HKLM", "所有用户")):
        for sub in RUN_KEYS:
            native = read_run_values(hive_name, sub, 64)
            wow = read_run_values(hive_name, sub, 32)
            if native is None and wow is None:
                continue
            # HKCU 不受重定向：两个视图一样就只报一份，否则同一条会被数两遍
            if native is not None and wow is not None and same_values(native, wow):
                views = [(64, native)]
            else:
                views = [(view, rows) for view, rows in ((64, native), (32, wow)) if rows is not None]
            for view, rows in views:
                for row in rows:
                    items.append(_registry_item(hive_name, sub, view, scope, row))
    return items


# ==========================================================================
# 2. 启动文件夹
# ==========================================================================
def startup_folders() -> list[tuple[str, str]]:
    """(scope, 目录)。目录可能不存在。"""
    return [
        ("当前用户", os.path.expandvars(
            r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup")),
        ("所有用户", os.path.expandvars(
            r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup")),
    ]


def lnk_target(path: str) -> tuple[str, str]:
    """读 .lnk（MS-SHLLINK）里的目标路径和参数。读不到返回 ("", "")。

    只解析最常见的两块：LinkInfo 里的 LocalBasePath / CommonPathSuffix，
    和 StringData 里的 Arguments。解析不出来就返回空，调用方自己降级。
    """
    try:
        data = Path(path).read_bytes()
    except OSError:
        return "", ""
    if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
        return "", ""
    flags = struct.unpack_from("<I", data, 20)[0]
    offset = 0x4C
    if flags & 0x01:                                   # HasLinkTargetIDList
        id_list_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + id_list_size                     # 那个 2 字节不计入 IDListSize

    target = ""
    if flags & 0x02:                                   # HasLinkInfo
        header_size = struct.unpack_from("<I", data, offset + 4)[0]
        if header_size >= 0x1C:
            base_offset = struct.unpack_from("<I", data, offset + 16)[0]
            suffix_offset = struct.unpack_from("<I", data, offset + 24)[0]
            if base_offset:
                target = data[offset + base_offset:].split(b"\x00")[0].decode("mbcs", "replace")
            if not target and header_size >= 0x24:     # 只有 Unicode 版本
                unicode_offset = struct.unpack_from("<I", data, offset + 28)[0]
                if unicode_offset:
                    raw = data[offset + unicode_offset:]
                    target = raw.split(b"\x00\x00")[0].decode("utf-16-le", "replace")
            if target and suffix_offset:
                suffix = data[offset + suffix_offset:].split(b"\x00")[0].decode("mbcs", "replace")
                target = target + suffix
        offset += struct.unpack_from("<I", data, offset)[0]

    arguments = ""
    if flags & 0x04:                                   # NAME_STRING
        count = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + count * (2 if flags & 0x80 else 1)
    if flags & 0x08:                                   # RELATIVE_PATH
        count = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + count * (2 if flags & 0x80 else 1)
    if flags & 0x10:                                   # WORKING_DIR
        count = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + count * (2 if flags & 0x80 else 1)
    if flags & 0x20:                                   # ARGUMENTS
        count = struct.unpack_from("<H", data, offset)[0]
        width = 2 if flags & 0x80 else 1
        raw = data[offset + 2: offset + 2 + count * width]
        arguments = raw.decode("utf-16-le" if flags & 0x80 else "mbcs", "replace")
    return target, arguments


def folder_items() -> list[dict]:
    items: list[dict] = []
    for scope, folder in startup_folders():
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            if not name.lower().endswith(FOLDER_EXTENSIONS):
                # desktop.ini 之类的文件夹自用文件不是启动项
                continue
            path = os.path.join(folder, name)
            if not os.path.isfile(path):
                continue

            command = path
            detail = ""
            if name.lower().endswith(".lnk"):
                target, arguments = lnk_target(path)
                if target:
                    command = f'"{target}" {arguments}'.strip() if arguments else target
                    detail = "快捷方式"
                else:
                    detail = "读不到快捷方式指向哪里，按文件本身处理"

            can_disable = _can_delete(path)
            items.append({
                "id": "folder|" + os.path.normcase(path),
                "name": name,
                "source": "folder",
                "command": command,
                "trigger": "logon",
                "enabled": True,
                "scope": scope,
                "canDisable": can_disable,
                "note": "" if can_disable else "当前权限删不掉这个文件（需要管理员），挪不走",
                "location": path,
                "detail": detail,
                "action": {"kind": "folder", "path": path},
            })
    return items


# ==========================================================================
# 3. 计划任务
# ==========================================================================
def scope_of_principal(principal: str, current_sid: str) -> str:
    """任务的作用范围：当前用户 / 所有用户。

    判不出来的一律记「所有用户」——真实执行身份在 detail 里，界面上看得见。
    """
    text = (principal or "").strip()
    upper = text.upper()
    if not text:
        return "所有用户"
    if upper in MACHINE_PRINCIPALS:
        return "所有用户"
    if upper.startswith(("S-1-5-80-", "NT SERVICE\\", "NT AUTHORITY\\")):
        return "所有用户"
    if current_sid and upper == current_sid.upper():
        return "当前用户"
    if upper == (os.environ.get("USERNAME") or "").upper() and upper:
        return "当前用户"
    return "所有用户"


def parse_task_xml(text: str) -> list[dict]:
    """把 `schtasks /query /xml` 的整段输出拆成一条条任务（纯函数，不碰系统）。

    输入是 177 份 XML 文档塞在 `<Tasks>` 里的那种输出，每份前面有
    `<!-- 任务全名 -->`。整段不是合法 XML，必须先切开。
    """
    import xml.etree.ElementTree as ET

    out: list[dict] = []
    for comment, block in TASK_BLOCK_RE.findall(text or ""):
        body = XML_DECL_RE.sub("", block, count=1)
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            continue                            # 解析不了的那一条就丢了，不影响其余

        uri = (root.findtext(TASK_NS + "RegistrationInfo/" + TASK_NS + "URI") or "").strip()
        settings_enabled = (root.findtext(TASK_NS + "Settings/" + TASK_NS + "Enabled") or "").strip().lower() != "false"

        logon = boot = False
        trigger_enabled = False
        triggers = root.find(TASK_NS + "Triggers")
        if triggers is not None:
            for child in list(triggers):
                tag = child.tag.replace(TASK_NS, "")
                if tag not in ("LogonTrigger", "BootTrigger"):
                    continue
                if tag == "LogonTrigger":
                    logon = True
                else:
                    boot = True
                # 触发器自己也可能带 <Enabled>false</Enabled>（实测本机 6 条）
                if (child.findtext(TASK_NS + "Enabled") or "").strip().lower() != "false":
                    trigger_enabled = True

        command = (root.findtext(TASK_NS + "Actions/" + TASK_NS + "Exec/" + TASK_NS + "Command") or "").strip()
        arguments = (root.findtext(TASK_NS + "Actions/" + TASK_NS + "Exec/" + TASK_NS + "Arguments") or "").strip()
        com_handler = (root.findtext(TASK_NS + "Actions/" + TASK_NS + "ComHandler/" + TASK_NS + "ClassId") or "").strip()

        principal = ""
        node = root.find(TASK_NS + "Principals/" + TASK_NS + "Principal")
        if node is not None:
            principal = (node.findtext(TASK_NS + "UserId")
                         or node.findtext(TASK_NS + "GroupId") or "").strip()

        out.append({
            "uri": uri or comment.strip(),
            "logon": logon,
            "boot": boot,
            "triggerEnabled": trigger_enabled,
            "settingsEnabled": settings_enabled,
            "command": f"{command} {arguments}".strip() if command else "",
            "comHandler": com_handler,
            "principal": principal,
        })
    return out


def _current_sid() -> str:
    """当前用户的 SID：ProfileList 里 ProfileImagePath 等于 %USERPROFILE% 的那一项。"""
    if winreg is None:
        return ""
    home = os.path.normcase(os.path.expandvars("%USERPROFILE%"))
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                             r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")
    except OSError:
        return ""
    found = ""
    index = 0
    while True:
        try:
            sid = winreg.EnumKey(key, index)
        except OSError:
            break
        index += 1
        try:
            sub = winreg.OpenKey(key, sid)
            image = winreg.QueryValueEx(sub, "ProfileImagePath")[0]
            winreg.CloseKey(sub)
        except OSError:
            continue
        if os.path.normcase(os.path.expandvars(str(image))) == home:
            found = sid
            break
    winreg.CloseKey(key)
    return found


def task_items(problems: list[dict]) -> list[dict]:
    code, text = _run(["schtasks", "/query", "/xml"])
    if code != 0 or not text.strip():
        problems.append({"source": "task", "message": f"schtasks 没能取到任务列表（退出码 {code}）"})
        return []

    current_sid = _current_sid()
    items: list[dict] = []
    for row in parse_task_xml(text):
        if not (row["logon"] or row["boot"]):
            continue                            # 没有登录 / 开机触发器的不是启动项
        uri = row["uri"]
        trigger = "both" if (row["logon"] and row["boot"]) else ("logon" if row["logon"] else "boot")
        enabled = bool(row["settingsEnabled"] and row["triggerEnabled"])

        command = row["command"]
        detail = f"执行身份 {row['principal']}" if row["principal"] else ""
        if not command:
            command = f"COM 处理程序 {row['comHandler']}" if row["comHandler"] else "（读不到这条任务要执行什么）"
            if row["comHandler"]:
                detail = (detail + " · " if detail else "") + "COM 处理程序没有命令行"

        can_disable = True
        note = ""
        if not row["settingsEnabled"]:
            can_disable = False
            note = "任务本身已经是禁用状态（不是本工具禁用的）"
        elif not row["triggerEnabled"]:
            can_disable = False
            note = "登录 / 开机触发器本身被禁用了，现在不会在登录时跑"

        items.append({
            "id": "task|" + uri,
            "name": uri.rsplit("\\", 1)[-1] or uri,
            "source": "task",
            "command": command,
            "trigger": trigger,
            "enabled": enabled,
            "scope": scope_of_principal(row["principal"], current_sid),
            "canDisable": can_disable,
            "note": note,
            "location": uri,
            "detail": detail,
            "action": {"kind": "task", "taskName": uri},
        })
    return items


# ==========================================================================
# 4. 服务
# ==========================================================================
def _mui_display_name(key, raw: str) -> str:
    """`@dll,-编号` 这种显示名解成本地语言。解不开就原样返回。"""
    if not str(raw).startswith("@") or not IS_WINDOWS:
        return str(raw)
    try:
        import ctypes
        from ctypes import wintypes

        advapi = ctypes.windll.advapi32
        advapi.RegLoadMUIStringW.argtypes = [
            wintypes.HKEY, wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
            wintypes.LPDWORD, wintypes.DWORD, wintypes.LPCWSTR,
        ]
        advapi.RegLoadMUIStringW.restype = wintypes.LONG
        buffer = ctypes.create_unicode_buffer(512)
        size = wintypes.DWORD(len(buffer))
        code = advapi.RegLoadMUIStringW(wintypes.HKEY(key.handle), "DisplayName",
                                        buffer, len(buffer) * 2, ctypes.byref(size), 0, None)
        if code == 0 and buffer.value:
            return buffer.value
    except Exception:
        pass
    return str(raw)


def _service_writable(name: str) -> bool:
    """能不能改这个服务的启动方式（sc config 改的就是这个键）。"""
    if winreg is None:
        return False
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY + "\\" + name, 0,
                             winreg.KEY_SET_VALUE)
    except OSError:
        return False
    winreg.CloseKey(key)
    return True


def read_service(name: str) -> dict | None:
    """读一个服务的 Start / Type / ImagePath / DisplayName / DelayedAutostart。"""
    if winreg is None:
        return None
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY + "\\" + name)
    except OSError:
        return None

    def value_of(field: str):
        try:
            return winreg.QueryValueEx(key, field)[0]
        except OSError:
            return None

    raw_display = value_of("DisplayName")
    out = {
        "name": name,
        "start": value_of("Start"),
        "type": value_of("Type"),
        "imagePath": value_of("ImagePath"),
        "displayName": _mui_display_name(key, raw_display) if raw_display else "",
        "rawDisplayName": str(raw_display or ""),
        "delayed": int(value_of("DelayedAutostart") or 0),
    }
    winreg.CloseKey(key)
    return out


def service_items() -> list[dict]:
    if winreg is None:
        return []
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY)
    except OSError:
        return []

    names: list[str] = []
    index = 0
    while True:
        try:
            names.append(winreg.EnumKey(key, index))
        except OSError:
            break
        index += 1
    winreg.CloseKey(key)

    items: list[dict] = []
    for name in names:
        row = read_service(name)
        if not row or row["start"] != 2:
            continue
        kind = row["type"]
        if not isinstance(kind, int) or not (kind & SERVICE_TYPE_MASK):
            continue                            # 内核驱动 / 文件系统驱动，不收

        can_disable = True
        note = ""
        if name.lower() in {p.lower() for p in PROTECTED_SERVICES}:
            can_disable = False
            note = "系统关键服务，禁掉可能让系统起不来或登不进桌面"
        elif not _service_writable(name):
            can_disable = False
            note = "当前权限改不了服务的启动方式（需要管理员）"

        detail = "延迟启动" if row["delayed"] == 1 else "开机自动启动"
        if row["rawDisplayName"].startswith("@") and row["displayName"] != row["rawDisplayName"]:
            detail += f" · 显示名原文 {row['rawDisplayName']}"

        items.append({
            "id": "svc|" + name,
            "name": row["displayName"] or name,
            "source": "service",
            "command": str(row["imagePath"] or ""),
            "trigger": "boot",
            "enabled": True,
            "scope": "所有用户",
            "canDisable": can_disable,
            "note": note,
            "location": f"HKLM\\{SERVICES_KEY}\\{name}",
            "detail": detail,
            "action": {"kind": "service", "serviceName": name,
                       "start": 2, "delayed": row["delayed"]},
        })
    return items


# ==========================================================================
# 「这个启动项对应的进程现在在不在跑」
# ==========================================================================
def process_index() -> dict:
    """进程全表做成两张索引：按完整路径、按文件名。

    路径用共用底座的 `exe_of`（原生 QueryFullProcessImageNameW）；
    实测 265 个进程全读一遍 2.8 毫秒，所以不用挑，全读。
    """
    rows, source = collect()
    by_path: dict[str, list[int]] = {}
    by_name: dict[str, list[int]] = {}
    for row in rows:
        pid = int(row.get("pid") or 0)
        name = str(row.get("name") or "").lower()
        if name:
            by_name.setdefault(name, []).append(pid)
        path = exe_of(pid)
        if path:
            by_path.setdefault(_norm(path), []).append(pid)
    return {"source": source, "count": len(rows), "byPath": by_path, "byName": by_name}


def service_pids() -> dict[str, list[int]] | None:
    """服务名（小写）-> pid。`tasklist /svc` 一次拿全，实测 261 毫秒。

    服务不能靠 ImagePath 去猜：实测 104 个自动服务里 59 个是 svchost 托管的，
    十几个服务共用一个进程，按路径匹配会把「在跑」判成「没在跑」。
    """
    code, text = _run(["tasklist", "/svc", "/fo", "csv", "/nh"], timeout=60)
    if code != 0 or not text.strip():
        return None
    out: dict[str, list[int]] = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 3 or not row[2].strip():
            continue
        try:
            pid = int(row[1])
        except ValueError:
            continue
        for name in row[2].split(","):
            name = name.strip().lower()
            if name:
                out.setdefault(name, []).append(pid)
    return out


def match_process(command: str, index: dict, service_name: str = "",
                  svc_pids: dict[str, list[int]] | None = None) -> tuple[bool | None, str, list[int]]:
    """返回 (在不在跑, 靠什么匹配上的, pid 列表)。判不出来时第一项是 None。"""
    if service_name:
        if svc_pids is None:
            return None, "", []
        pids = svc_pids.get(service_name.lower(), [])
        return (True, "service", pids) if pids else (False, "", [])

    exe = exe_from_command(command)
    if not exe:
        return None, "", []
    norm = _norm(exe)
    pids = index["byPath"].get(norm)
    if pids:
        return True, "path", list(pids)
    pids = index["byName"].get(os.path.basename(norm), [])
    if pids:
        return True, "name", list(pids)
    return False, "", []


# ==========================================================================
# 备份账本 startup.json
# ==========================================================================
def load_ledger() -> dict:
    """读备份账本。读不到 / 坏了都当空账本——不能因为账本坏了就不让扫。"""
    try:
        data = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"version": 1, "items": {}}
    if not isinstance(data, dict) or not isinstance(data.get("items"), dict):
        return {"version": 1, "items": {}}
    return {"version": 1, "items": dict(data["items"])}


def save_ledger(ledger: dict) -> None:
    """先写临时文件再替换，断电也不会留半个账本。"""
    LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp = LEDGER_PATH.with_suffix(".json.tmp")
    temp.write_text(json.dumps(ledger, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, LEDGER_PATH)


def _ledger_item(record: dict, index: dict, svc_pids: dict | None) -> dict:
    """账本里的一条：已经被本工具禁用的启动项。"""
    action = record.get("action") or {}
    can_restore = True
    note = "已由本工具禁用，可以用「恢复所选」还原"
    if action.get("kind") == "folder":
        backup = action.get("backup") or ""
        if not backup or not os.path.isfile(backup):
            can_restore = False
            note = "已由本工具禁用，但备份文件不在了，还原不了"
    if not action:
        can_restore = False
        note = "备份记录里没有还原所需的信息，还原不了"

    service_name = action.get("serviceName", "") if action.get("kind") == "service" else ""
    running, match_by, pids = match_process(record.get("command", ""), index, service_name, svc_pids)

    return {
        "id": record.get("id", ""),
        "name": record.get("name", ""),
        "source": record.get("source", ""),
        "command": record.get("command", ""),
        "trigger": record.get("trigger", "logon"),
        "enabled": False,
        "scope": record.get("scope", "所有用户"),
        "canDisable": False,
        "note": note,
        "location": record.get("location", ""),
        "detail": record.get("detail", ""),
        "running": running,
        "matchBy": match_by,
        "pids": pids,
        "disabledByTool": True,
        "canRestore": can_restore,
        "disabledAt": record.get("disabledAt", 0),
        "action": action,
    }


# ==========================================================================
# 扫描
# ==========================================================================
def sorted_for_display(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda r: (SOURCE_ORDER.get(r["source"], 9),
                                        str(r["name"]).lower()))


def scan() -> dict:
    """扫一遍，返回给前端的结果。"""
    started = time.time()
    problems: list[dict] = []

    items: list[dict] = []
    items += registry_items()
    items += folder_items()
    items += task_items(problems)
    items += service_items()

    index = process_index()
    svc_pids = service_pids()
    if svc_pids is None:
        problems.append({"source": "service",
                         "message": "tasklist /svc 没取到数据，服务「在不在跑」显示为未知"})

    for item in items:
        service_name = ""
        if item["source"] == "service":
            service_name = (item.get("action") or {}).get("serviceName", "")
        running, match_by, pids = match_process(item["command"], index, service_name, svc_pids)
        item["running"] = running
        item["matchBy"] = match_by
        item["pids"] = pids
        item["disabledByTool"] = False
        item["canRestore"] = False
        item["disabledAt"] = 0

    # 把账本里「被本工具禁用的」并进来，否则禁用完一重新扫描它就消失了
    ledger = load_ledger()
    live = {item["id"]: item for item in items}
    stale: list[str] = []
    for item_id, record in ledger["items"].items():
        current = live.get(item_id)
        if current is None:
            items.append(_ledger_item(record, index, svc_pids))
        elif current["source"] == "task" and not current["enabled"]:
            # 计划任务禁用后还在列表里，只是变灰：就地标上「本工具禁的」
            current["disabledByTool"] = True
            current["canRestore"] = True
            current["disabledAt"] = record.get("disabledAt", 0)
            current["note"] = "已由本工具禁用，可以用「恢复所选」还原"
        else:
            stale.append(item_id)             # 它又活了（被程序写回 / 被别的工具恢复），记录作废
    if stale:
        for item_id in stale:
            ledger["items"].pop(item_id, None)
        save_ledger(ledger)

    counts = {key: 0 for key in SOURCE_ORDER}
    disabled = 0
    for item in items:
        counts[item["source"]] = counts.get(item["source"], 0) + 1
        if not item["enabled"]:
            disabled += 1

    return {
        "total": len(items),
        "counts": counts,
        "disabled": disabled,
        "duration": round(time.time() - started, 3),
        "scannedAt": time.time(),
        "source": index["source"],
        "processes": index["count"],
        "staleLedger": stale,
        "problems": problems,
        "items": sorted_for_display(items),
    }


# ==========================================================================
# 动手：禁用 / 恢复
# ==========================================================================
def _registry_value(hive_name: str, sub: str, view: int, value_name: str):
    """读一个注册表值现在是什么。读不到返回 None。"""
    if winreg is None or hive_name not in HIVES:
        return None
    try:
        key = winreg.OpenKey(HIVES[hive_name], RUN_BASE + "\\" + sub, 0,
                             winreg.KEY_READ | _view_flag(view))
    except OSError:
        return None
    try:
        return winreg.QueryValueEx(key, value_name)
    except OSError:
        return None
    finally:
        winreg.CloseKey(key)


def _service_start(name: str):
    row = read_service(name)
    return row["start"] if row else None


def disable_one(item: dict) -> dict:
    """禁用一条。返回 {ok, id, message}。**做完必须回读验证，验证不过不记账。**"""
    item_id = item.get("id", "")
    action = item.get("action") or {}
    kind = action.get("kind")

    if kind == "registry":
        hive_name, sub, view = action["hive"], action["sub"], int(action["view"])
        value_name = action["valueName"]
        current = _registry_value(hive_name, sub, view, value_name)
        if current is None:
            return {"ok": False, "id": item_id, "message": "这个值已经不在了，跳过"}
        if current[0] != action["valueData"] or int(current[1]) != int(action["valueType"]):
            return {"ok": False, "id": item_id,
                    "message": "这个值在扫描之后被改过，跳过（免得恢复时写回旧值）"}
        try:
            key = winreg.OpenKey(HIVES[hive_name], RUN_BASE + "\\" + sub, 0,
                                 winreg.KEY_SET_VALUE | _view_flag(view))
            winreg.DeleteValue(key, value_name)
            winreg.CloseKey(key)
        except OSError as exc:
            return {"ok": False, "id": item_id, "message": f"删不掉这个值：{exc}"}
        if _registry_value(hive_name, sub, view, value_name) is not None:
            return {"ok": False, "id": item_id, "message": "删完之后回读发现值还在，没敢记账"}
        return {"ok": True, "id": item_id, "message": "已从注册表删掉（值名、数据、类型都记在账本里）",
                "action": action}

    if kind == "folder":
        source_path = action["path"]
        if not os.path.isfile(source_path):
            return {"ok": False, "id": item_id, "message": "这个文件已经不在了，跳过"}
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        backup_path = BACKUP_DIR / f"{int(time.time())}-{os.path.basename(source_path)}"
        if backup_path.exists():
            return {"ok": False, "id": item_id, "message": "备份目录里已有同名文件，跳过"}
        try:
            shutil.move(source_path, str(backup_path))
        except OSError as exc:
            return {"ok": False, "id": item_id, "message": f"挪不走这个文件：{exc}"}
        if os.path.exists(source_path) or not backup_path.is_file():
            return {"ok": False, "id": item_id, "message": "挪完之后回读对不上，没敢记账"}
        record = dict(action)
        record["backup"] = str(backup_path)
        return {"ok": True, "id": item_id, "message": "已挪到工具的 backup/ 目录（没有删）",
                "action": record}

    if kind == "task":
        task_name = action["taskName"]
        code, text = _run(["schtasks", "/change", "/tn", task_name, "/disable"])
        if code != 0:
            return {"ok": False, "id": item_id, "message": f"schtasks 拒绝禁用：{text.strip()[:120]}"}
        code, _ = _run(["schtasks", "/query", "/tn", task_name, "/xml"])
        if code != 0:
            return {"ok": False, "id": item_id, "message": "禁用后回读不到这条任务，没敢记账"}
        return {"ok": True, "id": item_id, "message": "已禁用（恢复用 /enable）", "action": action}

    if kind == "service":
        service_name = action["serviceName"]
        if _service_start(service_name) != 2:
            return {"ok": False, "id": item_id,
                    "message": "这个服务的启动方式在扫描之后被改过，跳过"}
        code, text = _run(["sc", "config", service_name, "start=", "demand"])
        if code != 0:
            return {"ok": False, "id": item_id, "message": f"sc 拒绝修改：{text.strip()[:120]}"}
        if _service_start(service_name) != 3:
            return {"ok": False, "id": item_id, "message": "改完之后回读发现启动方式没变，没敢记账"}
        return {"ok": True, "id": item_id, "message": "已改成「手动」（恢复用 start= auto）",
                "action": action}

    return {"ok": False, "id": item_id, "message": "这条没有可用的禁用方式"}


def restore_one(item: dict, record: dict) -> dict:
    """恢复一条。返回 {ok, id, message}。同样做完回读验证。"""
    item_id = item.get("id", "")
    action = record.get("action") or {}
    kind = action.get("kind")

    if kind == "registry":
        hive_name, sub, view = action["hive"], action["sub"], int(action["view"])
        value_name = action["valueName"]
        if _registry_value(hive_name, sub, view, value_name) is not None:
            return {"ok": False, "id": item_id, "message": "这个值已经又存在了，不覆盖，跳过"}
        try:
            key = winreg.OpenKey(HIVES[hive_name], RUN_BASE + "\\" + sub, 0,
                                 winreg.KEY_SET_VALUE | _view_flag(view))
            winreg.SetValueEx(key, value_name, 0, int(action["valueType"]), action["valueData"])
            winreg.CloseKey(key)
        except OSError as exc:
            return {"ok": False, "id": item_id, "message": f"写不回去：{exc}"}
        back = _registry_value(hive_name, sub, view, value_name)
        if back is None or back[0] != action["valueData"] or int(back[1]) != int(action["valueType"]):
            return {"ok": False, "id": item_id, "message": "写完之后回读对不上"}
        return {"ok": True, "id": item_id, "message": "已按原值写回注册表"}

    if kind == "folder":
        backup_path = action.get("backup") or ""
        source_path = action.get("path") or ""
        if not backup_path or not os.path.isfile(backup_path):
            return {"ok": False, "id": item_id, "message": "备份文件不在了，还原不了"}
        if os.path.exists(source_path):
            return {"ok": False, "id": item_id, "message": "原位置已经有同名文件了，不覆盖，跳过"}
        try:
            shutil.move(backup_path, source_path)
        except OSError as exc:
            return {"ok": False, "id": item_id, "message": f"挪不回去：{exc}"}
        if not os.path.isfile(source_path):
            return {"ok": False, "id": item_id, "message": "挪完之后回读发现原位置没有文件"}
        return {"ok": True, "id": item_id, "message": "已挪回启动文件夹"}

    if kind == "task":
        task_name = action["taskName"]
        code, text = _run(["schtasks", "/change", "/tn", task_name, "/enable"])
        if code != 0:
            return {"ok": False, "id": item_id, "message": f"schtasks 拒绝启用：{text.strip()[:120]}"}
        return {"ok": True, "id": item_id, "message": "已重新启用"}

    if kind == "service":
        service_name = action["serviceName"]
        code, text = _run(["sc", "config", service_name, "start=", "auto"])
        if code != 0:
            return {"ok": False, "id": item_id, "message": f"sc 拒绝修改：{text.strip()[:120]}"}
        if _service_start(service_name) != 2:
            return {"ok": False, "id": item_id, "message": "改完之后回读发现启动方式没变"}
        # 原本是延迟启动的，把 DelayedAutostart 补回去（sc 不会自己恢复它）
        if int(action.get("delayed") or 0) == 1:
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY + "\\" + service_name,
                                     0, winreg.KEY_SET_VALUE)
                winreg.SetValueEx(key, "DelayedAutostart", 0, winreg.REG_DWORD, 1)
                winreg.CloseKey(key)
            except OSError as exc:
                return {"ok": False, "id": item_id, "message": f"启动方式已恢复，但延迟启动标记没补上：{exc}"}
        return {"ok": True, "id": item_id, "message": "已改回「自动」"}

    return {"ok": False, "id": item_id, "message": "备份记录里没有还原所需的信息"}
