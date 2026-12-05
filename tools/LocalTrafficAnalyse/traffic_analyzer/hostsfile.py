"""域名级阻断：把域名解析到 0.0.0.0（Windows hosts 文件）。

为什么需要这个模块
------------------

本工具的主线是"看见"——看见谁在访问、访问了什么、风险在哪。但看见不等于
拦得住：

- **IP 阻断粒度太粗**。同一个站点往往同源托管几十个域名，禁一个 IP 会
  连坐掉无关业务，也会误伤 CDN 上的正常流量。
- **封禁是"事后"的**。等分析器判定某个域名是广告 / 跟踪器时，浏览器的
  请求早就发出去了。
- **防火墙不认域名**。出站规则只能按 IP / 端口 / 程序匹配，表达不了
  "禁 example.com 但放行 example.org"。

hosts 文件是系统自带的、离域名解析最近的那一层：把域名指向 ``0.0.0.0``，
解析阶段就把请求扔掉——连接根本建不起来，也就没有上传任何数据的机会。
所以这里补上"域名级阻断"这一层，和 IP 级防火墙形成互补。

设计要点
--------

- **只碰受管区块**：所有写入都夹在 ``BLOCK_START`` / ``BLOCK_END`` 两行标记
  之间；文件里其它任何一行（用户自己写的、别的工具写的）逐字节保持不变。
- **原子写入**：先写同目录临时文件再 ``os.replace``，写到一半失败也不会
  损坏原文件。
- **写前备份**：首次写入前把原文件复制成 ``<hosts 文件名>.lta.bak``，出了
  问题可以手工回滚；已有备份不覆盖。
- **保留原文件风格**：读写都按二进制探测 BOM 与 UTF-8 可解码性，并保留
  CRLF / LF 换行，不把用户的 hosts 改得面目全非。
- **演练模式**：``dry_run=True`` 只算变更不碰磁盘，方便先看清要改什么。
- **需要管理员权限**：写系统 hosts 必须提权。本模块只动本机文件，不发起
  任何网络请求。
"""

from __future__ import annotations

import codecs
import ipaddress
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .elevation import is_admin as _is_admin

#: Windows 系统 hosts 文件的默认位置
DEFAULT_HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")

#: 受管区块的开始标记行
BLOCK_START = "# >>> LocalTrafficAnalyse managed block >>>"
#: 受管区块的结束标记行
BLOCK_END = "# <<< LocalTrafficAnalyse managed block <<<"

#: 受管区块内单条记录的元数据注释前缀：``# lta-added:<时间戳>|<备注>``
META_PREFIX = "lta-added:"
#: 备份文件后缀（与原文件同目录）
BACKUP_SUFFIX = ".lta.bak"
#: 域名总长度上限
MAX_DOMAIN_LENGTH = 253
#: 单个域名标签（点之间的部分）长度上限
MAX_LABEL_LENGTH = 63
#: 备注长度上限（备注会写进 hosts 文件，不能无限膨胀）
MAX_NOTE_LENGTH = 200

#: 元数据注释的解析规则
_META_RE = re.compile(r"^lta-added:(\d+(?:\.\d+)?)(?:\|(.*))?$")
#: 域名标签的合法字符
_LABEL_RE = re.compile(r"^[a-z0-9-]+$")


class HostsError(Exception):
    """hosts 文件操作失败（校验不通过、权限不足、写入失败等）。"""


@dataclass
class HostsEntry:
    """受管区块里的一条阻断记录。"""

    domain: str
    address: str = "0.0.0.0"
    added_at: float = 0.0
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """转成可 JSON 序列化的条目。"""
        return {
            "domain": self.domain,
            "address": self.address,
            "added_at": self.added_at,
            "note": self.note,
        }


@dataclass
class _Slot:
    """受管区块内的一行：要么是解析出来的条目，要么是原样保留的其它内容。"""

    entry: HostsEntry | None = None
    raw: str = ""


@dataclass
class _FileState:
    """一次读取得到的文件快照。"""

    text: str
    encoding: str
    bom: bytes
    newline: str
    lines: list[str]
    block: tuple[int, int] | None
    slots: list[_Slot]


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------


def _decode(raw: bytes) -> tuple[str, str, bytes]:
    """按二进制内容推断编码，返回 (文本, 编码, BOM 字节)。"""
    if not raw:
        return "", "utf-8", b""
    for bom, encoding in (
        (codecs.BOM_UTF8, "utf-8"),
        (codecs.BOM_UTF16_LE, "utf-16-le"),
        (codecs.BOM_UTF16_BE, "utf-16-be"),
    ):
        if not raw.startswith(bom):
            continue
        body = raw[len(bom):]
        for candidate in (encoding, "utf-8", "cp936", "latin-1"):
            try:
                return body.decode(candidate), candidate, bom
            except (UnicodeDecodeError, LookupError):
                continue
        # BOM 疑似误判，落到无 BOM 分支重新处理
        break
    for candidate in ("utf-8", "cp936", "cp1252", "latin-1"):
        try:
            return raw.decode(candidate), candidate, b""
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace"), "utf-8", b""


def _detect_newline(text: str) -> str:
    """推断文件主导的换行风格（CRLF / LF），默认 CRLF。"""
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    if lf and lf > crlf:
        return "\n"
    return "\r\n"


def _sanitize_note(note: Any) -> str:
    """备注要写进 hosts 文件的一行里，去掉换行与制表符并限制长度。"""
    text = str(note or "").replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()
    return text[:MAX_NOTE_LENGTH]


def _normalize_domain(value: Any) -> str:
    """校验并规范化域名；不合法直接抛 HostsError（消息里带出具体域名）。"""
    text = str(value if value is not None else "").strip().lower()
    if not text:
        raise HostsError("域名为空，无法阻断")
    if len(text) > MAX_DOMAIN_LENGTH:
        raise HostsError(
            f"域名不合法（长度 {len(text)} 超过上限 {MAX_DOMAIN_LENGTH}）：{text}"
        )
    if "/" in text or "\\" in text:
        raise HostsError(f"域名不合法（不能包含路径分隔符）：{text}")
    if "*" in text:
        raise HostsError(f"域名不合法（不支持通配符）：{text}")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        raise HostsError(f"域名不合法（不能是 IP 地址）：{text}")
    if "." not in text:
        raise HostsError(f"域名不合法（必须包含点，不能是裸主机名）：{text}")
    for label in text.split("."):
        if not label:
            raise HostsError(f"域名不合法（存在空的标签）：{text}")
        if len(label) > MAX_LABEL_LENGTH:
            raise HostsError(
                f"域名不合法（单个标签超过 {MAX_LABEL_LENGTH} 字符）：{text}"
            )
        if label.startswith("-") or label.endswith("-"):
            raise HostsError(f"域名不合法（标签不能以 - 开头或结尾）：{text}")
        if not _LABEL_RE.match(label):
            raise HostsError(
                f"域名不合法（只允许字母、数字、连字符和点）：{text}"
            )
    return text


def _normalize_address(value: Any) -> str:
    """校验阻断地址，必须是合法 IP 字面量。"""
    text = str(value if value is not None else "").strip()
    if not text:
        raise HostsError("阻断地址不能为空")
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise HostsError(f"阻断地址不合法（必须是合法 IP）：{text}") from exc
    return str(address)


def _parse_entry_line(line: str) -> HostsEntry | None:
    """把受管区块内的一行解析成条目；不是条目返回 None。"""
    body = line.split("#", 1)[0].strip()
    if not body:
        return None
    parts = body.split()
    if len(parts) < 2:
        return None
    address, domain = parts[0], parts[1].strip().lower()
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if "." not in domain:
        return None
    for label in domain.split("."):
        if not label or not _LABEL_RE.match(label):
            return None
        if label.startswith("-") or label.endswith("-"):
            return None
    added_at = 0.0
    note = ""
    if "#" in line:
        comment = line.split("#", 1)[1].strip()
        match = _META_RE.match(comment)
        if match:
            try:
                added_at = float(match.group(1))
            except ValueError:
                added_at = 0.0
            note = (match.group(2) or "").strip()
        else:
            # 用户在区块里手写的普通注释，按备注保留
            note = comment
    return HostsEntry(
        domain=domain,
        address=str(parsed),
        added_at=added_at,
        note=note,
    )


def _render_entry(entry: HostsEntry) -> str:
    """把一条条目渲染成 hosts 文件里的一行。"""
    comment = f"{META_PREFIX}{entry.added_at:.1f}"
    note = _sanitize_note(entry.note)
    if note:
        comment = f"{comment}|{note}"
    return f"{entry.address} {entry.domain} # {comment}"


class HostsBlocker:
    """域名级阻断器：管理 Windows hosts 文件里的受管区块。

    只改 ``BLOCK_START`` / ``BLOCK_END`` 之间的内容，区块之外的每一行都
    逐字节保持不变。
    """

    def __init__(self, path: Path | str | None = None, dry_run: bool = False) -> None:
        self._path = Path(path) if path is not None else DEFAULT_HOSTS_PATH
        self._dry_run = bool(dry_run)
        self._lock = threading.RLock()

    # -- 基本信息 -----------------------------------------------------------
    @property
    def path(self) -> Path:
        """受管的 hosts 文件路径。"""
        with self._lock:
            return self._path

    def exists(self) -> bool:
        """hosts 文件是否存在。"""
        with self._lock:
            return self._path.is_file()

    def is_admin(self) -> bool:
        """当前进程是否具备管理员权限（写 hosts 需要）。"""
        return _is_admin()

    def _needs_admin(self) -> bool:
        """目标是不是系统 hosts（系统 hosts 必须提权才能写）。"""
        try:
            target = os.path.normcase(os.path.abspath(str(self._path)))
            default = os.path.normcase(os.path.abspath(str(DEFAULT_HOSTS_PATH)))
            if target == default:
                return True
            system_dir = os.path.normcase(
                os.path.abspath(str(DEFAULT_HOSTS_PATH.parent))
            )
            return target.startswith(system_dir + os.sep)
        except Exception:
            return False

    def _writable(self) -> bool:
        """当前状态能否写入（只判断，不落盘）。"""
        if self._needs_admin() and not self.is_admin():
            return False
        if self._path.is_file():
            return os.access(str(self._path), os.W_OK)
        parent = self._path.parent
        return parent.is_dir() and os.access(str(parent), os.W_OK)

    # -- 读取 ---------------------------------------------------------------
    def _read_bytes(self) -> bytes:
        try:
            return self._path.read_bytes()
        except FileNotFoundError:
            return b""
        except OSError as exc:
            raise HostsError(f"读取 hosts 文件失败：{exc}") from exc

    def _load_state(self) -> _FileState:
        """读取文件并定位受管区块。"""
        raw = self._read_bytes()
        text, encoding, bom = _decode(raw)
        lines = text.splitlines(keepends=True)
        newline = _detect_newline(text)

        block: tuple[int, int] | None = None
        start = -1
        for index, line in enumerate(lines):
            if line.strip() == BLOCK_START:
                start = index
                break
        if start >= 0:
            end = -1
            for index in range(start + 1, len(lines)):
                if lines[index].strip() == BLOCK_END:
                    end = index
                    break
            if end < 0:
                raise HostsError(
                    f"hosts 文件中的受管区块缺少结束标记（{BLOCK_END}），"
                    "请手动修复后再试，以免破坏其它内容"
                )
            block = (start, end)

        slots: list[_Slot] = []
        if block is not None:
            seen: set[str] = set()
            for line in lines[block[0] + 1:block[1]]:
                body = line.rstrip("\r\n")
                entry = _parse_entry_line(body)
                if entry is None:
                    # 区块里认不出来的行原样保留，不擅自丢弃
                    slots.append(_Slot(raw=body))
                    continue
                if entry.domain in seen:
                    # 同一个域名只保留一条，重复的直接丢掉
                    continue
                seen.add(entry.domain)
                slots.append(_Slot(entry=entry))
        return _FileState(
            text=text,
            encoding=encoding,
            bom=bom,
            newline=newline,
            lines=lines,
            block=block,
            slots=slots,
        )

    def read_entries(self) -> list[HostsEntry]:
        """读取受管区块内的条目（按文件顺序）。"""
        with self._lock:
            state = self._load_state()
            return [slot.entry for slot in state.slots if slot.entry is not None]

    def list(self) -> list[dict[str, Any]]:
        """``read_entries`` 的字典形式。"""
        with self._lock:
            return [entry.to_dict() for entry in self.read_entries()]

    def status(self) -> dict[str, Any]:
        """受管区块的整体状态。"""
        with self._lock:
            entries = self.read_entries()
            exists = self._path.is_file()
            admin = self.is_admin()
            writable = self._writable()
            if not exists:
                detail = f"hosts 文件不存在：{self._path}（首次阻断时自动创建）"
            elif self._needs_admin() and not admin:
                detail = "写 hosts 需要管理员权限，当前进程权限不足"
            else:
                detail = f"受管区块共 {len(entries)} 条阻断记录"
            return {
                "path": str(self._path),
                "exists": exists,
                "admin": admin,
                "dry_run": self._dry_run,
                "count": len(entries),
                "entries": [entry.to_dict() for entry in entries],
                "writable": writable,
                "detail": detail,
            }

    # -- 写入 ---------------------------------------------------------------
    def _validate_domains(self, domains: Any) -> list[str]:
        """校验域名列表，返回去重后的规范域名。"""
        if domains is None:
            return []
        if isinstance(domains, str):
            domains = [domains]
        result: list[str] = []
        seen: set[str] = set()
        for item in domains:
            domain = _normalize_domain(item)
            if domain not in seen:
                seen.add(domain)
                result.append(domain)
        return result

    def _check_permission(self) -> None:
        """写系统 hosts 前检查权限。"""
        if not self._needs_admin() or self.is_admin():
            return
        raise HostsError(
            "修改 Windows hosts 文件需要管理员权限，请点击侧栏的「以管理员身份重启」授权后再试"
        )

    def _compose(self, state: _FileState, slots: list[_Slot]) -> str:
        """把新的区块内容拼回整份文件文本。"""
        newline = state.newline
        if state.block is None:
            lines = list(state.lines)
            if lines and not lines[-1].endswith(("\n", "\r")):
                # 追加内容前必须先把最后一行收尾，否则会和区块粘在一起
                lines[-1] = lines[-1] + newline
            out = lines
            out.append(BLOCK_START + newline)
            for slot in slots:
                out.append(self._render_slot(slot) + newline)
            out.append(BLOCK_END + newline)
            return "".join(out)

        start, end = state.block
        out = list(state.lines[:start + 1])
        for slot in slots:
            out.append(self._render_slot(slot) + newline)
        out.extend(state.lines[end:])
        text = "".join(out)
        if not text.endswith(("\n", "\r")):
            text += newline
        return text

    @staticmethod
    def _render_slot(slot: _Slot) -> str:
        if slot.entry is None:
            return slot.raw
        return _render_entry(slot.entry)

    def _backup(self) -> None:
        """首次写入前备份原文件（已有备份不覆盖）。"""
        backup = self._path.with_name(self._path.name + BACKUP_SUFFIX)
        if backup.exists() or not self._path.is_file():
            return
        try:
            data = self._path.read_bytes()
        except OSError as exc:
            raise HostsError(f"备份 hosts 文件失败：{exc}") from exc
        try:
            backup.write_bytes(data)
        except OSError as exc:
            raise HostsError(f"写入备份文件 {backup} 失败：{exc}") from exc

    def _atomic_write(self, data: bytes) -> None:
        """同目录临时文件 + ``os.replace`` 原子覆盖。"""
        path = self._path
        parent = path.parent
        temp_name = ""
        try:
            parent.mkdir(parents=True, exist_ok=True)
            handle_fd, temp_name = tempfile.mkstemp(
                prefix=path.name + ".lta.", suffix=".tmp", dir=str(parent)
            )
            with os.fdopen(handle_fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, str(path))
            temp_name = ""
        except PermissionError as exc:
            raise HostsError(
                f"没有写入 hosts 文件的权限（需要管理员权限）：{exc}"
            ) from exc
        except OSError as exc:
            raise HostsError(f"写入 hosts 文件失败：{exc}") from exc
        finally:
            if temp_name and os.path.exists(temp_name):
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

    def _commit(self, state: _FileState, slots: list[_Slot]) -> None:
        """备份 + 原子写盘。"""
        text = self._compose(state, slots)
        try:
            data = state.bom + text.encode(state.encoding)
        except (UnicodeEncodeError, LookupError) as exc:
            raise HostsError(
                f"内容无法用 {state.encoding} 编码写入 hosts 文件：{exc}"
            ) from exc
        self._backup()
        self._atomic_write(data)

    # -- 阻断 / 解除 ---------------------------------------------------------
    def block(
        self,
        domains: list[str],
        address: str = "0.0.0.0",
        note: str = "",
    ) -> dict[str, Any]:
        """把域名指向指定地址（默认 ``0.0.0.0``）以阻断访问。

        重复阻断同一域名视为更新地址与备注，不会产生重复行。
        """
        with self._lock:
            targets = self._validate_domains(domains)
            addr = _normalize_address(address)
            note_text = _sanitize_note(note)
            if not targets:
                return {
                    "ok": True, "changed": [], "removed": [],
                    "detail": "没有需要阻断的域名", "dry_run": self._dry_run,
                }

            state = self._load_state()
            slots = state.slots
            changed: list[str] = []
            added = 0
            updated = 0
            for domain in targets:
                target_slot = None
                for slot in slots:
                    if slot.entry is not None and slot.entry.domain == domain:
                        target_slot = slot
                        break
                if target_slot is None or target_slot.entry is None:
                    slots.append(
                        _Slot(
                            entry=HostsEntry(
                                domain=domain,
                                address=addr,
                                added_at=time.time(),
                                note=note_text,
                            )
                        )
                    )
                    changed.append(domain)
                    added += 1
                    continue
                entry = target_slot.entry
                if entry.address != addr or entry.note != note_text:
                    entry.address = addr
                    entry.note = note_text
                    changed.append(domain)
                    updated += 1

            if not changed:
                return {
                    "ok": True, "changed": [], "removed": [],
                    "detail": f"{len(targets)} 个域名已处于阻断状态，文件未改动",
                    "dry_run": self._dry_run,
                }

            if self._dry_run:
                detail = (
                    f"演练模式：未写入磁盘，将新增 {added} 个、更新 {updated} 个域名"
                )
                if self._needs_admin() and not self.is_admin():
                    detail += "（实际写入系统 hosts 需要管理员权限）"
                return {
                    "ok": True, "changed": list(changed), "removed": [],
                    "detail": detail, "dry_run": True,
                }

            self._check_permission()
            self._commit(state, slots)
            total = sum(1 for slot in slots if slot.entry is not None)
            detail = (
                f"已写入受管区块：新增 {added} 个、更新 {updated} 个，"
                f"当前共 {total} 条阻断记录"
            )
            return {
                "ok": True, "changed": list(changed), "removed": [],
                "detail": detail, "dry_run": False,
            }

    def unblock(self, domains: list[str]) -> dict[str, Any]:
        """解除阻断（域名不存在时不报错，只是没有可移除的记录）。"""
        with self._lock:
            targets = self._validate_domains(domains)
            if not targets:
                return {
                    "ok": True, "changed": [], "removed": [],
                    "detail": "没有需要解除的域名", "dry_run": self._dry_run,
                }
            wanted = set(targets)
            state = self._load_state()
            removed: list[str] = []
            kept: list[_Slot] = []
            for slot in state.slots:
                if slot.entry is not None and slot.entry.domain in wanted:
                    removed.append(slot.entry.domain)
                    continue
                kept.append(slot)
            if not removed:
                return {
                    "ok": True, "changed": [], "removed": [],
                    "detail": "受管区块里没有这些域名，无需改动",
                    "dry_run": self._dry_run,
                }
            if self._dry_run:
                return {
                    "ok": True, "changed": [], "removed": list(removed),
                    "detail": f"演练模式：未写入磁盘，将移除 {len(removed)} 条记录",
                    "dry_run": True,
                }
            self._check_permission()
            self._commit(state, kept)
            return {
                "ok": True, "changed": [], "removed": list(removed),
                "detail": f"已移除 {len(removed)} 条阻断记录",
                "dry_run": False,
            }

    def clear(self) -> dict[str, Any]:
        """清空整个受管区块（区块之外的行不动）。"""
        with self._lock:
            state = self._load_state()
            removed = [
                slot.entry.domain
                for slot in state.slots
                if slot.entry is not None
            ]
            if not removed:
                return {
                    "ok": True, "changed": [], "removed": [],
                    "detail": "受管区块已经是空的，无需改动",
                    "dry_run": self._dry_run,
                }
            if self._dry_run:
                return {
                    "ok": True, "changed": [], "removed": list(removed),
                    "detail": f"演练模式：未写入磁盘，将清空 {len(removed)} 条记录",
                    "dry_run": True,
                }
            self._check_permission()
            self._commit(state, [])
            return {
                "ok": True, "changed": [], "removed": list(removed),
                "detail": f"已清空受管区块，移除 {len(removed)} 条阻断记录",
                "dry_run": False,
            }
