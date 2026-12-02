"""数据包解析与协议识别。

本模块不导入 Scapy：抓包由 capture.py 负责，解析完全基于原始字节，
因此可以在没有管理员权限、没有安装 Scapy 的环境中单独测试。
"""

from __future__ import annotations

import collections
import datetime
import ipaddress
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any

try:  # psutil 是可选依赖，仅用于方向判断与进程关联
    import psutil
except Exception:  # pragma: no cover - 环境缺少 psutil 时静默降级
    psutil = None

from .fingerprint import http_fingerprint, tls_fingerprint
from .dnshistory import DnsHistory


LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_RARP = 0x8035
ETHERTYPE_IPV6 = 0x86DD
VLAN_TYPES = {0x8100, 0x88A8, 0x9100}
KNOWN_ETHERTYPES = {
    0x0800, 0x0806, 0x8035, 0x86DD,
    0x8100, 0x88A8, 0x9100,
    0x8847, 0x8848, 0x8863, 0x8864, 0x886F,
    0x888E, 0x88CC, 0x88F7, 0x8906, 0x8914,
    0x22F0, 0x22F3, 0x22EA,
}
ARPHRD_TYPES = {0, 1, 6, 772, 65534, 803}
ARPHRD_LINUX_SLL = 772

IP_PROTOCOLS = {
    0: "IPv6-HOPOPT",
    1: "ICMP",
    2: "IGMP",
    4: "IP-in-IP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    43: "IPv6-Route",
    44: "IPv6-Frag",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    59: "IPv6-NoNxt",
    60: "IPv6-Opts",
    89: "OSPF",
    103: "PIM",
    112: "VRRP",
    132: "SCTP",
}

# 常见代理端口只作为“可能代理”提示，不能据此断定一定是代理。
PROXY_PORT_HINTS = {
    1080: "SOCKS", 1081: "SOCKS", 10808: "SOCKS", 10809: "HTTP 代理",
    3128: "HTTP 代理", 8080: "HTTP 代理", 8081: "HTTP 代理", 8118: "HTTP 代理",
    8888: "HTTP 代理", 8889: "HTTP 代理", 7890: "HTTP 代理", 7891: "HTTP 代理",
    7897: "HTTP 代理", 9050: "TOR", 9150: "TOR",
}

DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC",
    48: "DNSKEY", 52: "TLSA", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA",
}

TLS_RECORD_TYPES = {
    20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake",
    23: "ApplicationData", 24: "Heartbeat",
}
TLS_VERSIONS = {
    0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
    0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}
TLS_HANDSHAKES = {
    1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket",
    8: "EncryptedExtensions", 11: "Certificate", 12: "ServerKeyExchange",
    13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify",
    16: "ClientKeyExchange", 20: "Finished",
}

HTTP_METHODS = {
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE",
    "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK",
    "UNLOCK", "SEARCH", "REPORT",
}

WELL_KNOWN_SERVER_MAX = 1024

_HEX_ASCII = bytes(range(32, 127))


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("!H", data, offset)[0]


def _mac(value: bytes) -> str:
    if len(value) != 6:
        return ""
    return ":".join(f"{b:02x}" for b in value)


def _ipv6(value: bytes) -> str:
    try:
        return socket.inet_ntop(socket.AF_INET6, value)
    except (OSError, ValueError):
        return ""


def _dns_name(data: bytes, offset: int, depth: int = 0) -> tuple[str | None, int]:
    """解析（可能被压缩的）DNS 名称，带完整边界与环路保护。"""
    labels: list[str] = []
    pos = offset
    jumped = False
    total = 0
    while True:
        if pos >= len(data):
            return None, offset
        length = data[pos]
        if length == 0:
            pos += 1
            if not jumped:
                offset = pos
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                return None, offset
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                offset = pos + 2
                jumped = True
            if depth > 8 or pointer >= len(data):
                return None, offset
            suffix, _ = _dns_name(data, pointer, depth + 1)
            if suffix:
                labels.append(suffix)
            return ".".join(labels), offset
        if length > 63:
            return None, offset
        pos += 1
        if pos + length > len(data):
            return None, offset
        labels.append(data[pos:pos + length].decode("latin-1"))
        pos += length
        total += length + 1
        if total > 255:
            return None, offset
    return ".".join(labels), offset


@dataclass
class ParseResult:
    linktype: int = LINKTYPE_ETHERNET
    src_mac: str = ""
    dst_mac: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    sport: int | None = None
    dport: int | None = None
    ip_version: int = 0
    transport: str = "—"
    app: str = "—"
    summary: str = ""
    proxy_type: str = ""
    proxy_target: str = ""
    proxy_confidence: str = ""
    app_domain: str = ""
    app_domain_source: str = ""
    direction: str = ""
    domain_answers: list[tuple[str, str]] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class LinkInfo:
    linktype: int
    offset: int
    ethertype: int
    src_mac: str = ""
    dst_mac: str = ""
    vlan: list[int] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 链路层
# ---------------------------------------------------------------------------

def _detect_link(raw: bytes) -> LinkInfo | None:
    if len(raw) >= 20:
        # Linux SLL2（"any" 设备）
        proto = _u16(raw, 0)
        if (
            proto in KNOWN_ETHERTYPES
            and _u16(raw, 8) in ARPHRD_TYPES
            and raw[10] <= 4
            and raw[11] <= 8
        ):
            mac = _mac(raw[12:18]) if raw[11] == 6 else ""
            return LinkInfo(LINKTYPE_LINUX_SLL2, 20, proto, src_mac=mac)

    if len(raw) >= 16:
        # Linux SLL
        if (
            _u16(raw, 0) <= 4
            and _u16(raw, 2) in ARPHRD_TYPES
            and _u16(raw, 4) in (0, 6, 8)
            and _u16(raw, 14) in KNOWN_ETHERTYPES
        ):
            mac = _mac(raw[6:12]) if _u16(raw, 4) == 6 else ""
            return LinkInfo(LINKTYPE_LINUX_SLL, 16, _u16(raw, 14), src_mac=mac)

    if len(raw) >= 4:
        # BSD/macOS 回环头：4 字节地址族
        for fmt in ("<I", ">I"):
            family = struct.unpack_from(fmt, raw, 0)[0]
            if family in (2, 10, 24, 28, 30) and len(raw) > 4 and (raw[4] >> 4) in (4, 6):
                ethertype = ETHERTYPE_IPV4 if raw[4] >> 4 == 4 else ETHERTYPE_IPV6
                return LinkInfo(LINKTYPE_NULL, 4, ethertype)

    if len(raw) >= 14:
        ethertype = _u16(raw, 12)
        if ethertype in KNOWN_ETHERTYPES:
            offset = 14
            vlans: list[int] = []
            guard = 0
            while ethertype in VLAN_TYPES and len(raw) >= offset + 4 and guard < 4:
                vlans.append(_u16(raw, offset) & 0x0FFF)
                ethertype = _u16(raw, offset + 2)
                offset += 4
                guard += 1
            return LinkInfo(
                LINKTYPE_ETHERNET, offset, ethertype,
                src_mac=_mac(raw[6:12]), dst_mac=_mac(raw[0:6]), vlan=vlans,
            )

    if raw[0] >> 4 == 4:
        return LinkInfo(LINKTYPE_RAW, 0, ETHERTYPE_IPV4)
    if raw[0] >> 4 == 6:
        return LinkInfo(LINKTYPE_RAW, 0, ETHERTYPE_IPV6)

    # 兜底：其余长度足够的帧按以太网处理，保证未知 EtherType 也不丢包
    if len(raw) >= 14:
        return LinkInfo(
            LINKTYPE_ETHERNET, 14, _u16(raw, 12),
            src_mac=_mac(raw[6:12]), dst_mac=_mac(raw[0:6]),
        )
    return None


def format_hex(data: bytes, limit: int = 4096) -> tuple[str, bool]:
    """生成带偏移与 ASCII 列的十六进制文本。"""
    view = data[:limit]
    lines = []
    for offset in range(0, len(view), 16):
        chunk = view[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        text_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part:<47}  |{text_part}|")
    truncated = len(data) > limit
    if truncated:
        lines.append(f"…… 仅显示前 {limit} 字节（共 {len(data)} 字节）")
    return "\n".join(lines), truncated


# ---------------------------------------------------------------------------
# 应用层解析
# ---------------------------------------------------------------------------

def parse_dns(payload: bytes, tcp: bool = False) -> dict[str, Any] | None:
    msg = payload
    if tcp:
        if len(payload) < 14:
            return None
        length = _u16(payload, 0)
        msg = payload[2:2 + length]
    if len(msg) < 12:
        return None
    try:
        ident, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", msg, 0)
    except struct.error:
        return None
    if qdcount > 64:
        return None
    pos = 12
    questions: list[tuple[str, int]] = []
    for _ in range(qdcount):
        name, pos = _dns_name(msg, pos)
        if name is None or pos + 4 > len(msg):
            return None
        try:
            qtype, _qclass = struct.unpack_from("!HH", msg, pos)
        except struct.error:
            return None
        pos += 4
        questions.append((name, qtype))

    records: list[dict[str, Any]] = []
    for _ in range(min(ancount, 32)):
        name, pos = _dns_name(msg, pos)
        if name is None or pos + 10 > len(msg):
            break
        try:
            rtype, _rclass, ttl, rdlen = struct.unpack_from("!HHIH", msg, pos)
        except struct.error:
            break
        pos += 10
        if pos + rdlen > len(msg):
            break
        value = ""
        if rtype == 1 and rdlen == 4:
            value = socket.inet_ntoa(msg[pos:pos + 4])
        elif rtype == 28 and rdlen == 16:
            value = _ipv6(msg[pos:pos + 16])
        elif rtype == 5:
            cname, _ = _dns_name(msg, pos)
            value = cname or ""
        records.append({
            "name": name,
            "type": rtype,
            "value": value,
            "ttl": ttl,
        })
        pos += rdlen

    return {
        "id": ident,
        "response": bool(flags & 0x8000),
        "rcode": flags & 0x000F,
        "questions": questions,
        "answers": ancount,
        "authority": nscount,
        "additional": arcount,
        "records": records,
    }


def _parse_sni(hello: bytes) -> str:
    try:
        pos = 34  # legacy_version(2) + random(32)
        sid_len = hello[pos]
        pos += 1 + sid_len
        cs_len = _u16(hello, pos)
        pos += 2 + cs_len
        comp_len = hello[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hello):
            return ""
        ext_total = _u16(hello, pos)
        pos += 2
        end = min(len(hello), pos + ext_total)
        while pos + 4 <= end:
            etype = _u16(hello, pos)
            elen = _u16(hello, pos + 2)
            pos += 4
            if pos + elen > end:
                return ""
            if etype == 0:
                data = hello[pos:pos + elen]
                if len(data) < 5:
                    return ""
                list_len = _u16(data, 0)
                if list_len + 2 > len(data) or data[2] != 0:
                    return ""
                name_len = _u16(data, 3)
                if 5 + name_len > len(data) or name_len == 0:
                    return ""
                return data[5:5 + name_len].decode("ascii", "ignore")
            pos += elen
    except (IndexError, struct.error, ValueError):
        return ""
    return ""


def parse_tls(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 5:
        return None
    if payload[0] not in TLS_RECORD_TYPES:
        return None
    version = _u16(payload, 1)
    if version not in TLS_VERSIONS:
        return None
    try:
        length = _u16(payload, 3)
    except struct.error:
        return None
    body = payload[5:5 + length] if length else b""
    info: dict[str, Any] = {
        "record": TLS_RECORD_TYPES[payload[0]],
        "version": TLS_VERSIONS[version],
        "handshake": "",
        "sni": "",
        "profile": {},
    }
    if payload[0] == 22 and len(body) >= 4:
        hs_type = body[0]
        hs_len = int.from_bytes(body[1:4], "big")
        info["handshake"] = TLS_HANDSHAKES.get(hs_type, f"Handshake({hs_type})")
        if hs_type == 1:
            hello = body[4:4 + hs_len]
            info["sni"] = _parse_sni(hello)
            if info["sni"]:
                info["version"] = "TLS 1.2/1.3"
            try:
                info["profile"] = tls_fingerprint(hello)
            except Exception:
                info["profile"] = {}
    return info


def parse_http(payload: bytes) -> dict[str, Any] | None:
    if not payload:
        return None
    head = payload[:16384]
    text = head.decode("latin-1")
    lines = text.splitlines()
    if not lines:
        return None
    first = lines[0].strip()
    if len(first) < 8 or len(first) > 8192:
        return None
    parts = first.split(" ")
    info: dict[str, Any] = {
        "kind": "", "method": "", "uri": "", "version": "", "host": "", "status": 0,
        "user_agent": "", "header_names": [], "fingerprint": {},
    }

    if len(parts) == 3 and parts[0] in HTTP_METHODS and parts[2].upper().startswith("HTTP/"):
        info.update(kind="request", method=parts[0], uri=parts[1], version=parts[2])
    elif parts[0].upper().startswith("HTTP/") and len(parts) >= 2 and parts[1][:3].isdigit():
        info.update(kind="response", version=parts[0], status=int(parts[1][:3]))
    else:
        return None

    for line in lines[1:64]:
        if not line.strip():
            break
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        name = key.strip().lower()
        if name == "host" and not info["host"]:
            info["host"] = value.strip()[:255]
        elif name == "user-agent":
            info["user_agent"] = value.strip()[:512]
        if name not in info["header_names"]:
            info["header_names"].append(name)

    if info["kind"] == "request" and not info["host"] and "://" in info["uri"]:
        try:
            host_part = info["uri"].split("://", 1)[1].split("/", 1)[0]
            info["host"] = host_part[:255]
        except Exception:
            pass
    if info["kind"] == "request":
        try:
            info["fingerprint"] = http_fingerprint(
                info.get("user_agent", ""), info.get("header_names", [])
            )
        except Exception:
            info["fingerprint"] = {}
    return info


def _socks5_target(payload: bytes) -> str:
    atyp = payload[3]
    try:
        if atyp == 1 and len(payload) >= 10:
            return f"{socket.inet_ntoa(payload[4:8])}:{_u16(payload, 8)}"
        if atyp == 3 and len(payload) >= 5:
            length = payload[4]
            if len(payload) >= 5 + length + 2:
                host = payload[5:5 + length].decode("latin-1")
                return f"{host}:{_u16(payload, 5 + length)}"
        if atyp == 4 and len(payload) >= 22:
            return f"[{_ipv6(payload[4:20])}]:{_u16(payload, 20)}"
    except (struct.error, UnicodeDecodeError):
        return ""
    return ""


def detect_proxy(payload: bytes) -> dict[str, str] | None:
    """识别 SOCKS4/5 与 HTTP CONNECT，仅基于载荷特征。"""
    if not payload:
        return None
    first = payload[0]

    if first == 0x05 and len(payload) >= 3:
        methods = payload[1]
        if 1 <= methods <= 16 and len(payload) == 2 + methods and all(b <= 0xFF for b in payload[2:2 + methods]):
            return {"app": "SOCKS5", "target": "", "confidence": "possible", "stage": "greeting"}
        if payload[1] in (1, 2, 3) and payload[2] == 0 and len(payload) >= 10:
            target = _socks5_target(payload)
            if target:
                verb = {1: "CONNECT", 2: "BIND", 3: "UDP ASSOCIATE"}.get(payload[1], "CMD")
                return {
                    "app": "SOCKS5",
                    "target": target,
                    "confidence": "confirmed",
                    "stage": f"request:{verb}",
                }

    if first == 0x04 and len(payload) >= 9 and payload[1] in (1, 2):
        port = _u16(payload, 2)
        ip = socket.inet_ntoa(payload[4:8])
        if payload[4:7] == b"\x00\x00\x00" and payload[7] != 0:
            end = payload.find(b"\x00", 8)
            if end > 8:
                host = payload[8:end].decode("latin-1")
                return {
                    "app": "SOCKS4",
                    "target": f"{host}:{port}",
                    "confidence": "confirmed",
                    "stage": "request:CONNECT",
                }
        if ip != "0.0.0.0":
            return {
                "app": "SOCKS4",
                "target": f"{ip}:{port}",
                "confidence": "confirmed",
                "stage": "request:CONNECT",
            }

    head = payload[:8].upper()
    if head.startswith(b"CONNECT "):
        line = payload[:1024].decode("latin-1").splitlines()[0]
        pieces = line.split()
        if len(pieces) >= 2 and ":" in pieces[1]:
            return {
                "app": "HTTP CONNECT",
                "target": pieces[1][:255],
                "confidence": "confirmed",
                "stage": "connect",
            }
    return None


# ---------------------------------------------------------------------------
# 网络层 / 传输层
# ---------------------------------------------------------------------------

def _parse_arp(raw: bytes, offset: int, res: ParseResult) -> None:
    res.transport = "ARP"
    if len(raw) < offset + 8:
        res.summary = "ARP 数据包（头部截断）"
        return
    try:
        _htype, _ptype, hlen, plen, op = struct.unpack_from("!HHBBH", raw, offset)
    except struct.error:
        res.summary = "ARP 数据包（头部截断）"
        return
    res.details["arp_op"] = "request" if op == 1 else ("reply" if op == 2 else str(op))
    base = offset + 8
    if hlen != 6 or plen != 4 or len(raw) < base + 20:
        res.summary = f"ARP 操作 {op}"
        return
    sha = _mac(raw[base:base + 6])
    spa = socket.inet_ntoa(raw[base + 6:base + 10])
    tha = _mac(raw[base + 10:base + 16])
    tpa = socket.inet_ntoa(raw[base + 16:base + 20])
    res.details.update({
        "arp_sender_mac": sha,
        "arp_sender_ip": spa,
        "arp_target_mac": tha,
        "arp_target_ip": tpa,
    })
    res.src_ip = spa
    res.dst_ip = tpa
    if op == 1:
        res.summary = f"ARP 请求：谁是 {tpa}？告诉 {spa}"
    elif op == 2:
        res.summary = f"ARP 应答：{spa} 位于 {sha}"
        res.dst_mac = res.dst_mac or tha
    else:
        res.summary = f"ARP 操作 {op}：{spa} → {tpa}"


def _parse_ipv4(raw: bytes, offset: int, res: ParseResult) -> None:
    if len(raw) < offset + 20:
        res.summary = "IPv4 数据包（头部截断）"
        return
    first = raw[offset]
    ihl = (first & 0x0F) * 4
    if ihl < 20 or len(raw) < offset + ihl:
        res.summary = "IPv4 数据包（头部长度非法）"
        return
    try:
        total_len = _u16(raw, offset + 2)
        ident = _u16(raw, offset + 4)
        frag_field = _u16(raw, offset + 6)
        ttl = raw[offset + 8]
        proto = raw[offset + 9]
    except struct.error:
        res.summary = "IPv4 数据包（头部截断）"
        return

    res.ip_version = 4
    res.src_ip = socket.inet_ntoa(raw[offset + 12:offset + 16])
    res.dst_ip = socket.inet_ntoa(raw[offset + 16:offset + 20])
    res.details["ttl"] = ttl
    res.details["ip_id"] = ident
    frag_offset = (frag_field & 0x1FFF) * 8
    more_fragments = bool(frag_field & 0x2000)
    if frag_offset or more_fragments:
        res.details["ip_fragmented"] = True

    end = len(raw)
    if total_len >= ihl:
        end = min(end, offset + total_len)
    elif total_len:
        res.details["malformed"] = True

    name = IP_PROTOCOLS.get(proto, f"IP({proto})")
    res.transport = name

    if frag_offset:
        res.summary = f"{name} 分片（偏移 {frag_offset}）"
        res.app = "—"
        return

    l4 = offset + ihl
    if proto == 6:
        _parse_tcp(raw, l4, end, res)
    elif proto == 17:
        _parse_udp(raw, l4, end, res)
    elif proto == 1:
        _parse_icmp(raw, l4, end, res, v6=False)
    else:
        res.summary = f"{name} 数据包 len={max(0, end - l4)}"
        res.details["protocol_number"] = proto


def _parse_ipv6(raw: bytes, offset: int, res: ParseResult) -> None:
    if len(raw) < offset + 40:
        res.summary = "IPv6 数据包（头部截断）"
        return
    try:
        payload_len = _u16(raw, offset + 4)
        next_header = raw[offset + 6]
        hop_limit = raw[offset + 7]
    except struct.error:
        res.summary = "IPv6 数据包（头部截断）"
        return

    res.ip_version = 6
    res.src_ip = _ipv6(raw[offset + 8:offset + 24])
    res.dst_ip = _ipv6(raw[offset + 24:offset + 40])
    res.details["hop_limit"] = hop_limit

    end = len(raw) if payload_len == 0 else min(len(raw), offset + 40 + payload_len)
    pos = offset + 40
    guard = 0
    fragment_offset = 0

    while guard < 8:
        guard += 1
        if next_header in (0, 43, 60):
            if pos + 2 > end:
                res.transport = "IPv6"
                res.summary = "IPv6 扩展头截断"
                return
            nxt = raw[pos]
            length = (raw[pos + 1] + 1) * 8
            next_header = nxt
            pos += length
        elif next_header == 51:  # AH
            if pos + 2 > end:
                break
            nxt = raw[pos]
            length = (raw[pos + 1] + 2) * 4
            next_header = nxt
            pos += length
        elif next_header == 44:  # Fragment
            if pos + 8 > end:
                res.summary = "IPv6 分片头截断"
                return
            nxt = raw[pos]
            frag = _u16(raw, pos + 2)
            fragment_offset = (frag >> 3) & 0x1FFF
            next_header = nxt
            pos += 8
            if fragment_offset:
                break
        elif next_header == 59:  # No Next Header
            res.transport = "IPv6"
            res.summary = "IPv6 无后续载荷"
            return
        else:
            break

    if fragment_offset:
        res.transport = IP_PROTOCOLS.get(next_header, f"IPv6({next_header})")
        res.summary = f"IPv6 分片（偏移 {fragment_offset}）"
        return

    name = IP_PROTOCOLS.get(next_header, f"IPv6({next_header})")
    res.transport = name
    if next_header == 6:
        _parse_tcp(raw, pos, end, res)
    elif next_header == 17:
        _parse_udp(raw, pos, end, res)
    elif next_header == 58:
        _parse_icmp(raw, pos, end, res, v6=True)
    else:
        res.summary = f"{name} 数据包 len={max(0, end - pos)}"
        res.details["protocol_number"] = next_header


def _tcp_flags(flags: int) -> str:
    names = []
    for bit, label in (
        (0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
        (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"),
    ):
        if flags & bit:
            names.append(label)
    return ", ".join(names)


def _parse_tcp(raw: bytes, offset: int, end: int, res: ParseResult) -> None:
    if len(raw) < offset + 20 or end < offset + 20:
        res.transport = "TCP"
        res.summary = "TCP 数据包（头部截断）"
        return
    try:
        sport, dport, seq, ack, data_offset, flags = struct.unpack_from("!HHIIBB", raw, offset)
    except struct.error:
        res.transport = "TCP"
        res.summary = "TCP 数据包（头部截断）"
        return
    header_len = (data_offset >> 4) * 4
    if header_len < 20 or offset + header_len > end:
        header_len = 20
    payload = raw[offset + header_len:end] if end > offset + header_len else b""

    res.transport = "TCP"
    res.sport = sport
    res.dport = dport
    res.details["tcp_flags"] = _tcp_flags(flags)
    res.details["tcp_seq"] = seq
    if flags & 0x10:
        res.details["tcp_ack"] = ack
    res.details["payload_len"] = len(payload)
    # 载荷临时挂在这里，由 analyze() 转交给流重组器后立刻丢弃，
    # 避免把每个包的载荷都留在记录里占内存。
    if payload:
        res.details["_tcp_payload"] = payload

    flag_text = res.details["tcp_flags"]
    base_summary = f"TCP {sport} → {dport}" + (f" [{flag_text}]" if flag_text else "")

    proxy = detect_proxy(payload)
    http = parse_http(payload) if payload else None
    tls = parse_tls(payload) if payload and not http else None
    dns = None
    if 53 in (sport, dport) and payload:
        dns = parse_dns(payload, tcp=True)

    if proxy:
        res.proxy_type = proxy["app"]
        res.proxy_target = proxy["target"]
        res.proxy_confidence = proxy["confidence"]
        logical_domain = _domain_from_host(proxy["target"])
        if logical_domain:
            res.app_domain = logical_domain
            res.app_domain_source = {
                "HTTP CONNECT": "CONNECT 目标",
                "SOCKS5": "SOCKS5 目标",
                "SOCKS4": "SOCKS4 目标",
            }.get(proxy["app"], "代理目标")
        if proxy.get("stage"):
            res.details["proxy_stage"] = proxy["stage"]

    if http:
        res.app = "HTTP"
        res.details["http_kind"] = http["kind"]
        res.details["http_version"] = http["version"]
        if http["host"]:
            res.details["http_host"] = http["host"]
            host_domain = _domain_from_host(http["host"])
            if host_domain and http["method"] != "CONNECT":
                res.app_domain = host_domain
                res.app_domain_source = "HTTP Host"
        if http["kind"] == "request":
            res.details["http_method"] = http["method"]
            res.details["http_uri"] = http["uri"]
            if http.get("fingerprint"):
                fp = http["fingerprint"]
                res.details["http_user_agent"] = fp.get("user_agent", "")
                res.details["http_client_label"] = fp.get("label", "")
                res.details["http_header_order"] = fp.get("header_order_hash", "")
            if http["method"] == "CONNECT":
                res.app = "HTTP CONNECT"
                target = http["uri"]
                res.proxy_type = res.proxy_type or "HTTP CONNECT"
                res.proxy_target = res.proxy_target or target
                res.proxy_confidence = "confirmed"
                target_domain = _domain_from_host(target)
                if target_domain:
                    res.app_domain = target_domain
                    res.app_domain_source = "CONNECT 目标"
                res.summary = f"HTTP CONNECT {target}"
            else:
                host = f" Host={http['host']}" if http["host"] else ""
                res.summary = f"HTTP {http['method']} {http['uri']}{host}"
        else:
            res.details["http_status"] = http["status"]
            res.summary = f"HTTP 响应 {http['status']}"
    elif dns:
        res.app = "DNS"
        _fill_dns_details(res, dns)
        _collect_dns_domain_answers(res, dns)
        res.summary = _dns_summary(dns)
    elif tls:
        res.app = "TLS"
        res.details["tls_version"] = tls["version"]
        res.details["tls_record"] = tls["record"]
        if tls["handshake"]:
            res.details["tls_handshake"] = tls["handshake"]
        if tls.get("profile"):
            # 客户端指纹：JA3 + 可读画像，纯本地计算
            profile = tls["profile"]
            res.details["tls_ja3"] = profile.get("ja3", "")
            res.details["tls_client_label"] = profile.get("label", "")
            res.details["tls_client_profile"] = {
                "tls_version": profile.get("tls_version", ""),
                "cipher_count": profile.get("cipher_count", 0),
                "alpn": profile.get("alpn", []),
                "groups": profile.get("groups", []),
                "extensions": profile.get("extensions", []),
                "label": profile.get("label", ""),
                "label_confidence": profile.get("label_confidence", "low"),
            }
        if tls["sni"]:
            sni_domain = _domain_from_host(tls["sni"])
            if sni_domain:
                res.details["tls_sni"] = sni_domain
                res.details["http_host"] = sni_domain
                res.app_domain = sni_domain
                res.app_domain_source = "TLS SNI"
        label = tls["handshake"] or tls["record"]
        sni = f" SNI={tls['sni']}" if tls["sni"] else ""
        res.summary = f"{tls['version']} {label}{sni}"
    elif proxy:
        res.app = proxy["app"]
        if proxy["target"]:
            res.summary = f"{proxy['app']} {proxy.get('stage', '').split(':')[-1]} {proxy['target']}".strip()
        else:
            res.summary = f"{proxy['app']} 握手"
    else:
        if payload:
            res.summary = f"{base_summary} len={len(payload)}"
        else:
            res.summary = base_summary
        if not res.proxy_type and (sport in PROXY_PORT_HINTS or dport in PROXY_PORT_HINTS):
            port = dport if dport in PROXY_PORT_HINTS else sport
            res.proxy_type = f"{PROXY_PORT_HINTS[port]}（端口 {port}）"
            res.proxy_confidence = "possible"
            res.details["proxy_hint"] = "常见代理端口，仅作提示"


def _fill_dns_details(res: ParseResult, dns: dict[str, Any]) -> None:
    res.details["dns_response"] = dns["response"]
    res.details["dns_answers"] = dns["answers"]
    if dns["questions"]:
        name, qtype = dns["questions"][0]
        res.details["dns_qname"] = name
        res.details["dns_qtype"] = DNS_TYPES.get(qtype, str(qtype))


def _collect_dns_domain_answers(res: ParseResult, dns: dict[str, Any]) -> None:
    if not dns.get("response"):
        return
    for record in dns.get("records") or []:
        if record.get("type") not in (1, 28):
            continue
        value = record.get("value")
        name = record.get("name")
        if value and name:
            res.domain_answers.append((str(value), str(name)))


def _dns_summary(dns: dict[str, Any]) -> str:
    if dns["questions"]:
        name, qtype = dns["questions"][0]
        qtype_name = DNS_TYPES.get(qtype, str(qtype))
        if dns["response"]:
            return f"DNS 响应 {name} {qtype_name}（{dns['answers']} 条回答）"
        return f"DNS 查询 {name} {qtype_name}"
    return "DNS 响应" if dns["response"] else "DNS 查询"


def _parse_udp(raw: bytes, offset: int, end: int, res: ParseResult) -> None:
    res.transport = "UDP"
    if len(raw) < offset + 8 or end < offset + 8:
        res.summary = "UDP 数据包（头部截断）"
        return
    try:
        sport, dport, length, _checksum = struct.unpack_from("!HHHH", raw, offset)
    except struct.error:
        res.summary = "UDP 数据包（头部截断）"
        return
    res.sport = sport
    res.dport = dport
    payload_end = end
    if 8 <= length:
        payload_end = min(end, offset + length)
    payload = raw[offset + 8:payload_end] if payload_end > offset + 8 else b""
    res.details["payload_len"] = len(payload)

    if 53 in (sport, dport) or 5353 in (sport, dport):
        dns = parse_dns(payload)
        if dns:
            res.app = "DNS"
            _fill_dns_details(res, dns)
            _collect_dns_domain_answers(res, dns)
            res.summary = _dns_summary(dns)
            return
        res.app = "DNS"
        res.summary = f"DNS 数据包 len={len(payload)}"
        return

    res.summary = f"UDP {sport} → {dport} len={len(payload)}"


def _parse_icmp(raw: bytes, offset: int, end: int, res: ParseResult, v6: bool) -> None:
    res.transport = "ICMPv6" if v6 else "ICMP"
    if len(raw) < offset + 4 or end < offset + 4:
        res.summary = res.transport + " 数据包（头部截断）"
        return
    icmp_type = raw[offset]
    code = raw[offset + 1]
    res.details["icmp_type"] = icmp_type
    res.details["icmp_code"] = code

    echo_types = (128, 129) if v6 else (8, 0)
    if icmp_type in echo_types and end >= offset + 8:
        try:
            ident, seq = struct.unpack_from("!HH", raw, offset + 4)
        except struct.error:
            ident = seq = 0
        res.details["icmp_id"] = ident
        res.details["icmp_seq"] = seq
        if icmp_type == echo_types[0]:
            res.summary = f"{res.transport} Echo 请求 id={ident} seq={seq}"
        else:
            res.summary = f"{res.transport} Echo 应答 id={ident} seq={seq}"
    elif v6 and icmp_type in (135, 136):
        res.summary = "ICMPv6 邻居请求" if icmp_type == 135 else "ICMPv6 邻居通告"
    elif icmp_type == 3:
        res.summary = f"ICMP 目标不可达（code={code}）"
    elif icmp_type == 11:
        res.summary = f"ICMP 超时（code={code}）"
    else:
        res.summary = f"{res.transport} 类型 {icmp_type} code={code}"


# ---------------------------------------------------------------------------
# 方向与进程关联
# ---------------------------------------------------------------------------

def _norm_ip(value: str) -> str:
    return (value or "").split("%", 1)[0].strip().lower()


def _norm_mac(value: str) -> str:
    return (value or "").strip().lower().replace("-", ":")


def _clean_domain(value: Any) -> str:
    """验证并规范化观察到的域名；IP 字面量不作为域名。"""
    text = str(value or "").strip().lower().rstrip(".")
    if not text or len(text) > 253:
        return ""
    try:
        ipaddress.ip_address(text)
        return ""
    except ValueError:
        pass
    if any(char in text for char in " \t\r\n/\\@\x00"):
        return ""
    labels = text.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return ""
    return text


def _domain_from_host(value: Any) -> str:
    """从 Host 头、CONNECT/SOCKS 目标里去掉端口并提取域名。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        return ""
    if text.count(":") == 1:
        host, _, port = text.rpartition(":")
        if port.isdigit():
            text = host
    elif ":" in text:
        return ""
    return _clean_domain(text)


class DomainCache:
    """从实际观察到的 DNS/SNI/Host/CONNECT 特征维护 IP→域名映射。

    不发起反向 DNS 查询，避免额外网络请求、隐私泄漏和解析阻塞。
    """

    def __init__(self, ttl: float = 1800.0, max_entries: int = 20000) -> None:
        self._ttl = max(30.0, float(ttl))
        self._max_entries = max(100, int(max_entries))
        self._lock = threading.Lock()
        self._data: collections.OrderedDict[str, tuple[str, str, float]] = collections.OrderedDict()

    def learn(self, ip: str, domain: Any, source: str) -> None:
        normalized_ip = _norm_ip(ip)
        normalized_domain = _clean_domain(domain)
        if not normalized_ip or not normalized_domain:
            return
        try:
            address = ipaddress.ip_address(normalized_ip)
            if address.is_unspecified:
                return
        except ValueError:
            return
        now = time.monotonic()
        with self._lock:
            self._data[normalized_ip] = (normalized_domain, source, now)
            self._data.move_to_end(normalized_ip)
            while len(self._data) > self._max_entries:
                self._data.popitem(last=False)
            if len(self._data) % 256 == 0:
                cutoff = now - self._ttl
                stale = [key for key, entry in self._data.items() if entry[2] < cutoff]
                for key in stale:
                    self._data.pop(key, None)

    def lookup(self, ip: str) -> tuple[str, str]:
        normalized_ip = _norm_ip(ip)
        if not normalized_ip:
            return "", ""
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(normalized_ip)
            if entry is None:
                return "", ""
            if now - entry[2] > self._ttl:
                self._data.pop(normalized_ip, None)
                return "", ""
            self._data.move_to_end(normalized_ip)
            return entry[0], entry[1]

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


class ProcessResolver:
    """带 TTL 的进程关联缓存，避免每个数据包都枚举系统连接。"""

    def __init__(self, ttl: float = 2.0) -> None:
        self._ttl = ttl
        self._lock = threading.Lock()
        self._ts = 0.0
        self._last_miss = 0.0
        self._map: dict[tuple[str, int], int] = {}
        self._names: dict[int, str] = {}
        self._paths: dict[int, str] = {}
        self._enabled = psutil is not None

    def lookup(
        self, src_ip: str, sport: int | None, dst_ip: str, dport: int | None
    ) -> tuple[str, int | None, str]:
        """返回 (进程名, PID, 可执行文件完整路径)。

        完整路径是防火墙 program= 作用域的必要参数：只有路径才能精确定位
        到某个可执行文件，进程名可能有多个同名程序。
        """
        if not self._enabled:
            return "", None, ""
        now = time.monotonic()
        with self._lock:
            if now - self._ts >= self._ttl:
                self._ts = now
                self._refresh_locked()
            mapping = self._map

        pid = self._find_pid(mapping, src_ip, sport, dst_ip, dport)
        if pid is None:
            # 未命中多半是"新建的连接"，立刻重扫一次系统连接表再试。
            # 不这样做的话，TLS ClientHello（域名唯一可见的那一个包）往往在
            # 进程表刷新之前到达，导致这条连接永远关联不到进程。
            if self._refresh_on_miss(now):
                with self._lock:
                    mapping = self._map
                pid = self._find_pid(mapping, src_ip, sport, dst_ip, dport)
        if pid is None:
            return "", None, ""
        name = self._name_for(pid)
        if not name:
            return "", None, ""
        return name, pid, self._path_for(pid)

    @staticmethod
    def _find_pid(
        mapping: dict[tuple[str, int], int],
        src_ip: str,
        sport: int | None,
        dst_ip: str,
        dport: int | None,
    ) -> int | None:
        for ip, port in ((src_ip, sport), (dst_ip, dport)):
            if not port:
                continue
            key = (_norm_ip(ip), int(port))
            pid = mapping.get(key) or mapping.get(("*", int(port)))
            if pid:
                return pid
        return None

    def _refresh_on_miss(self, now: float) -> bool:
        """未命中时的立即重扫，最快 0.3 秒一次，避免频繁枚举系统连接。"""
        with self._lock:
            if now - self._last_miss < 0.3:
                return False
            self._last_miss = now
            self._ts = now
            self._refresh_locked()
            return True

    def _refresh_locked(self) -> None:
        if not self._enabled:
            return
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            self._map = {}
            return
        mapping: dict[tuple[str, int], int] = {}
        for conn in conns:
            pid = getattr(conn, "pid", None)
            if not pid:
                continue
            addr = getattr(conn, "laddr", None)
            if not addr:
                continue
            ip = _norm_ip(getattr(addr, "ip", "") or "")
            port = getattr(addr, "port", 0) or 0
            if not port:
                continue
            if ip in ("", "0.0.0.0", "::"):
                mapping.setdefault(("*", int(port)), pid)
            else:
                mapping.setdefault((ip, int(port)), pid)
        self._map = mapping

    def _name_for(self, pid: int) -> str:
        cached = self._names.get(pid)
        if cached is not None:
            return cached
        name = ""
        if psutil is not None:
            try:
                name = psutil.Process(pid).name()
            except Exception:
                name = ""
        if len(self._names) > 512:
            self._names.clear()
        self._names[pid] = name
        return name

    def _path_for(self, pid: int) -> str:
        """可执行文件完整路径；其它用户的进程读取会失败，返回空串。"""
        cached = self._paths.get(pid)
        if cached is not None:
            return cached
        path = ""
        if psutil is not None:
            try:
                raw = psutil.Process(pid).exe()
                # 只接受真正的字符串，避免异常实现返回其它类型
                path = raw if isinstance(raw, str) else ""
            except Exception:
                path = ""
        if len(self._paths) > 512:
            self._paths.clear()
        self._paths[pid] = path
        return path


class PacketAnalyzer:
    """把原始链路层字节转换成前端可展示的记录。"""

    def __init__(
        self,
        enable_process: bool = True,
        local_addresses: set[str] | None = None,
        payload_sink: Any = None,
    ) -> None:
        self._local_lock = threading.Lock()
        explicit = {_norm_ip(a) for a in (local_addresses or set()) if a}
        self._local_ips: set[str] = explicit | {"127.0.0.1", "::1"}
        self._local_macs: set[str] = set()
        self._auto_local = local_addresses is None
        self._local_ts = 0.0
        self._local_real = any(ip not in ("127.0.0.1", "::1") for ip in self._local_ips)
        self.processes = ProcessResolver() if enable_process else None
        self.domains = DomainCache()
        # 本地 DNS 解析历史：从抓到的 DNS 应答里积累"域名 ↔ IP"对应关系，
        # 用于把轮换了出口 IP 的同一来源重新串起来。
        self.dns_history = DnsHistory()
        # 流重组用：收到 TCP 载荷时回调 (payload, record)
        self.payload_sink = payload_sink

    # -- 本机地址 -----------------------------------------------------------
    def set_local_addresses(self, addresses: list[str]) -> None:
        with self._local_lock:
            for addr in addresses:
                ip = _norm_ip(addr)
                if ip and ip not in ("0.0.0.0", "::"):
                    self._local_ips.add(ip)
                    if ip not in ("127.0.0.1", "::1"):
                        self._local_real = True

    def _local_snapshot(self) -> tuple[set[str], set[str]]:
        if self._auto_local and psutil is not None:
            now = time.monotonic()
            if now - self._local_ts > 60:
                self._local_ts = now
                ips: set[str] = set()
                macs: set[str] = set()
                try:
                    for addrs in psutil.net_if_addrs().values():
                        for addr in addrs:
                            family = getattr(addr, "family", None)
                            if family in (socket.AF_INET, socket.AF_INET6):
                                ip = _norm_ip(addr.address)
                                if ip and ip not in ("0.0.0.0", "::"):
                                    ips.add(ip)
                            elif psutil is not None and family == getattr(psutil, "AF_LINK", None):
                                mac = _norm_mac(addr.address)
                                if mac and mac != "00:00:00:00:00:00":
                                    macs.add(mac)
                except Exception:
                    pass
                if ips:
                    with self._local_lock:
                        self._local_ips.update(ips)
                        self._local_macs.update(macs)
                        self._local_real = any(
                            ip not in ("127.0.0.1", "::1") for ip in self._local_ips
                        )
        with self._local_lock:
            return set(self._local_ips), set(self._local_macs)

    # -- 方向 ---------------------------------------------------------------
    def _direction(
        self,
        res: ParseResult,
        local_ips: set[str] | None = None,
        local_macs: set[str] | None = None,
    ) -> str:
        if local_ips is None or local_macs is None:
            local_ips, local_macs = self._local_snapshot()
        if res.src_ip and res.dst_ip:
            src_local = res.src_ip in local_ips
            dst_local = res.dst_ip in local_ips
            if src_local and dst_local:
                return "local"
            if dst_local:
                return "inbound"
            if src_local:
                return "outbound"
        elif res.src_mac and res.dst_mac:
            src_local = res.src_mac in local_macs
            dst_local = res.dst_mac in local_macs
            if src_local and dst_local:
                return "local"
            if dst_local:
                return "inbound"
            if src_local:
                return "outbound"

        if not self._local_real and res.sport and res.dport:
            if res.dport < WELL_KNOWN_SERVER_MAX <= res.sport:
                return "outbound"
            if res.sport < WELL_KNOWN_SERVER_MAX <= res.dport:
                return "inbound"
        return "unknown"

    def _lookup_process(self, res: ParseResult) -> tuple[str, int | None, str]:
        if self.processes is None or res.transport not in ("TCP", "UDP"):
            return "", None, ""
        if not res.sport and not res.dport:
            return "", None, ""
        try:
            return self.processes.lookup(res.src_ip, res.sport, res.dst_ip, res.dport)
        except Exception:
            return "", None, ""

    # -- 主入口 -------------------------------------------------------------
    def analyze(
        self,
        raw: bytes,
        ts: float | None = None,
        wirelen: int | None = None,
    ) -> dict[str, Any]:
        if ts is None:
            ts = time.time()
        if raw is None:
            raw = b""
        try:
            res = parse_frame(raw)
        except Exception:
            res = ParseResult(summary=f"无法解析的数据包（{len(raw)} 字节）")

        captured_len = len(raw)
        length = captured_len
        if wirelen:
            length = max(int(wirelen), captured_len)

        if not res.summary:
            if res.transport not in ("", "—"):
                res.summary = f"{res.transport} 数据包 len={captured_len}"
            else:
                res.summary = f"未知协议（{captured_len} 字节）"

        for answer_ip, answer_domain in res.domain_answers:
            self.domains.learn(answer_ip, answer_domain, "DNS")
            # 解析历史是长期积累的线索，和 30 分钟 TTL 的显示缓存分开存
            self.dns_history.learn(answer_domain, answer_ip, ts)

        local_ips, local_macs = self._local_snapshot()
        direction = self._direction(res, local_ips, local_macs)
        res.direction = direction

        # TCP 载荷转交给流重组器（明文 HTTP 重组、h2c 帧解析都靠它）。
        # 载荷不进记录，避免每个包都占几 KB 内存。
        # 放在方向判定之后：重组器要靠方向区分"入站请求"与"出站请求"，
        # 否则无法把还原出的路径算到访客头上。
        tcp_payload = res.details.pop("_tcp_payload", b"")
        if tcp_payload and self.payload_sink is not None:
            try:
                self.payload_sink(tcp_payload, res)
            except Exception:
                pass

        process, pid, process_path = self._lookup_process(res)
        src = res.src_ip or res.src_mac
        dst = res.dst_ip or res.dst_mac
        src_kind = "ip" if res.src_ip else ("mac" if res.src_mac else "none")
        dst_kind = "ip" if res.dst_ip else ("mac" if res.dst_mac else "none")

        src_domain = ""
        src_domain_source = ""
        dst_domain = ""
        dst_domain_source = ""
        if res.src_ip and res.src_ip not in local_ips:
            src_domain, src_domain_source = self.domains.lookup(res.src_ip)
        if res.dst_ip and res.dst_ip not in local_ips:
            dst_domain, dst_domain_source = self.domains.lookup(res.dst_ip)

        explicit_domain = _clean_domain(res.app_domain)
        if explicit_domain:
            # SNI、Host 和代理目标描述的都是本次连接的目标；目标为本机时也展示为逻辑目标。
            dst_domain = explicit_domain
            dst_domain_source = res.app_domain_source
            if res.dst_ip and res.dst_ip not in local_ips:
                self.domains.learn(res.dst_ip, explicit_domain, res.app_domain_source)

        if res.transport == "ARP":
            protocol = "ARP"
        elif res.app not in ("", "—"):
            protocol = res.app
        elif res.transport not in ("", "—"):
            protocol = res.transport
        elif res.ip_version:
            protocol = f"IPv{res.ip_version}"
        else:
            protocol = "未知"

        return {
            "ts": float(ts),
            "time": _format_time(ts),
            "length": length,
            "captured_length": captured_len,
            "truncated": length > captured_len,
            "src": src or "—",
            "dst": dst or "—",
            "src_kind": src_kind,
            "dst_kind": dst_kind,
            "src_ip": res.src_ip,
            "dst_ip": res.dst_ip,
            "src_mac": res.src_mac,
            "dst_mac": res.dst_mac,
            "src_domain": src_domain,
            "dst_domain": dst_domain,
            "src_domain_source": src_domain_source,
            "dst_domain_source": dst_domain_source,
            "src_port": res.sport,
            "dst_port": res.dport,
            "transport": res.transport or "—",
            "app": res.app or "—",
            "protocol": protocol,
            "direction": direction,
            "summary": res.summary,
            "process": process,
            "process_path": process_path,
            "pid": pid,
            "proxy_type": res.proxy_type,
            "proxy_target": res.proxy_target,
            "proxy_confidence": res.proxy_confidence,
            "linktype": res.linktype,
            "details": res.details,
        }


def parse_frame(raw: bytes) -> ParseResult:
    res = ParseResult()
    if not raw:
        res.summary = "空数据包"
        return res

    link = _detect_link(raw)
    if link is None:
        res.summary = f"未知链路层协议（{len(raw)} 字节）"
        res.linktype = LINKTYPE_ETHERNET
        return res

    res.linktype = link.linktype
    res.src_mac = link.src_mac
    res.dst_mac = link.dst_mac
    if link.vlan:
        res.details["vlan"] = ", ".join(str(v) for v in link.vlan)

    if link.ethertype == ETHERTYPE_IPV4:
        _parse_ipv4(raw, link.offset, res)
    elif link.ethertype == ETHERTYPE_IPV6:
        _parse_ipv6(raw, link.offset, res)
    elif link.ethertype == ETHERTYPE_ARP:
        _parse_arp(raw, link.offset, res)
    elif link.ethertype == ETHERTYPE_RARP:
        res.transport = "RARP"
        res.summary = "RARP 数据包"
    else:
        res.details["ethertype"] = f"0x{link.ethertype:04x}"
        res.summary = f"EtherType 0x{link.ethertype:04x}（{max(0, len(raw) - link.offset)} 字节）"
    return res


def _format_time(ts: float) -> str:
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except (OverflowError, OSError, ValueError):
        return ""
