"""客户端指纹：JA3、TLS 可读画像、HTTP 头序指纹。

全部**纯本地计算**，不发起任何网络请求，断网也能用。

指纹说明
--------
指纹刻画的是"对方用的什么软件 / 什么客户端栈"，**不是身份**。同一个 curl
可以来自任何地方，浏览器指纹也可被伪造。它的价值在于回答：
"这个访客是用什么工具访问我的"——扫描器、脚本、还是真人浏览器。

JA3 的 MD5 是不透明的，光有哈希无法判断来源，所以这里同时保留**可读画像**
（版本、密码套件数量、扩展集合、ALPN、支持的曲线组），并用启发式规则给出
一个带置信度的工具标签。
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

#: GREASE 值集合（RFC 8701）：0x0a0a, 0x1a1a, ... 0xfafa
GREASE_VALUES = frozenset(
    (value << 8) | value for value in (0x0A, 0x1A, 0x2A, 0x3A, 0x4A, 0x5A, 0x6A, 0x7A,
                                       0x8A, 0x9A, 0xAA, 0xBA, 0xCA, 0xDA, 0xEA, 0xFA)
)

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIG_ALGS = 0x000D
EXT_ALPN = 0x0010
EXT_SESSION_TICKET = 0x0023
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_KEY_SHARE = 0x0033
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
EXT_RENEGOTIATION_INFO = 0xFF01

#: 常用命名曲线
_GROUP_NAMES = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
}

#: 常见 ALPN 协议
_ALPN_NAMES = {
    0x0001: "http/1.1", 0x0002: "h2", 0x0003: "spdy/3",
    0x0004: "h2c", 0x0008: "http/1.0",
}

_TLS_VERSIONS = {
    0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
    0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}


def _is_grease(value: int) -> bool:
    return value in GREASE_VALUES


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("!H", data, offset)[0]


def _u24(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 3], "big")


# ---------------------------------------------------------------------------
# ClientHello 解析
# ---------------------------------------------------------------------------

class _ClientHello:
    """ClientHello 的最小结构解析。"""

    def __init__(self, data: bytes) -> None:
        self.legacy_version = 0
        self.cipher_suites: list[int] = []
        self.extensions: list[int] = []
        self.groups: list[int] = []
        self.point_formats: list[int] = []
        self.alpn: list[str] = []
        self.supported_versions: list[int] = []
        self.sig_algs_count = 0
        self._parse(data)

    def _parse(self, data: bytes) -> None:
        if len(data) < 34:
            raise ValueError("ClientHello 过短")
        self.legacy_version = _u16(data, 0)
        pos = 2 + 32  # legacy_version + random
        if pos >= len(data):
            raise ValueError("ClientHello 截断")
        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > len(data):
            raise ValueError("ClientHello 截断（密码套件）")
        cs_len = _u16(data, pos)
        pos += 2
        end = pos + cs_len
        if end > len(data):
            raise ValueError("ClientHello 截断（密码套件）")
        while pos + 1 < end:
            self.cipher_suites.append(_u16(data, pos))
            pos += 2
        pos = end
        if pos >= len(data):
            raise ValueError("ClientHello 截断（压缩方法）")
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(data):
            # 没有扩展是合法的（极老的客户端）
            return
        ext_total = _u16(data, pos)
        pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            etype = _u16(data, pos)
            elen = _u16(data, pos + 2)
            pos += 4
            if pos + elen > end:
                break
            self.extensions.append(etype)
            body = data[pos:pos + elen]
            try:
                self._read_extension(etype, body)
            except (IndexError, struct.error, ValueError):
                pass
            pos += elen

    def _read_extension(self, etype: int, body: bytes) -> None:
        if etype == EXT_SUPPORTED_GROUPS and len(body) >= 2:
            count = _u16(body, 0)
            for index in range(count):
                offset = 2 + index * 2
                if offset + 2 > len(body):
                    break
                self.groups.append(_u16(body, offset))
        elif etype == EXT_EC_POINT_FORMATS and len(body) >= 1:
            count = body[0]
            for index in range(count):
                if 1 + index >= len(body):
                    break
                self.point_formats.append(body[1 + index])
        elif etype == EXT_ALPN and len(body) >= 2:
            pos = 2
            while pos < len(body):
                size = body[pos]
                pos += 1
                if pos + size > len(body):
                    break
                self.alpn.append(body[pos:pos + size].decode("ascii", "ignore"))
                pos += size
        elif etype == EXT_SUPPORTED_VERSIONS and len(body) >= 1:
            size = body[0]
            pos = 1
            end = min(len(body), 1 + size)
            while pos + 1 < end:
                self.supported_versions.append(_u16(body, pos))
                pos += 2
        elif etype == EXT_SIG_ALGS and len(body) >= 2:
            self.sig_algs_count = _u16(body, 0)


def _ja3_string(hello: _ClientHello) -> str:
    """构造 JA3 原始串：SSLVersion,Ciphers,Extensions,Curves,PointFormats。"""
    version = hello.legacy_version
    if hello.supported_versions:
        candidates = [value for value in hello.supported_versions if not _is_grease(value)]
        if candidates:
            version = max(candidates)

    ciphers = [value for value in hello.cipher_suites if not _is_grease(value)]
    extensions = [value for value in hello.extensions if not _is_grease(value)]
    groups = [value for value in hello.groups if not _is_grease(value)]

    def join(values: list[int]) -> str:
        # JA3 规范：空字段用单个连字符表示
        return "-".join(str(value) for value in values) if values else "-"

    return ",".join([
        str(version),
        join(ciphers),
        join(extensions),
        join(groups),
        join(hello.point_formats),
    ])


# ---------------------------------------------------------------------------
# 启发式工具识别
# ---------------------------------------------------------------------------

#: (标签, 判定函数) —— 判定函数返回 True 表示命中
_LABEL_RULES: tuple[tuple[str, str, Any], ...] = (
    (
        "浏览器（Chrome / Edge 系）",
        "high",
        lambda p: (
            0x0033 in p["extensions"] and 0x002B in p["extensions"]
            and 0x0023 in p["extensions"] and p["cipher_count"] >= 15
            and "h2" in p["alpn"]
        ),
    ),
    (
        "浏览器（Firefox 系）",
        "medium",
        lambda p: (
            0x002B in p["extensions"] and 0x0023 in p["extensions"]
            and 0x0005 in p["extensions"] and 0x0006 in p["extensions"]
            and p["cipher_count"] >= 13 and "h2" in p["alpn"]
        ),
    ),
    (
        "curl / OpenSSL 命令行",
        "high",
        lambda p: (
            p["cipher_count"] <= 13 and 0x002B in p["extensions"]
            and 0x0033 in p["extensions"] and "h2" not in p["alpn"]
            and p["tls_version"] in ("TLS 1.2", "TLS 1.3")
        ),
    ),
    (
        "Python requests / urllib3",
        "medium",
        lambda p: (
            p["cipher_count"] == 11 and 0x002B in p["extensions"]
            and 0x0033 in p["extensions"] and 0x0016 in p["extensions"]
            and "h2" not in p["alpn"]
        ),
    ),
    (
        "Go net/http",
        "medium",
        lambda p: (
            0x0039 in p["extensions"] and 0x002B in p["extensions"]
            and p["cipher_count"] >= 9
        ),
    ),
    (
        "Java 客户端",
        "medium",
        lambda p: (
            0x0016 in p["extensions"] and 0x000D in p["extensions"]
            and p["cipher_count"] >= 5 and p["cipher_count"] <= 17
            and "h2" not in p["alpn"]
        ),
    ),
    (
        "扫描器 / 裸 TLS 客户端",
        "medium",
        lambda p: (
            p["cipher_count"] <= 4 or len(p["extensions"]) <= 3
        ),
    ),
)


def _label_for(profile: dict[str, Any]) -> tuple[str, str]:
    """根据可读画像推断客户端工具，返回 (标签, 置信度)。"""
    for label, confidence, rule in _LABEL_RULES:
        try:
            if rule(profile):
                return label, confidence
        except Exception:
            continue
    return "未知客户端", "low"


# ---------------------------------------------------------------------------
# 公开接口
# ---------------------------------------------------------------------------

def tls_fingerprint(hello_bytes: bytes) -> dict[str, Any]:
    """从 ClientHello 字节算出 JA3 与可读画像。

    解析失败时返回空字典（不抛异常）——畸形报文不能让抓包管线中断。
    """
    if not hello_bytes or len(hello_bytes) < 34:
        return {}
    try:
        hello = _ClientHello(hello_bytes)
    except (ValueError, IndexError, struct.error):
        return {}

    try:
        raw = _ja3_string(hello)
        ja3 = hashlib.md5(raw.encode("ascii", "ignore")).hexdigest()
    except Exception:
        raw = ""
        ja3 = ""

    version = hello.legacy_version
    if hello.supported_versions:
        candidates = [value for value in hello.supported_versions if not _is_grease(value)]
        if candidates:
            version = max(candidates)

    profile: dict[str, Any] = {
        "ja3": ja3,
        "ja3_raw": raw,
        "tls_version": _TLS_VERSIONS.get(version, f"0x{version:04x}"),
        "cipher_count": len([c for c in hello.cipher_suites if not _is_grease(c)]),
        "extensions": sorted({
            f"0x{value:04x}" for value in hello.extensions if not _is_grease(value)
        }),
        "extension_ids": sorted({
            value for value in hello.extensions if not _is_grease(value)
        }),
        "alpn": list(hello.alpn),
        "groups": [
            _GROUP_NAMES.get(value, f"0x{value:04x}")
            for value in hello.groups if not _is_grease(value)
        ],
        "point_formats": list(hello.point_formats),
        "sig_algs": hello.sig_algs_count,
        "uses_grease": any(_is_grease(value) for value in hello.extensions),
    }
    label, confidence = _label_for(profile)
    profile["label"] = label
    profile["label_confidence"] = confidence
    return profile


def http_fingerprint(user_agent: str, header_names: list[str]) -> dict[str, Any]:
    """HTTP 客户端指纹：User-Agent 原文 + 请求头顺序指纹。

    头序指纹（请求头按出现顺序拼接后取 MD5）是识别"同款客户端"的经典方法，
    比单个 UA 字符串更难被随意伪造。
    """
    agent = (user_agent or "").strip()
    names = [str(item).strip().lower() for item in (header_names or []) if str(item).strip()]
    order_hash = ""
    if names:
        order_hash = hashlib.md5(",".join(names).encode("utf-8")).hexdigest()
    label = ""
    confidence = "low"
    lowered = agent.lower()
    if not agent:
        label = "未发送 User-Agent（脚本或扫描器）"
        confidence = "medium"
    elif "python-requests" in lowered or "urllib" in lowered:
        label = "Python requests / urllib3"
        confidence = "high"
    elif "curl" in lowered:
        label = "curl"
        confidence = "high"
    elif "go-http-client" in lowered:
        label = "Go net/http"
        confidence = "high"
    elif any(name in lowered for name in ("mozilla", "chrome", "safari", "firefox", "edg")):
        label = "浏览器"
        confidence = "medium"
    elif "wget" in lowered:
        label = "wget"
        confidence = "high"
    elif "bot" in lowered or "spider" in lowered or "crawler" in lowered:
        label = "爬虫 / 搜索引擎"
        confidence = "medium"
    return {
        "user_agent": agent,
        "header_order_hash": order_hash,
        "header_count": len(names),
        "label": label,
        "label_confidence": confidence,
    }
