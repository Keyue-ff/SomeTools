"""Web 访问日志解析：nginx / Apache / IIS W3C / nginx JSON。

解决的问题：网站托管在别的机器上时，本机抓包**看不到**那些访客，
只有服务器上的访问日志才有来源 IP。这个模块把日志归一化成与抓包
同一种访客记录，汇入统一的访客模型。

支持的格式
----------
``nginx_json``
    ``escape=json`` 输出的每行一个 JSON 对象。
``iis_w3c``
    IIS 扩展日志：首行 ``#Fields:`` 给字段名，之后每行是取值。
``nginx_combined``
    ``$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"``
``apache_common``
    同上但末尾没有 referer / user-agent 两个字段。
``auto``
    逐行尝试各解析器。

真实性提醒
----------
反代 / CDN 之后，日志里的对端 IP 是**代理的 IP**，不是真实访客。
只有日志里带 ``X-Forwarded-For`` 时才能还原真实来源。因此每条记录都带
``ip_source``：``xff`` 表示取自转发链，``peer`` 表示只是直连对端
（可能是 CDN，需要谨慎对待）。
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import re
from typing import Any, Iterable, Iterator

#: 导入日志的大小上限（64 MB）
MAX_LOG_BYTES = 64 * 1024 * 1024

FORMATS = ("auto", "nginx_json", "iis_w3c", "nginx_combined", "apache_common")

#: nginx combined：引号内允许出现转义引号
_COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>(?:[^"\\]|\\.)*)"\s+"(?P<agent>(?:[^"\\]|\\.)*)")?'
    r'\s*$'
)

#: IIS W3C 取值行：带引号的值优先
_IIS_TOKEN = re.compile(r'"([^"]*)"|(\S+)')
_IIS_FIELDS = re.compile(r'^#Fields:\s*(?P<fields>.*)$', re.IGNORECASE)

#: 请求行：METHOD URI VERSION
_REQUEST_LINE = re.compile(r'^(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+(?P<version>\S+))?$')

#: nginx 时间：10/Oct/2023:13:55:36 +0800
_NGINX_TIME = "%d/%b/%Y:%H:%M:%S %z"
#: IIS W3C 时间：2023-10-10 13:55:36（UTC）
_IIS_TIME = "%Y-%m-%d %H:%M:%S"


class LogParseError(Exception):
    """日志解析失败，消息可直接展示给用户。"""


def _is_public(text: str) -> bool:
    try:
        address = ipaddress.ip_address(str(text or "").split("%", 1)[0].strip())
    except ValueError:
        return False
    if (address.is_private or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_unspecified):
        return False
    return True


def _first_public_from_chain(value: str) -> str:
    """从 X-Forwarded-For 链里取最左侧的公网地址。

    链的左侧是原始客户端，越往右越靠近本机；但最左侧也可能是攻击者
    自己伪造的，所以只作为"最可能的来源"，并用 ip_source 标注。
    """
    for part in str(value or "").split(","):
        item = part.strip()
        if not item:
            continue
        if _is_public(item):
            return item
    return ""


def _parse_nginx_time(text: str) -> float:
    value = str(text or "").strip()
    if not value:
        return 0.0
    try:
        return datetime.datetime.strptime(value, _NGINX_TIME).timestamp()
    except ValueError:
        pass
    # 没有时区偏移时按本地时间处理
    for fmt in ("%d/%b/%Y:%H:%M:%S", "%d/%b/%Y:%H:%M:%S %Z"):
        try:
            return datetime.datetime.strptime(value, fmt).timestamp()
        except ValueError:
            continue
    return 0.0


def _parse_iis_time(date_text: str, time_text: str) -> float:
    value = f"{str(date_text or '').strip()} {str(time_text or '').strip()}".strip()
    if not value:
        return 0.0
    try:
        # IIS 扩展日志时间是 UTC
        return datetime.datetime.strptime(value, _IIS_TIME).replace(
            tzinfo=datetime.timezone.utc
        ).timestamp()
    except ValueError:
        return 0.0


def _split_request(request: str) -> tuple[str, str]:
    """从请求行里拆出方法和路径。"""
    text = str(request or "").strip()
    if not text:
        return "", ""
    match = _REQUEST_LINE.match(text)
    if match is None:
        # 有些日志只有 URI
        return "", text.split(" ", 1)[0]
    uri = match.group("uri") or ""
    return match.group("method") or "", uri


def _stem(uri: str) -> str:
    """去掉 query 与 fragment，只保留路径（稀有度统计按 stem 聚合）。"""
    text = str(uri or "")
    for sep in ("?", "#"):
        if sep in text:
            text = text.split(sep, 1)[0]
    return text[:512]


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if value in (None, "", "-"):
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _detect_format(sample: Iterable[str]) -> str:
    """从前若干行判断日志格式。"""
    lines = [line for line in sample if str(line or "").strip()][:20]
    if not lines:
        return "auto"
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if _IIS_FIELDS.match(text):
            return "iis_w3c"
        if text.startswith("{"):
            return "nginx_json"
        if _COMBINED.match(text):
            return "nginx_combined"
        break
    return "auto"


def parse_json_line(line: str) -> dict[str, Any] | None:
    """解析一行 nginx JSON 日志。"""
    try:
        data = json.loads(line)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None

    peer = str(data.get("remote_addr") or data.get("client_ip") or "").strip()
    forwarded = str(
        data.get("http_x_forwarded_for")
        or data.get("x_forwarded_for")
        or ""
    ).strip()
    ip = _first_public_from_chain(forwarded)
    ip_source = "xff"
    if not ip:
        ip = peer
        ip_source = "peer"

    method, uri = _split_request(str(data.get("request") or ""))
    return {
        "ts": _parse_nginx_time(str(data.get("time_local") or data.get("time") or "")),
        "ip": ip,
        "ip_source": ip_source,
        "method": method,
        "path": _stem(uri),
        "uri": uri[:512],
        "status": _to_int(data.get("status")),
        "bytes": _to_int(data.get("body_bytes_sent")),
        "referer": str(data.get("http_referer") or "")[:256],
        "user_agent": str(data.get("http_user_agent") or "")[:512],
        "host": str(data.get("host") or data.get("server_name") or "")[:256],
        "duration_ms": _to_int(data.get("request_time"), 0),
        "source": "log:nginx_json",
    }


def parse_combined_line(line: str, source: str = "log:nginx") -> dict[str, Any] | None:
    """解析一行 nginx / Apache 的 common 或 combined 日志。"""
    text = str(line or "").rstrip("\r\n")
    if not text.strip():
        return None
    match = _COMBINED.match(text)
    if match is None:
        return None
    method, uri = _split_request(match.group("request") or "")
    return {
        "ts": _parse_nginx_time(match.group("time")),
        "ip": match.group("ip") or "",
        # combined 格式里没有转发链，只能取直连对端
        "ip_source": "peer",
        "method": method,
        "path": _stem(uri),
        "uri": uri[:512],
        "status": _to_int(match.group("status")),
        "bytes": _to_int(match.group("bytes")),
        "referer": (match.group("referer") or "")[:256],
        "user_agent": (match.group("agent") or "")[:512],
        "host": "",
        "duration_ms": 0,
        "source": source,
    }


def parse_iis_line(line: str, fields: list[str]) -> dict[str, Any] | None:
    """按 ``#Fields:`` 声明的字段名解析一行 IIS W3C 取值。"""
    text = str(line or "").rstrip("\r\n")
    if not text.strip():
        return None
    values: list[str] = []
    for match in _IIS_TOKEN.finditer(text):
        values.append(match.group(1) if match.group(1) is not None else (match.group(2) or ""))
    if not values:
        return None
    row: dict[str, str] = {}
    for index, name in enumerate(fields):
        if index < len(values):
            row[name.lower()] = values[index]

    peer = row.get("c-ip", "")
    forwarded = row.get("x-forwarded-for", "") or row.get("cs(x-forwarded-for)", "")
    ip = _first_public_from_chain(forwarded)
    ip_source = "xff" if ip else "peer"
    if not ip:
        ip = peer

    stem = row.get("cs-uri-stem", "")
    query = row.get("cs-uri-query", "")
    path = _stem(f"{stem}?{query}" if query else stem)
    return {
        "ts": _parse_iis_time(row.get("date", ""), row.get("time", "")),
        "ip": ip,
        "ip_source": ip_source,
        "method": row.get("cs-method", ""),
        "path": path,
        "uri": (stem or path)[:512],
        "status": _to_int(row.get("sc-status")),
        "bytes": _to_int(row.get("sc-bytes")),
        "referer": row.get("cs(referer)", "")[:256],
        "user_agent": row.get("cs(user-agent)", "")[:512],
        "host": row.get("host", "") or row.get("cs-host", "")[:256],
        "duration_ms": _to_int(row.get("time-taken")),
        "source": "log:iis",
    }


def parse_lines(lines: Iterable[str], fmt: str = "auto") -> Iterator[dict[str, Any]]:
    """流式解析日志行，产出归一化记录。"""
    want = (fmt or "auto").strip().lower()
    iis_fields: list[str] = []
    detected = ""

    for raw in lines:
        line = str(raw or "").rstrip("\r\n")
        if not line.strip():
            continue

        if want == "auto":
            if not detected:
                detected = _detect_format([line])
                if detected == "auto":
                    detected = ""  # 这一行认不出来，先按 combined 试
            if not detected:
                record = parse_combined_line(line, "log:nginx")
                if record:
                    yield record
                continue
            want = detected

        if want == "iis_w3c":
            header = _IIS_FIELDS.match(line)
            if header is not None:
                iis_fields = [
                    item.strip().strip('"').lower()
                    for item in header.group("fields").split()
                ]
                continue
            if not iis_fields:
                continue
            record = parse_iis_line(line, iis_fields)
            if record:
                yield record
            continue

        if want == "nginx_json":
            record = parse_json_line(line)
            if record:
                yield record
            continue

        record = parse_combined_line(
            line, "log:nginx" if want == "nginx_combined" else "log:apache"
        )
        if record:
            yield record


def parse_file(
    path: str,
    fmt: str = "auto",
    max_bytes: int = MAX_LOG_BYTES,
) -> Iterator[dict[str, Any]]:
    """从本地文件读取并解析日志。

    只接受本地路径；**不提供远程 URL 抓取**，避免变成 SSRF 入口。
    """
    target = str(path or "").strip()
    if not target:
        raise LogParseError("日志路径为空")
    if target.lower().startswith(("http://", "https://")):
        raise LogParseError("只支持本地日志文件，不接受网络地址")
    if target.lower().startswith("file://"):
        target = target[7:]
    if not os.path.isfile(target):
        raise LogParseError(f"找不到日志文件：{target}")
    size = os.path.getsize(target)
    if size > max_bytes:
        raise LogParseError(
            f"日志文件过大（{size // (1024 * 1024)} MB），上限 {max_bytes // (1024 * 1024)} MB"
        )
    with open(target, "r", encoding="utf-8", errors="replace") as handle:
        yield from parse_lines(handle, fmt)
