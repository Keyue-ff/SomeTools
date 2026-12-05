"""显示过滤：自由文本 + 字段条件，多个条件之间为 AND。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


FIELD_NAMES = (
    "ip", "domain", "src", "dst", "port", "protocol", "app", "process",
    "pid", "proxy", "direction", "len", "category", "service", "site", "flow", "text",
)

_FIELD_HELP = (
    "ip:、domain:、src:、dst:、port:、protocol:、app:、process:、pid:、proxy:、"
    "direction:、len:、category:、service:、site:、flow:"
)


class FilterError(ValueError):
    """过滤表达式非法。"""


@dataclass(frozen=True)
class Term:
    field: str
    value: str
    number: int | None = None
    upper: int | None = None
    compare: str = ""
    allowed: tuple[int, ...] = ()


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if ch == quote:
                quote = None
            elif ch == "\\" and i + 1 < len(text):
                i += 1
                buf.append(text[i])
            else:
                buf.append(ch)
        elif ch in ("'", '"'):
            quote = ch
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
        i += 1
    if quote is not None:
        raise FilterError("过滤条件中的引号未闭合")
    if buf:
        tokens.append("".join(buf))
    return tokens


def _parse_port(value: str) -> tuple[int, int]:
    if "-" in value:
        low, _, high = value.partition("-")
        try:
            start, end = int(low), int(high)
        except ValueError as exc:
            raise FilterError(f"端口范围 “{value}” 不是合法数字") from exc
        if not (0 < start <= end <= 65535):
            raise FilterError(f"端口范围 “{value}” 超出 1-65535")
        return start, end
    try:
        port = int(value)
    except ValueError as exc:
        raise FilterError(f"端口 “{value}” 不是合法数字") from exc
    if not 1 <= port <= 65535:
        raise FilterError(f"端口 “{value}” 超出 1-65535")
    return port, port


def _parse_direction(value: str) -> str:
    normalized = value.strip().lower()
    mapping = {
        "outbound": "outbound", "out": "outbound", "o": "outbound", "出站": "outbound",
        "inbound": "inbound", "in": "inbound", "i": "inbound", "入站": "inbound",
        "local": "local", "本机": "local",
        "unknown": "unknown", "未知": "unknown",
    }
    if normalized not in mapping:
        raise FilterError("direction: 只支持 outbound/inbound/local/unknown")
    return mapping[normalized]


def _build_term(field: str, value: str) -> Term:
    value = value.strip()
    if not value:
        raise FilterError(f"过滤条件 “{field}:” 缺少取值")
    if field == "flow":
        try:
            flow_id = int(value)
        except ValueError as exc:
            raise FilterError("flow: 必须是连接编号数字") from exc
        if flow_id <= 0:
            raise FilterError("flow: 必须是正整数")
        return Term(field, str(flow_id), number=flow_id)
    if field in ("ip", "domain", "src", "dst", "protocol", "app", "process", "pid", "text",
                 "category", "service", "site"):
        return Term(field, value)
    if field == "port":
        if "," in value:
            ports = []
            for part in value.split(","):
                part = part.strip()
                if not part:
                    continue
                low, high = _parse_port(part)
                if low != high:
                    raise FilterError("端口列表不支持范围，请分开书写")
                ports.append(low)
            if not ports:
                raise FilterError("过滤条件 “port:” 缺少取值")
            return Term(field, value, allowed=tuple(sorted(set(ports))))
        low, high = _parse_port(value)
        return Term(field, value, number=low, upper=high)
    if field == "direction":
        return Term(field, _parse_direction(value))
    if field == "proxy":
        lowered = value.lower()
        if lowered in ("yes", "true", "1", "是", "有"):
            return Term(field, "yes")
        if lowered in ("no", "false", "0", "否", "无", "none"):
            return Term(field, "no")
        if lowered in ("possible", "可能"):
            return Term(field, "possible")
        if lowered in ("confirmed", "确定"):
            return Term(field, "confirmed")
        return Term(field, value)
    if field == "len":
        compare = ""
        text = value
        for prefix in (">=", "<=", ">", "<", "="):
            if text.startswith(prefix):
                compare = prefix
                text = text[len(prefix):].strip()
                break
        if "-" in text and not compare:
            low, _, high = text.partition("-")
            try:
                start, end = int(low), int(high)
            except ValueError as exc:
                raise FilterError(f"len: “{value}” 不是合法的长度范围") from exc
            if start > end:
                raise FilterError(f"len: 范围 “{value}” 起始值大于结束值")
            return Term(field, value, number=start, upper=end)
        try:
            number = int(text)
        except ValueError as exc:
            raise FilterError(f"len: “{value}” 不是合法数字") from exc
        if number < 0:
            raise FilterError("len: 不能为负数")
        return Term(field, value, number=number, compare=compare)
    raise FilterError(f"未知过滤字段 “{field}”，可用字段：{_FIELD_HELP}")


class DisplayFilter:
    def __init__(self, terms: list[Term]) -> None:
        self.terms = terms

    def __bool__(self) -> bool:
        return bool(self.terms)

    @classmethod
    def parse(cls, text: str | None) -> "DisplayFilter":
        if not text or not text.strip():
            return cls([])
        terms: list[Term] = []
        for token in _tokenize(text.strip()):
            if "://" in token:
                terms.append(Term("text", token))
                continue
            if ":" in token:
                name, _, value = token.partition(":")
                lowered = name.lower()
                if lowered in FIELD_NAMES:
                    terms.append(_build_term(lowered, value))
                    continue
                if name.isidentifier():
                    raise FilterError(f"未知过滤字段 “{name}”，可用字段：{_FIELD_HELP}")
            terms.append(Term("text", token))
        return cls(terms)

    def matches(self, record: dict[str, Any]) -> bool:
        for term in self.terms:
            if not self._match_term(term, record):
                return False
        return True

    def _match_term(self, term: Term, record: dict[str, Any]) -> bool:
        field = term.field
        if field == "ip":
            needle = term.value.lower()
            return needle in str(record.get("src") or "").lower() or needle in str(record.get("dst") or "").lower()
        if field == "domain":
            needle = term.value.lower()
            return (
                needle in str(record.get("src_domain") or "").lower()
                or needle in str(record.get("dst_domain") or "").lower()
            )
        if field == "src":
            return term.value.lower() in str(record.get("src") or "").lower()
        if field == "dst":
            return term.value.lower() in str(record.get("dst") or "").lower()
        if field == "port":
            for port in (record.get("src_port"), record.get("dst_port")):
                if not port:
                    continue
                number = int(port)
                if term.allowed:
                    if number in term.allowed:
                        return True
                    continue
                if term.number is not None and term.upper is not None:
                    if term.number <= number <= term.upper:
                        return True
            return False
        if field == "protocol":
            needle = term.value.lower()
            return any(
                needle in str(record.get(key) or "").lower()
                for key in ("protocol", "transport", "app")
            )
        if field == "app":
            return term.value.lower() in str(record.get("app") or "").lower()
        if field == "category":
            needle = term.value.lower()
            return (
                needle in str(record.get("category") or "").lower()
                or needle in str(record.get("category_label") or "").lower()
            )
        if field == "service":
            needle = term.value.lower()
            return (
                needle in str(record.get("service_label") or "").lower()
                or needle in str(record.get("service_key") or "").lower()
            )
        if field == "site":
            needle = term.value.lower()
            return (
                needle in str(record.get("site_label") or "").lower()
                or needle in str(record.get("site_key") or "").lower()
            )
        if field == "flow":
            return str(record.get("flow_id") or "") == term.value
        if field == "process":
            needle = term.value.lower()
            return needle in str(record.get("process") or "").lower() or needle == str(record.get("pid") or "")
        if field == "pid":
            return str(record.get("pid") or "") == term.value
        if field == "direction":
            return str(record.get("direction") or "") == term.value
        if field == "proxy":
            value = term.value
            proxy_type = str(record.get("proxy_type") or "")
            confidence = str(record.get("proxy_confidence") or "")
            if value == "yes":
                return bool(proxy_type)
            if value == "no":
                return not proxy_type
            if value == "possible":
                return confidence == "possible" and bool(proxy_type)
            if value == "confirmed":
                return confidence == "confirmed" and bool(proxy_type)
            needle = value.lower()
            return needle in proxy_type.lower() or needle in str(record.get("proxy_target") or "").lower()
        if field == "len":
            try:
                length = int(record.get("length") or 0)
            except (TypeError, ValueError):
                return False
            assert term.number is not None
            if term.upper is not None:
                return term.number <= length <= term.upper
            if term.compare == ">":
                return length > term.number
            if term.compare == ">=":
                return length >= term.number
            if term.compare == "<":
                return length < term.number
            if term.compare == "<=":
                return length <= term.number
            return length == term.number
        # 自由文本
        haystack = " ".join(
            str(record.get(key) or "")
            for key in (
                "src", "dst", "src_ip", "dst_ip", "src_mac", "dst_mac",
                "src_domain", "dst_domain",
                "src_port", "dst_port", "transport", "app", "protocol",
                "direction", "summary", "process", "pid", "proxy_type",
                "proxy_target", "proxy_confidence", "category", "category_label",
                "service_key", "service_label", "site_key", "site_label", "activity",
            )
        ).lower()
        return term.value.lower() in haystack
