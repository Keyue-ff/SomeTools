"""代理合规策略：判定出口流量是否经过代理，并记录越界事件。

设计要点
--------
1. **出口路径是三态**。本模块用 ``route`` 表达三种状态：

   - ``via_proxy``  这次连接是从代理出口出去的
   - ``direct``     这次连接直接出网，没有经过代理出口
   - ``unknown``    无法判定（入站、本机内部通信、非公网目标等）

   只有 ``direct`` 才会进入截断流程；``unknown`` 一律放行。

2. **判定依据是"出口路径"，自检测与显式配置并行**。两条线索同时生效，
   任意一条成立就判定为经过代理：

   - **自检测**：代理握手（HTTP CONNECT / SOCKS）、本机代理端点、
     连接归组判定、可信代理进程名单；
   - **显式配置**：用户填写的代理出口（本地端口 / 远程服务器 IP / IP 段）。

   两条都不成立才判定为"直连出口"。显式配置让判定更确定，自检测补上了
   配置覆盖不到的代理形态，两者互不替代。

3. **作用域优先于全局**。规则可以限定作用程序、目标域名或目标 IP；
   没有任何作用域的规则才是全局规则。固定放行名单（Windows 更新 / 商店 /
   证书吊销检查）始终生效，用来保护系统自身的直连流量。

4. **策略与执行分离**。本模块只负责"判定 + 记录"，真正的系统级截断由
   ``enforcer.py`` 负责，两者通过 :class:`Violation` 交接。
"""

from __future__ import annotations

import datetime
import ipaddress
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

from .classifier import PROXY_PROCESSES as _KNOWN_PROXY_PROCESSES

#: 默认信任的代理程序名：它们自己发出的直连属于"代理出站"，不算绕过
_DEFAULT_TRUSTED_PROCESSES = frozenset(_KNOWN_PROXY_PROCESSES)

# 路由三态
ROUTE_VIA_PROXY = "via_proxy"
ROUTE_DIRECT = "direct"
ROUTE_UNKNOWN = "unknown"

ROUTE_LABELS = {
    ROUTE_VIA_PROXY: "经过代理",
    ROUTE_DIRECT: "直连（未经过代理）",
    ROUTE_UNKNOWN: "无法判定",
}

# 执行动作
ACTION_ALERT = "alert"
ACTION_FIREWALL = "firewall"
ACTION_PROCESS = "process"

ACTION_LABELS = {
    ACTION_ALERT: "仅记录",
    ACTION_FIREWALL: "防火墙阻断",
    ACTION_PROCESS: "终止进程",
}

# 策略模式
MODE_OFF = "off"
MODE_ALERT = "alert"
MODE_ENFORCE = "enforce"
MODES = (MODE_OFF, MODE_ALERT, MODE_ENFORCE)

# 单条违规事件保留上限
MAX_VIOLATIONS = 500
# 同一 (规则, 域名, 进程) 在该窗口内不重复计数，避免一条长连接刷屏
DEDUP_WINDOW_SECONDS = 30.0

# 判定为"公网出口"的地址：不是回环、不是私有、不是链路本地
_LOCAL_PREFIXES = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _normalize_domain(value: Any) -> str:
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
    if any(not label or len(label) > 63 for label in text.split(".")):
        return ""
    return text


def _normalize_process(value: Any) -> str:
    text = str(value or "").strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
    if text.endswith(".exe"):
        text = text[:-4]
    return text


def _normalize_path(value: Any) -> str:
    return str(value or "").strip().replace("/", "\\").lower()


#: 公网判定缓存：抓包热路径上会反复解析同一批地址
_PUBLIC_CACHE: dict[str, bool] = {}
_PUBLIC_CACHE_LIMIT = 4096


def is_public_address(value: Any) -> bool:
    """判断地址是否为公网出口目标。"""
    text = str(value or "").split("%", 1)[0].strip()
    if not text:
        return False
    cached = _PUBLIC_CACHE.get(text)
    if cached is not None:
        return cached
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if address.is_unspecified or address.is_loopback or address.is_link_local:
        result = False
    elif address.is_multicast:
        result = False
    elif isinstance(address, ipaddress.IPv4Address):
        result = not any(address in net for net in _LOCAL_PREFIXES if net.version == 4)
    else:
        result = not any(address in net for net in _LOCAL_PREFIXES if net.version == 6)
    if len(_PUBLIC_CACHE) >= _PUBLIC_CACHE_LIMIT:
        _PUBLIC_CACHE.clear()
    _PUBLIC_CACHE[text] = result
    return result


def domain_matches(domain: str, suffix: str) -> bool:
    """域名是否命中规则后缀（支持精确域名与子域通配）。"""
    if not domain or not suffix:
        return False
    suffix = suffix.lower().strip().rstrip(".")
    if not suffix:
        return False
    if suffix.startswith("*."):
        suffix = suffix[2:]
        return domain == suffix or domain.endswith("." + suffix)
    return domain == suffix or domain.endswith("." + suffix)


# ---------------------------------------------------------------------------
# 固定放行名单
# ---------------------------------------------------------------------------

#: Windows 更新相关域名（必须直连，拦掉会导致系统更新失败）
ALLOW_DOMAINS_WINDOWS_UPDATE = (
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "windows.com",
    "windowsupdate.microsoft.com",
    "fe2cr.update.microsoft.com",
    "mp.microsoft.com",
    "apps.microsoft.com",
    "store.microsoft.com",
    "storeedgefd.dsx.mp.microsoft.com",
    "displaycatalog.mp.microsoft.com",
    "purchase.mp.microsoft.com",
    "licensing.mp.microsoft.com",
)

#: 证书吊销检查（CRL / OCSP）域名
ALLOW_DOMAINS_CRL = (
    "crl.microsoft.com",
    "crl3.digicert.com",
    "ocsp.digicert.com",
    "crl.globalsign.com",
    "ocsp.globalsign.com",
    "crl.pki.goog",
    "ocsp.pki.goog",
    "crl.verisign.com",
    "ocsp.verisign.com",
    "crl.sectigo.com",
    "ocsp.sectigo.com",
    "crl.usertrust.com",
    "ocsp.usertrust.com",
    "crl.comodoca.com",
    "ocsp.comodoca.com",
    "crl.entrust.net",
    "ocsp.entrust.com",
    "crl.godaddy.com",
    "ocsp.godaddy.com",
    "crl.identrust.com",
    "ocsp.identrust.com",
)

#: 固定放行域名总表
FIXED_ALLOW_DOMAINS: tuple[str, ...] = (
    ALLOW_DOMAINS_WINDOWS_UPDATE + ALLOW_DOMAINS_CRL
)

#: 固定放行的系统进程（更新服务、商店、证书校验等）
FIXED_ALLOW_PROCESSES: tuple[str, ...] = (
    "svchost",
    "trustedinstaller",
    "wuauclt",
    "usosvc",
    "mousocoreworker",
    "backgroundtransferhost",
    "microsoftstore",
    "microsoftedgeupdate",
    "microsoftedgewebview",
    "storeengagement",
    "systemsettings",
    "securityhealthsystray",
    "cryptsvc",
    "certutil",
    "wsappx",
)

#: 固定放行的端口（基础设施流量，不属于"绕过代理"）
FIXED_ALLOW_PORTS: tuple[int, ...] = (
    67, 68,      # DHCP
    123,         # NTP
    137, 138, 139,  # NetBIOS
    1900,        # SSDP
    5353,        # mDNS
    5355,        # LLMNR
)


def allowlist_reason(record: dict[str, Any]) -> str:
    """判断记录是否命中固定放行名单，返回放行理由；未命中返回空串。"""
    domain = _normalize_domain(
        record.get("service_domain")
        or record.get("dst_domain")
        or (record.get("details") or {}).get("tls_sni")
        or ""
    )
    if domain:
        for suffix in FIXED_ALLOW_DOMAINS:
            if domain_matches(domain, suffix):
                return f"{domain} 属于系统固定放行名单"

    process = _normalize_process(record.get("process"))
    if process and process in FIXED_ALLOW_PROCESSES:
        return f"进程 {process} 属于系统固定放行名单"

    ports = {record.get("src_port"), record.get("dst_port")}
    try:
        for port in ports:
            if port and int(port) in FIXED_ALLOW_PORTS:
                return f"端口 {int(port)} 属于基础设施端口"
    except (TypeError, ValueError):
        pass
    return ""


# ---------------------------------------------------------------------------
# 代理出口
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProxyEndpoint:
    """一个代理出口。host 可以是 IP、CIDR、localhost 或域名。"""

    host: str
    port: int | None = None
    label: str = ""

    @classmethod
    def from_dict(cls, raw: Any) -> "ProxyEndpoint | None":
        if isinstance(raw, str):
            return parse_endpoint(raw)
        if not isinstance(raw, dict):
            return None
        host = str(raw.get("host") or "").strip()
        if not host:
            return None
        port: int | None = None
        raw_port = raw.get("port")
        if raw_port not in (None, "", 0):
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                port = None
            if port is not None and not (1 <= port <= 65535):
                port = None
        return cls(
            host=host,
            port=port,
            label=str(raw.get("label") or "")[:64],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "label": self.label,
        }

    def describe(self) -> str:
        base = f"{self.host}:{self.port}" if self.port else self.host
        return f"{base}（{self.label}）" if self.label else base


def parse_endpoint(text: str) -> ProxyEndpoint | None:
    """解析 "host:port" / "host" 形式的代理出口。"""
    raw = str(text or "").strip()
    if not raw:
        return None
    if raw.startswith("["):  # [::1]:7890
        end = raw.find("]")
        if end < 0:
            return None
        host = raw[1:end]
        rest = raw[end + 1:]
        port_text = rest[1:] if rest.startswith(":") else ""
    elif raw.count(":") == 1:
        host, _, port_text = raw.partition(":")
    else:
        host, port_text = raw, ""
    host = host.strip()
    if not host:
        return None
    port: int | None = None
    if port_text.strip().isdigit():
        candidate = int(port_text.strip())
        if 1 <= candidate <= 65535:
            port = candidate
    return ProxyEndpoint(host=host, port=port)


#: 域名型出口的解析结果缓存（避免每个包都做一次 DNS）
_HOST_RESOLVE_CACHE: dict[str, list[str]] = {}
_HOST_RESOLVE_LOCK = threading.Lock()


def resolve_host(host: str) -> list[str]:
    """把主机名解析成 IP 列表；解析失败返回空表（不抛异常）。"""
    key = host.strip().lower()
    if not key:
        return []
    with _HOST_RESOLVE_LOCK:
        cached = _HOST_RESOLVE_CACHE.get(key)
    if cached is not None:
        return cached
    if key in ("localhost", "localhost.localdomain"):
        result = ["127.0.0.1", "::1"]
    else:
        try:
            infos = socket.getaddrinfo(key, None)
        except Exception:
            result = []
        else:
            result = []
            for info in infos:
                ip = info[4][0]
                if ip and ip not in result:
                    result.append(ip)
    with _HOST_RESOLVE_LOCK:
        if len(_HOST_RESOLVE_CACHE) > 256:
            _HOST_RESOLVE_CACHE.clear()
        _HOST_RESOLVE_CACHE[key] = result
    return result


def ip_matches(ip: str, pattern: str) -> bool:
    """IP 是否命中模式（精确地址或 CIDR 网段）。"""
    text = str(ip or "").split("%", 1)[0].strip()
    rule = str(pattern or "").strip()
    if not text or not rule:
        return False
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if "/" in rule:
        try:
            network = ipaddress.ip_network(rule, strict=False)
        except ValueError:
            return False
        return address.version == network.version and address in network
    try:
        return address == ipaddress.ip_address(rule)
    except ValueError:
        return False


def endpoint_matches(endpoint: ProxyEndpoint, ip: str, port: int | None) -> bool:
    """目标地址是否就是该代理出口。端口为空时只比地址。"""
    if not endpoint.host:
        return False
    if endpoint.port and port and int(port) != endpoint.port:
        return False
    host = endpoint.host.strip().lower()
    if ip_matches(ip, host):
        return True
    if host in ("localhost", "localhost.localdomain"):
        try:
            return ipaddress.ip_address(ip.split("%", 1)[0]).is_loopback
        except ValueError:
            return False
    if "/" in host:
        return False
    # 域名型出口：比较解析结果
    for resolved in resolve_host(host):
        if ip_matches(ip, resolved):
            return True
    return False


# ---------------------------------------------------------------------------
# 预置策略
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RulePreset:
    key: str
    label: str
    description: str
    domains: tuple[str, ...]


#: 默认关注的目标：AI 服务直连属于典型绕过代理场景
DEFAULT_PRESETS: tuple[RulePreset, ...] = (
    RulePreset(
        key="ai-services",
        label="AI 服务",
        description="ChatGPT、Claude、Gemini 等 AI 服务；直连即视为绕过代理",
        domains=(
            "chatgpt.com", "chat.openai.com", "openai.com", "oaistatic.com",
            "oaiusercontent.com", "sora.com",
            "claude.ai", "anthropic.com", "api.anthropic.com",
            "gemini.google.com", "bard.google.com", "generativelanguage.googleapis.com",
            "copilot.microsoft.com", "copilot.cloud.microsoft",
            "huggingface.co", "hf.co", "poe.com", "perplexity.ai",
        ),
    ),
    RulePreset(
        key="ai-tools",
        label="AI 开发工具",
        description="本地 AI 工具与模型服务的回源域名",
        domains=(
            "api.openai.com", "api.anthropic.com", "openrouter.ai",
            "githubcopilot.com", "copilot-proxy.githubusercontent.com",
            "grok.com", "x.ai", "mistral.ai", "deepseek.com",
        ),
    ),
)


def default_policy() -> dict[str, Any]:
    """默认策略。

    - 演练模式**默认关闭**：一旦发现直连出口就直接截断；
    - 默认动作是防火墙阻断，只截断流量，不终止进程；
    - 默认规则作用于"所有未经过代理出口的公网直连"，系统固定放行名单始终生效。
    """
    rules: list[dict[str, Any]] = [
        {
            "id": "direct-egress",
            "label": "未经过代理的直连出口",
            "description": "所有没有从代理出口发出的公网连接；可限定作用程序",
            "enabled": True,
            "scope_process": [],
            "scope_domains": [],
            "scope_ips": [],
            "domains": [],
            "processes": [],
            "action": ACTION_FIREWALL,
        },
    ]
    for preset in DEFAULT_PRESETS:
        rules.append({
            "id": preset.key,
            "label": preset.label,
            "description": preset.description,
            "enabled": True,
            "scope_process": [],
            "scope_domains": list(preset.domains),
            "scope_ips": [],
            "domains": list(preset.domains),
            "processes": [],
            "action": ACTION_FIREWALL,
        })
    return {
        "enabled": True,
        "mode": MODE_ENFORCE,
        "dry_run": False,
        "proxy_egress": [],
        "trusted_processes": sorted(_DEFAULT_TRUSTED_PROCESSES),
        "rules": rules,
    }


# ---------------------------------------------------------------------------
# 规则与事件
# ---------------------------------------------------------------------------

@dataclass
class GuardRule:
    id: str
    label: str
    description: str = ""
    enabled: bool = True
    # 作用域：为空表示不限（全局规则）
    scope_process: list[str] = field(default_factory=list)
    scope_domains: list[str] = field(default_factory=list)
    scope_ips: list[str] = field(default_factory=list)
    # 兼容字段：domains/processes 视作作用域的一部分
    domains: list[str] = field(default_factory=list)
    processes: list[str] = field(default_factory=list)
    action: str = ACTION_FIREWALL

    @classmethod
    def from_dict(cls, raw: Any) -> "GuardRule | None":
        if not isinstance(raw, dict):
            return None
        rule_id = str(raw.get("id") or "").strip()[:64]
        if not rule_id:
            return None

        def _domains(values: Any) -> list[str]:
            out: list[str] = []
            for item in values or []:
                domain = _normalize_domain(item)
                if domain and domain not in out:
                    out.append(domain)
            return out

        def _processes(values: Any) -> list[str]:
            out: list[str] = []
            for item in values or []:
                proc = str(item or "").strip().lower()
                if proc and proc not in out:
                    out.append(proc)
            return out

        scope_domains = _domains(raw.get("scope_domains"))
        scope_process = _processes(raw.get("scope_process"))
        scope_ips: list[str] = []
        for item in raw.get("scope_ips") or []:
            text = str(item or "").strip()
            if text and text not in scope_ips:
                scope_ips.append(text)

        # 兼容：domains / processes 同时也是作用域
        domains = _domains(raw.get("domains"))
        processes = _processes(raw.get("processes"))
        for domain in domains:
            if domain not in scope_domains:
                scope_domains.append(domain)
        for proc in processes:
            if proc not in scope_process:
                scope_process.append(proc)

        action = str(raw.get("action") or ACTION_FIREWALL).strip().lower()
        if action not in (ACTION_ALERT, ACTION_FIREWALL, ACTION_PROCESS):
            action = ACTION_FIREWALL
        return cls(
            id=rule_id,
            label=str(raw.get("label") or rule_id)[:64],
            description=str(raw.get("description") or "")[:200],
            enabled=bool(raw.get("enabled", True)),
            scope_process=scope_process[:64],
            scope_domains=scope_domains[:256],
            scope_ips=scope_ips[:256],
            domains=domains,
            processes=processes,
            action=action,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "description": self.description,
            "enabled": self.enabled,
            "scope_process": list(self.scope_process),
            "scope_domains": list(self.scope_domains),
            "scope_ips": list(self.scope_ips),
            "domains": list(self.domains),
            "processes": list(self.processes),
            "action": self.action,
        }

    @property
    def is_global(self) -> bool:
        """没有任何作用域的规则作用于全部流量。"""
        return not (self.scope_process or self.scope_domains or self.scope_ips)

    def matches_scope(self, record: dict[str, Any]) -> bool:
        """记录是否落在本规则的作用域内。

        作用域之间是"与"的关系：同时限定了程序和域名时，要求两者都命中
        （例如"只拦 claude 访问 github"）；只限定一种时按该种判断。
        """
        if self.is_global:
            return True

        checks: list[bool] = []
        if self.scope_process:
            checks.append(_process_in_scope(
                record.get("process"), record.get("process_path"), self.scope_process
            ))
        if self.scope_domains:
            domain = _normalize_domain(
                record.get("service_domain") or record.get("dst_domain") or ""
            )
            checks.append(bool(domain) and any(
                domain_matches(domain, suffix) for suffix in self.scope_domains
            ))
        if self.scope_ips:
            ip = str(record.get("remote_ip") or record.get("dst_ip") or "")
            checks.append(any(ip_matches(ip, pattern) for pattern in self.scope_ips))
        if not checks:
            return True
        return all(checks)


def _process_in_scope(process: Any, process_path: Any, patterns: Iterable[str]) -> bool:
    """进程的名称或路径是否落在作用域内。"""
    name = _normalize_process(process)
    path = _normalize_path(process_path)
    for pattern in patterns:
        text = str(pattern or "").strip().lower()
        if not text:
            continue
        has_sep = "\\" in text or "/" in text
        if has_sep:
            if path and path == _normalize_path(text):
                return True
            if path and path.endswith("\\" + text.rsplit("\\", 1)[-1]) and path == _normalize_path(text):
                return True
            continue
        # 纯名称：同时匹配进程名与 exe 文件名
        if name and name == _normalize_process(text):
            return True
        if path:
            base = path.rsplit("\\", 1)[-1]
            if base == text or base == text + ".exe":
                return True
    return False


@dataclass
class Violation:
    id: int
    ts: float
    rule_id: str
    rule_label: str
    domain: str
    remote_ip: str
    remote_port: int | None
    process: str
    pid: int | None
    route: str
    reason: str
    action: str
    enforced: bool
    detail: str = ""
    process_path: str = ""
    scope: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "time": _format_time(self.ts),
            "rule_id": self.rule_id,
            "rule_label": self.rule_label,
            "domain": self.domain,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "process": self.process,
            "process_path": self.process_path,
            "pid": self.pid,
            "route": self.route,
            "route_label": ROUTE_LABELS.get(self.route, self.route),
            "reason": self.reason,
            "action": self.action,
            "action_label": ACTION_LABELS.get(self.action, self.action),
            "enforced": self.enforced,
            "scope": self.scope,
            "detail": self.detail,
        }


def _format_time(ts: float) -> str:
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


# ---------------------------------------------------------------------------
# 路由判定
# ---------------------------------------------------------------------------

def detect_route(
    record: dict[str, Any],
    trusted_proxy_processes: Iterable[str] | None = None,
    proxy_endpoints: Iterable[ProxyEndpoint] | None = None,
) -> tuple[str, str]:
    """判定一条记录/连接的出口路径，返回 (route, reason)。

    **自检测与显式代理出口是并行关系**，不存在谁给谁兜底：

    - 自检测：代理握手、本机代理端点、连接归组判定、可信代理进程；
    - 显式配置：用户填写的代理出口（本地端口 / 远程服务器 IP / IP 段）。

    两条线索任意一条成立就判定为"经过代理"，同时成立也只是一条结论。
    两条都不成立，才判定为"直连出口"。
    """
    direction = str(record.get("direction") or "unknown").lower()
    proxy_type = str(record.get("proxy_type") or "")
    proxy_confidence = str(record.get("proxy_confidence") or "")
    remote_ip = str(record.get("remote_ip") or record.get("dst_ip") or "")
    remote_port = record.get("dst_port")
    process = _normalize_process(record.get("process"))

    # 1) 不是出站流量，不属于"出口绕过"
    if direction != "outbound":
        return ROUTE_UNKNOWN, "非出站流量"

    # 2) 代理证据组：任意一条成立即判定为经过代理
    #    注意这一组必须在"目标是不是公网地址"之前判断——连本机代理
    #    （127.0.0.1）本身就是代理流量，不能因为目标不是公网地址就放行。
    if process and trusted_proxy_processes and process in trusted_proxy_processes:
        return ROUTE_VIA_PROXY, f"由代理进程 {process} 发出，属于代理出站"

    for endpoint in proxy_endpoints or ():
        if endpoint_matches(endpoint, remote_ip, remote_port):
            return ROUTE_VIA_PROXY, f"目标是已配置的代理出口 {endpoint.describe()}"

    if proxy_type and proxy_confidence == "confirmed":
        return ROUTE_VIA_PROXY, f"已确认代理握手（{proxy_type}）"

    if proxy_type and is_local_endpoint(record):
        return ROUTE_VIA_PROXY, f"连接目标是本机代理（{proxy_type}）"

    if record.get("via_proxy") and not proxy_type:
        return ROUTE_VIA_PROXY, "连接归组判定为经过代理"

    # 3) 系统固定放行名单
    allowed = allowlist_reason(record)
    if allowed:
        return ROUTE_UNKNOWN, allowed

    # 4) 目标不是公网地址（回环 / 内网 / 组播 / 链路本地）
    if not is_public_address(remote_ip):
        return ROUTE_UNKNOWN, "目标不是公网地址"

    # 5) 没有任何代理线索 —— 直连出口
    suffix = f"（进程 {process}）" if process else ""
    return ROUTE_DIRECT, f"直接连接公网地址 {remote_ip}，未经过代理出口{suffix}"


def is_local_endpoint(record: dict[str, Any]) -> bool:
    """连接的任一端是否是本机地址。"""
    for key in ("dst_ip", "src_ip", "remote_ip"):
        value = str(record.get(key) or "").split("%", 1)[0]
        if not value:
            continue
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.is_loopback:
            return True
    return bool(record.get("is_local_proxy"))


# ---------------------------------------------------------------------------
# 守卫
# ---------------------------------------------------------------------------

class Guard:
    """策略判定与事件记录的中心。

    Guard 只做判定，不直接改动系统；执行由 :class:`enforcer.Enforcer` 负责。
    """

    def __init__(self, enforcer: Any | None = None) -> None:
        self._lock = threading.RLock()
        self._enabled = True
        self._mode = MODE_ENFORCE
        self._dry_run = False
        self._rules: list[GuardRule] = []
        self._violations: list[Violation] = []
        self._next_id = 1
        self._dedup: dict[tuple[str, str, str], float] = {}
        self._enforcer = enforcer
        self._last_error = ""
        self._blocked_targets: dict[str, str] = {}
        self._trusted_processes: set[str] = set(_DEFAULT_TRUSTED_PROCESSES)
        self._proxy_endpoints: list[ProxyEndpoint] = []
        # 待补充信息的违规：域名通常在 TLS ClientHello 里可见，
        # 而进程关联要到后面的包才能确定，这里按连接暂存并回填。
        self._pending: dict[str, dict[str, Any]] = {}
        self.reset_policy(default_policy())

    # -- 策略 ---------------------------------------------------------------
    def reset_policy(self, policy: dict[str, Any]) -> None:
        rules: list[GuardRule] = []
        for raw in (policy.get("rules") or []):
            rule = GuardRule.from_dict(raw)
            if rule is not None:
                rules.append(rule)
        trusted = {
            proc for proc in
            (_normalize_process(item) for item in (policy.get("trusted_processes") or []))
            if proc
        }
        endpoints: list[ProxyEndpoint] = []
        for raw in (policy.get("proxy_egress") or []):
            endpoint = ProxyEndpoint.from_dict(raw)
            if endpoint is not None:
                endpoints.append(endpoint)
        with self._lock:
            self._enabled = bool(policy.get("enabled", True))
            mode = str(policy.get("mode") or MODE_ENFORCE).strip().lower()
            self._mode = mode if mode in MODES else MODE_ENFORCE
            self._dry_run = bool(policy.get("dry_run", False))
            self._rules = rules
            self._trusted_processes = trusted or set(_DEFAULT_TRUSTED_PROCESSES)
            self._proxy_endpoints = endpoints

    def policy(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "mode": self._mode,
                "dry_run": self._dry_run,
                "proxy_egress": [item.to_dict() for item in self._proxy_endpoints],
                "trusted_processes": sorted(self._trusted_processes),
                "rules": [rule.to_dict() for rule in self._rules],
            }

    @property
    def enforcer(self) -> Any | None:
        return self._enforcer

    def set_enforcer(self, enforcer: Any | None) -> None:
        with self._lock:
            self._enforcer = enforcer

    @property
    def proxy_endpoints(self) -> list[ProxyEndpoint]:
        with self._lock:
            return list(self._proxy_endpoints)

    # -- 判定 ---------------------------------------------------------------
    def evaluate(self, record: dict[str, Any]) -> dict[str, Any] | None:
        """评估一条记录，返回命中的规则与路由信息；未命中返回 None。

        返回值包含 ``route``，即使没有命中规则也会给出，便于界面展示
        "这条流量是否经过代理"。
        """
        with self._lock:
            if not self._enabled or self._mode == MODE_OFF:
                return None
            rules = list(self._rules)
            mode = self._mode
            dry_run = self._dry_run
            trusted = frozenset(self._trusted_processes)
            endpoints = tuple(self._proxy_endpoints)

        route, route_reason = detect_route(record, trusted, endpoints)
        domain = _normalize_domain(
            record.get("service_domain")
            or record.get("dst_domain")
            or ""
        )
        process = _normalize_process(record.get("process"))
        remote_ip = str(record.get("remote_ip") or record.get("dst_ip") or "")

        # 只有明确直连才需要继续；其余直接放行
        if route != ROUTE_DIRECT:
            return {
                "route": route,
                "route_reason": route_reason,
                "matched": False,
                "rule": None,
                "domain": domain,
            }

        for rule in rules:
            if not rule.enabled:
                continue
            # matches_scope 已经处理了程序 / 域名 / 地址三类作用域
            # （同时限定多种时取交集），这里不再重复判断。
            if not rule.matches_scope(record):
                continue
            return {
                "route": route,
                "route_reason": route_reason,
                "matched": True,
                "rule": rule,
                "domain": domain,
                "process": process,
                "process_path": str(record.get("process_path") or ""),
                "remote_ip": remote_ip,
                "remote_port": record.get("dst_port"),
                "pid": record.get("pid"),
                "mode": mode,
                "dry_run": dry_run,
            }
        return {
            "route": route,
            "route_reason": route_reason,
            "matched": False,
            "rule": None,
            "domain": domain,
        }

    # -- 事件 ---------------------------------------------------------------
    def enrich(
        self,
        violation: Violation,
        process: str,
        pid: int | None,
        process_path: str = "",
    ) -> None:
        """把后续包才拿到的进程信息回填到已记录的违规事件。"""
        if violation.id <= 0 or (process == violation.process and not process_path):
            return
        with self._lock:
            old_process = violation.process
            if process:
                violation.process = process
                violation.pid = pid
            if process_path:
                violation.process_path = process_path
            # 去重键包含进程名，进程回填后要迁移到新键上，
            # 否则后续同连接的包会被当成"新事件"再记一次。
            if process and process != old_process:
                self._dedup[(violation.rule_id, violation.domain, process)] = violation.ts
                self._dedup.pop(
                    (violation.rule_id, violation.domain, old_process), None
                )

    def update_outcome(self, violation: Violation, enforced: bool, detail: str) -> None:
        """回填截断的真实执行结果（后台线程完成后调用）。"""
        if violation.id <= 0:
            return
        with self._lock:
            violation.enforced = bool(enforced)
            if detail:
                violation.detail = detail[:300]

    def note_pending(self, connection: str, info: dict[str, Any]) -> None:
        """暂存一条"已判定但信息不全"的违规，等待后续包补齐。"""
        if not connection:
            return
        with self._lock:
            if len(self._pending) > 512:
                self._pending.clear()
            self._pending[connection] = info

    def pending_for(self, connection: str) -> dict[str, Any] | None:
        if not connection:
            return None
        with self._lock:
            return self._pending.get(connection)

    def drop_pending(self, connection: str) -> None:
        with self._lock:
            self._pending.pop(connection, None)

    def pending_items(self) -> list[dict[str, Any]]:
        """待补充信息的违规快照（供后台补齐与超时兜底使用）。"""
        with self._lock:
            return list(self._pending.values())

    def record(
        self,
        *,
        rule: GuardRule,
        domain: str,
        remote_ip: str,
        remote_port: int | None,
        process: str,
        pid: int | None,
        route: str,
        reason: str,
        action: str,
        enforced: bool,
        detail: str = "",
        ts: float | None = None,
        process_path: str = "",
        scope: str = "",
    ) -> Violation:
        now = float(ts if ts is not None else time.time())
        with self._lock:
            key = (rule.id, domain, process)
            previous = self._dedup.get(key)
            if previous is not None and now - previous < DEDUP_WINDOW_SECONDS:
                return Violation(
                    id=0, ts=now, rule_id=rule.id, rule_label=rule.label,
                    domain=domain, remote_ip=remote_ip, remote_port=remote_port,
                    process=process, pid=pid, route=route, reason=reason,
                    action=action, enforced=enforced, detail="（重复事件已折叠）",
                    process_path=process_path, scope=scope,
                )
            self._dedup[key] = now
            violation = Violation(
                id=self._next_id,
                ts=now,
                rule_id=rule.id,
                rule_label=rule.label,
                domain=domain,
                remote_ip=remote_ip,
                remote_port=remote_port,
                process=process,
                pid=pid,
                route=route,
                reason=reason,
                action=action,
                enforced=enforced,
                detail=detail,
                process_path=process_path,
                scope=scope,
            )
            self._next_id += 1
            self._violations.append(violation)
            if len(self._violations) > MAX_VIOLATIONS:
                del self._violations[: len(self._violations) - MAX_VIOLATIONS]
            if len(self._dedup) > 512:
                cutoff = now - DEDUP_WINDOW_SECONDS * 4
                for dedup_key, stamp in list(self._dedup.items()):
                    if stamp < cutoff:
                        self._dedup.pop(dedup_key, None)
            return violation

    def violations(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            items = self._violations[-max(1, int(limit)):]
            return [item.to_dict() for item in items]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            violations = list(self._violations)
        enforced = sum(1 for item in violations if item.enforced)
        domains = {item.domain for item in violations if item.domain}
        processes = {item.process for item in violations if item.process}
        return {
            "total": len(violations),
            "enforced": enforced,
            "blocked": max(0, len(violations) - enforced),
            "unique_domains": len(domains),
            "unique_processes": len(processes),
            "last_violation_at": violations[-1].ts if violations else 0.0,
        }

    def blocked_targets(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {"ip": ip, "reason": reason}
                for ip, reason in sorted(self._blocked_targets.items())
            ]

    def note_blocked_target(self, ip: str, reason: str) -> None:
        if not ip:
            return
        with self._lock:
            self._blocked_targets[str(ip)] = reason

    def set_last_error(self, message: str) -> None:
        with self._lock:
            self._last_error = str(message or "")[:400]

    def last_error(self) -> str:
        with self._lock:
            return self._last_error


def policy_summary(policy: dict[str, Any]) -> str:
    """给界面用的一行策略摘要。"""
    rules = [rule for rule in (policy.get("rules") or []) if rule.get("enabled")]
    if not policy.get("enabled") or policy.get("mode") == MODE_OFF:
        return "防护已关闭，不做绕过检测。"
    mode = "仅告警" if policy.get("mode") == MODE_ALERT else "强制截断"
    dry = "（演练模式，不改动系统）" if policy.get("dry_run") else ""
    egress = policy.get("proxy_egress") or []
    egress_text = (
        "、".join(
            f"{item.get('host')}{':' + str(item['port']) if item.get('port') else ''}"
            for item in egress[:3]
        )
        if egress else "未配置"
    )
    return (
        f"{mode}{dry} · 生效规则 {len(rules)} 条 · "
        f"代理出口：{egress_text} · 自检测同时生效"
    )
