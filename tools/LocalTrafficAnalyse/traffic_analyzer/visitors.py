"""访客画像：入站来源的本地聚合与风险信号判定。

这一层**完全本地**，不发起任何网络请求，断网也照常工作。它回答的是
"这个访客是谁、用什么工具访问我、干了什么"——而不是"他来自哪个国家"。

两种数据源汇入同一个访客模型：

- **抓包**：``observe_packet`` 吃解析后的数据包记录，只看入站连接；
  访客 IP 取 ``src_ip``（入站时远端在 src、本机在 dst）。
- **Web 日志**：``observe_log`` 吃 weblog.py 归一化后的记录，
  覆盖"网站托管在别的机器上"的情况。

风险信号全部基于本地可见的证据，不用等归属查询回来。
"""

from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass, field
from typing import Any

#: 访客表上限，超出后按 last_seen 淘汰最旧的
MAX_VISITORS = 5000
#: 路径统计上限（跨访客的稀有度判定用）
MAX_PATH_STATS = 20000

#: 端口扫描判定阈值（同一访客触达的不同目标端口数）
PORT_SCAN_THRESHOLD = 8
#: 服务枚举判定阈值（同一访客触达的不同服务数）
SERVICE_SCAN_THRESHOLD = 4
#: 凭据爆破判定阈值（同一路径的请求次数）
BRUTEFORCE_THRESHOLD = 20
#: 路径稀有度阈值（一个路径被多少个不同 IP/UA 访问过算罕见）
RARE_PATH_THRESHOLD = 3
#: 无 UA 且集中访问的路径数阈值
NO_UA_PATH_THRESHOLD = 5
#: 同一访客的 JA3 数量上限（超过说明在轮换指纹）
JA3_MISMATCH_THRESHOLD = 3

#: 计算"请求节奏"至少需要的连接间隔样本数
TIMING_MIN_SAMPLES = 5
#: 参与节奏计算的连接时刻保留条数
TIMING_MAX_SAMPLES = 64
#: 间隔变异系数低于此值 → 判定为机械节奏（可作为跨 IP 关联依据）
TIMING_STEADY_CV = 0.35
#: 间隔变异系数高于此值 → 判定为突发型（不作为关联依据）
TIMING_BURSTY_CV = 1.2
#: 节奏签名的间隔分桶边界（秒）
TIMING_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
#: 首次出现后的突发连接数与时间窗
BURST_CONNECTIONS = 30
BURST_WINDOW = 60.0

#: 常见端口 → 服务名，用于"服务枚举"判定
PORT_SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 2375: "Docker", 3000: "Node",
    3306: "MySQL", 3389: "RDP", 5000: "UPnP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9090: "Prometheus",
    9200: "Elasticsearch", 27017: "MongoDB",
}

#: 判定为"内网来源"的地址段，不计入访客表
_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def is_public_ip(value: Any) -> bool:
    """是否是可作为访客的公网地址。"""
    text = str(value or "").split("%", 1)[0].strip()
    if not text:
        return False
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if address.is_loopback or address.is_link_local or address.is_multicast:
        return False
    if address.is_private:
        return False
    if address.is_unspecified:
        return False
    return True


def service_for_port(port: Any) -> str:
    """目标端口对应的服务名（未知端口返回空串）。"""
    try:
        value = int(port)
    except (TypeError, ValueError):
        return ""
    return PORT_SERVICES.get(value, "")


def _timing_bucket(interval: float) -> str:
    """把连接间隔分桶，得到稳定的节奏签名。

    分桶要够粗：两个扫描器如果都是"每 200 多毫秒一个连接"，哪怕差了
    几十毫秒也应该落进同一个桶，否则永远关联不上。
    """
    for edge in TIMING_BUCKETS:
        if interval < edge:
            return str(edge)
    return "999"


def _source_matches(sources: set[str], wanted: str) -> bool:
    """来源筛选。

    访客的来源标记形如 ``capture`` / ``log:nginx`` / ``log:iis``，
    因此筛选值 ``log`` 要能匹配所有 ``log:*``。
    """
    key = str(wanted or "").strip().lower()
    if not key:
        return True
    for source in sources:
        text = str(source).lower()
        if text == key or text.startswith(key + ":"):
            return True
    return False


@dataclass
class Visitor:
    """一个访客来源 IP 的本地画像。"""

    ip: str
    first_seen: float
    last_seen: float
    connections: int = 0
    packets: int = 0
    bytes: int = 0
    errors: int = 0
    ports: set[int] = field(default_factory=set)
    services: set[str] = field(default_factory=set)
    protocols: set[str] = field(default_factory=set)
    ja3: set[str] = field(default_factory=set)
    tls_profiles: list[dict[str, Any]] = field(default_factory=list)
    user_agents: set[str] = field(default_factory=set)
    header_orders: set[str] = field(default_factory=set)
    methods: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    status_codes: set[int] = field(default_factory=set)
    referers: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    ip_source: str = "peer"
    attribution: dict[str, Any] | None = None
    risk: str = "unknown"
    risk_reasons: list[str] = field(default_factory=list)
    # 记录每个路径的请求次数与失败次数，用于爆破判定
    path_hits: dict[str, int] = field(default_factory=dict)
    path_failures: dict[str, int] = field(default_factory=dict)
    # 连接级到达时刻：用于算"请求节奏"（同一连接内的连续包不算）
    connect_times: list[float] = field(default_factory=list)
    # 上一条记录连到的 (目标地址, 目标端口)，用来判断"是不是新连接"
    last_endpoint: tuple[str, int] = field(default_factory=tuple)
    # 风险结论缓存：访客数据没变就不重算，避免每次轮询都遍历所有路径
    dirty: bool = True
    cached_rare: bool = False

    def to_dict(self, path_rare: bool = False) -> dict[str, Any]:
        """转成可 JSON 序列化的访客摘要。"""
        return {
            "ip": self.ip,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "first_time": _time_text(self.first_seen),
            "last_time": _time_text(self.last_seen),
            "connections": self.connections,
            "packets": self.packets,
            "bytes": self.bytes,
            "errors": self.errors,
            "ports": sorted(self.ports)[:64],
            "port_count": len(self.ports),
            "services": sorted(self.services)[:32],
            "service_count": len(self.services),
            "protocols": sorted(self.protocols)[:16],
            "ja3": sorted(self.ja3)[:8],
            "tls_profiles": self.tls_profiles[:3],
            "user_agents": sorted(self.user_agents)[:8],
            "header_orders": sorted(self.header_orders)[:8],
            "methods": sorted(self.methods)[:16],
            "paths": sorted(self.paths)[:40],
            "path_count": len(self.paths),
            "status_codes": sorted(self.status_codes)[:32],
            "referers": sorted(self.referers)[:8],
            "sources": sorted(self.sources),
            "ip_source": self.ip_source,
            "risk": self.risk,
            "risk_reasons": list(self.risk_reasons),
            "attribution": self.attribution,
            "rare_path": path_rare,
            "timing": self.timing_stats(),
        }

    def note_connection(self, endpoint: tuple[str, int], now: float) -> None:
        """记录一次"新连接"的到达时刻。

        只在连到**新的**目标端口 / 地址时记一笔：同一连接里的连续数据包
        间隔只有毫秒级，拿来算节奏会把统计彻底带偏。
        """
        if endpoint == self.last_endpoint:
            return
        self.last_endpoint = endpoint
        self.connect_times.append(float(now))
        if len(self.connect_times) > TIMING_MAX_SAMPLES:
            del self.connect_times[: len(self.connect_times) - TIMING_MAX_SAMPLES]

    def timing_stats(self) -> dict[str, Any]:
        """连接到达节奏统计。

        只有**机械节奏**才给签名：间隔高度规律的自动化流量，即使换了出口
        IP，间隔往往还是那个间隔，这是很硬的跨 IP 证据。人的浏览间隔
        波动极大，拿它分组只会制造误报，所以不给签名。
        """
        samples = list(self.connect_times)
        intervals: list[float] = []
        for index in range(1, len(samples)):
            gap = samples[index] - samples[index - 1]
            if gap > 0:
                intervals.append(gap)
        stats: dict[str, Any] = {
            "samples": len(intervals),
            "pattern": "unknown",
            "signature": "",
            "median_ms": 0,
            "cv": 0.0,
        }
        if len(intervals) < TIMING_MIN_SAMPLES:
            return stats
        ordered = sorted(intervals)
        median = ordered[len(ordered) // 2]
        mean = sum(intervals) / len(intervals)
        variance = sum((value - mean) ** 2 for value in intervals) / len(intervals)
        cv = (variance ** 0.5) / mean if mean > 0 else 0.0
        stats["median_ms"] = int(median * 1000)
        stats["cv"] = round(cv, 3)
        if cv <= TIMING_STEADY_CV:
            stats["pattern"] = "steady"
            stats["signature"] = f"steady-{_timing_bucket(median)}"
        elif cv >= TIMING_BURSTY_CV:
            stats["pattern"] = "bursty"
        else:
            stats["pattern"] = "mixed"
        return stats


def _time_text(ts: float) -> str:
    import datetime

    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


class _PathStat:
    """某个路径被多少个不同 IP / UA 访问过（跨访客的稀有度统计）。"""

    __slots__ = ("ips", "user_agents", "hits", "_rare")

    def __init__(self) -> None:
        self.ips: set[str] = set()
        self.user_agents: set[str] = set()
        self.hits = 0
        self._rare: bool | None = None

    def distinct(self) -> int:
        """访问者指纹数：不同 IP 与 UA 的组合数。"""
        if not self.user_agents:
            return len(self.ips)
        return len(self.ips) * max(1, len(self.user_agents))

    def rare(self) -> bool:
        """是否罕见。结论缓存起来，只有指纹集合变化时才重算。"""
        if self._rare is None:
            self._rare = self.distinct() <= RARE_PATH_THRESHOLD
        return self._rare

    def invalidate(self) -> None:
        self._rare = None


class VisitorStore:
    """线程安全、有界的访客聚合。"""

    def __init__(self, max_visitors: int = MAX_VISITORS) -> None:
        self._lock = threading.RLock()
        self._visitors: dict[str, Visitor] = {}
        self._paths: dict[str, _PathStat] = {}
        self._path_visitors: dict[str, set[str]] = {}
        self._max_visitors = max(100, int(max_visitors))
        self._internal_count = 0
        self._skipped_internal = 0

    # -- 写入 ---------------------------------------------------------------
    def observe_packet(self, record: dict[str, Any]) -> Visitor | None:
        """吃一条解析后的数据包记录（只处理入站连接）。"""
        try:
            if str(record.get("direction") or "") != "inbound":
                return None
            ip = str(record.get("src_ip") or "")
            if not is_public_ip(ip):
                self._skipped_internal += 1
                return None
            details = record.get("details") or {}
            now = float(record.get("ts") or time.time())
            with self._lock:
                visitor = self._visitor(ip, now)
                visitor.connections += 1
                visitor.packets += 1
                visitor.bytes += max(0, int(record.get("length") or 0))
                visitor.sources.add("capture")
                visitor.dirty = True

                dst_port = record.get("dst_port")
                if dst_port:
                    try:
                        visitor.ports.add(int(dst_port))
                    except (TypeError, ValueError):
                        pass
                # 连接级节奏：只有连到新端点才算一次"新连接"
                try:
                    endpoint = (
                        str(record.get("dst_ip") or ""),
                        int(dst_port or 0),
                    )
                except (TypeError, ValueError):
                    endpoint = ("", 0)
                visitor.note_connection(endpoint, now)
                service = service_for_port(dst_port)
                if service:
                    visitor.services.add(service)
                protocol = str(record.get("protocol") or record.get("app") or "")
                if protocol and protocol != "—":
                    visitor.protocols.add(protocol)

                ja3 = str(details.get("tls_ja3") or "")
                if ja3:
                    visitor.ja3.add(ja3)
                profile = details.get("tls_client_profile")
                if isinstance(profile, dict) and profile:
                    label = str(profile.get("label") or "")
                    if label and not any(
                        item.get("label") == label for item in visitor.tls_profiles
                    ):
                        visitor.tls_profiles.append({
                            "label": label,
                            "confidence": profile.get("label_confidence", "low"),
                            "tls_version": profile.get("tls_version", ""),
                            "cipher_count": profile.get("cipher_count", 0),
                            "alpn": profile.get("alpn", []),
                            "groups": profile.get("groups", []),
                        })
                    if len(visitor.tls_profiles) > 3:
                        visitor.tls_profiles = visitor.tls_profiles[:3]

                agent = str(details.get("http_user_agent") or "")
                if agent:
                    visitor.user_agents.add(agent[:512])
                header_order = str(details.get("http_header_order") or "")
                if header_order:
                    visitor.header_orders.add(header_order)
                return visitor
        except Exception:
            return None

    def observe_log(self, entry: dict[str, Any]) -> Visitor | None:
        """吃一条 weblog.py 归一化后的记录。"""
        try:
            ip = str(entry.get("ip") or "")
            if not is_public_ip(ip):
                self._skipped_internal += 1
                return None
            now = float(entry.get("ts") or time.time())
            path = str(entry.get("path") or "")
            agent = str(entry.get("user_agent") or "")
            with self._lock:
                visitor = self._visitor(ip, now)
                visitor.connections += 1
                visitor.bytes += max(0, int(entry.get("bytes") or 0))
                visitor.sources.add(str(entry.get("source") or "log"))
                visitor.ip_source = str(entry.get("ip_source") or "peer")
                visitor.dirty = True
                method = str(entry.get("method") or "")
                if method:
                    visitor.methods.add(method)
                if agent:
                    visitor.user_agents.add(agent[:512])
                referer = str(entry.get("referer") or "")
                if referer:
                    visitor.referers.add(referer[:256])
                status = entry.get("status")
                if status is not None:
                    try:
                        code = int(status)
                        visitor.status_codes.add(code)
                        if code in (401, 403, 407):
                            visitor.errors += 1
                    except (TypeError, ValueError):
                        pass
                if path:
                    visitor.paths.add(path[:512])
                    visitor.path_hits[path] = visitor.path_hits.get(path, 0) + 1
                    if status is not None and int(status) in (401, 403, 407):
                        visitor.path_failures[path] = visitor.path_failures.get(path, 0) + 1
                    self._touch_path(path, ip, agent)
                    # 记录"路径 → 访客"，罕见结论翻转时好定位要重评估的访客
                    holders = self._path_visitors.setdefault(path, set())
                    holders.add(ip)
                    if len(self._path_visitors) > MAX_PATH_STATS:
                        self._path_visitors.clear()
                        self._path_visitors[path] = holders
                return visitor
        except Exception:
            return None

    def observe_http(
        self,
        ip: str,
        path: str = "",
        method: str = "",
        user_agent: str = "",
        status: int = 0,
        host: str = "",
        now: float | None = None,
        count_hit: bool = True,
    ) -> Visitor | None:
        """吃一条**重组出来的** HTTP 消息。

        与 ``observe_log`` 同构，但来源记为 ``capture``。

        这是逐包解析拿不到的东西：请求头跨包时，逐包解析只能看到第一包，
        后面几包里的路径、Cookie 全部丢失；keep-alive 上连续多个请求时，
        每个包都像一个独立请求。重组之后才拿得到**真实的完整路径**，
        而"罕见路径"与"凭据爆破"这两个判定恰恰依赖真实路径。

        ``ip`` 必须是**客户端**地址：请求取源地址，响应取目的地址。

        ``count_hit=False`` 用于响应：请求已经把这次命中计过一次了，
        响应只补状态码（401/403 才算失败），否则路径命中数会翻倍。
        """
        try:
            ip = str(ip or "")
            if not is_public_ip(ip):
                self._skipped_internal += 1
                return None
            stamp = float(now if now is not None else time.time())
            path = str(path or "")[:512]
            agent = str(user_agent or "")[:512]
            method_text = str(method or "")[:32]
            with self._lock:
                visitor = self._visitor(ip, stamp)
                visitor.dirty = True
                if method_text:
                    visitor.methods.add(method_text)
                if agent:
                    visitor.user_agents.add(agent)
                code = 0
                try:
                    code = int(status or 0)
                except (TypeError, ValueError):
                    code = 0
                if code:
                    visitor.status_codes.add(code)
                    if code in (401, 403, 407):
                        visitor.errors += 1
                if path:
                    visitor.paths.add(path)
                    if count_hit:
                        visitor.path_hits[path] = visitor.path_hits.get(path, 0) + 1
                        self._touch_path(path, ip, agent)
                        holders = self._path_visitors.setdefault(path, set())
                        holders.add(ip)
                        if len(self._path_visitors) > MAX_PATH_STATS:
                            self._path_visitors.clear()
                            self._path_visitors[path] = holders
                    if code in (401, 403, 407):
                        visitor.path_failures[path] = visitor.path_failures.get(path, 0) + 1
                return visitor
        except Exception:
            return None

    def _visitor(self, ip: str, now: float) -> Visitor:
        visitor = self._visitors.get(ip)
        if visitor is None:
            visitor = Visitor(ip=ip, first_seen=now, last_seen=now)
            self._visitors[ip] = visitor
            self._internal_count += 1
            self._evict_locked()
        elif now > visitor.last_seen:
            visitor.last_seen = now
        return visitor

    def _touch_path(self, path: str, ip: str, agent: str) -> None:
        stat = self._paths.get(path)
        if stat is None:
            stat = _PathStat()
            self._paths[path] = stat
            if len(self._paths) > MAX_PATH_STATS:
                # 超限就整体清空一次（稀有度是辅助信号，不值得维护复杂淘汰）
                self._paths.clear()
                self._paths[path] = stat
        grew = False
        if ip not in stat.ips:
            stat.ips.add(ip)
            grew = True
        if agent and agent not in stat.user_agents:
            stat.user_agents.add(agent)
            grew = True
        stat.hits += 1
        if grew:
            # 指纹集合变了，罕见结论可能翻转；翻转时把访问过该路径的
            # 访客标脏，让它们在下次读取时重新评估。
            was_rare = stat.rare()
            stat.invalidate()
            if stat.rare() != was_rare:
                for visitor_ip in list(self._path_visitors.get(path, ())):
                    target = self._visitors.get(visitor_ip)
                    if target is not None:
                        target.dirty = True

    def _evict_locked(self) -> None:
        while len(self._visitors) > self._max_visitors:
            oldest = min(self._visitors, key=lambda key: self._visitors[key].last_seen)
            self._visitors.pop(oldest, None)

    # -- 风险判定 -----------------------------------------------------------
    def _evaluate(self, visitor: Visitor) -> tuple[str, list[str], bool]:
        reasons: list[str] = []
        high = False
        medium = False

        if len(visitor.ports) >= PORT_SCAN_THRESHOLD:
            reasons.append(
                f"触达 {len(visitor.ports)} 个不同端口，符合端口扫描特征"
            )
            high = True
        if len(visitor.services) >= SERVICE_SCAN_THRESHOLD:
            reasons.append(
                f"触达 {len(visitor.services)} 种不同服务（{ '、'.join(sorted(visitor.services)[:4]) }），符合服务枚举特征"
            )
            high = True

        for path, hits in visitor.path_hits.items():
            failures = visitor.path_failures.get(path, 0)
            if hits >= BRUTEFORCE_THRESHOLD and failures * 2 > hits:
                reasons.append(
                    f"对 {path} 发起 {hits} 次请求且多数被拒（{failures} 次 401/403），符合凭据爆破特征"
                )
                high = True
                break

        if not visitor.user_agents and len(visitor.paths) >= NO_UA_PATH_THRESHOLD:
            reasons.append("未发送 User-Agent 且集中访问多个路径，符合自动化工具特征")
            medium = True

        if len(visitor.ja3) > JA3_MISMATCH_THRESHOLD:
            reasons.append(
                f"同一来源出现 {len(visitor.ja3)} 种 TLS 指纹，可能在轮换指纹或使用代理池"
            )
            medium = True

        if visitor.connections >= BURST_CONNECTIONS and (
            visitor.last_seen - visitor.first_seen
        ) <= BURST_WINDOW:
            reasons.append(
                f"首次出现后 {BURST_WINDOW:.0f} 秒内建立 {visitor.connections} 条连接，符合突发探测特征"
            )
            medium = True

        rare = False
        for path in visitor.paths:
            stat = self._paths.get(path)
            if stat is not None and stat.hits >= 2 and stat.rare():
                reasons.append(
                    f"访问了罕见路径 {path}（全站仅 {stat.distinct()} 个访客指纹）"
                )
                high = True
                rare = True
                break

        risk = "high" if high else ("medium" if medium else "low")
        if not visitor.connections:
            risk = "unknown"
        return risk, reasons, rare

    def _evaluate_cached(self, visitor: Visitor) -> tuple[str, list[str], bool]:
        """带缓存的风险评估。

        访客自身数据没变就直接复用上次的结论 —— 否则每次轮询都要遍历
        所有访客的所有路径，访客一多就是几百毫秒的固定开销。
        """
        if not visitor.dirty:
            return visitor.risk, visitor.risk_reasons, visitor.cached_rare
        risk, reasons, rare = self._evaluate(visitor)
        visitor.risk = risk
        visitor.risk_reasons = reasons
        visitor.cached_rare = rare
        visitor.dirty = False
        return risk, reasons, rare

    # -- 读取 ---------------------------------------------------------------
    def get(self, ip: str) -> dict[str, Any] | None:
        with self._lock:
            visitor = self._visitors.get(str(ip))
            if visitor is None:
                return None
            risk, reasons, rare = self._evaluate_cached(visitor)
            return visitor.to_dict(rare)

    def list(
        self,
        limit: int = 200,
        source: str = "",
        risk: str = "",
        sort: str = "recent",
    ) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._visitors.values())
            picked: list[tuple[Visitor, str, bool]] = []
            for visitor in items:
                if source and not _source_matches(visitor.sources, source):
                    continue
                computed, _reasons, rare = self._evaluate_cached(visitor)
                if risk and computed != risk:
                    continue
                picked.append((visitor, computed, rare))

            # 先排序再截断：to_dict() 要拼二十多个字段，
            # 只为返回的那 limit 条构造，访客多时能省掉一个数量级的工作量。
            if sort == "connections":
                picked.sort(key=lambda item: item[0].connections, reverse=True)
            elif sort == "bytes":
                picked.sort(key=lambda item: item[0].bytes, reverse=True)
            elif sort == "risk":
                order = {"high": 0, "medium": 1, "unknown": 2, "low": 3}
                picked.sort(key=lambda item: (order.get(item[1], 9), -item[0].bytes))
            else:
                picked.sort(key=lambda item: item[0].last_seen, reverse=True)
            count = max(1, int(limit or 200))
            return [visitor.to_dict(rare) for visitor, _risk, rare in picked[:count]]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._visitors.values())
            risks = {"high": 0, "medium": 0, "low": 0, "unknown": 0}
            datacenter = 0
            vpn = 0
            resolved = 0
            pending = 0
            for visitor in items:
                computed, _reasons, _rare = self._evaluate_cached(visitor)
                risks[computed] = risks.get(computed, 0) + 1
                attribution = visitor.attribution or {}
                if attribution:
                    resolved += 1
                    if attribution.get("is_datacenter"):
                        datacenter += 1
                    if attribution.get("is_vpn"):
                        vpn += 1
                else:
                    pending += 1
            return {
                "total": len(items),
                "risks": risks,
                "datacenter": datacenter,
                "vpn": vpn,
                "resolved": resolved,
                "pending": pending,
                "internal_skipped": self._skipped_internal,
                "capacity": self._max_visitors,
                "path_stats": len(self._paths),
            }

    def set_attribution(self, ip: str, attribution: dict[str, Any]) -> bool:
        with self._lock:
            visitor = self._visitors.get(str(ip))
            if visitor is None:
                return False
            visitor.attribution = attribution
            return True

    def clear(self) -> int:
        with self._lock:
            count = len(self._visitors)
            self._visitors.clear()
            self._paths.clear()
            self._path_visitors.clear()
            self._internal_count = 0
            self._skipped_internal = 0
            return count

    def __len__(self) -> int:
        with self._lock:
            return len(self._visitors)
