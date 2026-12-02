"""本地 HTTP 服务：REST API、鉴权、静态页面与导出。仅使用标准库。"""

from __future__ import annotations

import csv
import base64
import datetime
import hmac
import io
import json
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from .alerts import AlertCenter
from .analyzer import PacketAnalyzer, format_hex
from .attribution import AttributionQueue, build_resolver
from .behavior import analyze_behaviors
from .capture import CaptureError, CaptureManager
from .classifier import CATEGORY_LABELS, UNKNOWN_PROCESS, classify_record
from .config import CACHE_DIR, CONFIG_DIR, ConfigStore
from .correlate import ClusterStore, VisitorCorrelator
from .dnshistory import DnsHistory
from .elevation import (
    admin_only_features,
    elevate,
    elevation_state,
    is_admin,
)
from .enforcer import CompositeEnforcer, EnforcementQueue, build_enforcer
from .filters import DisplayFilter, FilterError
from .flows import FlowStore, flow_key_for
from .hostsfile import HostsBlocker, HostsError
from .pcapfile import PcapError, iter_pcap
from .stream import HttpMessage, StreamReassembler
from .visitors import VisitorStore
from .weblog import LogParseError, parse_file as parse_web_log
from .policy import (
    ACTION_ALERT,
    ACTION_FIREWALL,
    Guard,
    GuardRule,
    MODE_ALERT,
    MODE_ENFORCE,
    MODES,
    policy_summary,
)
from .store import PacketStore

VERSION = "1.8.0"
STATIC_DIR = (Path(__file__).resolve().parent / "static").resolve()
STATIC_FILES = {"index.html", "app.js", "style.css"}
MAX_BODY_BYTES = 64 * 1024
MAX_FILTER_CHARS = 512
MAX_LIMIT = 1000
STREAM_LIMIT = 500
# 二进制 PCAP 导入上限
MAX_PCAP_BYTES = 32 * 1024 * 1024
# 会话快照 JSON 上限（含 base64 膨胀后的体积）
MAX_SESSION_BYTES = 64 * 1024 * 1024
# 会话导出保护：原始字节累计上限与包数上限
MAX_SESSION_RAW_EXPORT_BYTES = 32 * 1024 * 1024
MAX_SESSION_PACKETS = 50000
# 单个会话包允许的原始字节上限（解码后）
MAX_SESSION_PACKET_RAW_BYTES = 1024 * 1024
# analyzer.parse_frame 目前能够识别并解析的链路层类型
SUPPORTED_LINKTYPES = {0, 1, 101, 113, 276}
# 分析导出支持的汇总范围（仅对 CSV 生效）
ANALYSIS_SCOPES = ("flows", "apps", "sites", "categories", "behaviors")
BEHAVIOR_STATUS_LABELS = {
    "active": "进行中",
    "recent": "最近",
    "seen": "本次出现",
    "idle": "未观察到",
}
BEHAVIOR_CONFIDENCE_LABELS = {"high": "高", "medium": "中"}

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
}

# Excel/WPS 会把以这些字符开头的单元格当作公式执行
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _csv_cell(value: Any) -> Any:
    """净化单个 CSV 数据单元格，阻止公式注入。

    数字与 None 原样返回；其余值先转成字符串，若以公式起始字符开头则前置
    一个单引号，让表格软件按纯文本处理。表头不经过此函数。
    """
    if value is None or isinstance(value, (int, float)):
        return value
    text = value if isinstance(value, str) else str(value)
    if text[:1] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class AppConfig:
    host: str = "127.0.0.1"
    port: int = 0
    buffer_size: int = 20000
    raw_limit: int = 4096
    interface: str | None = None
    bpf: str = ""
    promiscuous: bool = True
    snaplen: int = 262144
    token: str = ""

    def __post_init__(self) -> None:
        if not self.host:
            self.host = "127.0.0.1"


class TrafficApp:
    def __init__(
        self,
        config: AppConfig,
        capture_factory: Callable[[Callable[[bytes, float, int], None]], Any] | None = None,
        analyzer: PacketAnalyzer | None = None,
        guard: Guard | None = None,
    ) -> None:
        self.config = config
        self.port = int(config.port)
        self.token = config.token or secrets.token_urlsafe(32)
        self.store = PacketStore(config.buffer_size, config.raw_limit)
        self.analyzer = analyzer if analyzer is not None else PacketAnalyzer()
        self.flows = FlowStore()
        factory = capture_factory or CaptureManager
        self.capture = factory(self._on_packet)
        self._lock = threading.RLock()
        self._started_wall = time.time()
        self._seeded_interface = ""
        # 防护：判定绕过代理的出口流量并执行截断
        self.enforcer: CompositeEnforcer = build_enforcer()
        self.guard = guard if guard is not None else Guard(self.enforcer)
        self.guard.set_enforcer(self.enforcer)
        self._enforce_queue = EnforcementQueue(self.enforcer)
        self._enforce_queue.start()
        # 上一次运行若被强杀，可能残留自建的防火墙规则，启动时清理一次
        try:
            for note in self.enforcer.cleanup_stale():
                self.guard.set_last_error(note)
        except Exception:
            pass
        # 访客溯源：本地画像（零网络）+ 可选的归属查询（出网）
        self.visitors = VisitorStore()
        self.attribution = build_resolver()
        self._attribution_queue = AttributionQueue(
            self.attribution, on_result=self._on_attribution
        )
        self._attribution_queue.start()
        self._auto_blacklist = False
        self._auto_blacklist_threshold = 0.05
        # 流重组：把跨包的明文 HTTP 还原成完整消息，路径/方法/状态码不再靠首包猜
        self.reassembler = StreamReassembler(on_message=self._on_http_message)
        # 每条连接最近一次请求，用于把响应状态码对回请求路径
        self._http_pending: dict[tuple[str, ...], tuple[str, str]] = {}
        try:
            self.analyzer.payload_sink = self._on_tcp_payload
        except Exception:
            pass
        # 跨访客关联：把同一客户端在多个出口 IP 上的活动串成一组
        self.correlator = VisitorCorrelator()
        # 关联是**跨天积累**的线索：攻击者的 IP 池可能今天 2 个、隔天再 1 个。
        # 不落盘的话，关掉程序这段时间积累的关联就全丢了。
        self.cluster_store = ClusterStore(CACHE_DIR / "clusters.json", self.correlator)
        try:
            self.cluster_store.load()
        except Exception:
            pass
        # 本地 DNS 解析历史：从抓到的 DNS 应答里积累"域名 ↔ IP"对应关系
        self.dns_history: DnsHistory = getattr(
            self.analyzer, "dns_history", None
        ) or DnsHistory()
        try:
            self.analyzer.dns_history = self.dns_history
        except Exception:
            pass
        try:
            self.dns_history.load()
        except Exception:
            pass
        # 记录每个访客已登记过的特征集合，避免每包重复喂给关联器
        self._correlator_seen: dict[str, tuple[Any, ...]] = {}
        # 域名级阻断：写 hosts 文件把域名指向 0.0.0.0
        self.hosts = HostsBlocker()
        # 告警推送：把安全事件送到外部渠道（webhook / 文件 / 终端）
        self.alerts = AlertCenter()
        self._known_clusters: set[str] = set()
        # webhook 地址里通常带密钥，单独存一个文件，且绝不从 API 原样返回
        self.alerts_config = ConfigStore(CONFIG_DIR / "alerts.json")
        self._alerts_specs: dict[str, Any] = {}
        # 本地配置持久化：策略与开关重启后要还在
        self.config_store = ConfigStore()
        self._restore_config()

    def _restore_config(self) -> None:
        """从本地配置恢复防护策略与各项开关。"""
        stored = self.config_store.get("guard")
        if isinstance(stored, dict):
            try:
                self.guard.reset_policy(stored)
            except Exception:
                pass
        extra = self.config_store.get("attribution")
        if isinstance(extra, dict):
            if "auto_lookup" in extra:
                self.attribution.set_auto_lookup(bool(extra.get("auto_lookup")))
            if "auto_blacklist" in extra:
                self._auto_blacklist = bool(extra.get("auto_blacklist"))
            if "auto_blacklist_threshold" in extra:
                try:
                    self._auto_blacklist_threshold = max(
                        0.0, min(1.0, float(extra.get("auto_blacklist_threshold")))
                    )
                except (TypeError, ValueError):
                    pass
        stored_alerts = self.alerts_config.get("channels")
        if isinstance(stored_alerts, dict):
            try:
                self.alerts.configure(stored_alerts)
                self._alerts_specs = dict(stored_alerts)
            except Exception:
                pass

    def _persist_guard(self) -> None:
        try:
            self.config_store.set("guard", self.guard.policy())
        except Exception:
            pass

    def _persist_attribution(self) -> None:
        try:
            self.config_store.set("attribution", {
                "auto_lookup": self.attribution.auto_lookup,
                "auto_blacklist": self._auto_blacklist,
                "auto_blacklist_threshold": self._auto_blacklist_threshold,
            })
        except Exception:
            pass

    @property
    def allow_any_host(self) -> bool:
        return self.config.host in ("0.0.0.0", "::", "")

    @property
    def allowed_hosts(self) -> set[str]:
        hosts = {"127.0.0.1", "localhost", "::1", "[::1]"}
        host = (self.config.host or "").strip().lower()
        if host and host not in ("0.0.0.0", "::"):
            hosts.add(host)
            if ":" in host:
                hosts.add(f"[{host}]")
        return hosts

    # -- 抓包 ---------------------------------------------------------------
    def _ingest(self, raw: bytes, ts: float, wirelen: int, count_rate: bool = True) -> dict[str, Any]:
        """统一解析管线：analyze → 分类 → 连接归组 → 入库 → 合规判定。

        实时抓包与离线导入共用；count_rate=False 时只累计总量，不更新速率/趋势。
        """
        record = self.analyzer.analyze(raw, ts, wirelen)
        try:
            record.update(classify_record(record))
        except Exception:
            record.setdefault("category", "unknown")
            record.setdefault("category_label", CATEGORY_LABELS["unknown"])
            record.setdefault("activity", "未识别的流量")
            record.setdefault("remote_ip", record.get("src_ip") or record.get("dst_ip") or "")
        try:
            record["flow_id"] = self.flows.update(record)
            enriched = self.flows.enrich_record(record)
            if enriched:
                record.update(enriched)
        except Exception:
            record["flow_id"] = 0
        self.store.add(record, raw, count_rate=count_rate)
        self._check_guard(record)
        self._observe_visitor(record)
        return record

    def _observe_visitor(self, record: dict[str, Any]) -> None:
        """把入站连接计入访客画像。

        本地聚合，不出网；自动反查开启时才投递归属查询任务。
        """
        if str(record.get("direction") or "") != "inbound":
            return
        try:
            visitor = self.visitors.observe_packet(record)
        except Exception:
            return
        if visitor is None:
            return
        self._feed_correlator(visitor, record)
        if not self.attribution.auto_lookup:
            return
        ip = visitor.ip
        if self.attribution.cached(ip) is not None:
            return
        self._attribution_queue.submit(ip)

    # -- 流重组 -------------------------------------------------------------
    def _on_tcp_payload(self, payload: bytes, res: Any) -> None:
        """抓包回调：把 TCP 载荷交给流重组器。

        载荷不进记录（否则每个包都要占几 KB 内存），重组器按连接维护
        字节流，凑齐一条完整消息才吐出来。
        """
        try:
            self.reassembler.feed(payload, res)
        except Exception:
            pass

    def _on_http_message(
        self,
        connection_key: tuple[str, ...],
        message: HttpMessage,
        direction_key: tuple[str, ...],
    ) -> None:
        """重组出一条完整 HTTP 消息后，回填连接流与访客画像。

        这一步把"分析深度上限"真正抬高：真实路径、真实方法、真实状态码
        第一次能落到访客画像上，"罕见路径"与"凭据爆破"的判定才有依据
        ——逐包解析只能看到请求的第一个包，跨包的部分全丢。
        """
        try:
            src_ip, src_port, dst_ip, dst_port = direction_key
            key = flow_key_for(src_ip, src_port, dst_ip, dst_port)
            if message.kind == "request":
                client_ip = src_ip
                path = message.path
                method = message.method
                agent = message.header("user-agent")
                host = message.header("host") or message.header(":authority")
                status = 0
                if path:
                    # 记住这条连接最近一次请求：响应回来时要把状态码对回路径
                    self._http_pending[connection_key] = (client_ip, path)
                    if len(self._http_pending) > 4096:
                        self._http_pending.clear()
            else:
                client_ip = dst_ip
                path = ""
                method = ""
                agent = ""
                host = ""
                status = message.status
                pending = self._http_pending.get(connection_key)
                if pending is not None:
                    client_ip, path = pending

            self.flows.apply_http(
                key,
                path=path,
                method=method,
                status=status,
                user_agent=agent,
                host=host,
            )
            if client_ip:
                self.visitors.observe_http(
                    client_ip,
                    path=path,
                    method=method,
                    user_agent=agent,
                    status=status,
                    host=host,
                    count_hit=message.kind == "request",
                )
        except Exception:
            pass

    # -- 跨访客关联 ---------------------------------------------------------
    def _feed_correlator(self, visitor: Any, record: dict[str, Any] | None = None) -> None:
        """把访客的可观测特征喂给关联器。

        五类特征各自独立成组：JA3（最强）、机械节奏、共享域名、
        User-Agent、ASN（最弱）。只有特征集合变化时才喂，避免每来一个包
        就重复登记。
        """
        try:
            ja3_values = sorted(visitor.ja3)[:4]
            agent_values = sorted(visitor.user_agents)[:4]
            timing = str((visitor.timing_stats() or {}).get("signature") or "")
            shared = self.dns_history.domains_for(visitor.ip)[:3]
            signature = (
                tuple(ja3_values),
                tuple(agent_values),
                timing,
                tuple(shared),
            )
            if self._correlator_seen.get(visitor.ip) == signature:
                return
            self._correlator_seen[visitor.ip] = signature
            domains: list[str] = []
            if record is not None:
                domain = str(record.get("dst_domain") or "")
                if domain:
                    domains = [domain]
            for ja3 in ja3_values:
                self.correlator.observe(visitor.ip, ja3=ja3, domains=domains)
            for agent in agent_values:
                self.correlator.observe(visitor.ip, user_agent=agent, domains=domains)
            if timing:
                # 机械节奏：换了出口 IP，间隔往往还是那个间隔
                self.correlator.observe(visitor.ip, timing=timing)
            if shared:
                # 共享解析域名：同一套基础设施的不同出口
                self.correlator.observe(visitor.ip, shared_domains=shared)
            self._detect_new_clusters()
        except Exception:
            pass

    def _persist_observations(self) -> None:
        """把跨会话积累的观测（关联组、DNS 解析历史）落盘。

        这两样是**跨天**的线索：不落盘的话，关掉程序这段时间积累的
        关联就全丢了，那个功能等于只在程序一直开着时才有用。
        写盘做了节流与原子替换，失败不影响抓包。
        """
        try:
            self.cluster_store.maybe_save()
        except Exception:
            pass
        try:
            self.dns_history.save()
        except Exception:
            pass

    def _detect_new_clusters(self) -> None:
        """关联组成型时推一条告警。

        只有"同一个客户端换了三个以上出口"才算真正的换机池；两个 IP
        共用一个 User-Agent 太常见，不值得打扰用户。
        """
        try:
            clusters = self.correlator.clusters(20)
        except Exception:
            return
        for item in clusters:
            group_id = str(item.get("id") or "")
            if not group_id:
                continue
            if group_id in self._known_clusters:
                continue
            self._known_clusters.add(group_id)
            if len(self._known_clusters) > 5000:
                self._known_clusters = {group_id}
            count = int(item.get("count") or 0)
            if count < 3:
                continue
            addresses = list(item.get("ips") or [])[:8]
            self._notify_alert(
                "warning",
                "cluster",
                f"发现疑似同一客户端的 {count} 个出口 IP",
                detail=(
                    f"关联依据：{item.get('label')}（{item.get('value')}）。"
                    f"涉及地址：{'、'.join(addresses)}"
                ),
                target=group_id,
                source="跨访客关联",
                meta={
                    "kind": item.get("kind"),
                    "value": item.get("value"),
                    "count": count,
                    "ips": addresses,
                },
            )

    def _notify_alert(
        self,
        level: str,
        kind: str,
        title: str,
        detail: str = "",
        ip: str = "",
        target: str = "",
        source: str = "",
        meta: dict[str, Any] | None = None,
    ) -> None:
        """推送一条告警。

        推送失败绝不能影响抓包与判定主流程，所以这里吞掉所有异常。
        """
        try:
            self.alerts.notify(
                level,
                kind,
                title,
                detail=detail,
                ip=ip,
                target=target,
                source=source,
                meta=meta or {},
            )
        except Exception:
            pass

    def _check_guard(self, record: dict[str, Any]) -> None:
        """判定该条流量是否绕过代理，并在需要时提交截断任务。

        判定本身很廉价（一次域名预筛）；真正的截断动作交给后台线程，
        绝不在抓包回调线程里执行 netsh 或终止进程。
        """
        try:
            verdict = self.guard.evaluate(record)
        except Exception:
            return
        if not verdict:
            return

        flow_id = int(record.get("flow_id") or 0)
        process = str(record.get("process") or "")
        pid = record.get("pid")
        process_path = str(record.get("process_path") or "")

        # 情况一：这条连接之前已经判定过越界，现在补上进程信息。
        if flow_id:
            pending = self.guard.pending_for(str(flow_id))
            if pending is not None:
                if process and not pending.get("process"):
                    pending["process"] = process
                    pending["pid"] = pid
                    pending["process_path"] = process_path
                    self.guard.enrich(
                        pending.get("violation"), process, pid, process_path
                    )
                self._maybe_enforce(pending)
                return

        if not verdict.get("matched"):
            return
        rule = verdict.get("rule")
        if rule is None:
            return
        domain = str(verdict.get("domain") or "")
        remote_ip = str(verdict.get("remote_ip") or "")
        route = str(verdict.get("route") or "")
        reason = str(verdict.get("route_reason") or "")
        dry_run = bool(verdict.get("dry_run", False))
        mode = str(verdict.get("mode") or MODE_ALERT)

        action = rule.action
        if mode != MODE_ENFORCE:
            action = ACTION_ALERT
        if dry_run:
            action = ACTION_ALERT

        scope = self._scope_text(rule, verdict)
        try:
            violation = self.guard.record(
                rule=rule,
                domain=domain,
                remote_ip=remote_ip,
                remote_port=verdict.get("remote_port"),
                process=process,
                pid=pid,
                route=route,
                reason=reason,
                action=action,
                enforced=False,
                detail="已判定，等待截断" if action != ACTION_ALERT else self._alert_detail(dry_run),
                process_path=process_path,
                scope=scope,
            )
        except Exception:
            return

        pending = {
            "violation": violation,
            "process": process,
            "pid": pid,
            "process_path": process_path,
            "rule": rule,
            "domain": domain,
            "remote_ip": remote_ip,
            "remote_port": verdict.get("remote_port"),
            "action": action,
            "dry_run": dry_run,
            "scope": scope,
            "first_seen": time.time(),
        }
        if flow_id:
            self.guard.note_pending(str(flow_id), pending)
        if action == ACTION_ALERT:
            # 只告警不截断的路径在这里推送；真正执行截断的等执行结果
            self._notify_alert(
                "warning",
                "guard",
                f"检测到绕过代理的流量：{domain or remote_ip}",
                detail=f"{scope}；{self._alert_detail(dry_run)}",
                ip=remote_ip,
                target=domain or remote_ip,
                source=process or "未知程序",
                meta={"rule": getattr(rule, "id", ""), "route": route},
            )
        self._maybe_enforce(pending)

    def sweep_guard(self) -> int:
        """给等待程序信息超时的违规事件补上截断。

        域名通常在第一个包就可见，进程却要后面的包才能确定；连接如果
        恰好在期间结束，就再也没有包来补齐。这里由轮询兜底。
        """
        now = time.time()
        count = 0
        for pending in self.guard.pending_items():
            if pending.get("enqueued"):
                continue
            if str(pending.get("action") or "") == ACTION_ALERT:
                continue
            first_seen = float(pending.get("first_seen") or 0.0)
            if first_seen and now - first_seen < 8.0:
                continue
            self._maybe_enforce(pending)
            if pending.get("enqueued"):
                count += 1
        return count

    @staticmethod
    def _alert_detail(dry_run: bool) -> str:
        return "演练模式，仅记录事件" if dry_run else "仅告警，未执行截断"

    @staticmethod
    def _scope_text(rule: Any, verdict: dict[str, Any]) -> str:
        """描述这条规则的作用范围，用于界面展示。"""
        parts: list[str] = []
        scope_process = getattr(rule, "scope_process", None) or []
        if scope_process:
            parts.append("程序 " + "、".join(scope_process[:3]))
        scope_domains = getattr(rule, "scope_domains", None) or []
        if scope_domains:
            parts.append("服务 " + "、".join(scope_domains[:3]))
        scope_ips = getattr(rule, "scope_ips", None) or []
        if scope_ips:
            parts.append("地址 " + "、".join(scope_ips[:3]))
        if not parts:
            parts.append("全部流量")
        return "；".join(parts)

    def _maybe_enforce(self, pending: dict[str, Any]) -> None:
        """在信息齐全后提交截断任务。

        优先使用"作用程序"作用域（只影响该程序，其它程序不受牵连）。
        程序路径拿不到时，退化为按目标地址阻断，并在事件里说明。
        """
        if pending.get("enqueued"):
            return
        action = str(pending.get("action") or ACTION_ALERT)
        if action == ACTION_ALERT:
            return

        process_path = str(pending.get("process_path") or "")
        rule = pending.get("rule")
        scope_process = list(getattr(rule, "scope_process", None) or [])
        scope_domains = list(getattr(rule, "scope_domains", None) or [])
        scope_ips = list(getattr(rule, "scope_ips", None) or [])
        remote_ip = str(pending.get("remote_ip") or "")

        # 规则显式限定了域名或地址时，按地址阻断
        by_address = bool(scope_domains or scope_ips)
        # 全局规则优先按程序阻断，避免牵连其它程序
        use_program = bool(process_path) and (scope_process or not by_address)

        if not use_program and not by_address and not process_path:
            # 既不知道程序，规则又不是按地址限定：等待后续包补齐进程信息
            first_seen = float(pending.get("first_seen") or 0.0)
            if first_seen and time.time() - first_seen < 8.0:
                return
            # 等待超时后仍无程序信息：按目标地址阻断
            by_address = True

        if not remote_ip:
            return

        pending["enqueued"] = True
        context: dict[str, Any] = {
            "action": action,
            "pid": pending.get("pid"),
            "process": pending.get("process"),
            "domain": pending.get("domain"),
            "rule_id": getattr(rule, "id", ""),
            # 始终带上目标地址：程序作用域负责"不影响其它程序"，
            # 目标地址负责"不误伤同 IP 的其它服务"。
            "remote_ip": remote_ip,
            "remoteport": pending.get("remote_port"),
            "program": process_path if use_program else "",
            "proxy_endpoints": self.guard.proxy_endpoints,
        }

        holder = {"violation": pending.get("violation")}

        def _on_done(result: Any) -> None:
            violation = holder.get("violation")
            if violation is None:
                return
            ok = bool(getattr(result, "ok", False))
            text = getattr(result, "detail", "") or ""
            self.guard.update_outcome(violation, ok, text)
            if ok and remote_ip:
                self.guard.note_blocked_target(remote_ip, str(pending.get("domain") or ""))
            self._notify_alert(
                "critical" if ok else "warning",
                "guard",
                ("已截断" if ok else "截断失败") + f"：{pending.get('domain') or remote_ip}",
                detail=text or str(pending.get("scope") or ""),
                ip=remote_ip,
                target=str(pending.get("domain") or remote_ip),
                source=str(pending.get("process") or "未知程序"),
                meta={"rule": getattr(rule, "id", ""), "ok": ok},
            )

        context["on_done"] = _on_done
        if not self._enforce_queue.submit(remote_ip, context):
            pending["enqueued"] = False
            self.guard.update_outcome(
                pending.get("violation"), False, "截断队列已满，任务被丢弃"
            )

    def _on_packet(self, raw: bytes, ts: float, wirelen: int) -> None:
        try:
            self._ingest(raw, ts, wirelen)
        except Exception:
            try:
                self.store.count_parse_error()
            except Exception:
                pass

    def start_capture(
        self,
        interface: str | None,
        bpf: str,
        promiscuous: bool,
        snaplen: int,
        interfaces: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            info = self.capture.start(
                interface=interface or None,
                bpf=bpf or None,
                promiscuous=promiscuous,
                snaplen=snaplen,
                interfaces=list(interfaces or []),
            )
            # 新会话重新确定链路层类型，避免跨网卡导出 PCAP 时 linktype 错误
            self.store.reset_linktype()
            self._seed_local_addresses([
                str(item.get("name") or "")
                for item in (info.get("interfaces") or [])
                if item.get("name")
            ] or [info.get("interface") or ""])
            return info

    def _seed_local_addresses(self, interfaces: list[str]) -> None:
        """把参与抓包的网卡地址登记为本机地址，用于判定流量方向。

        多网卡同时抓包时必须全部登记：漏掉一块就会把它的入站流量
        误判成出站，访客画像与代理合规判定都会跟着错。
        """
        names = [str(name or "").strip() for name in interfaces if str(name or "").strip()]
        if not names:
            return
        try:
            listing = self.capture.list_interfaces()
        except Exception:
            return
        for item in listing.get("interfaces") or []:
            name = str(item.get("name") or "")
            if name in names:
                self.analyzer.set_local_addresses(item.get("addresses") or [])

    def stop_capture(self) -> dict[str, Any]:
        with self._lock:
            return self.capture.stop()

    def interfaces(self) -> dict[str, Any]:
        try:
            data = self.capture.list_interfaces()
        except CaptureError as exc:
            return {"interfaces": [], "default": "", "backend": "none", "error": str(exc)}
        data.setdefault("interfaces", [])
        data["scapy"] = data.get("backend") == "scapy"
        return data

    def active_interface(self, sample_seconds: float = 0.8, refresh: bool = False) -> dict[str, Any]:
        method = getattr(self.capture, "active_interface", None)
        if method is None:
            raise CaptureError("当前抓包后端不支持自动检测网卡", status=400)
        return method(sample_seconds=sample_seconds, refresh=refresh)

    def status(self) -> dict[str, Any]:
        try:
            capture_info = self.capture.info()
        except Exception as exc:
            capture_info = {"running": False, "error": str(exc)}
        stats = self.store.stats()
        stats.update(self.flows.stats())
        # 兜底：给等待程序信息超时的违规补上截断
        try:
            self.sweep_guard()
        except Exception:
            pass
        # 顺手把跨会话的观测落盘（内部有节流，不会每 2 秒写一次）
        try:
            self._persist_observations()
        except Exception:
            pass
        return {
            "capture": capture_info,
            "stats": stats,
            "guard": self.guard_status(),
            "reassembly": self.reassembly_stats(),
            "elevation": self.elevation_info(),
            "server": {
                "uptime": round(time.time() - self._started_wall, 1),
                "version": VERSION,
                "buffer_size": self.store.capacity,
                "raw_limit": self.store.raw_limit,
                "host": self.config.host,
                "port": self.port,
            },
        }

    # -- 管理员权限 ---------------------------------------------------------
    def elevation_info(self) -> dict[str, Any]:
        """当前提权状态，供界面显示与操作提示。"""
        try:
            state = dict(elevation_state())
        except Exception:
            state = {"is_admin": False, "elevated": False, "can_elevate": False}
        state["admin_only_features"] = admin_only_features()
        return state

    def request_elevation(self) -> dict[str, Any]:
        """以管理员身份重启本程序（UAC 对话框由用户确认）。

        提权实例会接管**同一个端口**，所以当前实例必须尽快退出把端口让出来，
        否则新实例绑不上 —— 这由调用方在响应发出后完成交接。
        """
        if is_admin():
            return {"ok": True, "detail": "当前已是管理员权限，无需提权"}
        try:
            result = elevate(args=self._elevation_args(), wait=False)
        except Exception as exc:
            return {"ok": False, "declined": False, "detail": f"提权失败：{exc}"}
        detail = str(result.get("detail") or "")
        if not result.get("ok"):
            return {
                "ok": False,
                "declined": bool(result.get("declined")),
                "detail": detail or "提权失败",
            }
        return {
            "ok": True,
            "detail": "已启动管理员实例，当前窗口即将关闭",
        }

    def _elevation_args(self) -> list[str]:
        """提权重启要带的参数：端口换成当前实际监听的那个。

        自动端口模式下命令行里是 ``--port 0``，直接带过去会选到另一个端口，
        浏览器就指到旧端口上去了。
        """
        args = list(sys.argv[1:])
        for index, item in enumerate(args):
            if item == "--port" and index + 1 < len(args):
                args[index + 1] = str(self.port)
                return args
            if item.startswith("--port="):
                args[index] = f"--port={self.port}"
                return args
        args += ["--port", str(self.port)]
        return args

    # -- 防护（绕过检测与截断） ----------------------------------------------
    def guard_status(self) -> dict[str, Any]:
        policy = self.guard.policy()
        return {
            "policy": policy,
            "summary": policy_summary(policy),
            "stats": self.guard.stats(),
            "enforcers": self.enforcer.availability(),
            "applied_targets": self.enforcer.applied_targets(),
            "queue": self._enforce_queue.stats(),
            "last_error": self.guard.last_error(),
        }

    def guard_violations(self, limit: int = 100) -> dict[str, Any]:
        return {
            "violations": self.guard.violations(limit),
            "stats": self.guard.stats(),
        }

    def update_guard_policy(self, payload: dict[str, Any]) -> dict[str, Any]:
        """更新防护策略。非法字段一律回落到安全值。"""
        if not isinstance(payload, dict):
            raise ApiError(400, "请求体必须是 JSON 对象")
        current = self.guard.policy()
        policy = {
            "enabled": bool(payload.get("enabled", current["enabled"])),
            "mode": str(payload.get("mode") or current["mode"]).strip().lower(),
            "dry_run": bool(payload.get("dry_run", current["dry_run"])),
            "proxy_egress": payload.get("proxy_egress", current["proxy_egress"]),
            "trusted_processes": payload.get("trusted_processes", current["trusted_processes"]),
            "rules": payload.get("rules", current["rules"]),
        }
        if policy["mode"] not in MODES:
            raise ApiError(400, f"mode 仅支持 {'、'.join(MODES)}")
        if not isinstance(policy["proxy_egress"], list):
            raise ApiError(400, "proxy_egress 必须是数组")
        if len(policy["proxy_egress"]) > 32:
            raise ApiError(400, "proxy_egress 最多 32 条")
        if not isinstance(policy["trusted_processes"], list):
            raise ApiError(400, "trusted_processes 必须是数组")
        if not isinstance(policy["rules"], list):
            raise ApiError(400, "rules 必须是数组")
        self.guard.reset_policy(policy)
        self._persist_guard()
        return self.guard_status()

    def system_proxy(self) -> dict[str, Any]:
        """读取 Windows 系统代理设置，方便一键填成代理出口。

        只读注册表与 netsh 输出，不做任何修改；读取失败时返回空列表。
        """
        endpoints: list[dict[str, Any]] = []
        try:
            import winreg

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                try:
                    enabled = int(winreg.QueryValueEx(key, "ProxyEnable")[0] or 0)
                except OSError:
                    enabled = 0
                try:
                    server = str(winreg.QueryValueEx(key, "ProxyServer")[0] or "")
                except OSError:
                    server = ""
            if enabled and server:
                for item in server.split(";"):
                    text = item.strip()
                    if not text:
                        continue
                    host, _, port = text.rpartition(":")
                    if not host:
                        host, port = text, ""
                    if not port.isdigit():
                        host, port = text, ""
                    endpoints.append({
                        "host": host,
                        "port": int(port) if port.isdigit() else None,
                        "label": "系统代理",
                    })
        except Exception:
            pass

        # WinHTTP 代理（命令行工具常用），与系统代理分开列出
        winhttp: list[dict[str, Any]] = []
        if sys.platform == "win32" and shutil.which("netsh"):
            try:
                proc = subprocess.run(
                    ["netsh", "winhttp", "show", "proxy"],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    timeout=10, text=True, encoding="utf-8", errors="replace",
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                text = proc.stdout or ""
                if "Direct access" not in text and "直接访问" not in text:
                    for line in text.splitlines():
                        if ":" not in line:
                            continue
                        _label, _, value = line.partition(":")
                        value = value.strip()
                        if not value or value.lower().startswith(("direct", "直接")):
                            continue
                        host, _, port = value.rpartition(":")
                        if not host:
                            host, port = value, ""
                        if not port.isdigit():
                            host, port = value, ""
                        winhttp.append({
                            "host": host,
                            "port": int(port) if port.isdigit() else None,
                            "label": "WinHTTP 代理",
                        })
                        break
            except Exception:
                pass

        return {
            "endpoints": endpoints,
            "winhttp": winhttp,
            "supported": sys.platform == "win32",
        }

    def guard_enforce(self, payload: dict[str, Any]) -> dict[str, Any]:
        """手动执行或回滚截断动作。"""
        action = str((payload or {}).get("action") or "").strip().lower()
        if action == "rollback":
            result = self.enforcer.rollback()
            self.guard.set_last_error("" if result.ok else result.detail)
            return {"ok": result.ok, "detail": result.detail, **self.guard_status()}
        if action == "block":
            target = str((payload or {}).get("ip") or "").strip()
            ok, note = self.enforcer.backend(ACTION_FIREWALL).available()
            if not ok:
                raise ApiError(400, note)
            result = self.enforcer.backend(ACTION_FIREWALL).apply(
                target, {"action": ACTION_FIREWALL}
            )
            if result.ok:
                self.guard.note_blocked_target(target, "手动阻断")
            else:
                self.guard.set_last_error(result.detail)
            return {"ok": result.ok, "detail": result.detail, **self.guard_status()}
        raise ApiError(400, "action 仅支持 block 或 rollback")

    # -- 访客溯源 -----------------------------------------------------------
    def _on_attribution(self, ip: str, result: dict[str, Any]) -> None:
        """归属查询完成后的回调：写回归档，必要时自动拉黑。"""
        self.visitors.set_attribution(ip, result)
        self._feed_correlator_asn(ip, result)
        if not self._auto_blacklist:
            return
        try:
            if not result.get("is_datacenter"):
                return
            score = result.get("abuser_score")
            risky = bool(result.get("is_abuser"))
            if not risky and isinstance(score, (int, float)):
                risky = float(score) >= self._auto_blacklist_threshold
            if not risky:
                return
            outcome = self.enforcer.backend(ACTION_FIREWALL).apply(ip, {
                "action": ACTION_FIREWALL,
                "direction": "in",
                "remote_ip": ip,
            })
            if outcome.ok:
                self.guard.note_blocked_target(ip, "自动拉黑（高风险机房来源）")
                self._notify_alert(
                    "critical",
                    "visitor",
                    f"已自动拉黑访客 {ip}",
                    detail="来源为高风险机房且被判定为滥用源，已加入入站阻断名单。",
                    ip=ip,
                    target=ip,
                    source="自动拉黑",
                    meta={"abuser_score": score},
                )
        except Exception:
            pass

    def _feed_correlator_asn(self, ip: str, result: dict[str, Any]) -> None:
        """把归属结果里的 ASN 喂给关联器。

        ASN 是最弱的关联依据（同一机房的一批机器很可能共用一个 ASN），
        但它能抓到"换 IP 换 UA"的换机池 —— 这类攻击者每次都会换指纹。

        ASN 文本里带上机构描述（如 "AS15169 Google LLC"），关联器才能
        顺带判断这是不是机房 / VPN 出口。
        """
        try:
            asn = str(result.get("asn") or "").strip()
            org = str(result.get("org") or "").strip()
            text = " ".join(part for part in (asn, org) if part)
            if not text:
                return
            self.correlator.observe(
                ip,
                asn=text,
                country=str(result.get("country") or ""),
            )
            self.correlator.set_flags(
                ip,
                is_datacenter=bool(result.get("is_datacenter")),
                is_vpn=bool(result.get("is_vpn")),
            )
        except Exception:
            pass

    def visitors_list(
        self,
        limit: int = 200,
        source: str = "",
        risk: str = "",
        sort: str = "recent",
    ) -> dict[str, Any]:
        rows = self.visitors.list(limit=limit, source=source, risk=risk, sort=sort)
        return {"visitors": rows, "stats": self.visitors.stats()}

    def visitor_detail(self, ip: str) -> dict[str, Any] | None:
        detail = self.visitors.get(ip)
        if detail is None:
            return None
        cached = self.attribution.cached(ip)
        if cached is not None:
            detail["attribution"] = cached
        try:
            detail["clusters"] = self.correlator.groups_for(ip)
        except Exception:
            detail["clusters"] = []
        # 本地 DNS 解析历史：这个 IP 解析自哪些域名、还和哪些 IP 共享域名
        try:
            detail["dns_domains"] = self.dns_history.domains_for(ip)[:32]
            detail["shared_ips"] = self.dns_history.shared_ips(ip)[:32]
        except Exception:
            detail["dns_domains"] = []
            detail["shared_ips"] = []
        return detail

    def dns_history_query(self, ip: str = "", domain: str = "") -> dict[str, Any]:
        """查询本地 DNS 解析历史。

        被动 DNS 的本地版：只覆盖**本机抓到过**的解析，
        不发起任何外部请求、不需要 key。
        """
        address = str(ip or "").strip()
        name = str(domain or "").strip()
        if address:
            return {
                "ip": address,
                "domains": self.dns_history.domains_for(address)[:64],
                "shared_ips": self.dns_history.shared_ips(address)[:64],
                "stats": self.dns_history.stats(),
            }
        if name:
            return {
                "domain": name,
                "ips": self.dns_history.ips_for(name)[:64],
                "stats": self.dns_history.stats(),
            }
        return {
            "stats": self.dns_history.stats(),
            "recent": self.dns_history.recent_domains(32),
        }

    # -- 告警推送 -----------------------------------------------------------
    def alerts_status(self, limit: int = 100) -> dict[str, Any]:
        """告警配置与投递历史。

        渠道描述里的 webhook 地址是打码的，不会把密钥泄给前端。
        """
        try:
            stats = dict(self.alerts.stats())
            channels = self.alerts.channels()
            history = self.alerts.history(limit)
            enabled = self.alerts.is_enabled()
        except Exception:
            stats = {}
            channels = []
            history = []
            enabled = False
        return {
            "enabled": enabled,
            "channels": channels,
            "rules": stats.get("rules", {}),
            "stats": stats,
            "history": history,
        }

    def update_alerts_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        """更新告警渠道与规则。

        持久化时与已保存的配置**合并**：只改总开关或单个规则时，
        不该把渠道配置或其它规则抹掉。

        渠道配置是**整份替换**，但允许"只给名字和类型、地址留空"——
        这时沿用上次保存的地址。因为接口返回的 webhook 地址是打码的，
        前端根本读不回原地址，不留继承通道就等于没法编辑渠道。
        """
        if not isinstance(payload, dict):
            raise ApiError(400, "配置必须是 JSON 对象")

        merged_payload = dict(payload)
        if "channels" in payload and isinstance(payload.get("channels"), list):
            merged_payload["channels"] = self._merge_channel_specs(payload["channels"])
        try:
            result = self.alerts.configure(merged_payload)
        except Exception as exc:
            raise ApiError(400, f"告警配置无效：{exc}") from exc

        stored = self.alerts_config.get("channels")
        merged: dict[str, Any] = dict(stored) if isinstance(stored, dict) else {}
        if "enabled" in payload:
            merged["enabled"] = bool(payload.get("enabled"))
        if "dedup_seconds" in payload:
            try:
                merged["dedup_seconds"] = max(0.0, float(payload.get("dedup_seconds")))
            except (TypeError, ValueError):
                pass
        if isinstance(merged_payload.get("channels"), list):
            merged["channels"] = merged_payload["channels"]
        if "rules" in payload and isinstance(payload.get("rules"), dict):
            rules = dict(merged.get("rules") or {})
            rules.update(payload.get("rules"))
            merged["rules"] = rules
        self._alerts_specs = merged
        try:
            self.alerts_config.set("channels", merged)
        except Exception:
            pass
        result["status"] = self.alerts_status(0)
        return result

    def _merge_channel_specs(self, incoming: list[Any]) -> list[dict[str, Any]]:
        """合并渠道配置：地址留空的沿用已保存的地址。

        按「名字 + 类型」匹配已保存的渠道。webhook 地址在接口里是打码的，
        前端改了别的东西再整份提交时，如果把地址原样送回来会覆盖成
        打码值 —— 这里只继承**留空**的字段，送了非空值就以新值为准。
        """
        saved: dict[tuple[str, str], dict[str, Any]] = {}
        for item in self._alerts_specs.get("channels") or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            kind = str(item.get("type") or "").strip().lower()
            if name:
                saved[(name, kind)] = item

        result: list[dict[str, Any]] = []
        for item in incoming:
            if not isinstance(item, dict):
                continue
            spec = dict(item)
            name = str(spec.get("name") or "").strip()
            kind = str(spec.get("type") or "").strip().lower()
            old = saved.get((name, kind))
            if old is not None:
                for field in ("url", "path", "timeout"):
                    if spec.get(field) in (None, "") and old.get(field) not in (None, ""):
                        spec[field] = old[field]
                if not spec.get("headers") and old.get("headers"):
                    spec["headers"] = old["headers"]
            result.append(spec)
        return result

    def send_test_alert(self) -> dict[str, Any]:
        """发一条测试告警，用来验证渠道是否通。"""
        try:
            result = self.alerts.notify(
                "info",
                "system",
                "这是一条测试告警",
                detail="如果你在外部渠道收到了这条消息，说明告警推送配置正确。",
                target="test",
                source="手动测试",
            )
        except Exception as exc:
            raise ApiError(500, f"发送测试告警失败：{exc}") from exc
        return result

    # -- 域名级阻断（hosts） -----------------------------------------------
    def hosts_status(self) -> dict[str, Any]:
        """hosts 阻断状态：当前受管条目、文件路径、是否具备写入权限。"""
        try:
            status = dict(self.hosts.status())
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        try:
            status["entries"] = self.hosts.list()
        except Exception:
            status.setdefault("entries", [])
        return status

    def hosts_block(self, payload: dict[str, Any]) -> dict[str, Any]:
        """把域名写进 hosts 受管区块，让它解析到 0.0.0.0。

        与防火墙阻断是互补的：防火墙按 IP + 程序拦，hosts 按域名拦 ——
        换 IP、换浏览器都挡不住，对付的是"按域名拉黑的广告/追踪/恶意站点"。
        """
        domains = payload.get("domains")
        if isinstance(domains, str):
            domains = [domains]
        if not isinstance(domains, list) or not domains:
            raise ApiError(400, "domains 必须是非空的字符串数组")
        address = str(payload.get("address") or "0.0.0.0")
        note = str(payload.get("note") or "")
        dry_run = bool(payload.get("dry_run"))
        blocker = HostsBlocker(path=self.hosts.path, dry_run=True) if dry_run else self.hosts
        try:
            result = blocker.block(domains, address=address, note=note)
        except HostsError as exc:
            raise ApiError(400, str(exc)) from exc
        result["entries"] = blocker.list()
        changed = list(result.get("changed") or [])
        self._notify_alert(
            "info",
            "hosts",
            f"已写入 hosts 阻断 {len(changed)} 个域名",
            detail="、".join(changed[:8]),
            target="、".join(changed[:8]),
            source="hosts 域名阻断",
        )
        return result

    def hosts_unblock(self, payload: dict[str, Any]) -> dict[str, Any]:
        """从 hosts 受管区块移除域名。"""
        domains = payload.get("domains")
        if isinstance(domains, str):
            domains = [domains]
        if not isinstance(domains, list) or not domains:
            raise ApiError(400, "domains 必须是非空的字符串数组")
        dry_run = bool(payload.get("dry_run"))
        blocker = HostsBlocker(path=self.hosts.path, dry_run=True) if dry_run else self.hosts
        try:
            result = blocker.unblock(domains)
        except HostsError as exc:
            raise ApiError(400, str(exc)) from exc
        result["entries"] = blocker.list()
        removed = list(result.get("removed") or [])
        self._notify_alert(
            "info",
            "hosts",
            f"已解除 hosts 阻断 {len(removed)} 个域名",
            detail="、".join(removed[:8]),
            target="、".join(removed[:8]),
            source="hosts 域名阻断",
        )
        return result

    def hosts_clear(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """清空 hosts 受管区块（区块外的原有条目不受影响）。"""
        dry_run = bool((payload or {}).get("dry_run"))
        blocker = HostsBlocker(path=self.hosts.path, dry_run=True) if dry_run else self.hosts
        try:
            result = blocker.clear()
        except HostsError as exc:
            raise ApiError(400, str(exc)) from exc
        result["entries"] = blocker.list()
        return result

    def visitor_clusters(self, limit: int = 50) -> dict[str, Any]:
        """跨访客关联结果：把同一客户端的多个出口 IP 串成一组。

        这是"把攻击者的 IP 池串成一个人"的落点：单个 IP 只是可疑地址，
        同一个 TLS 指纹 / User-Agent 出现在多个 IP 上，才看得出这是一个
        客户端在轮换出口。
        """
        try:
            count = max(1, min(200, int(limit)))
        except (TypeError, ValueError):
            count = 50
        try:
            clusters = self.correlator.clusters(count)
            stats = self.correlator.stats()
        except Exception:
            clusters = []
            stats = {}
        return {"clusters": clusters, "stats": stats}

    def reassembly_stats(self) -> dict[str, Any]:
        """流重组统计：还原出多少条完整 HTTP 消息、命中多少 h2c 连接等。"""
        try:
            stats = dict(self.reassembler.stats())
        except Exception:
            stats = {}
        stats["pending_requests"] = len(self._http_pending)
        return stats

    def visitor_lookup(self, ips: list[str]) -> dict[str, Any]:
        """触发归属查询（异步）。已缓存的直接返回，不重复出网。"""
        submitted: list[str] = []
        reused: list[str] = []
        for raw in ips[:64]:
            ip = str(raw or "").strip()
            if not ip:
                continue
            cached = self.attribution.cached(ip)
            if cached is not None:
                self.visitors.set_attribution(ip, cached)
                reused.append(ip)
                continue
            if self._attribution_queue.submit(ip):
                submitted.append(ip)
        return {
            "submitted": submitted,
            "reused": reused,
            "queue": self._attribution_queue.stats(),
            "quota": self.attribution.quota_status(),
        }

    def visitor_import_log(self, path: str, fmt: str = "auto") -> dict[str, Any]:
        """导入本地 Web 访问日志。"""
        total = 0
        accepted = 0
        skipped = 0
        errors = 0
        try:
            for entry in parse_web_log(path, fmt):
                total += 1
                visitor = self.visitors.observe_log(entry)
                if visitor is None:
                    skipped += 1
                    continue
                accepted += 1
                if self.attribution.auto_lookup and self.attribution.cached(visitor.ip) is None:
                    self._attribution_queue.submit(visitor.ip)
        except LogParseError as exc:
            raise ApiError(400, str(exc)) from exc
        except OSError as exc:
            raise ApiError(400, f"读取日志失败：{exc}") from exc
        return {
            "ok": True,
            "total": total,
            "accepted": accepted,
            "skipped": skipped,
            "errors": errors,
            "stats": self.visitors.stats(),
        }

    def visitor_block(self, ip: str) -> dict[str, Any]:
        """把访客加入防火墙**入站**阻断。"""
        target = str(ip or "").strip()
        if not target:
            raise ApiError(400, "缺少访客 IP")
        ok, note = self.enforcer.backend(ACTION_FIREWALL).available()
        if not ok:
            raise ApiError(400, note)
        result = self.enforcer.backend(ACTION_FIREWALL).apply(target, {
            "action": ACTION_FIREWALL,
            "direction": "in",
            "remote_ip": target,
        })
        if result.ok:
            self.guard.note_blocked_target(target, "手动拉黑访客")
            self._notify_alert(
                "critical",
                "visitor",
                f"已拉黑访客 {target}",
                detail="该来源 IP 已被加入入站阻断名单，无法再访问本机。",
                ip=target,
                target=target,
                source="手动拉黑",
            )
        else:
            self.guard.set_last_error(result.detail)
        return {"ok": result.ok, "detail": result.detail, **self.guard_status()}

    def attribution_config(self) -> dict[str, Any]:
        status = self.attribution.status()
        # key 绝不出现在响应里，只回"是否已配置"
        return {
            "key_configured": status["key_configured"],
            "auto_lookup": status["auto_lookup"],
            "quota": status["quota"],
            "cached": status["cached"],
            "providers": status["providers"],
            "auto_blacklist": self._auto_blacklist,
            "auto_blacklist_threshold": self._auto_blacklist_threshold,
            "queue": self._attribution_queue.stats(),
        }

    def update_attribution_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ApiError(400, "请求体必须是 JSON 对象")
        if "api_key" in payload:
            key = str(payload.get("api_key") or "").strip()
            if len(key) > 200:
                raise ApiError(400, "key 过长")
            self.attribution.set_key(key)
        if "auto_lookup" in payload:
            self.attribution.set_auto_lookup(bool(payload.get("auto_lookup")))
        if "auto_blacklist" in payload:
            self._auto_blacklist = bool(payload.get("auto_blacklist"))
        if "auto_blacklist_threshold" in payload:
            try:
                value = float(payload.get("auto_blacklist_threshold"))
            except (TypeError, ValueError):
                raise ApiError(400, "auto_blacklist_threshold 必须是数字") from None
            self._auto_blacklist_threshold = max(0.0, min(1.0, value))
        self._persist_attribution()
        return self.attribution_config()

    def visitors_export(self, fmt: str = "csv") -> tuple[bytes, str]:
        rows = self.visitors.list(limit=5000, sort="risk")
        # 关联组是派生视图：导出时补上，报告才看得出"这个 IP 和另外几个是一伙的"
        clusters: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            ip = str(row.get("ip") or "")
            if not ip:
                continue
            try:
                groups = self.correlator.groups_for(ip)
            except Exception:
                groups = []
            if groups:
                clusters[ip] = groups
                row["clusters"] = groups
        if (fmt or "csv").lower() == "json":
            payload = {
                "exported_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "stats": self.visitors.stats(),
                "clusters": self.correlator.clusters(200),
                "visitors": rows,
            }
            body = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            return body, f"visitors-{stamp}.json"

        header = [
            "IP", "归属国家", "归属城市", "ASN", "组织", "网段",
            "类型", "风险", "风险原因", "来源", "首次时间", "最后时间",
            "连接数", "字节数", "端口数", "服务数", "路径数", "TLS指纹",
            "User-Agent", "滥用邮箱", "滥用电话", "PTR",
            "关联组", "关联IP数",
        ]

        def cell(value: Any) -> Any:
            if value is None:
                return ""
            text = str(value)
            if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
                return "'" + text
            return text

        lines = [header]
        for row in rows:
            attribution = row.get("attribution") or {}
            kinds = []
            if attribution.get("is_datacenter"):
                kinds.append("机房")
            if attribution.get("is_vpn"):
                kinds.append("VPN")
            if attribution.get("is_proxy"):
                kinds.append("代理")
            if attribution.get("is_tor"):
                kinds.append("Tor")
            if attribution.get("is_abuser"):
                kinds.append("滥用源")
            lines.append([
                cell(row.get("ip")),
                cell(attribution.get("country")),
                cell(attribution.get("city")),
                cell(attribution.get("asn")),
                cell(attribution.get("org")),
                cell(attribution.get("network")),
                cell("、".join(kinds) or ("未查询" if not attribution else "未知")),
                cell(row.get("risk")),
                cell("；".join(row.get("risk_reasons") or [])),
                cell("、".join(row.get("sources") or [])),
                cell(row.get("first_time")),
                cell(row.get("last_time")),
                cell(row.get("connections")),
                cell(row.get("bytes")),
                cell(row.get("port_count")),
                cell(row.get("service_count")),
                cell(row.get("path_count")),
                cell("、".join(row.get("ja3") or [])),
                cell("、".join(row.get("user_agents") or [])[:200]),
                cell(attribution.get("abuse_email")),
                cell(attribution.get("abuse_phone")),
                cell(attribution.get("ptr")),
                cell(self._cluster_text(clusters.get(str(row.get("ip") or "")))),
                cell(self._cluster_size(clusters.get(str(row.get("ip") or "")))),
            ])

        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerows(lines)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        return buffer.getvalue().encode("utf-8-sig"), f"visitors-{stamp}.csv"

    def clear(self) -> int:
        self.flows.clear()
        self.visitors.clear()
        # 重组状态与关联组也要一起清空：否则"已清空"之后界面上还挂着
        # 上一轮会话攒出来的 HTTP 消息与关联组。
        try:
            self.reassembler.clear()
        except Exception:
            pass
        try:
            self.correlator.clear()
            self._correlator_seen.clear()
            self._known_clusters.clear()
        except Exception:
            pass
        # "清空"= 全清：跨会话积累的关联组与 DNS 解析历史也一起清掉
        try:
            self.dns_history.clear()
        except Exception:
            pass
        try:
            self.cluster_store.save()
        except Exception:
            pass
        self._http_pending.clear()
        return self.store.clear()

    def analysis(self, limit_flows: int = 250) -> dict[str, Any]:
        return self.flows.snapshot(limit_flows)

    @staticmethod
    def _cluster_text(groups: list[dict[str, Any]] | None) -> str:
        """关联组的一句话描述，用于导出表格。"""
        if not groups:
            return ""
        item = groups[0]
        label = str(item.get("label") or item.get("kind") or "")
        value = str(item.get("value") or "")
        if len(value) > 48:
            value = value[:48] + "…"
        return f"{label}：{value}" if label else value

    @staticmethod
    def _cluster_size(groups: list[dict[str, Any]] | None) -> int:
        """关联组的成员数（不同 IP 数）。"""
        if not groups:
            return 0
        try:
            return int(groups[0].get("count") or 0)
        except (TypeError, ValueError):
            return 0

    def trend(self, seconds: int = 60) -> dict[str, Any]:
        return self.store.trend(seconds)

    # -- PCAP 导入 -----------------------------------------------------------
    def import_pcap(self, data: bytes, mode: str = "append") -> dict[str, Any]:
        """导入经典 pcap 二进制，逐包复用 _ingest 管线（不计入速率/趋势）。"""
        mode = (mode or "append").strip().lower()
        if mode not in ("append", "replace"):
            raise ApiError(400, "mode 仅支持 append 或 replace")
        started = time.monotonic()

        # 先完整解析并校验整个文件，全部成功后才允许 replace 清空旧缓冲；
        # 解析失败时旧缓冲保持原样，避免"清空后只导入一部分"。
        try:
            packets = list(iter_pcap(data))
        except PcapError as exc:
            raise ApiError(400, f"PCAP 解析失败：{exc}") from exc

        for _raw, _ts, _wirelen, packet_linktype in packets:
            if packet_linktype not in SUPPORTED_LINKTYPES:
                raise ApiError(
                    400,
                    f"暂不支持该 PCAP 的链路层类型（linktype={packet_linktype}），"
                    "请在 Wireshark 中转换为 Ethernet 后另存为 pcap",
                )

        if mode == "replace":
            self.flows.clear()
            self.store.clear()

        imported = 0
        skipped_errors = 0
        for raw, ts, wirelen, _packet_linktype in packets:
            try:
                self._ingest(raw, ts, wirelen, count_rate=False)
                imported += 1
            except Exception:
                skipped_errors += 1

        linktype = packets[0][3] if packets else None

        stats = self.store.stats()
        stats.update(self.flows.stats())
        return {
            "ok": True,
            "imported": imported,
            "skipped_errors": skipped_errors,
            "skipped_unsupported": 0,
            "linktype": linktype,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "stats": stats,
        }

    # -- 会话快照 -----------------------------------------------------------
    def export_session(self, limit: int = 20000, include_raw: bool = True) -> tuple[bytes, str]:
        """导出可回放的会话快照（JSON UTF-8）。"""
        try:
            limit = int(limit)
        except (TypeError, ValueError) as exc:
            raise ApiError(400, "limit 必须是整数") from exc
        if not 1 <= limit <= MAX_SESSION_PACKETS:
            raise ApiError(400, f"limit 超出允许范围（1-{MAX_SESSION_PACKETS}）")

        records = list(self.store.iter_all())
        if len(records) > limit:
            records = records[-limit:]

        packets: list[dict[str, Any]] = []
        raw_total = 0
        for record in records:
            summary = {k: v for k, v in record.items() if not k.startswith("_")}
            item: dict[str, Any] = {"record": summary}
            if include_raw:
                raw = record.get("_raw") or b""
                raw_total += len(raw)
                if raw_total > MAX_SESSION_RAW_EXPORT_BYTES:
                    raise ApiError(
                        413,
                        "导出包含的原始字节超过 32 MB，请减少 limit 或使用 raw=0 仅导出摘要",
                    )
                item["raw"] = base64.b64encode(raw).decode("ascii")
            packets.append(item)

        stats = self.store.stats()
        stats.update(self.flows.stats())
        payload = {
            "format": "local-traffic-session",
            "version": 1,
            "app_version": VERSION,
            "exported_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "stats": stats,
            "analysis": self.flows.snapshot(300),
            "packets": packets,
            # 证据链：越界事件与访客画像要一起带走，否则快照只有流量没有结论
            "guard": self._export_guard_evidence(),
            "visitors": self.visitors.list(limit=5000, sort="risk"),
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        return body, f"session-{stamp}.json"

    def _export_guard_evidence(self) -> dict[str, Any]:
        """导出防护侧的证据：策略、越界事件、已生效的截断目标。"""
        policy = self.guard.policy()
        # 策略里可能包含敏感信息，只导出判定结果，不导出执行细节
        return {
            "policy": {
                "enabled": policy.get("enabled"),
                "mode": policy.get("mode"),
                "dry_run": policy.get("dry_run"),
                "proxy_egress": policy.get("proxy_egress"),
                "rules": policy.get("rules"),
            },
            "stats": self.guard.stats(),
            "violations": self.guard.violations(500),
            "blocked_targets": self.guard.blocked_targets(),
        }

    def import_session(self, payload: dict[str, Any], mode: str = "append") -> dict[str, Any]:
        """回放会话快照：record 已完整，不再重新解析链路层。"""
        mode = (mode or "append").strip().lower()
        if mode not in ("append", "replace"):
            raise ApiError(400, "mode 仅支持 append 或 replace")
        if not isinstance(payload, dict):
            raise ApiError(400, "会话内容必须是 JSON 对象")
        if payload.get("format") != "local-traffic-session":
            raise ApiError(400, "会话文件格式不正确：format 必须为 local-traffic-session")
        if payload.get("version") != 1:
            raise ApiError(400, f"不支持的会话版本：{payload.get('version')}")
        packets = payload.get("packets")
        if not isinstance(packets, list):
            raise ApiError(400, "会话文件缺少 packets 列表")
        if len(packets) > MAX_SESSION_PACKETS:
            raise ApiError(400, f"会话包数超过上限（最多 {MAX_SESSION_PACKETS}）")

        # 先解码并校验全部条目，再决定是否清空旧缓冲，保证 replace 的原子性
        prepared: list[tuple[dict[str, Any], bytes]] = []
        skipped = 0
        for entry in packets:
            try:
                prepared.append(self._decode_session_packet(entry))
            except Exception:
                skipped += 1

        restored = self._restore_guard_evidence(payload)

        if not prepared:
            if mode == "replace":
                raise ApiError(
                    400,
                    "会话文件中没有可导入的数据包（记录全部无效），已保留现有数据",
                )
            stats = self.store.stats()
            stats.update(self.flows.stats())
            return {
                "ok": True, "imported": 0, "skipped": skipped,
                "stats": stats, "restored": restored,
            }

        if mode == "replace":
            self.flows.clear()
            self.store.clear()

        imported = 0
        for record, raw in prepared:
            try:
                record["flow_id"] = self.flows.update(record)
                enriched = self.flows.enrich_record(record)
                if enriched:
                    record.update(enriched)
            except Exception:
                record.setdefault("flow_id", 0)
            try:
                self.store.add(record, raw, count_rate=False)
                imported += 1
            except Exception:
                skipped += 1

        stats = self.store.stats()
        stats.update(self.flows.stats())
        return {
            "ok": True, "imported": imported, "skipped": skipped,
            "stats": stats, "restored": restored,
        }

    def _restore_guard_evidence(self, payload: dict[str, Any]) -> dict[str, int]:
        """从快照里恢复访客画像与越界事件。

        只恢复"结论"，不恢复"执行"—— 不会因为导入了一份快照就去改防火墙规则。
        """
        restored = {"visitors": 0, "violations": 0}
        guard_payload = payload.get("guard")
        if isinstance(guard_payload, dict):
            violations = guard_payload.get("violations")
            if isinstance(violations, list):
                for item in violations:
                    if not isinstance(item, dict):
                        continue
                    rule = GuardRule.from_dict({
                        "id": str(item.get("rule_id") or "imported"),
                        "label": str(item.get("rule_label") or "导入事件"),
                    })
                    if rule is None:
                        continue
                    self.guard.record(
                        rule=rule,
                        domain=str(item.get("domain") or ""),
                        remote_ip=str(item.get("remote_ip") or ""),
                        remote_port=item.get("remote_port"),
                        process=str(item.get("process") or ""),
                        pid=item.get("pid"),
                        route=str(item.get("route") or "direct"),
                        reason=str(item.get("reason") or ""),
                        action=str(item.get("action") or ACTION_ALERT),
                        enforced=bool(item.get("enforced")),
                        detail=str(item.get("detail") or ""),
                        ts=item.get("ts"),
                        process_path=str(item.get("process_path") or ""),
                        scope=str(item.get("scope") or ""),
                    )
                    restored["violations"] += 1

        visitors = payload.get("visitors")
        if isinstance(visitors, list):
            for item in visitors:
                if not isinstance(item, dict):
                    continue
                ip = str(item.get("ip") or "")
                if not ip:
                    continue
                attribution = item.get("attribution")
                self.visitors.observe_log({
                    "ts": item.get("last_seen") or time.time(),
                    "ip": ip,
                    "method": "",
                    "path": "",
                    "status": None,
                    "bytes": int(item.get("bytes") or 0),
                    "user_agent": "",
                    "source": "session",
                    "ip_source": "peer",
                })
                if isinstance(attribution, dict):
                    self.visitors.set_attribution(ip, attribution)
                self._feed_correlator_imported(ip, item)
                restored["visitors"] += 1
        return restored

    def _feed_correlator_imported(self, ip: str, item: dict[str, Any]) -> None:
        """导入访客后重建跨访客关联。

        关联组是从访客特征（JA3 / User-Agent / ASN）**派生**出来的视图，
        快照里存的是访客本身，导入后必须把这些特征重新喂给关联器，
        否则导入完界面上的关联组是空的。
        """
        try:
            attribution = item.get("attribution")
            attribution = attribution if isinstance(attribution, dict) else {}
            for ja3 in list(item.get("ja3") or [])[:4]:
                self.correlator.observe(ip, ja3=str(ja3))
            for agent in list(item.get("user_agents") or [])[:4]:
                self.correlator.observe(ip, user_agent=str(agent))
            asn = str(attribution.get("asn") or "").strip()
            org = str(attribution.get("org") or "").strip()
            text = " ".join(part for part in (asn, org) if part)
            if text:
                self.correlator.observe(
                    ip, asn=text, country=str(attribution.get("country") or "")
                )
                self.correlator.set_flags(
                    ip,
                    is_datacenter=bool(attribution.get("is_datacenter")),
                    is_vpn=bool(attribution.get("is_vpn")),
                )
        except Exception:
            pass

    @staticmethod
    def _decode_session_packet(entry: Any) -> tuple[dict[str, Any], bytes]:
        if not isinstance(entry, dict):
            raise ValueError("packet 条目必须是对象")
        source = entry.get("record")
        if not isinstance(source, dict):
            raise ValueError("packet 缺少 record 对象")
        raw_text = entry.get("raw")
        if raw_text is None:
            raw = b""
        else:
            if not isinstance(raw_text, str):
                raise ValueError("raw 必须是 base64 字符串")
            raw = base64.b64decode(raw_text, validate=True)
            if len(raw) > MAX_SESSION_PACKET_RAW_BYTES:
                raise ValueError("单包 raw 超过 1 MB")
        record = {k: v for k, v in source.items() if not k.startswith("_") and k != "id"}
        try:
            record["ts"] = float(record.get("ts"))
        except (TypeError, ValueError) as exc:
            raise ValueError("record.ts 非法") from exc
        raw_linktype = record.get("linktype")
        if raw_linktype is None:
            # 旧快照可能没有链路层字段，按以太网处理
            record["linktype"] = 1
        else:
            try:
                record["linktype"] = int(raw_linktype)
            except (TypeError, ValueError) as exc:
                raise ValueError("record.linktype 非法") from exc
            if record["linktype"] not in SUPPORTED_LINKTYPES:
                raise ValueError(f"不支持的链路层类型（linktype={record['linktype']}）")
        return record, raw

    def set_buffer_size(self, capacity: int) -> dict[str, Any]:
        self.store.set_capacity(capacity)
        return self.store.stats()

    def shutdown(self) -> None:
        try:
            self.capture.shutdown()
        except Exception:
            pass
        # 退出时回滚自建的防火墙规则，避免留下"隐形断网"的残留状态
        try:
            self._enforce_queue.stop()
        except Exception:
            pass
        try:
            self._attribution_queue.stop()
        except Exception:
            pass
        try:
            self.alerts.shutdown()
        except Exception:
            pass
        # 退出前把跨会话的观测落盘，别让这一轮攒的关联白攒
        try:
            self.cluster_store.save()
        except Exception:
            pass
        try:
            self.dns_history.save()
        except Exception:
            pass
        try:
            self.enforcer.rollback()
        except Exception:
            pass

    # -- 查询 ---------------------------------------------------------------
    def packets(
        self,
        after_id: int,
        limit: int,
        filter_text: str,
        latest: bool = False,
    ) -> dict[str, Any]:
        display_filter = DisplayFilter.parse(filter_text)
        predicate = display_filter.matches if display_filter else None
        if latest:
            items, next_id = self.store.list_latest(limit, predicate)
        else:
            items, next_id = self.store.list_after(after_id, limit, predicate)
        return {
            "packets": items,
            "next_after_id": next_id,
            "store_size": len(self.store),
            "last_id": self.store.last_id(),
        }

    def packet_detail(self, record_id: int) -> dict[str, Any] | None:
        found = self.store.get(record_id)
        if found is None:
            return None
        record, raw = found
        hex_text, truncated = format_hex(raw, 4096)
        record = dict(record)
        record["hex"] = hex_text
        record["hex_size"] = len(raw)
        record["hex_truncated"] = truncated or bool(record.get("raw_truncated"))
        record["text_preview"] = self._text_preview(raw)
        return record

    @staticmethod
    def _text_preview(raw: bytes, limit: int = 2048) -> str:
        """把原始字节转成可直接放进 <pre> 的纯文本，非可打印字符用 · 代替。"""
        chars = []
        for byte in raw[:limit]:
            if byte in (0x09, 0x0A, 0x0D) or 0x20 <= byte <= 0x7E:
                chars.append(chr(byte))
            else:
                chars.append("·")
        return "".join(chars)

    # -- 导出 ---------------------------------------------------------------
    def export(self, fmt: str, filter_text: str) -> tuple[bytes, str, str]:
        display_filter = DisplayFilter.parse(filter_text)
        predicate = display_filter.matches if display_filter else None
        records = list(self.store.iter_all(predicate))
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")

        if fmt == "csv":
            return (
                self._export_csv(records),
                "text/csv; charset=utf-8",
                f"traffic-{stamp}.csv",
            )
        if fmt == "json":
            payload = {
                "exported_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "filter": filter_text or "",
                "count": len(records),
                "packets": [{k: v for k, v in r.items() if not k.startswith("_")} for r in records],
            }
            body = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
            return body, "application/json; charset=utf-8", f"traffic-{stamp}.json"
        if fmt == "pcap":
            return (
                self._export_pcap(records),
                "application/vnd.tcpdump.pcap",
                f"traffic-{stamp}.pcap",
            )
        raise ApiError(400, "不支持的导出格式，仅支持 csv、json、pcap")

    # -- 自动分析导出 -------------------------------------------------------
    def export_analysis(
        self,
        fmt: str,
        scope: str = "flows",
        search: str = "",
        category: str = "",
    ) -> tuple[bytes, str, str]:
        """导出自动分析结果。

        JSON 返回完整分析快照，仅对 flows 应用筛选；CSV 的各类 scope
        都基于筛选后的连接重新汇总，保证与界面当前筛选一致。
        """
        fmt = (fmt or "").strip().lower()
        if fmt not in ("csv", "json"):
            raise ApiError(400, "format 必填，仅支持 csv 或 json")
        scope = (scope or "flows").strip().lower()
        if scope not in ANALYSIS_SCOPES:
            raise ApiError(400, "scope 仅支持 flows、apps、sites、categories、behaviors")
        search = (search or "").strip()
        category = (category or "").strip()
        if len(search) > MAX_FILTER_CHARS:
            raise ApiError(400, f"search 过长（最多 {MAX_FILTER_CHARS} 字符）")
        if len(category) > 64:
            raise ApiError(400, "category 过长（最多 64 字符）")

        data = self.flows.snapshot(
            self.flows.max_flows, app_limit=None, site_limit=None, fresh=True
        )
        flows = [
            flow for flow in data["flows"]
            if self._flow_matches(flow, search, category)
        ]
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")

        if fmt == "json":
            payload = {
                "app_version": VERSION,
                "generated_at": data.get("generated_at", ""),
                "exported_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "filter": {"search": search, "category": category},
                "summary": data.get("summary", {}),
                "categories": data.get("categories", []),
                "apps": data.get("apps", []),
                "sites": data.get("sites", []),
                "flows": flows,
                "behaviors": analyze_behaviors(flows),
                "insights": data.get("insights", []),
                "notes": data.get("notes", []),
            }
            body = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
            return body, "application/json; charset=utf-8", f"analysis-{stamp}.json"

        return (
            self._analysis_csv(scope, flows),
            "text/csv; charset=utf-8",
            f"analysis-{scope}-{stamp}.csv",
        )

    @staticmethod
    def _flow_matches(flow: dict[str, Any], search: str, category: str) -> bool:
        if category and flow.get("category") != category:
            return False
        if not search:
            return True
        client = flow.get("client") or {}
        server = flow.get("server") or {}
        haystack = " ".join(str(value or "") for value in (
            flow.get("process"),
            flow.get("service_label"),
            flow.get("site_label"),
            flow.get("category_label"),
            flow.get("activity"),
            flow.get("proxy_type"),
            flow.get("proxy_target"),
            " ".join(flow.get("protocols") or []),
            client.get("ip"),
            client.get("port"),
            server.get("ip"),
            server.get("port"),
            server.get("domain"),
        ))
        return search.lower() in haystack.lower()

    def _analysis_csv(self, scope: str, flows: list[dict[str, Any]]) -> bytes:
        if scope == "behaviors":
            header = [
                "行为", "状态", "置信度", "应用进程", "目标域名", "连接数",
                "包数", "字节数", "首次时间", "最后时间", "说明",
            ]
            rows = []
            for item in analyze_behaviors(flows):
                if int(item.get("flows") or 0) <= 0:
                    continue
                rows.append([
                    item.get("label") or "",
                    BEHAVIOR_STATUS_LABELS.get(item.get("status") or "", ""),
                    BEHAVIOR_CONFIDENCE_LABELS.get(item.get("confidence") or "", ""),
                    "、".join(item.get("processes") or []),
                    "、".join(item.get("domains") or []),
                    int(item.get("flows") or 0),
                    int(item.get("packets") or 0),
                    int(item.get("bytes") or 0),
                    self._csv_time(item.get("first_ts")),
                    self._csv_time(item.get("last_ts")),
                    item.get("description") or "",
                ])
            return self._csv_bytes(header, rows)

        if scope == "apps":
            header = ["应用", "PID集合", "连接数", "包数", "字节数", "主要服务", "类别"]
            groups: dict[str, dict[str, Any]] = {}
            for flow in flows:
                name = flow.get("process") or UNKNOWN_PROCESS
                group = groups.get(name)
                if group is None:
                    group = groups[name] = {
                        "name": name,
                        "pids": set(),
                        "flows": 0,
                        "packets": 0,
                        "bytes": 0,
                        "services": {},
                        "cat_bytes": {},
                    }
                group["pids"].update(flow.get("pids") or [])
                group["flows"] += 1
                group["packets"] += int(flow.get("packets") or 0)
                group["bytes"] += int(flow.get("bytes") or 0)
                service = flow.get("service_label") or flow.get("site_label") or ""
                if service:
                    group["services"][service] = group["services"].get(service, 0) + 1
                label = flow.get("category_label") or CATEGORY_LABELS["unknown"]
                group["cat_bytes"][label] = group["cat_bytes"].get(label, 0) + int(flow.get("bytes") or 0)
            ordered = sorted(groups.values(), key=lambda item: (item["bytes"], item["flows"]), reverse=True)
            rows = [[
                item["name"],
                "、".join(str(pid) for pid in sorted(item["pids"])),
                item["flows"],
                item["packets"],
                item["bytes"],
                "、".join(
                    name for name, _ in sorted(
                        item["services"].items(), key=lambda pair: (-pair[1], pair[0])
                    )[:3]
                ),
                self._dominant(item["cat_bytes"]),
            ] for item in ordered]
            return self._csv_bytes(header, rows)

        if scope == "sites":
            header = ["网站/服务", "域名列表", "类别", "连接数", "包数", "字节数", "涉及应用", "经过代理连接数"]
            groups = {}
            for flow in flows:
                key = flow.get("site_key") or ""
                if not key:
                    continue
                server = flow.get("server") or {}
                group = groups.get(key)
                if group is None:
                    group = groups[key] = {
                        "label": flow.get("site_label") or server.get("domain") or server.get("ip") or "未知目标",
                        "domains": set(),
                        "flows": 0,
                        "packets": 0,
                        "bytes": 0,
                        "apps": set(),
                        "proxy": 0,
                        "cat_bytes": {},
                    }
                if server.get("domain"):
                    group["domains"].add(str(server["domain"]))
                group["flows"] += 1
                group["packets"] += int(flow.get("packets") or 0)
                group["bytes"] += int(flow.get("bytes") or 0)
                if flow.get("process"):
                    group["apps"].add(str(flow["process"]))
                if flow.get("via_proxy"):
                    group["proxy"] += 1
                label = flow.get("category_label") or CATEGORY_LABELS["unknown"]
                group["cat_bytes"][label] = group["cat_bytes"].get(label, 0) + int(flow.get("bytes") or 0)
            ordered = sorted(groups.values(), key=lambda item: (item["bytes"], item["flows"]), reverse=True)
            rows = [[
                item["label"],
                "、".join(sorted(item["domains"])),
                self._dominant(item["cat_bytes"]),
                item["flows"],
                item["packets"],
                item["bytes"],
                "、".join(sorted(item["apps"])),
                item["proxy"],
            ] for item in ordered]
            return self._csv_bytes(header, rows)

        if scope == "categories":
            header = ["类别", "占比%", "连接数", "包数", "字节数"]
            groups = {}
            total_bytes = sum(int(flow.get("bytes") or 0) for flow in flows)
            for flow in flows:
                key = flow.get("category") or "unknown"
                group = groups.get(key)
                if group is None:
                    group = groups[key] = {
                        "label": flow.get("category_label") or CATEGORY_LABELS["unknown"],
                        "flows": 0,
                        "packets": 0,
                        "bytes": 0,
                    }
                group["flows"] += 1
                group["packets"] += int(flow.get("packets") or 0)
                group["bytes"] += int(flow.get("bytes") or 0)
            ordered = sorted(groups.values(), key=lambda item: (item["bytes"], item["flows"]), reverse=True)
            rows = [[
                item["label"],
                f"{(item['bytes'] / total_bytes * 100) if total_bytes else 0.0:.1f}",
                item["flows"],
                item["packets"],
                item["bytes"],
            ] for item in ordered]
            return self._csv_bytes(header, rows)

        header = [
            "最近活动", "应用", "PID", "目标服务", "目标域名", "目标IP", "目标端口",
            "客户端IP", "客户端端口", "类别", "协议", "包数", "字节数",
            "活跃状态", "经过代理", "代理类型", "是否加密", "用途说明",
        ]
        rows = []
        for flow in flows:
            client = flow.get("client") or {}
            server = flow.get("server") or {}
            rows.append([
                flow.get("last_time") or "",
                flow.get("process") or "",
                "、".join(str(pid) for pid in (flow.get("pids") or [])),
                flow.get("service_label") or flow.get("site_label") or "",
                server.get("domain") or "",
                server.get("ip") or "",
                self._cell(server.get("port")),
                client.get("ip") or "",
                self._cell(client.get("port")),
                flow.get("category_label") or "",
                " / ".join(flow.get("protocols") or []),
                int(flow.get("packets") or 0),
                int(flow.get("bytes") or 0),
                "活跃" if flow.get("active") else "已静止",
                "是" if flow.get("via_proxy") else "否",
                flow.get("proxy_type") or "",
                "是" if flow.get("encrypted") else "否",
                flow.get("activity") or "",
            ])
        return self._csv_bytes(header, rows)

    @staticmethod
    def _csv_bytes(header: list[str], rows: list[list[Any]]) -> bytes:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerow(header)
        # 表头保持原样，数据单元格统一做公式注入净化
        writer.writerows([[_csv_cell(cell) for cell in row] for row in rows])
        return buffer.getvalue().encode("utf-8-sig")

    @staticmethod
    def _csv_cell(value: Any) -> Any:
        """单元格净化入口（与模块级 _csv_cell 行为一致）。"""
        return _csv_cell(value)

    @staticmethod
    def _cell(value: Any) -> Any:
        return "" if value is None else value

    @staticmethod
    def _csv_time(value: Any) -> str:
        try:
            number = float(value or 0)
        except (TypeError, ValueError, OverflowError):
            return ""
        if number <= 0:
            return ""
        try:
            return datetime.datetime.fromtimestamp(number).strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, ValueError):
            return ""

    @staticmethod
    def _dominant(counter: dict[str, int]) -> str:
        return max(counter, key=counter.get) if counter else ""

    @staticmethod
    def _export_csv(records: list[dict[str, Any]]) -> bytes:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerow([
            "id", "flow_id", "time", "src", "src_domain", "src_port", "dst", "dst_domain", "dst_port",
            "transport", "app", "protocol", "direction", "category", "service",
            "process", "pid", "proxy_type", "proxy_target", "proxy_confidence",
            "length", "activity", "summary",
        ])
        for rec in records:
            writer.writerow([
                _csv_cell(rec.get("id", "")),
                _csv_cell(rec.get("flow_id", "")),
                _csv_cell(rec.get("time", "")),
                _csv_cell(rec.get("src", "")),
                _csv_cell(rec.get("src_domain", "")),
                _csv_cell(rec.get("src_port", "") if rec.get("src_port") is not None else ""),
                _csv_cell(rec.get("dst", "")),
                _csv_cell(rec.get("dst_domain", "")),
                _csv_cell(rec.get("dst_port", "") if rec.get("dst_port") is not None else ""),
                _csv_cell(rec.get("transport", "")),
                _csv_cell(rec.get("app", "")),
                _csv_cell(rec.get("protocol", "")),
                _csv_cell(rec.get("direction", "")),
                _csv_cell(rec.get("category_label", "")),
                _csv_cell(rec.get("service_label", "")),
                _csv_cell(rec.get("process", "")),
                _csv_cell(rec.get("pid", "") if rec.get("pid") is not None else ""),
                _csv_cell(rec.get("proxy_type", "")),
                _csv_cell(rec.get("proxy_target", "")),
                _csv_cell(rec.get("proxy_confidence", "")),
                _csv_cell(rec.get("length", "")),
                _csv_cell(rec.get("activity", "")),
                _csv_cell(rec.get("summary", "")),
            ])
        return buffer.getvalue().encode("utf-8-sig")

    def _export_pcap(self, records: list[dict[str, Any]]) -> bytes:
        fallback = self.store.linktype()
        # 只按本次实际导出的记录（已过滤）判断链路层，避免缓冲区其它记录干扰
        linktypes = {self._record_linktype(rec, fallback) for rec in records}
        if len(linktypes) > 1:
            names = "、".join(str(item) for item in sorted(linktypes))
            raise ApiError(
                400,
                f"待导出记录包含多种链路层类型（{names}），"
                "无法生成单一 pcap 文件；请按链路层分别抓包或分别导出",
            )
        linktype = next(iter(linktypes)) if linktypes else fallback
        snaplen = max(64, int(self.config.snaplen))
        out = bytearray(struct.pack(
            "<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype,
        ))
        for rec in records:
            raw = rec.get("_raw") or b""
            ts = float(rec.get("ts") or 0.0)
            if ts < 0:
                ts = 0.0
            sec = int(ts)
            micro = int(round((ts - sec) * 1_000_000))
            if micro >= 1_000_000:
                sec += 1
                micro -= 1_000_000
            incl = len(raw)
            orig = int(rec.get("length") or incl)
            if orig < incl:
                orig = incl
            out += struct.pack("<IIII", sec, micro, incl, orig)
            out += raw
        return bytes(out)

    @staticmethod
    def _record_linktype(rec: dict[str, Any], fallback: int) -> int:
        value = rec.get("linktype")
        if value is None:
            return int(fallback)
        try:
            return int(value)
        except (TypeError, ValueError):
            return int(fallback)


# ---------------------------------------------------------------------------
# HTTP 处理
# ---------------------------------------------------------------------------

class ApiHandler(BaseHTTPRequestHandler):
    server_version = f"LocalTraffic/{VERSION}"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> TrafficApp:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        # 保持终端清爽；错误通过界面提示
        pass

    # -- 公共入口 -----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        try:
            if not self._check_host():
                self._send_json(403, {"error": "Host 校验失败：仅允许通过本机地址访问"})
                return
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            query = parse_qs(parsed.query, keep_blank_values=True)

            if path in ("/", "/index.html"):
                self._serve_index()
                return
            if path in ("/app.js", "/style.css"):
                self._serve_static(path.lstrip("/"))
                return
            if path.startswith("/api/"):
                if not self._check_token():
                    self._send_json(401, {"error": "鉴权失败：缺少或错误的 X-Auth-Token"})
                    return
                self._handle_api_get(path, query)
                return
            self._send_json(404, {"error": "未找到该资源"})
        except ApiError as exc:
            self._send_json(exc.status, {"error": exc.message})
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            self._send_json(500, {"error": "服务器内部错误"})

    def do_POST(self) -> None:  # noqa: N802
        self._body_consumed = False
        try:
            if not self._check_host():
                self._reject_post(403, "Host 校验失败：仅允许通过本机地址访问")
                return
            if not self._check_origin():
                self._reject_post(403, "请求来源校验失败")
                return
            if not self._check_token():
                self._reject_post(401, "鉴权失败：缺少或错误的 X-Auth-Token")
                return
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            query = parse_qs(parsed.query, keep_blank_values=True)
            if path == "/api/start":
                self._handle_start()
            elif path == "/api/import/pcap":
                self._handle_import_pcap(query)
            elif path == "/api/import/session":
                self._handle_import_session(query)
            elif path == "/api/stop":
                self._read_json(required=False)
                self._send_json(200, {"capture": self.app.stop_capture(), "ok": True})
            elif path == "/api/clear":
                self._read_json(required=False)
                cleared = self.app.clear()
                self._send_json(200, {"ok": True, "cleared": cleared})
            elif path == "/api/buffer":
                self._handle_buffer_size()
            elif path == "/api/guard/policy":
                self._handle_guard_policy()
            elif path == "/api/guard/enforce":
                self._handle_guard_enforce()
            elif path == "/api/visitors/lookup":
                self._handle_visitors_lookup()
            elif path == "/api/visitors/import-log":
                self._handle_visitors_import_log()
            elif path == "/api/attribution/config":
                self._handle_attribution_config()
            elif path == "/api/hosts/block":
                payload = self._read_json(required=True)
                self._send_json(200, self.app.hosts_block(payload))
            elif path == "/api/hosts/unblock":
                payload = self._read_json(required=True)
                self._send_json(200, self.app.hosts_unblock(payload))
            elif path == "/api/hosts/clear":
                payload = self._read_json(required=False)
                self._send_json(200, self.app.hosts_clear(payload))
            elif path == "/api/alerts/config":
                payload = self._read_json(required=True)
                self._send_json(200, self.app.update_alerts_config(payload))
            elif path == "/api/alerts/test":
                self._read_json(required=False)
                self._send_json(200, self.app.send_test_alert())
            elif path == "/api/elevate":
                self._handle_elevate()
            elif re.fullmatch(r"/api/visitors/[^/]+/block", path):
                self._handle_visitor_block(unquote(path.rsplit("/", 1)[-1]))
            elif path == "/api/quit":
                self._read_json(required=False)
                self._send_json(200, {"ok": True, "message": "应用正在退出"})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            elif path.startswith("/api/"):
                self._send_json(404, {"error": "未找到该接口"})
            else:
                self._send_json(404, {"error": "未找到该资源"})
        except ApiError as exc:
            # 提前拒绝（如 mode 非法）时请求体可能还没读取，先排空再响应，
            # 避免 Windows 在关闭连接时以 RST 丢弃错误响应
            self._drain_request_body()
            self._send_json(exc.status, {"error": exc.message})
        except CaptureError as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            self._send_json(500, {"error": "服务器内部错误"})

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json(403, {"error": "不允许跨域请求"})

    def do_HEAD(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "不支持的请求方法"})

    def do_PUT(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "不支持的请求方法"})

    def do_DELETE(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "不支持的请求方法"})

    # -- 安全 ---------------------------------------------------------------
    def _check_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip()
        if not host:
            return False
        if host.startswith("["):
            end = host.find("]")
            if end < 0:
                return False
            name = host[:end + 1]
            rest = host[end + 1:]
            port = rest[1:] if rest.startswith(":") else ""
        else:
            name, sep, port = host.rpartition(":")
            if not sep:
                name, port = host, ""
        name = name.lower()
        if self.app.allow_any_host:
            return (not port) or port == str(self.app.port)
        if name not in self.app.allowed_hosts:
            return False
        if port and port != str(self.app.port):
            return False
        return True

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host")
        return bool(host) and origin.rstrip("/") == f"http://{host}"

    def _check_token(self) -> bool:
        provided = self.headers.get("X-Auth-Token") or ""
        if not provided:
            return False
        return hmac.compare_digest(provided, self.app.token)

    def _reject_post(self, status: int, message: str) -> None:
        # 在关闭连接前排空有限的请求体，避免 Windows 以 RST 丢弃错误响应。
        self._drain_request_body()
        self._send_json(status, {"error": message})

    def _drain_request_body(self) -> None:
        if getattr(self, "_body_consumed", False):
            # 请求体已经被完整读取，重复读取会阻塞等待下一个请求
            return
        header = self.headers.get("Content-Length")
        if header is None:
            return
        try:
            length = int(header)
        except ValueError:
            self.close_connection = True
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            return
        try:
            previous_timeout = self.connection.gettimeout()
            self.connection.settimeout(2.0)
        except OSError:
            previous_timeout = None
        try:
            remaining = length
            while remaining:
                chunk = self.rfile.read(min(remaining, 8192))
                if not chunk:
                    self.close_connection = True
                    break
                remaining -= len(chunk)
        except (OSError, ConnectionError):
            # 客户端未按 Content-Length 发送完整请求体时不阻塞处理线程
            self.close_connection = True
        finally:
            try:
                self.connection.settimeout(previous_timeout)
            except OSError:
                pass

    # -- API ---------------------------------------------------------------
    def _handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        if path == "/api/status":
            self._send_json(200, self.app.status())
            return
        if path == "/api/interfaces":
            self._send_json(200, self.app.interfaces())
            return
        if path == "/api/interfaces/active":
            sample = self._query_float(query, "sample", 0.8, 0.3, 3.0)
            refresh = (query.get("refresh") or ["0"])[0].lower() in ("1", "true", "yes")
            try:
                active = self.app.active_interface(sample, refresh=refresh)
            except CaptureError as exc:
                raise ApiError(exc.status, str(exc)) from exc
            self._send_json(200, {"active": active})
            return
        if path == "/api/packets":
            self._handle_packets(query)
            return
        match = re.fullmatch(r"/api/packets/(\d+)", path)
        if match:
            detail = self.app.packet_detail(int(match.group(1)))
            if detail is None:
                raise ApiError(404, "数据包不存在或已被移出缓冲区")
            self._send_json(200, {"packet": detail})
            return
        if path == "/api/stats":
            self._send_json(200, self.app.store.stats())
            return
        if path == "/api/guard":
            self._send_json(200, self.app.guard_status())
            return
        if path == "/api/guard/violations":
            limit = self._query_int(query, "limit", 100, 1, 500)
            self._send_json(200, self.app.guard_violations(limit))
            return
        if path == "/api/guard/system-proxy":
            self._send_json(200, self.app.system_proxy())
            return
        if path == "/api/visitors":
            limit = self._query_int(query, "limit", 200, 1, 2000)
            source = (query.get("source") or [""])[0]
            risk = (query.get("risk") or [""])[0]
            sort = (query.get("sort") or ["recent"])[0]
            self._send_json(200, self.app.visitors_list(limit, source, risk, sort))
            return
        if path == "/api/visitors/lookup":
            self._send_json(200, self.app.attribution_config())
            return
        if path == "/api/visitors/clusters":
            limit = self._query_int(query, "limit", 50, 1, 200)
            self._send_json(200, self.app.visitor_clusters(limit))
            return
        if path == "/api/dns/history":
            ip = (query.get("ip") or [""])[0].strip()
            domain = (query.get("domain") or [""])[0].strip()
            self._send_json(200, self.app.dns_history_query(ip, domain))
            return
        if path == "/api/reassembly":
            self._send_json(200, self.app.reassembly_stats())
            return
        if path == "/api/hosts":
            self._send_json(200, self.app.hosts_status())
            return
        if path == "/api/alerts":
            limit = self._query_int(query, "limit", 100, 1, 500)
            self._send_json(200, self.app.alerts_status(limit))
            return
        if path == "/api/visitors/export":
            fmt = (query.get("format") or ["csv"])[0].lower()
            if fmt not in ("csv", "json"):
                raise ApiError(400, "format 仅支持 csv 或 json")
            body, filename = self.app.visitors_export(fmt)
            self._send_bytes(
                200, body, "text/csv; charset=utf-8" if fmt == "csv"
                else "application/json; charset=utf-8",
                attachment=filename,
            )
            return
        if path == "/api/attribution/config":
            self._send_json(200, self.app.attribution_config())
            return
        match = re.fullmatch(r"/api/visitors/([^/]+)", path)
        if match:
            detail = self.app.visitor_detail(unquote(match.group(1)))
            if detail is None:
                raise ApiError(404, "没有该访客的记录")
            self._send_json(200, {"visitor": detail})
            return
        if path == "/api/analysis/export":
            fmt = (query.get("format") or [""])[0]
            scope = (query.get("scope") or ["flows"])[0]
            search = (query.get("search") or [""])[0]
            category = (query.get("category") or [""])[0]
            body, content_type, filename = self.app.export_analysis(fmt, scope, search, category)
            self._send_bytes(200, body, content_type, attachment=filename)
            return
        if path == "/api/analysis":
            limit = self._query_int(query, "limit", 250, 1, 500)
            self._send_json(200, self.app.analysis(limit))
            return
        if path == "/api/trend":
            seconds = self._query_int(query, "seconds", 60, 10, 120)
            self._send_json(200, self.app.trend(seconds))
            return
        if path == "/api/session/export":
            limit = self._query_int(query, "limit", 20000, 1, MAX_SESSION_PACKETS)
            raw_flag = (query.get("raw") or ["1"])[0].lower() not in ("0", "false", "no")
            body, filename = self.app.export_session(limit, raw_flag)
            self._send_bytes(200, body, "application/json; charset=utf-8", attachment=filename)
            return
        if path == "/api/export":
            fmt = (query.get("format") or ["csv"])[0].lower()
            filter_text = (query.get("filter") or [""])[0]
            self._check_filter(filter_text)
            try:
                body, content_type, filename = self.app.export(fmt, filter_text)
            except FilterError as exc:
                raise ApiError(400, f"过滤条件无效：{exc}") from exc
            self._send_bytes(200, body, content_type, attachment=filename)
            return
        raise ApiError(404, "未找到该接口")

    def _handle_packets(self, query: dict[str, list[str]]) -> None:
        after_id = self._query_int(query, "after_id", 0, 0, 2**63 - 1)
        limit = self._query_int(query, "limit", 200, 1, MAX_LIMIT)
        latest = (query.get("latest") or ["0"])[0].lower() in ("1", "true", "yes")
        filter_text = (query.get("filter") or [""])[0]
        self._check_filter(filter_text)
        try:
            data = self.app.packets(after_id, limit, filter_text, latest=latest)
        except FilterError as exc:
            raise ApiError(400, f"过滤条件无效：{exc}") from exc
        self._send_json(200, data)

    def _handle_buffer_size(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        body = self._read_json(required=True)
        capacity = body.get("capacity")
        if isinstance(capacity, bool) or not isinstance(capacity, int):
            raise ApiError(400, "capacity 必须是整数")
        if not 100 <= capacity <= 200000:
            raise ApiError(400, "缓冲条数必须在 100 到 200000 之间")
        stats = self.app.set_buffer_size(capacity)
        self._send_json(200, {"ok": True, "stats": stats})

    def _handle_guard_policy(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        body = self._read_json(required=True)
        result = self.app.update_guard_policy(body)
        self._send_json(200, {"ok": True, **result})

    def _handle_guard_enforce(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        body = self._read_json(required=True)
        result = self.app.guard_enforce(body)
        self._send_json(200, result)

    def _handle_visitors_lookup(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        body = self._read_json(required=True)
        ips = body.get("ips")
        if not isinstance(ips, list) or not ips:
            raise ApiError(400, "ips 必须是非空数组")
        if len(ips) > 64:
            raise ApiError(400, "一次最多查询 64 个 IP")
        result = self.app.visitor_lookup([str(item) for item in ips])
        self._send_json(200, result)

    def _handle_visitors_import_log(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        body = self._read_json(required=True)
        path = str(body.get("path") or "").strip()
        if not path:
            raise ApiError(400, "缺少日志文件路径")
        fmt = str(body.get("format") or "auto").strip().lower()
        result = self.app.visitor_import_log(path, fmt)
        self._send_json(200, result)

    def _handle_attribution_config(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        body = self._read_json(required=True)
        result = self.app.update_attribution_config(body)
        self._send_json(200, result)

    def _handle_visitor_block(self, ip: str) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        self._read_json(required=True)
        result = self.app.visitor_block(ip)
        self._send_json(200, result)

    def _handle_elevate(self) -> None:
        """以管理员身份重启：弹 UAC 由用户确认，成功后让出端口。"""
        self._read_json(required=False)
        result = self.app.request_elevation()
        self._send_json(200, result)
        if result.get("ok"):
            # 提权实例要绑**同一个**端口，当前实例得先把端口让出来。
            # 延后一点再关，保证浏览器能收到这条响应。
            threading.Timer(0.6, self._shutdown_for_elevation).start()

    def _shutdown_for_elevation(self) -> None:
        """关闭当前实例，把监听端口交给提权实例。"""
        try:
            self.app.shutdown()
        except Exception:
            pass
        try:
            self.server.shutdown()
        except Exception:
            pass
        try:
            self.server.server_close()
        except Exception:
            pass

    def _handle_start(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in content_type:
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        body = self._read_json(required=True)

        interface = body.get("interface")
        if interface is not None and not isinstance(interface, str):
            raise ApiError(400, "interface 必须是字符串")
        interface = (interface or "").strip() or None
        if interface is not None and len(interface) > 256:
            raise ApiError(400, "interface 过长")

        # 多网卡同时抓包：interfaces 是网卡名数组，interface 仍兼容单选
        raw_interfaces = body.get("interfaces")
        interfaces: list[str] = []
        if raw_interfaces is not None:
            if not isinstance(raw_interfaces, list):
                raise ApiError(400, "interfaces 必须是字符串数组")
            for item in raw_interfaces:
                if not isinstance(item, str):
                    raise ApiError(400, "interfaces 必须是字符串数组")
                text = item.strip()
                if text and text not in interfaces:
                    interfaces.append(text)
            if len(interfaces) > 8:
                raise ApiError(400, "同时抓取的网卡不能超过 8 块")
            for text in interfaces:
                if len(text) > 256:
                    raise ApiError(400, "interface 过长")
        # 注意：不要把单个 interface 塞进 interfaces —— "auto" 是自动选择
        # 的哨兵值而不是网卡名，混进数组会被当成真实网卡去打开。

        bpf = body.get("bpf", "")
        if bpf is None:
            bpf = ""
        if not isinstance(bpf, str):
            raise ApiError(400, "bpf 必须是字符串")
        bpf = bpf.strip()
        if len(bpf) > MAX_FILTER_CHARS:
            raise ApiError(400, f"BPF 表达式过长（最多 {MAX_FILTER_CHARS} 字符）")

        promiscuous = body.get("promiscuous", True)
        if not isinstance(promiscuous, bool):
            raise ApiError(400, "promiscuous 必须是布尔值")

        snaplen = body.get("snaplen", 262144)
        if isinstance(snaplen, bool) or not isinstance(snaplen, int):
            raise ApiError(400, "snaplen 必须是整数")
        if not 64 <= snaplen <= 262144:
            raise ApiError(400, "snaplen 必须在 64 到 262144 之间")

        info = self.app.start_capture(interface, bpf, promiscuous, snaplen, interfaces)
        self._send_json(200, {"ok": True, "capture": info})

    def _handle_import_pcap(self, query: dict[str, list[str]]) -> None:
        mode = (query.get("mode") or ["append"])[0].strip().lower() or "append"
        if mode not in ("append", "replace"):
            raise ApiError(400, "mode 仅支持 append 或 replace")
        content_type = self._content_type()
        if content_type not in ("application/octet-stream", "application/vnd.tcpdump.pcap"):
            raise ApiError(
                400,
                "请求头 Content-Type 必须为 application/octet-stream 或 application/vnd.tcpdump.pcap",
            )
        data = self._read_body(MAX_PCAP_BYTES)
        if not data:
            raise ApiError(400, "PCAP 请求体为空")
        result = self.app.import_pcap(data, mode)
        self._send_json(200, result)

    def _handle_import_session(self, query: dict[str, list[str]]) -> None:
        mode = (query.get("mode") or ["append"])[0].strip().lower() or "append"
        if mode not in ("append", "replace"):
            raise ApiError(400, "mode 仅支持 append 或 replace")
        payload = self._read_json_body(MAX_SESSION_BYTES)
        result = self.app.import_session(payload, mode)
        self._send_json(200, result)

    def _content_type(self) -> str:
        return (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()

    def _read_body(self, max_bytes: int) -> bytes:
        header = self.headers.get("Content-Length")
        if header is None:
            raise ApiError(400, "缺少 Content-Length")
        try:
            length = int(header)
        except ValueError as exc:
            raise ApiError(400, "Content-Length 非法") from exc
        if length < 0:
            raise ApiError(400, "Content-Length 非法")
        if length > max_bytes:
            # 超大请求体不读取，直接关闭连接，避免 Windows 下 RST 吞掉 413 响应
            self.close_connection = True
            raise ApiError(413, f"请求体过大（最大 {max_bytes // (1024 * 1024)} MB）")
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                raise ApiError(400, "请求体不完整")
            chunks.append(chunk)
            remaining -= len(chunk)
        self._body_consumed = True
        return b"".join(chunks)

    def _read_json_body(self, max_bytes: int) -> dict[str, Any]:
        if self._content_type() != "application/json":
            raise ApiError(400, "请求头 Content-Type 必须为 application/json")
        payload = self._read_body(max_bytes)
        if not payload:
            raise ApiError(400, "请求体为空")
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, "请求体不是合法 JSON") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "请求体必须是 JSON 对象")
        return data

    def _check_filter(self, text: str) -> None:
        if len(text) > MAX_FILTER_CHARS:
            raise ApiError(400, f"过滤条件过长（最多 {MAX_FILTER_CHARS} 字符）")
        try:
            DisplayFilter.parse(text)
        except FilterError as exc:
            raise ApiError(400, f"过滤条件无效：{exc}") from exc

    def _query_int(
        self,
        query: dict[str, list[str]],
        name: str,
        default: int,
        minimum: int,
        maximum: int,
    ) -> int:
        raw = (query.get(name) or [None])[0]
        if raw is None or raw == "":
            return default
        try:
            value = int(raw)
        except ValueError as exc:
            raise ApiError(400, f"参数 {name} 必须是整数") from exc
        if not minimum <= value <= maximum:
            raise ApiError(400, f"参数 {name} 超出允许范围（{minimum}-{maximum}）")
        return value

    def _query_float(
        self,
        query: dict[str, list[str]],
        name: str,
        default: float,
        minimum: float,
        maximum: float,
    ) -> float:
        raw = (query.get(name) or [None])[0]
        if raw is None or raw == "":
            return default
        try:
            value = float(raw)
        except ValueError as exc:
            raise ApiError(400, f"参数 {name} 必须是数字") from exc
        if not minimum <= value <= maximum:
            raise ApiError(400, f"参数 {name} 超出允许范围（{minimum}-{maximum}）")
        return value

    def _read_json(self, required: bool) -> dict[str, Any]:
        header = self.headers.get("Content-Length")
        if header is None:
            self._body_consumed = True
            if required:
                raise ApiError(400, "缺少请求体")
            return {}
        try:
            length = int(header)
        except ValueError as exc:
            raise ApiError(400, "Content-Length 非法") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ApiError(413, "请求体过大（最大 64 KB）")
        payload = self.rfile.read(length) if length else b""
        self._body_consumed = True
        if not payload:
            if required:
                raise ApiError(400, "请求体为空")
            return {}
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, "请求体不是合法 JSON") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "请求体必须是 JSON 对象")
        return data

    # -- 静态资源 -----------------------------------------------------------
    def _serve_index(self) -> None:
        path = STATIC_DIR / "index.html"
        try:
            html = path.read_text(encoding="utf-8")
        except OSError:
            raise ApiError(500, "静态页面缺失，请检查安装完整性")
        html = html.replace("{{APP_TOKEN}}", self._html_escape(self.app.token))
        body = html.encode("utf-8")
        self._send_bytes(200, body, CONTENT_TYPES[".html"], extra={"Content-Security-Policy": CSP})

    def _serve_static(self, name: str) -> None:
        path = self._resolve_static(name)
        if path is None:
            raise ApiError(404, "未找到该资源")
        try:
            body = path.read_bytes()
        except OSError:
            raise ApiError(404, "未找到该资源")
        content_type = CONTENT_TYPES.get(path.suffix.lower(), "application/octet-stream")
        self._send_bytes(200, body, content_type)

    @staticmethod
    def _resolve_static(name: str) -> Path | None:
        if not name or "/" in name or "\\" in name or name.startswith("."):
            return None
        if name not in STATIC_FILES:
            return None
        candidate = (STATIC_DIR / name).resolve()
        try:
            candidate.relative_to(STATIC_DIR)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    @staticmethod
    def _html_escape(value: str) -> str:
        return (
            value.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;")
        )

    # -- 响应 ---------------------------------------------------------------
    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        attachment: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Connection", "close")
            if attachment:
                self.send_header("Content-Disposition", f'attachment; filename="{attachment}"')
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            self.close_connection = True


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def create_server(app: TrafficApp, bind_timeout: float = 0.0) -> ThreadingHTTPServer:
    """创建监听服务器。

    ``bind_timeout`` 大于 0 时，端口被占用会在超时时间内重试 —— 提权实例
    接手时，旧实例可能还没把端口退干净。
    """
    host = app.config.host or "127.0.0.1"
    server_class = _IPv6ThreadingHTTPServer if ":" in host else ThreadingHTTPServer
    deadline = time.monotonic() + max(0.0, float(bind_timeout))
    while True:
        try:
            server = server_class((host, app.config.port), ApiHandler)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.3)
    server.daemon_threads = True
    server.app = app  # type: ignore[attr-defined]
    app.port = int(server.server_address[1])
    return server
