"""连接流跟踪与自动分析摘要。

FlowStore 不会保留原始数据包，只聚合同一条连接（双向五元组）的统计和分类。
网站/应用归组在生成摘要时完成，因此可以按会话持续刷新，而不会重复计算大表。
"""

from __future__ import annotations

import datetime
import threading
import time
from typing import Any

from .behavior import analyze_behaviors
from .classifier import CATEGORY_LABELS, UNKNOWN_PROCESS, normalize_process

_ACTIVE_WINDOW = 60.0
_SERVICE_PRIORITY = {"none": 0, "endpoint": 1, "domain": 2, "service": 3}
# /api/analysis 约每 2 秒轮询一次；短 TTL 让相邻两次轮询复用同一次全量聚合。
SNAPSHOT_TTL_SECONDS = 1.8
_SNAPSHOT_CACHE_KEYS = 8


def _flow_key(record: dict[str, Any]) -> str:
    src_ip = str(record.get("src_ip") or "")
    dst_ip = str(record.get("dst_ip") or "")
    if not src_ip and not dst_ip:
        return ""
    transport = str(record.get("transport") or "IP").upper()
    src_port = int(record.get("src_port") or 0)
    dst_port = int(record.get("dst_port") or 0)
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if b < a:
        a, b = b, a
    return f"{transport}|{a[0]}:{a[1]}|{b[0]}:{b[1]}"


def _merge_http(
    target: dict[str, Any],
    path: str = "",
    method: str = "",
    status: int = 0,
    user_agent: str = "",
    host: str = "",
) -> None:
    """把一条 HTTP 消息的信息并进目标字典（连接流或挂起项共用）。"""
    if path:
        _add_limited(target["http_paths"], str(path)[:512])
    if method:
        _add_limited(target["http_methods"], str(method)[:32])
    if user_agent:
        _add_limited(target["http_user_agents"], str(user_agent)[:512])
    if host:
        _add_limited(target["http_hosts"], str(host)[:255])
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        code = 0
    if code:
        target["http_status"] = code
    target["http_messages"] += 1


def flow_key_for(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    transport: str = "TCP",
) -> str:
    """按四元组算出连接流键。

    与 ``_flow_key`` 同一套规则，但可以直接从重组器给出的方向元组算出，
    不必先造一条完整的记录。
    """
    a = (str(src_ip or ""), int(src_port or 0))
    b = (str(dst_ip or ""), int(dst_port or 0))
    if b < a:
        a, b = b, a
    return f"{str(transport or 'IP').upper()}|{a[0]}:{a[1]}|{b[0]}:{b[1]}"


def _service_priority(record: dict[str, Any]) -> str:
    if record.get("service_known"):
        return "service"
    if record.get("service_domain"):
        return "domain"
    if record.get("site_key", "").startswith("endpoint:"):
        return "endpoint"
    return "none"


def _time_text(ts: float) -> str:
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def _add_limited(target: set[str], value: str, limit: int = 8) -> None:
    if value and value not in target and len(target) < limit:
        target.add(value)


class FlowStore:
    """线程安全、数量有上限的双向连接聚合器。"""

    def __init__(self, max_flows: int = 20000) -> None:
        self.max_flows = max(100, int(max_flows))
        self._lock = threading.RLock()
        self._flows: dict[str, dict[str, Any]] = {}
        self._next_id = 1
        self.total_updated = 0
        self.evicted = 0
        self._snapshot_cache: dict[tuple[Any, ...], tuple[float, dict[str, Any]]] = {}
        # 重组早于连接流建立时，先把 HTTP 信息挂在这里，流建好后合并
        self._pending_http: dict[str, dict[str, Any]] = {}

    def update(self, record: dict[str, Any]) -> int:
        key = _flow_key(record)
        if not key:
            return 0
        now = float(record.get("ts") or time.time())
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                flow = self._new_flow(key, record, now)
                if len(self._flows) >= self.max_flows:
                    oldest = min(self._flows, key=lambda k: self._flows[k]["last_ts"])
                    self._flows.pop(oldest, None)
                    self.evicted += 1
                self._flows[key] = flow
            self._update_flow(flow, record, now)
            # 连接流建好后，把先前挂起的重组信息并进来
            pending = self._pending_http.pop(key, None)
            if pending is not None:
                for name in ("http_paths", "http_methods", "http_user_agents", "http_hosts"):
                    for value in pending[name]:
                        _add_limited(flow[name], value)
                if pending["http_status"]:
                    flow["http_status"] = pending["http_status"]
                flow["http_messages"] += pending["http_messages"]
            self.total_updated += 1
            return int(flow["id"])

    def enrich_record(self, record: dict[str, Any]) -> dict[str, Any]:
        """把所属连接已经识别出的服务/类别回填到当前数据包。"""
        key = _flow_key(record)
        if not key:
            return {}
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                return {}
            enriched = {
                "flow_id": flow["id"],
                "category": flow["category"],
                "category_label": flow["category_label"],
                "service_key": flow["service_key"],
                "service_label": flow["service_label"],
                "service_known": flow["service_known"],
                "site_key": flow["site_key"],
                "site_label": flow["site_label"],
                "activity": flow["activity"],
                "via_proxy": flow["via_proxy"],
                "is_local_proxy": flow["is_local_proxy"],
                "encrypted": flow["encrypted"],
            }
            server_domain = flow["server_domain"]
            if server_domain:
                server_ip = flow["server_ip"]
                server_port = flow["server_port"]
                source = flow["domain_source"] or "连接归组"
                if (
                    str(record.get("src_ip") or "") == server_ip
                    and record.get("src_port") == server_port
                ):
                    if not record.get("src_domain"):
                        enriched["src_domain"] = server_domain
                        enriched["src_domain_source"] = source
                elif (
                    str(record.get("dst_ip") or "") == server_ip
                    and record.get("dst_port") == server_port
                ):
                    if not record.get("dst_domain"):
                        enriched["dst_domain"] = server_domain
                        enriched["dst_domain_source"] = source
            return enriched

    def apply_http(
        self,
        key: str,
        path: str = "",
        method: str = "",
        status: int = 0,
        user_agent: str = "",
        host: str = "",
    ) -> bool:
        """把重组出的 HTTP 信息并入对应连接流。

        与逐包解析不同，这里拿到的是**完整**的请求行与响应头：
        路径不会因为跨包而截断，keep-alive 上的多个请求也能逐个分开。

        注意时序：重组器在解析包的过程中就会吐出消息，而连接流往往
        是在这条包入库时才建起来 —— 也就是说调用本方法时流可能还不存在。
        这时先把信息挂起，等流建好时再合并进去，否则重组出来的路径
        会白白丢掉（连接流比重组器慢半拍）。
        """
        if not key:
            return False
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                pending = self._pending_http.get(key)
                if pending is None:
                    pending = {
                        "http_paths": set(),
                        "http_methods": set(),
                        "http_user_agents": set(),
                        "http_hosts": set(),
                        "http_status": 0,
                        "http_messages": 0,
                    }
                    self._pending_http[key] = pending
                    if len(self._pending_http) > 1024:
                        self._pending_http.pop(next(iter(self._pending_http)))
                _merge_http(pending, path, method, status, user_agent, host)
                return False
            _merge_http(flow, path, method, status, user_agent, host)
            return True

    def _new_flow(self, key: str, record: dict[str, Any], now: float) -> dict[str, Any]:
        direction = str(record.get("direction") or "unknown")
        if direction == "inbound":
            client_ip = str(record.get("dst_ip") or "")
            client_port = record.get("dst_port")
            server_ip = str(record.get("src_ip") or "")
            server_port = record.get("src_port")
            client_domain = str(record.get("dst_domain") or "")
            server_domain = str(record.get("src_domain") or "")
        else:
            client_ip = str(record.get("src_ip") or "")
            client_port = record.get("src_port")
            server_ip = str(record.get("dst_ip") or "")
            server_port = record.get("dst_port")
            client_domain = str(record.get("src_domain") or "")
            server_domain = str(record.get("dst_domain") or "")
        flow = {
            "id": self._next_id,
            "key": key,
            "first_ts": now,
            "last_ts": now,
            "packets": 0,
            "bytes": 0,
            "direction": direction,
            "client_ip": client_ip,
            "client_port": client_port,
            "server_ip": server_ip,
            "server_port": server_port,
            "client_domain": client_domain,
            "server_domain": server_domain,
            "domain_source": "",
            "transport": str(record.get("transport") or "—"),
            "category": "unknown",
            "category_label": CATEGORY_LABELS["unknown"],
            "service_key": "",
            "service_label": "",
            "service_known": False,
            "site_key": "",
            "site_label": "",
            "service_priority": "none",
            "activity": "等待更多特征",
            "process": "",
            "process_key": "",
            "program_path": "",
            "pids": set(),
            "protocols": set(),
            "domains": set(),
            "apps": set(),
            "via_proxy": False,
            "is_local_proxy": False,
            "proxy_type": "",
            "proxy_target": "",
            "encrypted": False,
            "remote_ip": "",
            "last_summary": "",
            # 重组出的真实 HTTP 信息：逐包解析拿不到跨包的完整路径
            "http_paths": set(),
            "http_methods": set(),
            "http_user_agents": set(),
            "http_hosts": set(),
            "http_status": 0,
            "http_messages": 0,
        }
        self._next_id += 1
        return flow

    def _update_flow(self, flow: dict[str, Any], record: dict[str, Any], now: float) -> None:
        length = max(0, int(record.get("length") or 0))
        flow["packets"] += 1
        flow["bytes"] += length
        flow["last_ts"] = now
        flow["last_summary"] = str(record.get("summary") or "")
        flow["via_proxy"] = flow["via_proxy"] or bool(record.get("via_proxy"))
        flow["is_local_proxy"] = flow["is_local_proxy"] or bool(record.get("is_local_proxy"))
        flow["encrypted"] = flow["encrypted"] or bool(record.get("encrypted"))

        direction = flow.get("direction")
        if direction == "inbound":
            server_domain = record.get("src_domain")
            client_domain = record.get("dst_domain")
            domain_source = record.get("src_domain_source")
        else:
            server_domain = record.get("dst_domain")
            client_domain = record.get("src_domain")
            domain_source = record.get("dst_domain_source")
        if server_domain:
            flow["server_domain"] = str(server_domain)
            _add_limited(flow["domains"], str(server_domain))
            if domain_source:
                flow["domain_source"] = str(domain_source)
        if client_domain:
            flow["client_domain"] = str(client_domain)

        process = str(record.get("process") or "")
        process_key = normalize_process(process)
        if process:
            flow["process"] = process
            flow["process_key"] = process_key
            _add_limited(flow["apps"], process_key)
        # 可执行文件完整路径：防火墙 program= 作用域需要它来精确定位程序
        program_path = str(record.get("process_path") or "")
        if program_path:
            flow["program_path"] = program_path
        pid = record.get("pid")
        if pid:
            flow["pids"].add(int(pid))
        for value in (record.get("protocol"), record.get("app"), record.get("transport")):
            text = str(value or "")
            if text and text != "—":
                _add_limited(flow["protocols"], text)

        priority = _service_priority(record)
        current_priority = _SERVICE_PRIORITY.get(flow["service_priority"], 0)
        new_priority = _SERVICE_PRIORITY.get(priority, 0)
        if new_priority >= current_priority:
            for field in ("category", "category_label", "service_key", "service_label",
                          "site_key", "site_label", "activity"):
                value = record.get(field)
                if value not in (None, ""):
                    flow[field] = value
            flow["service_known"] = bool(record.get("service_known"))
            flow["service_priority"] = priority
            if record.get("service_domain"):
                _add_limited(flow["domains"], str(record["service_domain"]))
        elif flow["category"] in ("unknown", "other") and record.get("category") not in ("unknown", "other"):
            flow["category"] = record["category"]
            flow["category_label"] = record.get("category_label") or CATEGORY_LABELS["unknown"]
            if record.get("activity"):
                flow["activity"] = record["activity"]

        if record.get("proxy_type"):
            flow["proxy_type"] = str(record["proxy_type"])
        if record.get("proxy_target"):
            flow["proxy_target"] = str(record["proxy_target"])
        if record.get("remote_ip"):
            flow["remote_ip"] = str(record["remote_ip"])

    def clear(self) -> int:
        with self._lock:
            count = len(self._flows)
            self._flows.clear()
            self.total_updated = 0
            self.evicted = 0
            self._snapshot_cache.clear()
            return count

    def __len__(self) -> int:
        with self._lock:
            return len(self._flows)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "flows": len(self._flows),
                "flow_updates": self.total_updated,
                "flow_evictions": self.evicted,
                "flow_capacity": self.max_flows,
            }

    def snapshot(
        self,
        limit_flows: int = 250,
        *,
        app_limit: int | None = 20,
        site_limit: int | None = 30,
        fresh: bool = False,
    ) -> dict[str, Any]:
        """生成分析快照（短 TTL 缓存，默认复用 1.8 秒内的聚合结果）。

        app_limit/site_limit 为 None 时返回完整分组，供导出使用；默认值保持
        界面摘要的截断行为不变。fresh=True 时跳过缓存，供导出获取最新数据。
        """
        key = (int(limit_flows), app_limit, site_limit)
        if not fresh:
            with self._lock:
                cached = self._snapshot_cache.get(key)
            if cached is not None:
                cached_at, payload = cached
                if time.monotonic() - cached_at <= SNAPSHOT_TTL_SECONDS:
                    result = dict(payload)
                    result["generated_at"] = _time_text(time.time())
                    return result

        payload = self._build_snapshot(time.time(), int(limit_flows), app_limit, site_limit)
        with self._lock:
            if len(self._snapshot_cache) >= _SNAPSHOT_CACHE_KEYS:
                self._snapshot_cache.clear()
            self._snapshot_cache[key] = (time.monotonic(), payload)
        return dict(payload)

    def _build_snapshot(
        self,
        now: float,
        limit_flows: int,
        app_limit: int | None,
        site_limit: int | None,
    ) -> dict[str, Any]:
        with self._lock:
            flows = [dict(flow) for flow in self._flows.values()]
        active = [f for f in flows if now - f["last_ts"] <= _ACTIVE_WINDOW]
        total_packets = sum(f["packets"] for f in flows)
        total_bytes = sum(f["bytes"] for f in flows)

        categories: dict[str, dict[str, Any]] = {}
        app_groups: dict[str, dict[str, Any]] = {}
        site_groups: dict[str, dict[str, Any]] = {}

        for flow in flows:
            category = flow["category"]
            cat = categories.setdefault(category, {
                "key": category,
                "label": CATEGORY_LABELS.get(category, CATEGORY_LABELS["unknown"]),
                "packets": 0,
                "bytes": 0,
                "flows": 0,
            })
            cat["packets"] += flow["packets"]
            cat["bytes"] += flow["bytes"]
            cat["flows"] += 1

            app_name = flow["process"] or UNKNOWN_PROCESS
            app_key = flow["process_key"] or "__unknown__"
            app = app_groups.setdefault(app_key, {
                "key": app_key,
                "name": app_name,
                "packets": 0,
                "bytes": 0,
                "flows": 0,
                "categories": set(),
                "services": set(),
                "pids": set(),
                "last_ts": 0.0,
            })
            app["packets"] += flow["packets"]
            app["bytes"] += flow["bytes"]
            app["flows"] += 1
            app["categories"].add(flow["category_label"])
            if flow["site_label"]:
                _add_limited(app["services"], flow["site_label"])
            app["pids"].update(flow["pids"])
            app["last_ts"] = max(app["last_ts"], flow["last_ts"])

            if flow["site_key"] and category not in ("dns", "local", "network", "proxy"):
                site = site_groups.setdefault(flow["site_key"], {
                    "key": flow["site_key"],
                    "label": flow["site_label"] or flow["server_domain"] or flow["server_ip"],
                    "category": category,
                    "category_label": flow["category_label"],
                    "packets": 0,
                    "bytes": 0,
                    "flows": 0,
                    "apps": set(),
                    "domains": set(),
                    "protocols": set(),
                    "via_proxy_flows": 0,
                    "last_ts": 0.0,
                })
                if flow["bytes"] > site["bytes"]:
                    site["category"] = category
                    site["category_label"] = flow["category_label"]
                site["packets"] += flow["packets"]
                site["bytes"] += flow["bytes"]
                site["flows"] += 1
                if flow["via_proxy"]:
                    site["via_proxy_flows"] += 1
                if flow["process"]:
                    _add_limited(site["apps"], flow["process"])
                site["domains"].update(flow["domains"])
                site["protocols"].update(flow["protocols"])
                site["last_ts"] = max(site["last_ts"], flow["last_ts"])

        category_list = []
        for item in categories.values():
            item["percent"] = round((item["bytes"] / total_bytes * 100) if total_bytes else 0.0, 1)
            category_list.append(item)
        category_list.sort(key=lambda item: (item["bytes"], item["packets"]), reverse=True)

        app_list = []
        for app in app_groups.values():
            app["categories"] = sorted(app["categories"])
            app["services"] = sorted(app["services"])[:8]
            app["pids"] = sorted(app["pids"])
            app["last_time"] = _time_text(app["last_ts"])
            app_list.append(app)
        app_list.sort(key=lambda item: (item["bytes"], item["packets"]), reverse=True)

        site_list = []
        for site in site_groups.values():
            site["apps"] = sorted(site["apps"])[:8]
            site["domains"] = sorted(site["domains"])[:8]
            site["protocols"] = sorted(site["protocols"])[:8]
            site["last_time"] = _time_text(site["last_ts"])
            site_list.append(site)
        site_list.sort(key=lambda item: (item["bytes"], item["packets"]), reverse=True)

        flow_list = []
        for flow in sorted(flows, key=lambda item: item["last_ts"], reverse=True)[:limit_flows]:
            flow_list.append({
                "id": flow["id"],
                "client": {
                    "ip": flow["client_ip"],
                    "port": flow["client_port"],
                    "domain": flow["client_domain"],
                },
                "server": {
                    "ip": flow["server_ip"],
                    "port": flow["server_port"],
                    "domain": flow["server_domain"],
                },
                "category": flow["category"],
                "category_label": flow["category_label"],
                "service_key": flow["service_key"],
                "service_label": flow["service_label"],
                "site_key": flow["site_key"],
                "site_label": flow["site_label"],
                "process": flow["process"],
                "process_path": flow["program_path"],
                "pids": sorted(flow["pids"]),
                "protocols": sorted(flow["protocols"]),
                "packets": flow["packets"],
                "bytes": flow["bytes"],
                "first_time": _time_text(flow["first_ts"]),
                "last_time": _time_text(flow["last_ts"]),
                "duration": round(max(0.0, flow["last_ts"] - flow["first_ts"]), 1),
                "direction": flow["direction"],
                "activity": flow["activity"],
                "via_proxy": flow["via_proxy"],
                "is_local_proxy": flow["is_local_proxy"],
                "proxy_type": flow["proxy_type"],
                "proxy_target": flow["proxy_target"],
                "encrypted": flow["encrypted"],
                "remote_ip": flow["remote_ip"],
                "http": {
                    "messages": flow["http_messages"],
                    "paths": sorted(flow["http_paths"])[:12],
                    "methods": sorted(flow["http_methods"])[:8],
                    "user_agents": sorted(flow["http_user_agents"])[:4],
                    "hosts": sorted(flow["http_hosts"])[:4],
                    "status": flow["http_status"],
                },
                "active": now - flow["last_ts"] <= _ACTIVE_WINDOW,
            })

        proxy_flows = sum(1 for flow in flows if flow["via_proxy"])
        encrypted_flows = sum(1 for flow in flows if flow["encrypted"])
        unknown_flows = sum(1 for flow in flows if flow["category"] == "unknown")
        total_flows = len(flows)
        insights = self._build_insights(
            flows=flows,
            app_list=app_list,
            site_list=site_list,
            category_list=category_list,
            total_packets=total_packets,
            total_bytes=total_bytes,
            proxy_flows=proxy_flows,
            encrypted_flows=encrypted_flows,
            unknown_flows=unknown_flows,
        )

        return {
            "generated_at": _time_text(now),
            "summary": {
                "flows": total_flows,
                "active_flows": len(active),
                "packets": total_packets,
                "bytes": total_bytes,
                "apps": len(app_list),
                "sites": len(site_list),
                "categories": len(category_list),
                "proxy_flows": proxy_flows,
                "encrypted_flows": encrypted_flows,
                "unknown_flows": unknown_flows,
            },
            "categories": category_list,
            "apps": app_list if app_limit is None else app_list[:max(0, app_limit)],
            "sites": site_list if site_limit is None else site_list[:max(0, site_limit)],
            "flows": flow_list,
            "behaviors": analyze_behaviors(flows, now=now),
            "insights": insights,
            "notes": [
                "分类来自 DNS、TLS SNI、HTTP Host、代理目标、进程和端口特征，不包含解密内容。",
                "“网站/服务”按已识别的服务或可注册域名归组；同一应用仍可能访问多个服务。",
            ],
        }

    def _build_insights(
        self,
        *,
        flows: list[dict[str, Any]],
        app_list: list[dict[str, Any]],
        site_list: list[dict[str, Any]],
        category_list: list[dict[str, Any]],
        total_packets: int,
        total_bytes: int,
        proxy_flows: int,
        encrypted_flows: int,
        unknown_flows: int,
    ) -> list[str]:
        if not flows:
            return ["还没有可分析的 IP 连接。开始抓包后，这里会自动归类应用、网站和流量用途。"]

        insights = [
            f"已分析 {len(flows)} 条连接、{total_packets} 个数据包，"
            f"来自 {len(app_list)} 个应用，涉及 {len(site_list)} 个网站或服务。"
        ]
        if app_list:
            top_app = app_list[0]
            insights.append(
                f"流量最多的是 {top_app['name']}：{top_app['flows']} 条连接、"
                f"{self._format_bytes(top_app['bytes'])}，主要涉及："
                f"{'、'.join(top_app['services'][:3]) or '多个未命名目标'}。"
            )
        if site_list:
            top_site = site_list[0]
            apps = "、".join(top_site["apps"][:3]) or "未知应用"
            insights.append(
                f"访问最集中的目标是 {top_site['label']}（{top_site['category_label']}），"
                f"累计 {self._format_bytes(top_site['bytes'])}，主要应用为 {apps}。"
            )
        if category_list:
            mix = "、".join(
                f"{item['label']} {item['percent']}%"
                for item in category_list[:3]
                if item["percent"] > 0
            )
            if mix:
                insights.append(f"按流量大小，主要类别为 {mix}。")
        if proxy_flows:
            targets = []
            for site in site_list:
                if site.get("via_proxy_flows"):
                    targets.append(site["label"])
                if len(targets) >= 3:
                    break
            suffix = f"，已识别目标包括 {'、'.join(targets)}" if targets else ""
            insights.append(f"有 {proxy_flows} 条连接经过代理{suffix}。")
        if encrypted_flows:
            share = round(encrypted_flows / len(flows) * 100)
            insights.append(
                f"{share}% 的连接为加密流量；能看到的通常是域名、IP、端口和连接量，"
                "无法从载荷直接判断具体内容。"
            )
        if unknown_flows and unknown_flows / len(flows) >= 0.2:
            insights.append(
                f"仍有 {unknown_flows} 条连接无法归类。可补充 BPF 过滤、用本机代理抓回环流量，"
                "或等待 DNS/SNI 特征出现。"
            )
        return insights[:6]

    @staticmethod
    def _format_bytes(value: int) -> str:
        size = float(value or 0)
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024 or unit == "GB":
                return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
            size /= 1024
        return f"{size:.1f} GB"
