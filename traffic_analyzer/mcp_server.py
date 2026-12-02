"""MCP (Model Context Protocol) 服务端：把流量分析能力暴露给 Agent。

面向的 Agent 宿主
------------------
MCP 事实上的通用协议，下面这些都能直接接入：

- **MiniMax Code / WorkBuddy** —— ``mavis mcp create``（stdio）
- **Claude Code** —— ``claude mcp add`` 或项目里的 ``.mcp.json``
- **Codex CLI** —— ``~/.codex/config.toml`` 的 ``[mcp_servers.*]``
- 任何实现了 MCP stdio 传输的客户端

设计取舍
--------
1. **只用标准库**。MCP 的 stdio 传输就是"按行分隔的 JSON-RPC 2.0"，
   自己实现只要几百行，能让整个工具继续保持"装好 Python + Npcap 就能跑"。
2. **响应要紧凑**。Agent 的上下文有限，工具返回摘要而不是原始大表；
   需要完整数据时用导出工具，让它返回文件路径而不是把内容塞进上下文。
3. **有副作用的动作显式化**。抓包、阻断、回滚这类动作单独成工具，
   名字里带动词，描述里写清楚影响范围。

进程模型
--------
本服务端自己持有一套抓包会话（standalone），也可以通过 ``--attach``
接入已经在跑的 Web 界面进程，两种模式共享同一套工具定义。
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import signal
import sys
import threading
import time
import traceback
from typing import Any, Callable

from .capture import CaptureError
from .filters import FilterError
from .policy import MODES
from .server import AppConfig, TrafficApp

SERVER_NAME = "local-traffic-analyse"
SERVER_VERSION = "1.8.0"

#: 支持的 MCP 协议版本（客户端请求哪个就用哪个）
SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-06-18"

#: 工具返回的默认数据量上限
MAX_PACKET_ROWS = 300
MAX_VIOLATION_ROWS = 200


# ---------------------------------------------------------------------------
# JSON-RPC / MCP 协议层
# ---------------------------------------------------------------------------

class McpError(Exception):
    """协议层错误，会以 JSON-RPC error 返回给客户端。"""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class McpServer:
    """最小可用的 MCP stdio 服务端。"""

    def __init__(self, service: "TrafficService") -> None:
        self.service = service
        self.protocol_version = DEFAULT_PROTOCOL
        self._initialized = False
        self._tools: list[dict[str, Any]] = []
        self._handlers: dict[str, Callable[[dict[str, Any]], Any]] = {}
        self._stop = threading.Event()

    # -- 注册 ---------------------------------------------------------------
    def tool(
        self,
        name: str,
        description: str,
        schema: dict[str, Any],
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """注册一个工具。schema 为 JSON Schema 的 inputSchema 部分。"""
        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            self._tools.append({
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": schema.get("properties", {}),
                    "required": schema.get("required", []),
                    "additionalProperties": False,
                },
            })
            self._handlers[name] = func
            return func
        return decorator

    # -- 主循环 -------------------------------------------------------------
    def serve_stdio(self) -> int:
        stdin = sys.stdin
        for raw in stdin:
            # 去掉 BOM 与首尾空白：部分宿主会用带 BOM 的编码写 stdin
            line = raw.strip().lstrip("\ufeff").strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                self._write({
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                })
                continue
            self._dispatch(message)
        return 0

    def _write(self, payload: dict[str, Any]) -> None:
        """stdout 是协议通道，只写 JSON-RPC 报文；日志一律走 stderr。"""
        try:
            sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
            sys.stdout.flush()
        except (BrokenPipeError, ValueError):
            pass

    def _dispatch(self, message: dict[str, Any]) -> None:
        method = str(message.get("method") or "")
        msg_id = message.get("id")
        params = message.get("params") or {}

        try:
            if method == "initialize":
                result = self._handle_initialize(params)
            elif method in ("notifications/initialized", "initialized"):
                self._initialized = True
                return
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self._tools}
            elif method == "tools/call":
                result = self._handle_tools_call(params)
            elif method == "resources/list":
                result = {"resources": []}
            elif method == "resources/templates/list":
                result = {"resourceTemplates": []}
            elif method == "prompts/list":
                result = {"prompts": []}
            else:
                if msg_id is None:
                    return
                self._write({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not found: {method}",
                    },
                })
                return
        except McpError as exc:
            if msg_id is None:
                return
            self._write({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    **({"data": exc.data} if exc.data is not None else {}),
                },
            })
            return
        except Exception as exc:  # pragma: no cover - 兜底
            if msg_id is None:
                return
            self._write({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32603,
                    "message": f"{type(exc).__name__}: {exc}",
                    "data": traceback.format_exc(limit=3),
                },
            })
            return

        if msg_id is None:
            return
        self._write({"jsonrpc": "2.0", "id": msg_id, "result": result})

    def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = str(params.get("protocolVersion") or "")
        self.protocol_version = (
            requested if requested in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        )
        return {
            "protocolVersion": self.protocol_version,
            "capabilities": {
                "tools": {"listChanged": False},
            },
            "serverInfo": {
                "name": SERVER_NAME,
                "title": "本地流量分析",
                "version": SERVER_VERSION,
            },
            "instructions": (
                "本工具用于抓取并分析本机网络流量，并可强制截断未经过代理出口的连接。"
                "典型用法：先用 start_capture 开始抓包，再用 analyze_traffic 了解流量构成，"
                "用 query_packets 按过滤条件查具体数据包；"
                "若开启了防护，用 get_guard_violations 查看绕过代理的越界事件。"
            ),
        }

    def _handle_tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        handler = self._handlers.get(name)
        if handler is None:
            raise McpError(-32602, f"未知工具: {name}")
        try:
            payload = handler(**arguments)
        except TypeError as exc:
            raise McpError(-32602, f"参数不合法: {exc}") from exc
        except (CaptureError, FilterError) as exc:
            raise McpError(-32000, str(exc)) from exc
        except Exception as exc:
            raise McpError(-32000, f"{type(exc).__name__}: {exc}") from exc

        if isinstance(payload, dict) and payload.get("__error__"):
            return {
                "content": [{
                    "type": "text",
                    "text": json.dumps(payload, ensure_ascii=False, indent=2),
                }],
                "isError": True,
            }
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, indent=2, default=str),
            }],
            "isError": False,
        }


# ---------------------------------------------------------------------------
# 业务服务层
# ---------------------------------------------------------------------------

class TrafficService:
    """工具实现所依赖的能力集合。

    两种实现：本地直持（standalone）与远程接入已有 Web 进程（attach）。
    """

    def __init__(self) -> None:
        self._app: TrafficApp | None = None
        self._remote_url = ""
        self._remote_token = ""

    # -- 构造 ---------------------------------------------------------------
    @classmethod
    def standalone(cls, buffer_size: int = 20000) -> "TrafficService":
        service = cls()
        service._app = TrafficApp(AppConfig(
            host="127.0.0.1", port=0, buffer_size=buffer_size,
        ))
        return service

    @classmethod
    def attach(cls, url: str, token: str) -> "TrafficService":
        service = cls()
        service._remote_url = url.rstrip("/")
        service._remote_token = token
        return service

    @property
    def is_remote(self) -> bool:
        return bool(self._remote_url)

    def shutdown(self) -> None:
        if self._app is not None:
            try:
                self._app.shutdown()
            except Exception:
                pass

    # -- 远程代理 -----------------------------------------------------------
    def _remote(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        import urllib.error
        import urllib.request

        url = f"{self._remote_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("X-Auth-Token", self._remote_token)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=30) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise McpError(-32000, f"远端返回 HTTP {exc.code}: {detail}") from exc
        except Exception as exc:
            raise McpError(-32000, f"无法连接远端服务 {url}: {exc}") from exc
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return body

    # -- 能力 ---------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", "/api/status")
        assert self._app is not None
        return self._app.status()

    def interfaces(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", "/api/interfaces")
        assert self._app is not None
        return self._app.interfaces()

    def active_interface(self, sample: float = 0.8) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", f"/api/interfaces/active?sample={sample}")
        assert self._app is not None
        return self._app.active_interface(sample)

    def start_capture(
        self,
        interface: str | None,
        bpf: str,
        promiscuous: bool,
        snaplen: int,
        interfaces: list[str] | None = None,
    ) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/start", {
                "interface": interface,
                "bpf": bpf,
                "promiscuous": promiscuous,
                "snaplen": snaplen,
                "interfaces": list(interfaces or []),
            })
        assert self._app is not None
        return self._app.start_capture(
            interface, bpf, promiscuous, snaplen, list(interfaces or [])
        )

    def stop_capture(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/stop", {})
        assert self._app is not None
        return self._app.stop_capture()

    def packets(
        self,
        filter_text: str,
        limit: int,
        latest: bool,
    ) -> dict[str, Any]:
        if self.is_remote:
            from urllib.parse import quote
            query = f"filter={quote(filter_text)}&limit={limit}"
            if latest:
                query += "&latest=1"
            return self._remote("GET", f"/api/packets?{query}")
        assert self._app is not None
        return self._app.packets(0, limit, filter_text, latest=latest)

    def packet_detail(self, packet_id: int) -> dict[str, Any] | None:
        if self.is_remote:
            data = self._remote("GET", f"/api/packets/{packet_id}")
            return data.get("packet")
        assert self._app is not None
        return self._app.packet_detail(packet_id)

    def analysis(self, limit: int = 250) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", f"/api/analysis?limit={limit}")
        assert self._app is not None
        return self._app.analysis(limit)

    def guard_status(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", "/api/guard")
        assert self._app is not None
        return self._app.guard_status()

    def guard_violations(self, limit: int = 100) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", f"/api/guard/violations?limit={limit}")
        assert self._app is not None
        return self._app.guard_violations(limit)

    def update_guard_policy(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/guard/policy", payload)
        assert self._app is not None
        return self._app.update_guard_policy(payload)

    def guard_enforce(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/guard/enforce", payload)
        assert self._app is not None
        return self._app.guard_enforce(payload)

    def system_proxy(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", "/api/guard/system-proxy")
        assert self._app is not None
        return self._app.system_proxy()

    # -- 访客溯源 -----------------------------------------------------------
    def visitors(
        self,
        limit: int = 200,
        source: str = "",
        risk: str = "",
        sort: str = "recent",
    ) -> dict[str, Any]:
        if self.is_remote:
            from urllib.parse import quote
            query = f"limit={limit}&source={quote(source)}&risk={quote(risk)}&sort={quote(sort)}"
            return self._remote("GET", f"/api/visitors?{query}")
        assert self._app is not None
        return self._app.visitors_list(limit, source, risk, sort)

    def visitor_detail(self, ip: str) -> dict[str, Any] | None:
        if self.is_remote:
            from urllib.parse import quote
            data = self._remote("GET", f"/api/visitors/{quote(ip)}")
            return data.get("visitor")
        assert self._app is not None
        return self._app.visitor_detail(ip)

    def visitor_lookup(self, ips: list[str]) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/visitors/lookup", {"ips": ips})
        assert self._app is not None
        return self._app.visitor_lookup(ips)

    def visitor_import_log(self, path: str, fmt: str = "auto") -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/visitors/import-log",
                                {"path": path, "format": fmt})
        assert self._app is not None
        return self._app.visitor_import_log(path, fmt)

    def visitor_block(self, ip: str) -> dict[str, Any]:
        if self.is_remote:
            from urllib.parse import quote
            return self._remote("POST", f"/api/visitors/{quote(ip)}/block", {})
        assert self._app is not None
        return self._app.visitor_block(ip)

    def attribution_config(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", "/api/attribution/config")
        assert self._app is not None
        return self._app.attribution_config()

    # -- 流重组 / 跨访客关联 -------------------------------------------------
    def reassembly_stats(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", "/api/reassembly")
        assert self._app is not None
        return self._app.reassembly_stats()

    def visitor_clusters(self, limit: int = 50) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", f"/api/visitors/clusters?limit={int(limit)}")
        assert self._app is not None
        return self._app.visitor_clusters(limit)

    # -- 域名级阻断 ---------------------------------------------------------
    def hosts_status(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", "/api/hosts")
        assert self._app is not None
        return self._app.hosts_status()

    def hosts_block(
        self,
        domains: list[str],
        address: str = "0.0.0.0",
        note: str = "",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        payload = {
            "domains": list(domains or []),
            "address": address or "0.0.0.0",
            "note": note or "",
            "dry_run": bool(dry_run),
        }
        if self.is_remote:
            return self._remote("POST", "/api/hosts/block", payload)
        assert self._app is not None
        return self._app.hosts_block(payload)

    def hosts_unblock(self, domains: list[str], dry_run: bool = False) -> dict[str, Any]:
        payload = {"domains": list(domains or []), "dry_run": bool(dry_run)}
        if self.is_remote:
            return self._remote("POST", "/api/hosts/unblock", payload)
        assert self._app is not None
        return self._app.hosts_unblock(payload)

    def hosts_clear(self, dry_run: bool = False) -> dict[str, Any]:
        payload = {"dry_run": bool(dry_run)}
        if self.is_remote:
            return self._remote("POST", "/api/hosts/clear", payload)
        assert self._app is not None
        return self._app.hosts_clear(payload)

    # -- 告警推送 -----------------------------------------------------------
    def alerts_status(self, limit: int = 100) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("GET", f"/api/alerts?limit={int(limit)}")
        assert self._app is not None
        return self._app.alerts_status(limit)

    def update_alerts_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/alerts/config", payload)
        assert self._app is not None
        return self._app.update_alerts_config(payload)

    def send_test_alert(self) -> dict[str, Any]:
        if self.is_remote:
            return self._remote("POST", "/api/alerts/test", {})
        assert self._app is not None
        return self._app.send_test_alert()

    def export(self, fmt: str, filter_text: str) -> tuple[bytes, str]:
        if self.is_remote:
            from urllib.parse import quote
            url = f"{self._remote_url}/api/export?format={fmt}&filter={quote(filter_text)}"
            import urllib.request
            request = urllib.request.Request(url)
            request.add_header("X-Auth-Token", self._remote_token)
            try:
                with urllib.request.urlopen(request, timeout=60) as resp:
                    return resp.read(), f"traffic-{fmt}.{fmt}"
            except Exception as exc:
                raise McpError(-32000, f"远端导出失败: {exc}") from exc
        assert self._app is not None
        body, _content_type, filename = self._app.export(fmt, filter_text)
        return body, filename


# ---------------------------------------------------------------------------
# 工具注册
# ---------------------------------------------------------------------------

def register_tools(server: McpServer) -> None:
    service = server.service

    # -- 抓包控制 -----------------------------------------------------------
    @server.tool(
        "list_interfaces",
        "列出本机可抓包的网卡，并给出类型判断与抓包建议。"
        "回环适合看本机应用与本地代理之间的连接；无线/有线适合看直连公网的出口流量。",
        {"properties": {}},
    )
    def list_interfaces() -> dict[str, Any]:
        data = service.interfaces()
        items = []
        for item in data.get("interfaces") or []:
            items.append({
                "name": item.get("name"),
                "description": item.get("description"),
                "kind": item.get("kind"),
                "kind_label": item.get("kind_label"),
                "addresses": item.get("addresses"),
                "is_default": item.get("is_default"),
                "capture_scope": item.get("capture_scope"),
            })
        return {
            "backend": data.get("backend"),
            "default_interface": data.get("default"),
            "interfaces": items,
            "error": data.get("error") or "",
        }

    @server.tool(
        "detect_active_interface",
        "采样各网卡流量，自动选出当前最活跃的一块（通常就是正在上网的那块）。",
        {"properties": {"sample_seconds": {"type": "number", "description": "采样秒数，默认 0.8"}}},
    )
    def detect_active_interface(sample_seconds: float = 0.8) -> dict[str, Any]:
        data = service.active_interface(float(sample_seconds or 0.8))
        active = data.get("active") or {}
        return {
            "interface": active.get("name"),
            "kind": active.get("kind"),
            "kind_label": active.get("kind_label"),
            "addresses": active.get("addresses"),
            "reason": active.get("reason"),
            "rate_kbps": active.get("rate"),
            "ranking": [
                {"name": row.get("name"), "kind": row.get("kind"),
                 "bytes": row.get("bytes"), "excluded": row.get("excluded"),
                 "note": row.get("note")}
                for row in (active.get("ranking") or [])[:8]
            ],
        }

    @server.tool(
        "start_capture",
        "开始抓包。interface 传空字符串或 auto 表示自动选择最活跃的网卡。"
        "interfaces 传数组时可以同时抓多块网卡。"
        "抓包需要管理员权限；未指定 interface 时会自动挑选。",
        {
            "properties": {
                "interface": {"type": "string", "description": "网卡名称，留空或 auto 表示自动选择"},
                "interfaces": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "要同时抓取的网卡名数组（最多 8 块）；填了就忽略 interface",
                },
                "bpf": {"type": "string", "description": "BPF 过滤表达式，如 'tcp port 443'"},
                "promiscuous": {"type": "boolean", "description": "混杂模式，默认 true"},
                "snaplen": {"type": "integer", "description": "抓包长度，默认 262144"},
            },
        },
    )
    def start_capture(
        interface: str = "",
        bpf: str = "",
        promiscuous: bool = True,
        snaplen: int = 262144,
        interfaces: list[str] | None = None,
    ) -> dict[str, Any]:
        info = service.start_capture(
            (interface or "").strip() or None,
            (bpf or "").strip(),
            bool(promiscuous),
            int(snaplen),
            list(interfaces or []),
        )
        return {
            "running": bool(info.get("running")),
            "interface": info.get("interface"),
            "interface_description": info.get("interface_description"),
            "interfaces": info.get("interfaces") or [],
            "interface_count": info.get("interface_count", 1),
            "selected_by": info.get("selected_by"),
            "bpf": info.get("bpf"),
            "snaplen": info.get("snaplen"),
            "auto_reason": (info.get("auto") or {}).get("reason", ""),
        }

    @server.tool(
        "stop_capture",
        "停止抓包。停止后已捕获的数据仍然保留在缓冲区里，可以继续查询和分析。",
        {"properties": {}},
    )
    def stop_capture() -> dict[str, Any]:
        info = service.stop_capture()
        return {"running": bool(info.get("running")), "stopped": True}

    @server.tool(
        "capture_status",
        "查看抓包状态与统计：是否在抓、当前网卡、已捕获包数、速率、缓冲占用、连接数。",
        {"properties": {}},
    )
    def capture_status() -> dict[str, Any]:
        data = service.status()
        capture = data.get("capture") or {}
        stats = data.get("stats") or {}
        guard = data.get("guard") or {}
        elevation = data.get("elevation") or {}
        return {
            "running": bool(capture.get("running")),
            "interface": capture.get("interface"),
            "interface_description": capture.get("interface_description"),
            "interfaces": capture.get("interfaces") or [],
            "error": capture.get("error") or "",
            "total_captured": stats.get("total_captured"),
            "stored": stats.get("stored"),
            "capacity": stats.get("capacity"),
            "packets_per_second": stats.get("packets_per_second"),
            "bytes_per_second": stats.get("bytes_per_second"),
            "flows": stats.get("flows"),
            "parse_errors": stats.get("total_parse_errors"),
            "protocol_counts": stats.get("protocol_counts"),
            # 权限状态：抓包与截断类工具在非管理员下会失败，
            # 提前告诉 Agent，免得它反复尝试。
            "is_admin": bool(elevation.get("is_admin")),
            "admin_only_features": elevation.get("admin_only_features") or [],
            "guard": {
                "mode": (guard.get("policy") or {}).get("mode"),
                "dry_run": (guard.get("policy") or {}).get("dry_run"),
                "violations": (guard.get("stats") or {}).get("total"),
            },
        }

    # -- 数据查询 -----------------------------------------------------------
    @server.tool(
        "query_packets",
        "按显示过滤条件查询数据包。过滤语法如 'domain:github.com port:443'，"
        "多个条件为 AND；也支持自由文本。返回精简后的关键字段。",
        {
            "properties": {
                "filter": {"type": "string", "description": "显示过滤表达式，可为空"},
                "limit": {"type": "integer", "description": "返回条数，默认 100，上限 300"},
                "latest": {"type": "boolean", "description": "true 取最新若干条，默认 true"},
            },
        },
    )
    def query_packets(
        filter: str = "",
        limit: int = 100,
        latest: bool = True,
    ) -> dict[str, Any]:
        count = max(1, min(int(limit or 100), MAX_PACKET_ROWS))
        data = service.packets((filter or "").strip(), count, bool(latest))
        rows = []
        for item in data.get("packets") or []:
            rows.append({
                "id": item.get("id"),
                "time": item.get("time"),
                "src": item.get("src"),
                "dst": item.get("dst"),
                "src_domain": item.get("src_domain"),
                "dst_domain": item.get("dst_domain"),
                "src_port": item.get("src_port"),
                "dst_port": item.get("dst_port"),
                "transport": item.get("transport"),
                "app": item.get("app"),
                "direction": item.get("direction"),
                "category": item.get("category_label"),
                "service": item.get("service_label"),
                "site": item.get("site_label"),
                "process": item.get("process"),
                "via_proxy": item.get("via_proxy"),
                "length": item.get("length"),
                "activity": item.get("activity"),
                "summary": item.get("summary"),
            })
        return {
            "count": len(rows),
            "store_size": data.get("store_size"),
            "packets": rows,
        }

    @server.tool(
        "get_packet_detail",
        "查看单个数据包的完整字段与十六进制原始字节（用于确认协议内容）。",
        {"properties": {"packet_id": {"type": "integer", "description": "数据包 id"}}},
    )
    def get_packet_detail(packet_id: int) -> dict[str, Any]:
        detail = service.packet_detail(int(packet_id))
        if detail is None:
            return {"__error__": True, "message": f"数据包 {packet_id} 不存在或已被移出缓冲区"}
        return {
            "id": detail.get("id"),
            "time": detail.get("time"),
            "src": detail.get("src"),
            "dst": detail.get("dst"),
            "src_domain": detail.get("src_domain"),
            "dst_domain": detail.get("dst_domain"),
            "src_port": detail.get("src_port"),
            "dst_port": detail.get("dst_port"),
            "transport": detail.get("transport"),
            "protocol": detail.get("protocol"),
            "direction": detail.get("direction"),
            "process": detail.get("process"),
            "process_path": detail.get("process_path"),
            "pid": detail.get("pid"),
            "proxy_type": detail.get("proxy_type"),
            "proxy_target": detail.get("proxy_target"),
            "proxy_confidence": detail.get("proxy_confidence"),
            "via_proxy": detail.get("via_proxy"),
            "category": detail.get("category_label"),
            "service": detail.get("service_label"),
            "activity": detail.get("activity"),
            "summary": detail.get("summary"),
            "length": detail.get("length"),
            "details": detail.get("details"),
            "text_preview": (detail.get("text_preview") or "")[:600],
            "hex": (detail.get("hex") or "")[:2000],
        }

    @server.tool(
        "analyze_traffic",
        "自动分析当前流量：按应用、网站/服务、流量用途归类，并给出中文洞察与行为识别结果。",
        {
            "properties": {
                "limit": {"type": "integer", "description": "参与分析的连接数上限，默认 250"},
            },
        },
    )
    def analyze_traffic(limit: int = 250) -> dict[str, Any]:
        data = service.analysis(max(1, min(int(limit or 250), 500)))
        summary = data.get("summary") or {}
        return {
            "generated_at": data.get("generated_at"),
            "summary": summary,
            "insights": (data.get("insights") or [])[:8],
            "categories": [
                {"label": item.get("label"), "percent": item.get("percent"),
                 "bytes": item.get("bytes"), "flows": item.get("flows")}
                for item in (data.get("categories") or [])[:12]
            ],
            "apps": [
                {"name": item.get("name"), "bytes": item.get("bytes"),
                 "flows": item.get("flows"), "services": item.get("services"),
                 "last_time": item.get("last_time")}
                for item in (data.get("apps") or [])[:15]
            ],
            "sites": [
                {"label": item.get("label"), "category": item.get("category_label"),
                 "bytes": item.get("bytes"), "flows": item.get("flows"),
                 "domains": item.get("domains"), "apps": item.get("apps"),
                 "via_proxy_flows": item.get("via_proxy_flows")}
                for item in (data.get("sites") or [])[:20]
            ],
            "behaviors": [
                {"label": item.get("label"), "status": item.get("status"),
                 "confidence": item.get("confidence"), "flows": item.get("flows"),
                 "bytes": item.get("bytes"), "processes": item.get("processes"),
                 "domains": item.get("domains"),
                 "description": item.get("description")}
                for item in (data.get("behaviors") or [])
                if item.get("status") != "idle"
            ],
            "flows": [
                {"id": item.get("id"), "process": item.get("process"),
                 "service": item.get("service_label"), "site": item.get("site_label"),
                 "category": item.get("category_label"),
                 "server": item.get("server"), "bytes": item.get("bytes"),
                 "packets": item.get("packets"), "via_proxy": item.get("via_proxy"),
                 "proxy_type": item.get("proxy_type"), "encrypted": item.get("encrypted"),
                 "last_time": item.get("last_time"), "activity": item.get("activity"),
                 "http": item.get("http") or {}}
                for item in (data.get("flows") or [])[:40]
            ],
        }

    # -- 防护 ---------------------------------------------------------------
    @server.tool(
        "get_guard_status",
        "查看代理合规防护的当前状态：策略、代理出口配置、截断能力可用性、越界统计。",
        {"properties": {}},
    )
    def get_guard_status() -> dict[str, Any]:
        data = service.guard_status()
        policy = data.get("policy") or {}
        return {
            "summary": data.get("summary"),
            "policy": {
                "enabled": policy.get("enabled"),
                "mode": policy.get("mode"),
                "dry_run": policy.get("dry_run"),
                "proxy_egress": policy.get("proxy_egress"),
                "trusted_processes": policy.get("trusted_processes"),
                "rules": policy.get("rules"),
            },
            "stats": data.get("stats"),
            "enforcers": data.get("enforcers"),
            "applied_targets": data.get("applied_targets"),
            "queue": data.get("queue"),
            "last_error": data.get("last_error") or "",
        }

    @server.tool(
        "set_guard_policy",
        "修改防护策略。mode=off 关闭检测、alert 仅告警、enforce 强制截断；"
        "dry_run=true 时只记录不改动系统。proxy_egress 填写代理出口，"
        "例如 [{'host':'127.0.0.1','port':7890}]；留空表示不改动。"
        "rules 传入完整规则数组时整体替换，否则保持原样。",
        {
            "properties": {
                "enabled": {"type": "boolean", "description": "是否启用检测"},
                "mode": {"type": "string", "enum": list(MODES), "description": "off/alert/enforce"},
                "dry_run": {"type": "boolean", "description": "演练模式，只记录不改动系统"},
                "proxy_egress": {
                    "type": "array",
                    "description": "代理出口列表，元素形如 {\"host\":\"127.0.0.1\",\"port\":7890}",
                    "items": {
                        "type": "object",
                        "properties": {
                            "host": {"type": "string"},
                            "port": {"type": "integer"},
                            "label": {"type": "string"},
                        },
                    },
                },
                "rules": {
                    "type": "array",
                    "description": "完整规则数组（传入则整体替换）",
                    "items": {"type": "object"},
                },
            },
        },
    )
    def set_guard_policy(
        enabled: bool | None = None,
        mode: str | None = None,
        dry_run: bool | None = None,
        proxy_egress: list[dict[str, Any]] | None = None,
        rules: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if enabled is not None:
            payload["enabled"] = bool(enabled)
        if mode is not None:
            payload["mode"] = str(mode)
        if dry_run is not None:
            payload["dry_run"] = bool(dry_run)
        if proxy_egress is not None:
            payload["proxy_egress"] = proxy_egress
        if rules is not None:
            payload["rules"] = rules
        if not payload:
            return {"__error__": True, "message": "没有提供任何要修改的字段"}
        data = service.update_guard_policy(payload)
        return {
            "ok": True,
            "summary": data.get("summary"),
            "policy": data.get("policy"),
        }

    @server.tool(
        "get_guard_violations",
        "查询绕过代理出口的越界事件（已判定为直连公网、且不在代理出口上的流量）。"
        "含目标、进程、作用域以及是否已实际截断。",
        {
            "properties": {
                "limit": {"type": "integer", "description": "返回条数，默认 100，上限 200"},
            },
        },
    )
    def get_guard_violations(limit: int = 100) -> dict[str, Any]:
        data = service.guard_violations(max(1, min(int(limit or 100), MAX_VIOLATION_ROWS)))
        return {
            "stats": data.get("stats"),
            "violations": data.get("violations"),
        }

    @server.tool(
        "read_system_proxy",
        "读取 Windows 系统代理设置（WinINET 注册表 + WinHTTP），"
        "用于快速确定代理出口地址。只读不修改。",
        {"properties": {}},
    )
    def read_system_proxy() -> dict[str, Any]:
        return service.system_proxy()

    @server.tool(
        "block_target",
        "手动按目标地址（可指定作用程序）添加出站阻断规则。"
        "需要管理员权限。程序参数为空时按地址阻断，对本机所有进程生效。",
        {
            "properties": {
                "ip": {"type": "string", "description": "要阻断的目标 IP"},
                "program": {"type": "string", "description": "作用程序的可执行文件完整路径"},
                "port": {"type": "integer", "description": "目标端口（仅用于展示）"},
            },
        },
    )
    def block_target(
        ip: str,
        program: str = "",
        port: int | None = None,
    ) -> dict[str, Any]:
        result = service.guard_enforce({
            "action": "block",
            "ip": ip,
            "program": program or "",
            "port": port,
        })
        return {
            "ok": bool(result.get("ok")),
            "detail": result.get("detail") or "",
            "applied_targets": result.get("applied_targets"),
        }

    @server.tool(
        "rollback_blocks",
        "回滚本工具添加的全部出站阻断规则（防火墙规则与进程终止记录）。"
        "程序退出时也会自动回滚。",
        {"properties": {}},
    )
    def rollback_blocks() -> dict[str, Any]:
        result = service.guard_enforce({"action": "rollback"})
        return {
            "ok": bool(result.get("ok")),
            "detail": result.get("detail") or "",
            "applied_targets": result.get("applied_targets"),
        }

    # -- 访客溯源 -----------------------------------------------------------
    @server.tool(
        "get_attribution_status",
        "查看归属查询的配置与配额：是否配置了 ipapi.is key、自动反查是否开启、"
        "今日剩余额度、缓存数量。没有 key 时只能拿到归属与地理，缺少机房 / VPN 判定。",
        {"properties": {}},
    )
    def get_attribution_status() -> dict[str, Any]:
        return service.attribution_config()

    @server.tool(
        "list_visitors",
        "列出访问本机的访客来源 IP，含本地画像（TLS 指纹、触达端口、访问路径）"
        "与已缓存的归属信息（国家 / ASN / 是否机房或 VPN）。",
        {
            "properties": {
                "limit": {"type": "integer", "description": "返回条数，默认 200"},
                "source": {"type": "string", "description": "来源筛选：capture 抓包 / log 访问日志"},
                "risk": {"type": "string", "description": "风险筛选：high / medium / low"},
                "sort": {"type": "string", "description": "排序：recent / risk / connections / bytes"},
            },
        },
    )
    def list_visitors(
        limit: int = 200,
        source: str = "",
        risk: str = "",
        sort: str = "recent",
    ) -> dict[str, Any]:
        data = service.visitors(max(1, min(int(limit or 200), 2000)), source, risk, sort)
        rows = []
        for item in data.get("visitors") or []:
            attribution = item.get("attribution") or {}
            rows.append({
                "ip": item.get("ip"),
                "location": " · ".join(
                    x for x in (attribution.get("country"), attribution.get("city")) if x
                ),
                "asn": attribution.get("asn"),
                "org": attribution.get("org"),
                "is_datacenter": attribution.get("is_datacenter"),
                "is_vpn": attribution.get("is_vpn"),
                "is_tor": attribution.get("is_tor"),
                "is_abuser": attribution.get("is_abuser"),
                "risk": item.get("risk"),
                "risk_reasons": item.get("risk_reasons"),
                "connections": item.get("connections"),
                "bytes": item.get("bytes"),
                "port_count": item.get("port_count"),
                "service_count": item.get("service_count"),
                "path_count": item.get("path_count"),
                "ja3": item.get("ja3"),
                "user_agents": item.get("user_agents"),
                "sources": item.get("sources"),
                "first_time": item.get("first_time"),
                "last_time": item.get("last_time"),
            })
        return {"stats": data.get("stats"), "visitors": rows}

    @server.tool(
        "get_visitor_detail",
        "查看单个访客的完整画像：本地风险信号、TLS 客户端指纹、访问行为、"
        "归属信息与滥用联系方式。",
        {"properties": {"ip": {"type": "string", "description": "访客 IP"}}},
    )
    def get_visitor_detail(ip: str) -> dict[str, Any]:
        detail = service.visitor_detail(str(ip or "").strip())
        if detail is None:
            return {"__error__": True, "message": f"没有 {ip} 的访客记录"}
        return detail

    @server.tool(
        "lookup_ip_attribution",
        "查询访客 IP 的归属：国家 / 城市、ASN、托管商、是否 VPN / 机房 / Tor / 滥用源，"
        "以及可投诉的滥用邮箱与电话。查询是异步的，结果稍后出现在访客列表里。"
        "未配置 ipapi.is key 时只能拿到归属与地理，缺少机房与 VPN 判定。",
        {
            "properties": {
                "ips": {
                    "type": "array",
                    "description": "要查询的 IP 列表，一次最多 64 个",
                    "items": {"type": "string"},
                },
            },
        },
    )
    def lookup_ip_attribution(ips: list[str]) -> dict[str, Any]:
        if not isinstance(ips, list) or not ips:
            return {"__error__": True, "message": "ips 必须是非空数组"}
        return service.visitor_lookup([str(item) for item in ips[:64]])

    @server.tool(
        "import_web_log",
        "导入本地 Web 访问日志（nginx combined / apache common / IIS W3C / nginx JSON），"
        "把日志里的来源 IP 纳入访客画像。只接受本地文件路径，不接受网络地址。",
        {
            "properties": {
                "path": {"type": "string", "description": "本地日志文件路径"},
                "format": {
                    "type": "string",
                    "enum": ["auto", "nginx_combined", "apache_common", "iis_w3c", "nginx_json"],
                    "description": "日志格式，默认 auto 自动识别",
                },
            },
        },
    )
    def import_web_log(path: str, format: str = "auto") -> dict[str, Any]:
        return service.visitor_import_log(str(path or "").strip(), format or "auto")

    @server.tool(
        "block_visitor",
        "把访客加入防火墙**入站**阻断，该 IP 将无法再访问本机。"
        "需要管理员权限；只影响该来源 IP，不终止任何进程。",
        {"properties": {"ip": {"type": "string", "description": "要阻断的访客 IP"}}},
    )
    def block_visitor(ip: str) -> dict[str, Any]:
        result = service.visitor_block(str(ip or "").strip())
        return {
            "ok": bool(result.get("ok")),
            "detail": result.get("detail") or "",
            "applied_targets": result.get("applied_targets"),
        }

    # -- 流重组 / 跨访客关联 -------------------------------------------------
    @server.tool(
        "get_reassembly_stats",
        "查看 TCP 流重组统计：还原出多少条完整 HTTP 消息、识别出多少条明文 HTTP/2 连接、"
        "乱序与重传各多少次。注意：HTTPS 上的 HTTP/2 头部在加密里看不到，"
        "只能确认协商了 h2、拿不到具体路径。",
        {"properties": {}},
    )
    def get_reassembly_stats() -> dict[str, Any]:
        stats = service.reassembly_stats()
        return {
            "connections": stats.get("connections"),
            "messages": stats.get("messages"),
            "h2_connections": stats.get("h2_connections"),
            "out_of_order": stats.get("out_of_order"),
            "retransmits": stats.get("retransmits"),
            "resyncs": stats.get("resyncs"),
            "dropped": stats.get("dropped"),
            "pending_requests": stats.get("pending_requests"),
        }

    @server.tool(
        "list_visitor_clusters",
        "列出跨访客关联组：把同一个客户端在多个出口 IP 上的活动串成一组。"
        "关联依据分三类——JA3（最强）、User-Agent（中）、ASN（弱），"
        "一个 IP 可以同时属于多个组。这能把攻击者的 IP 池还原成一个人。",
        {
            "properties": {
                "limit": {"type": "integer", "description": "最多返回多少个关联组，默认 50"},
            },
        },
    )
    def list_visitor_clusters(limit: int = 50) -> dict[str, Any]:
        data = service.visitor_clusters(int(limit or 50))
        clusters = []
        for item in (data.get("clusters") or []):
            clusters.append({
                "id": item.get("id"),
                "kind": item.get("kind"),
                "label": item.get("label"),
                "value": item.get("value"),
                "count": item.get("count"),
                "ips": item.get("ips"),
                "domains": item.get("domains"),
                "countries": item.get("countries"),
                "is_datacenter": item.get("is_datacenter"),
                "is_vpn": item.get("is_vpn"),
            })
        return {"clusters": clusters, "stats": data.get("stats") or {}}

    # -- 域名级阻断 ---------------------------------------------------------
    @server.tool(
        "list_host_blocks",
        "查看 hosts 文件里的域名级阻断清单（只读，不修改系统）。",
        {"properties": {}},
    )
    def list_host_blocks() -> dict[str, Any]:
        status = service.hosts_status()
        return {
            "path": status.get("path"),
            "admin": status.get("admin"),
            "dry_run": status.get("dry_run"),
            "count": len(status.get("entries") or []),
            "entries": status.get("entries") or [],
            "detail": status.get("detail") or "",
        }

    @server.tool(
        "block_domain",
        "把域名写进 hosts 受管区块，让它解析到 0.0.0.0（域名级阻断）。"
        "与按 IP 的防火墙阻断互补：换 IP、换浏览器都挡不住。"
        "需要管理员权限；dry_run=true 时只计算变更不落盘。",
        {
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "要阻断的域名列表，如 ['ads.example.com']",
                },
                "address": {"type": "string", "description": "解析目标，默认 0.0.0.0"},
                "note": {"type": "string", "description": "备注，写进 hosts 注释里便于回溯"},
                "dry_run": {"type": "boolean", "description": "只演练不落盘，默认 false"},
            },
        },
    )
    def block_domain(
        domains: list[str] | None = None,
        address: str = "0.0.0.0",
        note: str = "",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        result = service.hosts_block(
            list(domains or []), address or "0.0.0.0", note or "", bool(dry_run)
        )
        return {
            "ok": bool(result.get("ok")),
            "changed": result.get("changed") or [],
            "removed": result.get("removed") or [],
            "dry_run": bool(result.get("dry_run")),
            "detail": result.get("detail") or "",
        }

    @server.tool(
        "unblock_domain",
        "从 hosts 受管区块移除域名，解除域名级阻断。",
        {
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "要解除阻断的域名列表",
                },
                "dry_run": {"type": "boolean", "description": "只演练不落盘，默认 false"},
            },
        },
    )
    def unblock_domain(domains: list[str] | None = None, dry_run: bool = False) -> dict[str, Any]:
        result = service.hosts_unblock(list(domains or []), bool(dry_run))
        return {
            "ok": bool(result.get("ok")),
            "changed": result.get("changed") or [],
            "removed": result.get("removed") or [],
            "dry_run": bool(result.get("dry_run")),
            "detail": result.get("detail") or "",
        }

    @server.tool(
        "clear_host_blocks",
        "清空 hosts 受管区块里的全部域名阻断（区块外的原有条目不受影响）。",
        {
            "properties": {
                "dry_run": {"type": "boolean", "description": "只演练不落盘，默认 false"},
            },
        },
    )
    def clear_host_blocks(dry_run: bool = False) -> dict[str, Any]:
        result = service.hosts_clear(bool(dry_run))
        return {
            "ok": bool(result.get("ok")),
            "removed": result.get("removed") or [],
            "dry_run": bool(result.get("dry_run")),
            "detail": result.get("detail") or "",
        }

    # -- 告警推送 -----------------------------------------------------------
    @server.tool(
        "get_alert_config",
        "查看告警推送配置：总开关、各渠道、规则开关与最近的投递记录。"
        "渠道里的 webhook 地址是打码的，不会返回密钥。",
        {
            "properties": {
                "limit": {"type": "integer", "description": "返回多少条历史记录，默认 50"},
            },
        },
    )
    def get_alert_config(limit: int = 50) -> dict[str, Any]:
        data = service.alerts_status(int(limit or 50))
        return {
            "enabled": data.get("enabled"),
            "channels": data.get("channels") or [],
            "rules": data.get("rules") or {},
            "stats": data.get("stats") or {},
            "history": data.get("history") or [],
        }

    @server.tool(
        "set_alert_config",
        "配置告警推送渠道与规则。channels 支持 webhook（需 url）、file（需 path）、console 三种。"
        "rules 用 kind→布尔值控制哪些事件要推送：guard / visitor / cluster / hosts / system。"
        "配置会落盘，重启后依然有效。",
        {
            "properties": {
                "enabled": {"type": "boolean", "description": "告警总开关"},
                "dedup_seconds": {"type": "integer", "description": "同类事件去重窗口（秒），默认 60"},
                "channels": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": '渠道数组，例如 [{"type":"webhook","name":"钉钉","url":"https://..."}]',
                },
                "rules": {
                    "type": "object",
                    "description": '规则开关，例如 {"guard": true, "visitor": true}',
                },
            },
        },
    )
    def set_alert_config(
        enabled: bool | None = None,
        dedup_seconds: int | None = None,
        channels: list[dict] | None = None,
        rules: dict | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if enabled is not None:
            payload["enabled"] = bool(enabled)
        if dedup_seconds is not None:
            payload["dedup_seconds"] = int(dedup_seconds)
        if channels is not None:
            payload["channels"] = list(channels)
        if rules is not None:
            payload["rules"] = dict(rules)
        result = service.update_alerts_config(payload)
        return {
            "ok": bool(result.get("ok")),
            "channels": result.get("channels") or [],
            "rules": result.get("rules") or {},
            "detail": result.get("detail") or "",
        }

    @server.tool(
        "send_test_alert",
        "发一条测试告警，用来确认外部渠道是否配置正确。",
        {"properties": {}},
    )
    def send_test_alert() -> dict[str, Any]:
        result = service.send_test_alert()
        return {
            "ok": bool(result.get("ok", True)),
            "deduped": bool(result.get("deduped")),
            "detail": result.get("detail") or result.get("reason") or "",
        }

    # -- 导出 ---------------------------------------------------------------
    @server.tool(
        "export_traffic",
        "把当前缓冲区里的数据导出成 CSV / JSON / PCAP 文件，返回文件路径。"
        "内容较大时请用这个工具而不是逐条查询。",
        {
            "properties": {
                "format": {"type": "string", "enum": ["csv", "json", "pcap"],
                           "description": "导出格式，默认 csv"},
                "filter": {"type": "string", "description": "显示过滤表达式，可为空"},
                "output_dir": {"type": "string", "description": "输出目录，默认项目下的 exports 目录"},
            },
        },
    )
    def export_traffic(
        format: str = "csv",
        filter: str = "",
        output_dir: str = "",
    ) -> dict[str, Any]:
        fmt = (format or "csv").strip().lower()
        if fmt not in ("csv", "json", "pcap"):
            return {"__error__": True, "message": "format 仅支持 csv / json / pcap"}
        body, filename = service.export(fmt, (filter or "").strip())
        target_dir = output_dir or os.path.join(os.getcwd(), "exports")
        try:
            os.makedirs(target_dir, exist_ok=True)
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            base, _ext = os.path.splitext(filename)
            path = os.path.join(target_dir, f"{base}-{stamp}.{fmt}")
            with open(path, "wb") as handle:
                handle.write(body)
        except OSError as exc:
            return {"__error__": True, "message": f"写入文件失败: {exc}"}
        return {
            "ok": True,
            "path": os.path.abspath(path),
            "format": fmt,
            "bytes": len(body),
        }


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def build_server(service: TrafficService) -> McpServer:
    server = McpServer(service)
    register_tools(server)
    return server


def _install_signal_handlers(server: McpServer) -> None:
    def handler(signum: int, frame: Any) -> None:
        try:
            server.service.shutdown()
        finally:
            os._exit(0)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run.py --mcp",
        description="以 MCP 服务端方式运行，供 Codex / Claude Code / WorkBuddy 等 Agent 接入",
    )
    parser.add_argument("--attach", default="", metavar="URL",
                        help="接入已在运行的 Web 界面实例，例如 http://127.0.0.1:8791")
    parser.add_argument("--token", default=os.environ.get("LTA_TOKEN", ""),
                        help="接入已有实例时的访问令牌（也可用环境变量 LTA_TOKEN）")
    parser.add_argument("--buffer-size", type=int, default=20000,
                        help="独立运行时的内存缓冲条数")
    args = parser.parse_args(argv)

    if args.attach:
        service = TrafficService.attach(args.attach, args.token)
    else:
        service = TrafficService.standalone(args.buffer_size)

    server = build_server(service)
    _install_signal_handlers(server)

    # stdout 是协议通道，日志只能走 stderr
    print(
        f"[local-traffic-analyse] MCP 服务端已启动"
        f"（{len(server._tools)} 个工具，协议 {server.protocol_version}）",
        file=sys.stderr, flush=True,
    )
    try:
        return server.serve_stdio()
    finally:
        service.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
