"""抓包管理：Scapy 延迟导入、网卡枚举、启动/停止与错误友好化。

Scapy 只在真正需要抓包时才导入，模块导入阶段不会扫描网卡。
"""

from __future__ import annotations

import inspect
import ipaddress
import copy
import logging
import queue
import socket
import threading
import time
from typing import Any, Callable

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None


PacketCallback = Callable[[bytes, float, int], None]

_SCAPY_CACHE: dict[str, Any] | None = None


class CaptureError(RuntimeError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


# 用户选择“自动”时前端会传这些值；None 仍表示交给 Scapy 默认网卡。
AUTO_INTERFACE_VALUES = {"auto", "automatic", "__auto__", "自动", "自动选择"}


def is_auto_interface(value: str | None) -> bool:
    return (value or "").strip().lower() in AUTO_INTERFACE_VALUES


_LOOPBACK_LOG_FILTER: logging.Filter | None = None


def _set_loopback_log_filter(enabled: bool) -> None:
    """临时屏蔽回环采样时 Scapy 的 linktype 0 警告，不影响其他日志。"""
    global _LOOPBACK_LOG_FILTER
    logger = logging.getLogger("scapy.runtime")
    if _LOOPBACK_LOG_FILTER is None:
        class _Filter(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:
                try:
                    return "Unable to guess datalink type" not in record.getMessage()
                except Exception:
                    return True

        _LOOPBACK_LOG_FILTER = _Filter()
    if enabled:
        logger.addFilter(_LOOPBACK_LOG_FILTER)
    else:
        logger.removeFilter(_LOOPBACK_LOG_FILTER)


def _load_scapy() -> dict[str, Any]:
    global _SCAPY_CACHE
    if _SCAPY_CACHE is not None:
        return _SCAPY_CACHE
    try:
        from scapy.config import conf
        from scapy.interfaces import get_working_ifaces
        from scapy.sendrecv import AsyncSniffer
        import scapy  # noqa: F401
    except Exception as exc:  # pragma: no cover - 依赖缺失时的分支
        raise CaptureError(
            "未安装或无法加载 Scapy，请先执行 pip install -r requirements.txt",
        ) from exc
    _SCAPY_CACHE = {
        "conf": conf,
        "AsyncSniffer": AsyncSniffer,
        "get_working_ifaces": get_working_ifaces,
    }
    return _SCAPY_CACHE


def _supports_native_snaplen(conf: Any) -> bool:
    """仅在底层 socket 明确声明 snaplen 时传参。

    Scapy 2.8 的 Windows L2pcapListenSocket 不接受 snaplen；向 AsyncSniffer
    传该参数会在真实抓包时抛 TypeError。无法确认时采用安全的回退路径。
    """
    listener = getattr(conf, "L2listen", None)
    if listener is None:
        return False
    try:
        parameters = inspect.signature(listener.__init__).parameters
    except (TypeError, ValueError):
        return False
    return "snaplen" in parameters


def _interface_addresses(iface: Any) -> list[str]:
    candidates: list[Any] = []
    ips = getattr(iface, "ips", None)
    if isinstance(ips, dict):
        groups = list(ips.values())
        for group in groups:
            if isinstance(group, (str, bytes)):
                candidates.append(group)
            else:
                candidates.extend(group or [])
    elif isinstance(ips, (str, bytes)):
        candidates.append(ips)
    elif ips:
        candidates.extend(ips)
    candidates.append(getattr(iface, "ip", None))

    addresses: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        value = getattr(candidate, "ip", candidate)
        if not value:
            continue
        text = str(value).strip()
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            continue
        if address.is_unspecified:
            continue
        normalized = str(address)
        if normalized not in seen:
            seen.add(normalized)
            addresses.append(normalized)
    # 选择框优先展示更短、更常用来识别网卡的 IPv4 地址
    addresses.sort(key=lambda value: 1 if ":" in value else 0)
    return addresses


_INTERFACE_GUIDES: dict[str, dict[str, Any]] = {
    "loopback": {
        "kind_label": "回环",
        "capture_scope": "本机应用 ↔ 本地代理",
        "sort_rank": 10,
        "capture_hint": (
            "抓 127.0.0.1/::1 上的本机流量。应用连接本机代理（常见 7890、1080 等端口）时，"
            "HTTP CONNECT、SOCKS 握手和代理端口连接都会出现在这里；"
            "BPF 可先填 tcp port 7890（换成你的代理端口）。这里看不到代理转发到远端的加密内容。"
        ),
    },
    "hotspot": {
        "kind_label": "热点",
        "capture_scope": "热点客户端 ↔ 本机",
        "sort_rank": 20,
        "capture_hint": (
            "用于观察连接本机移动热点的其他设备。Windows 热点虚拟网卡在不同驱动下可能没有 IP，"
            "能否直接看到客户端流量取决于热点实现；若这里没有流量，可同时抓当前上网的 WLAN/有线网卡，"
            "但上游看到的是 NAT 后的连接。"
        ),
    },
    "wireless": {
        "kind_label": "无线",
        "capture_scope": "本机 Wi-Fi / 代理出站",
        "sort_rank": 30,
        "capture_hint": (
            "抓本机通过 Wi-Fi 收发的流量，包括代理程序连接远端代理服务器的出站包。"
            "普通无线网卡通常只能可靠看到本机流量，不能保证看到同一 Wi-Fi 下其他设备；"
            "开启 TUN/透明代理时，这里看到的可能是到代理服务器的加密连接。"
        ),
    },
    "ethernet": {
        "kind_label": "有线",
        "capture_scope": "本机有线 / 代理出站",
        "sort_rank": 32,
        "capture_hint": (
            "抓本机有线网络流量。代理服务器在同一局域网时，可在这里观察客户端到代理服务器的连接；"
            "能抓到本机及驱动允许的广播/转发流量，不代表能抓到交换网络内所有设备。"
        ),
    },
    "tunnel": {
        "kind_label": "TUN/VPN",
        "capture_scope": "隧道内原始 IP / 代理入口",
        "sort_rank": 35,
        "capture_hint": (
            "TUN/TAP/VPN 虚拟网卡。代理开启 TUN 模式时，优先在这里观察进入隧道的原始 IP 目标；"
            "上游 WLAN/有线网卡通常只能看到到代理服务器的加密连接。不同代理软件的路由方式差异较大。"
        ),
    },
    "virtual": {
        "kind_label": "虚拟",
        "capture_scope": "虚拟机 / WSL / 容器网络",
        "sort_rank": 50,
        "capture_hint": (
            "VMware、Hyper-V、WSL 等虚拟网络。一般不是本机上网或代理分析的首选，"
            "仅在调试特定虚拟机、容器网络时选择。"
        ),
    },
    "bluetooth": {
        "kind_label": "蓝牙",
        "capture_scope": "蓝牙 PAN 网络",
        "sort_rank": 60,
        "capture_hint": "蓝牙个人区域网络流量，通常不用于互联网代理分析。",
    },
    "wan_miniport": {
        "kind_label": "WAN",
        "capture_scope": "系统 WAN 虚拟端口",
        "sort_rank": 70,
        "capture_hint": "Windows WAN Miniport 是系统虚拟拨号/监控端口，通常不承载可由 Npcap 抓取的上网流量，不建议选择。",
    },
    "unknown": {
        "kind_label": "未知",
        "capture_scope": "通用抓包",
        "sort_rank": 80,
        "capture_hint": (
            "无法从网卡名称判断类型。可先试抓一小段流量；若没有数据，改选当前上网的 WLAN/有线网卡，"
            "本机代理流量则改选回环网卡。"
        ),
    },
}


def classify_interface(
    name: str,
    description: str,
    addresses: list[str],
    is_default: bool = False,
) -> dict[str, Any]:
    """按名称和地址给出可抓范围提示，结论保持保守，不做驱动能力承诺。"""
    text = f"{name} {description}".lower()
    loopback_address = any(
        str(address).split("%", 1)[0] in ("127.0.0.1", "::1") for address in addresses
    )

    if loopback_address or "loopback" in text or "回环" in text:
        kind = "loopback"
    elif "wan miniport" in text:
        kind = "wan_miniport"
    elif (
        "wi-fi direct" in text
        or "wifi direct" in text
        or "hosted network" in text
        or "mobile hotspot" in text
        or "热点" in text
        or any(str(address).startswith("192.168.137.") for address in addresses)
    ):
        kind = "hotspot"
    elif any(term in text for term in (
        "tap-windows", "wintun", "wireguard", "openvpn", "tailscale",
        "tun/tap", "tun adapter", "vpn",
    )):
        kind = "tunnel"
    elif any(term in text for term in (
        "vmware", "virtualbox", "hyper-v", "vethernet", "virtual ethernet",
        "docker", "wsl", "container network",
    )):
        kind = "virtual"
    elif any(term in text for term in (
        "wi-fi", "wifi", "wireless", "wlan", "802.11", "无线",
    )):
        kind = "wireless"
    elif "bluetooth" in text or "蓝牙" in text:
        kind = "bluetooth"
    elif any(term in text for term in (
        "ethernet", "以太网", "gbe", "gigabit", "realtek pcie",
    )):
        kind = "ethernet"
    else:
        kind = "unknown"

    guide = _INTERFACE_GUIDES[kind]
    hotspot_active = False
    if kind == "hotspot":
        hotspot_active = any(str(address).startswith("192.168.137.") for address in addresses)
        guide = dict(guide)
        if hotspot_active:
            guide["kind_label"] = "热点"
            guide["capture_hint"] = (
                "当前活动热点网卡（地址属于 192.168.137.0/24）。优先用它观察连接本机热点的其他设备；"
                "客户端访问互联网的流量会经本机 NAT 转发，上游 WLAN/有线网卡看到的是转换后的连接。"
            )
        else:
            guide["kind_label"] = "热点候选"
            guide["capture_hint"] = (
                "这是 Windows Wi-Fi Direct 热点虚拟网卡的候选，未开启热点时通常没有流量。"
                "请先开启移动热点并刷新网卡；活动热点通常会出现 192.168.137.x 地址。"
                "若仍抓不到客户端，可临时抓当前 WLAN/有线网卡查看 NAT 后的上游流量。"
            )
    return {
        "kind": kind,
        "kind_label": guide["kind_label"],
        "capture_scope": guide["capture_scope"],
        "capture_hint": guide["capture_hint"],
        "sort_rank": guide["sort_rank"],
        "is_default": bool(is_default),
        "hotspot_active": hotspot_active,
    }


def _interface_item(
    name: str,
    description: str,
    addresses: list[str],
    mac: str,
    is_default: bool,
    source: str,
) -> dict[str, Any]:
    item = {
        "name": name,
        "description": description or name,
        "addresses": addresses,
        "mac": mac,
        "is_default": bool(is_default),
        "source": source,
    }
    item.update(classify_interface(name, description, addresses, is_default))
    return item


def _norm_mac(value: str) -> str:
    return (value or "").strip().lower().replace("-", ":")


def _read_net_counters() -> dict[str, Any]:
    """读取系统网卡累计收发字节；psutil 缺失或失败时返回空表。"""
    if psutil is None:
        return {}
    try:
        return dict(psutil.net_io_counters(pernic=True) or {})
    except Exception:
        return {}


def _read_net_stats() -> dict[str, Any]:
    if psutil is None:
        return {}
    try:
        return dict(psutil.net_if_stats() or {})
    except Exception:
        return {}


def _read_mac_map() -> dict[str, str]:
    """建立网卡名到 MAC 的映射，用于 Scapy 名称与 psutil 计数键不一致时匹配。"""
    if psutil is None:
        return {}
    try:
        groups = psutil.net_if_addrs()
    except Exception:
        return {}
    link_family = getattr(psutil, "AF_LINK", None)
    result: dict[str, str] = {}
    for name, addrs in groups.items():
        for addr in addrs or []:
            family = getattr(addr, "family", None)
            if link_family is not None and family == link_family:
                mac = _norm_mac(getattr(addr, "address", "") or "")
                if mac:
                    result[name] = mac
                    break
    return result


def _resolve_counter_key(
    name: str,
    mac: str,
    counters: dict[str, Any],
    mac_map: dict[str, str],
) -> str:
    if name in counters:
        return name
    lowered = {str(key).lower(): key for key in counters}
    hit = lowered.get(name.lower())
    if hit:
        return hit
    norm = _norm_mac(mac)
    if norm:
        for key in counters:
            if _norm_mac(mac_map.get(key, "")) == norm:
                return key
    return ""


def _interface_sort_rank(item: dict[str, Any]) -> int:
    try:
        return int(item.get("sort_rank") or 999)
    except (TypeError, ValueError):
        return 999


def _select_active_interface(
    items: list[dict[str, Any]],
    first: dict[str, Any],
    last: dict[str, Any],
    stats: dict[str, Any],
    mac_map: dict[str, str],
    sample_seconds: float,
    loopback_bytes: int = 0,
) -> dict[str, Any]:
    """在已枚举的网卡中，按采样窗口内的收发字节增量选择最活跃的一块。

    该函数保持纯计算，便于单元测试；排除项只影响自动选择，不会从手动列表移除。
    """
    ranking: list[dict[str, Any]] = []
    window = max(0.001, float(sample_seconds or 0))

    for item in items:
        name = str(item.get("name") or "")
        if not name:
            continue
        kind = str(item.get("kind") or "unknown")
        key = _resolve_counter_key(name, str(item.get("mac") or ""), last, mac_map)
        excluded = False
        note = ""

        if kind in ("wan_miniport", "virtual", "bluetooth"):
            excluded = True
            note = "系统/虚拟网卡，自动模式跳过"
        if not item.get("addresses") and kind != "loopback":
            excluded = True
            note = note or "未分配 IP，通常没有流量"

        state = stats.get(key) if key else None
        if state is not None and not bool(getattr(state, "isup", True)):
            excluded = True
            note = "网卡未启用"

        delta = 0
        if key and first:
            before = first.get(key)
            after = last.get(key)
            if before is not None and after is not None:
                delta = (
                    max(0, int(getattr(after, "bytes_recv", 0)) - int(getattr(before, "bytes_recv", 0)))
                    + max(0, int(getattr(after, "bytes_sent", 0)) - int(getattr(before, "bytes_sent", 0)))
                )
        # Windows 的 psutil 不回传回环网卡计数，使用临时抓包采样补齐。
        if kind == "loopback" and loopback_bytes > delta:
            delta = int(loopback_bytes)

        rate = delta / window if delta else 0.0
        ranking.append({
            "name": name,
            "description": item.get("description") or name,
            "kind": kind,
            "kind_label": item.get("kind_label") or "网卡",
            "addresses": list(item.get("addresses") or []),
            "is_default": bool(item.get("is_default")),
            "sort_rank": _interface_sort_rank(item),
            "bytes": delta,
            "rate": round(rate, 1),
            "excluded": excluded,
            "note": note,
            "selected": False,
        })

    if not ranking:
        raise CaptureError("未检测到可用网卡，请确认 Npcap 已安装并刷新网卡列表。")

    eligible = [row for row in ranking if not row["excluded"]]
    pool = eligible or ranking
    fallback = False
    best: dict[str, Any]
    if any(row["bytes"] > 0 for row in pool):
        best = max(pool, key=lambda row: (
            row["bytes"],
            1 if row["is_default"] else 0,
            -row["sort_rank"],
        ))
    else:
        fallback = True
        best = next((row for row in pool if row["is_default"]), None) or pool[0]

    best["selected"] = True
    if fallback:
        reason = "当前没有检测到明显流量，已使用系统默认上网网卡。"
    elif best["kind"] == "loopback":
        reason = (
            f"近 {window:.1f} 秒回环流量最高（{best['rate'] / 1024:.1f} KB/s），"
            "通常是本机代理或本机服务通信。"
        )
    elif best["kind"] == "hotspot":
        reason = f"近 {window:.1f} 秒热点网卡流量最高（{best['rate'] / 1024:.1f} KB/s）。"
    else:
        reason = f"近 {window:.1f} 秒收发流量最高（{best['rate'] / 1024:.1f} KB/s）。"

    ranking.sort(key=lambda row: (
        0 if row["selected"] else 1,
        0 if not row["excluded"] else 1,
        -row["bytes"],
        row["sort_rank"],
    ))
    return {
        "name": best["name"],
        "description": best["description"],
        "kind": best["kind"],
        "kind_label": best["kind_label"],
        "addresses": best["addresses"],
        "is_default": best["is_default"],
        "reason": reason,
        "fallback": fallback,
        "sampled_seconds": round(window, 2) if first else 0.0,
        "rate": best["rate"],
        "ranking": ranking,
    }


def friendly_error(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    low = text.lower()

    if "npcap" in low or "winpcap" in low or "wpcap" in low or "libpcap" in low:
        return "未检测到可用的 Npcap/libpcap 抓包驱动，请先安装 Npcap（Windows）或 libpcap 后重试。"
    if (
        "permission" in low
        or "access is denied" in low
        or "not permitted" in low
        or "requires root" in low
        or "administrator" in low
        or "operation not permitted" in low
    ):
        return "权限不足：抓包需要管理员权限，请点击侧栏的「以管理员身份重启」授权后再试"
    if (
        "no such device" in low
        or "did not find" in low
        or "error opening adapter" in low
        or "device not found" in low
        or "no interface" in low
    ):
        return "网卡不存在或当前不可用，请刷新网卡列表后重新选择。"
    if "filter" in low or "syntax error" in low or "bpf" in low or "parse error" in low:
        return f"BPF 抓包过滤表达式无效：{text[:200]}"
    if "scapy" in low and ("import" in low or "module" in low):
        return "未安装 Scapy，请先执行 pip install -r requirements.txt"
    return f"抓包失败：{text[:300]}"


# 抓包回调线程只负责取字节并入队，解析/入库交给单个消费者线程。
DEFAULT_QUEUE_SIZE = 8192
DEFAULT_BATCH_SIZE = 32
_CONSUMER_IDLE_TIMEOUT = 0.2
_FLUSH_TIMEOUT = 1.0


class _StopToken:
    """队列哨兵：消费者读到它时退出，之前的包仍会按顺序处理完。"""

    __slots__ = ()


_SHUTDOWN = _StopToken()


class _Barrier:
    """队列屏障：消费者处理到它时置位事件，用于启动阶段确认管线已就绪。"""

    __slots__ = ("event",)

    def __init__(self) -> None:
        self.event = threading.Event()


class CaptureManager:
    def __init__(
        self,
        on_packet: PacketCallback,
        *,
        queue_size: int = DEFAULT_QUEUE_SIZE,
        batch_size: int = DEFAULT_BATCH_SIZE,
    ) -> None:
        self._callback = on_packet
        self._lock = threading.RLock()
        self._queue_size = max(1, int(queue_size))
        self._batch_size = max(1, int(batch_size))
        self._queue: queue.Queue | None = None
        self._consumer: threading.Thread | None = None
        self._consumer_stop: threading.Event | None = None
        self._dropped_by_app = 0
        self._callback_errors = 0
        self._sniffer: Any = None
        # 多网卡同时抓包：每块网卡一个 sniffer，共用同一条消费管线
        self._sniffers: list[Any] = []
        self._interfaces: list[str] = []
        self._interface_details: list[dict[str, str]] = []
        self._running = False
        self._starting = False
        self._interface: str = ""
        self._interface_description: str = ""
        self._bpf: str = ""
        self._promiscuous = True
        self._snaplen = 262144
        self._started_at = 0.0
        self._error = ""
        self._warning = ""
        self._selected_by = "manual"
        self._auto: dict[str, Any] | None = None
        self._iface_cache_at = 0.0
        self._iface_cache_data: dict[str, Any] | None = None

    # -- 网卡 ---------------------------------------------------------------
    def list_interfaces(self, max_age: float = 0.0) -> dict[str, Any]:
        """枚举网卡；max_age 大于 0 时允许复用短时间内的结果。

        自动检测需要先枚举网卡再采样流量，Scapy 在 Windows 上枚举较慢，
        因此启动流程复用最近一次列表，避免重复扫描。
        """
        now = time.monotonic()
        if (
            max_age > 0
            and self._iface_cache_data is not None
            and now - self._iface_cache_at <= max_age
        ):
            return copy.deepcopy(self._iface_cache_data)
        result = self._build_interfaces()
        self._iface_cache_at = time.monotonic()
        self._iface_cache_data = copy.deepcopy(result)
        return result

    def _build_interfaces(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "interfaces": [],
            "default": "",
            "backend": "none",
            "error": "",
        }
        try:
            mods = _load_scapy()
        except CaptureError as exc:
            result["error"] = str(exc)
            result["interfaces"] = self._psutil_interfaces()
            result["backend"] = "psutil" if result["interfaces"] else "none"
            return result

        conf = mods["conf"]
        default_name = ""
        try:
            default_iface = getattr(conf, "iface", None)
            default_name = getattr(default_iface, "name", "") or ""
        except Exception:
            default_name = ""

        try:
            for iface in mods["get_working_ifaces"]():
                name = getattr(iface, "name", "") or ""
                if not name:
                    continue
                description = getattr(iface, "description", "") or name
                result["interfaces"].append(_interface_item(
                    name=name,
                    description=description,
                    addresses=_interface_addresses(iface),
                    mac=getattr(iface, "mac", "") or "",
                    is_default=bool(default_name) and name == default_name,
                    source="scapy",
                ))
            if not default_name and result["interfaces"]:
                default_name = result["interfaces"][0]["name"]
            for item in result["interfaces"]:
                item["is_default"] = item["name"] == default_name
            result["interfaces"].sort(key=lambda item: (
                item.get("sort_rank", 999) - (20 if item.get("is_default") else 0),
                item.get("kind_label", ""),
                item.get("description", ""),
            ))
            result["default"] = default_name
            result["backend"] = "scapy"
            try:
                if not getattr(conf, "use_pcap", False):
                    result["error"] = "未启用 Npcap/libpcap 后端，抓包可能不可用。"
            except Exception:
                pass
        except Exception as exc:
            result["error"] = friendly_error(exc)
            result["interfaces"] = self._psutil_interfaces()
            result["backend"] = "psutil" if result["interfaces"] else "none"
        return result

    def _psutil_interfaces(self) -> list[dict[str, Any]]:
        if psutil is None:
            return []
        try:
            raw = psutil.net_if_addrs()
        except Exception:
            return []
        items = []
        link_family = getattr(psutil, "AF_LINK", None)
        for name, addrs in raw.items():
            ips = []
            mac = ""
            for addr in addrs:
                family = getattr(addr, "family", None)
                if family in (socket.AF_INET, socket.AF_INET6):
                    ips.append(addr.address)
                elif link_family is not None and family == link_family:
                    mac = addr.address
            items.append(_interface_item(
                name=name,
                description=name,
                addresses=ips,
                mac=mac,
                is_default=False,
                source="psutil",
            ))
        items.sort(key=lambda item: (item.get("sort_rank", 999), item.get("description", "")))
        return items

    def default_interface(self) -> str:
        try:
            mods = _load_scapy()
            iface = getattr(mods["conf"], "iface", None)
            return getattr(iface, "name", "") or ""
        except CaptureError:
            return ""

    def active_interface(self, sample_seconds: float = 0.8, refresh: bool = False) -> dict[str, Any]:
        """采样当前网卡流量并返回自动选择结果。

        只读取系统累计计数器，不发送任何探测流量；采样窗口默认 0.8 秒。
        refresh=True 时强制重新枚举网卡（用于界面上的“重新检测”）。
        """
        listing = self.list_interfaces(max_age=0.0 if refresh else 15.0)
        items = listing.get("interfaces") or []
        if not items:
            raise CaptureError(
                listing.get("error") or "未检测到可用网卡，请确认 Npcap 已安装。"
            )

        try:
            window = max(0.3, min(3.0, float(sample_seconds)))
        except (TypeError, ValueError):
            window = 0.8

        loopback_item = next(
            (item for item in items if item.get("kind") == "loopback" and item.get("name")),
            None,
        )
        loopback_sniffer: Any = None
        loopback_counter = [0]
        loopback_filter = False
        if loopback_item is not None and not self._running:
            try:
                mods = _load_scapy()
                _set_loopback_log_filter(True)
                loopback_filter = True

                def count(packet: Any) -> None:
                    try:
                        loopback_counter[0] += len(packet)
                    except Exception:
                        pass

                loopback_sniffer = mods["AsyncSniffer"](
                    iface=loopback_item["name"],
                    store=False,
                    promisc=False,
                    prn=count,
                )
                loopback_sniffer.start()
                time.sleep(0.05)
            except Exception:
                loopback_sniffer = None

        try:
            first = _read_net_counters()
            mac_map = _read_mac_map()
            stats = _read_net_stats()
            if first:
                time.sleep(window)
                last = _read_net_counters()
            else:
                last = {}
        finally:
            if loopback_sniffer is not None:
                try:
                    loopback_sniffer.stop(join=False)
                except TypeError:
                    try:
                        loopback_sniffer.stop()
                    except Exception:
                        pass
                except Exception:
                    pass
                thread = getattr(loopback_sniffer, "thread", None)
                if thread is not None and thread.is_alive():
                    thread.join(timeout=1.0)
            if loopback_filter:
                _set_loopback_log_filter(False)

        loopback_bytes = int(loopback_counter[0]) if loopback_sniffer is not None else 0
        result = _select_active_interface(
            items, first, last, stats, mac_map, window, loopback_bytes=loopback_bytes
        )
        result["backend"] = listing.get("backend") or "none"
        result["loopback_sampled"] = loopback_bytes > 0
        if not first and loopback_bytes <= 0:
            result["reason"] = "当前环境无法读取网卡流量计数，已回退到系统默认上网网卡。"
            result["fallback"] = True
        return result

    # -- 启停 ---------------------------------------------------------------
    def start(
        self,
        interface: str | None = None,
        bpf: str | None = None,
        promiscuous: bool = True,
        snaplen: int = 262144,
        interfaces: list[str] | None = None,
    ) -> dict[str, Any]:
        """开始抓包。

        ``interfaces`` 传入多个网卡名时**同时抓**（每块网卡一个 sniffer，
        共用同一条消费管线）；只传 ``interface`` 时行为与从前一致。

        多网卡同时抓的意义：本机流量走无线网卡、热点客户端走虚拟网卡，
        或者想同时看"上���出口"与"回环里的代理流量"时，一块网卡看不全。
        """
        with self._lock:
            if self._running:
                raise CaptureError("抓包已在运行中，请先停止当前会话", status=409)
            if self._starting:
                raise CaptureError("抓包正在启动，请稍候", status=409)
            self._starting = True

        sniffers: list[Any] = []
        auto_info: dict[str, Any] | None = None
        selected_by = "manual"
        try:
            names: list[str] = []
            for item in interfaces or []:
                text = str(item or "").strip()
                if text and text not in names:
                    names.append(text)
            if not names:
                if is_auto_interface(interface):
                    auto_info = self.active_interface()
                    interface = auto_info["name"]
                    selected_by = "auto"
                names = [str(interface or "").strip()]
                if not names[0]:
                    names = [self.default_interface()]
            names = [name for name in names if name]

            mods = _load_scapy()
            filter_expr = (bpf or "").strip() or None
            native_snaplen = _supports_native_snaplen(mods["conf"])
            sniffer_kwargs: dict[str, Any] = {
                "filter": filter_expr,
                "prn": self._on_scapy_packet,
                "store": False,
                "promisc": bool(promiscuous),
            }
            if native_snaplen:
                sniffer_kwargs["snaplen"] = int(snaplen)

            details: list[dict[str, str]] = []
            for name in names:
                kwargs = dict(sniffer_kwargs)
                kwargs["iface"] = name
                if auto_info and name == auto_info.get("name"):
                    description = auto_info.get("description") or name
                else:
                    description = self._describe_interface(name)
                details.append({"name": name, "description": description or name})
                sniffers.append(mods["AsyncSniffer"](**kwargs))

            warnings: list[str] = []
            if not native_snaplen and int(snaplen) < 65535:
                warnings.append(
                    f"当前抓包后端不支持驱动级 snaplen，原始包已在应用层按 {int(snaplen)} 字节截断；"
                    "列表中的长度仍为线上原始长度。"
                )
            if auto_info and auto_info.get("fallback"):
                warnings.append("自动模式未检测到明显流量，已回退到系统默认上网网卡。")
            if len(names) > 1:
                warnings.append(
                    f"正在同时抓取 {len(names)} 块网卡："
                    + "、".join(details[index]["description"] for index in range(len(details)))
                    + "。同一台设备的流量可能在多块网卡上各出现一次。"
                )
            with self._lock:
                # 先准备好消费线程，再发布 running：底层回调一进来就能安全入队。
                self._start_consumer_locked()
                # 启动前发布状态；其他线程的回调会在锁后看到 running=True。
                self._sniffers = sniffers
                self._sniffer = sniffers[0] if sniffers else None
                self._running = True
                self._interfaces = [item["name"] for item in details]
                self._interface_details = details
                self._interface = details[0]["name"] if details else "默认网卡"
                self._interface_description = (
                    details[0]["description"] if details else self._interface
                )
                self._bpf = filter_expr or ""
                self._promiscuous = bool(promiscuous)
                self._snaplen = int(snaplen)
                self._started_at = time.time()
                self._error = ""
                self._warning = " ".join(warnings)
                self._selected_by = selected_by
                self._auto = auto_info
                for sniffer in sniffers:
                    sniffer.start()

            # 给底层驱动一点时间暴露异步错误（如 Npcap 未安装、BPF 非法）
            time.sleep(0.2)
            for sniffer in sniffers:
                async_error = getattr(sniffer, "exception", None)
                if async_error is not None:
                    raise CaptureError(friendly_error(async_error))
            # 启动阶段已捕获的包在返回前按序回放，避免状态接口与包接口短暂不一致。
            self._flush_pipeline(_FLUSH_TIMEOUT)
            return self.info()
        except CaptureError:
            self._rollback_start(sniffers)
            raise
        except Exception as exc:
            self._rollback_start(sniffers)
            raise CaptureError(friendly_error(exc)) from exc
        finally:
            with self._lock:
                self._starting = False

    def _rollback_start(self, sniffers: list[Any]) -> None:
        with self._lock:
            if not sniffers or self._sniffer is sniffers[0]:
                self._sniffer = None
                self._sniffers = []
                self._interfaces = []
                self._interface_details = []
                self._running = False
                self._error = ""
                self._warning = ""
                self._selected_by = "manual"
                self._auto = None
        for sniffer in sniffers:
            try:
                sniffer.stop(join=False)
            except TypeError:
                try:
                    sniffer.stop()
                except Exception:
                    pass
            except Exception:
                pass
        self._shutdown_consumer(1.0)

    def stop(self, timeout: float = 3.0) -> dict[str, Any]:
        with self._lock:
            sniffers = list(self._sniffers)
            if not sniffers and self._sniffer is not None:
                sniffers = [self._sniffer]
            self._sniffer = None
            self._sniffers = []
            self._running = False
            self._error = ""
            self._warning = ""

        for sniffer in sniffers:
            try:
                sniffer.stop(join=False)
            except TypeError:
                try:
                    sniffer.stop()
                except Exception:
                    pass
            except Exception:
                pass
            thread = getattr(sniffer, "thread", None)
            if thread is not None and thread.is_alive():
                thread.join(timeout=timeout)
                if thread.is_alive():
                    with self._lock:
                        self._warning = "抓包线程未能在超时内完全退出，已从界面状态中移除。"
        # 停止顺序：先停 sniffer 不再产生新包，再让消费者按序处理完队列中的残留包。
        self._shutdown_consumer(timeout)
        return self.info()

    def shutdown(self) -> None:
        try:
            self.stop()
        except Exception:
            pass

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    # -- 回调通道 -----------------------------------------------------------
    def _start_consumer_locked(self) -> None:
        """在持锁状态下创建有界队列与消费者线程；每次 start 都是全新会话。"""
        q: queue.Queue = queue.Queue(maxsize=self._queue_size)
        stop_event = threading.Event()
        thread = threading.Thread(
            target=self._consume_queue,
            args=(q, stop_event),
            name="traffic-capture-consumer",
            daemon=True,
        )
        self._queue = q
        self._consumer_stop = stop_event
        self._consumer = thread
        self._dropped_by_app = 0
        self._callback_errors = 0
        thread.start()

    def _consume_queue(self, q: queue.Queue, stop_event: threading.Event) -> None:
        """单消费者：成批取包（保持次序），逐包调用 callback。"""
        while True:
            try:
                item = q.get(timeout=_CONSUMER_IDLE_TIMEOUT)
            except queue.Empty:
                if stop_event.is_set() and q.empty():
                    return
                continue
            batch: list[tuple[bytes, float, int]] = []
            stop = False
            while True:
                if item is _SHUTDOWN:
                    stop = True
                    break
                if isinstance(item, _Barrier):
                    if batch:
                        self._deliver(batch)
                        batch = []
                    item.event.set()
                else:
                    batch.append(item)
                    if len(batch) >= self._batch_size:
                        self._deliver(batch)
                        batch = []
                try:
                    item = q.get_nowait()
                except queue.Empty:
                    break
            if batch:
                self._deliver(batch)
            if stop:
                return

    def _deliver(self, batch: list[tuple[bytes, float, int]]) -> None:
        callback = self._callback
        errors = 0
        for raw, ts, wirelen in batch:
            try:
                callback(raw, ts, wirelen)
            except Exception:
                # 单包解析失败只计数，消费者必须继续工作。
                errors += 1
        if errors:
            with self._lock:
                self._callback_errors += errors

    def _request_consumer_stop(self) -> None:
        """非阻塞地请求消费者退出（已入队的包仍会被处理）。"""
        with self._lock:
            q = self._queue
            stop_event = self._consumer_stop
        if stop_event is not None:
            stop_event.set()
        if q is not None:
            try:
                q.put_nowait(_SHUTDOWN)
            except queue.Full:
                pass

    def _shutdown_consumer(self, timeout: float = 3.0) -> None:
        with self._lock:
            q = self._queue
            consumer = self._consumer
            stop_event = self._consumer_stop
            self._queue = None
            self._consumer = None
            self._consumer_stop = None
        if stop_event is not None:
            stop_event.set()
        if q is not None:
            try:
                q.put_nowait(_SHUTDOWN)
            except queue.Full:
                pass
        if consumer is not None and consumer is not threading.current_thread():
            consumer.join(timeout)
            if consumer.is_alive():
                with self._lock:
                    # 保留引用，便于 /api/status 暴露真实存活状态。
                    self._consumer = consumer
                    message = "数据包解析线程未能在超时内退出。"
                    self._warning = f"{self._warning} {message}".strip() if self._warning else message

    def _flush_pipeline(self, timeout: float) -> None:
        """等待启动阶段已入队的包处理完毕（有界等待，不阻塞正常运行）。"""
        with self._lock:
            q = self._queue
            consumer = self._consumer
        if q is None or consumer is None or not consumer.is_alive():
            return
        barrier = _Barrier()
        try:
            q.put_nowait(barrier)
        except queue.Full:
            return
        barrier.event.wait(timeout)

    # -- 回调 ---------------------------------------------------------------
    def _on_scapy_packet(self, packet: Any) -> None:
        """Npcap 回调线程：只取字节、截断并入队，绝不做解析或等待。"""
        with self._lock:
            if not self._running:
                return
            snaplen = max(1, int(self._snaplen))
            q = self._queue
        try:
            raw = bytes(packet)
            ts = float(getattr(packet, "time", 0) or time.time())
            wirelen = int(getattr(packet, "wirelen", 0) or 0)
        except Exception:
            return
        if not raw or q is None:
            return
        # 驱动不支持 snaplen 时也统一在回调边界截断，解析器只会看到允许的长度。
        raw = raw[:snaplen]
        try:
            q.put_nowait((raw, ts, wirelen))
        except queue.Full:
            # 队列满时宁可丢弃也不阻塞抓包线程，丢弃量通过 info() 暴露。
            with self._lock:
                self._dropped_by_app += 1

    def _describe_interface(self, name: str) -> str:
        if not name:
            return ""
        try:
            mods = _load_scapy()
            for iface in mods["get_working_ifaces"]():
                if getattr(iface, "name", "") == name:
                    return getattr(iface, "description", "") or name
        except Exception:
            pass
        return name

    # -- 状态 ---------------------------------------------------------------
    def info(self) -> dict[str, Any]:
        with self._lock:
            running = self._running
            sniffers = list(self._sniffers)
            if not sniffers and self._sniffer is not None:
                sniffers = [self._sniffer]
            error = self._error
            warning = self._warning
            q = self._queue
            consumer = self._consumer
            details = list(self._interface_details)
            payload = {
                "running": running,
                "interface": self._interface,
                "interface_description": self._interface_description,
                "interfaces": details,
                "interface_count": len(details),
                "bpf": self._bpf,
                "promiscuous": self._promiscuous,
                "snaplen": self._snaplen,
                "started_at": self._started_at,
                "error": error,
                "warning": warning,
                "selected_by": self._selected_by,
                "auto": self._auto,
                "dropped_by_app": self._dropped_by_app,
                "callback_errors": self._callback_errors,
                "queue_depth": q.qsize() if q is not None else 0,
                "queue_capacity": self._queue_size,
                "consumer_alive": bool(consumer is not None and consumer.is_alive()),
            }

        if running and sniffers:
            failed = False
            for sniffer in sniffers:
                async_error = getattr(sniffer, "exception", None)
                if async_error is not None:
                    failed = True
                    message = friendly_error(async_error)
                    break
                thread = getattr(sniffer, "thread", None)
                if thread is not None and not thread.is_alive():
                    failed = True
                    message = "抓包线程意外退出，请重新选择网卡后开始抓包。"
                    break
            if failed:
                with self._lock:
                    self._running = False
                    self._sniffer = None
                    self._sniffers = []
                    self._error = message
                self._request_consumer_stop()
                return self.info()
        return payload
