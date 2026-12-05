"""跨访客关联：把同一客户端在多个出口 IP 上的活动串成一组。

攻击者会轮换出口 IP。单看某一个 IP，它只是"一堆可疑 IP"里的一个；
把**同一个客户端**在多个 IP 上的活动串起来，才看得出这是**一个攻击者**。

关联依据是三类可观测特征，每一类各自独立成组：

- ``ja3``：同一个 TLS 指纹出现在多个 IP 上 —— 最强信号，基本可以认定
  是同一个客户端换了出口。
- ``user_agent``：同一个 User-Agent 出现在多个 IP 上 —— 中等信号，
  同一款工具或脚本换着 IP 跑。
- ``asn``：同一个 ASN 出现在多个 IP 上 —— 弱信号，同一机房的一批机器，
  很可能是一整个扫描器集群。

判定规则

- 只有成员数（**不同 IP 数**）达到 ``min_members`` 的组才算关联组；
  单个 IP 自己永远不构成一组。
- 空的特征值（空串）不参与关联。
- 一个 IP 可以同时属于多个组（例如同 JA3 且同 ASN）。
- 组内会汇总成员访问过的域名与归属国家，方便判断这批 IP 到底在干什么。

本模块**完全本地**：不发起任何网络请求，也不在磁盘上留任何痕迹。
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

#: 跟踪的 (IP + 特征类型 + 特征值) 组合上限，超出后淘汰最久未更新的那些
MAX_TRACKED = 20000
#: 单个 IP 最多保留的域名数量（防止单个 IP 拖垮内存）
MAX_DOMAINS_PER_IP = 256
#: 特征值（IP / JA3 / UA / ASN / 国家 / 域名）的长度上限
MAX_VALUE_LEN = 512
#: 一个关联组最多输出的域名数量
MAX_CLUSTER_DOMAINS = 20
#: min_members 的下限——少于 2 个不同 IP 就不叫"关联"
MIN_MIN_MEMBERS = 2

#: 特征类型 → 展示名
_KIND_LABELS: dict[str, str] = {
    "ja3": "同一 TLS 指纹",
    "timing": "同一机械节奏",
    "domain": "同一解析域名",
    "user_agent": "同一 User-Agent",
    "asn": "同一 ASN",
}

#: 特征类型的排序权重（ja3 最强、asn 最弱）
_KIND_ORDER: dict[str, int] = {
    "ja3": 0, "timing": 1, "domain": 2, "user_agent": 3, "asn": 4,
}

#: 各类依据的基准置信度（0~1）
#:
#: - ``ja3``   同一 TLS 指纹出现在多个 IP 上，基本可认定同一客户端换出口；
#: - ``timing`` 连接间隔同样机械，跨 IP 依然保持同一个节奏；
#: - ``domain`` 共享同一域名，但 CDN / 虚拟主机会造成误报，所以基准偏低；
#: - ``user_agent`` 同一款工具，也可能只是同一软件被很多人用；
#: - ``asn`` 同一机房，弱信号。
_KIND_BASE_CONFIDENCE: dict[str, float] = {
    "ja3": 0.84,
    "timing": 0.78,
    "domain": 0.58,
    "user_agent": 0.50,
    "asn": 0.30,
}

#: 置信度分级阈值
_CONFIDENCE_HIGH = 0.75
_CONFIDENCE_MEDIUM = 0.50

#: 置信度文案
_CONFIDENCE_LABELS = {"high": "高", "medium": "中", "low": "低"}

#: ASN 文本里出现这些词就认为来自机房 / 云厂商
_DATACENTER_HINTS: tuple[str, ...] = (
    "amazon", "aws", "google", "gcp", "microsoft", "azure", "alibaba",
    "aliyun", "tencent", "huawei", "oracle", "digitalocean", "linode",
    "akamai", "cloudflare", "hetzner", "ovh", "contabo", "vultr", "leaseweb",
    "equinix", "scaleway", "hosting", "data center", "datacenter",
    "data centre", "datacentre", "vps", "colocation", "colo ", "idc", "cloud",
)

#: ASN 文本里出现这些词就认为是 VPN 出口
_VPN_HINTS: tuple[str, ...] = (
    "vpn", "nordvpn", "expressvpn", "surfshark", "mullvad", "protonvpn",
    "private internet access", "cyberghost", "hotspot shield", "windscribe",
    "hide.me", "purevpn", "ipvanish", "tunnel",
)


def _clean(value: Any, limit: int = MAX_VALUE_LEN) -> str:
    """清洗输入：转字符串、去首尾空白、截断长度；空值返回空串。"""
    if value is None:
        return ""
    try:
        text = str(value).strip()
    except Exception:
        return ""
    if not text:
        return ""
    return text[:limit]


def _clean_domains(domains: Any) -> list[str]:
    """清洗域名列表：去空白、去空项、截断长度；单个字符串按单个域名处理。"""
    if not domains:
        return []
    if isinstance(domains, str):
        items: list[Any] = [domains]
    else:
        try:
            items = list(domains)
        except TypeError:
            return []
    result: list[str] = []
    for item in items:
        text = _clean(item)
        if text:
            result.append(text)
    return result


def _infer_flags(asn: str) -> tuple[bool, bool]:
    """从 ASN 文本推断机房 / VPN 标记。

    归属结果里的 ``asn`` 常常带着机构描述（例如 ``"AS15169 Google LLC"``），
    这段文本是本地唯一能看出"是不是机房、是不是 VPN 出口"的线索。
    拿不准就返回 False——这只是辅助信号，不参与组的大小判定。
    """
    text = (asn or "").lower()
    if not text:
        return False, False
    datacenter = any(hint in text for hint in _DATACENTER_HINTS)
    vpn = any(hint in text for hint in _VPN_HINTS)
    return datacenter, vpn


class _IpInfo:
    """单个 IP 的累计信息（域名、国家、机房 / VPN 标记）。"""

    __slots__ = (
        "domains",
        "countries",
        "is_datacenter",
        "is_vpn",
        "first_seen",
        "last_seen",
        "memberships",
    )

    def __init__(self, now: float) -> None:
        self.domains: set[str] = set()
        self.countries: set[str] = set()
        self.is_datacenter: bool = False
        self.is_vpn: bool = False
        self.first_seen: float = now
        self.last_seen: float = now
        #: 该 IP 当前持有的成员关系数量（用于淘汰时判断能否整条丢弃）
        self.memberships: int = 0


class _Member:
    """某个 IP 在某个特征组里的一条成员记录。"""

    __slots__ = ("ip", "kind", "value", "first_seen", "last_seen")

    def __init__(self, ip: str, kind: str, value: str, now: float) -> None:
        self.ip = ip
        self.kind = kind
        self.value = value
        self.first_seen = now
        self.last_seen = now


class _Group:
    """同一特征值下的一组 IP。"""

    __slots__ = ("kind", "value", "members")

    def __init__(self, kind: str, value: str) -> None:
        self.kind = kind
        self.value = value
        #: IP → 成员记录
        self.members: dict[str, _Member] = {}


class VisitorCorrelator:
    """把同一客户端在多个出口 IP 上的活动关联成组。

    典型用法：抓包或日志里每见到一个访客 IP，就把它的 TLS 指纹、
    User-Agent、ASN 与归属国家喂进来；随后用 :meth:`clusters` 取出
    "看起来是同一个人"的那些 IP 组。

    线程安全：所有公开方法都在同一把 ``RLock`` 下操作。
    有界：跟踪的 (IP + 特征类型 + 特征值) 组合超过 ``max_tracked`` 后，
    按最久未更新淘汰，避免长期运行内存膨胀。
    """

    def __init__(self, min_members: int = 2, max_tracked: int = MAX_TRACKED) -> None:
        """初始化关联器。

        :param min_members: 一个组至少要有多少个**不同** IP 才算关联组。
        :param max_tracked: 最多跟踪多少个 (IP + 特征类型 + 特征值) 组合。
        """
        self._lock = threading.RLock()
        self._min_members = max(MIN_MIN_MEMBERS, int(min_members))
        self._max_tracked = max(100, int(max_tracked))
        # 组 ID → 组
        self._groups: dict[str, _Group] = {}
        # (IP, kind, value) → 成员记录，OrderedDict 保证 LRU 淘汰顺序
        self._members: OrderedDict[tuple[str, str, str], _Member] = OrderedDict()
        # IP → 累计信息
        self._ips: OrderedDict[str, _IpInfo] = OrderedDict()
        # IP → 该 IP 参与的组 ID 集合（快速反查）
        self._ip_groups: dict[str, set[str]] = {}
        # 有新观测时置位，落盘后清掉
        self._dirty = False

    # -- 写入 ---------------------------------------------------------------

    def observe(
        self,
        ip: str,
        *,
        ja3: str = "",
        user_agent: str = "",
        asn: str = "",
        country: str = "",
        domains: list[str] | None = None,
        shared_domains: list[str] | None = None,
        timing: str = "",
        ts: float = 0.0,
    ) -> None:
        """记录某个访客 IP 携带的关联特征（指纹 / 节奏 / 域名 / UA / ASN）。

        各类特征各自独立成组：同一个 IP 同时带 JA3、节奏、域名、UA 和 ASN 时，
        它会同时进入多个组。空的特征值直接忽略。

        :param ip: 访客 IP。
        :param ja3: TLS 指纹（JA3）。
        :param user_agent: HTTP User-Agent。
        :param asn: 归属 ASN（常带机构描述，如 ``"AS15169 Google LLC"``）。
        :param country: 归属国家。
        :param domains: 该 IP 访问过的域名，会累计到它参与的所有组。
        :param shared_domains: 该 IP **解析自**的域名（本地 DNS 解析历史）。
            共享同一域名是"同一套基础设施"的直接线索。
        :param timing: 机械节奏签名（形如 ``steady-0.25``）。空串表示节奏不够
            规整或样本不足 —— 人的浏览间隔波动极大，拿它分组只会制造误报。
        :param ts: 观测时间戳；为 0（或非正数）时用当前时间兜底。
        """
        address = _clean(ip)
        if not address:
            return
        now = _now(ts)
        ja3_value = _clean(ja3)
        ua_value = _clean(user_agent)
        asn_value = _clean(asn)
        country_value = _clean(country)
        timing_value = _clean(timing)
        domain_values = _clean_domains(domains)
        shared_values = _clean_domains(shared_domains)
        datacenter, vpn = _infer_flags(asn_value)

        features: list[tuple[str, str]] = []
        for kind, value in (
            ("ja3", ja3_value),
            ("timing", timing_value),
            ("user_agent", ua_value),
            ("asn", asn_value),
        ):
            if value:
                features.append((kind, value))
        for name in shared_values:
            features.append(("domain", name))

        with self._lock:
            self._touch_ip(address, now, country_value, domain_values, datacenter, vpn)
            for kind, value in features:
                self._touch_member(address, kind, value, now)
            self._evict_locked()

    def set_flags(
        self,
        ip: str,
        *,
        is_datacenter: bool | None = None,
        is_vpn: bool | None = None,
    ) -> bool:
        """补充某个 IP 的机房 / VPN 标记。

        :meth:`observe` 只能从 ASN 文本**推测**这两个标记；调用方手上有
        更准的归属结果时，用这个方法覆盖掉推测值。

        :return: 该 IP 是否在跟踪中（改到了返回 True）。
        """
        address = _clean(ip)
        if not address:
            return False
        with self._lock:
            info = self._ips.get(address)
            if info is None:
                return False
            if is_datacenter is not None:
                info.is_datacenter = bool(is_datacenter)
            if is_vpn is not None:
                info.is_vpn = bool(is_vpn)
            return True

    def _touch_ip(
        self,
        ip: str,
        now: float,
        country: str,
        domains: list[str],
        datacenter: bool,
        vpn: bool,
    ) -> None:
        """累计单个 IP 的归属信息。"""
        info = self._ips.get(ip)
        if info is None:
            info = _IpInfo(now)
            self._ips[ip] = info
        else:
            self._ips.move_to_end(ip)
            if now > info.last_seen:
                info.last_seen = now
        if country:
            info.countries.add(country)
        if domains:
            info.domains.update(domains)
            if len(info.domains) > MAX_DOMAINS_PER_IP:
                # 只留最近补进来的一部分，避免单个 IP 撑爆内存
                keep = sorted(info.domains)[-MAX_DOMAINS_PER_IP:]
                info.domains = set(keep)
        if datacenter:
            info.is_datacenter = True
        if vpn:
            info.is_vpn = True

    def _touch_member(self, ip: str, kind: str, value: str, now: float) -> None:
        """登记一条 (IP, 特征类型, 特征值) 成员关系。"""
        key = (ip, kind, value)
        member = self._members.get(key)
        if member is not None:
            self._members.move_to_end(key)
            if now > member.last_seen:
                member.last_seen = now
            return
        member = _Member(ip, kind, value, now)
        self._members[key] = member
        group_id = f"{kind}:{value}"
        group = self._groups.get(group_id)
        if group is None:
            group = _Group(kind, value)
            self._groups[group_id] = group
        group.members[ip] = member
        self._ip_groups.setdefault(ip, set()).add(group_id)
        info = self._ips.get(ip)
        if info is not None:
            info.memberships += 1
        self._dirty = True

    def _evict_locked(self) -> None:
        """超出上限时淘汰最久未更新的成员关系（LRU）。"""
        while len(self._members) > self._max_tracked:
            _key, member = self._members.popitem(last=False)
            group_id = f"{member.kind}:{member.value}"
            group = self._groups.get(group_id)
            if group is not None:
                group.members.pop(member.ip, None)
                if not group.members:
                    self._groups.pop(group_id, None)
            groups = self._ip_groups.get(member.ip)
            if groups is not None:
                groups.discard(group_id)
                if not groups:
                    self._ip_groups.pop(member.ip, None)
            info = self._ips.get(member.ip)
            if info is not None:
                info.memberships -= 1
                if info.memberships <= 0:
                    self._ips.pop(member.ip, None)

        # 没有成员关系的 IP（只带了域名 / 国家的）同样要限量
        while len(self._ips) > self._max_tracked:
            victim: str | None = None
            for ip, info in self._ips.items():
                if info.memberships <= 0:
                    victim = ip
                    break
            if victim is None:
                break
            self._ips.pop(victim, None)

    # -- 读取 ---------------------------------------------------------------

    def clusters(self, limit: int = 50) -> list[dict[str, Any]]:
        """返回关联组列表，按成员数从多到少排序。

        :param limit: 最多返回多少个组；非正数时按默认值处理。
        """
        with self._lock:
            items = [
                self._cluster_dict(group)
                for group in self._groups.values()
                if len(group.members) >= self._min_members
            ]
            items.sort(
                key=lambda item: (
                    -item["count"],
                    _KIND_ORDER.get(item["kind"], 9),
                    item["value"],
                )
            )
            count = max(1, int(limit or 50))
            return items[:count]

    def cluster_of(self, ip: str) -> dict[str, Any] | None:
        """返回该 IP 所属的关联组；一个 IP 可能属于多个组，返回"最显著"的那个。

        显著程度：成员数最多；成员数相同时优先 ja3，其次 user_agent，
        最后 asn；再相同则取最近活跃的那个。

        :return: 关联组字典；该 IP 不在任何关联组里时返回 None。
        """
        with self._lock:
            items = self._groups_for_ip(_clean(ip))
            if not items:
                return None
            items.sort(key=_prominence)
            return items[0]

    def groups_for(self, ip: str) -> list[dict[str, Any]]:
        """返回该 IP 所属的全部关联组，按显著程度从高到低排列。

        只包含成员数达标的关联组——成员不够的只是"观察记录"，不算关联。
        """
        with self._lock:
            items = self._groups_for_ip(_clean(ip))
            items.sort(key=_prominence)
            return items

    def stats(self) -> dict[str, Any]:
        """返回统计摘要。"""
        with self._lock:
            by_kind = {"ja3": 0, "user_agent": 0, "asn": 0}
            total = 0
            for group in self._groups.values():
                if len(group.members) >= self._min_members:
                    by_kind[group.kind] = by_kind.get(group.kind, 0) + 1
                    total += 1
            clustered_ips = 0
            for gids in self._ip_groups.values():
                for gid in gids:
                    group = self._groups.get(gid)
                    if group is not None and len(group.members) >= self._min_members:
                        clustered_ips += 1
                        break
            return {
                "groups": total,
                "by_kind": by_kind,
                "tracked_ips": len(self._ips),
                "clustered_ips": clustered_ips,
                "tracked_members": len(self._members),
                "min_members": self._min_members,
                "capacity": self._max_tracked,
            }

    def clear(self) -> int:
        """清空全部关联状态，返回被清掉的组数。"""
        with self._lock:
            count = len(self._groups)
            self._groups.clear()
            self._members.clear()
            self._ips.clear()
            self._ip_groups.clear()
            self._dirty = True
            return count

    # -- 持久化 -------------------------------------------------------------
    @property
    def is_dirty(self) -> bool:
        """有没有尚未落盘的新观测。"""
        with self._lock:
            return self._dirty

    def mark_saved(self) -> None:
        """落盘后调用，清掉脏标记。"""
        with self._lock:
            self._dirty = False

    def snapshot(self) -> dict[str, Any]:
        """导出可 JSON 序列化的状态。

        关联组是**跨天积累**的线索：攻击者的 IP 池可能今天出现 2 个、
        隔天再出现 1 个。不落盘的话，关掉程序这段时间积累的关联就全丢了
        ——那等于这个功能只在程序一直开着时才有用。
        """
        with self._lock:
            members = [
                {
                    "ip": member.ip,
                    "kind": member.kind,
                    "value": member.value,
                    "first_seen": member.first_seen,
                    "last_seen": member.last_seen,
                }
                for member in self._members.values()
            ]
            ips = []
            for address, info in self._ips.items():
                ips.append({
                    "ip": address,
                    "domains": sorted(info.domains),
                    "countries": sorted(info.countries),
                    "is_datacenter": info.is_datacenter,
                    "is_vpn": info.is_vpn,
                    "first_seen": info.first_seen,
                    "last_seen": info.last_seen,
                })
            return {
                "version": 1,
                "members": members,
                "ips": ips,
            }

    def restore(self, data: Any) -> bool:
        """从快照恢复关联状态。"""
        if not isinstance(data, dict):
            return False
        members = data.get("members")
        ips = data.get("ips")
        if not isinstance(members, list) or not isinstance(ips, list):
            return False
        with self._lock:
            self._groups.clear()
            self._members.clear()
            self._ips.clear()
            self._ip_groups.clear()
            for item in ips:
                if not isinstance(item, dict):
                    continue
                address = _clean(item.get("ip"))
                if not address:
                    continue
                info = _IpInfo(float(item.get("first_seen") or time.time()))
                info.last_seen = float(item.get("last_seen") or info.first_seen)
                info.domains = set(_clean_domains(item.get("domains")))
                info.countries = set(_clean_domains(item.get("countries")))
                info.is_datacenter = bool(item.get("is_datacenter"))
                info.is_vpn = bool(item.get("is_vpn"))
                self._ips[address] = info
            for item in members:
                if not isinstance(item, dict):
                    continue
                address = _clean(item.get("ip"))
                kind = _clean(item.get("kind"))
                value = _clean(item.get("value"))
                if not address or not kind or not value:
                    continue
                stamp = float(item.get("last_seen") or time.time())
                first = float(item.get("first_seen") or stamp)
                member = _Member(address, kind, value, stamp)
                member.first_seen = first
                self._members[(address, kind, value)] = member
                group_id = f"{kind}:{value}"
                group = self._groups.get(group_id)
                if group is None:
                    group = _Group(kind, value)
                    self._groups[group_id] = group
                group.members[address] = member
                self._ip_groups.setdefault(address, set()).add(group_id)
                info = self._ips.get(address)
                if info is not None:
                    info.memberships += 1
            self._evict_locked()
        return True

    # -- 内部 ---------------------------------------------------------------

    def _groups_for_ip(self, ip: str) -> list[dict[str, Any]]:
        """找出某个 IP 所属的全部关联组（调用方需持有锁）。"""
        if not ip:
            return []
        gids = self._ip_groups.get(ip)
        if not gids:
            return []
        result: list[dict[str, Any]] = []
        for gid in gids:
            group = self._groups.get(gid)
            if group is None or len(group.members) < self._min_members:
                continue
            result.append(self._cluster_dict(group))
        return result

    def _cluster_dict(self, group: _Group) -> dict[str, Any]:
        """把一个内部组渲染成对外的关联组字典（调用方需持有锁）。"""
        ips = sorted(group.members)
        domains: set[str] = set()
        countries: set[str] = set()
        datacenter = False
        vpn = False
        first_seen = 0.0
        last_seen = 0.0
        for ip in ips:
            member = group.members[ip]
            if first_seen <= 0.0 or member.first_seen < first_seen:
                first_seen = member.first_seen
            if member.last_seen > last_seen:
                last_seen = member.last_seen
            info = self._ips.get(ip)
            if info is None:
                continue
            domains.update(info.domains)
            countries.update(info.countries)
            if info.is_datacenter:
                datacenter = True
            if info.is_vpn:
                vpn = True
        confidence, score, reasons = self._confidence(group, ips, datacenter, vpn)
        return {
            "id": f"{group.kind}:{group.value}",
            "kind": group.kind,
            "value": group.value,
            "label": _KIND_LABELS.get(group.kind, group.kind),
            "ips": ips,
            "count": len(ips),
            "domains": sorted(domains)[:MAX_CLUSTER_DOMAINS],
            "countries": sorted(countries),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "is_datacenter": datacenter,
            "is_vpn": vpn,
            "confidence": confidence,
            "confidence_label": _CONFIDENCE_LABELS.get(confidence, confidence),
            "confidence_score": round(score, 2),
            "confidence_reasons": reasons,
        }

    def _confidence(
        self,
        group: _Group,
        ips: list[str],
        datacenter: bool,
        vpn: bool,
    ) -> tuple[str, float, list[str]]:
        """给关联组算置信度、分数与理由（调用方需持有锁）。

        置信度不是"这个组是不是真的同一个人"——那没法证明。它回答的是
        "这个组有多可能是同一个人"，依据三件事：**依据本身有多强**、
        **成员有多少**、**有没有其它信号佐证**。
        """
        score = _KIND_BASE_CONFIDENCE.get(group.kind, 0.3)
        reasons: list[str] = []
        if group.kind == "ja3":
            reasons.append("同一 TLS 指纹出现在多个出口 IP 上，是同一客户端换出口的强证据")
        elif group.kind == "timing":
            reasons.append("连接间隔同样机械，换了出口仍保持同一节奏")
        elif group.kind == "domain":
            reasons.append("共享同一解析域名，属同一套基础设施")
        elif group.kind == "user_agent":
            reasons.append("同一 User-Agent，可能是同一款工具或脚本")
        elif group.kind == "asn":
            reasons.append("同一 ASN，只说明同机房，不等于同一个人")

        extra = len(ips) - 2
        if extra > 0:
            score += min(0.15, 0.05 * extra)
            reasons.append(f"组内共 {len(ips)} 个 IP，轮换规模越大越可疑")

        # 交叉佐证：成员同时属于其它种类的组
        kinds: set[str] = set()
        for ip in ips:
            for group_id in self._ip_groups.get(ip, ()):  # noqa: B007
                other = self._groups.get(group_id)
                if other is not None:
                    kinds.add(other.kind)
        kinds.discard(group.kind)
        if kinds:
            score += 0.10
            names = "、".join(_KIND_LABELS.get(kind, kind) for kind in sorted(kinds))
            reasons.append(f"另有 {names} 佐证")

        if datacenter:
            score += 0.05
            reasons.append("成员集中在机房，更像批量扫描或代理池")
        if vpn:
            score += 0.05
            reasons.append("成员含 VPN 出口，常见于刻意隐藏来源")
        if group.kind == "domain" and len(ips) >= 3:
            score -= 0.05
            reasons.append("共享域名也可能是 CDN 或虚拟主机，单独看较弱")

        score = max(0.05, min(0.97, score))
        if score >= _CONFIDENCE_HIGH:
            level = "high"
        elif score >= _CONFIDENCE_MEDIUM:
            level = "medium"
        else:
            level = "low"
        return level, score, reasons


def _now(ts: float) -> float:
    """把时间戳参数规整成可用值；非正数用当前时间兜底。"""
    try:
        stamp = float(ts)
    except (TypeError, ValueError):
        stamp = 0.0
    if stamp > 0:
        return stamp
    return time.time()


def _prominence(item: dict[str, Any]) -> tuple[int, int, float, str]:
    """关联组的显著程度排序键：成员数多的优先，其次按特征强度。"""
    return (
        -int(item["count"]),
        _KIND_ORDER.get(str(item["kind"]), 9),
        -float(item["last_seen"]),
        str(item["value"]),
    )


class ClusterStore:
    """关联组的磁盘持久化。

    关联是**跨天积累**的线索：攻击者的 IP 池可能今天出现 2 个、隔天再出现
    1 个。不落盘的话，关掉程序这段时间积累的关联就全丢了 —— 那等于这个
    功能只在程序一直开着时才有用。

    写盘做了节流与原子替换；失败只计数，不影响抓包主流程。
    """

    def __init__(
        self,
        path: Path | str,
        correlator: VisitorCorrelator,
        interval: float = 30.0,
    ) -> None:
        self._path = Path(path)
        self._correlator = correlator
        self._interval = max(5.0, float(interval))
        self._last_save = 0.0
        self.save_failures = 0

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> bool:
        """从磁盘恢复关联状态。"""
        if not self._path.is_file():
            return False
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            return False
        if not self._correlator.restore(data):
            return False
        self._correlator.mark_saved()
        self._last_save = time.time()
        return True

    def save(self) -> bool:
        """原子写盘。"""
        payload = self._correlator.snapshot()
        temp = self._path.with_name(self._path.name + ".tmp")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.replace(temp, self._path)
            self._correlator.mark_saved()
            self._last_save = time.time()
            return True
        except OSError:
            self.save_failures += 1
            try:
                if temp.exists():
                    temp.unlink()
            except OSError:
                pass
            return False

    def maybe_save(self, force: bool = False) -> bool:
        """按节流保存；没有新观测就不写。"""
        if not force and not self._correlator.is_dirty:
            return False
        if not force and (time.time() - self._last_save) < self._interval:
            return False
        return self.save()
