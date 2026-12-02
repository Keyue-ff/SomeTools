"""本地 DNS 解析历史：从抓到的 DNS 应答里积累"域名 ↔ IP"的对应关系。

为什么需要
----------
IP 归属查询只能回答"这个 IP 是谁注册的"，回答不了"这个域名过去解析到过
哪些 IP"。而后者才是溯源的关键一环：

- **域名是攻击者的锚点**。轮换 IP 换域名很麻烦，只换 IP 不换域名很常见。
  知道"这个域名还解析到过那些 IP"，就能把散落的 IP 重新串起来。
- **共享主机要排除**。CDN、虚拟主机的 IP 背后有几十个域名，
  "这些 IP 解析到过同一个域名"不能直接当成同一个人。

为什么不接外部被动 DNS 服务
---------------------------
公共被动 DNS（SecurityTrails、VirusTotal 等）都要 key、有额度、会把域名
查询发出去。本模块**完全本地**：

- 不发起任何外部请求，**断网可用**；
- 不需要 key，**不消耗额度**；
- 数据只在本机，且只有"本机抓到过的解析"。

代价要说清楚：视野只覆盖**这台机器抓包期间**看到的解析，
不是全网历史。但它会随时间积累，且可以持久化。

这个"本地被动 DNS"不是完整替代品，而是**零成本、零依赖的第一层线索**。
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .config import BASE_DIR

#: 默认缓存文件位置（项目下的 cache/ 目录）
DEFAULT_HISTORY_PATH = BASE_DIR / "cache" / "dns_history.json"

#: 域名 → IP 的映射上限
MAX_DOMAIN_ENTRIES = 20000
#: IP → 域名的映射上限
MAX_IP_ENTRIES = 20000
#: 单个域名最多记多少个 IP
MAX_IPS_PER_DOMAIN = 64
#: 单个 IP 最多记多少个域名
MAX_DOMAINS_PER_IP = 64
#: 记录保留时长（秒）—— 半年
RETENTION_SECONDS = 180 * 24 * 3600


def _clean(value: Any, limit: int = 255) -> str:
    text = str(value or "").strip().lower()
    return text[:limit]


class DnsHistory:
    """域名 ↔ IP 解析历史，线程安全、有界、可持久化。"""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        max_domains: int = MAX_DOMAIN_ENTRIES,
        max_ips: int = MAX_IP_ENTRIES,
    ) -> None:
        self._lock = threading.RLock()
        self._path = Path(path) if path is not None else None
        self._max_domains = max(100, int(max_domains))
        self._max_ips = max(100, int(max_ips))
        # 域名 → {ip: 最后出现时间}；OrderedDict 让容量淘汰是 O(1)
        self._domains: "OrderedDict[str, dict[str, float]]" = OrderedDict()
        # IP → {域名: 最后出现时间}
        self._ips: "OrderedDict[str, dict[str, float]]" = OrderedDict()
        self._dirty = False
        self._last_save = 0.0
        self.total_learned = 0
        #: 距离上次保留期清理过了多少条 —— 清理是全表扫描，不能每次 learn 都做
        self._since_sweep = 0

    # -- 写入 ---------------------------------------------------------------
    def learn(self, domain: Any, ip: Any, ts: float = 0.0) -> bool:
        """记一次解析：``domain`` 解析到了 ``ip``。

        :return: 是否真的记下了新信息。
        """
        name = _clean(domain)
        address = _clean(ip)
        if not name or not address:
            return False
        if "." not in name or name.endswith("."):
            return False
        try:
            stamp = float(ts) if ts else time.time()
        except (TypeError, ValueError):
            stamp = time.time()
        with self._lock:
            bucket = self._domains.get(name)
            if bucket is None:
                bucket = {}
                self._domains[name] = bucket
            else:
                self._domains.move_to_end(name)
            known = address in bucket
            bucket[address] = stamp
            if len(bucket) > MAX_IPS_PER_DOMAIN:
                # 保留最近出现的
                oldest = sorted(bucket.items(), key=lambda item: item[1])[: len(bucket) - MAX_IPS_PER_DOMAIN]
                for key, _value in oldest:
                    bucket.pop(key, None)

            reverse = self._ips.get(address)
            if reverse is None:
                reverse = {}
                self._ips[address] = reverse
            else:
                self._ips.move_to_end(address)
            reverse[name] = stamp
            if len(reverse) > MAX_DOMAINS_PER_IP:
                oldest = sorted(reverse.items(), key=lambda item: item[1])[: len(reverse) - MAX_DOMAINS_PER_IP]
                for key, _value in oldest:
                    reverse.pop(key, None)

            # 容量淘汰：OrderedDict 的头部就是最久未出现的
            while len(self._domains) > self._max_domains:
                self._domains.popitem(last=False)
            while len(self._ips) > self._max_ips:
                self._ips.popitem(last=False)

            # 保留期清理是全表扫描，不能放在每次 learn 的热路径上
            self._since_sweep += 1
            if self._since_sweep >= 256:
                self._since_sweep = 0
                self._prune_locked(stamp)

            self._dirty = True
            self.total_learned += 1
            return not known

    def _prune_locked(self, now: float) -> None:
        """按保留期清理过期条目。"""
        cutoff = now - RETENTION_SECONDS
        for name in [k for k, v in self._domains.items() if not v or max(v.values(), default=0.0) < cutoff]:
            self._domains.pop(name, None)
        for address in [k for k, v in self._ips.items() if not v or max(v.values(), default=0.0) < cutoff]:
            self._ips.pop(address, None)

    # -- 读取 ---------------------------------------------------------------
    def domains_for(self, ip: Any) -> list[str]:
        """这个 IP 解析到过哪些域名。"""
        address = _clean(ip)
        if not address:
            return []
        with self._lock:
            bucket = self._ips.get(address)
            if not bucket:
                return []
            return sorted(bucket, key=lambda name: bucket[name], reverse=True)

    def ips_for(self, domain: Any) -> list[str]:
        """这个域名解析到过哪些 IP。"""
        name = _clean(domain)
        if not name:
            return []
        with self._lock:
            bucket = self._domains.get(name)
            if not bucket:
                return []
            return sorted(bucket, key=lambda addr: bucket[addr], reverse=True)

    def recent_domains(self, limit: int = 32) -> list[dict[str, Any]]:
        """最近解析过的域名（按最后出现时间倒序）。"""
        with self._lock:
            items = []
            for name, bucket in self._domains.items():
                if not bucket:
                    continue
                newest = max(bucket.values(), default=0.0)
                items.append({
                    "domain": name,
                    "ips": sorted(bucket, key=lambda addr: bucket[addr], reverse=True)[:8],
                    "count": len(bucket),
                    "last_seen": newest,
                })
        items.sort(key=lambda item: item["last_seen"], reverse=True)
        return items[: max(1, int(limit))]

    def shared_ips(self, ip: Any, limit: int = 32) -> list[str]:
        """与该 IP 共享过域名的其它 IP。

        这是"域名 → IP"方向的扩展：一个域名背后出现过的一批 IP，
        往往就是同一个来源换了出口。
        """
        found: dict[str, float] = {}
        with self._lock:
            for name in self.domains_for(ip):
                for address, stamp in self._domains.get(name, {}).items():
                    if address != _clean(ip):
                        found[address] = max(found.get(address, 0.0), stamp)
        ordered = sorted(found.items(), key=lambda item: item[1], reverse=True)
        return [address for address, _stamp in ordered[: max(1, int(limit))]]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "domains": len(self._domains),
                "ips": len(self._ips),
                "links": sum(len(v) for v in self._domains.values()),
                "total_learned": self.total_learned,
            }

    # -- 持久化 -------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        """导出可 JSON 序列化的状态。"""
        with self._lock:
            return {
                "version": 1,
                "domains": {
                    name: {address: round(stamp, 3) for address, stamp in bucket.items()}
                    for name, bucket in self._domains.items()
                },
                "ips": {
                    address: {name: round(stamp, 3) for name, stamp in bucket.items()}
                    for address, bucket in self._ips.items()
                },
                "total_learned": self.total_learned,
            }

    def restore(self, data: Any) -> bool:
        """从快照恢复。"""
        if not isinstance(data, dict):
            return False
        domains = data.get("domains")
        ips = data.get("ips")
        if not isinstance(domains, dict) or not isinstance(ips, dict):
            return False
        with self._lock:
            self._domains = OrderedDict(
                (name, bucket)
                for name, bucket in (
                    (
                        _clean(name),
                        {_clean(addr): float(stamp) for addr, stamp in bucket.items()},
                    )
                    for name, bucket in domains.items()
                    if isinstance(bucket, dict)
                )
            )
            self._ips = OrderedDict(
                (address, bucket)
                for address, bucket in (
                    (
                        _clean(addr),
                        {_clean(name): float(stamp) for name, stamp in bucket.items()},
                    )
                    for addr, bucket in ips.items()
                    if isinstance(bucket, dict)
                )
            )
            try:
                self.total_learned = int(data.get("total_learned") or 0)
            except (TypeError, ValueError):
                self.total_learned = 0
            self._prune_locked(time.time())
            self._dirty = False
        return True

    def save(self, path: Path | str | None = None) -> bool:
        """写盘（原子替换）。失败返回 False，不影响抓包主流程。"""
        target = Path(path) if path is not None else self._path
        if target is None:
            return False
        payload = self.snapshot()
        temp = target.with_name(target.name + ".tmp")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            temp.write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8"
            )
            os.replace(temp, target)
            with self._lock:
                self._dirty = False
                self._last_save = time.time()
            return True
        except OSError:
            try:
                if temp.exists():
                    temp.unlink()
            except OSError:
                pass
            return False

    def load(self, path: Path | str | None = None) -> bool:
        """从磁盘恢复。"""
        target = Path(path) if path is not None else self._path
        if target is None or not target.is_file():
            return False
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            return False
        return self.restore(data)

    def clear(self) -> int:
        with self._lock:
            count = len(self._domains)
            self._domains.clear()
            self._ips.clear()
            self.total_learned = 0
            self._dirty = True
        return count
