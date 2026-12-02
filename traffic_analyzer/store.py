"""有界、线程安全的数据包存储与统计。"""

from __future__ import annotations

import collections
import math
import threading
import time
from typing import Any, Callable, Iterable

RATE_WINDOW_SECONDS = 5.0
RATE_KEEP_SECONDS = 12.0
TREND_KEEP_SECONDS = 120


def _summary(record: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if not k.startswith("_")}


class PacketStore:
    """环形缓冲区：只保留最近 capacity 条记录，原始字节按上限截断。"""

    def __init__(self, capacity: int = 5000, raw_limit: int = 4096) -> None:
        self.capacity = max(1, int(capacity))
        self.raw_limit = max(64, int(raw_limit))
        self._lock = threading.RLock()
        self._packets: collections.deque[dict[str, Any]] = collections.deque()
        self._next_id = 1
        self.total_captured = 0
        self.total_dropped = 0
        self.total_bytes = 0
        self.total_parse_errors = 0
        self._protocol_counts: collections.Counter[str] = collections.Counter()
        self._app_counts: collections.Counter[str] = collections.Counter()
        # 每秒一个桶：[秒级时间戳, 包数, 字节数]，最多保留 12 个桶
        self._rate: collections.deque[list[float]] = collections.deque()
        # 120 秒趋势桶，同样以 monotonic 秒聚合：[秒级时间戳, 包数, 字节数]
        self._trend: collections.deque[list[float]] = collections.deque()
        self._first_packet_at = 0.0
        self._last_packet_at = 0.0
        self._linktype: int | None = None
        # 缓冲中出现过的全部链路层类型，用于发现混合链路层
        self._linktypes: set[int] = set()

    # -- 写入 ---------------------------------------------------------------
    def add(self, record: dict[str, Any], raw: bytes, count_rate: bool = True) -> int:
        """写入一条记录。

        count_rate=False 用于导入历史数据：仍计入总量与协议统计，但不进入
        当前速率窗口和趋势桶，避免历史包把实时曲线拉高。
        """
        with self._lock:
            return self._add_locked(record, raw, count_rate)

    def add_many(
        self,
        items: Iterable[tuple[dict[str, Any], bytes]],
        count_rate: bool = True,
    ) -> list[int]:
        """在一次持锁内批量写入 [(record, raw), ...]，返回按顺序分配的 id。

        与逐条调用 add 的行为完全一致（id 单调、容量淘汰、统计与速率/趋势），
        只是把锁开销从每包一次降到每批一次。
        """
        ids: list[int] = []
        with self._lock:
            for record, raw in items:
                ids.append(self._add_locked(record, raw, count_rate))
        return ids

    def _add_locked(
        self,
        record: dict[str, Any],
        raw: bytes,
        count_rate: bool = True,
    ) -> int:
        record_id = self._next_id
        self._next_id += 1
        record["id"] = record_id

        kept = bytes(raw[:self.raw_limit])
        record["_raw"] = kept
        record["raw_truncated"] = len(kept) < len(raw)
        record["raw_size"] = len(raw)

        if len(self._packets) >= self.capacity:
            self._packets.popleft()
            self.total_dropped += 1
        self._packets.append(record)

        self.total_captured += 1
        self.total_bytes += record.get("length") or len(raw)
        protocol = record.get("protocol") or "未知"
        self._protocol_counts[protocol] += 1
        app = record.get("app") or "—"
        if app != "—":
            self._app_counts[app] += 1

        now_mono = time.monotonic()
        now_wall = record.get("ts") or time.time()
        if not self._first_packet_at:
            self._first_packet_at = now_wall
        self._last_packet_at = now_wall
        try:
            packet_linktype = int(record.get("linktype") or 0)
        except (TypeError, ValueError):
            packet_linktype = 0
        self._linktypes.add(packet_linktype)
        if count_rate:
            size = max(0, int(record.get("length") or 0))
            bucket = float(math.floor(now_mono))
            if self._rate and self._rate[-1][0] == bucket:
                self._rate[-1][1] += 1
                self._rate[-1][2] += size
            else:
                self._rate.append([bucket, 1, size])
            self._prune_rate(now_mono)
            if self._trend and self._trend[-1][0] == bucket:
                self._trend[-1][1] += 1
                self._trend[-1][2] += size
            else:
                self._trend.append([bucket, 1, size])
            self._prune_trend(now_mono)
        if self._linktype is None:
            self._linktype = packet_linktype
        return record_id

    def count_parse_error(self) -> None:
        with self._lock:
            self.total_parse_errors += 1

    # -- 读取 ---------------------------------------------------------------
    def __len__(self) -> int:
        with self._lock:
            return len(self._packets)

    def last_id(self) -> int:
        with self._lock:
            return self._next_id - 1

    def linktype(self) -> int:
        with self._lock:
            return 1 if self._linktype is None else self._linktype

    def linktypes(self) -> list[int]:
        """缓冲中出现过的链路层类型（升序），用于识别混合链路层。"""
        with self._lock:
            return sorted(self._linktypes)

    def reset_linktype(self) -> None:
        """新抓包会话开始时调用，让下一个数据包重新确定链路层类型。"""
        with self._lock:
            self._linktype = None

    def get(self, record_id: int) -> tuple[dict[str, Any], bytes] | None:
        """按 id 取一条记录。

        缓冲区里的 id 始终是连续递增的（先进先出淘汰不会打断连续性），
        因此可以直接用偏移量定位，避免在最多 20 万条的队列里线性扫描。
        """
        with self._lock:
            if not self._packets:
                return None
            first_id = self._packets[0]["id"]
            offset = int(record_id) - first_id
            if 0 <= offset < len(self._packets):
                record = self._packets[offset]
                if record["id"] == record_id:
                    return _summary(record), record.get("_raw", b"")
                return None
            # 理论上不可达：id 连续时偏移一定命中。保底线性查找，避免极端情况返回错误结果。
            for record in self._packets:
                if record["id"] == record_id:
                    return _summary(record), record.get("_raw", b"")
            return None

    def list_after(
        self,
        after_id: int = 0,
        limit: int = 200,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """返回 id > after_id 的匹配记录，以及本次扫描到的最新 id。"""
        limit = max(1, int(limit))
        with self._lock:
            packets = list(self._packets)
        items: list[dict[str, Any]] = []
        scanned = int(after_id)
        for record in packets:
            record_id = record["id"]
            if record_id <= after_id:
                continue
            scanned = record_id
            if predicate is not None and not predicate(record):
                continue
            items.append(_summary(record))
            if len(items) >= limit:
                break
        return items, scanned

    def list_latest(
        self,
        limit: int = 500,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """返回缓冲中最近的若干条匹配记录（按 id 升序）。"""
        limit = max(1, int(limit))
        with self._lock:
            packets = list(self._packets)
            newest = self._next_id - 1
        picked: list[dict[str, Any]] = []
        for record in reversed(packets):
            if predicate is not None and not predicate(record):
                continue
            picked.append(_summary(record))
            if len(picked) >= limit:
                break
        picked.reverse()
        return picked, newest

    def iter_all(self, predicate: Callable[[dict[str, Any]], bool] | None = None) -> Iterable[dict[str, Any]]:
        with self._lock:
            packets = list(self._packets)
        for record in packets:
            if predicate is not None and not predicate(record):
                continue
            yield record

    def clear(self) -> int:
        with self._lock:
            count = len(self._packets)
            self._packets.clear()
            self._protocol_counts.clear()
            self._app_counts.clear()
            self._rate.clear()
            self._trend.clear()
            self.total_captured = 0
            self.total_dropped = 0
            self.total_bytes = 0
            self.total_parse_errors = 0
            self._first_packet_at = 0.0
            self._last_packet_at = 0.0
            self._linktype = None
            self._linktypes.clear()
            # _next_id 保持单调，避免前端 after_id 回退后漏包
            return count

    def set_capacity(self, capacity: int) -> int:
        """运行时调整保留条数；主动缩减不计入缓冲移出统计。"""
        new_capacity = max(1, min(200000, int(capacity)))
        with self._lock:
            self.capacity = new_capacity
            while len(self._packets) > new_capacity:
                self._packets.popleft()
            return self.capacity

    # -- 统计 ---------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            self._prune_rate(now)
            packets_per_second = 0.0
            bytes_per_second = 0.0
            if self._rate:
                cutoff = now - RATE_WINDOW_SECONDS
                count = 0
                total = 0
                for bucket in reversed(self._rate):
                    if bucket[0] < cutoff:
                        break
                    count += int(bucket[1])
                    total += int(bucket[2])
                span = max(1.0, now - max(cutoff, self._rate[0][0]))
                packets_per_second = count / span
                bytes_per_second = total / span
            protocol_counts = dict(self._protocol_counts.most_common(12))
            app_counts = dict(self._app_counts.most_common(12))
            return {
                "total_captured": self.total_captured,
                # 兼容旧前端字段：这里表示缓冲覆盖旧包，不是驱动层抓包丢失。
                "total_dropped": self.total_dropped,
                "buffer_evictions": self.total_dropped,
                "buffer_eviction_ratio": round(
                    (self.total_dropped / self.total_captured) if self.total_captured else 0.0,
                    4,
                ),
                "total_bytes": self.total_bytes,
                "total_parse_errors": self.total_parse_errors,
                "stored": len(self._packets),
                "capacity": self.capacity,
                "protocol_counts": protocol_counts,
                "app_counts": app_counts,
                "packets_per_second": round(packets_per_second, 2),
                "bytes_per_second": round(bytes_per_second, 1),
                "first_packet_at": self._first_packet_at,
                "last_packet_at": self._last_packet_at,
                "linktype": self._linktype,
                "linktypes": sorted(self._linktypes),
            }

    def _prune_rate(self, now: float) -> None:
        cutoff = math.floor(now) - RATE_KEEP_SECONDS
        while self._rate and self._rate[0][0] < cutoff:
            self._rate.popleft()

    def _prune_trend(self, now: float) -> None:
        cutoff = math.floor(now) - TREND_KEEP_SECONDS
        while self._trend and self._trend[0][0] < cutoff:
            self._trend.popleft()

    # -- 趋势 ---------------------------------------------------------------
    def trend(self, seconds: int = 60) -> dict[str, Any]:
        """返回最近 seconds 秒的每秒包数/字节数，按时间升序，空洞补 0。"""
        try:
            seconds = int(seconds)
        except (TypeError, ValueError):
            seconds = 60
        seconds = max(10, min(TREND_KEEP_SECONDS, seconds))
        with self._lock:
            now_mono = time.monotonic()
            now_wall = time.time()
            self._prune_trend(now_mono)
            buckets = {int(item[0]): (int(item[1]), int(item[2])) for item in self._trend}
        end = int(math.floor(now_wall))
        mono_floor = int(math.floor(now_mono))
        series: list[dict[str, int]] = []
        for t in range(end - seconds + 1, end + 1):
            mono_second = mono_floor - (end - t)
            packets, total = buckets.get(mono_second, (0, 0))
            series.append({"t": t, "packets": packets, "bytes": total})
        return {"seconds": seconds, "end": end, "series": series}
