"""有界存储单元测试。"""

from __future__ import annotations

import unittest

from traffic_analyzer.store import PacketStore


def make_record(protocol: str = "TCP", app: str = "—", length: int = 100, **extra) -> dict:
    record = {
        "ts": 1700000000.0,
        "time": "2023-11-14 22:13:20.000",
        "length": length,
        "captured_length": length,
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "src_port": 12345,
        "dst_port": 80,
        "transport": "TCP",
        "app": app,
        "protocol": protocol,
        "direction": "outbound",
        "summary": "test",
        "process": "",
        "pid": None,
        "proxy_type": "",
        "proxy_target": "",
        "proxy_confidence": "",
        "linktype": 1,
        "details": {},
    }
    record.update(extra)
    return record


class PacketStoreTest(unittest.TestCase):
    def test_ring_overflow_and_monotonic_ids(self) -> None:
        store = PacketStore(capacity=3, raw_limit=64)
        for i in range(5):
            store.add(make_record(), b"x" * 10)
        self.assertEqual(len(store), 3)
        self.assertEqual(store.total_captured, 5)
        self.assertEqual(store.total_dropped, 2)
        items, scanned = store.list_after(0, 10)
        self.assertEqual([item["id"] for item in items], [3, 4, 5])
        self.assertEqual(scanned, 5)

    def test_incremental_read(self) -> None:
        store = PacketStore(capacity=10)
        for _ in range(4):
            store.add(make_record(), b"")
        items, scanned = store.list_after(2, 10)
        self.assertEqual([item["id"] for item in items], [3, 4])
        self.assertEqual(scanned, 4)
        items, scanned = store.list_after(4, 10)
        self.assertEqual(items, [])
        self.assertEqual(scanned, 4)

    def test_runtime_capacity_adjustment_does_not_count_as_buffer_eviction(self) -> None:
        store = PacketStore(capacity=10)
        for _ in range(8):
            store.add(make_record(), b"")
        stats = store.stats()
        self.assertEqual(stats["buffer_evictions"], 0)
        self.assertEqual(stats["buffer_eviction_ratio"], 0.0)

        store.set_capacity(3)
        self.assertEqual(store.capacity, 3)
        self.assertEqual(len(store), 3)
        self.assertEqual(store.total_dropped, 0)
        stats = store.stats()
        self.assertEqual(stats["buffer_evictions"], 0)

        for _ in range(2):
            store.add(make_record(), b"")
        stats = store.stats()
        self.assertEqual(stats["buffer_evictions"], 2)
        self.assertAlmostEqual(stats["buffer_eviction_ratio"], 0.2)

        store.set_capacity(20000)
        self.assertEqual(store.capacity, 20000)
        self.assertEqual(len(store), 3)

    def test_limit_stops_scanning(self) -> None:
        store = PacketStore(capacity=10)
        for _ in range(6):
            store.add(make_record(), b"")
        items, scanned = store.list_after(0, 2)
        self.assertEqual([item["id"] for item in items], [1, 2])
        self.assertEqual(scanned, 2)

    def test_predicate_filter(self) -> None:
        store = PacketStore(capacity=10)
        store.add(make_record(protocol="TCP"), b"")
        store.add(make_record(protocol="DNS", app="DNS"), b"")
        items, _ = store.list_after(0, 10, lambda rec: rec["protocol"] == "DNS")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["protocol"], "DNS")

    def test_latest_returns_newest_ascending(self) -> None:
        store = PacketStore(capacity=10)
        for _ in range(6):
            store.add(make_record(), b"")
        items, newest = store.list_latest(2)
        self.assertEqual([item["id"] for item in items], [5, 6])
        self.assertEqual(newest, 6)

    def test_clear_keeps_id_monotonic(self) -> None:
        store = PacketStore(capacity=10)
        store.add(make_record(), b"")
        store.add(make_record(), b"")
        store.clear()
        self.assertEqual(len(store), 0)
        self.assertEqual(store.last_id(), 2)
        store.add(make_record(), b"")
        items, _ = store.list_after(0, 10)
        self.assertEqual(items[0]["id"], 3)

    def test_raw_is_bounded(self) -> None:
        store = PacketStore(capacity=10, raw_limit=64)
        store.add(make_record(length=500), b"a" * 500)
        found = store.get(1)
        self.assertIsNotNone(found)
        record, raw = found
        self.assertEqual(len(raw), 64)
        self.assertTrue(record["raw_truncated"])
        self.assertEqual(record["raw_size"], 500)

    def test_detail_excludes_private_raw(self) -> None:
        store = PacketStore(capacity=10, raw_limit=64)
        store.add(make_record(), b"abcdef")
        record, raw = store.get(1)
        self.assertNotIn("_raw", record)
        self.assertEqual(raw, b"abcdef")

    def test_stats(self) -> None:
        store = PacketStore(capacity=2)
        store.add(make_record(protocol="TCP"), b"12345")
        store.add(make_record(protocol="TCP"), b"12345")
        store.add(make_record(protocol="ARP"), b"12345")
        stats = store.stats()
        self.assertEqual(stats["total_captured"], 3)
        self.assertEqual(stats["total_dropped"], 1)
        self.assertEqual(stats["stored"], 2)
        self.assertEqual(stats["protocol_counts"].get("TCP"), 2)
        self.assertIn("packets_per_second", stats)
        self.assertGreaterEqual(stats["total_bytes"], 15)

    def test_clear_resets_counters(self) -> None:
        store = PacketStore(capacity=2)
        store.add(make_record(), b"")
        store.clear()
        stats = store.stats()
        self.assertEqual(stats["total_captured"], 0)
        self.assertEqual(stats["total_dropped"], 0)
        self.assertEqual(stats["protocol_counts"], {})

    def test_get_missing_returns_none(self) -> None:
        store = PacketStore(capacity=2)
        self.assertIsNone(store.get(99))


if __name__ == "__main__":
    unittest.main()
