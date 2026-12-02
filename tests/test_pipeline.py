"""抓包管线解耦、批量入库与分析快照缓存的测试。"""

from __future__ import annotations

import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from traffic_analyzer import flows as flows_module
from traffic_analyzer.capture import DEFAULT_QUEUE_SIZE, CaptureError, CaptureManager
from traffic_analyzer.flows import FlowStore
from traffic_analyzer.store import PacketStore


class FakePacket:
    def __init__(self, payload: bytes = b"test", ts: float = 1700000000.25) -> None:
        self._payload = payload
        self.time = ts
        self.wirelen = len(payload)

    def __bytes__(self) -> bytes:
        return self._payload


class NoSnaplenListener:
    def __init__(self, iface=None, filter=None, promisc=None) -> None:
        pass


def make_sniffer(packets: list[FakePacket]):
    class FakeSniffer:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs
            self.exception = None
            self.thread = None
            self.stop_calls = 0

        def start(self) -> None:
            for packet in packets:
                self.kwargs["prn"](packet)

        def stop(self, join: bool = False) -> None:
            self.stop_calls += 1

    return FakeSniffer


def wait_until(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def live_consumers() -> list[threading.Thread]:
    return [
        thread for thread in threading.enumerate()
        if thread.name == "traffic-capture-consumer" and thread.is_alive()
    ]


class CapturePipelineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.iface = SimpleNamespace(name="fake0", description="Fake NIC")
        self.mods = {
            "conf": SimpleNamespace(iface=self.iface, use_pcap=True, L2listen=NoSnaplenListener),
            "AsyncSniffer": make_sniffer([]),
            "get_working_ifaces": lambda: [self.iface],
        }

    def start(self, manager: CaptureManager, packets: list[FakePacket]) -> dict:
        self.mods["AsyncSniffer"] = make_sniffer(packets)
        with (
            patch("traffic_analyzer.capture._load_scapy", return_value=self.mods),
            patch("traffic_analyzer.capture.time.sleep"),
        ):
            return manager.start(interface="fake0")

    def test_packets_are_delivered_in_order(self) -> None:
        received: list[bytes] = []
        manager = CaptureManager(lambda raw, ts, wirelen: received.append(raw))
        packets = [FakePacket(f"p{index:03d}".encode()) for index in range(60)]

        info = self.start(manager, packets)

        self.assertEqual(received, [packet._payload for packet in packets])
        self.assertTrue(info["consumer_alive"])
        self.assertEqual(info["queue_capacity"], DEFAULT_QUEUE_SIZE)
        self.assertTrue(info["running"])
        manager.stop()
        self.assertEqual(live_consumers(), [])

    def test_callback_error_does_not_kill_consumer(self) -> None:
        received: list[bytes] = []

        def callback(raw: bytes, ts: float, wirelen: int) -> None:
            if raw == b"bad":
                raise ValueError("boom")
            received.append(raw)

        manager = CaptureManager(callback)
        packets = [FakePacket(b"a"), FakePacket(b"bad"), FakePacket(b"b")]

        info = self.start(manager, packets)

        self.assertEqual(received, [b"a", b"b"])
        self.assertEqual(info["callback_errors"], 1)
        manager.stop()

    def test_full_queue_drops_without_blocking_callback(self) -> None:
        gate = threading.Event()
        received: list[bytes] = []

        def callback(raw: bytes, ts: float, wirelen: int) -> None:
            if raw == b"block":
                gate.wait(5.0)
            received.append(raw)

        manager = CaptureManager(callback, queue_size=4)
        self.start(manager, [FakePacket(b"ok")])
        self.assertEqual(received, [b"ok"])

        extra = 80
        packets = [FakePacket(b"block")] + [
            FakePacket(f"n{index:03d}".encode()) for index in range(extra)
        ]

        def feed() -> None:
            for packet in packets:
                manager._on_scapy_packet(packet)

        feeder = threading.Thread(target=feed, name="test-feeder")
        feeder.start()
        feeder.join(2.0)
        blocked = feeder.is_alive()
        gate.set()
        feeder.join(2.0)

        self.assertFalse(blocked, "队列满时入队不应阻塞抓包线程")
        self.assertFalse(feeder.is_alive())

        info = manager.info()
        dropped = info["dropped_by_app"]
        self.assertGreater(dropped, 0)
        total = 1 + len(packets)
        self.assertTrue(
            wait_until(lambda: len(received) == total - dropped),
            f"投递数不守恒：delivered={len(received)} dropped={dropped} total={total}",
        )
        self.assertEqual(len(received) + dropped, total)
        # info 是排空前的快照，重新读取才能反映当前队列深度
        self.assertEqual(manager.info()["queue_depth"], 0)
        manager.stop()
        self.assertEqual(live_consumers(), [])

    def test_stop_joins_consumer_and_allows_restart(self) -> None:
        received: list[bytes] = []
        manager = CaptureManager(lambda raw, ts, wirelen: received.append(raw))
        self.start(manager, [FakePacket(b"one")])
        consumer = manager._consumer
        self.assertIsNotNone(consumer)

        info = manager.stop()
        self.assertIsNotNone(consumer)
        self.assertFalse(consumer.is_alive())
        self.assertFalse(info["consumer_alive"])
        self.assertFalse(info["running"])

        # 停止后再次入队不应产生任何回调
        manager._on_scapy_packet(FakePacket(b"after-stop"))
        self.assertEqual(received, [b"one"])

        # 再次启动应使用全新的队列与消费线程
        self.start(manager, [FakePacket(b"two")])
        self.assertTrue(manager.info()["consumer_alive"])
        self.assertEqual(received, [b"one", b"two"])
        manager.stop()
        self.assertEqual(live_consumers(), [])

    def test_second_start_is_rejected_without_leaking_thread(self) -> None:
        manager = CaptureManager(lambda raw, ts, wirelen: None)
        self.start(manager, [])
        with self.assertRaises(CaptureError) as ctx:
            self.start(manager, [])
        self.assertEqual(ctx.exception.status, 409)
        manager.stop()
        self.assertEqual(live_consumers(), [])


class PacketStoreBatchTest(unittest.TestCase):
    @staticmethod
    def sample() -> list[tuple[int, str, str, bytes]]:
        return [
            (100, "TCP", "TLS", b"a" * 2),
            (200, "UDP", "DNS", b"b" * 8),
            (300, "TCP", "TLS", b"c" * 16),
            (400, "TCP", "HTTP", b"d" * 5),
            (500, "ICMP", "—", b"e" * 3),
            (600, "TCP", "TLS", b"f" * 9),
        ]

    def build(self, store: PacketStore, samples, batch: bool) -> list[int]:
        if batch:
            return store.add_many([
                ({"length": length, "protocol": protocol, "app": app, "ts": 1700000000.0}, raw)
                for length, protocol, app, raw in samples
            ])
        return [
            store.add(
                {"length": length, "protocol": protocol, "app": app, "ts": 1700000000.0},
                raw,
            )
            for length, protocol, app, raw in samples
        ]

    def test_add_many_matches_sequential_add(self) -> None:
        samples = self.sample()
        single = PacketStore(capacity=3, raw_limit=4)
        multi = PacketStore(capacity=3, raw_limit=4)

        single_ids = self.build(single, samples, batch=False)
        multi_ids = self.build(multi, samples, batch=True)

        self.assertEqual(multi_ids, single_ids)
        self.assertEqual(multi_ids, [1, 2, 3, 4, 5, 6])

        single_stats = single.stats()
        multi_stats = multi.stats()
        for field in (
            "total_captured", "total_dropped", "buffer_evictions", "total_bytes",
            "total_parse_errors", "stored", "capacity", "protocol_counts",
            "app_counts", "linktype", "linktypes", "first_packet_at",
        ):
            self.assertEqual(multi_stats[field], single_stats[field], field)

        # 容量淘汰后保留最后 capacity 条，且原始字节按 raw_limit 截断
        single_records, _ = single.list_latest(limit=10)
        multi_records, _ = multi.list_latest(limit=10)
        self.assertEqual(
            [record["id"] for record in multi_records],
            [record["id"] for record in single_records],
        )
        self.assertEqual([record["id"] for record in multi_records], [4, 5, 6])

        stored = multi.get(6)
        self.assertIsNotNone(stored)
        summary, raw = stored
        self.assertEqual(raw, b"f" * 9)
        self.assertFalse(summary["raw_truncated"])
        self.assertEqual(summary["raw_size"], 9)

        # raw_limit 下限为 64，超长包在入库时截断并标记
        truncating = PacketStore(capacity=2, raw_limit=64)
        truncating.add_many([({"length": 80}, b"z" * 80)])
        summary, raw = truncating.get(1)
        self.assertEqual(len(raw), 64)
        self.assertTrue(summary["raw_truncated"])
        self.assertEqual(summary["raw_size"], 80)

    def test_add_many_without_rate_skips_trend(self) -> None:
        store = PacketStore(capacity=10)
        samples = self.sample()
        store.add_many(
            [({"length": length, "protocol": protocol, "app": app}, raw)
             for length, protocol, app, raw in samples],
            count_rate=False,
        )

        stats = store.stats()
        self.assertEqual(stats["total_captured"], len(samples))
        self.assertEqual(stats["packets_per_second"], 0.0)
        self.assertEqual(stats["bytes_per_second"], 0.0)

        series = store.trend(seconds=10)["series"]
        self.assertEqual(sum(item["packets"] for item in series), 0)
        self.assertEqual(sum(item["bytes"] for item in series), 0)

    def test_add_many_with_rate_fills_trend(self) -> None:
        store = PacketStore(capacity=10)
        store.add_many([
            ({"length": 100, "protocol": "TCP", "app": "TLS"}, b"x"),
            ({"length": 200, "protocol": "TCP", "app": "TLS"}, b"y"),
        ])

        series = store.trend(seconds=10)["series"]
        self.assertEqual(sum(item["packets"] for item in series), 2)
        self.assertEqual(sum(item["bytes"] for item in series), 300)


def flow_record(**overrides) -> dict:
    base = {
        "ts": time.time(),
        "src_ip": "192.168.1.5",
        "dst_ip": "93.184.216.34",
        "src_port": 54321,
        "dst_port": 443,
        "transport": "TCP",
        "app": "TLS",
        "protocol": "TLS",
        "direction": "outbound",
        "process": "chrome.exe",
        "length": 100,
        "summary": "TLS ClientHello",
    }
    base.update(overrides)
    return base


class SnapshotCacheTest(unittest.TestCase):
    def setUp(self) -> None:
        self.flows = FlowStore(max_flows=50)
        self.flows.update(flow_record(src_port=50001))

    def test_repeated_snapshot_reuses_cached_aggregate(self) -> None:
        first = self.flows.snapshot()
        self.flows.update(flow_record(src_port=50002, length=400))

        second = self.flows.snapshot()

        self.assertEqual(second["summary"], first["summary"])
        self.assertEqual(second["flows"], first["flows"])
        self.assertEqual(second["summary"]["flows"], 1)

    def test_fresh_snapshot_bypasses_cache(self) -> None:
        self.flows.snapshot()
        self.flows.update(flow_record(src_port=50002, length=400))

        latest = self.flows.snapshot(fresh=True)

        self.assertEqual(latest["summary"]["flows"], 2)
        self.assertEqual(latest["summary"]["packets"], 2)
        self.assertEqual(latest["summary"]["bytes"], 500)

        # fresh 结果会写回缓存，随后普通调用立即可见
        self.assertEqual(self.flows.snapshot()["summary"]["flows"], 2)

    def test_clear_invalidates_cache(self) -> None:
        self.assertEqual(self.flows.snapshot()["summary"]["flows"], 1)

        self.flows.clear()

        self.assertEqual(self.flows.snapshot()["summary"]["flows"], 0)

    def test_cache_key_includes_limits(self) -> None:
        self.flows.update(flow_record(src_port=50002, process="curl.exe"))
        limited = self.flows.snapshot(app_limit=1)
        full = self.flows.snapshot(app_limit=None)

        self.assertEqual(len(limited["apps"]), 1)
        self.assertEqual(len(full["apps"]), 2)
        self.assertEqual(self.flows.snapshot(app_limit=1)["apps"], limited["apps"])

    def test_expired_cache_is_rebuilt(self) -> None:
        with patch.object(flows_module, "SNAPSHOT_TTL_SECONDS", -1.0):
            self.assertEqual(self.flows.snapshot()["summary"]["flows"], 1)
            self.flows.update(flow_record(src_port=50002))
            self.assertEqual(self.flows.snapshot()["summary"]["flows"], 2)


if __name__ == "__main__":
    unittest.main()
