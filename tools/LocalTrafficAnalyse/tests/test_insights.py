"""溯源增强的测试：DNS 解析历史、请求节奏、关联组持久化与置信度。

覆盖四个方向：

- **被动 DNS（本地版）**：域名 ↔ IP 双向映射、共享域名扩展、持久化；
- **时序特征**：机械节奏识别与签名分桶；
- **关联组持久化**：快照 → 落盘 → 恢复，跨重启不丢；
- **置信度**：依据强度、成员规模与交叉佐证如何影响判定。
"""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from traffic_analyzer.correlate import ClusterStore, VisitorCorrelator
from traffic_analyzer.dnshistory import DnsHistory
from traffic_analyzer.visitors import Visitor


class DnsHistoryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.history = DnsHistory()

    def test_learn_and_lookup_both_directions(self) -> None:
        self.assertTrue(self.history.learn("evil.example.com", "45.33.1.1"))
        self.assertEqual(self.history.domains_for("45.33.1.1"), ["evil.example.com"])
        self.assertEqual(self.history.ips_for("evil.example.com"), ["45.33.1.1"])

    def test_repeated_learn_is_not_new_information(self) -> None:
        self.assertTrue(self.history.learn("a.example.com", "45.33.1.1"))
        self.assertFalse(self.history.learn("a.example.com", "45.33.1.1"))

    def test_shared_ips_expands_along_the_domain(self) -> None:
        """这是"换 IP 不换域名"的溯源路径。"""
        self.history.learn("evil.example.com", "45.33.1.1")
        self.history.learn("evil.example.com", "45.33.1.2")
        self.history.learn("evil.example.com", "45.33.1.3")
        shared = self.history.shared_ips("45.33.1.1")
        self.assertEqual(sorted(shared), ["45.33.1.2", "45.33.1.3"])

    def test_invalid_inputs_are_ignored(self) -> None:
        self.assertFalse(self.history.learn("", "45.33.1.1"))
        self.assertFalse(self.history.learn("a.example.com", ""))
        self.assertFalse(self.history.learn("localhost", "45.33.1.1"))
        self.assertFalse(self.history.learn("a.example.com.", "45.33.1.1"))

    def test_stats(self) -> None:
        self.history.learn("a.example.com", "45.33.1.1")
        self.history.learn("b.example.com", "45.33.1.1")
        stats = self.history.stats()
        self.assertEqual(stats["domains"], 2)
        self.assertEqual(stats["ips"], 1)
        self.assertEqual(stats["links"], 2)

    def test_recent_domains(self) -> None:
        self.history.learn("a.example.com", "45.33.1.1", ts=1000.0)
        self.history.learn("b.example.com", "45.33.1.2", ts=2000.0)
        recent = self.history.recent_domains(5)
        self.assertEqual(recent[0]["domain"], "b.example.com")

    def test_snapshot_restore_round_trip(self) -> None:
        now = time.time()
        self.history.learn("evil.example.com", "45.33.1.1", ts=now)
        self.history.learn("evil.example.com", "45.33.1.2", ts=now)
        snapshot = self.history.snapshot()
        # 必须能 JSON 化
        json.dumps(snapshot, ensure_ascii=False)

        other = DnsHistory()
        self.assertTrue(other.restore(snapshot))
        self.assertEqual(sorted(other.ips_for("evil.example.com")), ["45.33.1.1", "45.33.1.2"])
        self.assertEqual(other.domains_for("45.33.1.1"), ["evil.example.com"])

    def test_restore_drops_expired_entries(self) -> None:
        """保留期是 6 个月，超期的记录恢复时就不该再留着。"""
        self.history.learn("old.example.com", "45.33.1.1", ts=1000.0)
        other = DnsHistory()
        self.assertTrue(other.restore(self.history.snapshot()))
        self.assertEqual(other.ips_for("old.example.com"), [])

    def test_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dns.json"
            first = DnsHistory(path=path)
            first.learn("evil.example.com", "45.33.1.1")
            self.assertTrue(first.save())

            second = DnsHistory(path=path)
            self.assertTrue(second.load())
            self.assertEqual(second.domains_for("45.33.1.1"), ["evil.example.com"])

    def test_load_missing_or_broken_file_is_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dns.json"
            self.assertFalse(DnsHistory(path=path).load())
            path.write_text("{ 这不是 JSON", encoding="utf-8")
            self.assertFalse(DnsHistory(path=path).load())

    def test_clear(self) -> None:
        self.history.learn("a.example.com", "45.33.1.1")
        self.assertEqual(self.history.clear(), 1)
        self.assertEqual(self.history.domains_for("45.33.1.1"), [])


class TimingTest(unittest.TestCase):
    """请求节奏（连接级间隔）识别。"""

    def _visitor(self, intervals: list[float]) -> Visitor:
        visitor = Visitor(ip="45.33.1.1", first_seen=0.0, last_seen=0.0)
        now = 0.0
        visitor.connect_times.append(now)
        for gap in intervals:
            now += gap
            visitor.connect_times.append(now)
        return visitor

    def test_not_enough_samples_gives_no_signature(self) -> None:
        visitor = self._visitor([0.2, 0.2, 0.2])
        stats = visitor.timing_stats()
        self.assertEqual(stats["samples"], 3)
        self.assertEqual(stats["signature"], "")
        self.assertEqual(stats["pattern"], "unknown")

    def test_steady_rhythm_is_detected(self) -> None:
        visitor = self._visitor([0.2] * 8)
        stats = visitor.timing_stats()
        self.assertEqual(stats["pattern"], "steady")
        self.assertTrue(stats["signature"].startswith("steady-"))
        self.assertLess(stats["cv"], 0.35)

    def test_bursty_rhythm_gets_no_signature(self) -> None:
        """人的浏览间隔波动极大，拿它分组只会制造误报。"""
        visitor = self._visitor([0.1, 5.0, 0.2, 12.0, 0.3, 0.2, 30.0, 0.1])
        stats = visitor.timing_stats()
        self.assertNotEqual(stats["pattern"], "steady")
        self.assertEqual(stats["signature"], "")

    def test_signature_buckets_are_coarse_enough(self) -> None:
        """220ms 与 240ms 应该落进同一个桶，否则永远关联不上。"""
        a = self._visitor([0.22] * 8).timing_stats()["signature"]
        b = self._visitor([0.24] * 8).timing_stats()["signature"]
        self.assertEqual(a, b)

    def test_different_scales_get_different_signatures(self) -> None:
        fast = self._visitor([0.05] * 8).timing_stats()["signature"]
        slow = self._visitor([3.0] * 8).timing_stats()["signature"]
        self.assertNotEqual(fast, slow)

    def test_connection_times_are_bounded(self) -> None:
        visitor = Visitor(ip="45.33.1.1", first_seen=0.0, last_seen=0.0)
        for index in range(200):
            visitor.note_connection(("10.0.0.1", 80), float(index))
        self.assertLessEqual(len(visitor.connect_times), 64)

    def test_same_endpoint_does_not_count_as_new_connection(self) -> None:
        """同一连接里的连续包间隔只有毫秒级，会把统计带偏。"""
        visitor = Visitor(ip="45.33.1.1", first_seen=0.0, last_seen=0.0)
        visitor.note_connection(("10.0.0.1", 80), 1.0)
        visitor.note_connection(("10.0.0.1", 80), 1.01)
        visitor.note_connection(("10.0.0.1", 80), 1.02)
        self.assertEqual(len(visitor.connect_times), 1)
        visitor.note_connection(("10.0.0.2", 443), 2.0)
        self.assertEqual(len(visitor.connect_times), 2)


class DnsPipelineTest(unittest.TestCase):
    """真实链路：抓到的 DNS 包 → 解析 → 本地解析历史。"""

    def test_dns_answer_populates_history(self) -> None:
        import socket
        import struct

        from traffic_analyzer.analyzer import PacketAnalyzer

        def dns_response(domain: str, ip: str) -> bytes:
            header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            labels = b"".join(
                bytes([len(part)]) + part.encode() for part in domain.split(".")
            ) + b"\x00"
            question = labels + struct.pack("!HH", 1, 1)
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
            return header + question + answer

        payload = dns_response("evil.example.com", "45.33.1.1")
        udp = struct.pack("!HHHH", 5353, 53, 8 + len(payload), 0) + payload
        ip_header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
            socket.inet_aton("10.0.0.53"), socket.inet_aton("45.33.1.1"),
        )
        frame = bytes.fromhex("aabbcc000002") + bytes.fromhex("aabbcc000001") \
            + b"\x08\x00" + ip_header + udp

        analyzer = PacketAnalyzer(enable_process=False)
        record = analyzer.analyze(frame, ts=1700000000.0, wirelen=len(frame))
        self.assertTrue(record.get("details", {}).get("dns_answers"))
        # 解析历史是从 DNS 应答里长出来的，不是另填的
        self.assertIn("evil.example.com", analyzer.dns_history.domains_for("45.33.1.1"))
        self.assertIn("45.33.1.1", analyzer.dns_history.ips_for("evil.example.com"))


class CorrelatorFeatureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.correlator = VisitorCorrelator()

    def test_timing_forms_a_group(self) -> None:
        for ip in ("45.33.1.1", "45.33.1.2"):
            self.correlator.observe(ip, timing="steady-0.25")
        groups = [g for g in self.correlator.clusters() if g["kind"] == "timing"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["count"], 2)

    def test_shared_domain_forms_a_group(self) -> None:
        for ip in ("45.33.1.1", "45.33.1.2"):
            self.correlator.observe(ip, shared_domains=["evil.example.com"])
        groups = [g for g in self.correlator.clusters() if g["kind"] == "domain"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["value"], "evil.example.com")

    def test_confidence_ja3_beats_asn(self) -> None:
        for ip in ("45.33.1.1", "45.33.1.2"):
            self.correlator.observe(ip, ja3="aabbccddeeff00112233445566778899")
            self.correlator.observe(ip, asn="AS64500 Some Hosting")
        groups = {g["kind"]: g for g in self.correlator.clusters()}
        self.assertEqual(groups["ja3"]["confidence"], "high")
        self.assertEqual(groups["asn"]["confidence"], "low")

    def test_confidence_rises_with_member_count(self) -> None:
        for ip in ("45.33.1.1", "45.33.1.2"):
            self.correlator.observe(ip, asn="AS64500 Hosting")
        small = [g for g in self.correlator.clusters() if g["kind"] == "asn"][0]
        for ip in ("45.33.1.3", "45.33.1.4", "45.33.1.5"):
            self.correlator.observe(ip, asn="AS64500 Hosting")
        big = [g for g in self.correlator.clusters() if g["kind"] == "asn"][0]
        self.assertGreater(big["confidence_score"], small["confidence_score"])

    def test_confidence_has_reasons(self) -> None:
        for ip in ("45.33.1.1", "45.33.1.2"):
            self.correlator.observe(ip, ja3="aabbccddeeff00112233445566778899")
        group = [g for g in self.correlator.clusters() if g["kind"] == "ja3"][0]
        self.assertTrue(group["confidence_reasons"])
        self.assertIn(group["confidence_label"], ("高", "中", "低"))

    def test_cross_kind_corroboration_raises_confidence(self) -> None:
        for ip in ("45.33.1.1", "45.33.1.2"):
            self.correlator.observe(ip, asn="AS64500 Hosting")
        alone = [g for g in self.correlator.clusters() if g["kind"] == "asn"][0]
        for ip in ("45.33.1.1", "45.33.1.2"):
            self.correlator.observe(ip, ja3="aabbccddeeff00112233445566778899")
        after = [g for g in self.correlator.clusters() if g["kind"] == "asn"][0]
        self.assertGreater(after["confidence_score"], alone["confidence_score"])
        self.assertTrue(any("佐证" in reason for reason in after["confidence_reasons"]))


class CorrelatorPersistenceTest(unittest.TestCase):
    def test_snapshot_restore_round_trip(self) -> None:
        first = VisitorCorrelator()
        first.observe("45.33.1.1", ja3="aabbccddeeff00112233445566778899")
        first.observe("45.33.1.2", ja3="aabbccddeeff00112233445566778899")
        snapshot = first.snapshot()
        json.dumps(snapshot, ensure_ascii=False)

        second = VisitorCorrelator()
        self.assertTrue(second.restore(snapshot))
        groups = second.clusters()
        self.assertEqual(len(groups), 1)
        self.assertEqual(sorted(groups[0]["ips"]), ["45.33.1.1", "45.33.1.2"])

    def test_restore_rejects_garbage(self) -> None:
        correlator = VisitorCorrelator()
        self.assertFalse(correlator.restore(None))
        self.assertFalse(correlator.restore({"members": "x"}))
        self.assertFalse(correlator.restore({}))

    def test_dirty_flag_tracks_changes(self) -> None:
        correlator = VisitorCorrelator()
        self.assertFalse(correlator.is_dirty)
        correlator.observe("45.33.1.1", ja3="aabbccddeeff00112233445566778899")
        self.assertTrue(correlator.is_dirty)
        correlator.mark_saved()
        self.assertFalse(correlator.is_dirty)

    def test_cluster_store_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clusters.json"
            correlator = VisitorCorrelator()
            correlator.observe("45.33.1.1", ja3="aabbccddeeff00112233445566778899")
            correlator.observe("45.33.1.2", ja3="aabbccddeeff00112233445566778899")
            store = ClusterStore(path, correlator)
            self.assertTrue(store.save())
            self.assertTrue(path.is_file())

            restored = VisitorCorrelator()
            store2 = ClusterStore(path, restored)
            self.assertTrue(store2.load())
            self.assertEqual(len(restored.clusters()), 1)

    def test_cluster_store_throttles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clusters.json"
            correlator = VisitorCorrelator()
            store = ClusterStore(path, correlator, interval=60.0)
            # 没有新观测 → 不写
            self.assertFalse(store.maybe_save())
            self.assertFalse(path.exists())
            correlator.observe("45.33.1.1", ja3="aabbccddeeff00112233445566778899")
            self.assertTrue(store.maybe_save())
            self.assertTrue(path.is_file())

    def test_cluster_store_survives_broken_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clusters.json"
            path.write_text("{ 坏掉的 JSON", encoding="utf-8")
            store = ClusterStore(path, VisitorCorrelator())
            self.assertFalse(store.load())


if __name__ == "__main__":
    unittest.main()
