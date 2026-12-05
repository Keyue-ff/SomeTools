"""连接流聚合与自动分析摘要测试。"""

from __future__ import annotations

import unittest

from traffic_analyzer.classifier import classify_record
from traffic_analyzer.flows import FlowStore


def packet(**overrides) -> dict:
    base = {
        "ts": 1700000000.0,
        "src_ip": "192.168.1.5",
        "dst_ip": "93.184.216.34",
        "src_port": 54321,
        "dst_port": 443,
        "transport": "TCP",
        "app": "TCP",
        "protocol": "TCP",
        "direction": "outbound",
        "process": "chrome.exe",
        "pid": 42,
        "length": 100,
        "summary": "TCP SYN",
        "src_domain": "",
        "dst_domain": "",
        "proxy_type": "",
        "proxy_target": "",
        "proxy_confidence": "",
        "details": {},
    }
    base.update(overrides)
    base.update(classify_record(base))
    return base


class FlowStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = FlowStore(max_flows=100)

    def test_bidirectional_flow_upgrades_to_service_once_sni_seen(self) -> None:
        first = packet(dst_ip="151.101.1.1", ts=1700000000.0)
        second = packet(
            dst_ip="151.101.1.1",
            dst_domain="github.com",
            app="TLS",
            protocol="TLS",
            ts=1700000001.0,
            length=500,
            details={"tls_handshake": "ClientHello"},
            summary="TLS ClientHello",
        )
        reply = packet(
            src_ip="151.101.1.1",
            dst_ip="192.168.1.5",
            src_port=443,
            dst_port=54321,
            direction="inbound",
            app="TLS",
            protocol="TLS",
            length=400,
            ts=1700000001.5,
            src_domain="github.com",
            details={"tls_handshake": "ServerHello"},
            summary="TLS ServerHello",
        )
        self.assertGreater(self.store.update(first), 0)
        self.store.update(second)
        self.store.update(reply)

        data = self.store.snapshot()
        self.assertEqual(data["summary"]["flows"], 1)
        self.assertEqual(data["summary"]["packets"], 3)
        self.assertEqual(data["summary"]["bytes"], 1000)
        self.assertEqual(data["sites"][0]["label"], "GitHub")
        self.assertEqual(data["sites"][0]["category"], "dev")
        self.assertEqual(data["sites"][0]["apps"], ["chrome.exe"])
        self.assertEqual(data["sites"][0]["domains"], ["github.com"])
        flow = data["flows"][0]
        self.assertEqual(flow["server"]["ip"], "151.101.1.1")
        self.assertEqual(flow["server"]["domain"], "github.com")
        self.assertIn("GitHub", flow["activity"])
        self.assertIn("chrome.exe", data["insights"][1])

    def test_proxy_state_propagates_to_whole_flow(self) -> None:
        connect = packet(
            dst_ip="127.0.0.1",
            dst_port=7890,
            direction="local",
            app="HTTP CONNECT",
            protocol="HTTP CONNECT",
            dst_domain="api.github.com",
            proxy_type="HTTP CONNECT",
            proxy_target="api.github.com:443",
            proxy_confidence="confirmed",
            length=200,
            summary="HTTP CONNECT",
        )
        self.store.update(connect)
        reply = packet(
            src_ip="127.0.0.1",
            src_port=7890,
            dst_ip="192.168.1.5",
            dst_port=54321,
            direction="local",
            app="TCP",
            protocol="TCP",
            length=80,
            details={},
        )
        self.store.update(reply)
        data = self.store.snapshot()
        self.assertEqual(data["summary"]["proxy_flows"], 1)
        flow = data["flows"][0]
        self.assertTrue(flow["via_proxy"])
        self.assertTrue(flow["is_local_proxy"])
        self.assertEqual(flow["server"]["domain"], "api.github.com")
        self.assertEqual(data["sites"][0]["via_proxy_flows"], 1)
        enriched = self.store.enrich_record(reply)
        self.assertEqual(enriched["category"], "dev")
        self.assertEqual(enriched["src_domain"], "api.github.com")

    def test_apps_and_categories_grouping(self) -> None:
        for index in range(3):
            self.store.update(packet(
                dst_ip="151.101.1.1",
                dst_port=443,
                dst_domain="github.com",
                app="TLS",
                protocol="TLS",
                src_port=54000 + index,
                ts=1700000000.0 + index,
                length=300,
                details={"tls_handshake": "ClientHello"},
            ))
        self.store.update(packet(
            src_ip="192.168.1.5",
            dst_ip="8.8.8.8",
            src_port=51000,
            dst_port=53,
            transport="UDP",
            app="DNS",
            protocol="DNS",
            process="chrome.exe",
            length=120,
            details={"dns_qname": "github.com"},
            ts=1700000010.0,
        ))
        data = self.store.snapshot()
        self.assertEqual(data["summary"]["flows"], 4)
        self.assertEqual(data["summary"]["apps"], 1)
        categories = {item["key"]: item for item in data["categories"]}
        self.assertEqual(categories["dev"]["flows"], 3)
        self.assertEqual(categories["dns"]["flows"], 1)
        self.assertEqual(data["apps"][0]["name"], "chrome.exe")
        self.assertEqual(data["sites"][0]["label"], "GitHub")
        self.assertGreaterEqual(len(data["insights"]), 4)

    def test_clear_and_non_ip_packets(self) -> None:
        self.assertEqual(self.store.update(packet(src_ip="", dst_ip="", transport="ARP")), 0)
        self.assertEqual(len(self.store), 0)
        self.store.update(packet())
        self.assertEqual(len(self.store), 1)
        self.assertEqual(self.store.clear(), 1)
        self.assertEqual(len(self.store), 0)
        self.assertEqual(self.store.snapshot()["summary"]["flows"], 0)

    def test_max_flows_bounds_memory(self) -> None:
        store = FlowStore(max_flows=100)
        for port in range(10001, 10102):
            store.update(packet(src_port=port, ts=1700000000.0 + port))
        self.assertEqual(len(store), 100)
        self.assertEqual(store.evicted, 1)


if __name__ == "__main__":
    unittest.main()
