"""抓包管理单元测试：使用假网卡与假 sniffer，不访问真实抓包驱动。"""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from traffic_analyzer.capture import (
    CaptureError,
    CaptureManager,
    _select_active_interface,
    classify_interface,
    is_auto_interface,
)


class FakePacket:
    time = 1700000000.25
    wirelen = 4

    def __bytes__(self) -> bytes:
        return b"test"


class LargeFakePacket(FakePacket):
    wirelen = 100

    def __bytes__(self) -> bytes:
        return b"x" * 100


class FakeSniffer:
    fail_start = False
    packets: list[FakePacket] = []

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.exception = None
        self.thread = None
        self.stop_calls = 0

    def start(self) -> None:
        if self.fail_start:
            raise RuntimeError("boom")
        for packet in self.packets or [FakePacket()]:
            self.kwargs["prn"](packet)

    def stop(self, join: bool = False) -> None:
        self.stop_calls += 1


class NoSnaplenListener:
    def __init__(self, iface=None, filter=None, promisc=None) -> None:
        pass


class NativeSnaplenListener:
    def __init__(self, iface=None, filter=None, promisc=None, snaplen=None) -> None:
        pass


class CaptureManagerTest(unittest.TestCase):
    def setUp(self) -> None:
        FakeSniffer.fail_start = False
        FakeSniffer.packets = []
        self.iface = SimpleNamespace(name="fake0", description="Fake NIC")
        self.mods = {
            "conf": SimpleNamespace(iface=self.iface, use_pcap=True, L2listen=NoSnaplenListener),
            "AsyncSniffer": FakeSniffer,
            "get_working_ifaces": lambda: [self.iface],
        }

    def test_scapy_addresses_support_mapping_and_legacy_values(self) -> None:
        self.iface.ips = {
            4: ["192.168.1.20", "invalid", "0.0.0.0", "127.0.0.1", "192.168.1.20"],
            6: ["::1", "::", "not-an-ip", "fe80::1"],
        }
        self.iface.ip = "192.168.1.20"
        self.iface.mac = "aa:bb:cc:dd:ee:ff"
        legacy = SimpleNamespace(
            name="legacy0",
            description="Legacy NIC",
            ips=[SimpleNamespace(ip="10.0.0.8"), "invalid"],
            ip="10.0.0.9",
            mac="",
        )
        self.mods["get_working_ifaces"] = lambda: [self.iface, legacy]
        manager = CaptureManager(lambda raw, ts, wirelen: None)

        with patch("traffic_analyzer.capture._load_scapy", return_value=self.mods):
            result = manager.list_interfaces()

        self.assertEqual(result["backend"], "scapy")
        self.assertEqual(result["default"], "fake0")
        self.assertEqual(
            result["interfaces"][0]["addresses"],
            ["192.168.1.20", "127.0.0.1", "::1", "fe80::1"],
        )
        self.assertEqual(result["interfaces"][1]["addresses"], ["10.0.0.8", "10.0.0.9"])
        self.assertTrue(result["interfaces"][0]["is_default"])

    def test_interface_guide_identifies_capture_roles(self) -> None:
        cases = [
            ("Loopback Pseudo-Interface 1", "Software Loopback Interface 1", ["127.0.0.1"], "loopback"),
            ("WLAN", "Intel(R) Wi-Fi 6E AX211 160MHz", ["10.0.0.5"], "wireless"),
            ("以太网", "Realtek PCIe GbE Family Controller", ["10.0.0.6"], "ethernet"),
            ("本地连接* 1", "Microsoft Wi-Fi Direct Virtual Adapter", [], "hotspot"),
            ("以太网 2", "TAP-Windows Adapter V9", ["10.8.0.2"], "tunnel"),
            ("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", [], "virtual"),
            ("蓝牙网络连接", "Bluetooth Device (Personal Area Network)", [], "bluetooth"),
            ("本地连接* 10", "WAN Miniport (Network Monitor)", [], "wan_miniport"),
            ("未知接口", "Some Vendor Adapter", [], "unknown"),
        ]
        for name, description, addresses, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    classify_interface(name, description, addresses)["kind"],
                    expected,
                )

        loopback = classify_interface("Loopback", "Software Loopback", ["127.0.0.1"])
        wireless = classify_interface("WLAN", "Intel Wi-Fi", ["10.0.0.5"])
        candidate = classify_interface("本地连接* 1", "Microsoft Wi-Fi Direct Virtual Adapter", [])
        active_hotspot = classify_interface(
            "本地连接* 5",
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            ["192.168.137.1"],
        )
        self.assertIn("127.0.0.1", loopback["capture_hint"])
        self.assertIn("代理", loopback["capture_hint"])
        self.assertIn("其他设备", wireless["capture_hint"])
        self.assertLess(loopback["sort_rank"], wireless["sort_rank"])
        self.assertEqual(candidate["kind_label"], "热点候选")
        self.assertFalse(candidate["hotspot_active"])
        self.assertEqual(active_hotspot["kind_label"], "热点")
        self.assertTrue(active_hotspot["hotspot_active"])

    def test_interface_list_is_sorted_and_annotated(self) -> None:
        interfaces = [
            SimpleNamespace(
                name="本地连接* 10",
                description="WAN Miniport (Network Monitor)",
                ips={},
                mac="",
            ),
            SimpleNamespace(
                name="Loopback Pseudo-Interface 1",
                description="Software Loopback Interface 1",
                ips={4: ["127.0.0.1"]},
                mac="",
            ),
            SimpleNamespace(
                name="WLAN",
                description="Intel(R) Wi-Fi 6E AX211 160MHz",
                ips={4: ["10.0.0.5"]},
                mac="f0:00:00:00:00:01",
            ),
        ]
        self.mods["get_working_ifaces"] = lambda: interfaces
        self.mods["conf"].iface = interfaces[2]
        manager = CaptureManager(lambda raw, ts, wirelen: None)

        with patch("traffic_analyzer.capture._load_scapy", return_value=self.mods):
            result = manager.list_interfaces()

        self.assertEqual(result["default"], "WLAN")
        names = [item["name"] for item in result["interfaces"]]
        self.assertEqual(names[0], "Loopback Pseudo-Interface 1")
        self.assertEqual(names[1], "WLAN")
        self.assertEqual(names[-1], "本地连接* 10")
        wlan = next(item for item in result["interfaces"] if item["name"] == "WLAN")
        self.assertTrue(wlan["is_default"])
        self.assertEqual(wlan["kind"], "wireless")
        self.assertEqual(wlan["capture_scope"], "本机 Wi-Fi / 代理出站")
        self.assertIn("其他设备", wlan["capture_hint"])

    def test_snaplen_falls_back_to_application_truncation(self) -> None:
        FakeSniffer.packets = [LargeFakePacket()]
        received = []
        manager = CaptureManager(lambda raw, ts, wirelen: received.append((raw, ts, wirelen)))

        with (
            patch("traffic_analyzer.capture._load_scapy", return_value=self.mods),
            patch("traffic_analyzer.capture.time.sleep"),
        ):
            info = manager.start(interface="fake0", snaplen=8)

        sniffer = manager._sniffer
        self.assertNotIn("snaplen", sniffer.kwargs)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0][0], b"x" * 8)
        self.assertEqual(received[0][2], 100)
        self.assertIn("应用层按 8 字节截断", info["warning"])
        manager.stop()

    def test_snaplen_is_passed_to_backend_when_supported(self) -> None:
        self.mods["conf"].L2listen = NativeSnaplenListener
        received = []
        manager = CaptureManager(lambda raw, ts, wirelen: received.append((raw, ts, wirelen)))

        with (
            patch("traffic_analyzer.capture._load_scapy", return_value=self.mods),
            patch("traffic_analyzer.capture.time.sleep"),
        ):
            info = manager.start(interface="fake0", snaplen=16)

        self.assertEqual(manager._sniffer.kwargs["snaplen"], 16)
        self.assertEqual(info["warning"], "")
        self.assertEqual(received[0][0], b"test")
        manager.stop()

    def test_start_accepts_packets_from_immediate_callback(self) -> None:
        received = []
        manager = CaptureManager(lambda raw, ts, wirelen: received.append((raw, ts, wirelen)))

        with (
            patch("traffic_analyzer.capture._load_scapy", return_value=self.mods),
            patch("traffic_analyzer.capture.time.sleep"),
        ):
            info = manager.start(interface="fake0")

        self.assertEqual(received, [(b"test", 1700000000.25, 4)])
        self.assertTrue(info["running"])
        sniffer = manager._sniffer
        manager.stop()
        self.assertEqual(sniffer.stop_calls, 1)
        self.assertFalse(manager.is_running())
        manager._on_scapy_packet(FakePacket())
        self.assertEqual(len(received), 1)

    def test_start_failure_rolls_back_state(self) -> None:
        FakeSniffer.fail_start = True
        manager = CaptureManager(lambda raw, ts, wirelen: None)

        with (
            patch("traffic_analyzer.capture._load_scapy", return_value=self.mods),
            patch("traffic_analyzer.capture.time.sleep"),
            self.assertRaises(CaptureError),
        ):
            manager.start(interface="fake0")

        self.assertFalse(manager.is_running())
        self.assertIsNone(manager._sniffer)
        self.assertFalse(manager._starting)

    def test_start_auto_resolves_interface_and_keeps_reason(self) -> None:
        manager = CaptureManager(lambda raw, ts, wirelen: None)
        auto = {
            "name": "fake0",
            "description": "Fake NIC",
            "reason": "近 0.8 秒收发流量最高（12.0 KB/s）。",
            "ranking": [],
            "fallback": False,
        }

        with (
            patch("traffic_analyzer.capture._load_scapy", return_value=self.mods),
            patch("traffic_analyzer.capture.time.sleep"),
            patch.object(manager, "active_interface", return_value=auto) as detect,
        ):
            info = manager.start(interface="auto")

        detect.assert_called_once()
        self.assertEqual(manager._sniffer.kwargs["iface"], "fake0")
        self.assertEqual(info["selected_by"], "auto")
        self.assertEqual(info["auto"]["reason"], auto["reason"])
        self.assertEqual(info["interface"], "fake0")
        manager.stop()


class ActiveInterfaceSelectionTest(unittest.TestCase):
    def counter(self, recv: int, sent: int = 0) -> SimpleNamespace:
        return SimpleNamespace(bytes_recv=recv, bytes_sent=sent)

    def item(self, name, kind, addresses=None, default=False, rank=30, mac=""):
        return {
            "name": name,
            "description": name,
            "kind": kind,
            "kind_label": kind,
            "addresses": ["10.0.0.5"] if addresses is None else addresses,
            "mac": mac,
            "is_default": default,
            "sort_rank": rank,
        }

    def test_auto_tokens(self) -> None:
        for value in ("auto", "AUTO", "__auto__", "自动"):
            self.assertTrue(is_auto_interface(value))
        for value in (None, "", "WLAN", "fake0"):
            self.assertFalse(is_auto_interface(value))

    def test_prefers_busiest_eligible_interface(self) -> None:
        items = [
            self.item("WLAN", "wireless", default=True, rank=30),
            self.item("Loopback Pseudo-Interface 1", "loopback", ["127.0.0.1"], rank=10),
            self.item("WAN Miniport (IP)", "wan_miniport", rank=70),
        ]
        first = {
            "WLAN": self.counter(1000),
            "Loopback Pseudo-Interface 1": self.counter(500),
            "WAN Miniport (IP)": self.counter(0),
        }
        last = {
            "WLAN": self.counter(6000),
            "Loopback Pseudo-Interface 1": self.counter(10500),
            "WAN Miniport (IP)": self.counter(9_000_000),
        }
        stats = {name: SimpleNamespace(isup=True) for name in first}

        result = _select_active_interface(items, first, last, stats, {}, 1.0)

        self.assertEqual(result["name"], "Loopback Pseudo-Interface 1")
        self.assertFalse(result["fallback"])
        self.assertIn("本机代理", result["reason"])
        self.assertEqual(result["ranking"][0]["name"], "Loopback Pseudo-Interface 1")
        self.assertTrue(result["ranking"][0]["selected"])
        miniport = next(row for row in result["ranking"] if row["name"].startswith("WAN"))
        self.assertTrue(miniport["excluded"])
        self.assertGreater(miniport["bytes"], 0)

    def test_skips_miniport_even_when_it_has_most_bytes(self) -> None:
        items = [
            self.item("WLAN", "wireless", default=True),
            self.item("WAN Miniport (IP)", "wan_miniport", rank=70),
        ]
        first = {"WLAN": self.counter(0), "WAN Miniport (IP)": self.counter(0)}
        last = {"WLAN": self.counter(2048), "WAN Miniport (IP)": self.counter(10_000_000)}
        stats = {name: SimpleNamespace(isup=True) for name in first}

        result = _select_active_interface(items, first, last, stats, {}, 2.0)

        self.assertEqual(result["name"], "WLAN")
        self.assertEqual(result["rate"], 1024.0)

    def test_falls_back_to_default_when_no_traffic(self) -> None:
        items = [
            self.item("WLAN", "wireless", default=True),
            self.item("Ethernet", "ethernet"),
        ]
        first = {"WLAN": self.counter(100), "Ethernet": self.counter(50)}
        last = {"WLAN": self.counter(100), "Ethernet": self.counter(50)}
        stats = {name: SimpleNamespace(isup=True) for name in first}

        result = _select_active_interface(items, first, last, stats, {}, 1.0)

        self.assertEqual(result["name"], "WLAN")
        self.assertTrue(result["fallback"])
        self.assertIn("默认", result["reason"])

    def test_loopback_packet_sample_can_win_when_os_counters_are_zero(self) -> None:
        # Windows 的 psutil 不统计回环流量，抓包采样值需要覆盖 0 计数。
        items = [
            self.item("WLAN", "wireless", default=True),
            self.item("Loopback Pseudo-Interface 1", "loopback", ["127.0.0.1"]),
        ]
        first = {
            "WLAN": self.counter(1000),
            "Loopback Pseudo-Interface 1": self.counter(0),
        }
        last = {
            "WLAN": self.counter(3000),
            "Loopback Pseudo-Interface 1": self.counter(0),
        }
        stats = {name: SimpleNamespace(isup=True) for name in first}

        result = _select_active_interface(
            items, first, last, stats, {}, 1.0, loopback_bytes=9000
        )

        self.assertEqual(result["name"], "Loopback Pseudo-Interface 1")
        self.assertIn("本机代理", result["reason"])
        self.assertEqual(result["ranking"][0]["rate"], 9000.0)


if __name__ == "__main__":
    unittest.main()
