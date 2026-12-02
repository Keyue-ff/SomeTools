"""PCAP 导入、会话快照、趋势与详情预览测试。"""

from __future__ import annotations

import http.client
import json
import socket
import struct
import threading
import unittest

from traffic_analyzer.pcapfile import PcapError, iter_pcap
from traffic_analyzer.server import (
    MAX_PCAP_BYTES,
    ApiError,
    AppConfig,
    TrafficApp,
    create_server,
)
from traffic_analyzer.store import PacketStore

try:  # 兼容 unittest discover -s tests 与直接运行
    from test_server import FakeCapture
except ImportError:  # pragma: no cover
    from tests.test_server import FakeCapture

MAC_SRC = bytes.fromhex("aabbcc000001")
MAC_DST = bytes.fromhex("aabbcc000002")


def eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return MAC_DST + MAC_SRC + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header + payload


def tcp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def http_frame(host: str = "github.com") -> bytes:
    payload = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    return eth(ipv4("192.168.1.5", "93.184.216.34", 6, tcp(54321, 80, payload)))


def dns_frame(name: str = "example.com") -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    return eth(ipv4("192.168.1.5", "8.8.8.8", 17, udp(53000, 53, query)))


def build_pcap(
    packets: list[tuple[bytes, float]],
    linktype: int = 1,
    nano: bool = False,
    endian: str = "<",
    snaplen: int = 262144,
) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    divisor = 1_000_000_000 if nano else 1_000_000
    out = bytearray(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype))
    for raw, ts in packets:
        sec = int(ts)
        frac = int(round((ts - sec) * divisor))
        if frac >= divisor:
            sec += 1
            frac -= divisor
        out += struct.pack(endian + "IIII", sec, frac, len(raw), len(raw))
        out += raw
    return bytes(out)


def make_record(length: int = 100, **extra) -> dict:
    record = {
        "ts": 1700000000.0,
        "time": "2023-11-14 22:13:20.000",
        "length": length,
        "captured_length": length,
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 12345,
        "dst_port": 80,
        "transport": "TCP",
        "app": "—",
        "protocol": "TCP",
        "direction": "outbound",
        "summary": "test",
        "linktype": 1,
        "details": {},
    }
    record.update(extra)
    return record


class PcapFileTest(unittest.TestCase):
    def test_micro_and_nano_both_endian(self) -> None:
        raw = b"abcdef"
        for endian in ("<", ">"):
            for nano in (False, True):
                with self.subTest(endian=endian, nano=nano):
                    data = build_pcap([(raw, 1700000000.25)], nano=nano, endian=endian)
                    items = list(iter_pcap(data))
                    self.assertEqual(len(items), 1)
                    got_raw, ts, wirelen, linktype = items[0]
                    self.assertEqual(got_raw, raw)
                    self.assertAlmostEqual(ts, 1700000000.25, places=6)
                    self.assertEqual(wirelen, len(raw))
                    self.assertEqual(linktype, 1)

    def test_pcapng_rejected(self) -> None:
        data = struct.pack("<I", 0x0A0D0D0A) + b"\x00" * 32
        with self.assertRaises(PcapError) as ctx:
            list(iter_pcap(data))
        self.assertIn("pcapng", str(ctx.exception))
        self.assertIn("Wireshark", str(ctx.exception))

    def test_truncated_header_and_body(self) -> None:
        with self.assertRaises(PcapError):
            list(iter_pcap(b"\xd4\xc3\xb2\xa1" + b"\x00" * 10))

        header = build_pcap([], snaplen=262144)
        with self.assertRaises(PcapError) as ctx:
            list(iter_pcap(header + b"\x00" * 8))
        self.assertIn("截断", str(ctx.exception))

        raw = b"x" * 20
        data = header + struct.pack("<IIII", 1, 0, 100, 100) + raw
        with self.assertRaises(PcapError) as ctx:
            list(iter_pcap(data))
        self.assertIn("截断", str(ctx.exception))

    def test_invalid_snaplen_and_incl_len(self) -> None:
        bad_snaplen = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 0, 1)
        with self.assertRaises(PcapError) as ctx:
            list(iter_pcap(bad_snaplen))
        self.assertIn("snaplen", str(ctx.exception))

        header = build_pcap([], snaplen=64)
        data = header + struct.pack("<IIII", 1, 0, 65, 65) + b"x" * 65
        with self.assertRaises(PcapError) as ctx:
            list(iter_pcap(data))
        self.assertIn("incl_len", str(ctx.exception))

    def test_bad_magic_and_version(self) -> None:
        with self.assertRaises(PcapError):
            list(iter_pcap(b"\x00\x01\x02\x03" + b"\x00" * 20))

        header = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 3, 0, 0, 0, 262144, 1))
        with self.assertRaises(PcapError) as ctx:
            list(iter_pcap(bytes(header)))
        self.assertIn("版本", str(ctx.exception))


class ImportPcapAppTest(unittest.TestCase):
    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=100), capture_factory=factory)
        self.capture = created[0]

    def test_append_import_and_replace(self) -> None:
        data = build_pcap([(http_frame(), 1700000000.0), (dns_frame(), 1700000001.0)])

        result = self.app.import_pcap(data, "append")
        self.assertTrue(result["ok"])
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["skipped_errors"], 0)
        self.assertEqual(result["skipped_unsupported"], 0)
        self.assertEqual(result["linktype"], 1)
        self.assertEqual(result["stats"]["total_captured"], 2)
        self.assertEqual(len(self.app.store), 2)
        self.assertIn("elapsed_ms", result)

        # 历史包不进入当前速率与趋势
        trend = self.app.store.trend(10)
        self.assertEqual(sum(item["packets"] for item in trend["series"]), 0)
        self.assertEqual(self.app.store.stats()["packets_per_second"], 0.0)

        # 分类与连接归组生效
        detail = self.app.packet_detail(1)
        self.assertEqual(detail["category"], "dev")
        self.assertGreater(detail["flow_id"], 0)

        # replace 清空后只保留本次导入
        self.capture.emit(http_frame())
        self.assertEqual(len(self.app.store), 3)
        result = self.app.import_pcap(data, "replace")
        self.assertEqual(result["imported"], 2)
        self.assertEqual(len(self.app.store), 2)

    def test_unsupported_linktype_reports_error(self) -> None:
        data = build_pcap([(b"\x00" * 40, 1700000000.0)], linktype=147)
        with self.assertRaises(ApiError) as ctx:
            self.app.import_pcap(data, "append")
        self.assertEqual(ctx.exception.status, 400)
        self.assertIn("linktype", ctx.exception.message)

    def test_invalid_mode_and_bad_pcap(self) -> None:
        with self.assertRaises(ApiError):
            self.app.import_pcap(b"", "bogus")
        with self.assertRaises(ApiError) as ctx:
            self.app.import_pcap(b"not a pcap", "append")
        self.assertEqual(ctx.exception.status, 400)
        self.assertIn("PCAP", ctx.exception.message)

    def test_packet_errors_are_skipped(self) -> None:
        data = build_pcap([(http_frame(), 1.0), (dns_frame(), 2.0)])
        calls = {"n": 0}
        original = self.app._ingest

        def flaky(raw, ts, wirelen, count_rate=True):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("boom")
            return original(raw, ts, wirelen, count_rate=count_rate)

        self.app._ingest = flaky  # type: ignore[method-assign]
        result = self.app.import_pcap(data, "append")
        self.assertEqual(result["imported"], 1)
        self.assertEqual(result["skipped_errors"], 1)

    def test_replace_keeps_existing_data_when_file_invalid(self) -> None:
        self.capture.emit(http_frame())
        self.assertEqual(len(self.app.store), 1)

        # 非法文件：replace 不应清空旧缓冲
        with self.assertRaises(ApiError):
            self.app.import_pcap(b"not a pcap", "replace")
        self.assertEqual(len(self.app.store), 1)

        # 不支持的 linktype：replace 也不应清空
        unsupported = build_pcap([(b"\x00" * 40, 1.0)], linktype=147)
        with self.assertRaises(ApiError):
            self.app.import_pcap(unsupported, "replace")
        self.assertEqual(len(self.app.store), 1)

        # 合法 replace 仍然生效
        good = build_pcap([(http_frame(), 1.0), (dns_frame(), 2.0)])
        result = self.app.import_pcap(good, "replace")
        self.assertEqual(result["imported"], 2)
        self.assertEqual(len(self.app.store), 2)


class SessionRoundTripTest(unittest.TestCase):
    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=100), capture_factory=factory)
        self.capture = created[0]

    def test_export_clear_import_restores_packets_and_flows(self) -> None:
        self.capture.emit(http_frame("api.github.com"))
        self.capture.emit(dns_frame())

        body, filename = self.app.export_session(limit=100, include_raw=True)
        self.assertTrue(filename.startswith("session-"))
        self.assertTrue(filename.endswith(".json"))
        payload = json.loads(body.decode("utf-8"))
        self.assertEqual(payload["format"], "local-traffic-session")
        self.assertEqual(payload["version"], 1)
        self.assertEqual(len(payload["packets"]), 2)
        self.assertIn("raw", payload["packets"][0])
        self.assertIn("analysis", payload)

        self.app.clear()
        self.assertEqual(len(self.app.store), 0)

        result = self.app.import_session(payload, "replace")
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["skipped"], 0)
        self.assertEqual(len(self.app.store), 2)
        self.assertEqual(self.app.flows.stats()["flows"], 2)

        detail = self.app.packet_detail(self.app.store.last_id() - 1)
        self.assertEqual(detail["dst_domain"], "api.github.com")
        self.assertEqual(detail["category"], "dev")
        self.assertGreater(detail["flow_id"], 0)

        analysis = self.app.analysis(10)
        labels = {site["label"] for site in analysis["sites"]}
        self.assertIn("GitHub", labels)

    def test_export_without_raw_can_be_imported(self) -> None:
        self.capture.emit(http_frame())
        body, _ = self.app.export_session(limit=10, include_raw=False)
        payload = json.loads(body.decode("utf-8"))
        self.assertNotIn("raw", payload["packets"][0])

        self.app.clear()
        result = self.app.import_session(payload)
        self.assertEqual(result["imported"], 1)
        self.assertEqual(len(self.app.store), 1)

    def test_session_validation(self) -> None:
        with self.assertRaises(ApiError) as ctx:
            self.app.export_session(limit=0)
        self.assertEqual(ctx.exception.status, 400)
        with self.assertRaises(ApiError):
            self.app.export_session(limit=50001)

        bad_format = {"format": "other", "version": 1, "packets": []}
        with self.assertRaises(ApiError) as ctx:
            self.app.import_session(bad_format)
        self.assertIn("format", ctx.exception.message)

        bad_version = {"format": "local-traffic-session", "version": 2, "packets": []}
        with self.assertRaises(ApiError) as ctx:
            self.app.import_session(bad_version)
        self.assertIn("版本", ctx.exception.message)

        no_packets = {"format": "local-traffic-session", "version": 1, "packets": "x"}
        with self.assertRaises(ApiError):
            self.app.import_session(no_packets)

    def test_bad_session_packets_are_skipped(self) -> None:
        payload = {
            "format": "local-traffic-session",
            "version": 1,
            "packets": [
                {"record": {"ts": 1.0, "length": 1, "linktype": 1}, "raw": "!!not-base64!!"},
                {"record": {"ts": 2.0, "length": 1, "linktype": 1}},
            ],
        }
        result = self.app.import_session(payload)
        self.assertEqual(result["imported"], 1)
        self.assertEqual(result["skipped"], 1)


class TrendTest(unittest.TestCase):
    def test_trend_ascending_padded_and_ignores_history(self) -> None:
        store = PacketStore(capacity=10)
        for _ in range(3):
            store.add(make_record(), b"")
        series = store.trend(10)
        self.assertEqual(series["seconds"], 10)
        self.assertEqual(len(series["series"]), 10)
        times = [item["t"] for item in series["series"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual(series["end"], times[-1])
        self.assertEqual(series["series"][-1]["packets"], 3)
        self.assertTrue(all(item["packets"] == 0 for item in series["series"][:-1]))

        before = sum(item["packets"] for item in store.trend(10)["series"])
        store.add(make_record(), b"", count_rate=False)
        after = sum(item["packets"] for item in store.trend(10)["series"])
        self.assertEqual(before, after)

    def test_trend_clamps_seconds_and_clears(self) -> None:
        store = PacketStore(capacity=10)
        self.assertEqual(store.trend(1)["seconds"], 10)
        self.assertEqual(len(store.trend(999)["series"]), 120)
        store.add(make_record(), b"")
        store.clear()
        self.assertEqual(sum(item["packets"] for item in store.trend(10)["series"]), 0)


class TextPreviewTest(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TrafficApp(
            AppConfig(host="127.0.0.1", port=0, buffer_size=10),
            capture_factory=lambda cb: FakeCapture(cb),
        )

    def test_http_preview_and_control_bytes(self) -> None:
        self.app._on_packet(http_frame(), 1700000000.0, 100)
        detail = self.app.packet_detail(1)
        self.assertIn("GET / HTTP/1.1", detail["text_preview"])
        self.assertIn("\r\n", detail["text_preview"])

        self.app._on_packet(b"\x00\x01\xffabc", 1700000001.0, 6)
        detail = self.app.packet_detail(2)
        self.assertIn("·", detail["text_preview"])
        self.assertNotIn("\x00", detail["text_preview"])
        self.assertIn("abc", detail["text_preview"])


class HttpImportTest(unittest.TestCase):
    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.config = AppConfig(host="127.0.0.1", port=0, buffer_size=100)
        self.app = TrafficApp(self.config, capture_factory=factory)
        self.server = create_server(self.app)
        self.capture = created[0]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, method: str, path: str, body=None, token: bool = True, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        conn.putrequest(method, path, skip_accept_encoding=True)
        if token:
            conn.putheader("X-Auth-Token", self.app.token)
        extra = dict(headers or {})
        payload = b""
        if body is not None:
            if isinstance(body, str):
                payload = body.encode("utf-8")
            elif isinstance(body, (bytes, bytearray)):
                payload = bytes(body)
            else:
                payload = json.dumps(body).encode("utf-8")
                extra.setdefault("Content-Type", "application/json")
            extra["Content-Length"] = str(len(payload))
        for key, value in extra.items():
            conn.putheader(key, value)
        conn.endheaders()
        if payload:
            conn.send(payload)
        resp = conn.getresponse()
        data = resp.read()
        info = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, info, data

    def test_binary_pcap_import(self) -> None:
        data = build_pcap([(http_frame(), 1.0), (dns_frame(), 2.0)])
        status, _, body = self.request(
            "POST", "/api/import/pcap?mode=replace", body=data,
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["linktype"], 1)

        status, _, body = self.request(
            "GET", "/api/packets?after_id=0&limit=10",
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["packets"]), 2)

    def test_bad_pcap_returns_400(self) -> None:
        status, _, body = self.request(
            "POST", "/api/import/pcap", body=b"not a pcap",
            headers={"Content-Type": "application/vnd.tcpdump.pcap"},
        )
        self.assertEqual(status, 400, body)
        self.assertIn("PCAP", json.loads(body)["error"])

    def test_oversized_pcap_returns_413(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        conn.putrequest("POST", "/api/import/pcap")
        conn.putheader("X-Auth-Token", self.app.token)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(MAX_PCAP_BYTES + 1))
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        resp.read()
        conn.close()

    def test_import_requires_token(self) -> None:
        data = build_pcap([(http_frame(), 1.0)])
        status, _, _ = self.request(
            "POST", "/api/import/pcap", body=data, token=False,
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(status, 401)

    def test_session_export_download(self) -> None:
        self.capture.emit(http_frame())
        status, headers, body = self.request("GET", "/api/session/export?limit=100&raw=1")
        self.assertEqual(status, 200, body)
        self.assertIn("attachment", headers["content-disposition"])
        self.assertIn("session-", headers["content-disposition"])
        payload = json.loads(body.decode("utf-8"))
        self.assertEqual(payload["format"], "local-traffic-session")
        self.assertEqual(len(payload["packets"]), 1)

    def test_session_import_endpoint(self) -> None:
        self.capture.emit(http_frame())
        _, _, body = self.request("GET", "/api/session/export?limit=100")
        payload = json.loads(body.decode("utf-8"))

        status, _, body = self.request(
            "POST", "/api/import/session?mode=replace", body=payload,
        )
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertEqual(result["imported"], 1)

    def test_invalid_mode_and_trend(self) -> None:
        status, _, _ = self.request(
            "POST", "/api/import/pcap?mode=bogus", body=b"x",
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(status, 400)

        status, _, body = self.request("GET", "/api/trend?seconds=10")
        self.assertEqual(status, 200, body)
        trend = json.loads(body)
        self.assertEqual(trend["seconds"], 10)
        self.assertEqual(len(trend["series"]), 10)


if __name__ == "__main__":
    unittest.main()
