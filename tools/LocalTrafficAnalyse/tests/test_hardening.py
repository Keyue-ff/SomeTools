"""导出安全与导入原子性测试：CSV 公式注入、混合链路层、replace 原子性。"""

from __future__ import annotations

import csv
import http.client
import io
import json
import struct
import threading
import unittest

from traffic_analyzer.server import AppConfig, ApiError, TrafficApp, create_server
from traffic_analyzer.store import PacketStore

MAC_SRC = bytes.fromhex("aabbcc000001")
MAC_DST = bytes.fromhex("aabbcc000002")


class FakeCapture:
    def __init__(self, on_packet) -> None:
        self.on_packet = on_packet
        self.running = False

    def list_interfaces(self):
        return {"interfaces": [], "default": "", "backend": "fake", "error": ""}

    def start(self, interface=None, bpf=None, promiscuous=True, snaplen=262144):
        self.running = True
        return self.info()

    def stop(self):
        self.running = False
        return self.info()

    def shutdown(self):
        self.running = False

    def info(self):
        return {"running": self.running, "interface": "fake0", "error": ""}

    def emit(self, raw: bytes) -> None:
        self.on_packet(raw, 1700000000.5, len(raw))


def http_frame(host: str = "github.com") -> bytes:
    payload = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    tcp_header = struct.pack("!HHIIBBHHH", 54321, 80, 1, 0, 5 << 4, 0x18, 65535, 0, 0)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp_header) + len(payload), 1, 0, 64, 6, 0,
        bytes([192, 168, 1, 5]), bytes([93, 184, 216, 34]),
    )
    return MAC_DST + MAC_SRC + struct.pack("!H", 0x0800) + ip_header + tcp_header + payload


def build_pcap(packets: list[tuple[bytes, float]], linktype: int = 1) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
    for raw, ts in packets:
        sec = int(ts)
        frac = int(round((ts - sec) * 1_000_000))
        out += struct.pack("<IIII", sec, frac, len(raw), len(raw))
        out += raw
    return bytes(out)


def make_record(**extra) -> dict:
    record = {
        "ts": 1700000000.0,
        "time": "2023-11-14 22:13:20.000",
        "length": 100,
        "captured_length": 100,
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
        "process": "",
        "pid": None,
        "linktype": 1,
        "details": {},
    }
    record.update(extra)
    return record


class AppTestCase(unittest.TestCase):
    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.app = TrafficApp(
            AppConfig(host="127.0.0.1", port=0, buffer_size=100),
            capture_factory=factory,
        )
        self.capture = created[0]

    def add_record(self, **extra) -> dict:
        record = make_record(**extra)
        self.app.flows.update(record)
        self.app.store.add(record, b"")
        return record

    @staticmethod
    def csv_rows(body: bytes) -> list[list[str]]:
        return list(csv.reader(io.StringIO(body.decode("utf-8-sig"))))


class CsvInjectionTest(AppTestCase):
    HAZARDS = ["=cmd|' /C calc'!A0", "+SUM(A1:A9)", "-1+1", "@x", "\t=1+1"]

    def test_packet_csv_escapes_formula_cells(self) -> None:
        for hazard in self.HAZARDS:
            self.add_record(dst_domain=hazard, summary=hazard, process=hazard, activity=hazard)
        self.add_record(dst_domain="example.com", summary="正常摘要")

        body, content_type, filename = self.app.export("csv", "")
        self.assertIn("text/csv", content_type)
        self.assertTrue(filename.startswith("traffic-"))
        self.assertTrue(body.startswith(b"\xef\xbb\xbf"))

        rows = self.csv_rows(body)
        header = rows[0]
        self.assertEqual(header[0], "id")
        self.assertEqual(header[7], "dst_domain")
        self.assertEqual(header[22], "summary")
        self.assertNotIn("'", header[7])

        index = {name: pos for pos, name in enumerate(header)}
        hazard_rows = [row for row in rows[1:] if row[index["dst_domain"]] != "example.com"]
        self.assertEqual(len(hazard_rows), len(self.HAZARDS))
        for hazard, row in zip(self.HAZARDS, hazard_rows):
            for column in ("dst_domain", "process", "activity", "summary"):
                cell = row[index[column]]
                self.assertTrue(cell.startswith("'"), f"{column} 未转义：{cell!r}")
                self.assertEqual(cell[1:], hazard)

        normal = rows[-1]
        self.assertEqual(normal[index["dst_domain"]], "example.com")
        self.assertEqual(normal[index["summary"]], "正常摘要")
        self.assertEqual(normal[index["length"]], "100")
        self.assertEqual(normal[index["src"]], "10.0.0.1")

    def test_analysis_csv_escapes_all_scopes(self) -> None:
        self.add_record(
            process="=cmd",
            dst_domain="-1+1",
            activity="+SUM",
            category="custom",
            category_label="@x",
            site_key="site:evil",
            site_label="=SITE",
            service_label="+SERVICE",
            service_key="evil",
            pids=[4242],
        )

        flows = self.csv_rows(self.app.export_analysis("csv", "flows")[0])
        header = flows[0]
        index = {name: pos for pos, name in enumerate(header)}
        cells = flows[1]
        self.assertEqual(cells[index["应用"]], "'=cmd")
        self.assertEqual(cells[index["目标域名"]], "'-1+1")
        self.assertEqual(cells[index["用途说明"]], "'+SUM")
        self.assertEqual(cells[index["目标服务"]], "'+SERVICE")

        apps = self.csv_rows(self.app.export_analysis("csv", "apps")[0])
        self.assertEqual(apps[1][0], "'=cmd")

        sites = self.csv_rows(self.app.export_analysis("csv", "sites")[0])
        self.assertEqual(sites[1][0], "'=SITE")
        self.assertEqual(sites[1][1], "'-1+1")

        categories = self.csv_rows(self.app.export_analysis("csv", "categories")[0])
        self.assertEqual(categories[1][0], "'@x")
        # 百分比是数字文本，不应被当作公式
        self.assertEqual(categories[1][1], "100.0")
        self.assertFalse(categories[1][1].startswith("'"))

    def test_cell_helper_keeps_numbers(self) -> None:
        from traffic_analyzer.server import _csv_cell

        self.assertEqual(_csv_cell(None), None)
        self.assertEqual(_csv_cell(0), 0)
        self.assertEqual(_csv_cell(-12), -12)
        self.assertEqual(_csv_cell(3.5), 3.5)
        self.assertEqual(_csv_cell("正常"), "正常")
        self.assertEqual(_csv_cell(""), "")
        self.assertEqual(_csv_cell("=1+1"), "'=1+1")
        self.assertEqual(_csv_cell(-1), -1)


class MixedLinktypeExportTest(AppTestCase):
    def test_mixed_linktype_export_rejected(self) -> None:
        self.app.store.add(make_record(linktype=1), b"\x00" * 40)
        self.app.store.add(make_record(linktype=101, dst="10.0.0.9"), b"\x00" * 40)
        self.assertEqual(self.app.store.stats()["linktypes"], [1, 101])

        with self.assertRaises(ApiError) as ctx:
            self.app.export("pcap", "")
        self.assertEqual(ctx.exception.status, 400)
        self.assertIn("链路层", ctx.exception.message)

    def test_single_linktype_export_uses_exported_subset(self) -> None:
        self.app.store.add(make_record(linktype=1), b"\x01" * 40)
        self.app.store.add(make_record(linktype=101, dst="10.0.0.9"), b"\x02" * 40)

        # 过滤后只剩 linktype=101 的记录：应按子集判定并生成 101 的 pcap
        body, content_type, _ = self.app.export("pcap", "dst:10.0.0.9")
        self.assertEqual(content_type, "application/vnd.tcpdump.pcap")
        magic, _, _, _, _, snaplen, linktype = struct.unpack("<IHHiIII", body[:24])
        self.assertEqual(magic, 0xA1B2C3D4)
        self.assertEqual(linktype, 101)
        self.assertEqual(snaplen, 262144)
        self.assertEqual(len(body), 24 + 16 + 40)

        # 单一 linktype 的完整缓冲也能正常导出
        body, _, _ = self.app.export("pcap", "dst:10.0.0.1")
        _, _, _, _, _, _, linktype = struct.unpack("<IHHiIII", body[:24])
        self.assertEqual(linktype, 1)


class MixedLinktypeHttpTest(unittest.TestCase):
    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.app = TrafficApp(
            AppConfig(host="127.0.0.1", port=0, buffer_size=100),
            capture_factory=factory,
        )
        self.server = create_server(self.app)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, path: str) -> tuple[int, dict, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        conn.putrequest("GET", path, skip_accept_encoding=True)
        conn.putheader("X-Auth-Token", self.app.token)
        conn.endheaders()
        resp = conn.getresponse()
        data = resp.read()
        headers = {key.lower(): value for key, value in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, headers, data

    def test_export_pcap_returns_400_for_mixed_linktypes(self) -> None:
        self.app.store.add(make_record(linktype=1), b"\x00" * 40)
        self.app.store.add(make_record(linktype=101), b"\x00" * 40)

        status, _, body = self.request("/api/export?format=pcap")
        self.assertEqual(status, 400, body)
        self.assertIn("链路层", json.loads(body)["error"])

    def test_export_pcap_ok_for_single_linktype(self) -> None:
        self.app.store.add(make_record(linktype=101), b"\x00" * 40)
        status, headers, body = self.request("/api/export?format=pcap")
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["content-type"], "application/vnd.tcpdump.pcap")
        _, _, _, _, _, _, linktype = struct.unpack("<IHHiIII", body[:24])
        self.assertEqual(linktype, 101)


class ReplaceAtomicityTest(AppTestCase):
    def test_truncated_pcap_replace_keeps_old_data(self) -> None:
        self.capture.emit(http_frame())
        self.assertEqual(len(self.app.store), 1)
        old_flows = self.app.flows.stats()["flows"]

        good = build_pcap([(http_frame(), 1.0)])
        truncated = good + struct.pack("<IIII", 2, 0, 60, 60) + b"x" * 10

        with self.assertRaises(ApiError) as ctx:
            self.app.import_pcap(truncated, "replace")
        self.assertEqual(ctx.exception.status, 400)
        self.assertIn("截断", ctx.exception.message)
        self.assertEqual(len(self.app.store), 1)
        self.assertEqual(self.app.flows.stats()["flows"], old_flows)

        # 合法 replace 仍然清空并完整导入
        result = self.app.import_pcap(build_pcap([(http_frame(), 1.0), (http_frame("a.com"), 2.0)]), "replace")
        self.assertEqual(result["imported"], 2)
        self.assertEqual(len(self.app.store), 2)

    def test_all_invalid_session_replace_keeps_old_data(self) -> None:
        self.capture.emit(http_frame())
        self.assertEqual(len(self.app.store), 1)

        payload = {
            "format": "local-traffic-session",
            "version": 1,
            "packets": [
                {"record": {"ts": "bad", "linktype": 1}},
                {"record": {"ts": 1.0, "linktype": 147}},
                {"record": {"ts": 1.0, "linktype": "abc"}},
                "not-a-dict",
                {"record": {"linktype": 1}},
            ],
        }
        with self.assertRaises(ApiError) as ctx:
            self.app.import_session(payload, "replace")
        self.assertEqual(ctx.exception.status, 400)
        self.assertIn("没有可导入", ctx.exception.message)
        self.assertEqual(len(self.app.store), 1)
        self.assertEqual(self.app.flows.stats()["flows"], 1)

        # append 行为不变：全部非法时不清空，返回统计信息
        result = self.app.import_session(payload, "append")
        self.assertTrue(result["ok"])
        self.assertEqual(result["imported"], 0)
        self.assertEqual(result["skipped"], 5)
        self.assertEqual(len(self.app.store), 1)

    def test_valid_session_replace_clears_and_imports(self) -> None:
        self.capture.emit(http_frame())
        payload = {
            "format": "local-traffic-session",
            "version": 1,
            "packets": [
                {"record": {"ts": 1.0, "length": 10, "src_ip": "10.1.1.1", "dst_ip": "10.2.2.2"}},
                {"record": {"ts": 2.0, "length": 10, "src_ip": "10.1.1.3", "dst_ip": "10.2.2.4"}},
            ],
        }
        result = self.app.import_session(payload, "replace")
        self.assertEqual(result["imported"], 2)
        self.assertEqual(len(self.app.store), 2)


class SessionLinktypeValidationTest(AppTestCase):
    def test_invalid_linktype_skipped_and_missing_defaults_to_ethernet(self) -> None:
        payload = {
            "format": "local-traffic-session",
            "version": 1,
            "packets": [
                {"record": {"ts": 1.0, "length": 10, "src_ip": "10.1.1.1",
                            "dst_ip": "10.2.2.2", "linktype": 101}},
                {"record": {"ts": 2.0, "length": 10, "src_ip": "10.1.1.3",
                            "dst_ip": "10.2.2.4"}},
                {"record": {"ts": 3.0, "length": 10, "src_ip": "10.1.1.5",
                            "dst_ip": "10.2.2.6", "linktype": 147}},
                {"record": {"ts": 4.0, "length": 10, "src_ip": "10.1.1.7",
                            "dst_ip": "10.2.2.8", "linktype": "bad"}},
            ],
        }
        result = self.app.import_session(payload, "append")
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["skipped"], 2)
        self.assertEqual(self.app.store.linktypes(), [1, 101])
        self.assertEqual(result["stats"]["linktypes"], [1, 101])
        self.assertEqual(result["stats"]["linktype"], 101)


class StoreLinktypesTest(unittest.TestCase):
    def test_linktypes_collected_and_cleared(self) -> None:
        store = PacketStore(capacity=10)
        self.assertEqual(store.linktypes(), [])
        self.assertEqual(store.stats()["linktypes"], [])

        store.add(make_record(linktype=1), b"")
        store.add(make_record(linktype=101), b"")
        self.assertEqual(store.linktypes(), [1, 101])
        # 主 linktype 仍为首个
        self.assertEqual(store.linktype(), 1)
        self.assertEqual(store.stats()["linktype"], 1)

        store.clear()
        self.assertEqual(store.linktypes(), [])
        self.assertEqual(store.stats()["linktypes"], [])


if __name__ == "__main__":
    unittest.main()
