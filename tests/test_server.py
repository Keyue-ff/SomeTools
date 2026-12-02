"""HTTP 服务与 API 测试：使用 FakeCapture，不依赖真实抓包权限。"""

from __future__ import annotations

import http.client
import json
import socket
import struct
import threading
import unittest

from traffic_analyzer.capture import CaptureError
from traffic_analyzer.server import ApiHandler, AppConfig, TrafficApp, create_server

MAC_SRC = bytes.fromhex("aabbcc000001")
MAC_DST = bytes.fromhex("aabbcc000002")


def arp_frame() -> bytes:
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, 1,
        MAC_SRC, socket.inet_aton("192.168.1.5"),
        b"\x00" * 6, socket.inet_aton("192.168.1.1"),
    )
    return MAC_DST + MAC_SRC + struct.pack("!H", 0x0806) + arp


def http_frame(host: str = "github.com") -> bytes:
    payload = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    tcp_header = struct.pack("!HHIIBBHHH", 54321, 80, 1, 0, 5 << 4, 0x18, 65535, 0, 0)
    src = socket.inet_aton("192.168.1.5")
    dst = socket.inet_aton("93.184.216.34")
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp_header) + len(payload), 1, 0, 64, 6, 0, src, dst,
    )
    return MAC_DST + MAC_SRC + struct.pack("!H", 0x0800) + ip_header + tcp_header + payload


class FakeCapture:
    def __init__(self, on_packet) -> None:
        self.on_packet = on_packet
        self.running = False
        self.started_with = None
        self.error = ""
        self.warning = ""

    def list_interfaces(self):
        return {
            "interfaces": [{
                "name": "fake0",
                "description": "Fake NIC",
                "addresses": ["10.9.9.9"],
                "mac": "aa:bb:cc:dd:ee:ff",
                "is_default": True,
                "source": "fake",
            }],
            "default": "fake0",
            "backend": "fake",
            "error": "",
        }

    def start(self, interface=None, bpf=None, promiscuous=True, snaplen=262144,
              interfaces=None):
        if self.running:
            raise CaptureError("抓包已在运行中，请先停止当前会话", status=409)
        self.running = True
        self.started_with = {
            "interface": interface,
            "bpf": bpf,
            "promiscuous": promiscuous,
            "snaplen": snaplen,
            "interfaces": list(interfaces or []),
        }
        return self.info()

    def active_interface(self, sample_seconds=0.8, refresh=False):
        return {
            "name": "fake0",
            "description": "Fake NIC",
            "kind": "ethernet",
            "kind_label": "有线",
            "addresses": ["10.9.9.9"],
            "is_default": True,
            "reason": "近 0.8 秒收发流量最高（1.0 KB/s）。",
            "fallback": False,
            "sampled_seconds": sample_seconds,
            "rate": 1024.0,
            "ranking": [],
        }

    def stop(self):
        self.running = False
        return self.info()

    def shutdown(self):
        self.running = False

    def info(self):
        return {
            "running": self.running,
            "interface": "fake0",
            "interface_description": "Fake NIC",
            "bpf": (self.started_with or {}).get("bpf") or "",
            "promiscuous": True,
            "snaplen": 262144,
            "started_at": 0.0,
            "error": self.error,
            "warning": self.warning,
        }

    def emit(self, raw: bytes) -> None:
        self.on_packet(raw, 1700000000.5, len(raw))


class ServerTest(unittest.TestCase):
    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.config = AppConfig(host="127.0.0.1", port=0, buffer_size=50)
        self.app = TrafficApp(self.config, capture_factory=factory)
        self.server = create_server(self.app)
        self.capture = created[0]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    # -- helpers ------------------------------------------------------------
    def request(
        self,
        method: str,
        path: str,
        body=None,
        token: bool = True,
        host: str | None = None,
        headers: dict | None = None,
    ) -> tuple[int, dict, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        if host is not None:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host)
        else:
            conn.putrequest(method, path, skip_accept_encoding=True)
        if token:
            conn.putheader("X-Auth-Token", self.app.token)
        extra = dict(headers or {})
        payload = b""
        if body is not None:
            payload = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
            if "Content-Type" not in extra:
                extra["Content-Type"] = "application/json"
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

    def json_body(self, response_body: bytes):
        return json.loads(response_body.decode("utf-8"))

    # -- tests --------------------------------------------------------------
    def test_index_injects_token_and_security_headers(self) -> None:
        status, headers, body = self.request("GET", "/", token=False)
        self.assertEqual(status, 200)
        html = body.decode("utf-8")
        self.assertIn(self.app.token, html)
        self.assertIn("本地流量分析", html)
        self.assertIn("content-security-policy", headers)
        self.assertNotIn("access-control-allow-origin", headers)

    def test_api_requires_token(self) -> None:
        status, _, body = self.request("GET", "/api/status", token=False)
        self.assertEqual(status, 401)
        self.assertIn("鉴权", self.json_body(body)["error"])

        status, _, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertFalse(self.json_body(body)["capture"]["running"])

        status, _, _ = self.request("POST", "/api/start", token=False, body={})
        self.assertEqual(status, 401)

    def test_host_header_validation(self) -> None:
        status, _, _ = self.request("GET", "/api/status", host="evil.example")
        self.assertEqual(status, 403)

        status, _, _ = self.request("GET", "/api/status", host=f"127.0.0.1:{self.app.port + 1}")
        self.assertEqual(status, 403)

        status, _, _ = self.request("GET", "/api/status", host=f"localhost:{self.app.port}")
        self.assertEqual(status, 200)

    def test_origin_rejected_for_post(self) -> None:
        status, _, _ = self.request(
            "POST", "/api/clear", body={},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(status, 403)

    def test_early_post_rejections_return_response_with_body(self) -> None:
        body = {"padding": "x" * 32768}
        cases = (
            ("host", {"host": "evil.example"}, 403),
            ("origin", {"headers": {"Origin": "http://evil.example"}}, 403),
            ("missing token", {"token": False}, 401),
            ("wrong token", {"token": False, "headers": {"X-Auth-Token": "wrong"}}, 401),
        )
        for label, options, expected in cases:
            with self.subTest(label=label):
                status, _, response = self.request("POST", "/api/start", body=body, **options)
                self.assertEqual(status, expected, response)
        self.assertFalse(self.capture.running)

    def test_buffer_capacity_can_be_changed_at_runtime(self) -> None:
        status, _, raw = self.request("POST", "/api/buffer", body={"capacity": 20000})
        self.assertEqual(status, 200, raw)
        body = json.loads(raw)
        self.assertEqual(body["stats"]["capacity"], 20000)
        self.assertIn("buffer_evictions", body["stats"])

        for invalid in ({"capacity": True}, {"capacity": "20000"}, {"capacity": 99}, {"capacity": 200001}):
            with self.subTest(body=invalid):
                status, _, _ = self.request("POST", "/api/buffer", body=invalid)
                self.assertEqual(status, 400)

        status, _, body = self.request("POST", "/api/buffer", body={"capacity": 5000}, token=False)
        self.assertEqual(status, 401)
        self.assertEqual(self.app.store.capacity, 20000)

    def test_quit_endpoint_stops_server(self) -> None:
        status, _, raw = self.request("POST", "/api/quit")
        self.assertEqual(status, 200, raw)
        self.assertTrue(json.loads(raw)["ok"])
        self.thread.join(timeout=3)
        self.assertFalse(self.thread.is_alive())

    def test_analysis_endpoint_groups_apps_and_sites(self) -> None:
        self.capture.emit(http_frame("api.github.com"))

        status, _, raw = self.request("GET", "/api/analysis?limit=10")
        self.assertEqual(status, 200, raw)
        data = json.loads(raw)
        self.assertEqual(data["summary"]["flows"], 1)
        self.assertEqual(data["summary"]["packets"], 1)
        self.assertEqual(data["categories"][0]["key"], "dev")
        self.assertEqual(data["sites"][0]["label"], "GitHub")
        self.assertEqual(data["sites"][0]["domains"], ["api.github.com"])
        flow = data["flows"][0]
        self.assertEqual(flow["server"]["domain"], "api.github.com")
        self.assertEqual(flow["category"], "dev")
        self.assertTrue(flow["activity"])

        status, _, raw = self.request("GET", "/api/packets?after_id=0")
        packet = json.loads(raw)["packets"][0]
        self.assertEqual(packet["category"], "dev")
        self.assertEqual(packet["service_label"], "GitHub")
        self.assertGreater(packet["flow_id"], 0)

        status, _, raw = self.request("GET", "/api/packets?filter=service%3Agithub")
        self.assertEqual(len(json.loads(raw)["packets"]), 1)

        status, _, raw = self.request("GET", "/api/analysis?limit=9999")
        self.assertEqual(status, 400)

        self.request("POST", "/api/clear")
        status, _, raw = self.request("GET", "/api/analysis")
        self.assertEqual(json.loads(raw)["summary"]["flows"], 0)

    def test_start_stop_clear_and_packets(self) -> None:
        status, _, body = self.request("POST", "/api/start", body={
            "interface": "fake0", "bpf": "arp", "promiscuous": True, "snaplen": 2048,
        })
        self.assertEqual(status, 200, body)
        self.assertTrue(self.capture.running)
        self.assertEqual(self.capture.started_with["bpf"], "arp")
        self.assertEqual(self.capture.started_with["snaplen"], 2048)

        status, _, body = self.request("POST", "/api/start", body={"interface": "fake0"})
        self.assertEqual(status, 409)

        self.capture.emit(arp_frame())
        self.capture.emit(arp_frame())

        status, _, body = self.request("GET", "/api/packets?after_id=0&limit=10")
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertEqual(len(data["packets"]), 2)
        self.assertEqual(data["next_after_id"], 2)
        packet = data["packets"][0]
        self.assertEqual(packet["protocol"], "ARP")
        self.assertNotIn("_raw", packet)

        status, _, body = self.request("GET", "/api/packets/1")
        self.assertEqual(status, 200)
        detail = self.json_body(body)["packet"]
        self.assertIn("0000", detail["hex"])
        self.assertEqual(detail["raw_size"], len(arp_frame()))

        status, _, body = self.request("GET", "/api/packets?latest=1&limit=1")
        self.assertEqual(len(self.json_body(body)["packets"]), 1)
        self.assertEqual(self.json_body(body)["packets"][0]["id"], 2)

        status, _, body = self.request("GET", "/api/packets?filter=" + "protocol%3Aarp")
        self.assertEqual(len(self.json_body(body)["packets"]), 2)

        status, _, body = self.request("GET", "/api/packets?filter=" + "port%3A443")
        self.assertEqual(len(self.json_body(body)["packets"]), 0)

        status, _, body = self.request("GET", "/api/packets?filter=" + "bogus%3A1")
        self.assertEqual(status, 400)
        self.assertIn("过滤条件", self.json_body(body)["error"])

        status, _, body = self.request("GET", "/api/stats")
        stats = self.json_body(body)
        self.assertEqual(stats["total_captured"], 2)

        status, _, body = self.request("POST", "/api/stop")
        self.assertEqual(status, 200)
        self.assertFalse(self.capture.running)

        status, _, body = self.request("POST", "/api/clear")
        self.assertEqual(status, 200)
        self.assertEqual(self.json_body(body)["cleared"], 2)

        status, _, body = self.request("GET", "/api/packets?after_id=0")
        self.assertEqual(self.json_body(body)["packets"], [])

    def test_packet_detail_preserves_original_raw_size(self) -> None:
        frame = arp_frame() + b"\x00" * 5000
        self.capture.emit(frame)

        detail = self.app.packet_detail(1)

        self.assertIsNotNone(detail)
        self.assertEqual(detail["raw_size"], len(frame))
        self.assertEqual(detail["hex_size"], 4096)
        self.assertTrue(detail["raw_truncated"])
        self.assertTrue(detail["hex_truncated"])

    def test_start_validation(self) -> None:
        status, _, _ = self.request("POST", "/api/start", body={"snaplen": 10})
        self.assertEqual(status, 400)

        status, _, _ = self.request("POST", "/api/start", body={"promiscuous": "yes"})
        self.assertEqual(status, 400)

        status, _, _ = self.request("POST", "/api/start", body={"bpf": "x" * 600})
        self.assertEqual(status, 400)

        status, _, _ = self.request("POST", "/api/start", body=b"{not json")
        self.assertEqual(status, 400)

        status, _, _ = self.request(
            "POST", "/api/start", body=b"{}",
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(status, 400)

    def test_body_size_limit(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        conn.putrequest("POST", "/api/start")
        conn.putheader("X-Auth-Token", self.app.token)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "70000")
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        resp.read()
        conn.close()

    def test_export_formats(self) -> None:
        self.capture.emit(arp_frame())
        status, headers, body = self.request("GET", "/api/export?format=csv")
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers["content-type"])
        self.assertTrue(body.startswith(b"\xef\xbb\xbf"))
        self.assertIn("ARP", body.decode("utf-8-sig"))

        status, headers, body = self.request("GET", "/api/export?format=json")
        self.assertEqual(status, 200)
        self.assertEqual(self.json_body(body)["count"], 1)

        status, headers, body = self.request("GET", "/api/export?format=pcap")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/vnd.tcpdump.pcap")
        self.assertEqual(body[:4], b"\xd4\xc3\xb2\xa1")
        self.assertEqual(len(body), 24 + 16 + len(arp_frame()))
        magic, _, _, _, _, snaplen, linktype = struct.unpack("<IHHiIII", body[:24])
        self.assertEqual(magic, 0xA1B2C3D4)
        self.assertEqual(linktype, 1)
        self.assertEqual(snaplen, 262144)

        status, _, body = self.request("GET", "/api/export?format=xml")
        self.assertEqual(status, 400)

    def test_static_resolution_blocks_traversal(self) -> None:
        self.assertIsNone(ApiHandler._resolve_static("../server.py"))
        self.assertIsNone(ApiHandler._resolve_static("..\\server.py"))
        self.assertIsNone(ApiHandler._resolve_static("%2e%2e/server.py"))
        self.assertIsNone(ApiHandler._resolve_static("/etc/passwd"))
        self.assertIsNotNone(ApiHandler._resolve_static("index.html"))

        status, headers, body = self.request("GET", "/style.css", token=False)
        self.assertEqual(status, 200)
        self.assertIn("text/css", headers["content-type"])

        status, _, _ = self.request("GET", "/%2e%2e/traffic_analyzer/server.py", token=False)
        self.assertEqual(status, 404)

    def test_unknown_api_and_options(self) -> None:
        status, _, _ = self.request("GET", "/api/nope")
        self.assertEqual(status, 404)
        status, _, _ = self.request("OPTIONS", "/api/status", token=False)
        self.assertEqual(status, 403)
        status, _, _ = self.request("GET", "/nope", token=False)
        self.assertEqual(status, 404)

    def test_interfaces(self) -> None:
        status, _, body = self.request("GET", "/api/interfaces")
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertEqual(data["default"], "fake0")
        self.assertEqual(data["interfaces"][0]["name"], "fake0")

    def test_active_interface_endpoint(self) -> None:
        status, _, body = self.request("GET", "/api/interfaces/active?sample=0.5&refresh=1")
        self.assertEqual(status, 200)
        active = self.json_body(body)["active"]
        self.assertEqual(active["name"], "fake0")
        self.assertFalse(active["fallback"])
        self.assertEqual(active["sampled_seconds"], 0.5)


if __name__ == "__main__":
    unittest.main()
