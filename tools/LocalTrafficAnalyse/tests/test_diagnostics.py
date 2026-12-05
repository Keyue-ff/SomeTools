"""抓包错误路径、坏 PCAP 模糊输入与队列诊断字段的测试。

全部使用 FakeCapture，不需要 Npcap、管理员权限或真实网卡。
"""

from __future__ import annotations

import http.client
import json
import struct
import threading
import unittest

from traffic_analyzer.capture import CaptureError
from traffic_analyzer.server import ApiError, AppConfig, TrafficApp, create_server

PCAPNG_MAGIC = 0x0A0D0D0A


class FakeCapture:
    """可注入启动错误，并按需返回队列诊断字段。"""

    def __init__(self, on_packet) -> None:
        self.on_packet = on_packet
        self.running = False
        self.start_error: CaptureError | None = None
        self.diagnostics = {
            "dropped_by_app": 0,
            "callback_errors": 0,
            "queue_depth": 0,
            "queue_capacity": 4096,
        }

    def list_interfaces(self):
        return {"interfaces": [], "default": "", "backend": "fake", "error": ""}

    def start(self, interface=None, bpf=None, promiscuous=True, snaplen=262144,
              interfaces=None):
        if self.start_error is not None:
            raise self.start_error
        self.running = True
        return self.info()

    def stop(self):
        self.running = False
        return self.info()

    def shutdown(self) -> None:
        self.running = False

    def info(self):
        payload = {
            "running": self.running,
            "interface": "fake0",
            "error": "",
            "warning": "",
        }
        payload.update(self.diagnostics)
        return payload

    def emit(self, raw: bytes) -> None:
        self.on_packet(raw, 1700000000.5, len(raw))


def pcap_header(
    snaplen: int = 262144,
    linktype: int = 1,
    version: tuple[int, int] = (2, 4),
    magic: int = 0xA1B2C3D4,
) -> bytes:
    return struct.pack("<IHHiIII", magic, version[0], version[1], 0, 0, snaplen, linktype)


def record_header(incl_len: int, orig_len: int | None = None) -> bytes:
    return struct.pack("<IIII", 1700000000, 0, incl_len, incl_len if orig_len is None else orig_len)


class ServerCase(unittest.TestCase):
    """启动一个临时 HTTP 服务，复用请求辅助函数。"""

    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.config = AppConfig(host="127.0.0.1", port=0, buffer_size=200)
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

    def request(self, method: str, path: str, body=None, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        conn.putrequest(method, path, skip_accept_encoding=True)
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
        status = resp.status
        conn.close()
        return status, data

    def json_body(self, body: bytes):
        return json.loads(body.decode("utf-8"))


class StartErrorPathTest(ServerCase):
    def test_admin_permission_error_returns_400_with_chinese_message(self) -> None:
        self.capture.start_error = CaptureError(
            "权限不足：抓包需要管理员权限，请以管理员身份重新启动本程序。"
        )

        status, body = self.request("POST", "/api/start", body={"interface": "fake0"})

        self.assertEqual(status, 400)
        error = self.json_body(body)["error"]
        self.assertIn("管理员", error)
        self.assertIn("权限", error)
        self.assertFalse(self.capture.running)

    def test_npcap_missing_error_returns_400(self) -> None:
        self.capture.start_error = CaptureError(
            "未检测到可用的 Npcap/libpcap 抓包驱动，请先安装 Npcap（Windows）或 libpcap 后重试。"
        )

        status, body = self.request("POST", "/api/start", body={"interface": "fake0"})

        self.assertEqual(status, 400)
        self.assertIn("Npcap", self.json_body(body)["error"])

    def test_capture_error_status_is_propagated(self) -> None:
        self.capture.start_error = CaptureError("抓包后端拒绝启动", status=403)

        status, body = self.request("POST", "/api/start", body={"interface": "fake0"})

        self.assertEqual(status, 403)
        self.assertEqual(self.json_body(body)["error"], "抓包后端拒绝启动")

    def test_server_survives_start_failure(self) -> None:
        self.capture.start_error = CaptureError("权限不足")
        status, _ = self.request("POST", "/api/start", body={"interface": "fake0"})
        self.assertEqual(status, 400)

        status, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertFalse(self.json_body(body)["capture"]["running"])


class QueueDiagnosticsStatusTest(ServerCase):
    def test_status_exposes_queue_and_drop_fields(self) -> None:
        self.capture.diagnostics.update({
            "dropped_by_app": 7,
            "callback_errors": 2,
            "queue_depth": 5,
            "queue_capacity": 8192,
        })

        status, body = self.request("GET", "/api/status")

        self.assertEqual(status, 200)
        capture = self.json_body(body)["capture"]
        self.assertEqual(capture["dropped_by_app"], 7)
        self.assertEqual(capture["callback_errors"], 2)
        self.assertEqual(capture["queue_depth"], 5)
        self.assertEqual(capture["queue_capacity"], 8192)

    def test_status_fields_present_when_idle(self) -> None:
        status, body = self.request("GET", "/api/status")

        self.assertEqual(status, 200)
        capture = self.json_body(body)["capture"]
        for field in ("dropped_by_app", "callback_errors", "queue_depth", "queue_capacity"):
            self.assertIn(field, capture)
        self.assertEqual(capture["dropped_by_app"], 0)
        self.assertFalse(capture["running"])


class BadPcapFuzzTest(unittest.TestCase):
    """坏输入必须统一变成 ApiError(400)，且 replace 模式不清空旧缓冲。"""

    def setUp(self) -> None:
        self.app = TrafficApp(
            AppConfig(host="127.0.0.1", port=0, buffer_size=100),
            capture_factory=lambda callback: FakeCapture(callback),
        )
        self.app.store.add(
            {
                "ts": 1700000000.0,
                "length": 60,
                "captured_length": 60,
                "protocol": "TCP",
                "linktype": 1,
                "summary": "导入前的旧数据",
            },
            b"\x00" * 60,
        )

    def bad_inputs(self) -> dict[str, bytes]:
        header = pcap_header()
        return {
            "空文件": b"",
            "3 字节截断": b"\x00\x01\x02",
            "20 字节随机": bytes(range(20)),
            "64 字节伪随机": bytes((i * 37 + 11) % 256 for i in range(64)),
            "pcapng 魔数": struct.pack("<I", PCAPNG_MAGIC) + b"\x00" * 28,
            "错误魔数": pcap_header(magic=0x12345678),
            "版本 3.0": pcap_header(version=(3, 0)),
            "snaplen=0": pcap_header(snaplen=0),
            "snaplen 超限": pcap_header(snaplen=262145),
            "linktype 超限": pcap_header(linktype=70000),
            "记录头截断": header + b"\x00" * 8,
            "记录长度超 snaplen": pcap_header(snaplen=65535) + record_header(70000) + b"\x00" * 70000,
            "记录数据截断": header + record_header(100) + b"\x00" * 10,
            "线上长度异常": header + record_header(16, 20 * 1024 * 1024) + b"\x00" * 16,
        }

    def snapshot(self) -> tuple[int, int, bool]:
        stats = self.app.store.stats()
        return stats["stored"], self.app.store.last_id(), self.app.store.get(1) is not None

    def test_bad_inputs_raise_api_error_400(self) -> None:
        cases = self.bad_inputs()
        self.assertGreaterEqual(len(cases), 12)
        before = self.snapshot()

        for label, data in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ApiError) as ctx:
                    self.app.import_pcap(data, "replace")
                self.assertEqual(ctx.exception.status, 400)
                self.assertTrue(ctx.exception.message)
                # replace 失败时必须保留旧缓冲与 id 序列
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.app.store.stats()["total_captured"], before[0])

    def test_bad_inputs_do_not_raise_unhandled_exception_via_http(self) -> None:
        # 走一次真实 HTTP 路径，确认 ApiHandler 把 PcapError 转成 400 而不是 500。
        server = create_server(self.app)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
            payload = struct.pack("<I", PCAPNG_MAGIC) + b"\x00" * 28
            conn.putrequest("POST", "/api/import/pcap?mode=replace", skip_accept_encoding=True)
            conn.putheader("X-Auth-Token", self.app.token)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(len(payload)))
            conn.endheaders()
            conn.send(payload)
            resp = conn.getresponse()
            body = resp.read()
            status = resp.status
            conn.close()

            self.assertEqual(status, 400)
            self.assertIn("pcapng", json.loads(body.decode("utf-8"))["error"].lower())
            self.assertEqual(self.app.store.stats()["stored"], 1)
            self.assertIsNotNone(self.app.store.get(1))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
