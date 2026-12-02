"""自动分析导出接口测试：/api/analysis/export。"""

from __future__ import annotations

import csv
import http.client
import io
import json
import socket
import struct
import threading
import unittest

from traffic_analyzer.server import VERSION, AppConfig, TrafficApp, create_server

MAC_SRC = bytes.fromhex("aabbcc000001")
MAC_DST = bytes.fromhex("aabbcc000002")

FLOW_HEADER = [
    "最近活动", "应用", "PID", "目标服务", "目标域名", "目标IP", "目标端口",
    "客户端IP", "客户端端口", "类别", "协议", "包数", "字节数",
    "活跃状态", "经过代理", "代理类型", "是否加密", "用途说明",
]
APP_HEADER = ["应用", "PID集合", "连接数", "包数", "字节数", "主要服务", "类别"]
SITE_HEADER = ["网站/服务", "域名列表", "类别", "连接数", "包数", "字节数", "涉及应用", "经过代理连接数"]
CATEGORY_HEADER = ["类别", "占比%", "连接数", "包数", "字节数"]


def http_frame(host: str, src_port: int = 54321, dst_ip: str = "93.184.216.34") -> bytes:
    payload = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    tcp_header = struct.pack("!HHIIBBHHH", src_port, 80, 1, 0, 5 << 4, 0x18, 65535, 0, 0)
    src = socket.inet_aton("192.168.1.5")
    dst = socket.inet_aton(dst_ip)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp_header) + len(payload), 1, 0, 64, 6, 0, src, dst,
    )
    return MAC_DST + MAC_SRC + struct.pack("!H", 0x0800) + ip_header + tcp_header + payload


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


class AnalysisExportTest(unittest.TestCase):
    def setUp(self) -> None:
        created = []

        def factory(callback):
            capture = FakeCapture(callback)
            created.append(capture)
            return capture

        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0, buffer_size=50), capture_factory=factory)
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

    # -- helpers ------------------------------------------------------------
    def request(self, path: str, token: bool = True, host: str | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        if host is not None:
            conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host)
        else:
            conn.putrequest("GET", path, skip_accept_encoding=True)
        if token:
            conn.putheader("X-Auth-Token", self.app.token)
        conn.endheaders()
        resp = conn.getresponse()
        data = resp.read()
        headers = {key.lower(): value for key, value in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, headers, data

    def csv_rows(self, body: bytes) -> list[list[str]]:
        text = body.decode("utf-8-sig")
        return list(csv.reader(io.StringIO(text)))

    def seed(self) -> None:
        self.capture.emit(http_frame("api.github.com", 54321, "93.184.216.34"))
        self.capture.emit(http_frame("www.google.com", 54322, "142.250.1.1"))

    # -- tests --------------------------------------------------------------
    def test_empty_analysis_exports_headers_only(self) -> None:
        status, headers, body = self.request("/api/analysis/export?format=csv&scope=flows")
        self.assertEqual(status, 200, body)
        self.assertIn("text/csv", headers["content-type"])
        self.assertTrue(body.startswith(b"\xef\xbb\xbf"))
        rows = self.csv_rows(body)
        self.assertEqual(rows, [FLOW_HEADER])
        self.assertRegex(headers["content-disposition"], r'analysis-flows-\d{8}-\d{6}\.csv')

        status, headers, body = self.request("/api/analysis/export?format=json")
        self.assertEqual(status, 200, body)
        payload = json.loads(body)
        self.assertEqual(payload["app_version"], VERSION)
        self.assertEqual(payload["summary"]["flows"], 0)
        self.assertEqual(payload["flows"], [])
        self.assertEqual(payload["filter"], {"search": "", "category": ""})
        self.assertRegex(headers["content-disposition"], r'analysis-\d{8}-\d{6}\.json')

        status, _, body = self.request("/api/analysis/export?format=csv&scope=apps")
        self.assertEqual(status, 200)
        self.assertEqual(self.csv_rows(body), [APP_HEADER])

    def test_flows_csv_header_rows_and_fields(self) -> None:
        self.seed()
        status, headers, body = self.request("/api/analysis/export?format=csv&scope=flows")
        self.assertEqual(status, 200, body)
        self.assertIn("text/csv", headers["content-type"])
        rows = self.csv_rows(body)
        self.assertEqual(rows[0], FLOW_HEADER)
        self.assertEqual(len(rows), 3)

        by_domain = {row[4]: row for row in rows[1:]}
        self.assertEqual(set(by_domain), {"api.github.com", "www.google.com"})
        github = by_domain["api.github.com"]
        self.assertEqual(github[3], "GitHub")
        self.assertEqual(github[6], "80")
        self.assertEqual(github[7], "192.168.1.5")
        self.assertEqual(github[9], "开发与代码")
        self.assertIn("HTTP", github[10])
        self.assertEqual(github[11], "1")
        self.assertEqual(github[14], "否")
        self.assertEqual(github[16], "否")
        self.assertTrue(github[17])

    def test_search_and_category_filters_apply(self) -> None:
        self.seed()
        status, _, body = self.request("/api/analysis/export?format=csv&scope=flows&search=github")
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][4], "api.github.com")

        status, _, body = self.request("/api/analysis/export?format=csv&scope=flows&category=web")
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][4], "www.google.com")

        status, _, body = self.request(
            "/api/analysis/export?format=csv&scope=flows&search=github&category=web"
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.csv_rows(body), [FLOW_HEADER])

        status, _, body = self.request("/api/analysis/export?format=csv&scope=flows&search=no-such-app")
        self.assertEqual(status, 200)
        self.assertEqual(self.csv_rows(body), [FLOW_HEADER])

    def test_apps_sites_categories_scopes(self) -> None:
        self.seed()

        status, _, body = self.request("/api/analysis/export?format=csv&scope=apps")
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(rows[0], APP_HEADER)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0], "未知进程")
        self.assertEqual(rows[1][2], "2")
        self.assertEqual(rows[1][3], "2")
        self.assertIn("GitHub", rows[1][5])

        status, _, body = self.request("/api/analysis/export?format=csv&scope=sites")
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(rows[0], SITE_HEADER)
        self.assertEqual(len(rows), 3)
        labels = {row[0] for row in rows[1:]}
        self.assertEqual(labels, {"GitHub", "Google"})
        for row in rows[1:]:
            self.assertEqual(row[7], "0")

        status, _, body = self.request("/api/analysis/export?format=csv&scope=categories")
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(rows[0], CATEGORY_HEADER)
        self.assertEqual(len(rows), 3)
        self.assertEqual({row[0] for row in rows[1:]}, {"网页浏览", "开发与代码"})
        for row in rows[1:]:
            self.assertEqual(row[1], "50.0")

    def test_scoped_csv_respects_filters(self) -> None:
        self.seed()
        status, _, body = self.request(
            "/api/analysis/export?format=csv&scope=sites&category=dev"
        )
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0], "GitHub")

        status, _, body = self.request(
            "/api/analysis/export?format=csv&scope=categories&search=google"
        )
        self.assertEqual(status, 200)
        rows = self.csv_rows(body)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0], "网页浏览")
        self.assertEqual(rows[1][1], "100.0")

    def test_json_structure_and_filter_echo(self) -> None:
        self.seed()
        status, headers, body = self.request(
            "/api/analysis/export?format=json&search=github&category=dev"
        )
        self.assertEqual(status, 200, body)
        self.assertIn("application/json", headers["content-type"])
        payload = json.loads(body)

        for key in ("app_version", "generated_at", "exported_at", "filter",
                    "summary", "categories", "apps", "sites", "flows", "insights", "notes"):
            self.assertIn(key, payload)
        self.assertEqual(payload["filter"], {"search": "github", "category": "dev"})
        self.assertEqual(payload["summary"]["flows"], 2)
        self.assertEqual(len(payload["flows"]), 1)
        self.assertEqual(payload["flows"][0]["server"]["domain"], "api.github.com")
        self.assertEqual(payload["summary"]["apps"], 1)
        self.assertTrue(payload["insights"])
        self.assertTrue(payload["notes"])
        self.assertRegex(headers["content-disposition"], r'analysis-\d{8}-\d{6}\.json')

        # scope 只对 CSV 生效，JSON 仍返回完整分析对象
        status, _, body = self.request("/api/analysis/export?format=json&scope=categories")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["app_version"], VERSION)

    def test_invalid_parameters_and_auth(self) -> None:
        for query in (
            "/api/analysis/export",
            "/api/analysis/export?format=",
            "/api/analysis/export?format=xml",
            "/api/analysis/export?format=csv&scope=bad",
            "/api/analysis/export?format=csv&search=" + "x" * 600,
        ):
            with self.subTest(query=query):
                status, _, body = self.request(query)
                self.assertEqual(status, 400, body)
                self.assertIn("error", json.loads(body))

        status, _, body = self.request("/api/analysis/export?format=csv", token=False)
        self.assertEqual(status, 401)
        self.assertIn("鉴权", json.loads(body)["error"])

        status, _, _ = self.request("/api/analysis/export?format=csv", host="evil.example")
        self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
