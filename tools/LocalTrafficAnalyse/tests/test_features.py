"""本轮五项强化功能的集成测试。

覆盖：

- ① TCP 流重组产物真正落到访客画像与连接流上（真实路径 / 方法 / 状态码）；
- ② 跨访客关联：归属结果里的 ASN 喂进关联器并成组；
- ③ 域名级阻断：hosts 受管区块的写入 / 解除，且不破坏原有条目；
- ④ 多网卡同时抓包：接口参数一路传到抓包管理器；
- ⑤ 告警推送：配置、持久化、历史记录与事件触发。

全部本地完成：不联网、不需要管理员权限、不碰真实 hosts 文件。
"""

from __future__ import annotations

import http.client
import json
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from traffic_analyzer.alerts import AlertCenter
from traffic_analyzer.capture import CaptureError
from traffic_analyzer.config import ConfigStore
from traffic_analyzer.correlate import ClusterStore, VisitorCorrelator
from traffic_analyzer.hostsfile import HostsBlocker
from traffic_analyzer.server import AppConfig, TrafficApp, create_server

MAC_SRC = bytes.fromhex("aabbcc000001")
MAC_DST = bytes.fromhex("aabbcc000002")

#: 本机地址（决定流量方向）
LOCAL_IP = "192.168.10.20"
#: 外部访客
CLIENT_IP = "45.32.100.9"
#: 外部服务器
REMOTE_IP = "45.32.101.7"


def eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return MAC_DST + MAC_SRC + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header + payload


def tcp(sport: int, dport: int, payload: bytes = b"", flags: int = 0x18, seq: int = 1000) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload


def packet(src: str, dst: str, sport: int, dport: int, payload: bytes = b"", seq: int = 1000) -> bytes:
    """拼一个带 TCP 载荷的以太网帧。"""
    return eth(ipv4(src, dst, 6, tcp(sport, dport, payload, seq=seq)))


class FakeCapture:
    """记录启动参数的抓包替身。"""

    def __init__(self, on_packet) -> None:
        self.on_packet = on_packet
        self.running = False
        self.started_with: dict | None = None

    def list_interfaces(self):
        return {
            "interfaces": [{
                "name": "fake0",
                "description": "Fake NIC",
                "addresses": [LOCAL_IP],
                "mac": "aa:bb:cc:dd:ee:ff",
                "is_default": True,
                "source": "fake",
            }],
            "default": "fake0",
            "backend": "fake",
            "error": "",
        }

    def start(self, interface=None, bpf=None, promiscuous=True, snaplen=262144, interfaces=None):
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

    def stop(self):
        self.running = False
        return self.info()

    def shutdown(self) -> None:
        self.running = False

    def info(self):
        return {
            "running": self.running,
            "interface": "fake0",
            "interface_description": "Fake NIC",
            "interfaces": [],
            "interface_count": 0,
            "error": "",
            "warning": "",
        }


class FeatureApiTest(unittest.TestCase):
    """新端点的 HTTP 层测试。"""

    def setUp(self) -> None:
        self.created: list[FakeCapture] = []

        def factory(callback):
            capture = FakeCapture(callback)
            self.created.append(capture)
            return capture

        self.config = AppConfig(host="127.0.0.1", port=0, buffer_size=50)
        self.app = TrafficApp(self.config, capture_factory=factory)
        self.capture = self.created[0]

        # 隔离：关联组是从磁盘持久化的，不隔离的话测试会读到上一次运行
        # 留下的真实关联组，断言就不确定了。
        self.tmp = tempfile.TemporaryDirectory()
        self.app.correlator.clear()
        self.app.cluster_store = ClusterStore(
            Path(self.tmp.name) / "clusters.json", self.app.correlator
        )
        self.app.dns_history.clear()

        # 隔离告警：不写真实配置、不连外网
        try:
            self.app.alerts.shutdown()
        except Exception:
            pass
        self.app.alerts = AlertCenter()
        self.app.alerts_config = ConfigStore(Path(self.tmp.name) / "alerts.json")
        # 把本机地址登记进去，流量方向判定才认得"入站"
        self.app.analyzer.set_local_addresses([LOCAL_IP])

        self.server = create_server(self.app)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        try:
            self.app.alerts.shutdown()
        except Exception:
            pass
        self.tmp.cleanup()

    # -- helpers ------------------------------------------------------------
    def request(self, method: str, path: str, body=None) -> tuple[int, dict, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=5)
        conn.putrequest(method, path, skip_accept_encoding=True)
        conn.putheader("X-Auth-Token", self.app.token)
        payload = b""
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(payload)))
        conn.endheaders()
        if payload:
            conn.send(payload)
        resp = conn.getresponse()
        data = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, headers, data

    def json_body(self, response_body: bytes):
        return json.loads(response_body.decode("utf-8"))

    def feed(self, raw: bytes, ts: float = 1700000000.0) -> None:
        self.app._ingest(raw, ts, len(raw))


class ReassemblyIntegrationTest(FeatureApiTest):
    """① 重组产物接入访客画像与连接流。"""

    REQUEST = (
        b"GET /admin/login?next=/home HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: scanner/1.0\r\n"
        b"\r\n"
    )

    def test_request_split_across_packets_fills_real_path(self) -> None:
        half = len(self.REQUEST) // 2
        self.feed(packet(CLIENT_IP, LOCAL_IP, 40000, 80, self.REQUEST[:half], seq=1000))
        self.feed(packet(CLIENT_IP, LOCAL_IP, 40000, 80, self.REQUEST[half:], seq=1000 + half))

        visitor = self.app.visitors.get(CLIENT_IP)
        self.assertIsNotNone(visitor, "重组出来的请求应算到访客头上")
        self.assertIn("/admin/login", visitor["paths"], "应拿到完整路径，而不是首包里的残缺路径")
        self.assertIn("scanner/1.0", visitor["user_agents"])
        self.assertIn("GET", visitor["methods"])

    def test_reassembly_stats_are_exposed(self) -> None:
        self.feed(packet(CLIENT_IP, LOCAL_IP, 40000, 80, self.REQUEST, seq=1000))
        status, _, body = self.request("GET", "/api/reassembly")
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertGreaterEqual(data["messages"], 1)
        self.assertGreaterEqual(data["connections"], 1)

    def test_flow_carries_reassembled_http_info(self) -> None:
        self.feed(packet(CLIENT_IP, LOCAL_IP, 40000, 80, self.REQUEST, seq=1000))
        snapshot = self.app.analysis(limit_flows=50)
        flows = [f for f in snapshot.get("flows", []) if f.get("http", {}).get("messages")]
        self.assertTrue(flows, "连接流应带上重组出的 HTTP 信息")
        http = flows[0]["http"]
        self.assertIn("/admin/login", http["paths"])
        self.assertIn("GET", http["methods"])
        self.assertIn("example.com", http["hosts"])

    def test_response_status_is_attributed_to_request_path(self) -> None:
        self.feed(packet(CLIENT_IP, LOCAL_IP, 40000, 80, self.REQUEST, seq=1000))
        response = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
        self.feed(packet(LOCAL_IP, CLIENT_IP, 80, 40000, response, seq=5000))

        visitor = self.app.visitors.get(CLIENT_IP)
        self.assertIsNotNone(visitor)
        self.assertIn(403, visitor["status_codes"], "响应状态码应被记录")
        self.assertGreaterEqual(visitor["errors"], 1, "403 应计入失败次数")

    def test_pipelined_requests_are_split(self) -> None:
        first = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
        second = b"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"
        self.feed(packet(CLIENT_IP, LOCAL_IP, 40000, 80, first + second, seq=1000))
        visitor = self.app.visitors.get(CLIENT_IP)
        self.assertIsNotNone(visitor)
        self.assertIn("/a", visitor["paths"])
        self.assertIn("/b", visitor["paths"], "keep-alive 上的第二个请求也要切出来")


class CorrelationIntegrationTest(FeatureApiTest):
    """② 跨访客关联。"""

    def test_shared_asn_forms_a_cluster(self) -> None:
        for ip in ("45.32.110.21", "45.32.110.22"):
            self.app._on_attribution(ip, {
                "asn": "AS64500 Example Hosting",
                "country": "CN",
                "is_datacenter": True,
                "is_vpn": False,
            })
        status, _, body = self.request("GET", "/api/visitors/clusters?limit=50")
        self.assertEqual(status, 200)
        data = self.json_body(body)
        groups = [c for c in data["clusters"] if c["kind"] == "asn"]
        self.assertEqual(len(groups), 1, "共享同一 ASN 的两个 IP 应成组")
        self.assertEqual(
            sorted(groups[0]["ips"]), ["45.32.110.21", "45.32.110.22"]
        )
        self.assertTrue(groups[0]["is_datacenter"])

    def test_single_ip_never_forms_a_cluster(self) -> None:
        self.app._on_attribution("45.32.110.30", {
            "asn": "AS64501 Lonely", "country": "CN",
        })
        data = self.app.visitor_clusters(50)
        self.assertEqual(data["clusters"], [], "单个 IP 不构成关联组")

    def test_visitor_detail_includes_clusters(self) -> None:
        # 先让这个 IP 真正出现在流量里，访客才会存在
        self.feed(packet("45.32.110.41", LOCAL_IP, 50000, 80, b"", seq=2000))
        for ip in ("45.32.110.41", "45.32.110.42"):
            self.app._on_attribution(ip, {"asn": "AS64502 Pair", "country": "CN"})
        status, _, body = self.request("GET", "/api/visitors/45.32.110.41")
        self.assertEqual(status, 200)
        data = self.json_body(body)["visitor"]
        self.assertTrue(data.get("clusters"), "访客详情应带出所属关联组")


class HostsBlockingTest(FeatureApiTest):
    """③ 域名级阻断。"""

    def setUp(self) -> None:
        super().setUp()
        self.hosts_path = Path(self.tmp.name) / "hosts"
        self.hosts_path.write_text(
            "127.0.0.1 localhost\r\n::1 localhost\r\n", encoding="utf-8"
        )
        self.app.hosts = HostsBlocker(path=self.hosts_path)

    def test_status_reports_path_and_entries(self) -> None:
        status, _, body = self.request("GET", "/api/hosts")
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertEqual(data["path"], str(self.hosts_path))
        self.assertEqual(data["count"], 0)

    def test_block_preserves_unmanaged_lines(self) -> None:
        status, _, body = self.request(
            "POST", "/api/hosts/block",
            {"domains": ["ads.example.com"], "note": "广告"},
        )
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertTrue(data["ok"])
        self.assertIn("ads.example.com", data["changed"])

        text = self.hosts_path.read_text(encoding="utf-8")
        self.assertIn("ads.example.com", text)
        self.assertIn("127.0.0.1 localhost", text, "区块外的原有条目必须原样保留")

    def test_unblock_removes_only_managed_entry(self) -> None:
        self.request("POST", "/api/hosts/block", {"domains": ["ads.example.com"]})
        status, _, body = self.request(
            "POST", "/api/hosts/unblock", {"domains": ["ads.example.com"]}
        )
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertIn("ads.example.com", data["removed"])
        text = self.hosts_path.read_text(encoding="utf-8")
        self.assertNotIn("ads.example.com", text)
        self.assertIn("127.0.0.1 localhost", text)

    def test_invalid_domain_is_rejected_with_chinese_message(self) -> None:
        status, _, body = self.request(
            "POST", "/api/hosts/block", {"domains": ["not a domain"]}
        )
        self.assertEqual(status, 400)
        self.assertIn("域名", self.json_body(body)["error"])

    def test_missing_domains_is_rejected(self) -> None:
        status, _, body = self.request("POST", "/api/hosts/block", {"domains": []})
        self.assertEqual(status, 400)
        self.assertIn("domains", self.json_body(body)["error"])


class AlertIntegrationTest(FeatureApiTest):
    """⑤ 告警推送。"""

    def test_configure_and_history(self) -> None:
        log_path = Path(self.tmp.name) / "alerts.jsonl"
        status, _, body = self.request("POST", "/api/alerts/config", {
            "enabled": True,
            "channels": [{"type": "file", "name": "本地日志", "path": str(log_path)}],
            "rules": {"guard": True, "visitor": True},
        })
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertTrue(data["ok"], data.get("detail"))
        self.assertEqual(len(data["channels"]), 1)

        status, _, body = self.request("GET", "/api/alerts?limit=20")
        self.assertEqual(status, 200)
        status_data = self.json_body(body)
        self.assertTrue(status_data["enabled"])
        self.assertTrue(status_data["rules"].get("guard"))

    def test_alert_event_lands_in_history(self) -> None:
        self.app._notify_alert(
            "warning", "guard", "检测到绕过代理的流量：example.com",
            detail="细节说明", ip="45.32.100.5", source="chrome.exe",
        )
        status, _, body = self.request("GET", "/api/alerts?limit=10")
        self.assertEqual(status, 200)
        history = self.json_body(body)["history"]
        self.assertTrue(history, "告警事件应进入历史")
        self.assertEqual(history[0]["kind"], "guard")
        self.assertEqual(history[0]["level"], "warning")

    def test_disabled_alert_center_records_nothing(self) -> None:
        self.request("POST", "/api/alerts/config", {"enabled": False})
        self.app._notify_alert("warning", "guard", "不该被记录")
        status, _, body = self.request("GET", "/api/alerts?limit=10")
        self.assertEqual(status, 200)
        self.assertEqual(self.json_body(body)["history"], [])

    def test_test_alert_endpoint(self) -> None:
        status, _, body = self.request("POST", "/api/alerts/test", {})
        self.assertEqual(status, 200)
        self.assertTrue(self.json_body(body).get("ok"))

    def test_webhook_url_is_never_returned_in_clear_text(self) -> None:
        secret_url = "https://example.invalid/hook?token=SUPERSECRET"
        self.request("POST", "/api/alerts/config", {
            "enabled": True,
            "channels": [{"type": "webhook", "name": "测试", "url": secret_url}],
        })
        status, _, body = self.request("GET", "/api/alerts?limit=1")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertNotIn("SUPERSECRET", text, "webhook 密钥不能出现在接口返回里")

    def test_partial_update_keeps_saved_channels(self) -> None:
        """只改总开关时，不该把已保存的渠道配置抹掉。"""
        log_path = Path(self.tmp.name) / "alerts.jsonl"
        self.request("POST", "/api/alerts/config", {
            "enabled": True,
            "channels": [{"type": "file", "name": "本地日志", "path": str(log_path)}],
        })
        self.request("POST", "/api/alerts/config", {"enabled": False})
        stored = self.app.alerts_config.get("channels")
        self.assertEqual(
            len(stored.get("channels") or []), 1, "只改开关不该抹掉渠道配置"
        )
        self.assertFalse(stored.get("enabled"))

    def test_channel_update_inherits_saved_address(self) -> None:
        """webhook 地址在接口里是打码的，别的字段改了也不该把地址丢掉。"""
        secret_url = "https://example.invalid/hook?token=KEEPIT"
        self.request("POST", "/api/alerts/config", {
            "enabled": True,
            "channels": [{"type": "webhook", "name": "钉钉", "url": secret_url}],
        })
        # 整份提交渠道，但地址留空 → 沿用已保存的地址
        self.request("POST", "/api/alerts/config", {
            "channels": [{"type": "webhook", "name": "钉钉", "timeout": 15}],
        })
        stored = self.app.alerts_config.get("channels")
        self.assertEqual(len(stored.get("channels") or []), 1)
        self.assertEqual(
            stored["channels"][0]["url"], secret_url, "地址应沿用而不是被清空"
        )
        self.assertEqual(stored["channels"][0]["timeout"], 15, "新值应生效")


class InsightPersistenceTest(FeatureApiTest):
    """溯源增强：关联组持久化、DNS 解析历史、请求节奏。"""

    def test_clusters_are_persisted_and_restored(self) -> None:
        """关联是跨天积累的线索，程序重启不能丢。"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clusters.json"
            self.app.cluster_store = ClusterStore(path, self.app.correlator)
            self.app.correlator.observe("45.33.200.1", ja3="aabbccddeeff00112233445566778899")
            self.app.correlator.observe("45.33.200.2", ja3="aabbccddeeff00112233445566778899")
            self.app._persist_observations()
            self.assertTrue(path.is_file(), "关联组应落盘")

            # 模拟重启：新的关联器从磁盘恢复
            restored = VisitorCorrelator()
            self.assertTrue(ClusterStore(path, restored).load())
            groups = restored.clusters()
            self.assertEqual(len(groups), 1)
            self.assertEqual(sorted(groups[0]["ips"]), ["45.33.200.1", "45.33.200.2"])

    def test_dns_history_endpoint(self) -> None:
        self.app.dns_history.learn("evil.example.com", "45.33.201.1")
        status, _, body = self.request("GET", "/api/dns/history?ip=45.33.201.1")
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertIn("evil.example.com", data["domains"])

    def test_dns_history_by_domain(self) -> None:
        self.app.dns_history.learn("evil.example.com", "45.33.201.2")
        status, _, body = self.request("GET", "/api/dns/history?domain=evil.example.com")
        self.assertEqual(status, 200)
        data = self.json_body(body)
        self.assertIn("45.33.201.2", data["ips"])

    def test_visitor_detail_exposes_timing_and_dns(self) -> None:
        self.feed(packet("45.33.202.1", LOCAL_IP, 52000, 80, b"", seq=2000))
        self.app.dns_history.learn("evil.example.com", "45.33.202.1")
        status, _, body = self.request("GET", "/api/visitors/45.33.202.1")
        self.assertEqual(status, 200)
        data = self.json_body(body)["visitor"]
        self.assertIn("evil.example.com", data.get("dns_domains") or [])
        self.assertIn("timing", data)

    def test_cluster_confidence_is_exposed(self) -> None:
        self.app.correlator.observe("45.33.203.1", ja3="aabbccddeeff00112233445566778899")
        self.app.correlator.observe("45.33.203.2", ja3="aabbccddeeff00112233445566778899")
        status, _, body = self.request("GET", "/api/visitors/clusters?limit=10")
        self.assertEqual(status, 200)
        clusters = self.json_body(body)["clusters"]
        self.assertTrue(clusters)
        for key in ("confidence", "confidence_label", "confidence_score", "confidence_reasons"):
            self.assertIn(key, clusters[0])

    def test_clear_also_wipes_accumulated_insights(self) -> None:
        self.app.dns_history.learn("evil.example.com", "45.33.204.1")
        self.app.correlator.observe("45.33.204.1", ja3="aabbccddeeff00112233445566778899")
        self.app.correlator.observe("45.33.204.2", ja3="aabbccddeeff00112233445566778899")
        self.app.clear()
        self.assertEqual(self.app.dns_history.domains_for("45.33.204.1"), [])
        self.assertEqual(self.app.correlator.clusters(), [])


class SessionRoundTripTest(FeatureApiTest):

    def test_import_rebuilds_clusters(self) -> None:
        for index, ip in enumerate(("45.32.120.11", "45.32.120.12")):
            self.feed(packet(ip, LOCAL_IP, 51000 + index, 80, b"", seq=2000))
            self.app._on_attribution(ip, {"asn": "AS64503 Pair", "country": "CN"})
        self.assertTrue(self.app.visitor_clusters(50)["clusters"])

        body, _filename = self.app.export_session(limit=100, include_raw=False)
        payload = json.loads(body.decode("utf-8"))
        self.assertTrue(payload.get("visitors"), "快照里应带上访客")

        self.app.clear()
        self.assertEqual(self.app.visitor_clusters(50)["clusters"], [], "清空后关联组应为空")

        result = self.app.import_session(payload, mode="replace")
        self.assertGreater(result["restored"]["visitors"], 0)
        clusters = self.app.visitor_clusters(50)["clusters"]
        asn_groups = [c for c in clusters if c["kind"] == "asn"]
        self.assertTrue(asn_groups, "导入后应重建出关联组")
        self.assertEqual(
            sorted(asn_groups[0]["ips"]), ["45.32.120.11", "45.32.120.12"]
        )


class MultiInterfaceCaptureTest(FeatureApiTest):

    def test_start_accepts_interface_array(self) -> None:
        status, _, body = self.request(
            "POST", "/api/start",
            {"interfaces": ["WLAN", "以太网"], "bpf": "", "promiscuous": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.capture.started_with["interfaces"], ["WLAN", "以太网"]
        )

    def test_single_interface_still_works(self) -> None:
        status, _, body = self.request("POST", "/api/start", {"interface": "fake0"})
        self.assertEqual(status, 200)
        self.assertEqual(self.capture.started_with["interface"], "fake0")
        self.assertEqual(self.capture.started_with["interfaces"], [])

    def test_too_many_interfaces_is_rejected(self) -> None:
        status, _, body = self.request(
            "POST", "/api/start", {"interfaces": [f"nic{i}" for i in range(12)]}
        )
        self.assertEqual(status, 400)
        self.assertIn("网卡", self.json_body(body)["error"])

    def test_invalid_interfaces_type_is_rejected(self) -> None:
        status, _, body = self.request("POST", "/api/start", {"interfaces": "WLAN"})
        self.assertEqual(status, 400)
        self.assertIn("interfaces", self.json_body(body)["error"])


if __name__ == "__main__":
    unittest.main()
