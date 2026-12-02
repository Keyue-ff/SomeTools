"""访客溯源测试：指纹、本地画像、日志解析、归属查询与接口。

全部使用本地样例与 mock，不发起真实网络请求。
"""

from __future__ import annotations

import http.client
import json
import struct
import threading
import time
import unittest
from unittest import mock

from traffic_analyzer.analyzer import PacketAnalyzer
from traffic_analyzer.attribution import AttributionResolver, AttributionQueue
from traffic_analyzer.enforcer import FirewallEnforcer
from traffic_analyzer.fingerprint import http_fingerprint, tls_fingerprint
from traffic_analyzer.policy import ACTION_FIREWALL
from traffic_analyzer.server import AppConfig, TrafficApp, create_server
from traffic_analyzer.visitors import VisitorStore, is_public_ip, service_for_port
from traffic_analyzer.weblog import (
    parse_lines,
    parse_combined_line,
    parse_file,
    parse_iis_line,
    parse_json_line,
)

# ---------------------------------------------------------------------------
# 构造工具
# ---------------------------------------------------------------------------

GREASE = 0x0A0A


def client_hello(
    version: int = 0x0303,
    session_id: bytes = b"",
    ciphers: tuple[int, ...] = (0x1301, 0x1302),
    compression: tuple[int, ...] = (0,),
    extensions: tuple[tuple[int, bytes], ...] = (),
) -> bytes:
    """拼一个结构完整的 ClientHello。"""
    out = struct.pack("!H", version) + b"\x00" * 32
    out += bytes([len(session_id)]) + session_id
    cs = b"".join(struct.pack("!H", value) for value in ciphers)
    out += struct.pack("!H", len(cs)) + cs
    out += bytes([len(compression)]) + bytes(compression)
    ext = b""
    for etype, data in extensions:
        ext += struct.pack("!HH", etype, len(data)) + data
    out += struct.pack("!H", len(ext)) + ext
    return out


def inbound_record(
    src_ip: str = "45.33.32.45",
    dst_ip: str = "192.168.1.5",
    dst_port: int = 443,
    ts: float = 1000.0,
    details: dict | None = None,
    length: int = 500,
) -> dict:
    return {
        "ts": ts,
        "direction": "inbound",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": 40000,
        "dst_port": dst_port,
        "transport": "TCP",
        "protocol": "TLS",
        "length": length,
        "details": details or {},
    }


def eth(payload: bytes) -> bytes:
    return b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    import socket
    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header + payload


def tcp(sport: int, dport: int, payload: bytes, flags: int = 0x18) -> bytes:
    return struct.pack(
        "!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 8192, 0, 0
    ) + payload


# ---------------------------------------------------------------------------
# 指纹
# ---------------------------------------------------------------------------

class FingerprintTest(unittest.TestCase):
    def test_ja3_string_matches_hand_computed_value(self) -> None:
        hello = client_hello(
            version=0x0303,
            ciphers=(GREASE, 0x1301, 0x1302, 0xC02B),
            extensions=(
                (0x0000, b"\x00\x0e\x00\x00\x0bexample.com"),
                (0x000A, b"\x00\x04\x00\x1d\x00\x17"),
                (0x000B, b"\x01\x00"),
                (0x002B, b"\x02\x03\x04"),
            ),
        )
        profile = tls_fingerprint(hello)
        # SSLVersion 取 supported_versions 里的 0x0304=772；
        # 密码套件剔除 GREASE；扩展 0/10/11/43；曲线 29/23；点格式 0
        self.assertEqual(
            profile["ja3_raw"],
            "772,4865-4866-49195,0-10-11-43,29-23,0",
        )
        import hashlib
        self.assertEqual(
            profile["ja3"], hashlib.md5(profile["ja3_raw"].encode()).hexdigest()
        )

    def test_grease_values_are_excluded(self) -> None:
        hello = client_hello(
            ciphers=(GREASE, 0x1301),
            extensions=((GREASE, b"\x00"), (0x000B, b"\x01\x00")),
        )
        profile = tls_fingerprint(hello)
        self.assertNotIn(str(GREASE), profile["ja3_raw"])
        self.assertIn("4865", profile["ja3_raw"])
        self.assertTrue(profile["uses_grease"])

    def test_empty_sections_use_dash(self) -> None:
        profile = tls_fingerprint(client_hello())
        # 只有密码套件有值，其余三段为空
        self.assertEqual(profile["ja3_raw"], "771,4865-4866,-,-,-")

    def test_malformed_clienthello_is_ignored(self) -> None:
        self.assertEqual(tls_fingerprint(b""), {})
        self.assertEqual(tls_fingerprint(b"\x00" * 10), {})
        self.assertEqual(tls_fingerprint(b"\x03\x03" + b"\x00" * 5), {})

    def test_readable_profile_is_populated(self) -> None:
        hello = client_hello(
            ciphers=(0x1301, 0x1302, 0x1303),
            extensions=(
                (0x000A, b"\x00\x04\x00\x1d\x00\x17"),
                (0x0010, b"\x00\x0a\x02h2\x08http/1.1"),
                (0x002B, b"\x02\x03\x04"),
            ),
        )
        profile = tls_fingerprint(hello)
        self.assertEqual(profile["tls_version"], "TLS 1.3")
        self.assertEqual(profile["cipher_count"], 3)
        self.assertEqual(profile["alpn"], ["h2", "http/1.1"])
        self.assertEqual(profile["groups"], ["x25519", "secp256r1"])
        self.assertTrue(profile["label"])

    def test_http_fingerprint_detects_python(self) -> None:
        result = http_fingerprint(
            "python-requests/2.31.0", ["host", "user-agent", "accept-encoding"]
        )
        self.assertEqual(result["label"], "Python requests / urllib3")
        self.assertEqual(result["header_count"], 3)
        self.assertTrue(result["header_order_hash"])

    def test_http_fingerprint_detects_missing_agent(self) -> None:
        result = http_fingerprint("", [])
        self.assertIn("User-Agent", result["label"])
        self.assertEqual(result["header_count"], 0)


class AnalyzerFingerprintTest(unittest.TestCase):
    def test_tls_details_include_ja3(self) -> None:
        analyzer = PacketAnalyzer(enable_process=False)
        hello = client_hello(
            ciphers=(0x1301, 0x1302),
            extensions=((0x0000, b"\x00\x0e\x00\x00\x0bexample.com"),),
        )
        handshake = b"\x01" + struct.pack("!I", len(hello))[1:] + hello
        payload = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
        frame = eth(ipv4("45.33.32.45", "192.168.1.5", 6, tcp(40000, 443, payload)))
        info = analyzer.analyze(frame)
        self.assertIn("tls_ja3", info["details"])
        self.assertTrue(info["details"]["tls_ja3"])
        self.assertTrue(info["details"]["tls_client_label"])


# ---------------------------------------------------------------------------
# 日志解析
# ---------------------------------------------------------------------------

NGINX_COMBINED = (
    '45.33.32.45 - - [28/Nov/2026:13:55:36 +0800] "GET /index.html HTTP/1.1" '
    '200 1234 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0)"'
)

NGINX_JSON = json.dumps({
    "remote_addr": "45.33.32.7",
    "http_x_forwarded_for": "45.33.32.99, 45.33.32.7",
    "time_local": "28/Nov/2026:13:55:36 +0800",
    "request": "GET /admin?a=1 HTTP/1.1",
    "status": 403,
    "body_bytes_sent": 19,
    "http_referer": "-",
    "http_user_agent": "curl/8.4.0",
})

IIS_FIELDS = (
    "date time c-ip cs-method cs-uri-stem cs-uri-query s-ip "
    "cs(User-Agent) cs(Referer) sc-status sc-bytes time-taken"
).split()

IIS_LINE = (
    '2026-11-28 13:55:36 45.33.32.88 GET /admin - 10.0.0.5 '
    '"Mozilla/5.0 (Windows NT 10.0; Win64; x64)" - 401 0 15'
)

APACHE_COMMON = (
    '45.33.32.60 - - [28/Nov/2026:13:55:36 +0800] "GET /x HTTP/1.1" 404 0'
)


class WeblogTest(unittest.TestCase):
    def test_parse_nginx_combined(self) -> None:
        record = parse_combined_line(NGINX_COMBINED)
        assert record is not None
        self.assertEqual(record["ip"], "45.33.32.45")
        self.assertEqual(record["method"], "GET")
        self.assertEqual(record["path"], "/index.html")
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["bytes"], 1234)
        self.assertEqual(record["referer"], "https://example.com/")
        self.assertIn("Mozilla", record["user_agent"])
        self.assertEqual(record["ip_source"], "peer")

    def test_parse_apache_common_without_referer(self) -> None:
        record = parse_combined_line(APACHE_COMMON, "log:apache")
        assert record is not None
        self.assertEqual(record["ip"], "45.33.32.60")
        self.assertEqual(record["status"], 404)
        self.assertEqual(record["user_agent"], "")

    def test_parse_nginx_json_prefers_xff(self) -> None:
        record = parse_json_line(NGINX_JSON)
        assert record is not None
        # XFF 链最左侧的公网地址才是真实访客
        self.assertEqual(record["ip"], "45.33.32.99")
        self.assertEqual(record["ip_source"], "xff")
        self.assertEqual(record["path"], "/admin")
        self.assertEqual(record["status"], 403)
        self.assertEqual(record["user_agent"], "curl/8.4.0")

    def test_parse_iis_line(self) -> None:
        record = parse_iis_line(IIS_LINE, IIS_FIELDS)
        assert record is not None
        self.assertEqual(record["ip"], "45.33.32.88")
        self.assertEqual(record["method"], "GET")
        self.assertEqual(record["path"], "/admin")
        self.assertEqual(record["status"], 401)
        self.assertIn("Windows NT", record["user_agent"])
        self.assertEqual(record["duration_ms"], 15)

    def test_iis_time_is_utc(self) -> None:
        record = parse_iis_line(IIS_LINE, IIS_FIELDS)
        assert record is not None
        import datetime
        expected = datetime.datetime(2026, 11, 28, 13, 55, 36,
                                     tzinfo=datetime.timezone.utc).timestamp()
        self.assertAlmostEqual(record["ts"], expected, places=1)

    def test_path_strips_query(self) -> None:
        record = parse_json_line(NGINX_JSON)
        assert record is not None
        self.assertNotIn("?", record["path"])

    def test_nginx_escaped_quotes_are_preserved(self) -> None:
        line = (
            '45.33.32.70 - - [28/Nov/2026:13:55:36 +0800] "GET / HTTP/1.1" 200 5 '
            '"-" "agent\\"with\\"quote"'
        )
        record = parse_combined_line(line)
        assert record is not None
        self.assertIn('\\"', record["user_agent"])

    def test_auto_detects_formats(self) -> None:
        rows = list(parse_lines([NGINX_COMBINED]))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "45.33.32.45")

        rows = list(parse_lines([NGINX_JSON]))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "45.33.32.99")

        rows = list(parse_lines(["#Fields: " + " ".join(IIS_FIELDS), IIS_LINE]))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "45.33.32.88")

    def test_parse_file_rejects_remote_url(self) -> None:
        from traffic_analyzer.weblog import LogParseError
        with self.assertRaises(LogParseError):
            list(parse_file("https://example.com/access.log"))

    def test_parse_file_missing(self) -> None:
        from traffic_analyzer.weblog import LogParseError
        with self.assertRaises(LogParseError):
            list(parse_file("F:/definitely/not/here.log"))


# ---------------------------------------------------------------------------
# 访客画像
# ---------------------------------------------------------------------------

class VisitorStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = VisitorStore()

    def test_outbound_traffic_is_not_a_visitor(self) -> None:
        record = inbound_record()
        record["direction"] = "outbound"
        self.assertIsNone(self.store.observe_packet(record))
        self.assertEqual(len(self.store), 0)

    def test_private_addresses_are_skipped(self) -> None:
        self.assertIsNone(self.store.observe_packet(inbound_record(src_ip="192.168.1.9")))
        self.assertIsNone(self.store.observe_packet(inbound_record(src_ip="127.0.0.1")))
        self.assertEqual(len(self.store), 0)

    def test_inbound_is_aggregated(self) -> None:
        self.store.observe_packet(inbound_record(dst_port=443, length=1000))
        self.store.observe_packet(inbound_record(dst_port=443, length=500, ts=1010))
        detail = self.store.get("45.33.32.45")
        assert detail is not None
        self.assertEqual(detail["connections"], 2)
        self.assertEqual(detail["bytes"], 1500)
        self.assertEqual(detail["port_count"], 1)
        self.assertIn("HTTPS", detail["services"])

    def test_port_scan_is_detected(self) -> None:
        for port in range(20, 32):
            self.store.observe_packet(inbound_record(dst_port=port))
        detail = self.store.get("45.33.32.45")
        assert detail is not None
        self.assertEqual(detail["risk"], "high")
        self.assertTrue(any("端口扫描" in r for r in detail["risk_reasons"]))

    def test_service_scan_is_detected(self) -> None:
        for port in (22, 23, 3389, 3306, 5900):
            self.store.observe_packet(inbound_record(dst_port=port))
        detail = self.store.get("45.33.32.45")
        assert detail is not None
        self.assertTrue(any("服务枚举" in r for r in detail["risk_reasons"]))

    def test_bruteforce_is_detected_from_logs(self) -> None:
        for _ in range(25):
            self.store.observe_log({
                "ts": 1000.0, "ip": "45.33.32.50", "method": "POST",
                "path": "/login", "status": 401, "bytes": 10,
                "user_agent": "curl/8.4.0", "source": "log:nginx",
            })
        detail = self.store.get("45.33.32.50")
        assert detail is not None
        self.assertEqual(detail["risk"], "high")
        self.assertTrue(any("凭据爆破" in r for r in detail["risk_reasons"]))

    def test_rare_path_is_detected_across_visitors(self) -> None:
        # 同一个稀有路径只被一个访客访问过
        self.store.observe_log({
            "ts": 1000.0, "ip": "45.33.32.60", "method": "GET",
            "path": "/shell.php", "status": 200, "bytes": 10,
            "user_agent": "curl/8.4.0", "source": "log:nginx",
        })
        self.store.observe_log({
            "ts": 1001.0, "ip": "45.33.32.60", "method": "GET",
            "path": "/shell.php", "status": 200, "bytes": 10,
            "user_agent": "curl/8.4.0", "source": "log:nginx",
        })
        detail = self.store.get("45.33.32.60")
        assert detail is not None
        self.assertTrue(any("罕见路径" in r for r in detail["risk_reasons"]))

    def test_missing_user_agent_is_flagged(self) -> None:
        for index in range(6):
            self.store.observe_log({
                "ts": 1000.0 + index, "ip": "45.33.32.70", "method": "GET",
                "path": f"/p{index}", "status": 200, "bytes": 1,
                "user_agent": "", "source": "log:nginx",
            })
        detail = self.store.get("45.33.32.70")
        assert detail is not None
        self.assertTrue(any("User-Agent" in r for r in detail["risk_reasons"]))

    def test_tls_fingerprint_is_collected(self) -> None:
        hello = client_hello(ciphers=(0x1301, 0x1302))
        profile = tls_fingerprint(hello)
        self.store.observe_packet(inbound_record(details={
            "tls_ja3": profile["ja3"],
            "tls_client_profile": {
                "label": profile["label"],
                "label_confidence": profile["label_confidence"],
                "tls_version": profile["tls_version"],
                "cipher_count": profile["cipher_count"],
                "alpn": profile["alpn"],
                "groups": profile["groups"],
            },
        }))
        detail = self.store.get("45.33.32.45")
        assert detail is not None
        self.assertEqual(len(detail["ja3"]), 1)
        self.assertTrue(detail["tls_profiles"])

    def test_lru_eviction(self) -> None:
        store = VisitorStore(max_visitors=100)
        for index in range(150):
            store.observe_packet(inbound_record(
                src_ip=f"45.33.{index % 250 + 1}.10", ts=1000.0 + index,
            ))
        self.assertLessEqual(len(store), 100)

    def test_stats(self) -> None:
        self.store.observe_packet(inbound_record())
        stats = self.store.stats()
        self.assertEqual(stats["total"], 1)
        self.assertEqual(stats["pending"], 1)

    def test_source_filter_matches_prefix(self) -> None:
        """来源筛选要能匹配 log:nginx 这类带后缀的标记。"""
        self.store.observe_packet(inbound_record(src_ip="45.33.32.11"))
        self.store.observe_log({
            "ts": 1000.0, "ip": "45.33.32.12", "method": "GET",
            "path": "/x", "status": 200, "bytes": 1,
            "user_agent": "curl/8.4.0", "source": "log:nginx",
        })
        self.assertEqual(len(self.store.list(source="capture")), 1)
        self.assertEqual(len(self.store.list(source="log")), 1)
        self.assertEqual(len(self.store.list(source="log:nginx")), 1)
        self.assertEqual(len(self.store.list(source="log:iis")), 0)
        self.assertEqual(len(self.store.list()), 2)

    def test_risk_filter_works(self) -> None:
        for port in range(20, 32):
            self.store.observe_packet(inbound_record(dst_port=port))
        self.assertEqual(len(self.store.list(risk="high")), 1)
        self.assertEqual(len(self.store.list(risk="low")), 0)

    def test_clear(self) -> None:
        self.store.observe_packet(inbound_record())
        self.store.clear()
        self.assertEqual(len(self.store), 0)

    def test_is_public_ip(self) -> None:
        self.assertTrue(is_public_ip("45.33.32.1"))
        self.assertFalse(is_public_ip("10.0.0.1"))
        self.assertFalse(is_public_ip("::1"))
        self.assertFalse(is_public_ip(""))

    def test_service_for_port(self) -> None:
        self.assertEqual(service_for_port(22), "SSH")
        self.assertEqual(service_for_port(443), "HTTPS")
        self.assertEqual(service_for_port(12345), "")


# ---------------------------------------------------------------------------
# 归属查询
# ---------------------------------------------------------------------------

IPAPI_RESPONSE = {
    "ip": "45.33.32.45",
    "company": {"name": "Example Hosting", "type": "hosting",
                "domain": "example-host.net", "network": "45.33.32.0/24"},
    "asn": {"asn": 64500, "descr": "EXAMPLE-HOSTING"},
    "city": "Berlin", "region": "Berlin", "country": "Germany",
    "is_datacenter": True, "is_vpn": False, "is_proxy": False,
    "is_tor": False, "is_abuser": True, "abuser_score": 0.42,
    "datacenter": {"datacenter": "Example DC", "domain": "example-host.net"},
    "abuse": {"name": "Abuse Desk", "email": "abuse@example-host.net",
              "phone": "+49 30 123456", "address": "Berlin, DE"},
    "hostname": "vps-203-0-113-45.example-host.net",
}

RDAP_RESPONSE = {
    "handle": "NET-203-0-113-0-1",
    "name": "EXAMPLE-HOSTING-NET",
    "type": "DIRECT ALLOCATION",
    "startAddress": "45.33.32.0",
    "endAddress": "45.33.32.255",
    "port43": "whois.example.net",
    "events": [{"eventAction": "registration", "eventDate": "2019-05-01T00:00:00Z"}],
    "entities": [
        {
            "roles": ["abuse"],
            "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Abuse"],
                ["org", {}, "text", "Example Hosting GmbH"],
                ["email", {}, "text", "abuse@example-host.net"],
                ["tel", {}, "text", "+49 30 123456"],
            ]],
        },
        {
            "roles": ["registrant"],
            "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Example Hosting"],
                ["org", {}, "text", "Example Hosting GmbH"],
            ]],
        },
    ],
}


class AttributionResolverTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = None
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.cache_dir = __import__("pathlib").Path(self.tmp.name) / "cache"
        self.resolver = AttributionResolver(
            api_key="test-key", cache_dir=self.cache_dir,
        )

    def tearDown(self) -> None:
        if self.tmp:
            self.tmp.cleanup()

    def test_merge_all_providers(self) -> None:
        calls: list[tuple[str, bytes | None]] = []

        def fake_http(url, data=None, headers=None):
            calls.append((url, data))
            if "ipapi.is" in url:
                return 200, json.dumps(IPAPI_RESPONSE).encode()
            if "rdap.org" in url:
                return 200, json.dumps(RDAP_RESPONSE).encode()
            return 200, b""

        with mock.patch.object(self.resolver, "_http", side_effect=fake_http), \
             mock.patch.object(self.resolver, "_query_ptr", return_value=("vps.example.net", "")):
            result = self.resolver.resolve("45.33.32.45")

        self.assertEqual(result["country"], "Germany")
        self.assertEqual(result["city"], "Berlin")
        self.assertTrue(result["is_datacenter"])
        self.assertTrue(result["is_abuser"])
        self.assertEqual(result["abuse_email"], "abuse@example-host.net")
        self.assertEqual(result["org"], "Example Hosting")
        self.assertEqual(result["network"], "45.33.32.0 - 45.33.32.255")
        self.assertEqual(result["allocated"], "2019-05-01")
        self.assertEqual(result["ptr"], "vps.example.net")
        self.assertIn("ipapi.is", result["sources"])
        self.assertIn("rdap", result["sources"])

    def test_key_is_sent_in_body_not_url(self) -> None:
        seen: list[tuple[str, bytes | None]] = []

        def fake_http(url, data=None, headers=None):
            seen.append((url, data))
            return 200, json.dumps(IPAPI_RESPONSE).encode()

        with mock.patch.object(self.resolver, "_http", side_effect=fake_http), \
             mock.patch.object(self.resolver, "_query_rdap", return_value=({}, "skip")), \
             mock.patch.object(self.resolver, "_query_ptr", return_value=("", "")):
            self.resolver.resolve("45.33.32.45")

        url, data = seen[0]
        self.assertNotIn("test-key", url)
        assert data is not None
        self.assertIn("test-key", data.decode())

    def test_429_marks_exhausted_and_does_not_retry(self) -> None:
        calls = {"n": 0}

        def fake_http(url, data=None, headers=None):
            calls["n"] += 1
            return 429, b""

        with mock.patch.object(self.resolver, "_http", side_effect=fake_http), \
             mock.patch.object(self.resolver, "_query_rdap", return_value=({}, "skip")), \
             mock.patch.object(self.resolver, "_query_ptr", return_value=("", "")):
            first = self.resolver.resolve("45.33.32.45")
            second = self.resolver.resolve("45.33.32.46")

        self.assertEqual(calls["n"], 1, "429 之后不应再发请求")
        self.assertIn("ipapi.is", first["provider_errors"])
        self.assertIn("额度", second["provider_errors"]["ipapi.is"])

    def test_without_key_detection_fields_are_missing(self) -> None:
        resolver = AttributionResolver(api_key="", cache_dir=self.cache_dir)
        anonymous = {
            "ip": "45.33.32.45", "company": "Example Hosting",
            "asn": "AS64500 Example", "city": "Berlin", "region": "Berlin",
            "country": "Germany", "hostname": "vps.example.net",
        }
        with mock.patch.object(resolver, "_http", return_value=(200, json.dumps(anonymous).encode())), \
             mock.patch.object(resolver, "_query_rdap", return_value=({}, "skip")), \
             mock.patch.object(resolver, "_query_ptr", return_value=("", "")):
            result = resolver.resolve("45.33.32.45")
        self.assertIn("note", result)
        self.assertIn("机房", result["note"])
        self.assertFalse(result.get("detection_available"))

    def test_daily_quota_is_tracked(self) -> None:
        with mock.patch.object(self.resolver, "_http", return_value=(200, b"{}")), \
             mock.patch.object(self.resolver, "_query_rdap", return_value=({}, "skip")), \
             mock.patch.object(self.resolver, "_query_ptr", return_value=("", "")):
            self.resolver.resolve("45.33.32.45")
        status = self.resolver.quota_status()
        self.assertEqual(status["used"], 1)
        self.assertEqual(status["limit"], 1000)
        self.assertTrue(status["key_configured"])

    def test_cache_avoids_second_request(self) -> None:
        calls = {"n": 0}

        def fake_http(url, data=None, headers=None):
            calls["n"] += 1
            return 200, json.dumps(IPAPI_RESPONSE).encode()

        with mock.patch.object(self.resolver, "_http", side_effect=fake_http), \
             mock.patch.object(self.resolver, "_query_rdap", return_value=({}, "skip")), \
             mock.patch.object(self.resolver, "_query_ptr", return_value=("", "")):
            self.resolver.resolve("45.33.32.45")
            self.resolver.resolve("45.33.32.45")
        self.assertEqual(calls["n"], 1)

    def test_private_address_is_rejected(self) -> None:
        result = self.resolver.resolve("192.168.1.1")
        self.assertIn("error", result)

    def test_status_never_exposes_key(self) -> None:
        status = self.resolver.status()
        self.assertNotIn("test-key", json.dumps(status))


class AttributionQueueTest(unittest.TestCase):
    def test_result_callback_is_invoked(self) -> None:
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            resolver = AttributionResolver(api_key="", cache_dir=Path(tmp))
            received: list[tuple[str, dict]] = []
            queue = AttributionQueue(
                resolver, on_result=lambda ip, res: received.append((ip, res))
            )
            queue.start()
            try:
                with mock.patch.object(resolver, "resolve", return_value={"ip": "1.2.3.4"}):
                    queue.submit("1.2.3.4")
                    deadline = time.time() + 3.0
                    while not received and time.time() < deadline:
                        time.sleep(0.02)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0][0], "1.2.3.4")
            finally:
                queue.stop()


# ---------------------------------------------------------------------------
# 防火墙入站阻断
# ---------------------------------------------------------------------------

class FirewallDirectionTest(unittest.TestCase):
    def test_inbound_rule_is_generated(self) -> None:
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []
        enforcer._run = lambda args: (calls.append(list(args)), (0, "Ok."))[1]  # type: ignore[assignment]
        result = enforcer.apply("45.33.32.45", {
            "action": ACTION_FIREWALL,
            "direction": "in",
            "remote_ip": "45.33.32.45",
        })
        self.assertTrue(result.ok)
        self.assertIn("dir=in", calls[0])
        self.assertIn("action=block", calls[0])

    def test_outbound_remains_default(self) -> None:
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []
        enforcer._run = lambda args: (calls.append(list(args)), (0, "Ok."))[1]  # type: ignore[assignment]
        enforcer.apply("45.33.32.45", {
            "action": ACTION_FIREWALL, "remote_ip": "45.33.32.45",
        })
        self.assertIn("dir=out", calls[0])

    def test_direction_is_part_of_signature(self) -> None:
        enforcer = FirewallEnforcer()
        calls: list[list[str]] = []
        enforcer._run = lambda args: (calls.append(list(args)), (0, "Ok."))[1]  # type: ignore[assignment]
        enforcer.apply("45.33.32.45", {
            "action": ACTION_FIREWALL, "direction": "in", "remote_ip": "45.33.32.45",
        })
        enforcer.apply("45.33.32.45", {
            "action": ACTION_FIREWALL, "direction": "out", "remote_ip": "45.33.32.45",
        })
        self.assertEqual(len(calls), 2, "方向不同应生成两条规则")


# ---------------------------------------------------------------------------
# 接口
# ---------------------------------------------------------------------------

class VisitorApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TrafficApp(AppConfig(host="127.0.0.1", port=0))
        self.server = create_server(self.app)
        self.port = self.server.server_address[1]
        self.token = self.app.token
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05}, daemon=True,
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.app.shutdown()

    def _get(self, path: str) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", path, headers={"X-Auth-Token": self.token})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(
                "POST", path, body=json.dumps(payload).encode("utf-8"),
                headers={"X-Auth-Token": self.token,
                         "Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def test_visitors_list_endpoint(self) -> None:
        status, data = self._get("/api/visitors")
        self.assertEqual(status, 200)
        self.assertIn("visitors", data)
        self.assertIn("stats", data)

    def test_visitor_detail_endpoint(self) -> None:
        self.app.visitors.observe_packet(inbound_record())
        status, data = self._get("/api/visitors/45.33.32.45")
        self.assertEqual(status, 200)
        self.assertEqual(data["visitor"]["ip"], "45.33.32.45")

    def test_visitor_detail_missing(self) -> None:
        status, _ = self._get("/api/visitors/45.33.32.1")
        self.assertEqual(status, 404)

    def test_attribution_config_endpoint(self) -> None:
        status, data = self._get("/api/attribution/config")
        self.assertEqual(status, 200)
        self.assertIn("key_configured", data)
        self.assertIn("quota", data)

    def test_attribution_config_update(self) -> None:
        status, data = self._post("/api/attribution/config", {"auto_lookup": True})
        self.assertEqual(status, 200)
        self.assertTrue(data["auto_lookup"])

    def test_lookup_requires_ips(self) -> None:
        status, _ = self._post("/api/visitors/lookup", {"ips": []})
        self.assertEqual(status, 400)

    def test_lookup_submits(self) -> None:
        status, data = self._post("/api/visitors/lookup", {"ips": ["45.33.32.45"]})
        self.assertEqual(status, 200)
        self.assertIn("45.33.32.45", data["submitted"])
        self.assertIn("queue", data)

    def test_import_log_rejects_remote(self) -> None:
        status, data = self._post("/api/visitors/import-log", {
            "path": "https://example.com/access.log",
        })
        self.assertEqual(status, 400)
        self.assertIn("error", data)

    def test_import_log_missing_path(self) -> None:
        status, _ = self._post("/api/visitors/import-log", {"path": ""})
        self.assertEqual(status, 400)

    def test_import_log_ingests(self) -> None:
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "access.log"
            path.write_text(NGINX_COMBINED + "\n" + APACHE_COMMON + "\n",
                            encoding="utf-8")
            status, data = self._post("/api/visitors/import-log", {
                "path": str(path), "format": "auto",
            })
        self.assertEqual(status, 200)
        self.assertEqual(data["accepted"], 2)
        self.assertEqual(len(self.app.visitors), 2)

    def test_visitors_export_csv(self) -> None:
        self.app.visitors.observe_packet(inbound_record())
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/api/visitors/export?format=csv",
                         headers={"X-Auth-Token": self.token})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8-sig")
            self.assertEqual(resp.status, 200)
        finally:
            conn.close()
        self.assertIn("IP", body)
        self.assertIn("45.33.32.45", body)
        # CSV 单元格要防公式注入
        self.assertNotIn("\n=45.33", body)

    def test_block_endpoint_requires_admin(self) -> None:
        # 非管理员环境下应返回 400 并说明原因，而不是 500
        status, data = self._post("/api/visitors/45.33.32.45/block", {})
        self.assertIn(status, (200, 400))
        if status == 400:
            self.assertIn("error", data)

    def test_endpoints_require_token(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/api/visitors")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
