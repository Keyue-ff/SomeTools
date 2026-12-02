"""自动分类器的单元测试。"""

from __future__ import annotations

import unittest

from traffic_analyzer.classifier import (
    CATEGORY_LABELS,
    classify_record,
    normalize_process,
    registrable_domain,
)


def record(**overrides) -> dict:
    base = {
        "ts": 1700000000.0,
        "src_ip": "192.168.1.5",
        "dst_ip": "93.184.216.34",
        "src_port": 54321,
        "dst_port": 443,
        "transport": "TCP",
        "app": "TLS",
        "protocol": "TLS",
        "direction": "outbound",
        "process": "chrome.exe",
        "pid": 42,
        "summary": "TLS ClientHello",
        "src_domain": "",
        "dst_domain": "",
        "proxy_type": "",
        "proxy_target": "",
        "proxy_confidence": "",
        "details": {"tls_handshake": "ClientHello"},
    }
    base.update(overrides)
    return base


class ClassifierTest(unittest.TestCase):
    def classify(self, **overrides) -> dict:
        data = record(**overrides)
        data.update(classify_record(data))
        return data

    def test_known_https_service(self) -> None:
        data = self.classify(
            dst_domain="api.github.com",
            details={"tls_handshake": "ClientHello"},
        )
        self.assertEqual(data["category"], "dev")
        self.assertEqual(data["category_label"], "开发与代码")
        self.assertEqual(data["service_key"], "service:github")
        self.assertEqual(data["service_label"], "GitHub")
        self.assertEqual(data["site_label"], "GitHub")
        self.assertTrue(data["encrypted"])
        self.assertIn("GitHub", data["activity"])

    def test_ad_tracking_wins_over_generic_google(self) -> None:
        data = self.classify(dst_domain="www.google-analytics.com")
        self.assertEqual(data["category"], "ads")

    def test_specific_ai_and_social_services(self) -> None:
        gemini = self.classify(dst_domain="gemini.google.com")
        self.assertEqual(gemini["service_label"], "Google Gemini")
        self.assertEqual(gemini["category"], "ai")
        meta = self.classify(dst_domain="scontent.fbcdn.net")
        self.assertEqual(meta["service_label"], "Meta / Instagram")
        self.assertEqual(meta["category"], "social")

    def test_proxy_connect_uses_logical_target(self) -> None:
        data = self.classify(
            dst_ip="127.0.0.1",
            dst_port=7890,
            app="HTTP CONNECT",
            protocol="HTTP CONNECT",
            direction="local",
            proxy_type="HTTP CONNECT",
            proxy_target="example.com:443",
            proxy_confidence="confirmed",
            dst_domain="example.com",
            details={},
        )
        self.assertEqual(data["category"], "web")
        self.assertEqual(data["service_label"], "example.com")
        self.assertTrue(data["via_proxy"])
        self.assertTrue(data["is_local_proxy"])
        self.assertIn("本地代理", data["activity"])

    def test_proxy_handshake_without_target_is_proxy_control(self) -> None:
        data = self.classify(
            dst_ip="127.0.0.1",
            dst_port=7890,
            app="SOCKS5",
            protocol="SOCKS5",
            direction="local",
            proxy_type="SOCKS5",
            proxy_confidence="possible",
            details={"proxy_stage": "greeting"},
        )
        self.assertEqual(data["category"], "proxy")
        self.assertFalse(data["via_proxy"])

    def test_dns_has_own_category(self) -> None:
        data = self.classify(
            dst_ip="8.8.8.8",
            dst_port=53,
            transport="UDP",
            app="DNS",
            protocol="DNS",
            details={"dns_qname": "github.com"},
        )
        self.assertEqual(data["category"], "dns")
        self.assertEqual(data["site_key"], "")
        self.assertIn("github.com", data["activity"])

    def test_process_rule_identifies_app_without_domain(self) -> None:
        data = self.classify(
            dst_ip="203.0.113.9",
            process="WeChat.exe",
            app="TCP",
            protocol="TCP",
            details={},
            direction="outbound",
        )
        self.assertEqual(data["category"], "social")
        self.assertEqual(data["service_label"], "微信 / 企业微信")

    def test_private_endpoint_is_local(self) -> None:
        data = self.classify(
            dst_ip="192.168.1.8",
            dst_port=8000,
            app="TCP",
            protocol="TCP",
            details={},
        )
        self.assertEqual(data["category"], "local")
        self.assertEqual(data["site_key"], "")

    def test_unknown_public_https_is_encrypted_web(self) -> None:
        data = self.classify(
            dst_ip="93.184.216.34",
            dst_port=443,
            details={},
        )
        self.assertEqual(data["category"], "web")
        self.assertTrue(data["encrypted"])
        self.assertTrue(data["site_key"].startswith("endpoint:"))

    def test_proxy_process_without_target_is_proxy_control(self) -> None:
        data = self.classify(
            process="clash-verge.exe",
            dst_port=443,
            details={},
            dst_domain="",
        )
        self.assertEqual(data["category"], "proxy")

    def test_domains_and_process_normalization(self) -> None:
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("api.example.com"), "example.com")
        self.assertEqual(registrable_domain("127.0.0.1"), "")
        self.assertEqual(normalize_process(r"C:\Program Files\Chrome.EXE"), "chrome")
        for code, label in CATEGORY_LABELS.items():
            self.assertTrue(code)
            self.assertTrue(label)


if __name__ == "__main__":
    unittest.main()
