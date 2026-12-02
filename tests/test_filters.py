"""显示过滤单元测试。"""

from __future__ import annotations

import unittest

from traffic_analyzer.filters import DisplayFilter, FilterError


def record(**overrides) -> dict:
    base = {
        "id": 1,
        "src": "192.168.1.5",
        "dst": "93.184.216.34",
        "src_domain": "",
        "dst_domain": "example.com",
        "src_ip": "192.168.1.5",
        "dst_ip": "93.184.216.34",
        "src_port": 54321,
        "dst_port": 443,
        "transport": "TCP",
        "app": "TLS",
        "protocol": "TLS",
        "category": "dev",
        "category_label": "开发与代码",
        "service_key": "service:github",
        "service_label": "GitHub",
        "site_key": "service:github",
        "site_label": "GitHub",
        "activity": "访问 GitHub · 加密流量",
        "direction": "outbound",
        "summary": "TLS 1.3 ClientHello SNI=example.com",
        "process": "chrome.exe",
        "pid": 4242,
        "proxy_type": "",
        "proxy_target": "",
        "proxy_confidence": "",
        "flow_id": 7,
        "length": 517,
        "details": {"tls_sni": "example.com"},
    }
    base.update(overrides)
    return base


class FilterParseTest(unittest.TestCase):
    def test_empty_filter_matches_everything(self) -> None:
        f = DisplayFilter.parse("")
        self.assertFalse(f)
        self.assertTrue(f.matches(record()))

    def test_free_text_case_insensitive(self) -> None:
        f = DisplayFilter.parse("CHROME")
        self.assertTrue(f.matches(record()))
        f = DisplayFilter.parse("not-there")
        self.assertFalse(f.matches(record()))

    def test_ip_and_direction(self) -> None:
        f = DisplayFilter.parse("ip:184.216 direction:out")
        self.assertTrue(f.matches(record()))
        f = DisplayFilter.parse("ip:184.216 direction:in")
        self.assertFalse(f.matches(record()))

    def test_domain(self) -> None:
        self.assertTrue(DisplayFilter.parse("domain:example.com").matches(record()))
        self.assertTrue(DisplayFilter.parse("domain:EXAMPLE").matches(record()))
        self.assertFalse(DisplayFilter.parse("domain:example.net").matches(record()))
        inbound = record(src_domain="api.example.org", dst_domain="")
        self.assertTrue(DisplayFilter.parse("domain:api.example").matches(inbound))

    def test_category_service_and_site(self) -> None:
        self.assertTrue(DisplayFilter.parse("category:dev").matches(record()))
        self.assertTrue(DisplayFilter.parse("category:开发").matches(record()))
        self.assertTrue(DisplayFilter.parse("service:github").matches(record()))
        self.assertTrue(DisplayFilter.parse("site:GitHub").matches(record()))
        self.assertFalse(DisplayFilter.parse("category:video").matches(record()))

    def test_flow_id_filter(self) -> None:
        self.assertTrue(DisplayFilter.parse("flow:7").matches(record()))
        self.assertFalse(DisplayFilter.parse("flow:8").matches(record()))
        with self.assertRaises(FilterError):
            DisplayFilter.parse("flow:abc")

    def test_and_semantics(self) -> None:
        f = DisplayFilter.parse("port:443 protocol:tls process:chrome")
        self.assertTrue(f.matches(record()))
        f = DisplayFilter.parse("port:443 protocol:dns")
        self.assertFalse(f.matches(record()))

    def test_port_src_or_dst_and_range(self) -> None:
        self.assertTrue(DisplayFilter.parse("port:54321").matches(record()))
        self.assertTrue(DisplayFilter.parse("port:400-500").matches(record()))
        self.assertFalse(DisplayFilter.parse("port:80").matches(record()))

    def test_port_list(self) -> None:
        self.assertTrue(DisplayFilter.parse("port:80,443,8080").matches(record()))
        self.assertFalse(DisplayFilter.parse("port:80,8080").matches(record()))

    def test_proxy_conditions(self) -> None:
        plain = record()
        self.assertTrue(DisplayFilter.parse("proxy:no").matches(plain))
        self.assertFalse(DisplayFilter.parse("proxy:yes").matches(plain))
        proxied = record(proxy_type="SOCKS5", proxy_target="example.com:443", proxy_confidence="confirmed")
        self.assertTrue(DisplayFilter.parse("proxy:yes").matches(proxied))
        self.assertTrue(DisplayFilter.parse("proxy:confirmed").matches(proxied))
        self.assertTrue(DisplayFilter.parse("proxy:socks").matches(proxied))

    def test_length_conditions(self) -> None:
        self.assertTrue(DisplayFilter.parse("len:517").matches(record()))
        self.assertTrue(DisplayFilter.parse("len:>=500").matches(record()))
        self.assertFalse(DisplayFilter.parse("len:<100").matches(record()))
        self.assertTrue(DisplayFilter.parse("len:100-600").matches(record()))

    def test_quoted_value(self) -> None:
        f = DisplayFilter.parse('process:"chrome.exe"')
        self.assertTrue(f.matches(record()))

    def test_pid(self) -> None:
        self.assertTrue(DisplayFilter.parse("pid:4242").matches(record()))
        self.assertFalse(DisplayFilter.parse("pid:1").matches(record()))

    def test_unknown_field_raises(self) -> None:
        with self.assertRaises(FilterError) as ctx:
            DisplayFilter.parse("foo:bar")
        self.assertIn("未知过滤字段", str(ctx.exception))

    def test_missing_value_raises(self) -> None:
        with self.assertRaises(FilterError):
            DisplayFilter.parse("src:")

    def test_bad_direction_raises(self) -> None:
        with self.assertRaises(FilterError):
            DisplayFilter.parse("direction:sideways")

    def test_bad_port_raises(self) -> None:
        with self.assertRaises(FilterError):
            DisplayFilter.parse("port:99999")
        with self.assertRaises(FilterError):
            DisplayFilter.parse("port:abc")

    def test_unclosed_quote_raises(self) -> None:
        with self.assertRaises(FilterError):
            DisplayFilter.parse('process:"chrome')

    def test_ipv6_value_is_not_mistaken_for_field(self) -> None:
        rec = record(src="fe80::1", dst="2001:db8::2")
        self.assertTrue(DisplayFilter.parse("src:fe80::1").matches(rec))
        self.assertTrue(DisplayFilter.parse("ip:2001:db8").matches(rec))

    def test_url_like_text_is_not_a_field_error(self) -> None:
        rec = record(summary="GET http://example.com/a?b=1 HTTP/1.1")
        self.assertTrue(DisplayFilter.parse("http://example.com").matches(rec))


if __name__ == "__main__":
    unittest.main()
