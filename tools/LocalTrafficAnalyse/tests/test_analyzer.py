"""解析层单元测试：全部使用手工构造的原始字节，不依赖 Scapy。"""

from __future__ import annotations

import socket
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from traffic_analyzer.analyzer import DomainCache, PacketAnalyzer, ProcessResolver, format_hex, parse_frame

MAC_SRC = bytes.fromhex("aabbcc000001")
MAC_DST = bytes.fromhex("aabbcc000002")


def eth(payload: bytes, ethertype: int = 0x0800, src: bytes = MAC_SRC, dst: bytes = MAC_DST) -> bytes:
    return dst + src + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), 1, 0, ttl, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header + payload


def ipv6(src: str, dst: str, next_header: int, payload: bytes) -> bytes:
    return struct.pack(
        "!IHBB16s16s",
        0x60000000, len(payload), next_header, 64,
        socket.inet_pton(socket.AF_INET6, src),
        socket.inet_pton(socket.AF_INET6, dst),
    ) + payload


def tcp(sport: int, dport: int, payload: bytes = b"", flags: int = 0x02, seq: int = 1000, ack: int = 0) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(icmp_type: int = 8, code: int = 0, ident: int = 1, seq: int = 1) -> bytes:
    return struct.pack("!BBHHH", icmp_type, code, 0, ident, seq)


def dns_query(name: str = "example.com", qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def dns_response(name: str, address: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    return header + question + answer


def arp_request() -> bytes:
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, 1,
        MAC_SRC, socket.inet_aton("192.168.1.5"),
        b"\x00" * 6, socket.inet_aton("192.168.1.1"),
    )


def client_hello(sni: str = "example.com") -> bytes:
    name = sni.encode("ascii")
    server_name = b"\x00" + struct.pack("!H", len(name)) + name
    sni_list = struct.pack("!H", len(server_name)) + server_name
    sni_ext = b"\x00\x00" + struct.pack("!H", len(sni_list)) + sni_list
    body = (
        b"\x03\x03" + b"\x11" * 32 + b"\x00" +
        struct.pack("!H", 2) + b"\x13\x01" +
        b"\x01\x00" +
        struct.pack("!H", len(sni_ext)) + sni_ext
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


class AnalyzerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = PacketAnalyzer(enable_process=False, local_addresses={"192.168.1.5", "fe80::1"})

    def analyze(self, frame: bytes, wirelen: int | None = None) -> dict:
        return self.analyzer.analyze(frame, ts=1700000000.125, wirelen=wirelen)

    def test_ipv4_tcp_syn(self) -> None:
        frame = eth(ipv4("192.168.1.5", "93.184.216.34", 6, tcp(54321, 443, flags=0x02)))
        record = self.analyze(frame)
        self.assertEqual(record["transport"], "TCP")
        self.assertEqual(record["protocol"], "TCP")
        self.assertEqual(record["src"], "192.168.1.5")
        self.assertEqual(record["dst"], "93.184.216.34")
        self.assertEqual(record["src_port"], 54321)
        self.assertEqual(record["dst_port"], 443)
        self.assertEqual(record["direction"], "outbound")
        self.assertIn("SYN", record["summary"])
        self.assertEqual(record["linktype"], 1)
        self.assertEqual(record["length"], len(frame))

    def test_ipv4_tcp_inbound_direction(self) -> None:
        frame = eth(ipv4("93.184.216.34", "192.168.1.5", 6, tcp(443, 54321, flags=0x12)))
        record = self.analyze(frame)
        self.assertEqual(record["direction"], "inbound")

    def test_ipv6_udp_dns(self) -> None:
        frame = eth(
            ipv6("fe80::1", "2001:db8::2", 17, udp(5353, 53, dns_query("ipv6.example.com", 28))),
            ethertype=0x86DD,
        )
        record = self.analyze(frame)
        self.assertEqual(record["transport"], "UDP")
        self.assertEqual(record["app"], "DNS")
        self.assertEqual(record["protocol"], "DNS")
        self.assertEqual(record["src"], "fe80::1")
        self.assertEqual(record["dst"], "2001:db8::2")
        self.assertEqual(record["direction"], "outbound")
        self.assertEqual(record["details"]["dns_qname"], "ipv6.example.com")
        self.assertEqual(record["details"]["dns_qtype"], "AAAA")
        self.assertIn("DNS", record["summary"])

    def test_arp_prefers_protocol_addresses_and_keeps_macs(self) -> None:
        frame = eth(arp_request(), ethertype=0x0806)
        record = self.analyze(frame)
        self.assertEqual(record["protocol"], "ARP")
        self.assertEqual(record["src_kind"], "ip")
        self.assertEqual(record["dst_kind"], "ip")
        self.assertEqual(record["src"], "192.168.1.5")
        self.assertEqual(record["dst"], "192.168.1.1")
        self.assertEqual(record["src_mac"], "aa:bb:cc:00:00:01")
        self.assertEqual(record["dst_mac"], "aa:bb:cc:00:00:02")
        self.assertEqual(record["details"]["arp_sender_ip"], "192.168.1.5")
        self.assertEqual(record["details"]["arp_target_ip"], "192.168.1.1")
        self.assertIn("ARP", record["summary"])

    def test_http_connect_proxy(self) -> None:
        payload = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        frame = eth(ipv4("192.168.1.5", "10.0.0.9", 6, tcp(50000, 8080, payload)))
        record = self.analyze(frame)
        self.assertEqual(record["app"], "HTTP CONNECT")
        self.assertEqual(record["proxy_type"], "HTTP CONNECT")
        self.assertEqual(record["proxy_target"], "example.com:443")
        self.assertEqual(record["proxy_confidence"], "confirmed")
        self.assertEqual(record["dst_domain"], "example.com")
        self.assertEqual(record["dst_domain_source"], "CONNECT 目标")
        self.assertIn("CONNECT", record["summary"])

    def test_dns_answers_annotate_following_connections(self) -> None:
        dns_frame = eth(ipv4("8.8.8.8", "192.168.1.5", 17, udp(53, 40000, dns_response("example.com", "93.184.216.34"))))
        dns_record = self.analyze(dns_frame)
        self.assertEqual(dns_record["app"], "DNS")

        outbound = eth(ipv4("192.168.1.5", "93.184.216.34", 6, tcp(54321, 443, flags=0x02)))
        record = self.analyze(outbound)
        self.assertEqual(record["dst_domain"], "example.com")
        self.assertEqual(record["dst_domain_source"], "DNS")

        inbound = eth(ipv4("93.184.216.34", "192.168.1.5", 6, tcp(443, 54321, flags=0x12)))
        record = self.analyze(inbound)
        self.assertEqual(record["src_domain"], "example.com")
        self.assertEqual(record["src_domain_source"], "DNS")

    def test_http_get(self) -> None:
        payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
        frame = eth(ipv4("192.168.1.5", "93.184.216.34", 6, tcp(50001, 80, payload, flags=0x18)))
        record = self.analyze(frame)
        self.assertEqual(record["app"], "HTTP")
        self.assertEqual(record["details"]["http_method"], "GET")
        self.assertEqual(record["details"]["http_host"], "example.com")
        self.assertEqual(record["dst_domain"], "example.com")
        self.assertEqual(record["dst_domain_source"], "HTTP Host")
        self.assertIn("GET /index.html", record["summary"])

    def test_socks5_request(self) -> None:
        payload = b"\x05\x01\x00\x03\x0bexample.com\x01\xbb"
        frame = eth(ipv4("192.168.1.5", "127.0.0.1", 6, tcp(50002, 1080, payload)))
        record = self.analyze(frame)
        self.assertEqual(record["app"], "SOCKS5")
        self.assertEqual(record["proxy_target"], "example.com:443")
        self.assertEqual(record["proxy_confidence"], "confirmed")
        self.assertEqual(record["dst_domain"], "example.com")
        self.assertEqual(record["dst_domain_source"], "SOCKS5 目标")

    def test_socks5_greeting_is_only_possible(self) -> None:
        payload = b"\x05\x01\x00"
        frame = eth(ipv4("192.168.1.5", "10.1.1.1", 6, tcp(50003, 1080, payload)))
        record = self.analyze(frame)
        self.assertEqual(record["app"], "SOCKS5")
        self.assertEqual(record["proxy_confidence"], "possible")

    def test_socks4_request(self) -> None:
        payload = b"\x04\x01\x00\x50" + socket.inet_aton("1.2.3.4") + b"\x00"
        frame = eth(ipv4("192.168.1.5", "10.1.1.1", 6, tcp(50004, 1080, payload)))
        record = self.analyze(frame)
        self.assertEqual(record["app"], "SOCKS4")
        self.assertEqual(record["proxy_target"], "1.2.3.4:80")

    def test_tls_client_hello_sni(self) -> None:
        frame = eth(ipv4("192.168.1.5", "151.101.1.1", 6, tcp(50005, 443, client_hello())))
        record = self.analyze(frame)
        self.assertEqual(record["app"], "TLS")
        self.assertEqual(record["details"]["tls_sni"], "example.com")
        self.assertEqual(record["details"]["tls_handshake"], "ClientHello")
        self.assertEqual(record["dst_domain"], "example.com")
        self.assertEqual(record["dst_domain_source"], "TLS SNI")
        self.assertIn("example.com", record["summary"])

    def test_icmp_echo(self) -> None:
        frame = eth(ipv4("192.168.1.5", "8.8.8.8", 1, icmp()))
        record = self.analyze(frame)
        self.assertEqual(record["transport"], "ICMP")
        self.assertEqual(record["protocol"], "ICMP")
        self.assertIn("Echo", record["summary"])
        self.assertEqual(record["details"]["icmp_id"], 1)

    def test_proxy_port_hint_is_not_confirmed(self) -> None:
        frame = eth(ipv4("192.168.1.5", "10.0.0.2", 6, tcp(50006, 8080, b"\x00\x01\x02")))
        record = self.analyze(frame)
        self.assertIn("8080", record["proxy_type"])
        self.assertEqual(record["proxy_confidence"], "possible")

    def test_vlan_tag(self) -> None:
        tagged = struct.pack("!HH", 100, 0x0800) + ipv4("192.168.1.5", "1.1.1.1", 6, tcp(1, 2))
        frame = MAC_DST + MAC_SRC + struct.pack("!H", 0x8100) + tagged
        record = self.analyze(frame)
        self.assertEqual(record["details"]["vlan"], "100")
        self.assertEqual(record["transport"], "TCP")

    def test_linux_sll_linktype(self) -> None:
        sll = struct.pack("!HHH8sH", 0, 1, 6, MAC_SRC + b"\x00\x00", 0x0800)
        frame = sll + ipv4("10.0.0.5", "10.0.0.6", 17, udp(1000, 2000, b"hi"))
        record = self.analyze(frame)
        self.assertEqual(record["linktype"], 113)
        self.assertEqual(record["src"], "10.0.0.5")
        self.assertEqual(record["transport"], "UDP")
        self.assertEqual(record["src_mac"], "aa:bb:cc:00:00:01")

    def test_garbage_and_truncated_do_not_crash(self) -> None:
        for raw in (b"", b"\x00", b"\x45\x00", b"\xff" * 3, b"\x16\x03\x01\x00\x05abc"):
            record = self.analyze(raw)
            self.assertIn("summary", record)
            self.assertEqual(record["length"], len(raw))

    def test_wirelen_is_preserved(self) -> None:
        frame = eth(ipv4("192.168.1.5", "1.1.1.1", 6, tcp(1, 2)))
        record = self.analyze(frame, wirelen=1500)
        self.assertEqual(record["length"], 1500)
        self.assertEqual(record["captured_length"], len(frame))
        self.assertTrue(record["truncated"])

    def test_unknown_ethertype_keeps_packet(self) -> None:
        frame = eth(b"\xde\xad\xbe\xef", ethertype=0x88B5)
        record = self.analyze(frame)
        self.assertIn("0x88b5", record["summary"])
        self.assertEqual(record["protocol"], "未知")

    def test_format_hex(self) -> None:
        text, truncated = format_hex(b"GET / HTTP/1.1\r\n")
        self.assertFalse(truncated)
        self.assertIn("0000", text)
        self.assertIn("|GET / HTTP/1.1..|", text)

    def test_dns_parse_frame_direct(self) -> None:
        frame = eth(ipv4("192.168.1.5", "8.8.8.8", 17, udp(40000, 53, dns_query())))
        result = parse_frame(frame)
        self.assertEqual(result.app, "DNS")
        self.assertEqual(result.details["dns_qname"], "example.com")

    def test_local_to_local_direction(self) -> None:
        frame = eth(ipv4("192.168.1.5", "192.168.1.5", 6, tcp(50000, 50001)))
        record = self.analyze(frame)
        self.assertEqual(record["direction"], "local")

    def test_domain_cache_normalizes_and_rejects_invalid_values(self) -> None:
        cache = DomainCache(ttl=60, max_entries=10)
        cache.learn("93.184.216.34", "Example.COM.", "DNS")
        self.assertEqual(cache.lookup("93.184.216.34"), ("example.com", "DNS"))
        cache.learn("not-an-ip", "example.net", "DNS")
        cache.learn("1.2.3.4", "1.2.3.4", "DNS")
        self.assertEqual(cache.lookup("1.2.3.4"), ("", ""))
        self.assertEqual(len(cache), 1)

    def test_process_resolver_ignores_remote_addresses(self) -> None:
        resolver = ProcessResolver(ttl=60)
        connection = SimpleNamespace(
            pid=321,
            laddr=SimpleNamespace(ip="192.168.1.5", port=50000),
            raddr=SimpleNamespace(ip="203.0.113.9", port=443),
        )
        with patch("traffic_analyzer.analyzer.psutil") as fake_psutil:
            fake_psutil.net_connections.return_value = [connection]
            fake_psutil.Process.return_value.name.return_value = "local.exe"
            self.assertEqual(resolver.lookup("203.0.113.9", 443, "198.51.100.2", 80), ("", None, ""))
            self.assertEqual(resolver.lookup("192.168.1.5", 50000, "203.0.113.9", 443), ("local.exe", 321, ""))


if __name__ == "__main__":
    unittest.main()
