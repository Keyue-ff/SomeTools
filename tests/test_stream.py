"""TCP 流重组与 HTTP 消息提取的测试。"""

from __future__ import annotations

import struct
import unittest
from types import SimpleNamespace

from traffic_analyzer.stream import HTTP2_PREFACE, HttpMessage, StreamReassembler


def res(
    src_ip: str = "10.0.0.5",
    src_port: int = 40000,
    dst_ip: str = "93.184.216.34",
    dst_port: int = 80,
    seq: int = 0,
    flags: str = "ACK",
) -> SimpleNamespace:
    """构造一个"解析结果"替身，字段与 ParseResult 对齐。"""
    return SimpleNamespace(
        src_ip=src_ip, dst_ip=dst_ip, sport=src_port, dport=dst_port,
        details={"tcp_seq": seq, "tcp_flags": flags},
    )


def http_request(
    method: str = "GET", path: str = "/index.html", host: str = "example.com",
    headers: list[tuple[str, str]] | None = None, body: bytes = b"",
) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    for name, value in (headers or []):
        lines.append(f"{name}: {value}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: keep-alive")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


class ReassemblyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.messages: list[HttpMessage] = []
        self.reassembler = StreamReassembler(
            on_message=lambda key, msg, direction: self.messages.append(msg)
        )

    def _feed(self, data: bytes, seq: int, **kwargs) -> None:
        self.reassembler.feed(data, res(seq=seq, **kwargs))

    def test_single_request(self) -> None:
        payload = http_request()
        self._feed(payload, 1000)
        self.assertEqual(len(self.messages), 1)
        message = self.messages[0]
        self.assertEqual(message.kind, "request")
        self.assertEqual(message.method, "GET")
        self.assertEqual(message.path, "/index.html")
        self.assertEqual(message.header("host"), "example.com")

    def test_request_split_across_packets(self) -> None:
        payload = http_request(headers=[("Cookie", "a" * 300)])
        half = len(payload) // 2
        self._feed(payload[:half], 1000)
        self.assertEqual(len(self.messages), 0, "半条消息不应产出结果")
        self._feed(payload[half:], 1000 + half)
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(len(self.messages[0].header("cookie")), 300)

    def test_out_of_order_segments(self) -> None:
        payload = http_request()
        third = len(payload) // 3
        parts = [payload[:third], payload[third: 2 * third], payload[2 * third:]]
        # 乱序到达：先给第三段
        self._feed(parts[2], 1000 + 2 * third)
        self.assertEqual(len(self.messages), 0)
        self._feed(parts[0], 1000)
        self.assertEqual(len(self.messages), 0)
        self._feed(parts[1], 1000 + third)
        self.assertEqual(len(self.messages), 1, "补齐后应产出完整消息")
        self.assertEqual(self.messages[0].path, "/index.html")

    def test_retransmission_is_ignored(self) -> None:
        payload = http_request()
        self._feed(payload, 1000)
        self.assertEqual(len(self.messages), 1)
        self._feed(payload, 1000)  # 完全重传
        self.assertEqual(len(self.messages), 1, "重传不应产生第二条消息")
        self.assertEqual(self.reassembler.stats()["retransmits"], 1)

    def test_overlapping_retransmission(self) -> None:
        payload = http_request()
        self._feed(payload, 1000)
        # 部分重叠：前面一半是重传
        self._feed(payload[: len(payload) // 2], 1000)
        self.assertEqual(len(self.messages), 1)

    def test_syn_sets_initial_sequence(self) -> None:
        payload = http_request()
        self._feed(payload, 999, flags="SYN, ACK")
        # SYN 占用一个序号，数据从 1000 开始
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].path, "/index.html")

    def test_content_length_body(self) -> None:
        payload = http_request(method="POST", body=b"hello=world")
        self._feed(payload, 1000)
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].body, b"hello=world")

    def test_chunked_response(self) -> None:
        head = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
        )
        body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        self._feed(head + body, 1000)
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].status, 200)
        self.assertEqual(self.messages[0].body, b"hello world")

    def test_chunked_split_across_packets(self) -> None:
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        self._feed(head + b"5\r\nhel", 1000)
        self.assertEqual(len(self.messages), 0)
        self._feed(b"lo\r\n6\r\n world\r\n0\r\n\r\n", 1000 + len(head) + 6)
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].body, b"hello world")

    def test_pipelined_requests(self) -> None:
        """keep-alive 上连续多个请求，应该逐个切出来。"""
        first = http_request(path="/a")
        second = http_request(path="/b")
        self._feed(first + second, 1000)
        self.assertEqual(len(self.messages), 2)
        self.assertEqual(self.messages[0].path, "/a")
        self.assertEqual(self.messages[1].path, "/b")

    def test_response_status(self) -> None:
        payload = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\n\r\nnope!"
        self._feed(payload, 1000)
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].kind, "response")
        self.assertEqual(self.messages[0].status, 403)

    def test_non_http_payload_is_ignored(self) -> None:
        self._feed(b"\x16\x03\x01\x00\x50" + b"\x00" * 60, 1000)
        self.assertEqual(len(self.messages), 0)

    def test_binary_noise_does_not_crash(self) -> None:
        for index in range(20):
            self._feed(bytes(range(256)) * 4, 1000 + index * 1024)
        self.assertIsInstance(self.reassembler.stats(), dict)

    def test_path_strips_query(self) -> None:
        self._feed(http_request(path="/a.php?x=1&y=2"), 1000)
        self.assertEqual(self.messages[0].path, "/a.php")
        self.assertEqual(self.messages[0].uri, "/a.php?x=1&y=2")

    def test_stats(self) -> None:
        self._feed(http_request(), 1000)
        stats = self.reassembler.stats()
        self.assertEqual(stats["messages"], 1)
        self.assertGreaterEqual(stats["connections"], 1)


class Http2CleartextTest(unittest.TestCase):
    """明文 HTTP/2（h2c）帧解析。"""

    def setUp(self) -> None:
        self.messages: list[HttpMessage] = []
        self.reassembler = StreamReassembler(
            on_message=lambda key, msg, direction: self.messages.append(msg)
        )

    def _frame(self, frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
        return (
            len(payload).to_bytes(3, "big")
            + bytes([frame_type, flags])
            + struct.pack("!I", stream_id)
            + payload
        )

    def test_preface_and_settings(self) -> None:
        settings = self._frame(0x4, 0x0, 0, struct.pack("!HI", 1, 4096))
        self.reassembler.feed(HTTP2_PREFACE + settings, res(seq=1000))
        # SETTINGS 不产生 HTTP 消息，但连接应被识别为 h2
        self.assertEqual(self.reassembler.stats()["h2_connections"], 1)

    def test_headers_frame_decodes(self) -> None:
        try:
            from traffic_analyzer.hpack import HpackDecoder  # noqa: F401
        except Exception:
            self.skipTest("HPACK 模块尚未就绪")
        # 索引 2 = :method GET，索引 4 = :path /
        block = bytes([0x82, 0x84])
        # END_HEADERS(0x20) | END_STREAM(0x1)；0x4 是 PADDED，别写错
        frame = self._frame(0x1, 0x20 | 0x1, 1, block)
        self.reassembler.feed(HTTP2_PREFACE + frame, res(seq=1000))
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].kind, "request")
        self.assertEqual(self.messages[0].method, "GET")
        self.assertEqual(self.messages[0].path, "/")
        self.assertEqual(self.messages[0].protocol, "h2")

    def test_continuation_frame_is_joined(self) -> None:
        """头部分成 HEADERS + CONTINUATION 两帧时必须拼起来再解码。"""
        try:
            from traffic_analyzer.hpack import HpackDecoder  # noqa: F401
        except Exception:
            self.skipTest("HPACK 模块尚未就绪")
        block = bytes([0x82, 0x84])
        first = self._frame(0x1, 0x0, 1, block[:1])      # HEADERS，未置 END_HEADERS
        second = self._frame(0x9, 0x20, 1, block[1:])    # CONTINUATION，置 END_HEADERS
        self.reassembler.feed(HTTP2_PREFACE + first + second, res(seq=1000))
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].method, "GET")
        self.assertEqual(self.messages[0].path, "/")

    def test_h2_response_status(self) -> None:
        """服务端方向（偶数 stream id）解出 :status。"""
        try:
            from traffic_analyzer.hpack import HpackDecoder  # noqa: F401
        except Exception:
            self.skipTest("HPACK 模块尚未就绪")
        # 静态表索引 8 = :status 200
        frame = self._frame(0x1, 0x20 | 0x1, 2, bytes([0x88]))
        self.reassembler.feed(
            HTTP2_PREFACE + frame,
            res(seq=1000, src_port=80, dst_port=40000),
        )
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(self.messages[0].kind, "response")
        self.assertEqual(self.messages[0].status, 200)


if __name__ == "__main__":
    unittest.main()
