"""HPACK 解码器的单元测试。

测试向量全部来自 RFC 7541 Appendix C（请求 C.3/C.4，响应 C.5/C.6），
另外补充了若干边界用例。测试不访问网络，所有数据都写死在本文件里。
"""

from __future__ import annotations

import unittest

from traffic_analyzer.hpack import HpackDecoder, HpackError


def unhex(text: str) -> bytes:
    """把带空格的十六进制串转成字节串。

    Args:
        text: 十六进制字符串，允许用空格分隔字节。

    Returns:
        对应的字节串。
    """
    return bytes.fromhex(text.replace(" ", ""))


class RfcRequestWithoutHuffmanTest(unittest.TestCase):
    """RFC 7541 C.3：请求，不使用 Huffman 编码。"""

    def setUp(self) -> None:
        # C.3 的三个请求来自同一条连接，共享同一个动态表。
        self.decoder = HpackDecoder()

    def test_c3_1_first_request(self) -> None:
        block = unhex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ],
        )

    def test_c3_2_second_request(self) -> None:
        # 先解第一个请求，让动态表里有一条 :authority。
        self.decoder.decode(unhex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"))
        block = unhex("8286 84be 5808 6e6f 2d63 6163 6865")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ],
        )

    def test_c3_3_third_request(self) -> None:
        # 先解前两个请求，第三个请求里的 :authority 用的是动态表索引 63。
        self.decoder.decode(unhex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"))
        self.decoder.decode(unhex("8286 84be 5808 6e6f 2d63 6163 6865"))
        block = unhex("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ],
        )


class RfcRequestWithHuffmanTest(unittest.TestCase):
    """RFC 7541 C.4：请求，使用 Huffman 编码。"""

    def setUp(self) -> None:
        # C.4 是另一条连接，动态表与 C.3 相互独立。
        self.decoder = HpackDecoder()

    def test_c4_1_first_request(self) -> None:
        block = unhex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ],
        )

    def test_c4_2_second_request(self) -> None:
        self.decoder.decode(unhex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
        block = unhex("8286 84be 5886 a8eb 1064 9cbf")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ],
        )

    def test_c4_3_third_request(self) -> None:
        self.decoder.decode(unhex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
        self.decoder.decode(unhex("8286 84be 5886 a8eb 1064 9cbf"))
        block = unhex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ],
        )


class RfcResponseWithoutHuffmanTest(unittest.TestCase):
    """RFC 7541 C.5：响应，不使用 Huffman 编码。"""

    def setUp(self) -> None:
        # C.5 的 SETTINGS_HEADER_TABLE_SIZE 是 256，会触发动态表淘汰。
        self.decoder = HpackDecoder(max_table_size=256)

    def test_c5_1_first_response(self) -> None:
        block = unhex(
            "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133"
            " 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70"
            " 6c65 2e63 6f6d"
        )
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":status", "302"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ],
        )

    def test_c5_2_second_response(self) -> None:
        self.decoder.decode(
            unhex(
                "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133"
                " 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70"
                " 6c65 2e63 6f6d"
            )
        )
        block = unhex("4803 3330 37c1 c0bf")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":status", "307"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ],
        )

    def test_c5_3_third_response(self) -> None:
        self.decoder.decode(
            unhex(
                "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133"
                " 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70"
                " 6c65 2e63 6f6d"
            )
        )
        self.decoder.decode(unhex("4803 3330 37c1 c0bf"))
        block = unhex(
            "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d"
            " 54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049"
            " 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e"
            " 3d31"
        )
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":status", "200"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
                ("location", "https://www.example.com"),
                ("content-encoding", "gzip"),
                (
                    "set-cookie",
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                ),
            ],
        )


class RfcResponseWithHuffmanTest(unittest.TestCase):
    """RFC 7541 C.6：响应，使用 Huffman 编码。"""

    def setUp(self) -> None:
        # C.6 同样把 SETTINGS_HEADER_TABLE_SIZE 设成 256。
        self.decoder = HpackDecoder(max_table_size=256)

    def test_c6_1_first_response(self) -> None:
        block = unhex(
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6"
            " 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3"
        )
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":status", "302"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ],
        )

    def test_c6_2_second_response(self) -> None:
        self.decoder.decode(
            unhex(
                "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6"
                " 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3"
            )
        )
        block = unhex("4883 640e ffc1 c0bf")
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":status", "307"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ],
        )

    def test_c6_3_third_response(self) -> None:
        self.decoder.decode(
            unhex(
                "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6"
                " 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3"
            )
        )
        self.decoder.decode(unhex("4883 640e ffc1 c0bf"))
        block = unhex(
            "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab"
            " 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f"
            " 9587 3160 65c0 03ed 4ee5 b106 3d50 07"
        )
        self.assertEqual(
            self.decoder.decode(block),
            [
                (":status", "200"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
                ("location", "https://www.example.com"),
                ("content-encoding", "gzip"),
                (
                    "set-cookie",
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                ),
            ],
        )


class IndexedRepresentationTest(unittest.TestCase):
    """索引类表示的边界用例。"""

    def test_index_zero_is_error(self) -> None:
        # 0x80 是 Indexed Header Field，索引为 0，属于解码错误。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\x80")

    def test_index_out_of_range_is_error(self) -> None:
        # 0xbe 是索引 62，动态表是空的，超出合法范围。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\xbe")

    def test_index_beyond_static_and_dynamic_table(self) -> None:
        # 0xff 之后的索引需要多字节，这里整块只有一个字节，属于截断。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\xff")

    def test_static_table_index_is_valid(self) -> None:
        # 索引 2 是静态表里的 :method GET。
        self.assertEqual(HpackDecoder().decode(b"\x82"), [(":method", "GET")])

    def test_dynamic_table_index_round_trip(self) -> None:
        # 0x40 是 Literal with Incremental Indexing，名字取自静态表索引 1。
        decoder = HpackDecoder()
        headers = decoder.decode(unhex("4103 62617a"))  # :authority: baz
        self.assertEqual(headers, [(":authority", "baz")])
        # 之后的索引 62 应当指向刚插入的动态表条目。
        self.assertEqual(decoder.decode(b"\xbe"), [(":authority", "baz")])


class MalformedInputTest(unittest.TestCase):
    """截断与非法数据。"""

    def test_truncated_integer(self) -> None:
        # 0x7f 的 7 位前缀全是 1，说明后面还有整数字节，但块已经结束了。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\x7f")

    def test_truncated_string(self) -> None:
        # 名字是字面量 "x"，值声明 16 字节但只剩 1 字节。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\x40\x01x\x10a")

    def test_truncated_literal_name(self) -> None:
        # 字面量名字声明 4 字节，实际没有数据。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\x40\x04")

    def test_huffman_with_eos_symbol_is_error(self) -> None:
        # 4 个 0xff 拼出 EOS 符号（30 个 1），RFC 7541 §5.2 要求报错。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\x40\x01x\x84\xff\xff\xff\xff")

    def test_huffman_padding_longer_than_seven_bits_is_error(self) -> None:
        # 单个 0xff 是 8 个 1，超出 7 位 padding 上限。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\x40\x01x\x81\xff")

    def test_huffman_padding_not_eos_prefix_is_error(self) -> None:
        # 0x18 = 00011 000：'a' 后面跟了 000，不是 EOS 的高位前缀。
        with self.assertRaises(HpackError):
            HpackDecoder().decode(b"\x40\x01x\x81\x18")

    def test_huffman_padding_of_ones_is_accepted(self) -> None:
        # 0x1f = 00011 111：'a' 后面跟 3 位 padding，全是 1，合法。
        self.assertEqual(
            HpackDecoder().decode(b"\x40\x01x\x81\x1f"),
            [("x", "a")],
        )

    def test_empty_block_decodes_to_empty_list(self) -> None:
        self.assertEqual(HpackDecoder().decode(b""), [])

    def test_negative_max_table_size_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            HpackDecoder(max_table_size=-1)


class DynamicTableTest(unittest.TestCase):
    """动态表相关的行为。"""

    def test_dynamic_table_size_update_takes_effect(self) -> None:
        decoder = HpackDecoder()
        decoder.decode(unhex("4103 62617a"))  # 插入 :authority: baz
        self.assertEqual(decoder.dynamic_table_size, 32 + len(":authority") + len("baz"))
        # 0x20 是 Dynamic Table Size Update，把上限改成 0，动态表被清空。
        decoder.decode(b"\x20")
        self.assertEqual(decoder.dynamic_table_size, 0)
        self.assertEqual(decoder.dynamic_table_entries, [])
        # 动态表已经空了，索引 62 必然越界。
        with self.assertRaises(HpackError):
            decoder.decode(b"\xbe")

    def test_zero_max_table_size_keeps_table_empty(self) -> None:
        decoder = HpackDecoder(max_table_size=0)
        decoder.decode(unhex("4103 62617a"))
        self.assertEqual(decoder.dynamic_table_entries, [])
        with self.assertRaises(HpackError):
            decoder.decode(b"\xbe")

    def test_size_update_above_protocol_maximum_is_error(self) -> None:
        # 上限是 256，却发来 512 的更新（0x3f 前缀全 1，续字节 0xe1 0x03），超出协议上限。
        with self.assertRaises(HpackError):
            HpackDecoder(max_table_size=256).decode(b"\x3f\xe1\x03")

    def test_literal_without_indexing_is_not_stored(self) -> None:
        decoder = HpackDecoder()
        # 0x00 是 Literal without Indexing。
        decoder.decode(b"\x00\x01x\x03abc")
        self.assertEqual(decoder.dynamic_table_entries, [])

    def test_never_indexed_is_not_stored(self) -> None:
        decoder = HpackDecoder()
        # 0x10 是 Literal Never Indexed。
        decoder.decode(b"\x10\x01x\x03abc")
        self.assertEqual(decoder.dynamic_table_entries, [])

    def test_eviction_on_table_overflow(self) -> None:
        # 上限 60，每条 "x": "abc" 占 32 + 1 + 3 = 36 字节，
        # 两条放不下，插入第二条时最老的一条被淘汰（RFC 7541 §4.4）。
        decoder = HpackDecoder(max_table_size=60)
        decoder.decode(b"\x40\x01x\x03abc")
        decoder.decode(b"\x40\x01y\x03def")
        self.assertEqual(
            decoder.dynamic_table_entries,
            [("y", "def")],
        )
        self.assertEqual(decoder.dynamic_table_size, 36)

    def test_entry_larger_than_table_is_dropped(self) -> None:
        # RFC 7541 §4.4：条目比上限还大时整张表清空，且不算错误。
        decoder = HpackDecoder(max_table_size=40)
        decoder.decode(b"\x40\x01x\x03abc")
        # "y": "abcdefgh" 占 32 + 1 + 8 = 41 字节，超过上限 40。
        decoder.decode(b"\x40\x01y\x08abcdefgh")
        self.assertEqual(decoder.dynamic_table_entries, [])


class StaticTableTest(unittest.TestCase):
    """静态表的抽查。"""

    def test_static_table_entries(self) -> None:
        decoder = HpackDecoder()
        cases = [
            (b"\x81", [(":authority", "")]),
            (b"\x82", [(":method", "GET")]),
            (b"\x83", [(":method", "POST")]),
            (b"\x84", [(":path", "/")]),
            (b"\x85", [(":path", "/index.html")]),
            (b"\x86", [(":scheme", "http")]),
            (b"\x87", [(":scheme", "https")]),
            (b"\x88", [(":status", "200")]),
            (b"\xb7", [("set-cookie", "")]),
            (b"\xba", [("user-agent", "")]),
            (b"\xbd", [("www-authenticate", "")]),
            (b"\xbe", None),  # 62 在静态表之外，需要动态表
        ]
        for block, expected in cases:
            if expected is None:
                with self.assertRaises(HpackError):
                    decoder.decode(block)
                continue
            with self.subTest(block=block.hex()):
                self.assertEqual(decoder.decode(block), expected)

    def test_user_agent_index_58(self) -> None:
        # 索引 58 是静态表里的 user-agent，用一个带索引的字面量引用它。
        decoder = HpackDecoder()
        headers = decoder.decode(b"\x7a\x02hi")  # 0x7a = Literal without Indexing, index 58
        self.assertEqual(headers, [("user-agent", "hi")])


if __name__ == "__main__":
    unittest.main()
