"""HPACK（RFC 7541）头部压缩解码器。

HTTP/2 的头部字段是压缩传输的，想看到 :path、:authority、user-agent 这些字段，
必须能解开 HPACK。本模块只依赖 Python 标准库，不引入任何第三方包。

用法::

    decoder = HpackDecoder()
    headers = decoder.decode(header_block)

注意：请求方向与响应方向的动态表互相独立（RFC 7541 §2.2），上层需要为每个
方向各建一个解码器实例；本模块只负责“给定一个 block 解出 header list”，
动态表状态保存在实例里。

表数据来源：静态表见 RFC 7541 Appendix A，Huffman 码表见 RFC 7541 Appendix B，
原文 https://www.rfc-editor.org/rfc/rfc7541.txt 。
"""

from __future__ import annotations

# --------------------------------------------------------------------------------------
# 常量：静态表与 Huffman 码表
# --------------------------------------------------------------------------------------

# RFC 7541 Appendix A：静态表共 61 条，索引从 1 开始。
_STATIC_TABLE: tuple[tuple[str, str], ...] = (
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
)

# RFC 7541 Appendix B：Huffman 码表，共 257 个符号。
# 下标即符号号（0 - 255 为各字节，256 为 EOS），每项是 (码值, 码长)。
_HUFFMAN_CODES: tuple[tuple[int, int], ...] = (
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),  # 0-3
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),  # 4-7
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),  # 8-11
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),  # 12-15
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),  # 16-19
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),  # 20-23
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),  # 24-27
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),  # 28-31
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),  # 32-35
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),  # 36-39
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),  # 40-43
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),  # 44-47
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),  # 48-51
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),  # 52-55
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),  # 56-59
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),  # 60-63
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),  # 64-67
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),  # 68-71
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),  # 72-75
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),  # 76-79
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),  # 80-83
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),  # 84-87
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),  # 88-91
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),  # 92-95
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),  # 96-99
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),  # 100-103
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),  # 104-107
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),  # 108-111
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),  # 112-115
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),  # 116-119
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),  # 120-123
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),  # 124-127
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),  # 128-131
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),  # 132-135
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),  # 136-139
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),  # 140-143
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),  # 144-147
    (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),  # 148-151
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),  # 152-155
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),  # 156-159
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),  # 160-163
    (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),  # 164-167
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),  # 168-171
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),  # 172-175
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),  # 176-179
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),  # 180-183
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),  # 184-187
    (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),  # 188-191
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),  # 192-195
    (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),  # 196-199
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),  # 200-203
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),  # 204-207
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),  # 208-211
    (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),  # 212-215
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),  # 216-219
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),  # 220-223
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),  # 224-227
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),  # 228-231
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),  # 232-235
    (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),  # 236-239
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),  # 240-243
    (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),  # 244-247
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),  # 248-251
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),  # 252-255
    (0x3fffffff, 30),  # 256 (EOS)
)

# EOS（end-of-string）符号的编号，RFC 7541 §5.2 规定它不允许出现在字符串里。
_EOS_SYMBOL = 256

# Huffman 码表里最长的码长（EOS 为 30 位）。
_MAX_HUFFMAN_BITS = 30

# 由码表反查用的索引：(码长, 码值) -> 符号号。
_HUFFMAN_TABLE: dict[tuple[int, int], int] = {
    (length, code): symbol for symbol, (code, length) in enumerate(_HUFFMAN_CODES)
}

# 动态表每条记录的额外开销（RFC 7541 §4.1）。
_ENTRY_OVERHEAD = 32


class HpackError(Exception):
    """解码错误。"""


# --------------------------------------------------------------------------------------
# 底层解析：整数表示与字符串表示
# --------------------------------------------------------------------------------------


def _read_int(data: bytes, pos: int, prefix_bits: int, first: int) -> tuple[int, int]:
    """读取整数表示（RFC 7541 §5.1）。

    整数由 N 位前缀加若干后续字节组成：前缀全 1 时，表示还要继续读变长整数。

    Args:
        data: 整个 header block。
        pos: 第一个字节在 data 中的位置。
        prefix_bits: 前缀位数 N（索引 7 位、带索引的字面量 6 位、
            字符串长度 7 位、动态表大小更新 5 位）。
        first: 已经取出的第一个字节。

    Returns:
        (整数值, 读完之后的字节位置)。

    Raises:
        HpackError: 整数表示被截断，或者数值大到无法安全处理。
    """
    mask = (1 << prefix_bits) - 1
    value = first & mask
    pos += 1
    if value < mask:
        return value, pos

    shift = 0
    while True:
        if pos >= len(data):
            raise HpackError("整数表示被截断：缺少后续字节")
        byte = data[pos]
        pos += 1
        if shift >= 63:
            raise HpackError("整数表示过长：超出可处理范围")
        value += (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def _read_string(data: bytes, pos: int) -> tuple[bytes, int]:
    """读取字符串表示（RFC 7541 §5.2）。

    格式是 1 位 Huffman 标志 H + 7 位长度 + 字符串数据；H 为 1 时数据是
    Huffman 编码的，解码失败会抛 HpackError。

    Args:
        data: 整个 header block。
        pos: 字符串表示第一个字节在 data 中的位置。

    Returns:
        (解码后的原始字节, 读完之后的字节位置)。

    Raises:
        HpackError: 字符串表示被截断，或 Huffman 数据非法。
    """
    if pos >= len(data):
        raise HpackError("字符串表示被截断：缺少长度字节")
    huffman = bool(data[pos] & 0x80)
    length, pos = _read_int(data, pos, 7, data[pos])
    if pos + length > len(data):
        raise HpackError(f"字符串数据被截断：需要 {length} 字节，只剩 {len(data) - pos} 字节")
    raw = data[pos:pos + length]
    pos += length
    if huffman:
        raw = huffman_decode(raw)
    return raw, pos


def huffman_decode(data: bytes) -> bytes:
    """解码一段 Huffman 编码的字符串（RFC 7541 §5.2 与 Appendix B）。

    Args:
        data: Huffman 编码后的原始字节。

    Returns:
        解码得到的原始字节。

    Raises:
        HpackError: 数据里出现 EOS 符号、存在无效码，或结尾的 padding 不合法。
    """
    out = bytearray()
    code = 0
    length = 0
    for byte in data:
        for shift in range(7, -1, -1):
            code = (code << 1) | ((byte >> shift) & 1)
            length += 1
            symbol = _HUFFMAN_TABLE.get((length, code))
            if symbol is None:
                # 还没凑出完整码；凑满最长码长仍然匹配不上就是非法数据。
                if length >= _MAX_HUFFMAN_BITS:
                    raise HpackError("Huffman 数据非法：存在无法识别的码")
                continue
            if symbol == _EOS_SYMBOL:
                raise HpackError("Huffman 数据非法：字符串里出现了 EOS 符号")
            out.append(symbol)
            code = 0
            length = 0

    # 结尾不足一个码的残余位是 padding：必须不超过 7 位，且是 EOS 码的最高位前缀。
    if length > 7:
        raise HpackError(f"Huffman padding 过长：{length} 位，最多允许 7 位")
    if length and code != (1 << length) - 1:
        raise HpackError("Huffman padding 非法：不是 EOS 码的最高位前缀")
    return bytes(out)


def _decode_text(raw: bytes) -> str:
    """把头部字段的原始字节转成字符串。

    优先按 UTF-8 解码；失败时退回 latin-1，保证任意字节都不会丢失、也不会抛异常。

    Args:
        raw: 头部字段的原始字节。

    Returns:
        对应的字符串。
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


# --------------------------------------------------------------------------------------
# 解码器
# --------------------------------------------------------------------------------------


class HpackDecoder:
    """HPACK 解码器。动态表状态按“每个连接一份”维护。"""

    def __init__(self, max_table_size: int = 4096) -> None:
        """初始化解码器。

        Args:
            max_table_size: 协议允许的动态表最大字节数，对应 HTTP/2 的
                SETTINGS_HEADER_TABLE_SIZE（RFC 7541 §4.2），默认 4096。
                它同时是动态表大小的初始上限；编码方可以用“动态表大小更新”
                （§6.3）把上限调小，但不允许超过这个值。

        Raises:
            ValueError: max_table_size 为负数。
        """
        if max_table_size < 0:
            raise ValueError("max_table_size 不能为负数")
        self._max_table_size = max_table_size
        # 当前生效的动态表大小上限，可以被动态表大小更新改小。
        self._limit = max_table_size
        # 动态表条目，最新的排在索引 0（RFC 7541 §2.3.2）。
        self._entries: list[tuple[bytes, bytes]] = []
        # 动态表当前占用的字节数（§4.1）。
        self._size = 0

    # -- 对外接口 ------------------------------------------------------------------

    def decode(self, block: bytes) -> list[tuple[str, str]]:
        """解码一个 header block，返回 [(名称, 值), ...] 列表。

        头部字段保持 block 里的先后顺序；同名字段可以重复出现。

        Args:
            block: 一个完整的 header block（若干个头部字段表示的拼接）。

        Returns:
            解码后的头部字段列表，每项是 (名称, 值)。

        Raises:
            HpackError: block 非法（索引越界、表示被截断、Huffman 数据非法等）。
                解码失败时动态表可能已经被部分更新。
        """
        data = bytes(block)
        pos = 0
        headers: list[tuple[str, str]] = []
        while pos < len(data):
            first = data[pos]
            if first & 0x80:
                # §6.1 Indexed Header Field：1xxxxxxx，7 位前缀索引。
                index, pos = _read_int(data, pos, 7, first)
                name, value = self._lookup(index)
                headers.append((_decode_text(name), _decode_text(value)))
            elif first & 0x40:
                # §6.2.1 Literal with Incremental Indexing：01xxxxxx，6 位前缀索引。
                index, pos = _read_int(data, pos, 6, first)
                name, value, pos = self._read_literal(data, pos, index)
                headers.append((_decode_text(name), _decode_text(value)))
                self._add_entry(name, value)
            elif first & 0x20:
                # §6.3 Dynamic Table Size Update：001xxxxx，5 位前缀。
                size, pos = _read_int(data, pos, 5, first)
                self._update_table_size(size)
            else:
                # §6.2.2 Literal without Indexing（0000xxxx）与
                # §6.2.3 Literal Never Indexed（0001xxxx），都是 4 位前缀索引。
                # 两者的区别只在于中间代理是否必须继续按字面量传输，解码结果一致。
                index, pos = _read_int(data, pos, 4, first)
                name, value, pos = self._read_literal(data, pos, index)
                headers.append((_decode_text(name), _decode_text(value)))
        return headers

    @property
    def dynamic_table_size(self) -> int:
        """动态表当前占用的字节数（不含空闲空间）。"""
        return self._size

    @property
    def dynamic_table_entries(self) -> list[tuple[str, str]]:
        """动态表当前的内容，最新的条目排在最前面。"""
        return [(_decode_text(name), _decode_text(value)) for name, value in self._entries]

    # -- 内部实现 ------------------------------------------------------------------

    def _lookup(self, index: int) -> tuple[bytes, bytes]:
        """按索引取出头部字段（RFC 7541 §2.3.3）。

        索引 1 到 61 指向静态表，更大的索引指向动态表（动态表索引比静态表偏移 61）。

        Args:
            index: 索引值。

        Returns:
            (名称字节, 值字节)。

        Raises:
            HpackError: 索引为 0，或超出静态表与动态表的范围。
        """
        if index <= 0:
            raise HpackError("头部索引必须大于 0")
        if index <= len(_STATIC_TABLE):
            name, value = _STATIC_TABLE[index - 1]
            return name.encode("ascii"), value.encode("ascii")
        offset = index - len(_STATIC_TABLE) - 1
        if offset >= len(self._entries):
            raise HpackError(f"头部索引 {index} 超出静态表与动态表的范围")
        return self._entries[offset]

    def _read_literal(self, data: bytes, pos: int, index: int) -> tuple[bytes, bytes, int]:
        """读取字面量头部字段的名称和值（RFC 7541 §6.2）。

        名字可以是表里的引用（索引不为 0），也可以是紧跟的字面量字符串（索引为 0）；
        值总是以字面量字符串给出。

        Args:
            data: 整个 header block。
            pos: 名称或值部分的起始位置。
            index: 名称索引，0 表示名称是字面量。

        Returns:
            (名称字节, 值字节, 读完之后的字节位置)。

        Raises:
            HpackError: 索引越界，或字符串表示非法。
        """
        if index == 0:
            name, pos = _read_string(data, pos)
        else:
            name, _ = self._lookup(index)
        value, pos = _read_string(data, pos)
        return name, value, pos

    def _add_entry(self, name: bytes, value: bytes) -> None:
        """把头部字段插入动态表（RFC 7541 §6.2.1 与 §4.4）。

        条目大小 = 名字字节数 + 值字节数 + 32；插入前先从表尾淘汰，
        直到能容纳新条目。比上限还大的条目会让整张表清空，且不算错误。

        Args:
            name: 名称字节。
            value: 值字节。
        """
        size = len(name) + len(value) + _ENTRY_OVERHEAD
        self._evict_until(self._limit - size)
        if size <= self._limit:
            self._entries.insert(0, (name, value))
            self._size += size

    def _evict_until(self, target: int) -> None:
        """从动态表尾部淘汰条目，直到占用字节数不超过 target（RFC 7541 §4.3、§4.4）。

        Args:
            target: 允许的最大占用字节数，负数表示清空整张表。
        """
        while self._entries and self._size > target:
            name, value = self._entries.pop()
            self._size -= len(name) + len(value) + _ENTRY_OVERHEAD

    def _update_table_size(self, size: int) -> None:
        """处理动态表大小更新（RFC 7541 §6.3 与 §4.3）。

        Args:
            size: 新的动态表大小上限。

        Raises:
            HpackError: 新的大小超过协议允许的上限。
        """
        if size > self._max_table_size:
            raise HpackError(
                f"动态表大小更新超出协议上限：{size} > {self._max_table_size}"
            )
        self._limit = size
        self._evict_until(size)
