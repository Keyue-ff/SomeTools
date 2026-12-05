"""TCP 流重组：从零散的包还原出完整的 HTTP 消息。

为什么需要
----------
逐包解析有两个硬伤：

- 请求头跨包时（长 URL、大 Cookie）只看到第一个包，后面全丢；
- 一条连接上连续发多个请求时（keep-alive 复用），每个包都像一个独立请求，
  路径与状态码都拿不全 —— 这直接削弱了"罕见路径"和"凭据爆破"的判定。

重组按 (源地址, 源端口, 目标地址, 目标端口) 分方向维护字节流，按 TCP
序号拼接，处理乱序与重传，再交给 HTTP/1.1 分帧器提取完整消息。

锚定门控（关键设计）
--------------------
抓包起点可能是流中间，也可能是乱序到达的第一段。**在没有确认"流的真正
起点"之前，一个字节都不交给分帧器** —— 否则会把中段垃圾当成响应行吃掉，
之后真正的请求头再也拼不回来。

判定规则（``_start_verdict``）：

- 缓冲区以 ``HTTP/`` 开头 → 一定是响应行；
- 以全大写的方法令牌（``GET`` / ``POST`` / ``PRI`` …）加空格开头 → 请求行；
- 都不像 → 这段数据不是流的起点。

确认不了时先攒着；攒到 ``RESYNC_LIMIT`` 仍不像，就丢掉最前面一段重新找
（相当于重新同步），不会无限占内存。

能力边界（重要）
----------------
- **明文 HTTP/1.1**：完整还原请求行、全部响应头、请求体（Content-Length
  与 chunked 都支持）。
- **明文 HTTP/2（h2c）**：解析帧结构并用 HPACK 解出伪头，能拿到
  ``:method`` / ``:path`` / ``:authority``。
- **HTTPS 上的 HTTP/2**：头部在 TLS 里，**看不到**。此时只能从 ClientHello
  的 ALPN 扩展判断"这条连接协商了 h2"，拿不到具体路径 —— 这是加密的必然
  结果，不是本模块的缺陷。
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

#: HTTP/2 连接前言（明文 h2c）
HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

#: 单条流的最大缓冲
MAX_STREAM_BUFFER = 1 << 20  # 1 MB
#: 单条消息的最大头部
MAX_HEADER_BYTES = 64 * 1024
#: 单条消息的最大正文
MAX_BODY_BYTES = 8 << 20  # 8 MB
#: 同时跟踪的连接数上限
MAX_CONNECTIONS = 2048
#: 空闲连接回收时间（秒）
IDLE_TIMEOUT = 300.0
#: 确认不是 HTTP 起点后，攒够这么多字节才丢弃前缀并重新同步
RESYNC_LIMIT = 16 * 1024


@dataclass
class HttpMessage:
    """一条还原出来的 HTTP 消息。"""

    kind: str = ""                  # "request" / "response"
    method: str = ""
    uri: str = ""
    version: str = ""
    status: int = 0
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    protocol: str = "http/1.1"      # http/1.1 / h2
    source: str = "tcp"             # tcp / h2c
    truncated: bool = False

    def header(self, name: str) -> str:
        """取第一个同名头部的值。"""
        key = name.strip().lower()
        for header, value in self.headers:
            if header.lower() == key:
                return value
        return ""

    @property
    def path(self) -> str:
        """去掉 query 的路径（与访客画像的统计口径一致）。"""
        text = self.uri or ""
        for sep in ("?", "#"):
            if sep in text:
                text = text.split(sep, 1)[0]
        return text[:512]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "method": self.method,
            "uri": self.uri[:512],
            "path": self.path,
            "version": self.version,
            "status": self.status,
            "headers": [{"name": name, "value": value} for name, value in self.headers[:64]],
            "body_length": len(self.body),
            "body_preview": self.body[:512].decode("utf-8", "replace"),
            "protocol": self.protocol,
            "source": self.source,
            "truncated": self.truncated,
            "host": self.header("host") or self.header(":authority"),
            "user_agent": self.header("user-agent"),
        }


def _parse_headers(block: bytes) -> tuple[str, list[tuple[str, str]]]:
    """拆出首行与头列表。"""
    text = block.decode("latin-1", "replace")
    lines = text.split("\r\n")
    start_line = lines[0] if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        name, sep, value = line.partition(":")
        if not sep:
            continue
        headers.append((name.strip(), value.strip()))
    return start_line, headers


def _start_verdict(prefix: bytes) -> bool | None:
    """判断一段前缀像不像 HTTP 消息的开头。

    - ``True``  确认是消息起点
    - ``False`` 确认不是
    - ``None``  还看不准（字节不够），需要更多数据
    """
    if len(prefix) < 5:
        return None
    if prefix[:5] == b"HTTP/":
        return True
    space = prefix.find(b" ")
    if space < 0:
        # 一行还没写完，最多看 16 字节
        return None if len(prefix) < 16 else False
    token = prefix[:space]
    if not token or len(token) > 12:
        return False
    for byte in token:
        # 方法令牌只允许大写字母、数字与连字符
        if not (65 <= byte <= 90 or 48 <= byte <= 57 or byte == 45):
            return False
    return True


class _HttpFramer:
    """按方向增量提取 HTTP/1.1 消息。

    状态机：headers → body-length / chunk-size → chunk-data → chunk-crlf
    → trailer → done（产出消息并回到 headers）。
    """

    def __init__(self) -> None:
        self._buf = bytearray()
        self._state = "headers"
        self._closed = False
        self._reset_message()

    def _reset_message(self) -> None:
        self._start_line = ""
        self._headers: list[tuple[str, str]] = []
        self._body_needed = 0
        self._body = bytearray()
        self._chunk_left = 0
        self._trailer: list[tuple[str, str]] = []
        self._kind = ""
        self._method = ""
        self._uri = ""
        self._version = ""
        self._status = 0
        self._truncated = False

    def close(self) -> None:
        self._closed = True
        self._buf.clear()

    def flush(self) -> list[HttpMessage]:
        """连接关闭时吐出最后一条（可能不完整的）消息。"""
        messages: list[HttpMessage] = []
        if self._closed:
            return messages
        if self._state == "close-delimited":
            # 没有长度也没有 chunked：正文一直读到连接关闭
            self._body += self._buf
            self._buf.clear()
            self._state = "done"
            messages.append(self._build())
        elif self._state in (
            "body-length", "chunk-size", "chunk-data", "chunk-crlf", "trailer"
        ):
            self._truncated = True
            self._state = "done"
            messages.append(self._build())
        elif self._state == "headers":
            index = self._buf.find(b"\r\n\r\n")
            if index >= 0:
                block = bytes(self._buf[: index + 4])
                del self._buf[: index + 4]
                if self._apply_headers(block):
                    self._truncated = True
                    self._state = "done"
                    messages.append(self._build())
        self._closed = True
        self._buf.clear()
        return messages

    def feed(self, data: bytes) -> list[HttpMessage]:
        if self._closed:
            return []
        self._buf += data
        if len(self._buf) > MAX_STREAM_BUFFER:
            # 缓冲失控（对端发来大量二进制或根本不是 HTTP），放弃这条流
            self._reset_message()
            self._state = "headers"
            self._buf.clear()
            return []
        messages: list[HttpMessage] = []
        while True:
            message = self._step()
            if message is None:
                break
            messages.append(message)
        return messages

    # -- 状态机 -------------------------------------------------------------
    def _step(self) -> HttpMessage | None:
        """尽量把状态往前推；只有"需要更多数据"时才返回 None。"""
        for _ in range(64):  # 防御性上限，异常数据也不死循环
            state = self._state
            size = len(self._buf)
            message = self._advance(state)
            if message is not None:
                return message
            # 状态没变、缓冲也没变短 → 真的需要更多数据
            if self._state == state and len(self._buf) == size:
                return None
        return None

    def _advance(self, state: str) -> HttpMessage | None:
        if state == "headers":
            return self._step_headers()
        if state == "body-length":
            return self._step_body_length()
        if state == "chunk-size":
            return self._step_chunk_size()
        if state == "chunk-data":
            return self._step_chunk_data()
        if state == "chunk-crlf":
            return self._step_chunk_crlf()
        if state == "trailer":
            return self._step_trailer()
        if state == "done":
            return self._build()
        return None

    def _step_headers(self) -> HttpMessage | None:
        index = self._buf.find(b"\r\n\r\n")
        if index < 0:
            if len(self._buf) > MAX_HEADER_BYTES:
                self._reset_message()
                self._state = "headers"
                self._buf.clear()
            return None
        block = bytes(self._buf[: index + 4])
        del self._buf[: index + 4]
        self._apply_headers(block)
        return None

    def _apply_headers(self, block: bytes) -> bool:
        """解析一段完整的头（含结尾空行）。"""
        head = block[:-4] if block.endswith(b"\r\n\r\n") else block
        self._start_line, self._headers = _parse_headers(head)
        if not self._start_line:
            self._reset_message()
            self._state = "headers"
            return False

        parts = self._start_line.split(" ")
        transfer_encoding = ""
        content_length = -1
        for name, value in self._headers:
            key = name.lower()
            if key == "transfer-encoding":
                transfer_encoding = value.lower()
            elif key == "content-length":
                try:
                    content_length = int(value.split(",")[0].strip())
                except (TypeError, ValueError):
                    content_length = -1

        first = parts[0] if parts else ""
        # 响应行优先判定：``HTTP/1.1 200 OK`` 的首段也满足 isupper()，
        # 先判请求会把它误当成 "HTTP/1.1" 方法。
        if first[:5].upper() == "HTTP/":
            self._kind = "response"
            self._method = ""
            self._uri = ""
            self._version = first
            try:
                self._status = int(parts[1])
            except (IndexError, ValueError):
                self._status = 0
        elif len(parts) >= 2 and first.isalpha() and first.isupper() and len(first) <= 8:
            self._kind = "request"
            self._method = first
            self._uri = parts[1]
            self._version = parts[2] if len(parts) > 2 else "HTTP/1.1"
            self._status = 0
        else:
            self._reset_message()
            self._state = "headers"
            return False

        if "chunked" in transfer_encoding:
            self._state = "chunk-size"
            self._chunk_left = 0
        elif content_length >= 0:
            self._body_needed = content_length
            self._state = "body-length" if content_length else "done"
        elif self._kind == "request":
            self._body_needed = 0
            self._state = "done"
        else:
            # 响应既没有长度也没有 chunked：按"读到连接关闭为止"处理。
            self._state = "close-delimited"
        return True

    def _step_body_length(self) -> HttpMessage | None:
        need = self._body_needed - len(self._body)
        if need > 0:
            take = min(need, len(self._buf))
            if take == 0:
                return None
            self._body += self._buf[:take]
            del self._buf[:take]
            if len(self._body) < self._body_needed:
                return None
        self._state = "done"
        return None

    def _step_chunk_size(self) -> HttpMessage | None:
        index = self._buf.find(b"\r\n")
        if index < 0:
            if len(self._buf) > 1024:
                self._reset_message()
                self._state = "headers"
            return None
        line = bytes(self._buf[:index]).decode("latin-1", "replace").strip()
        del self._buf[: index + 2]
        size_text = line.split(";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            self._reset_message()
            self._state = "headers"
            return None
        if size == 0:
            self._state = "trailer"
            return None
        self._chunk_left = size
        self._state = "chunk-data"
        return None

    def _step_chunk_data(self) -> HttpMessage | None:
        take = min(self._chunk_left, len(self._buf))
        if take == 0:
            return None
        self._body += self._buf[:take]
        del self._buf[:take]
        self._chunk_left -= take
        if self._chunk_left > 0:
            return None
        self._state = "chunk-crlf"
        return None

    def _step_chunk_crlf(self) -> HttpMessage | None:
        if len(self._buf) < 2:
            return None
        del self._buf[:2]
        self._state = "chunk-size"
        return None

    def _step_trailer(self) -> HttpMessage | None:
        index = self._buf.find(b"\r\n")
        if index < 0:
            if len(self._buf) > MAX_HEADER_BYTES:
                self._reset_message()
                self._state = "headers"
            return None
        line = bytes(self._buf[:index]).decode("latin-1", "replace")
        del self._buf[: index + 2]
        if line.strip():
            name, sep, value = line.partition(":")
            if sep:
                self._trailer.append((name.strip(), value.strip()))
            # 还有 trailer 行没读完 —— 状态保持不变，靠缓冲变短判断"有进展"
            return None
        self._state = "done"
        return None

    def _build(self) -> HttpMessage:
        headers = list(self._headers) + list(self._trailer)
        message = HttpMessage(
            kind=self._kind,
            method=self._method,
            uri=self._uri,
            version=self._version,
            status=self._status,
            headers=headers,
            body=bytes(self._body[:MAX_BODY_BYTES]),
            protocol="http/1.1",
            source="tcp",
            truncated=self._truncated or len(self._body) > MAX_BODY_BYTES,
        )
        self._reset_message()
        self._state = "headers"
        return message


class _Http2Connection:
    """明文 HTTP/2（h2c）连接状态。

    请求方向与响应方向的 HPACK 动态表互相独立（RFC 7541 §2.2），
    所以各用一个解码器。
    """

    FRAME_DATA = 0x0
    FRAME_HEADERS = 0x1
    FRAME_PRIORITY = 0x2
    FRAME_RST_STREAM = 0x3
    FRAME_SETTINGS = 0x4
    FRAME_PUSH_PROMISE = 0x5
    FRAME_PING = 0x6
    FRAME_GOAWAY = 0x7
    FRAME_WINDOW_UPDATE = 0x8
    FRAME_CONTINUATION = 0x9

    FLAG_END_STREAM = 0x1
    FLAG_PADDED = 0x4
    FLAG_PRIORITY = 0x8
    FLAG_END_HEADERS = 0x20

    def __init__(self) -> None:
        self.buffer = bytearray()
        self.preface_seen = False
        self.client_decoder: Any = None
        self.server_decoder: Any = None
        self.settings: dict[str, Any] = {}
        self._header_block = bytearray()
        self._header_stream = 0

    def _decoder(self, client_side: bool) -> Any:
        try:
            from .hpack import HpackDecoder
        except Exception:
            return None
        if client_side:
            if self.client_decoder is None:
                self.client_decoder = HpackDecoder()
            return self.client_decoder
        if self.server_decoder is None:
            self.server_decoder = HpackDecoder()
        return self.server_decoder

    def feed(self, data: bytes) -> list[HttpMessage]:
        messages: list[HttpMessage] = []
        self.buffer += data
        if not self.preface_seen:
            if len(self.buffer) < len(HTTP2_PREFACE):
                return messages
            if not self.buffer.startswith(HTTP2_PREFACE):
                self.buffer.clear()
                return messages
            del self.buffer[: len(HTTP2_PREFACE)]
            self.preface_seen = True

        while True:
            if len(self.buffer) < 9:
                break
            length = int.from_bytes(self.buffer[0:3], "big")
            frame_type = self.buffer[3]
            flags = self.buffer[4]
            stream_id = int.from_bytes(self.buffer[5:9], "big") & 0x7FFFFFFF
            if len(self.buffer) < 9 + length:
                break
            payload = bytes(self.buffer[9: 9 + length])
            del self.buffer[: 9 + length]

            message = self._handle_frame(frame_type, flags, stream_id, payload)
            if message is not None:
                messages.append(message)
        return messages

    def _handle_frame(
        self, frame_type: int, flags: int, stream_id: int, payload: bytes
    ) -> HttpMessage | None:
        if frame_type == self.FRAME_SETTINGS and not (flags & 0x1):
            self._parse_settings(payload)
            return None
        if frame_type == self.FRAME_HEADERS:
            fragment = self._strip_padding(payload, flags, has_priority=True)
            self._header_block = bytearray(fragment)
            self._header_stream = stream_id
            if flags & self.FLAG_END_HEADERS:
                return self._finish_headers()
            return None
        if frame_type == self.FRAME_CONTINUATION:
            self._header_block += payload
            if flags & self.FLAG_END_HEADERS:
                return self._finish_headers()
            return None
        return None

    def _strip_padding(self, payload: bytes, flags: int, has_priority: bool) -> bytes:
        offset = 0
        pad_length = 0
        if flags & self.FLAG_PADDED:
            if not payload:
                return b""
            pad_length = payload[0]
            offset = 1
        if has_priority and (flags & self.FLAG_PRIORITY):
            offset += 5
        end = len(payload) - pad_length if pad_length else len(payload)
        return payload[offset: max(offset, end)]

    def _parse_settings(self, payload: bytes) -> None:
        names = {
            1: "HEADER_TABLE_SIZE",
            2: "ENABLE_PUSH",
            3: "MAX_CONCURRENT_STREAMS",
            4: "INITIAL_WINDOW_SIZE",
            5: "MAX_FRAME_SIZE",
            6: "MAX_HEADER_LIST_SIZE",
        }
        for offset in range(0, len(payload) - 5, 6):
            ident = int.from_bytes(payload[offset:offset + 2], "big")
            value = int.from_bytes(payload[offset + 2:offset + 6], "big")
            self.settings[names.get(ident, str(ident))] = value

    def _finish_headers(self) -> HttpMessage | None:
        block = bytes(self._header_block)
        self._header_block = bytearray()
        if not block:
            return None
        client_side = bool(self._header_stream % 2)
        decoder = self._decoder(client_side)
        if decoder is None:
            return None
        try:
            pairs = decoder.decode(block)
        except Exception:
            return None
        headers = [(str(name), str(value)) for name, value in pairs]
        lookup = {name.lower(): value for name, value in headers}
        if client_side:
            return HttpMessage(
                kind="request",
                method=lookup.get(":method", ""),
                uri=lookup.get(":path", ""),
                version="HTTP/2",
                headers=headers,
                protocol="h2",
                source="h2c",
            )
        try:
            status = int(lookup.get(":status", "0"))
        except (TypeError, ValueError):
            status = 0
        return HttpMessage(
            kind="response",
            version="HTTP/2",
            status=status,
            headers=headers,
            protocol="h2",
            source="h2c",
        )


class _Direction:
    """单个方向的 TCP 字节流状态。"""

    __slots__ = (
        "pending", "next_seq", "framer", "http2", "preface_buf",
        "bytes_seen", "closed", "consumed", "pending_bytes", "http_dead",
    )

    def __init__(self) -> None:
        #: 未提交的片段：绝对序号 → 字节
        self.pending: dict[int, bytes] = {}
        #: 下一个要提交的绝对序号（锚定后才确定）
        self.next_seq: int | None = None
        self.framer = _HttpFramer()
        self.http2: _Http2Connection | None = None
        self.preface_buf: bytearray | None = None
        self.bytes_seen = 0
        self.closed = False
        self.consumed = 0
        self.pending_bytes = 0
        self.http_dead = False


class _Connection:
    """一条 TCP 连接（双向）。"""

    __slots__ = ("key", "directions", "last_seen", "created")

    def __init__(self, key: tuple[str, ...]) -> None:
        self.key = key
        self.directions: dict[tuple[str, str, str, str], _Direction] = {}
        self.last_seen = time.time()
        self.created = time.time()


class StreamReassembler:
    """把零散的 TCP 包还原成完整的 HTTP 消息。

    ``on_message`` 的签名是 ``(connection_key, message, direction_key)``：

    - ``connection_key``：连接标识，形如 ``("1.2.3.4:80", "5.6.7.8:1234")``，
      按字典序排好，两端顺序固定。
    - ``message``：还原出来的 ``HttpMessage``。
    - ``direction_key``：``(src_ip, src_port, dst_ip, dst_port)``，即这条消息
      所在方向的源/目的。请求消息的源就是客户端。
    """

    def __init__(
        self,
        on_message: Callable[[tuple[str, ...], HttpMessage, tuple[str, ...]], None] | None = None,
        max_connections: int = MAX_CONNECTIONS,
        idle_timeout: float = IDLE_TIMEOUT,
    ) -> None:
        self._lock = threading.RLock()
        self._on_message = on_message
        self._max_connections = max(16, int(max_connections))
        self._idle_timeout = float(idle_timeout)
        self._connections: dict[tuple[str, ...], _Connection] = {}
        self.messages = 0
        self.retransmits = 0
        self.out_of_order = 0
        self.h2_connections = 0
        self.dropped = 0
        self.resyncs = 0

    # -- 对外 ---------------------------------------------------------------
    def feed(self, payload: bytes, res: Any) -> None:
        """分析器回调：收到一个 TCP 载荷。

        ``res`` 是解析结果，提供地址、端口、序号与标志位。
        """
        try:
            self._feed(payload, res)
        except Exception:
            self.dropped += 1

    def _feed(self, payload: bytes, res: Any) -> None:
        details = res.details or {}
        src_ip = str(res.src_ip or "")
        dst_ip = str(res.dst_ip or "")
        sport = int(res.sport or 0)
        dport = int(res.dport or 0)
        if not src_ip or not dst_ip:
            return
        seq = int(details.get("tcp_seq") or 0)
        flags = str(details.get("tcp_flags") or "")
        has_syn = "SYN" in flags
        has_fin = "FIN" in flags
        has_rst = "RST" in flags
        payload_seq = seq + (1 if has_syn else 0)

        direction_key = (src_ip, str(sport), dst_ip, str(dport))
        connection_key = tuple(sorted((
            f"{src_ip}:{sport}", f"{dst_ip}:{dport}",
        )))

        with self._lock:
            connection = self._connections.get(connection_key)
            if connection is None:
                connection = _Connection(connection_key)
                self._connections[connection_key] = connection
                self._evict_locked()
            connection.last_seen = time.time()
            direction = connection.directions.get(direction_key)
            if direction is None:
                direction = _Direction()
                connection.directions[direction_key] = direction

            messages = self._append(direction, payload, payload_seq)
            if has_fin or has_rst:
                direction.closed = True
                messages.extend(direction.framer.flush())
                direction.framer.close()

        for message in messages:
            self.messages += 1
            if self._on_message is not None:
                try:
                    self._on_message(connection_key, message, direction_key)
                except Exception:
                    pass

    # -- 重组 ---------------------------------------------------------------
    def _append(
        self, direction: _Direction, payload: bytes, payload_seq: int
    ) -> list[HttpMessage]:
        """存下一段载荷并尽量往前推进，返回本次切出的消息。"""
        if direction.closed or direction.http_dead or not payload:
            return []

        self._store(direction, payload_seq, payload)

        messages: list[HttpMessage] = []
        while True:
            if direction.next_seq is None:
                if not self._anchor(direction):
                    break
            segment = direction.pending.pop(direction.next_seq, None)
            if segment is None:
                break
            direction.pending_bytes -= len(segment)
            direction.next_seq += len(segment)
            direction.consumed += len(segment)
            messages.extend(self._consume(direction, segment))
        return messages

    def _store(self, direction: _Direction, seq: int, data: bytes) -> None:
        """把一段载荷放进待提交区，裁掉与已有数据重叠的部分。"""
        pending = direction.pending

        # 1) 与已提交区域重叠 → 裁掉重复的前缀
        if direction.next_seq is not None and seq < direction.next_seq:
            overlap = direction.next_seq - seq
            if overlap >= len(data):
                self.retransmits += 1
                return
            data = data[overlap:]
            seq = direction.next_seq

        # 2) 同起点的片段：保留更完整的那份
        existing = pending.get(seq)
        if existing is not None:
            if len(existing) >= len(data):
                self.retransmits += 1
                return
            self.retransmits += 1
            direction.pending_bytes -= len(existing)
            del pending[seq]

        # 3) 新段被后继段截断（后继段才是这条流真正的下一段）
        for key in sorted(pending):
            if seq < key < seq + len(data):
                data = data[: key - seq]
                break

        # 4) 删除或裁剪被新段覆盖的后继段
        end = seq + len(data)
        for key in [k for k in pending if seq < k < end]:
            old = pending[key]
            if key + len(old) <= end:
                del pending[key]
                direction.pending_bytes -= len(old)
                self.retransmits += 1
            else:
                tail = old[end - key:]
                pending[end] = tail
                direction.pending_bytes += len(tail) - len(old)
                del pending[key]
                self.retransmits += 1

        if not data:
            return
        pending[seq] = data
        direction.pending_bytes += len(data)

    def _anchor(self, direction: _Direction) -> bool:
        """确定这条方向的流起点。确认后返回 True。

        没确认时不会提交任何字节 —— 这是乱序场景的关键。
        """
        while direction.pending:
            low = min(direction.pending)
            run = self._run_at(direction, low)
            verdict = _start_verdict(run)
            if verdict is True:
                direction.next_seq = low
                return True
            if verdict is False and direction.pending_bytes > RESYNC_LIMIT:
                # 攒了足够多字节仍不像 HTTP 起点 → 丢掉最前面一段，重新同步
                old = direction.pending.pop(low)
                direction.pending_bytes -= len(old)
                self.resyncs += 1
                continue
            return False
        return False

    def _run_at(self, direction: _Direction, seq: int) -> bytes:
        """取从 ``seq`` 开始的连续字节（最多 32 字节用于判定）。"""
        run = bytearray()
        while len(run) < 32:
            segment = direction.pending.get(seq)
            if segment is None:
                break
            run += segment[: 32 - len(run)]
            seq += len(segment)
        return bytes(run)

    def _consume(self, direction: _Direction, data: bytes) -> list[HttpMessage]:
        """把连续数据喂给 HTTP/1.1 或 h2c 分帧器。"""
        if not data:
            return []
        direction.bytes_seen += len(data)

        if direction.http2 is not None:
            return direction.http2.feed(data)

        # 首次见到数据：判断这是不是明文 h2c 的连接前言
        if direction.preface_buf is not None:
            direction.preface_buf += data
            peek = bytes(direction.preface_buf)
            if HTTP2_PREFACE.startswith(peek):
                if len(peek) < len(HTTP2_PREFACE):
                    return []  # 前言还没收全，等下一段
                direction.http2 = _Http2Connection()
                direction.preface_buf = None
                direction.framer.close()
                self.h2_connections += 1
                return direction.http2.feed(peek)
            direction.preface_buf = None
            return direction.framer.feed(peek)

        head = data[: len(HTTP2_PREFACE)]
        if len(head) < len(HTTP2_PREFACE) and HTTP2_PREFACE.startswith(head):
            direction.preface_buf = bytearray(data)
            return []
        if HTTP2_PREFACE.startswith(head) and b"HTTP/2.0" in head:
            direction.http2 = _Http2Connection()
            direction.framer.close()
            self.h2_connections += 1
            return direction.http2.feed(data)

        return direction.framer.feed(data)

    def _evict_locked(self) -> None:
        if len(self._connections) <= self._max_connections:
            return
        cutoff = time.time() - self._idle_timeout
        stale = [key for key, value in self._connections.items() if value.last_seen < cutoff]
        for key in stale:
            self._connections.pop(key, None)
        while len(self._connections) > self._max_connections:
            oldest = min(self._connections, key=lambda key: self._connections[key].last_seen)
            self._connections.pop(oldest, None)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "connections": len(self._connections),
                "messages": self.messages,
                "retransmits": self.retransmits,
                "out_of_order": self.out_of_order,
                "h2_connections": self.h2_connections,
                "dropped": self.dropped,
                "resyncs": self.resyncs,
                "max_connections": self._max_connections,
            }

    def clear(self) -> None:
        with self._lock:
            self._connections.clear()
            self.messages = 0
            self.retransmits = 0
            self.out_of_order = 0
            self.h2_connections = 0
            self.dropped = 0
            self.resyncs = 0
