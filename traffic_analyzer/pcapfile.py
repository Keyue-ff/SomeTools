"""经典 pcap 文件解析（仅支持 pcap，不支持 pcapng）。

只做最小必要的校验：魔数、版本、snaplen 与逐包长度；不依赖第三方库。
产出与抓包回调一致的 (raw, ts, wirelen, linktype) 四元组，便于直接复用
TrafficApp 的解析管线。
"""

from __future__ import annotations

import struct
from typing import Iterator

# 经典 pcap 魔数：微秒 / 纳秒，各有两种字节序
_MAGIC_MICRO = 0xA1B2C3D4
_MAGIC_NANO = 0xA1B23C4D
_MAGIC_PCAPNG = 0x0A0D0D0A

_HEADER_LEN = 24
_RECORD_LEN = 16
# 本应用抓包最大 snaplen 为 262144，超出视为异常文件
_MAX_SNAPLEN = 262144
# 单包长度上限，防止畸形长度导致内存分配异常
_MAX_PACKET_LEN = 262144
# 原始线上长度上限（32 位无符号的合理子集）
_MAX_WIRELEN = 16 * 1024 * 1024


class PcapError(Exception):
    """pcap 解析错误，消息可直接展示给用户。"""


def iter_pcap(data: bytes) -> Iterator[tuple[bytes, float, int, int]]:
    """解析 pcap，逐包产出 (raw, ts, wirelen, linktype)。

    所有包共享文件头中的全局 linktype，因此四元组里的 linktype 保持与之一致。
    解析在迭代过程中进行，调用方可以提前中断。
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise PcapError("PCAP 内容必须是二进制数据")
    view = memoryview(data)
    size = len(view)
    if size < 4:
        raise PcapError("文件过短，不是有效的 pcap 文件")
    if size < _HEADER_LEN:
        # 先判断 pcapng，再报告截断，避免用户拿到误导性的长度错误
        _reject_pcapng(view)
        raise PcapError(f"pcap 文件头不完整（需要 {_HEADER_LEN} 字节，实际 {size} 字节）")

    magic_le = struct.unpack_from("<I", view, 0)[0]
    magic_be = struct.unpack_from(">I", view, 0)[0]
    if magic_le == _MAGIC_PCAPNG or magic_be == _MAGIC_PCAPNG:
        raise PcapError("暂不支持 pcapng，请用 Wireshark 另存为 pcap")

    if magic_le in (_MAGIC_MICRO, _MAGIC_NANO):
        endian = "<"
        magic = magic_le
    elif magic_be in (_MAGIC_MICRO, _MAGIC_NANO):
        endian = ">"
        magic = magic_be
    else:
        raise PcapError(
            f"无法识别的 pcap 魔数 0x{magic_le:08x}，请确认文件未被损坏"
        )

    divisor = 1_000_000_000 if magic == _MAGIC_NANO else 1_000_000
    (
        version_major,
        version_minor,
        _thiszone,
        _sigfigs,
        snaplen,
        linktype,
    ) = struct.unpack_from(endian + "HHiIII", view, 4)

    if version_major != 2:
        raise PcapError(f"不支持的 pcap 版本 {version_major}.{version_minor}（仅支持 2.x）")
    if snaplen <= 0 or snaplen > _MAX_SNAPLEN:
        raise PcapError(f"pcap 文件头 snaplen 非法（{snaplen}），应在 1-{_MAX_SNAPLEN} 之间")
    if linktype > 0xFFFF:
        raise PcapError(f"pcap 文件头 linktype 非法（{linktype}）")

    offset = _HEADER_LEN
    while offset < size:
        remaining = size - offset
        if remaining < _RECORD_LEN:
            raise PcapError(
                f"文件在数据包头部处截断（偏移 {offset}，剩余 {remaining} 字节）"
            )
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", view, offset)
        offset += _RECORD_LEN

        if incl_len > snaplen:
            raise PcapError(
                f"数据包长度非法：incl_len={incl_len} 超过 snaplen={snaplen}"
            )
        if incl_len > _MAX_PACKET_LEN:
            raise PcapError(f"数据包长度异常：incl_len={incl_len} 超过 {_MAX_PACKET_LEN}")
        if orig_len > _MAX_WIRELEN:
            raise PcapError(f"数据包线上长度异常：orig_len={orig_len}")

        if size - offset < incl_len:
            raise PcapError(
                f"文件在数据包数据处截断（需要 {incl_len} 字节，剩余 {size - offset} 字节）"
            )
        raw = bytes(view[offset:offset + incl_len])
        offset += incl_len

        ts = float(ts_sec) + (float(ts_frac) / divisor if ts_frac else 0.0)
        wirelen = max(int(orig_len), incl_len)
        yield raw, ts, wirelen, int(linktype)


def _reject_pcapng(view: memoryview) -> None:
    if len(view) < 4:
        return
    for fmt in ("<I", ">I"):
        if struct.unpack_from(fmt, view, 0)[0] == _MAGIC_PCAPNG:
            raise PcapError("暂不支持 pcapng，请用 Wireshark 另存为 pcap")
