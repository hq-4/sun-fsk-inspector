"""Offline structural recognition. Nothing here authenticates a message."""

import zlib
from typing import NamedTuple


class Result(NamedTuple):
    layout: str
    checksum: str


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("unsupported structure")


def inspect(frame: bytes, *, fcs: bool = True) -> Result:
    """Check a single MAC frame and return only its layout and checksum status."""
    _require(type(fcs) is bool and isinstance(frame, bytes))
    size = len(frame) - (4 if fcs else 0)
    _require(size in (97, 102))
    mac = frame[:size]
    if fcs and zlib.crc32(mac) != int.from_bytes(frame[size:], "little"):
        raise ValueError("checksum mismatch")

    short = size == 97
    expected = 0xEF09 if short else 0xEF01
    _require(int.from_bytes(mac[:2], "little") == expected)
    _require(mac[2:4] == bytes(2) and mac[4:12] == bytes([255]) * 8)
    identity = mac[12:20][::-1]
    if short:
        _require(mac[20] == 18)
    start = 30 if short else 20
    _require(mac[start : start + 2] == bytes([0, 63]))
    cursor = start + 2
    stop = size - (8 if short else 0)
    tags = [(23, 8), (22, 9)]
    if not short:
        tags = [(18, 21), (21, 16)] + tags + [(4, 2), (16, 2)]
    for group, width in [(2, 29), (3, 24)] if short else [(2, 78)]:
        descriptor = int.from_bytes(mac[cursor : cursor + 2], "little")
        _require(descriptor == (0x8000 | group << 11 | width))
        cursor += 2
        end = cursor + width
        _require(end <= stop)
        if group == 2:
            pos = cursor + 8
            for code, length in tags:
                _require(mac[pos : pos + 2] == bytes([code, length]))
                pos += 2
                _require(pos + length <= end)
                if code == 22:
                    _require(mac[pos : pos + 8] == identity)
                pos += length
            _require(pos == end)
        else:
            _require(mac[cursor + 12 : cursor + 20] == identity)
        cursor = end
    _require(cursor == stop)
    return Result("short" if short else "standard", "checked" if fcs else "absent")
