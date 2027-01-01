"""Bounded parsing of local packet files; no capture metadata in results."""

import struct
from typing import BinaryIO

from . import inspect

SECTION = bytes.fromhex("0a0d0d0a")
PCAP = {
    bytes.fromhex(magic): order
    for magic, order in (
        ("a1b2c3d4", ">"),
        ("d4c3b2a1", "<"),
        ("a1b23c4d", ">"),
        ("4d3cb2a1", "<"),
    )
}
MAX_BYTES = 32 * 1024 * 1024


def _check(condition):
    if not condition:
        raise ValueError("invalid or unsupported capture")


def _classic(buf, order):
    _check(len(buf) >= 24)
    major, minor, snap, link = struct.unpack_from(order + "HH8xII", buf, 4)
    _check((major, minor) == (2, 4) and link in (195, 230))
    at = 24
    while at < len(buf):
        _check(len(buf) - at >= 16)
        size, original = struct.unpack_from(order + "II", buf, at + 8)
        at += 16
        _check(0 < size == original <= snap and at + size <= len(buf))
        yield link, buf[at : at + size]
        at += size


def _ng(buf):
    at = 0
    interfaces = []
    order = None
    while at < len(buf):
        _check(len(buf) - at >= 12)
        if buf[at : at + 4] == SECTION:
            marker = buf[at + 8 : at + 12]
            order = {
                bytes.fromhex("1a2b3c4d"): ">",
                bytes.fromhex("4d3c2b1a"): "<",
            }.get(marker)
            interfaces.clear()
        _check(order is not None)
        kind, length = struct.unpack_from(order + "II", buf, at)
        end = at + length
        _check(length >= 12 and length % 4 == 0 and end <= len(buf))
        _check(buf[at + 4 : at + 8] == buf[end - 4 : end])
        if kind == 0x0A0D0D0A:
            _check(
                length >= 28
                and struct.unpack_from(order + "HH", buf, at + 12) == (1, 0)
            )
        elif kind == 1:
            _check(length >= 20 and len(interfaces) < 256)
            link, snap = struct.unpack_from(order + "H2xI", buf, at + 8)
            _check(link in (195, 230))
            interfaces.append((link, snap))
        elif kind == 6:
            _check(length >= 32)
            idx, size, orig = struct.unpack_from(order + "I8xII", buf, at + 8)
            _check(idx < len(interfaces))
            link, snap = interfaces[idx]
            _check(0 < size == orig and (not snap or size <= snap))
            _check(size <= length - 32)
            yield link, buf[at + 28 : at + 28 + size]
        elif kind in (2, 3):
            raise ValueError("unsupported packet block")
        at = end


def summarize(stream: BinaryIO, *, limit: int = MAX_BYTES) -> dict[str, int]:
    """Count structural matches. missing_fcs counts only accepted records."""
    _check(type(limit) is int and 0 < limit <= MAX_BYTES)
    buf = stream.read(limit + 1)
    _check(isinstance(buf, bytes) and 4 <= len(buf) <= limit)
    magic = buf[:4]
    _check(magic in PCAP or magic == SECTION)
    packets = _ng(buf) if magic == SECTION else _classic(buf, PCAP[magic])
    counts = {"standard": 0, "short": 0, "missing_fcs": 0, "rejected": 0}
    for link, frame in packets:
        try:
            result = inspect(frame, fcs=link == 195)
        except ValueError:
            counts["rejected"] += 1
        else:
            counts[result.layout] += 1
            counts["missing_fcs"] += int(result.checksum == "absent")
    _check(any(counts.values()))
    return counts
