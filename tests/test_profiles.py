"""Invented fixtures only. These are not captured frames or transmit vectors."""

import binascii
import unittest

from sun_fsk import inspect


def tlv(code, value):
    return bytes([code, len(value)]) + value


def element(group, data):
    return (0x8000 | group << 11 | len(data)).to_bytes(2, "little") + data


def checked(body):
    return bytes(body) + binascii.crc32(body).to_bytes(4, "little")


def example(short=False):
    # Locally administered address and invented demonstration fields.
    identity = bytes([2]) + b"EXAMPLE"
    header = bytes([9 if short else 1, 239, 0, 0]) + b"\xff" * 8 + identity[::-1]
    if short:
        header += bytes([18]) + b"FAKEBYTES"
    clock = tlv(23, b"FAKETIME")
    echo = tlv(22, identity + b"!")
    block = b"PRETEND!"
    if not short:
        block += tlv(18, bytes(range(21))) + tlv(21, b"Z" * 16)
    block += clock + echo
    if not short:
        block += tlv(4, b"AB") + tlv(16, b"CD")
    body = header + bytes([0, 63]) + element(2, block)
    if short:
        body += element(3, bytes([0, 2, 0, 1]) + b"DEMODATA" + identity + b"TEST")
        body += b"NOTAMIC!"
    return checked(body)


class Profiles(unittest.TestCase):
    def test_shapes(self):
        for short, expected in [(False, "standard"), (True, "short")]:
            data = example(short)
            self.assertEqual(inspect(data), (expected, "checked"))
            self.assertEqual(inspect(data[:-4], fcs=False), (expected, "absent"))

    def test_bad_checksum_and_truncation(self):
        for short in (True, False):
            data = example(short)
            with self.assertRaisesRegex(ValueError, "checksum"):
                inspect(data[:-1] + bytes([data[-1] ^ 128]))
            for i in range(len(data)):
                with self.assertRaises(ValueError):
                    inspect(data[:i])

    def test_malformed_structure_with_correct_checksum(self):
        for short, offsets in [
            (False, [0, 4, 20, 22, 33, 74, 85]),
            (True, [20, 30, 32, 43, 54, 63, 77]),
        ]:
            for i in offsets:
                data = bytearray(example(short)[:-4])
                data[i] ^= 1
                with self.assertRaises(ValueError):
                    inspect(checked(data))

    def test_opaque_data_does_not_change_result(self):
        data = bytearray(example()[:-4])
        data[35:37] = bytes([23, 8])
        self.assertEqual(inspect(checked(data)), inspect(example()))
