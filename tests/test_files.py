import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_profiles import example

from sun_fsk.reader import summarize


def classic(frame, order="<", link=195):
    return (
        struct.pack(order + "IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 4096, link)
        + struct.pack(order + "IIII", 11, 22, len(frame), len(frame))
        + frame
    )


def enhanced(frame, order=">", link=230):
    def block(kind, body):
        length = 12 + len(body)
        return (
            struct.pack(order + "II", kind, length)
            + body
            + struct.pack(order + "I", length)
        )

    section = block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    interface = block(1, struct.pack(order + "HHI", link, 0, 4096))
    content = struct.pack(order + "IIIII", 0, 99, 77, len(frame), len(frame))
    return section + interface + block(6, content + frame + bytes(-len(frame) % 4))


class Files(unittest.TestCase):
    def test_containers(self):
        for order in ["<", ">"]:
            for link in [195, 230]:
                data = example(True)
                if link == 230:
                    data = data[:-4]
                for wrap in (classic, enhanced):
                    report = summarize(io.BytesIO(wrap(data, order, link)))
                    self.assertEqual(
                        report,
                        {
                            "standard": 0,
                            "short": 1,
                            "missing_fcs": int(link == 230),
                            "rejected": 0,
                        },
                    )

    def test_bad_packets(self):
        for wrap in (classic, enhanced):
            self.assertEqual(summarize(io.BytesIO(wrap(b"EXAMPLE")))["rejected"], 1)

    def test_bad_files(self):
        for buf in [
            b"",
            b"garbage",
            classic(b"abc")[:-1],
            enhanced(b"xyz")[:-1],
            classic(b"no", link=1),
            enhanced(b"no", link=1),
            enhanced(b"abc")[:-4] + bytes(4),
            classic(b"abc")[:24],
        ]:
            with self.assertRaises(ValueError):
                summarize(io.BytesIO(buf))

    def test_limit(self):
        data = enhanced(example()[:-4])
        with self.assertRaises(ValueError):
            summarize(io.BytesIO(data + data), limit=len(data))


class Privacy(unittest.TestCase):
    def call(self, *args):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "sun_fsk", *args],
            check=False,
            capture_output=True,
            timeout=10,
        )
        for canary in [
            b"CANARY",
            b"EXAMPLE",
            b"FAKETIME",
            b"NOTAMIC",
            b"Traceback",
            b"4558414d504c45",
            b"example-not-real",
        ]:
            self.assertNotIn(canary, result.stdout + result.stderr)
        return result

    def test_no_input(self):
        self.assertEqual(self.call().returncode, 2)
        self.assertEqual(self.call("--example-not-real").returncode, 2)

    def test_filename_and_content(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "PRIVATE-CANARY"
            self.assertEqual(self.call(str(path)).returncode, 2)
            path.write_bytes(b"not a file type: CANARY")
            self.assertEqual(self.call(str(path)).returncode, 2)
            path.write_bytes(classic(b"CANARY"))
            self.assertEqual(self.call(str(path)).returncode, 1)
            path.write_bytes(classic(example()))
            result = self.call(str(path))
            self.assertEqual(result.returncode, 0)
            self.assertEqual(
                json.loads(result.stdout),
                {"standard": 1, "short": 0, "missing_fcs": 0, "rejected": 0},
            )
            self.assertEqual(result.stderr, b"")
