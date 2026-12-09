# SPDX-License-Identifier: GPL-2.0-only
"""Tests for tools/uimage_info.py. Run: python3 -I tests/test_uimage_info.py -v"""
import gzip
import os
import struct
import sys
import unittest
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))

from uimage_info import UImageError, parse_uimage  # noqa: E402

MAGIC = 0x27051956
HEADER = ">IIIIIIIBBBB32s"


def make_uimage(payload, comp, load=0x80100000, entry=0x80104290, name=b"con-ng", t=1430344327):
    """Build a valid legacy uImage: Linux (5), MIPS (5), kernel (2)."""
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    fields = [MAGIC, 0, t, len(payload), load, entry, dcrc, 5, 5, 2, comp, name]
    hcrc = zlib.crc32(struct.pack(HEADER, *fields)) & 0xFFFFFFFF   # CRC with its own field zeroed
    fields[1] = hcrc
    return struct.pack(HEADER, *fields) + payload


class ParseUImage(unittest.TestCase):
    def test_gzip_image(self):
        raw = b"\0" * 1000
        info = parse_uimage(make_uimage(gzip.compress(raw), comp=1))
        self.assertEqual((info.load, info.entry), (0x80100000, 0x80104290))
        self.assertEqual((info.os, info.arch, info.type, info.comp), ("linux", "mips", "kernel", "gzip"))
        self.assertEqual(info.unpacked_size, 1000)
        self.assertEqual(info.name, "con-ng")
        self.assertEqual(info.time_utc, "2015-04-29 21:52:07")

    def test_uncompressed_image(self):
        info = parse_uimage(make_uimage(b"x" * 500, comp=0))
        self.assertEqual((info.comp, info.size, info.unpacked_size), ("none", 500, 500))

    def test_trailing_padding_is_accepted(self):       # a partition is larger than the image in it
        parse_uimage(make_uimage(b"x" * 500, comp=0) + b"\xff" * 4096)

    def test_rejects(self):
        good = make_uimage(b"x" * 500, comp=0)
        cases = {
            "short file": good[:40],
            "bad magic": b"\0\0\0\0" + good[4:],
            "bad header crc": good[:8] + b"\x12\x34\x56\x78" + good[12:],   # change the time field
            "bad data crc": good[:-1] + b"y",
            "truncated payload": good[:-100],
        }
        for name, data in cases.items():
            with self.assertRaises(UImageError, msg=name):
                parse_uimage(data)


if __name__ == "__main__":
    unittest.main()
