#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The empty device tree that kexec is given (rootfs-overlay/usr/lib/con-ng/kexec-empty.dtb).

kexec-tools on MIPS builds a device tree for the next kernel from /proc/device-tree, which
this kernel does not have; --dtb names a file instead. The file must be a valid flattened
device tree with nothing in it: the con-ng kernel never looks at it. Run from the repository
root.
"""
import struct
import sys
import unittest

PATH = "br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/kexec-empty.dtb"


class EmptyDtb(unittest.TestCase):
    def setUp(self):
        with open(PATH, "rb") as f:
            self.data = f.read()

    def test_header(self):
        (magic, total, off_struct, off_strings, off_rsv, version, last_comp, cpu,
         size_strings, size_struct) = struct.unpack(">10I", self.data[:40])
        self.assertEqual(magic, 0xD00DFEED)
        self.assertEqual(total, len(self.data))
        self.assertEqual((version, last_comp, cpu), (17, 16, 0))
        self.assertEqual(off_rsv, 40)
        self.assertEqual(self.data[off_rsv:off_rsv + 16], b"\0" * 16)        # no reserved memory
        self.assertEqual(size_strings, 0)
        self.assertEqual(off_strings, total)
        # One root node with no name, no properties and no children, then the end marker.
        self.assertEqual(self.data[off_struct:off_struct + size_struct], struct.pack(">IIII", 1, 0, 2, 9))
        self.assertEqual(off_struct + size_struct, total)

    def test_small(self):
        self.assertEqual(len(self.data), 72)


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
