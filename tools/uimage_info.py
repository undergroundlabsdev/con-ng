#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check and describe a legacy U-Boot uImage, as the SLC16's U-Boot 1.1.5 reads it.

Usage: uimage_info.py FILE

Prints one key=value line per field and exits 0, or prints "error: <reason>" to
stderr and exits 1. FILE may be larger than the image (for example a whole
kernel partition): bytes after the payload are ignored, as U-Boot ignores them.
"""
import gzip
import struct
import sys
import time
import zlib
from dataclasses import dataclass

MAGIC = 0x27051956
HEADER = struct.Struct(">IIIIIIIBBBB32s")   # 64 bytes, big-endian

# Only the values this project uses are named; anything else is reported by number.
OS_NAMES = {5: "linux"}
ARCH_NAMES = {5: "mips"}
TYPE_NAMES = {2: "kernel"}
COMP_NAMES = {0: "none", 1: "gzip"}


class UImageError(Exception):
    """The data is not a valid legacy uImage."""


@dataclass
class UImageInfo:
    name: str
    time_utc: str
    size: int            # payload bytes as stored
    load: int
    entry: int
    os: str
    arch: str
    type: str
    comp: str
    unpacked_size: int   # payload bytes after decompression


def parse_uimage(data: bytes) -> UImageInfo:
    if len(data) < HEADER.size:
        raise UImageError(f"file is {len(data)} bytes, shorter than the {HEADER.size}-byte header")
    (magic, hcrc, when, size, load, entry, dcrc,
     os_id, arch_id, type_id, comp_id, raw_name) = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise UImageError(f"bad magic {magic:#010x}, expected {MAGIC:#010x}")

    # The header CRC is computed with its own field set to zero.
    zeroed = data[:4] + b"\0\0\0\0" + data[8:HEADER.size]
    if zlib.crc32(zeroed) & 0xFFFFFFFF != hcrc:
        raise UImageError("bad header crc")

    payload = data[HEADER.size:HEADER.size + size]
    if len(payload) < size:
        raise UImageError(f"truncated payload: header says {size} bytes, file has {len(payload)}")
    if zlib.crc32(payload) & 0xFFFFFFFF != dcrc:
        raise UImageError("bad data crc")

    comp = COMP_NAMES.get(comp_id, str(comp_id))
    if comp == "gzip":
        try:
            unpacked_size = len(gzip.decompress(payload))
        except (OSError, EOFError, zlib.error) as exc:
            raise UImageError(f"payload does not decompress: {exc}") from exc
    else:
        unpacked_size = size

    return UImageInfo(
        name=raw_name.split(b"\0", 1)[0].decode("latin-1"),
        time_utc=time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(when)),
        size=size,
        load=load,
        entry=entry,
        os=OS_NAMES.get(os_id, str(os_id)),
        arch=ARCH_NAMES.get(arch_id, str(arch_id)),
        type=TYPE_NAMES.get(type_id, str(type_id)),
        comp=comp,
        unpacked_size=unpacked_size,
    )


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as f:
            info = parse_uimage(f.read())
    except (OSError, UImageError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for key in ("name", "time_utc", "size"):
        print(f"{key}={getattr(info, key)}")
    print(f"load={info.load:#010x}")
    print(f"entry={info.entry:#010x}")
    for key in ("os", "arch", "type", "comp", "unpacked_size"):
        print(f"{key}={getattr(info, key)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
