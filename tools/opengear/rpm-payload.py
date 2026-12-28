#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write an RPM's payload (its compressed cpio archive) to stdout.

Usage: python3 -I rpm-payload.py FILE

An RPM is a 96-byte lead, a signature header padded to a multiple of 8 bytes, the main
header, then the payload. Each header starts with the magic 8e ad e8 01, four reserved
bytes, the number of index entries and the size of the data store (both big-endian
32-bit); then 16 bytes per index entry and the store. The lead's and the headers' magic
numbers are checked; nothing is written unless both headers were read whole.
Exit status: 0 done, 1 not an RPM or truncated, 2 usage.
"""
import struct
import sys

LEAD_MAGIC = b'\xed\xab\xee\xdb'
HEADER_MAGIC = b'\x8e\xad\xe8\x01'


def die(msg):
    print('rpm-payload: ' + msg, file=sys.stderr)
    sys.exit(1)


def read_exact(f, n, what):
    data = f.read(n)
    if len(data) != n:
        die('truncated ' + what)
    return data


def skip_header(f, what, pad):
    intro = read_exact(f, 16, what)
    if intro[:4] != HEADER_MAGIC:
        die('bad ' + what + ' magic')
    nindex, size = struct.unpack('>II', intro[8:16])
    length = 16 * nindex + size
    if pad:
        length += (8 - length % 8) % 8
    # Read in pieces, so a corrupt size cannot make us allocate gigabytes at once.
    while length > 0:
        length -= len(read_exact(f, min(length, 1 << 20), what))


def main():
    if len(sys.argv) != 2:
        print('usage: rpm-payload.py FILE', file=sys.stderr)
        sys.exit(2)
    try:
        f = open(sys.argv[1], 'rb')
    except OSError as e:
        die(str(e))
    with f:
        lead = f.read(96)
        if len(lead) != 96 or lead[:4] != LEAD_MAGIC:
            die('not an rpm')
        skip_header(f, 'signature header', pad=True)
        skip_header(f, 'main header', pad=False)
        out = sys.stdout.buffer
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
        out.flush()


if __name__ == '__main__':
    main()
