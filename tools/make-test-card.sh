#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make a disk image with the partition layout of the SLC16's internal CF card, for tests in
# emulation. No vendor file is used: the contents are random bytes and a made-up tree.
#
# Usage: make-test-card.sh FILE
#
#   partition 1         an ext2 filesystem that looks like the vendor's bank 1 system, with
#                       a made-up bin/multi1_rev1.jam (not an FPGA design)
#   partition 2, 3      random bytes at both ends (so that any write there shows in a hash)
#   partition 5         an ext2 filesystem that looks like the vendor's bank 2 system:
#                       /etc/fstab and /bin/cli, and no /etc/con-ng-root
#   partition 6         zeros
#
# Needs python3 and mke2fs (MKE2FS names it; otherwise PATH, /usr/sbin and /sbin are tried).
set -eu

[ $# -eq 1 ] || { echo "usage: $0 FILE" >&2; exit 2; }
card=$1
mke2fs=${MKE2FS:-}
if [ -z "$mke2fs" ]; then
    for c in "$(command -v mke2fs 2> /dev/null || true)" /usr/sbin/mke2fs /sbin/mke2fs; do
        if [ -n "$c" ] && [ -x "$c" ]; then mke2fs=$c; break; fi
    done
fi
[ -n "$mke2fs" ] || { echo "make-test-card: mke2fs not found (set MKE2FS)" >&2; exit 1; }

work=$(mktemp -d)
[ -n "$work" ] && [ -d "$work" ] || exit 1
trap 'find "${work:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${work:?}"' EXIT

mkdir -p "$work/tree/etc" "$work/tree/bin"
echo "/dev/sda5 / ext2 ro 0 0" > "$work/tree/etc/fstab"
echo "not a real program" > "$work/tree/bin/cli"
truncate -s 73383936 "$work/p5.img"
"$mke2fs" -q -t ext2 -d "$work/tree" "$work/p5.img"

mkdir -p "$work/tree1/etc" "$work/tree1/bin"
echo "/dev/sda1 / ext2 ro 0 0" > "$work/tree1/etc/fstab"
printf "NOTE \"DEVICE\" \"none\";\r\n' a made-up file, not a design\r\n" > "$work/tree1/bin/multi1_rev1.jam"
truncate -s 73383936 "$work/p1.img"
"$mke2fs" -q -t ext2 -d "$work/tree1" "$work/p1.img"

python3 - "$card" "$work/p5.img" "$work/p1.img" << 'PY'
import os, struct, sys
card, p5, p1 = sys.argv[1], sys.argv[2], sys.argv[3]
SECTOR = 512
DISK = 501760
# (start, sectors) as on the SLC16's card; 5 and 6 are logical partitions, each 32 sectors
# after its own extended boot record.
P = {1: (32, 143328), 2: (143360, 184320), 3: (327680, 14336), 5: (342048, 143328), 6: (485408, 16352)}
EXT = (342016, DISK - 342016)

def entry(kind, start, size):
    return struct.pack("<B3sB3sII", 0, b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, size)

def table(entries):
    return b"\0" * 446 + b"".join(entries).ljust(64, b"\0") + b"\x55\xaa"

with open(card, "wb") as f:
    f.truncate(DISK * SECTOR)
    f.write(table([entry(0x83, *P[1]), entry(0x83, *P[2]), entry(0x83, *P[3]), entry(0x05, *EXT)]))
    # First extended boot record: partition 5, then a link to the second record.
    ebr2 = P[6][0] - 32
    f.seek(EXT[0] * SECTOR)
    f.write(table([entry(0x83, 32, P[5][1]), entry(0x05, ebr2 - EXT[0], 32 + P[6][1])]))
    f.seek(ebr2 * SECTOR)
    f.write(table([entry(0x83, 32, P[6][1])]))
    for n in (2, 3):
        start, size = P[n]
        f.seek(start * SECTOR); f.write(os.urandom(1 << 20))
        f.seek((start + size) * SECTOR - (1 << 20)); f.write(os.urandom(1 << 20))
    for n, image in ((1, p1), (5, p5)):
        with open(image, "rb") as src:
            f.seek(P[n][0] * SECTOR)
            while True:
                block = src.read(1 << 20)
                if not block:
                    break
                if block.count(0) != len(block):
                    f.write(block)
                else:
                    f.seek(len(block), os.SEEK_CUR)
PY
echo "test card: $card"
