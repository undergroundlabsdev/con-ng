#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The order of the image's files: order-cpio.py IN.CPIO OUT.CPIO

The kernel unpacks the initramfs from the front and stops where something is wrong (no room,
a damaged flash). First come the few files a start needs to notice that and to start the
other image (S00second and what it calls), last the mark by which it notices:
/var/zz-end-of-image. Everything else stays in Buildroot's order. Not one byte of an entry changes.
"""
import re
import sys

LAST = "var/zz-end-of-image"
# (busybox, the C library and what else it is linked with, the start scripts, the boot record, the drive with ext4's modules)
FIRST = [re.compile(p) for p in (
    r"(dev|etc)/.*", r"init|linuxrc", r"s?bin/[^/]*", r"lib/(ld-musl|libc\.so)[^/]*", r"lib(32|64)?",
    r"usr/sbin/con-(second|usb)", r"usr/lib/con-ng/(force-restart|consoled-folder)",
    r"lib/modules/[^/]*/modules\.[^/]*", r"lib/modules/[^/]*/kernel/fs/((ext4|jbd2)/.*|mbcache.*)",
    r"lib/modules/[^/]*/kernel/(crypto|lib)/.*")]
NEEDED = ("bin/busybox", "init", "etc/init.d/S00second", "etc/con-ng-root", "usr/sbin/con-second", "usr/sbin/con-usb")


def entries(data):
    pos = 0
    while True:
        if data[pos:pos + 6] not in (b"070701", b"070702"):
            raise SystemExit("order-cpio: no newc header at %d" % pos)
        f = [int(data[pos + 6 + 8 * k:pos + 14 + 8 * k], 16) for k in range(13)]
        name = data[pos + 110:pos + 109 + f[11]].decode()
        end = (pos + 110 + f[11] + 3) & ~3
        end = (end + f[6] + 3) & ~3
        if name == "TRAILER!!!":
            return
        yield re.sub(r"^\./", "", name), f, data[pos:end]
        pos = end


def main():
    data = open(sys.argv[1], "rb").read()
    all_ = list(entries(data))
    names = {n for n, _, _ in all_}
    for n in NEEDED + (LAST,):
        if n not in names:
            raise SystemExit("order-cpio: the root filesystem has no /%s" % n)
    # A symlink's place, or a hard link's (its data is with the last of them): their file's.
    linked = {}
    for n, f, _ in all_:
        if f[4] > 1 and f[1] & 0o170000 == 0o100000:
            linked.setdefault((f[0], f[7], f[8]), []).append(n)
    first = {n for n in names if any(p.fullmatch(n) for p in FIRST)}
    # and the libraries that the needed programs name (busybox wants libpam), with their symlinks' files
    data_of = {n: raw[(110 + f[11] + 3) & ~3:] for n, f, raw in all_}
    look = [n for n in NEEDED if data_of[n].startswith(b"\x7fELF")]
    while look:
        d = data_of[look.pop()]
        for n in names - first:
            base = n.rsplit("/", 1)[-1]
            if ".so" in base and re.match(r"(usr/)?lib/[^/]*$", n) and (
                    b"\0" + base.encode() + b"\0" in d if d.startswith(b"\x7fELF") else d.rstrip(b"\0") == base.encode()):
                first.add(n)
                look.append(n)
    for group in linked.values():
        if first & set(group):
            first |= set(group)
    # and the folders of what is first
    for n in list(first):
        while "/" in n:
            n = n.rsplit("/", 1)[0]
            first.add(n)
    rank = lambda e: 0 if e[0] in first or e[0] == "." else 2 if e[0] == LAST else 1
    out = b"".join(raw for _, _, raw in sorted(all_, key=rank))
    out += b"070701" + b"".join(b"%08X" % v for v in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0)) + b"TRAILER!!!\0"
    out += b"\0" * (-len(out) % 512)
    open(sys.argv[2], "wb").write(out)
    head = [f[6] for n, f, _ in all_ if rank((n,)) == 0]
    print("order-cpio: %d entries, %d of them first (%dK in memory)" % (len(all_), len(head), sum((v + 4095) // 4096 * 4 for v in head)))


main()
