#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check an Opengear IM42xx image.bin (br-external/board/opengear-im42xx/make-imagebin.sh).

    imagebin_check.py IMAGE.BIN [--banner BOOT-BANNER.TXT] [--stub STUB.BIN] [--system-map SYSTEM.MAP]
                      [--fragment LINUX.FRAGMENT]

What U-Boot 1.1.1's three boots (network recovery "bootp 0x400000; gofsk 0x400000", the normal
boot's "gofsk 0x03240000 0x00da0000" from the flash, a USB stick's "gofsk 0x2000000") need, and
what the boot stub and the kernel need after them:
  - the header: the cramfs magic 45 3d cd 28, then the size (little-endian) of header and
    payload: gofsk takes the kernel from there;
  - the payload: an XZ stream (CRC32 check, LZMA2 dictionary of at most 1 MiB, as the
    kernel's initramfs decoder wants), then only zero bytes; inside, a newc cpio archive
    with /init, /sbin/init and /dev/console, ending in TRAILER!!!; it fits in the stub's
    window; with --fragment, its files fit in the memory "/" may take, with room to spare, and
    that in the memory there is in the worst kind of start;
  - the kernel part: the boot stub (its parameter words; its three places, each with its
    limit and name; the kernel-part length it compares, equal to what follows the header;
    its command line texts; the banner; the version), then a zImage (its magic and length),
    together at most 2 MiB (gofsk's copy); with --stub, the stub is the one assembled from
    source but for the two blanks the build fills;
  - the flash: the image fits the con-ng-image partition (0x240000-0xf7ffff; the unit's master
    key and the boot record are behind it), so the kernel gofsk copies from it lies below 0xfe0000;
  - memory: the file loaded at 0x400000 stays below U-Boot (0xF00000) with 1 MiB to spare,
    at 0x2000000 within mem=48M; the stub's window does not overlap the loaded file and lies
    within mem=48M; the stash (the RAM image kept for con-flash) lies above the window and
    within mem=48M; with System.map, the running kernel, plus the relocated decompressor and
    1 MiB, ends below the window.
Prints a summary and "OK", or the failures and exits 1.
"""

import argparse
import hashlib
import re
import struct
import subprocess
import sys

try:
    import lzma  # Buildroot's host Python, first in a post-image script's PATH, has none
except ImportError:
    lzma = None

CRAMFS_MAGIC = b"\x45\x3d\xcd\x28"
STUB_MAGIC = 0x42534E43  # "CNSB"
UBOOT_LOAD = 0x00400000  # bootp 0x400000
UBOOT_BASE = 0x00F00000  # U-Boot's own code, at the top of what the TFTP load may use
GOFSK_KLEN = 0x200000  # gofsk's default copy length
KADDR = 0x8000  # gofsk's default destination
RAM = 48 << 20  # mem=48M
PAGE_OFFSET = 0xC0000000
ZIMAGE_MAGIC = 0x016F2818
KS8695_UART = 0x03FFE000
# The flash (the board's partitions, patch 0014): the image partition. (gofsk's file system
# length, 0xda0000, goes on past it.)
FLASH_IMAGE = 0x240000
FLASH_IMAGE_SIZE = 0xD40000
FLASH_END = 0xFE0000
# The stub's places: (address, limit, from RAM, name), in its order.
PLACES = [
    (0x00400000, 0x00F00000, 1, "net"),
    (0x03240000, 0x03000000 + FLASH_END, 0, "flash"),
    (0x02000000, 0x03000000, 1, "usb"),
]
STASH = 0x01800000
STUB_BLANKS = ((24, 28), (84, 148))  # the kernel part's length, the version

# The file system the archive is unpacked into ("/", a tmpfs), in KiB. Its limit is the kernel's
# CONFIG_INITRAMFS_OPTIONS. ROOM is what must stay free of it: for what the unit writes there
# and for the next images. The worst start is one from RAM (network recovery, a stick, the
# second image): the booted image stays in memory, beside the 8 MiB window. BOOT_KB is what the
# kernel keeps for itself at that time besides its own image and those two (its page table and
# the like, measured on the unit: "Memory: 28380K/49152K available" with an image of 7336K and
# a kernel to 0x4a84a4). UNPACK_KB is for what it allocates until the end of the unpacking
# (drivers, inodes, the 1 MiB dictionary).
ROOM = 2048
BOOT_KB = 49152 - 28380 - 8192 - 7336 - (0x4A84A4 - 0x8000 + 1023) // 1024
UNPACK_KB = 5120
INODES = 2048 # (tmpfs's own limit in the worst start is about 3500)
END_MARK = "var/zz-end-of-image"

failures = []


def fail(msg):
    failures.append(msg)
    print("FAIL: " + msg)


def ok(msg):
    print("ok: " + msg)


def xz_check_header(payload):
    """The stream's check type and the first block's LZMA2 dictionary size."""
    if payload[:6] != b"\xfd7zXZ\x00":
        return None, None
    check = payload[7] & 0x0F
    pos = 12
    hsize = (payload[pos] + 1) * 4
    hdr = payload[pos:pos + hsize]
    flags = hdr[1]
    i = 2

    def varint(i):
        v = 0
        shift = 0
        while True:
            b = hdr[i]
            v |= (b & 0x7F) << shift
            i += 1
            if not b & 0x80:
                return v, i
            shift += 7

    if flags & 0x40:
        _, i = varint(i)
    if flags & 0x80:
        _, i = varint(i)
    dict_size = None
    for _ in range((flags & 3) + 1):
        fid, i = varint(i)
        psize, i = varint(i)
        props = hdr[i:i + psize]
        i += psize
        if fid == 0x21 and psize == 1:
            p = props[0]
            dict_size = 0xFFFFFFFF if p == 40 else (2 | (p & 1)) << (p // 2 + 11)
    return check, dict_size


def xz_decompress(payload):
    """The archive in the payload: one XZ stream, then only zero bytes."""
    if lzma:
        d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        try:
            out = d.decompress(payload)
        except lzma.LZMAError as e:
            fail("XZ: %s" % e)
            return b""
        if not d.eof:
            fail("XZ stream incomplete")
        if d.unused_data.strip(b"\0"):
            fail("non-zero bytes after the XZ stream (the kernel's unpacker: junk)")
        return out
    # With the xz program: a stream ends in its footer magic "YZ" on a 4-byte boundary,
    # and xz takes zero bytes after it (stream padding) when they are a multiple of 4.
    stream = payload.rstrip(b"\0")
    if not stream.endswith(b"YZ") or len(stream) % 4:
        fail("the payload does not end in an XZ stream footer and zero bytes")
    r = subprocess.run(["xz", "-dc", "--single-stream"], input=stream, capture_output=True)
    if r.returncode:
        fail("XZ: %s" % r.stderr.decode(errors="replace").strip())
        return b""
    return r.stdout


def parse_newc(data):
    """{name: (mode, data)} of a newc cpio archive, and whether it ended in TRAILER!!!."""
    entries = {}
    pos = 0
    while pos + 110 <= len(data):
        hdr = data[pos:pos + 110]
        if hdr[:6] not in (b"070701", b"070702"):
            return entries, False, "bad cpio header at %d" % pos
        fields = [int(hdr[6 + 8 * k:14 + 8 * k], 16) for k in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        name = data[pos + 110:pos + 110 + namesize - 1].decode("utf-8", "replace")
        pos = (pos + 110 + namesize + 3) & ~3
        body = data[pos:pos + filesize]
        pos = (pos + filesize + 3) & ~3
        if name == "TRAILER!!!":
            return entries, True, None
        entries[re.sub(r"^\./", "", name)] = (mode, body)
    return entries, False, "no TRAILER!!!"


def check_room(entries, a, imagelen):
    """The files fit in "/" with room to spare, and "/" in the memory, in the worst start."""
    pages = sum((len(b) + 4095) // 4096 for m, b in entries.values() if m & 0o170000 == 0o100000)
    kb = pages * 4
    mark = entries.get(END_MARK, (0, b""))[1]
    if not entries or list(entries)[-1] != END_MARK or not mark or mark != entries.get("etc/con-ng-root", (0, b""))[1]:
        fail("the archive's last file is not /%s with /etc/con-ng-root's text: a start cannot tell that it was cut off" % END_MARK)
    else:
        ok("the archive ends in /%s" % END_MARK)
    if len(entries) > INODES:
        fail("%d files and folders, more than %d" % (len(entries), INODES))
    if not a.fragment:
        return
    m = re.search(r'^CONFIG_INITRAMFS_OPTIONS="size=(\d+)k"$', open(a.fragment).read(), re.M)
    if not m:
        fail('%s has no CONFIG_INITRAMFS_OPTIONS="size=NNNk": "/" would get half of the free memory' % a.fragment)
        return
    limit = int(m.group(1))
    if kb + ROOM > limit:
        fail('the files take %dK in memory: of the %dK "/" may take that leaves %dK, less than %dK' % (kb, limit, limit - kb, ROOM))
    else:
        ok('the files take %dK in memory, "/" may take %dK: %dK to spare (at least %dK)' % (kb, limit, limit - kb, ROOM))
    end = kernel_end(a)
    if end is None:
        return
    held = (imagelen + 4095) // 4096 * 4
    avail = 49152 - (end - 0x8000 + 1023) // 1024 - BOOT_KB - 8192 - held
    if limit + UNPACK_KB > avail:
        fail('started from RAM, with the image (%dK) kept, the kernel has %dK: "/" may take %dK, and %dK are for the kernel meanwhile' % (held, avail, limit, UNPACK_KB))
    else:
        ok('started from RAM, with the image (%dK) kept, the kernel has %dK when it unpacks: "/" full to its limit leaves %dK (at least %dK)' % (held, avail, avail - limit, UNPACK_KB))


def kernel_end(a):
    for line in open(a.system_map) if a.system_map else ():
        f = line.split()
        if len(f) == 3 and f[2] == "_end":
            return int(f[0], 16) - PAGE_OFFSET
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--system-map")
    ap.add_argument("--fragment", help="the kernel's linux.fragment (the limit of the root file system)")
    ap.add_argument("--banner", help="boot-banner.txt, which the stub must print")
    ap.add_argument("--stub", help="the stub as assembled (make-imagebin.sh --stub), its blanks empty")
    a = ap.parse_args()
    data = open(a.image, "rb").read()
    print("image.bin: %d bytes, sha256 %s" % (len(data), hashlib.sha256(data).hexdigest()))

    # The header.
    if len(data) < 8 or data[:4] != CRAMFS_MAGIC:
        fail("no cramfs magic 45 3d cd 28 at offset 0 (gofsk: Unknown filesystem type)")
        return
    size = struct.unpack_from("<I", data, 4)[0]
    ok("header: cramfs magic, size 0x%x (kernel part at offset 0x%x)" % (size, size))
    if size % 4:
        fail("size 0x%x is not a multiple of 4" % size)
    if not 8 < size < len(data):
        fail("size 0x%x does not leave a payload and a kernel in %d bytes" % (size, len(data)))
        return

    # The kernel part: the stub's words, then the zImage.
    kpart = data[size:]
    if len(kpart) < 148:
        fail("the kernel part is %d bytes" % len(kpart))
        return
    branch, magic, dest, window, zoff, uart, klen, stash, ncand = struct.unpack_from("<9I", kpart, 0)
    if branch >> 24 != 0xEA:
        fail("the stub does not start with a branch (0x%08x)" % branch)
    if magic != STUB_MAGIC:
        fail("no stub magic at the kernel part's offset 4 (0x%08x)" % magic)
        return
    ok("stub: initramfs at 0x%x, window 0x%x, zImage at +0x%x, stash at 0x%x" % (dest, window, zoff, stash))
    if uart != KS8695_UART:
        fail("the stub prints to 0x%x, not the KS8695 UART at 0x%x" % (uart, KS8695_UART))
    if klen != len(kpart) or klen % 4:
        fail("the stub's kernel-part length is %d, %d bytes follow the header (and it must be a multiple of 4)" % (klen, len(kpart)))
    else:
        ok("stub compares its %d-byte kernel part at each place" % klen)
    stubtext = kpart[:zoff]

    def cstr(off):
        return stubtext[off:stubtext.index(b"\0", off)] if 0 <= off < len(stubtext) and b"\0" in stubtext[off:] else None

    if ncand != len(PLACES):
        fail("the stub has %d places, not %d" % (ncand, len(PLACES)))
    else:
        places_ok = True
        for i, (addr, limit, ram, name) in enumerate(PLACES):
            pa, pl, fl, tagoff = struct.unpack_from("<4I", kpart, 36 + 16 * i)
            tag = cstr(tagoff)
            if (pa, pl, fl & 1) != (addr, limit, ram) or tag != (" con-ng.boot=%s" % name).encode():
                fail("the stub's place %d is 0x%x limit 0x%x flags %d name %r, not 0x%x 0x%x %d %s" % (i, pa, pl, fl, tag, addr, limit, ram, name))
                places_ok = False
        if places_ok:
            ok("stub's places: " + ", ".join("%s 0x%x (to 0x%x)" % (n, pa, pl) for pa, pl, _, n in PLACES))
    version = kpart[84:144].split(b"\0")[0]
    sealed_mark = kpart[144:148]  # usr/lib/con-ng/key-form looks for it
    if not version.startswith(b"con-ng ") or any(c < 0x20 or c > 0x7E for c in version):
        fail("the stub's version is %r" % version)
    else:
        ok("version: %s" % version.decode())
    if a.banner:
        text = open(a.banner, "rb").read()
        want_banner = b"\r\n" + text.replace(b"\n", b"\r\n") + b"\r\n\0"
        if want_banner not in stubtext:
            fail("the stub does not hold %s as CRLF lines between blank lines" % a.banner)
        else:
            ok("stub prints the banner, %d lines, %d bytes" % (text.count(b"\n"), len(want_banner) - 1))
    if a.stub:
        generic = open(a.stub, "rb").read()
        filled = bytearray(stubtext)
        for lo, hi in STUB_BLANKS:
            filled[lo:hi] = generic[lo:hi]
        if bytes(filled) != generic:
            fail("the image's stub is not %s with its two blanks filled" % a.stub)
        else:
            ok("stub is %s, its kernel-part length and version filled" % a.stub)
    for text in (" initrd=0x%08x,%dM" % (dest, window >> 20), " con-ng.image=0x%08x,0x" % stash,
                 "console=ttyAM0", " console=ttyAM0,115200", "mem=", " mem=48M"):
        if (text.encode() + b"\0") not in stubtext:
            fail("the stub's command line text %r is missing" % text)
    if window % (1 << 20) == 0 and (b" initrd=0x%08x,%dM\0" % (dest, window >> 20)) in stubtext:
        ok("stub appends console/mem when missing, con-ng.boot=, con-ng.image= from RAM, initrd=0x%08x,%dM" % (dest, window >> 20))
    if len(kpart) > GOFSK_KLEN:
        fail("kernel part %d bytes, over gofsk's 2 MiB copy (0x%x)" % (len(kpart), GOFSK_KLEN))
    else:
        ok("kernel part (stub + zImage) %d bytes, %d to spare of gofsk's 2 MiB" % (len(kpart), GOFSK_KLEN - len(kpart)))
    z = kpart[zoff:]
    if len(z) < 0x30 or struct.unpack_from("<I", z, 0x24)[0] != ZIMAGE_MAGIC:
        fail("no zImage magic at kernel part +0x%x" % zoff)
        zlen = len(z)
    else:
        zstart, zend = struct.unpack_from("<2I", z, 0x28)
        zlen = zend - zstart
        if zlen != len(z):
            fail("zImage says %d bytes, %d follow the stub" % (zlen, len(z)))
        else:
            ok("zImage: %d bytes (gofsk copies it to 0x%x + 0x%x)" % (zlen, KADDR, zoff))

    # The payload.
    payload = data[8:size]
    ok("payload: %d bytes at offset 8 (0x%x in RAM)" % (len(payload), UBOOT_LOAD + 8))
    if len(payload) > window:
        fail("payload %d bytes, over the stub's window of %d" % (len(payload), window))
    check, dict_size = xz_check_header(payload)
    if check is None:
        fail("the payload is not an XZ stream")
    else:
        if check not in (0, 1):
            fail("XZ check type %d: the kernel's decoder takes CRC32 (1) or none" % check)
        if dict_size is None or dict_size > 1 << 20:
            fail("LZMA2 dictionary %s, over 1 MiB" % dict_size)
        else:
            ok("XZ: check CRC32, dictionary %d KiB" % (dict_size >> 10))
        cpio = xz_decompress(payload)
        entries, trailer, err = parse_newc(cpio)
        if err:
            fail("cpio: " + err)
        for name, kind in (("init", None), ("sbin/init", None), ("dev/console", 0o020000)):
            mode = entries.get(name, (None, None))[0]
            if mode is None:
                fail("cpio: no /%s" % name)
            elif kind is not None and mode & 0o170000 != kind:
                fail("cpio: /%s is not a character device" % name)
        if trailer and not err:
            if sealed_mark != (b"\1\2\3\4" if "usr/lib/con-ng/reads-sealed-1" in entries else bytes(4)):
                fail("the stub's mark for encrypted logins is %r, not what the root filesystem says" % sealed_mark)
            ok("cpio: %d entries, %d bytes, /init, /sbin/init, /dev/console, TRAILER!!!" % (len(entries), len(cpio)))
        check_room(entries, a, len(data))

    # The flash: the image partition.
    kstart = FLASH_IMAGE + size
    copy = min(GOFSK_KLEN, FLASH_END - kstart)
    if len(data) > FLASH_IMAGE_SIZE:
        fail("image %d bytes, over what the flash's image partition has for it (0x%x bytes)" % (len(data), FLASH_IMAGE_SIZE))
    elif kstart + len(kpart) > FLASH_END or copy < len(kpart):
        fail("in the flash the kernel part (0x%x-0x%x) is not below 0x%x" % (kstart, kstart + len(kpart), FLASH_END))
    else:
        ok("in the flash: image 0x%x-0x%x of the partition's 0x%x-0x%x (%d bytes spare); gofsk copies 0x%x bytes from 0x%x, ending 0x%x below 0x%x"
           % (FLASH_IMAGE, FLASH_IMAGE + len(data), FLASH_IMAGE, FLASH_IMAGE + FLASH_IMAGE_SIZE,
              FLASH_IMAGE_SIZE - len(data), copy, kstart, kstart + copy, FLASH_END))

    # Memory.
    top = UBOOT_LOAD + len(data)
    if top > UBOOT_BASE - (1 << 20):
        fail("loaded at 0x%x the file ends at 0x%x, within 1 MiB of U-Boot at 0x%x" % (UBOOT_LOAD, top, UBOOT_BASE))
    else:
        ok("loaded at 0x%x the file ends at 0x%x (U-Boot at 0x%x)" % (UBOOT_LOAD, top, UBOOT_BASE))
    if PLACES[2][0] + len(data) > RAM:
        fail("loaded from USB at 0x%x the file ends past mem=48M" % PLACES[2][0])
    if dest < top and dest + window > UBOOT_LOAD:
        fail("the window 0x%x-0x%x overlaps the loaded file" % (dest, dest + window))
    if dest + window > RAM:
        fail("the window ends at 0x%x, past mem=48M" % (dest + window))
    if stash < dest + window or stash + len(data) > RAM or stash % 4096:
        fail("the stash 0x%x-0x%x is not page-aligned above the window and within mem=48M" % (stash, stash + len(data)))
    else:
        ok("stash (a RAM image kept for con-flash) 0x%x-0x%x" % (stash, stash + len(data)))
    if a.system_map:
        end = kernel_end(a)
        if end is None:
            fail("no _end in %s" % a.system_map)
        else:
            reach = end + zlen + (1 << 20)
            if reach > dest:
                fail("kernel ends at 0x%x; with the relocated decompressor and 1 MiB 0x%x, past the window at 0x%x" % (end, reach, dest))
            else:
                ok("running kernel ends at 0x%x (0x%x with the decompressor and 1 MiB), below the window at 0x%x" % (end, reach, dest))


if __name__ == "__main__":
    main()
    if failures:
        print("FAIL (%d)" % len(failures))
        sys.exit(1)
    print("OK")
