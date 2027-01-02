#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The two files the ACM7000's boot loader starts with gofsk (from RAM) and gofsk_ubi (from the flash).

make-image.py ram STUB ZIMAGE DTB CPIO.XZ OUT
make-image.py flash STUB ZIMAGE DTB SQUASHFS EARLY.CPIO.XZ VERSION MARKS OUT

    0          45 3d cd 28          the cramfs magic: gofsk skips a "file system" of
    4          length               this many bytes from the start (little-endian) to find the kernel
    8          the system
    then       STUB + zImage + DTB  at most 3 MB: what is copied to 0x8000 and started. The stub is
                                    boot-stub.S, 2 KB
    last 4     checksum             of every byte before them, big-endian; gofsk checks it, gofsk_ubi does not

ram: the system is the initial file system, and the device tree says where it is (network
recovery loads the image at 0x2000000). Its console is port 1.

flash: the system is a SquashFS at 4096, and what it is stands in text at 512 (con-ubi reads it), with a line for
each of MARKS: reads-sealed-1, that it reads logins encrypted with the master key (key-form asks); joins-1, that
it can use the two network sockets as one (con-update asks). The boot loader copies only the 3 MB:
behind the device tree there is a small file system with con-ubi as /init, which finds the volume and mounts the system. The stub puts it where the device tree says. No
console on a port: all four are for devices.

The boot loader tells the kernel nothing it can use: the device tree says it all.
"""
import struct
import subprocess
import sys

LOAD = 0x2000000
KERNEL_MAX = 0x300000
STUB = 0x800  # boot-stub.S: ZOFF
SYSOFF = 4096  # con-ubi.c
FLASH_ARGS = "ubi.mtd=ubi marvell_nand.allow_write=1"


def checksum(data):
    s = sum(data)
    s = (s >> 16) + (s & 0xFFFF)
    s = (s >> 16) + (s & 0xFFFF)
    return s


def pad(data, n):
    return data + bytes(-len(data) % n)


def read(name):
    with open(name, "rb") as f:
        return f.read()


def write(name, data):
    with open(name, "wb") as f:
        f.write(data)


def tree(dtb, out, start, end, args=None):
    write(out, read(dtb))
    put = lambda *a: subprocess.run(["fdtput", *a], check=True)
    put("-t", "x", out, "/chosen", "linux,initrd-start", f"{start:x}")
    put("-t", "x", out, "/chosen", "linux,initrd-end", f"{end:x}")
    if args:
        was = subprocess.run(["fdtget", out, "/chosen", "bootargs"], check=True, capture_output=True, text=True).stdout.split()
        put("-t", "s", out, "/chosen", "bootargs", " ".join([w for w in was if not w.startswith("console=ttyS0")] + [args]))
    return read(out)


def parts(stub, zimage):
    if len(stub) != STUB or stub[-12:] != bytes(12):
        raise SystemExit(f"make-image: the stub is {len(stub)} bytes, not {STUB}, or has no place for the three words")
    if zimage[0x24:0x28] != b"\x18\x28\x6f\x01" or struct.unpack("<I", zimage[0x2C:0x30])[0] != len(zimage):
        raise SystemExit("make-image: not a zImage, or not its whole length")


def whole(before, kernel):
    # The four checksum bytes are inside what is copied when the kernel is that long.
    if len(kernel) + 4 > KERNEL_MAX:
        raise SystemExit(f"make-image: the kernel's part is {len(kernel)} bytes; the boot loader takes {KERNEL_MAX - 4}")
    body = pad(before + kernel, 4)
    return body + struct.pack(">I", checksum(body))


def ram(stub, zimage, dtb, system, out):
    stub, zimage, system = read(stub), read(zimage), read(system)
    parts(stub, zimage)
    t = tree(dtb, out + ".dtb", LOAD + 8, LOAD + 8 + len(system))
    system = pad(system, 4)
    made = whole(b"\x45\x3d\xcd\x28" + struct.pack("<I", 8 + len(system)) + system, stub + zimage + t)
    write(out, made)
    print(f"{out}: {len(made)} bytes, system {len(system)}, kernel {len(zimage)}")


def flash(stub, zimage, dtb, system, early, version, marks, out):
    stub, zimage, system, early = read(stub), read(zimage), read(system), pad(read(early), 4)
    parts(stub, zimage)
    if system[:4] != b"hsqs" or "\n" in version or not 0 < len(version) < 100:
        raise SystemExit("make-image: not a SquashFS, or no version")
    marks = "".join(f"{m}\n" for m in marks.split())
    t = pad(tree(dtb, out + ".dtb", LOAD, LOAD + len(early), FLASH_ARGS), 4)
    zimage_t = zimage + t
    at = STUB + len(zimage_t)
    if at % 4:
        raise SystemExit("make-image: the zImage's length is no multiple of 4")
    stub = stub[:-12] + struct.pack("<III", at, len(early), LOAD)
    start = SYSOFF + len(pad(system, 4096))
    kernel = stub + zimage_t + early
    used = len(kernel)
    # Always the whole of what the boot loader reads: it never comes to a block that was not written.
    if used > KERNEL_MAX - 4:
        raise SystemExit(f"make-image: the kernel's part is {used} bytes; the boot loader takes {KERNEL_MAX - 4}")
    kernel = kernel.ljust(KERNEL_MAX - 4, b"\0")
    total = start + KERNEL_MAX
    text = f"con-ng ACM7000 flash image 1\nversion {version}\nsystem {SYSOFF} {len(system)}\nsize {total}\n{marks}".encode()
    head = b"\x45\x3d\xcd\x28" + struct.pack("<I", start)
    head = head.ljust(512, b"\0") + text
    made = whole(head.ljust(SYSOFF, b"\0") + pad(system, 4096), kernel)
    if len(made) != total:
        raise SystemExit("make-image: the length is not what was reckoned")
    write(out, made)
    print(f"{out}: {total} bytes, system {len(system)}, kernel's part {used} of {KERNEL_MAX - 4}")


if __name__ == "__main__":
    n = {"ram": 7, "flash": 10}.get(sys.argv[1] if len(sys.argv) > 1 else "")
    if len(sys.argv) != n:
        raise SystemExit(__doc__)
    {"ram": ram, "flash": flash}[sys.argv[1]](*sys.argv[2:])
