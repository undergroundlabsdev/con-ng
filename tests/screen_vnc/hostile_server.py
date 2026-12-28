#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""A VNC server that gives a viewer as much work as it can with few bytes: ADDRESS PORT MODEFILE.
The mode is read at each connection (hostile.py has what each should come to)."""
import os
import socket
import struct
import sys
import threading
import time
import zlib

W, H = 8192, 4320


def rect(x, y, w, h, enc):
    return struct.pack(">HHHHi", x, y, w, h, enc)


def update(n):
    return b"\0\0" + struct.pack(">H", n)


def zrle(w, h, z):
    run = b"\xff" * 16 + b"\x0f"  # 4096 points
    data = z.compress((b"\x82" + b"\0\0\0\xff\xff\xff" + b"\x80" + run) * (((w + 63) // 64) * ((h + 63) // 64))) + z.flush(zlib.Z_SYNC_FLUSH)
    return struct.pack(">I", len(data)) + data


def colours(w, h, z):  # tiles of sixteen colours: the most steps for a point
    data = z.compress((b"\x10" + bytes(48) + b"\x12" * 2048) * ((w // 64) * (h // 64))) + z.flush(zlib.Z_SYNC_FLUSH)
    return struct.pack(">I", len(data)) + data


def length(n):
    return bytes([n & 127 | 128, n >> 7 & 127 | 128, n >> 14])


def tight(w, h, z):
    data = z.compress(b"\x55" * (w * h * 3)) + z.flush(zlib.Z_SYNC_FLUSH)
    return b"\x00" + length(len(data)) + data


def part(kind, data):
    return b"\xff" + bytes([kind]) + struct.pack(">H", len(data) + 2) + data


def jpeg(w, h, passes, more=b""):
    """A grey progressive picture whose last pass comes again and again: 8192 x 4320 takes 74
    bytes and tens of milliseconds for each."""
    blocks = ((w + 7) // 8) * ((h + 7) // 8)
    again = part(0xda, b"\1\1\0\1\x3f\x10") + bytes(((blocks + 16383) // 16384 * 15 + 7) // 8)
    return (b"\xff\xd8" + more + part(0xdb, b"\0" + b"\1" * 64) + part(0xc2, struct.pack(">BHHB", 8, h, w, 1) + b"\1\x11\0") +
            part(0xc4, b"\0\1" + bytes(15) + b"\0") + part(0xc4, b"\x10\1" + bytes(15) + b"\xe0") +
            part(0xda, b"\1\1\0\0\0\1") + bytes((blocks + 7) // 8) + again * (passes - 1) + b"\xff\xd9")


def picture(w, h, data):  # as Tight sends one
    return rect(0, 0, w, h, 7) + b"\x90" + length(len(data)) + data


def messages(mode):
    z = zlib.compressobj(9)
    if mode == "zrle":
        while True:
            yield update(20) + b"".join(rect(0, 0, W, 4288, 16) + zrle(W, 4288, z) for _ in range(20))
    if mode == "colours":
        while True:
            yield update(20) + b"".join(rect(0, 0, W, 4288, 16) + colours(W, 4288, z) for _ in range(20))
    if mode == "hextile":  # each tile painted 255 times over
        tile = b"\x0e" + bytes(4) + b"\xff" * 4 + b"\xff" + b"\x00\xff" * 255
        while True:
            yield update(1) + rect(0, 0, W, H, 5) + tile * (W // 16 * (H // 16))
    if mode == "outside":
        yield update(1) + rect(0, 0, 65535, 65535, 16) + struct.pack(">I", 4) + b"\0\0\0\0"
    if mode == "size":
        yield update(1) + rect(0, 0, 65535, 65535, -223)
    if mode == "pointer":
        yield update(1) + rect(0, 0, 3000, 3000, -239) + bytes(3000 * 3000 * 4 + 375 * 3000)
    if mode == "sizes":
        while True:
            yield update(2) + rect(0, 0, W, H, -223) + rect(0, 0, W - 1, H, -223)
    if mode == "fill":
        while True:
            yield update(60000) + b"".join(rect(0, 0, W, H, 7) + bytes([0x80, i & 255, i >> 8, 9]) for i in range(60000))
    if mode == "copy":
        while True:
            yield update(60000) + (rect(1, 1, W - 1, H - 1, 1) + bytes(4)) * 60000
    if mode == "rre":
        yield update(1) + rect(0, 0, W, H, 2) + struct.pack(">I", 4000000000) + bytes(4)
        while True:
            yield b"".join(bytes([i & 255, i >> 8, 0, 0]) + struct.pack(">HHHH", 0, 0, W, H) for i in range(5000))
    if mode == "tight":
        while True:
            yield update(20) + b"".join(rect(0, 0, W, H, 7) + tight(W, H, z) for _ in range(20))
    if mode == "none":  # a picture that is none, and what then waits for it
        yield update(60000) + picture(W, H, bytes(100))
        while True:
            yield rect(0, 0, W, H, 7) + tight(W, H, z)
    if mode == "broken":  # one that only its decoder finds out
        yield update(2) + picture(64, 64, jpeg(64, 64, 2).replace(b"\xff\xdb\0\x43\0", b"\xff\xdb\0\x43\x3f")) + rect(0, 0, 9, 9, 2) + struct.pack(">I", 4000000000) + bytes(4)
        while True:
            yield bytes(12) * 10000
    if mode == "queue":  # large pictures, and all that waits behind them
        yield update(60000)
        while True:
            yield picture(W, H, jpeg(W, H, 12)) + rect(0, 0, W, H, 7) + tight(W, H, z)
    if mode == "scans":  # minutes to decode
        yield update(1) + picture(W, H, jpeg(W, H, 13000))
    if mode == "scan21":  # the same with the encoding JPEG
        yield update(1) + rect(0, 0, W, H, 21) + jpeg(W, H, 13000)
    if mode == "passes":  # the most that a picture may have
        while True:
            yield update(1) + picture(W, H, jpeg(W, H, 12))
    if mode == "honest":  # as libjpeg makes them, beside other drawing
        while True:
            yield update(3) + picture(640, 480, jpeg(640, 480, 10)) + rect(0, 0, 300, 200, 21) + jpeg(300, 200, 10) + rect(0, 0, 64, 64, 2) + struct.pack(">I", 0) + bytes(4)
            time.sleep(0.2)
    if mode == "larger":  # a picture larger than its place
        yield update(1) + picture(16, 16, jpeg(4000, 4000, 2))
    if mode == "tables":  # remembered, and copied into each picture after it
        yield update(60000) + rect(0, 0, 8, 8, 21) + jpeg(8, 8, 2, part(0xdb, (b"\0" + b"\1" * 64) * 1000) * 8)
        bare = jpeg(8, 8, 2)
        bare = bare[:2] + bare[2 + 69:]
        while True:
            yield (rect(0, 0, 8, 8, 21) + bare) * 100
    if mode == "png":  # interlaced, 16 bits
        chunk = lambda k, b: struct.pack(">I", len(b)) + k + b + struct.pack(">I", zlib.crc32(k + b))
        z = zlib.compressobj(9)
        body = b"".join(z.compress(bytes(8 * W + 1)) for _ in range(2 * H)) + z.flush()
        png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 16, 6, 0, 0, 1)) + chunk(b"IDAT", body) + chunk(b"IEND", b"")
        while True:
            yield update(1) + rect(0, 0, W, H, -260) + b"\xa0" + length(len(png)) + png
    if mode == "segments":  # a JPEG of parts without an end
        yield update(1) + rect(0, 0, W, H, 21)
        while True:
            yield b"\xff\xd0" * 500000
    if mode == "scan":  # one part without an end
        yield update(1) + rect(0, 0, W, H, 21) + jpeg(W, H, 2)[:-2]
        while True:
            yield b"\xff\0" * 500000
    if mode == "rrequeue":  # a picture that is none, then one of endless parts that wait for it
        yield update(2) + picture(16, 16, bytes(100)) + rect(0, 0, W, H, 2) + struct.pack(">I", 4000000000) + bytes(4)
        while True:
            yield (bytes(4) + struct.pack(">HHHH", 1, 1, 1, 1)) * 100000
    if mode == "small":  # small on the screen, large in bytes
        big = picture(1, 1, jpeg(1, 1, 2, part(0xe5, bytes(65000)) * 60))
        while True:
            yield update(60000) + big * 100
    if mode == "h264":  # not offered: parts without a key frame
        n = 500000
        yield update(1) + rect(0, 0, W, H, 50) + struct.pack(">II", n * 4, 0) + b"\0\0\1\1" * n
    if mode == "copied":  # an honest server: somebody copies a long text there, and the picture goes on
        yield b"\3\0\0\0" + struct.pack(">I", 1500000) + b"x" * 1500000
        for i in range(1000):
            yield update(1) + rect(0, 0, W, H, 2) + struct.pack(">I", 0) + (b"\xff\xff\xff\0" if i & 1 else bytes(4))
            time.sleep(0.5)
    if mode == "text":
        yield b"\3\0\0\0" + struct.pack(">I", 0x7fffffff)
    while True:
        time.sleep(1)


def one(c):
    try:
        c.sendall(b"RFB 003.008\n")
        c.recv(12)
        c.sendall(b"\1\1")
        c.recv(1)
        c.sendall(b"\0\0\0\0")
        c.recv(1)
        c.sendall(struct.pack(">HH", W, H) + bytes([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]) + struct.pack(">I", 4) + b"desk")
        threading.Thread(target=lambda: [None for _ in iter(lambda: c.recv(4096), b"")], daemon=True).start()
        time.sleep(1)
        for m in messages(open(sys.argv[3]).read()):
            c.sendall(m)
    except OSError:
        pass


s = socket.create_server((sys.argv[1], int(sys.argv[2])))
while True:
    threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
