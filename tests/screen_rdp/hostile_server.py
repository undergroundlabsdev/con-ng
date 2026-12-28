#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""An RDP server that lets everybody in and gives the viewer as much work as it can with few bytes:
ADDRESS PORT MODEFILE FOLDER. It says what FreeRDP's server once said (tools/ironrdp/tests), and
then its own. The mode is read at each connection (../screen_vnc/hostile.py has what each comes to)."""
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

here = os.path.dirname(os.path.abspath(__file__))
SAID = open(here + "/../../tools/ironrdp/tests/shadow-gfx.bin", "rb").read()
KEY, CERT = sys.argv[4] + "/hostile.key", sys.argv[4] + "/hostile.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", KEY, "-out", CERT, "-days", "2", "-subj", "/CN=hostile"],
               check=True, stderr=subprocess.DEVNULL)


def size(b, at):
    if b[at] == 3:
        return struct.unpack(">H", b[at + 2:at + 4])[0]
    return b[at + 1] if b[at + 1] < 128 else (b[at + 1] & 127) << 8 | b[at + 2]


end = 0
while end + 4 <= len(SAID) and end + size(SAID, end) <= len(SAID):
    end += size(SAID, end)
SAID = SAID[19:end]  # whole messages, without the answer to the request
at = SAID.index(b"\x0d\0\x58\0") + 4  # what input the server takes; 0x10: letters
DEAF = SAID[:at] + bytes([SAID[at] & ~0x10]) + SAID[at + 1:]
at = SAID.index(b"Microsoft::Windows::RDS::Graphics\0")
GFX = SAID[at - 1]  # the number that the pictures' channel has in it


def mcs(channel, b):
    b = b"\2\xf0\x80\x68\0\5" + struct.pack(">H", channel) + b"\x70" + struct.pack(">H", len(b) | 0x8000) + b
    return b"\3\0" + struct.pack(">H", len(b) + 4) + b


def static(b):
    return mcs(0x3ec, struct.pack("<II", len(b), 3) + b)


def graphics(b):  # one message of the pictures' channel, in as many as it takes
    if len(b) < 1400:
        return static(bytes([0x30, GFX]) + b)
    out = static(bytes([0x28, GFX]) + struct.pack("<I", len(b)) + b[:1400])
    return out + b"".join(static(bytes([0x30, GFX]) + b[i:i + 1400]) for i in range(1400, len(b), 1400))


def plain(b):  # not packed
    return graphics(b"\xe0\4" + b)


def command(kind, b):
    return struct.pack("<HHI", kind, 0, len(b) + 8) + b


def surface(n, w, h):
    return command(9, struct.pack("<HHHB", n, w, h, 0x20))


def fill(n, count, w, h):
    return command(4, struct.pack("<HIH", n, 0xffffffff, count) + struct.pack("<HHHH", 0, 0, w, h) * count)


def many(message, segments, n=65520):  # the same 12 bytes over and over, n in each segment
    bits = lambda v, k: format(v, f"0{k}b")
    match = lambda c: "10001" + bits(12, 5) + "1" * (c.bit_length() - 2) + "0" + bits(c - (1 << c.bit_length() - 1), c.bit_length() - 1)
    out = b""
    for i in range(segments):
        s = match(n) if i else "".join("0" + bits(b, 8) for b in message) + match(n - 12)
        rest = -len(s) % 8
        s += "0" * rest
        one = b"\x24" + bytes(int(s[k:k + 8], 2) for k in range(0, len(s), 8)) + bytes([rest])
        out += struct.pack("<I", len(one)) + one
    return b"\xe1" + struct.pack("<HI", segments, n * segments) + out


def noise(k):  # a mouse pointer of 80 x 80
    w = 80
    b = struct.pack("<HHHHHHHH", 32, k, 5, 5, w, w, w * 10, w * w * 4) + os.urandom(w * w * 4) + bytes(w * 10)
    return fast(11, b)


def fast(code, b):  # a message of the short kind
    b = bytes([code]) + struct.pack("<H", len(b)) + b
    return b"\0" + struct.pack(">H", len(b) + 3 | 0x8000) + b


def desktop(w, h):
    return command(14, (struct.pack("<III", w, h, 1) + struct.pack("<iiiiI", 0, 0, w - 1, h - 1, 1)).ljust(332, b"\0"))


def error(n):  # the server's reason, then its end
    b = struct.pack("<IBBHBBH", 0x000103ee, 0, 1, 8 + 4 - 4, 0x2f, 0, 0) + struct.pack("<I", n)
    return mcs(0x3eb, struct.pack("<HHH", len(b) + 6, 0x17, 0x3ea) + b) + b"\3\0\0\x09\2\xf0\x80\x21\x80"


def messages(mode):
    if mode == "fill":  # half a minute and more in one call
        yield plain(surface(77, 8192, 4096))
        yield plain(fill(77, 150, 8192, 4096))
    if mode == "fills":  # much work, but in pieces: slow, and nobody else is
        yield plain(surface(77, 4096, 4096))
        while True:
            yield plain(fill(77, 4, 4096, 4096))
            time.sleep(0.05)
    if mode == "frames":  # packed, about 250 MB of ends of frames
        yield graphics(many(command(12, struct.pack("<I", 1)), 3800))
    if mode == "surfaces":  # more memory than it gets
        yield plain(b"".join(surface(100 + i, 8192, 4096) + fill(100 + i, 1, 8192, 4096) for i in range(40)))
    if mode == "pointers":  # four of noise, and then only their numbers
        yield b"".join(noise(k) for k in range(4))
        while True:
            yield b"".join(fast(10, struct.pack("<H", k % 4)) for k in range(20))
            time.sleep(0.02)
    if mode == "changing":
        while True:
            for w, h in (2560, 1600), (2560, 1592):
                yield plain(desktop(w, h) + surface(90, w, h) + command(15, struct.pack("<HHII", 90, 0, 0, 0)) + command(11, struct.pack("<II", 0, 7)) +
                            fill(90, 1, w, h) + command(12, struct.pack("<I", 7)) + command(10, struct.pack("<H", 90)))
                time.sleep(0.05)
    if mode == "answers":  # 63,800 bytes for each few, to a server that does not read them
        few = graphics(many(command(12, struct.pack("<I", 1)), 1, 1450 * 12))
        while True:
            yield few
            time.sleep(0.09)
    if mode == "rubbish":
        yield b"\3\0\0\x20" + b"\xff" * 28
    if mode == "taken":
        yield error(5)
    if mode == "closed":
        return
    while True:
        time.sleep(1)


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)


def one(c):
    hold = threading.Event()  # set: what comes is read
    hold.set()
    try:
        n = c.recv(4, socket.MSG_WAITALL)
        c.recv(size(n, 0) - 4, socket.MSG_WAITALL)
        c.sendall(b"\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\0\x08\0\1\0\0\0")
        c = ctx.wrap_socket(c, server_side=True)
        first = c.recv(1)  # the viewer speaks: its login is done
        mode = open(sys.argv[3]).read()
        keep = open(sys.argv[4] + "/typed", "wb", buffering=0) if mode in ("typed", "notext") else None  # what the viewer sends (paste.py)
        if keep:
            keep.write(first)
        threading.Thread(target=lambda: [keep and keep.write(b) for b in iter(lambda: hold.wait() and c.recv(4096), b"")], daemon=True).start()
        c.sendall(DEAF if mode == "notext" else SAID)
        time.sleep(3)
        if mode == "answers":
            hold.clear()
        for m in messages(mode):
            c.sendall(m)
        c.shutdown(socket.SHUT_RDWR)  # (close() alone waits for the thread that reads)
        c.close()
    except OSError:
        pass


s = socket.create_server((sys.argv[1], int(sys.argv[2])))
while True:
    threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
