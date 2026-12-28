#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# A VNC device with a certificate, on its standard input and output, for tests/emu_screens.sh:
# VeNCrypt 0.2, X509None, a screen of 640 by 480, of which it sends one whole picture after another.
# With the word rdp: a server with NLA, the login op with the password Rdp-Pass-1, then bytes in a picture's place.
import hashlib, hmac, os, ssl, struct, sys

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
into, out = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = ctx.wrap_bio(into, out, server_side=True)


def write(b):
    while b:
        b = b[os.write(1, b):]


def read(n):
    b = b""
    while len(b) < n:
        p = os.read(0, n - len(b))
        if not p:
            sys.exit(0)
        b += p
    return b


def over(f, *a):  # f over TLS
    while True:
        try:
            got = f(*a)
            write(out.read())
            return got
        except ssl.SSLWantReadError:
            write(out.read())
            p = os.read(0, 4096)
            if not p:
                sys.exit(0)
            into.write(p)


def tread(n):
    b = b""
    while len(b) < n:
        p = over(tls.read, n - len(b))
        if not p:
            sys.exit(0)
        b += p
    return b


def twrite(b):
    for i in range(0, len(b), 8192):
        over(tls.write, b[i:i + 8192])


def tlv(tag, b):
    n = len(b)
    return bytes([tag]) + (bytes([n]) if n < 128 else b"\x82" + struct.pack(">H", n)) + b


def der():  # one TSRequest as it comes
    h = tread(2)
    n = h[1]
    if n > 128:
        more = tread(n - 128)
        n = int.from_bytes(more, "big")
    return tread(n)


def rc4(key, b):
    s, j, i, out = list(range(256)), 0, 0, bytearray()
    for k in range(256):
        j = (j + s[k] + key[k % len(key)]) & 255
        s[k], s[j] = s[j], s[k]
    j = 0
    for c in b:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def mac(k, b):
    return hmac.new(k, b, "md5").digest()


def nla():
    m = der()
    m = m[m.index(b"NTLMSSP\0"):]
    info = bytes.fromhex("02000200440007000800") + bytes(8) + bytes(4)
    challenge = b"NTLMSSP\0" + struct.pack("<IHHI", 2, 0, 0, 56) + m[12:16] + b"SERVERch" + bytes(8) + struct.pack("<HHI", len(info), len(info), 56) + bytes(8) + info
    version = tlv(0xA0, b"\2\1\6")
    twrite(tlv(0x30, version + tlv(0xA1, tlv(0x30, tlv(0x30, tlv(0xA0, tlv(4, challenge)))))))
    m = der()
    nonce = m[m.rindex(b"\4\x20") + 2:]
    a = m[m.index(b"NTLMSSP\0"):]
    n, at = struct.unpack("<H2xI", a[20:28])
    nt = a[at:at + n]
    base = mac(mac(bytes.fromhex("7e1e3966504c862e31dc98c8f761cccb"), "OP".encode("utf-16le")), nt[:16])
    key = rc4(base, a[struct.unpack("<I", a[56:60])[0]:][:16])
    seal, sign = (hashlib.md5(key + b"session key to server-to-client " + w + b" key magic constant\0").digest() for w in (b"sealing", b"signing"))
    with open(sys.argv[1]) as f:
        cert = ssl.PEM_cert_to_DER_cert(f.read())
    i = cert.index(bytes.fromhex("3082010a02820101"))  # an RSA key of 2048 bits
    proof = hashlib.sha256(b"CredSSP Server-To-Client Binding Hash\0" + nonce[:32] + cert[i:i + 270]).digest()
    both = rc4(seal, proof + mac(sign, bytes(4) + proof)[:8])
    sealed = struct.pack("<I", 1) + both[32:] + bytes(4) + both[:32]
    twrite(tlv(0x30, version + tlv(0xA3, tlv(4, sealed))))
    der()  # the password


def rdp():
    want = read(19)[15]
    write(bytes.fromhex("030000130ed000000000000200080002000000" if want & 2 else "030000130ed000000000000200080001000000"))
    over(tls.do_handshake)
    if want & 2:
        nla()
    tread(8)
    line = os.urandom(8192)
    for _ in range(500):
        twrite(line)
    while tread(1):
        pass


if sys.argv[3:] == ["rdp"]:
    rdp()
write(b"RFB 003.008\n")
read(12)
write(bytes([1, 19]))
read(1)
write(bytes([0, 2]))
read(2)
write(bytes([0, 1]) + struct.pack(">I", 260))
read(4)
write(bytes([1]))
over(tls.do_handshake)
twrite(struct.pack(">I", 0))  # no login: accepted
tread(1)
twrite(struct.pack(">HH", 640, 480) + bytes([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]) + struct.pack(">I", 4) + b"desk")
line = os.urandom(640 * 4)
for _ in range(3):
    twrite(bytes([0, 0]) + struct.pack(">HHHHHi", 1, 0, 0, 640, 480, 0) + line * 480)
while tread(1):
    pass
