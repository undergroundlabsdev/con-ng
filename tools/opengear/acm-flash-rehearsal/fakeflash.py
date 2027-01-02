#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""A copy of the ACM7000's flash for the rehearsal, as a file that holds the complement of every byte (an erased
block is a hole), as fakenand (mkk.sh) reads it.

fakeflash.py make OUT IMAGE_1 [CONFIG_1 [IMAGE_2]]   Opengear's five volumes, as on the unit but for nvlog's contents
fakeflash.py boot FLASH OUTDIR                       what the boot loader of 2011 does at a start: the volume called image_1,
                                                     its 3 MB. Says which volume and what is in it
fakeflash.py table FLASH COPY HOW                    damages copy 1 or 2 of UBI's volume table: garbage, or missing (erased)
fakeflash.py tables FLASH                            says whether both copies are there and right
fakeflash.py sums FLASH                              a checksum of volumes 0, 1, 2 and 4
fakeflash.py last FLASH                              were the chip's last 8 blocks left alone? (sums and boot look too)

The chip as it is: 2048 blocks, three bad ones; the last 8 are kept for the bad block tables, which are in the last two,
and the six before them are erased (no header of UBI's). The boot loader and Opengear's kernel never look there for UBI.
"""
import hashlib, os, struct, subprocess, sys, zlib

PEB, VIDOFF, DATA, LEB = 2097152, 8192, 16384, 2080768
N = 2048
BAD = (90, 91, 511)
LAST = range(N - 8, N)  # the boot loader's descriptors: LASTBLOCK, 8 blocks
NOT = set(BAD) | set(LAST)
LAYOUT = 0x7FFFEFFF
crc = lambda b: ~zlib.crc32(b) & 0xFFFFFFFF
inv = lambda b: (int.from_bytes(b, "little") ^ ((1 << 8 * len(b)) - 1)).to_bytes(len(b), "little")
VOLS = [("config_1", 33), ("config_2", 33), ("image_1", 130), ("image_2", 130), ("nvlog", 1549)]


def ec(n):
    h = b"UBI#" + bytes([1, 0, 0, 0]) + struct.pack(">QIII", n, VIDOFF, DATA, int(os.environ.get("SEQ", "0x1234567"), 0)) + bytes(32)
    return h + struct.pack(">I", crc(h))


def vid(vol, lnum, sq, compat=0):
    h = b"UBI!" + bytes([1, 1, 0, compat]) + struct.pack(">II", vol, lnum) + bytes(4) + struct.pack(">IIII", 0, 0, 0, 0) + bytes(4) + struct.pack(">Q", sq) + bytes(12)
    return h + struct.pack(">I", crc(h))


def table():
    t = b""
    for i in range(128):
        if i < len(VOLS):
            name, n = VOLS[i]
            r = struct.pack(">IIIBBH", n, 1, 0, 1, 0, len(name)) + name.encode().ljust(128, b"\0") + bytes(24)
        else:
            r = bytes(168)
        t += r + struct.pack(">I", crc(r))
    return t


def bbt(mark):
    """A bad block table: two bits a block. (Its mark is beside the page on the chip; here it is behind it.)"""
    t = bytearray(b"\xff" * 8192)
    for b in BAD:
        t[b >> 2] &= ~(3 << 2 * (b & 3))
    return bytes(t) + mark + b"\x01"


def last(name):
    """What was written or erased in the chip's last 8 blocks."""
    r = []
    with open(name, "rb") as f:
        for p in LAST:
            f.seek(p * PEB)
            b = f.read(PEB)
            want = inv(bbt(b"MVBbt0" if p == N - 1 else b"1tbBVM")) if p >= N - 2 else b""
            if b != want + bytes(PEB - len(want)):
                r.append(p)
    return r


def make(out, *files):
    n = N
    with open(out, "wb") as f:
        f.truncate(n * PEB)
        peb, sq = 0, 1

        def put(vol, lnum, data, compat=0):
            nonlocal peb, sq
            while peb in NOT:
                peb += 1
            f.seek(peb * PEB)
            f.write(inv(ec(3)))
            f.seek(peb * PEB + VIDOFF)
            f.write(inv(vid(vol, lnum, sq, compat)))
            f.seek(peb * PEB + DATA)
            f.write(inv(data))
            peb += 1
            sq += 1

        for i in (0, 1):
            put(LAYOUT, i, table(), 5)
        for vol, name in zip((2, 0, 3), files):
            d = subprocess.run(["zcat", name], check=True, capture_output=True).stdout if name != "-" else b""
            for i in range(0, len(d), LEB):
                b = d[i:i + LEB].rstrip(b"\xff")
                if b:
                    put(vol, i // LEB, b + b"\xff" * (-len(b) % 8192))
        while peb < n:
            if peb not in NOT:
                f.seek(peb * PEB)
                f.write(inv(ec(3)))
            peb += 1
        for p, mark in ((N - 1, b"MVBbt0"), (N - 2, b"1tbBVM")):
            f.seek(p * PEB)
            f.write(inv(bbt(mark)))


def layout(name):
    """{leb: peb} of the newest copies of the volume table."""
    best = {}
    with open(name, "rb") as f:
        for p in range(os.path.getsize(name) // PEB):
            f.seek(p * PEB + VIDOFF)
            h = inv(f.read(64))
            if p in NOT or h[:4] != b"UBI!" or crc(h[:60]) != struct.unpack(">I", h[60:])[0]:
                continue
            vol, lnum = struct.unpack(">II", h[8:16])
            sq = struct.unpack(">Q", h[40:48])[0]
            if vol == LAYOUT and (lnum not in best or best[lnum][0] < sq):
                best[lnum] = (sq, p)
    return {k: v[1] for k, v in best.items()}


def table_damage(name, copy, how):
    p = layout(name)[int(copy) - 1]
    with open(name, "r+b") as f:
        if how == "missing":
            f.seek(p * PEB)
            f.write(bytes(PEB))
        else:
            f.seek(p * PEB + DATA)
            f.write(os.urandom(8192))


def tables(name):
    t = {}
    with open(name, "rb") as f:
        for lnum, p in layout(name).items():
            f.seek(p * PEB + DATA)
            b = inv(f.read(128 * 172))
            ok = all(crc(b[i:i + 168]) == struct.unpack(">I", b[i + 168:i + 172])[0] for i in range(0, 128 * 172, 172))
            t[lnum] = b if ok else None
    print("both right" if t.get(0) and t.get(0) == t.get(1) else "NOT both right")


def scan(name):
    """{(vol, leb): peb} of the newest copies, and the volume table."""
    f = open(name, "rb")
    best = {}
    for p in range(os.path.getsize(name) // PEB):
        if p in NOT:
            continue
        f.seek(p * PEB)
        e = inv(f.read(64))
        f.seek(p * PEB + VIDOFF)
        h = inv(f.read(64))
        if e[:4] != b"UBI#" or crc(e[:60]) != struct.unpack(">I", e[60:])[0]:
            continue
        if h[:4] != b"UBI!" or crc(h[:60]) != struct.unpack(">I", h[60:])[0]:
            continue
        vol, lnum = struct.unpack(">II", h[8:16])
        size, _, _, dcrc = struct.unpack(">IIII", h[20:36])
        sq = struct.unpack(">Q", h[40:48])[0]
        if h[6]:  # copied by UBI: only good if its data are
            f.seek(p * PEB + DATA)
            if crc(inv(f.read(size))) != dcrc:
                continue
        if (vol, lnum) not in best or best[vol, lnum][0] < sq:
            best[vol, lnum] = (sq, p)

    def read(vol, at, n):
        r = b""
        while n:
            k = min(n, LEB - at % LEB)
            if (vol, at // LEB) in best:
                f.seek(best[vol, at // LEB][1] * PEB + DATA + at % LEB)
                r += inv(f.read(k))
            else:
                r += b"\xff" * k
            at, n = at + k, n - k
        return r

    vols = None
    for lnum in (0, 1):
        t, ok = read(LAYOUT, lnum * LEB, 128 * 172), {}
        for i in range(128):
            r = t[i * 172:i * 172 + 172]
            if crc(r[:168]) != struct.unpack(">I", r[168:])[0]:
                ok = None
                break
            n, _, _, _, upd, ln = struct.unpack(">IIIBBH", r[:16])
            if n:
                ok[i] = (r[16:16 + ln].decode(), n, upd)
        if ok is not None:
            vols = ok
            break
    return vols, read, best


def boot(name, out):
    if last(name):
        sys.exit(f"DEAD: the last 8 blocks were written or erased: {last(name)}")
    vols, read, _ = scan(name)
    if vols is None:
        sys.exit("DEAD: no volume table")
    hit = [i for i, v in vols.items() if v[0] == "image_1"]
    if len(hit) != 1:
        sys.exit(f"DEAD: image_1 is {hit}")
    v = hit[0]
    if vols[v][2]:
        sys.exit(f"DEAD: volume {v} is marked as half written")
    h = read(v, 0, 1024)
    if h[:4] != b"\x45\x3d\xcd\x28":
        sys.exit(f"DEAD: volume {v} has no magic")
    at = struct.unpack("<I", h[4:8])[0]
    k = read(v, at, 0x300000)
    names = " ".join(f"{i}={x[0]}{'!' if x[2] else ''}" for i, x in sorted(vols.items()))
    if h[512:518] != b"con-ng":
        z = k[0x24:0x28] == b"\x18\x28\x6f\x01"
        print(f"FACTORY volume {v} zImage={z} [{names}]")
        return
    off, n, load = struct.unpack("<III", k[0x800 - 12:0x800])
    z = struct.unpack("<I", k[0x800 + 0x2C:0x800 + 0x30])[0]
    os.makedirs(out, exist_ok=True)
    open(out + "/early.xz", "wb").write(k[off:off + n])
    open(out + "/dtb", "wb").write(k[0x800 + z:off])
    open(out + "/zImage", "wb").write(k[0x800:0x800 + z])
    print(f"CONNG volume {v} early={n} zImage={z} [{names}]")


def sums(name):
    if last(name):
        print(f"LAST BLOCKS TOUCHED: {last(name)}")
        return
    vols, read, best = scan(name)
    h = hashlib.sha256()
    for v in (0, 1, 2, 4):
        for i in range(vols[v][1]):
            h.update(read(v, i * LEB, LEB) if (v, i) in best else b"empty")
    print(h.hexdigest())


if __name__ == "__main__":
    {"make": make, "boot": boot, "sums": sums, "table": table_damage, "tables": tables, "last": lambda f: print(f"LAST BLOCKS TOUCHED: {last(f)}" if last(f) else "last 8 blocks untouched")}[sys.argv[1]](*sys.argv[2:])
