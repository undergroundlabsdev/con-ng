#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The master key's shared vectors (v1.json), made by a third implementation (Python's
cryptography), so that the Go and the C code are held against something that is neither.
The key in them is published here: it is no unit's.

Usage: python3 -I make.py > v1.json"""
import base64
import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MASTER = bytes(range(0x40, 0x60))
OTHER = bytes(range(0x80, 0xA0))
NUMBER = struct.pack(">H", 1) + bytes.fromhex("a1b2c3d4e5f6")
NUMBER2 = struct.pack(">H", 2) + bytes.fromhex("0102030405ff")


def settings(master, number):
    return HKDF(hashes.SHA384(), 32, b"con-ng master key 1", b"console settings " + number.hex().encode()).derive(master)


def aad(number, kind, bind):
    texts = [b"con-ng sealed 1", number.hex().encode(), kind.encode()] + [b.encode() for b in bind]
    return b"".join(struct.pack(">I", len(t)) + t for t in texts)


def seal(master, number, kind, bind, nonce, plain):
    ct = AESGCM(settings(master, number)).encrypt(nonce, plain, aad(number, kind, bind))
    return "con-ng:1:%s:%s" % (number.hex(), base64.b64encode(nonce + ct).decode())


def key(master, number):
    b = b"CONNGKEY" + number + master
    return b + hashlib.sha384(b).digest()


identity = (b"con-ng was here\0" + bytes([1, 1]) + bytes(6) + bytes(range(0xE0, 0xF0))
            + struct.pack(">Q", 1766534400) + b"test-1".ljust(32, b"\0")
            + b"SLC16".ljust(32, b"\0") + bytes.fromhex("020000000001") + bytes.fromhex("020000000002") + bytes(84))
identity += hashlib.sha384(identity).digest()
record = identity + key(MASTER, NUMBER) * 2
assert len(record) == 448

cases = [
    ("system-password", ["101", "192.0.2.7", "22", "admin", "SHA256:abc", "ssh"], b"correct horse battery staple"),
    ("system-password", ["102", "192.0.2.7", "22", "", "", "telnet"], b""),
    ("offbox-password", ["backup@192.0.2.9:22"], "p\u00e4ss \u2603 \"quoted\" \n".encode()),
    ("aaa-client-key", ["00" * 48], bytes(range(256)) * 20),
    ("snmp-auth", ["80001f8804"], b"\0"),
    ("users-key", ["ab" * 48], bytes(range(32))),
    ("ups-password", ["192.0.2.9", "3493", "monitor", "ups"], b"fixture password"),
    ("wifi-password", ["con-ng"], b"fixture password"),
    ("system-password", ["103", "192.0.2.7", "3389", "admin", "SHA384:abc", "rdp/nla/new", "LAB"], b"fixture password"),
    ("ldap-bind", ["ldaps", "ldap1.example.com:636,192.0.2.9:636", "ldap.example.com", "cn=reader,dc=example,dc=com"], b"fixture password"),
]
values = []
for i, (kind, bind, plain) in enumerate(cases):
    nonce = hashlib.sha256(b"nonce %d" % i).digest()[:12]
    values.append({"kind": kind, "bind": bind, "nonce": nonce.hex(), "plain": base64.b64encode(plain).decode(),
                   "sealed": seal(MASTER, NUMBER, kind, bind, nonce, plain)})

kind, bind, plain = cases[0]
good = values[0]["sealed"]
head, body = good.rsplit(":", 1)
raw = bytearray(base64.b64decode(body))


def body_of(b):
    return head + ":" + base64.b64encode(bytes(b)).decode()


def flip(at):
    b = bytearray(raw)
    b[at] ^= 1
    return body_of(b)


refused = [{"why": w, "error": e, "kind": k, "bind": b, "sealed": s} for w, e, k, b, s in [
    ("another host", "damaged", kind, [bind[0], "192.0.2.8"] + bind[2:], good),
    ("another kind", "damaged", "offbox-password", bind, good),
    ("a text moved over a border", "damaged", kind, ["1011", "92.0.2.7"] + bind[2:], good),
    ("another protocol", "damaged", kind, bind[:-1] + ["telnet"], good),
    ("one text less", "damaged", kind, bind[:-1], good),
    ("nonce changed", "damaged", kind, bind, flip(0)),
    ("text changed", "damaged", kind, bind, flip(12)),
    ("tag changed", "damaged", kind, bind, flip(-1)),
    ("cut", "damaged", kind, bind, body_of(raw[:-1])),
    ("shorter than nonce and tag", "damaged", kind, bind, body_of(raw[:27])),
    ("empty", "damaged", kind, bind, head + ":"),
    ("no padding", "damaged", kind, bind, good.rstrip("=")),
    ("a line break in it", "damaged", kind, bind, good[:60] + "\n" + good[60:]),
    ("text after it", "damaged", kind, bind, good + " "),
    ("another version", "damaged", kind, bind, good.replace("con-ng:1:", "con-ng:2:")),
    ("key number in capitals", "damaged", kind, bind, good.replace(NUMBER.hex(), NUMBER.hex().upper())),
    ("another unit's key", "other key", kind, bind, seal(OTHER, NUMBER2, kind, bind, bytes(12), plain)),
    ("this key's number, another key", "damaged", kind, bind, seal(OTHER, NUMBER, kind, bind, bytes(12), plain)),
    ("clear text", "damaged", kind, bind, "correct horse"),
]]
assert good.endswith("="), "the case without padding needs some"

print(json.dumps({
    "comment": "Made by make.py. The key is published: it is no unit's.",
    "master": MASTER.hex(), "number": NUMBER.hex(), "settings": settings(MASTER, NUMBER).hex(),
    "identity": {"make": 1, "uuid": bytes(range(0xE0, 0xF0)).hex(), "born": 1766534400, "version": "test-1",
                 "model": "SLC16", "mac1": "020000000001", "mac2": "020000000002"},
    "record": record.hex(), "values": values, "refused": refused}, indent=1))
