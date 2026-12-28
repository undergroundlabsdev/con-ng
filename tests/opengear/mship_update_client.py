#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""con-uplink's part of test_web_update.sh's case mothership: one request to the console service's
mothership socket a run, as msockd.h has them.

  offer JOB FILE        the job, with FILE's size and SHA-256
  image JOB FILE        the image in the link's frames, never more than 64 KiB of it not confirmed
  start JOB STEP | ask JOB | drop JOB

Prints the answer's line; for an image "done after N taken" or the reason. The socket is SOCK.
"""
import hashlib
import json
import os
import select
import socket
import struct
import sys

SOCK = os.environ["SOCK"]


def ask(request):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(280)
    s.connect(SOCK)
    s.sendall(json.dumps(request).encode() + b"\n")
    line = b""
    while not line.endswith(b"\n"):
        got = s.recv(1)
        if not got:
            break
        line += got
    return s, line.decode().strip()


def image(job, path):
    s, line = ask({"op": "update-image", "kind": "image", "update": {"job": job}})
    if line != '{"ok":true}':
        return line
    with open(path, "rb") as f:
        data = f.read()
    sent = taken = 0
    out, raw = b"", b""
    ended = False
    while True:
        while sent < len(data) and sent - taken + 16384 <= 65536:
            piece = data[sent:sent + 16384]
            out += struct.pack(">BH", 0, len(piece)) + piece
            sent += len(piece)
        if sent == len(data) and not ended:
            ended = True
            out += b"\3\0\0"
        r, w, _ = select.select([s], [s] if out else [], [], 120)
        if not r and not w:
            return "silent"
        if w:
            out = out[s.send(out[:65536]):]
        if r:
            got = s.recv(65536)
            raw += got
            while len(raw) >= 3 and len(raw) >= 3 + struct.unpack(">H", raw[1:3])[0]:
                kind, n = struct.unpack(">BH", raw[:3])
                body, raw = raw[3:3 + n], raw[3 + n:]
                if kind == 4:
                    taken += struct.unpack(">I", body)[0]
                elif kind == 3:
                    return f"done after {taken} taken"
                else:
                    return "ended: " + body.decode()
            if not got:
                return "closed"


def main():
    op, job, args = sys.argv[1], sys.argv[2], sys.argv[3:]
    person = {"user": "mary", "level": "manage"}
    if op == "offer":
        with open(args[0], "rb") as f:
            data = f.read()
        part = {"kind": "image", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        said = ask({"op": "update", **person, "update": {"job": job, "label": "2.0", "parts": [part]}})[1]
    elif op == "image":
        said = image(job, args[0])
    elif op == "start":
        said = ask({"op": "update-start", **person, "update": {"job": job, "step": args[0]}})[1]
    elif op == "drop":
        said = ask({"op": "update-drop", **person, "update": {"job": job}})[1]
    else:
        said = ask({"op": "update-ask", "update": {"job": job}})[1]
    print(said or "no answer")


main()
