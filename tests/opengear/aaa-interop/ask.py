# SPDX-License-Identifier: GPL-2.0-only
"""One question to con-aaa or con-aaa-tls ($HELPERS, state $DIR), as con-consoled asks it.

ask.py ask MODE TRANSPORT SERVER SECRET SERVER_NAME USER PASSWORD   prints "Y|N|U|E SERVER: TEXT"
ask.py request HOST IP...                                           prints the certificate request
ask.py install CA.pem CERT.pem                                      the servers' CA, the unit's certificate
"""
import json
import os
import struct
import subprocess
import sys


def run(prog, args, fields, size, more=b""):
    data = b"".join(struct.pack(size, len(f)) + f for f in fields) + more
    p = subprocess.run(os.environ.get("T_RUNNER", "").split() + [os.path.join(os.environ["HELPERS"], prog)] + args,
                       input=data, stdout=subprocess.PIPE, timeout=60, check=True)
    return p.stdout


def job(what, *fields):
    out = run("con-aaa-tls", [what, os.environ["DIR"]], fields, ">I")
    if out[:1] != b"+":
        sys.exit(f"{what}: {out!r}")
    return out[1:]


def main(what, *a):
    if what == "ask":
        mode, transport, server, secret, name, user, pw = (x.encode() for x in a)
        user = user.replace(b"\\u00fc", b"\xc3\xbc")
        tls = transport == b"tls"
        files = b""
        for name in ("aaa-ca.pem", "aaa-client.pem") if tls else ():
            with open(os.path.join(os.environ["DIR"], name), "rb") as f:
                pem = f.read()
            files += b"+" + struct.pack(">I", len(pem)) + pem
        out = run("con-aaa-tls" if tls else "con-aaa", ["ask"],
                  [mode, transport, secret, name, b"", b"3", b"15000", b"1", server, user, pw, b"192.0.2.7"], ">H", files)
        n = struct.unpack(">H", out[1:3])[0]
        m = struct.unpack(">H", out[3 + n:5 + n])[0]
        shake = out[5 + n + m:-2]  # the handshake's milliseconds; then why older files were used: never here
        assert out[-2:] == b"\0\0"
        assert struct.unpack(">H", shake[:2])[0] == len(shake) - 2 and shake[2:].isdigit()
        print(out[:1].decode(), out[3:3 + n].decode() + ":", out[5 + n:5 + n + m].decode(errors="replace"))
    elif what == "request":
        print(json.loads(job("request", *(x.encode() for x in a)))["csr"], end="")
    elif what == "install":
        with open(a[0], "rb") as ca, open(a[1], "rb") as cert:
            job("ca", ca.read())
            job("cert", cert.read(), b"")


main(*sys.argv[1:])
