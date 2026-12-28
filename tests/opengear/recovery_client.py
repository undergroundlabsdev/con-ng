# SPDX-License-Identifier: GPL-2.0-only
"""The clients of test_recovery_e2e.sh.

tftp-get HOST NAME OUT / tftp-put HOST NAME IN: an old boot loader's TFTP: 512-byte blocks,
no options, one packet at a time; it ACKs from the port it began with, and a get drops the
first copy of block 2, so that the server must send it again. An ERROR is printed, exit 3.
web COOKIEFILE STEP...: the web UI's requests over HTTPS (E2E_HTTPS, E2E_CERT, as
e2e_helper.py, whose request() this uses).
"""
import json
import os
import re
import socket
import ssl
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_helper as h  # noqa: E402

HOST = os.environ.get("E2E_HTTPS", "").removesuffix(":443")  # as a browser names it


def request(*a, **kw):
    return h.request(*a, host=HOST, **kw)


def packets(host, first):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(20)
    s.sendto(first, (host, 69))
    p, peer = s.recvfrom(2000)
    s.connect(peer)
    return s, p


def error(p):
    if p[:2] == b"\0\5":
        print("ERROR", struct.unpack("!H", p[2:4])[0], p[4:-1].decode("latin-1"))
        sys.exit(3)


def tftp_get(host, name, out):
    s, p = packets(host, b"\0\1" + name.encode() + b"\0octet\0")
    want, dropped, n = 1, False, 0
    with open(out, "wb") as f:
        while True:
            error(p)
            op, block = struct.unpack("!HH", p[:4])
            assert op == 3 and len(p) <= 516, (op, len(p))
            if block == 2 and not dropped:
                dropped = True
            elif block == want & 0xFFFF:
                f.write(p[4:])
                n += len(p) - 4
                s.send(struct.pack("!HH", 4, block))
                want += 1
                if len(p) < 516:
                    break
            p = s.recv(2000)
    print(n)


def tftp_other_way(host, name, out):
    """A transfer's ACK sent by the other network (dev1), from the same address and port: not
    taken; then sent by the right one."""
    a = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
    for s, dev in zip(a, (b"dev0", b"dev1")):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev)
        s.settimeout(10)
        s.bind(("192.168.0.78", 20077))
    a[0].sendto(b"\0\1" + name.encode() + b"\0octet\0", (host, 69))
    p, tid = a[0].recvfrom(2000)
    assert p[:4] == b"\0\3\0\1", p[:20]
    a[1].sendto(b"\0\4\0\1", tid)
    for _ in range(2):  # sent again, as no answer came
        assert a[0].recvfrom(2000)[0][:4] == b"\0\3\0\1", "the ACK of the other network was taken"
    a[0].sendto(b"\0\4\0\1", tid)
    while p[:4] == b"\0\3\0\1":
        p = a[0].recvfrom(2000)[0]
    assert p[:4] == b"\0\3\0\2", p[:20]
    a[0].sendto(b"\0\5\0\0\0", tid)
    print("refused")


def tftp_put(host, name, src):
    s, p = packets(host, b"\0\2" + name.encode() + b"\0octet\0")
    block = 0
    with open(src, "rb") as f:
        while True:
            error(p)
            assert struct.unpack("!HH", p[:4]) == (4, block & 0xFFFF), p
            if block and len(d) < 512:
                break
            d = f.read(512)
            block += 1
            s.send(struct.pack("!HH", 3, block & 0xFFFF) + d)
            p = s.recv(2000)
    print("sent", block)


def login(cookie):
    r = request("POST", "/login", form={"name": "root", "password": "default"})
    old, _ = h.token_of(r)
    r = request("POST", "/password", old, form={"name": "root", "current": "default", "new": "w3b-pass-word", "again": "w3b-pass-word"})
    tok, _ = h.token_of(r)
    print(303 if r.to() == "/" else r.status)
    with open(cookie, "w") as f:
        f.write(h.auth(tok or ""))


def upload(tok, name, size, mem):
    """A file of size bytes of a pattern, made as it is sent (nothing here holds it either), as
    a browser's form. mem: "-", or pids whose highest RssAnon meanwhile is printed."""
    head = (f'--b0und\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    tail = b"\r\n--b0und--\r\n"
    s = h.web_connect(timeout=120)
    s.sendall((f"POST /api/recovery/files HTTP/1.1\r\nHost: {HOST}\r\nOrigin: https://{HOST}\r\n{h.auth(tok)}\r\n"
               f"Content-Type: multipart/form-data; boundary=b0und\r\nContent-Length: {len(head) + size + len(tail)}\r\n"
               "Connection: close\r\n\r\n").encode() + head)
    peak = {}
    chunk = bytes(range(256)) * 256
    left = size
    n = 0
    try:
        while left:
            s.sendall(chunk[:min(left, 65536)])
            left -= min(left, 65536)
            n += 1
            if mem != "-" and n % 16 == 0:
                for pid in mem.split(","):
                    with open(f"/proc/{pid}/status") as f:
                        for line in f:
                            if line.startswith("RssAnon:"):
                                peak[pid] = max(peak.get(pid, 0), int(line.split()[1]))
        s.sendall(tail)
    except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
        pass
    raw = b""
    try:
        while d := s.recv(65536):
            raw += d
    except (ssl.SSLError, OSError):
        pass
    r = h.Resp(raw)
    print(r.status, r.text().strip()[:200], " ".join(f"{p}:{k}kB" for p, k in peak.items()))


def web(cookie, what, *a):
    if what == "login":
        return login(cookie)
    with open(cookie) as f:  # header lines (auth)
        tok, key = re.fullmatch(rf"Cookie: {h.COOKIE}=(\w*)\s+{h.KEY}: (\w*)", f.read()).groups()
    h.keys[tok] = key
    if what == "upload":
        return upload(tok, a[0], int(a[1]), a[2])
    method, path = what, a[0]
    kw = {"body": json.loads(a[1])} if len(a) > 1 and a[1] != "-" else {}
    r = request(method, path, tok, **kw)
    if len(a) > 2:
        with open(a[2], "wb") as f:
            f.write(r.body)
        print(r.status, len(r.body))
    else:
        print(r.status, r.text().strip())


{"tftp-get": tftp_get, "tftp-put": tftp_put, "tftp-other-way": tftp_other_way, "web": web}[sys.argv[1]](*sys.argv[2:])
