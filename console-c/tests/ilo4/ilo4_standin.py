#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
#
# An iLO 4's web server and console, for tests: login, rc_info, the console in a WebSocket, logout.
# Strict about what it is sent. Names, keys and addresses are made up. It listens on 127.0.0.1 and
# prints "PORT n"; when its input ends it prints the sessions still open and what was wrong.
#
#   ilo4_standin.py [OPTION...]
#   close      closes after each answer, without saying so      nows      has no WebSocket
#   status=X   answers the console's request by this letter     cipher    wants a cipher
#   silent     stops after the login's answer                   nologout  never answers a logout
#   slow=S     takes S seconds for each answer
#   key        hides the session key (ENCRYPT_KEY)              tls=FILE  certificate and key, PEM
#   by_hand    prints each message to the console ("GOT hex"), and sends the bytes of each line of
#              its input (hex) as the picture, instead of answering by itself

import base64
import hashlib
import json
import socket
import ssl
import struct
import sys
import threading
import time

USER, PASSWORD = "alice", "secret"
KEY = "0123456789abcdef0123456789abcdef"
COOKIE = "cookie1"
ENC = "00112233445566778899aabbccddeeff"
OPT = dict((a.split("=", 1) + [""])[:2] for a in sys.argv[1:])
SESSIONS = set()
SCREEN = []  # the console's send, while there is one
WRONG = []


def check(what, ok):
    if not ok:
        WRONG.append(what)
        raise ConnectionError(what)


def answer(c, status, body=b"", more=""):
    c.sendall(("HTTP/1.1 %s\r\n%sContent-Length: %d\r\n\r\n" % (status, more, len(body))).encode() + body)


def console(c, f, head):
    check("origin", head.get("origin", "https://ilo.example.com") == "https://ilo.example.com")
    check("handshake", head["upgrade"] == "websocket" and head["sec-websocket-version"] == "13")
    check("key", len(base64.b64decode(head["sec-websocket-key"])) == 16)
    a = hashlib.sha1((head["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              b"Sec-WebSocket-Accept: " + base64.b64encode(a) + b"\r\n\r\n")

    def send(d, op=2):
        n = bytes([len(d)]) if len(d) < 126 else b"\x7e" + struct.pack(">H", len(d))
        c.sendall(bytes([0x80 | op]) + n + d)

    def read():
        h = f.read(2)
        if len(h) < 2:
            raise EOFError
        check("frame", h[0] in (0x82, 0x8A) and h[1] & 0x80 and h[1] & 0x7F < 126)
        m = f.read(4)
        d = bytes(b ^ m[i % 4] for i, b in enumerate(f.read(h[1] & 0x7F)))
        return (h[0] & 15, d)

    send(b"P")
    want = KEY.encode()
    if "key" in OPT:
        want = bytes(a ^ b for a, b in zip(want, ENC.encode()))
    check("request", read() == (2, (b"\x01\xa0" if "key" in OPT else b"\x01\x20") + want))
    st = OPT.get("status", "R")
    send(st.encode())
    if st in "SY":
        check("seizing", read() == (2, b"\x55\x00"))
        send(b"R")
    elif st not in "RW":
        return
    if "cipher" in OPT:
        send(bytes.fromhex("1d2060f09061b5"))
        check("sent in spite of the cipher", f.read(1) == b"")
        return
    send(bytes.fromhex("1d2040f09061b5"))
    send(b"ping", 9)
    SCREEN.append(send)
    try:
        while True:
            op, d = read()
            if op == 10:
                check("pong", d == b"ping")
                continue
            size = {1: 10, 2: 10, 5: 2, 0x0B: 2, 0x0C: 2}.get(d[0])
            check("message " + d.hex(), len(d) == size and d[1] == 0)
            if "by_hand" in OPT:
                print("GOT " + d.hex(), flush=True)
            if d[0] == 0x0B:
                return
            if "by_hand" not in OPT:
                send(bytes(300) + d)  # a picture: 300 bytes and what came
    except EOFError:
        check("the closing message", False)


def one(c):
    f = c.makefile("rb")
    while True:
        line = f.readline().decode().split()
        if not line:
            return
        head = {}
        while True:
            h = f.readline().decode().rstrip("\r\n")
            if not h:
                break
            k, v = h.split(": ", 1)
            check("twice: " + k, k.lower() not in head)
            head[k.lower()] = v
        body = f.read(int(head.get("content-length", 0)))
        time.sleep(float(OPT.get("slow", 0)))
        check("host", head["host"].startswith("ilo.example.com:") and head["odata-version"] == "4.0")
        mine = head.get("x-auth-token") == KEY and head.get("cookie") == "sessionKey=" + COOKIE
        if line[:2] == ["POST", "/json/login_session"]:
            b = json.loads(body)
            if b["method"] == "logout":
                check("logout", mine and b["session_key"] == KEY and KEY in SESSIONS)
                if "nologout" in OPT:
                    f.read()
                    return
                SESSIONS.discard(KEY)
                answer(c, "200 OK")
            elif (b["user_login"], b["password"]) != (USER, PASSWORD):
                answer(c, "403 Forbidden", b'{"message":"JS_ERR_NO_PRIV","details":"Invalid login attempt"}')
            else:
                SESSIONS.add(KEY)
                answer(c, "200 OK", json.dumps({"session_key": KEY, "user_name": "J\u00fcrg", "remote_cons_priv": 1}).encode(),
                       "Set-Cookie: sessionKey=%s; Path=/; Secure\r\n" % COOKIE)
                if "silent" in OPT:
                    f.read()
                    return
        elif line[:2] == ["GET", "/json/rc_info"]:
            check("rc_info", mine)
            answer(c, "200 OK", json.dumps({"enc_key": ENC, "rc_port": 17990, "https_port": None,
                                            "optional_features": "ENCRYPT_KEY" if "key" in OPT else ""}).encode())
        elif line[:2] == ["GET", "/wss/ircport"] and "nows" not in OPT:
            check("console", mine)
            console(c, f, head)
            return
        else:
            answer(c, "404 Not Found")
        if "close" in OPT:
            return


def serve(c):
    try:
        if OPT.get("tls"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(OPT["tls"])
            c = ctx.wrap_socket(c, server_side=True)
        one(c)
        c.shutdown(socket.SHUT_RDWR)
    except (OSError, EOFError):
        pass
    except Exception as e:
        WRONG.append(repr(e))
    finally:
        c.close()


def main():
    srv = socket.create_server(("127.0.0.1", 0))
    print("PORT %d" % srv.getsockname()[1], flush=True)

    def accept():
        while True:
            threading.Thread(target=serve, args=(srv.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    for line in sys.stdin:
        SCREEN[-1](bytes.fromhex(line))
    print("SESSIONS %d%s" % (len(SESSIONS), "".join("; " + w for w in WRONG)), flush=True)


main()
