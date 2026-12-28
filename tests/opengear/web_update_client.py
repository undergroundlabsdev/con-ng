#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The browser's part of test_web_update.sh, one request (or one wait) a run.

  login USER PASSWORD     the session's token into TOKEN_FILE
  wait                    GET until nothing is under way and root was asked: the state
  put FILE [BYTES [RATE]] the image, sent as a browser does (it writes on and looks for an answer
                          meanwhile); only its first BYTES ("-": all), then the connection is
                          closed; RATE bytes a second
  write SHA256 | try SHA256

Prints "STATUS BODY". The unit is reached at WEB (127.0.0.1:PORT, TLS: lighttpd), or, when WEB is a path,
at con-consoled's own socket, with the headers lighttpd would add.
"""
import hashlib
import json
import os
import select
import socket
import ssl
import sys
import time
import urllib.parse

WEB = os.environ["WEB"]
TOKEN_FILE = os.environ["TOKEN_FILE"]
UNIX = WEB.startswith("/")
HOST = "con-ng.example" if UNIX else WEB
AGAIN = (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError)


def connect():
    if UNIX:
        s = socket.socket(socket.AF_UNIX)
        s.connect(WEB)
        return s
    host, port = WEB.split(":")
    c = ssl.create_default_context(cafile=os.environ["CERT"])  # the test's own certificate, and no other
    c.check_hostname = False  # (its name is the unit's, not 127.0.0.1)
    c.set_alpn_protocols(["http/1.1"])
    return c.wrap_socket(socket.create_connection((host, int(port)), 10))


def request(method, path, body=b"", kind="application/json", first=None, rate=None):
    """(status, head, body); status 0 when the connection was closed after the first bytes."""
    s = connect()
    head = (f"{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: https://{HOST}\r\nContent-Type: {kind}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n")
    if UNIX:
        head += "X-Forwarded-For: 192.0.2.7\r\n"
    if path != "/login":
        with open(TOKEN_FILE, encoding="ascii") as f:
            head += "Cookie: " + f.read().strip().replace("\n", "\r\n") + "\r\n"  # and the key given with it
    s.sendall(head.encode() + b"\r\n")
    s.setblocking(False)
    data = memoryview(body)
    end = len(body) if first is None else first
    sent, raw, until = 0, b"", time.monotonic() + 500
    while time.monotonic() < until:
        _, writable, _ = select.select([s], [s] if sent < end else [], [], 0.2)
        if writable:
            try:
                sent += s.send(data[sent:min(end, sent + 16384)])
            except AGAIN:
                pass
            except OSError:
                end = sent  # refused before all was sent: the answer is there
            if rate:
                time.sleep(16384 / rate)
        if first is not None and sent >= end:
            s.close()
            return 0, "", b"closed"
        try:
            got = s.recv(65536)
            if not got:
                break
            raw += got
        except AGAIN:
            pass
        except OSError:
            break
    head, _, body = raw.partition(b"\r\n\r\n")
    return (int(head.split()[1]) if head else -1), head.decode("latin-1"), body


def main():
    op, args = sys.argv[1], sys.argv[2:]
    if op == "login":
        form = urllib.parse.urlencode({"name": args[0], "password": args[1]}).encode()
        st, head, body = request("POST", "/login", form, "application/x-www-form-urlencoded")
        body = b""
        key = [line for line in head.split("\r\n") if line.lower().startswith("x-con-ng-key:")]
        for line in head.split("\r\n"):
            if line.lower().startswith("set-cookie:"):
                with open(TOKEN_FILE, "w", encoding="ascii") as f:
                    f.write("\n".join([line.split(":", 1)[1].strip().split(";")[0]] + key))
                body = b"logged in"
    elif op == "wait":
        st, body = -1, b""
        for _ in range(300):
            try:
                st, _, body = request("GET", "/api/update/image")
            except OSError:
                st = -1
            if st == 401 or (st == 200 and not json.loads(body)["busy"] and not json.loads(body)["looking"]):
                break
            time.sleep(0.4)
    elif op == "put":
        with open(args[0], "rb") as f:
            image = f.read()
        first = int(args[1]) if len(args) > 1 and args[1] != "-" else None
        st, _, body = request("PUT", "/api/update/image?sha256=" + hashlib.sha256(image).hexdigest(), image,
                              "application/octet-stream", first, float(args[2]) if len(args) > 2 else None)
    else:
        st, _, body = request("POST", "/api/update/image/" + op, json.dumps({"sha256": args[0]}).encode())
    print(st, body.decode().strip())


main()
