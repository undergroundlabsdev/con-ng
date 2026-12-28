#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The browser of test_clock_jump.sh. JUMP is the file clock-jump.so reads.

  login USER PASSWORD         the session's cookie into COOKIE
  jump SECONDS [WATCH]        the clock jumps to SECONDS off the machine's, once a kept-open
                              connection has been used; then for WATCH seconds (12) a new connection
                              every 0.25 s asks for a page as the one logged in

Prints "jump: gap G s, kept KEPT, status CODES, resumed R": the longest time without an answer, whether the
kept-open connection still answered, the answers' status codes, whether TLS sessions were taken up again.
"""
import os
import socket
import ssl
import sys
import time
import urllib.parse

HOST = "127.0.0.1"
C = ssl.create_default_context(cafile=os.environ["CERT"])  # the unit's own certificate, and no other
C.check_hostname = False  # (its name is the unit's)
C.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN


def connect(session=None):
    return C.wrap_socket(socket.create_connection((HOST, 443), 5), session=session)


def ask(s, method, path, body=b"", more=""):
    s.sendall((f"{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: https://{HOST}\r\n"
               f"Content-Length: {len(body)}\r\n{more}\r\n").encode() + body)
    raw = b""
    while b"\r\n\r\n" not in raw:
        got = s.recv(65536)
        if not got:
            raise OSError("closed")
        raw += got
    head, _, rest = raw.partition(b"\r\n\r\n")
    head = head.decode("latin-1")
    left = [int(x.split(":")[1]) for x in head.split("\r\n") if x.lower().startswith("content-length:")]
    while left and len(rest) < left[0]:
        got = s.recv(65536)
        if not got:
            raise OSError("closed")
        rest += got
    return int(head.split()[1]), head


def main():
    if sys.argv[1] == "login":
        form = urllib.parse.urlencode({"name": sys.argv[2], "password": sys.argv[3]}).encode()
        st, head = ask(connect(), "POST", "/login", form, "Content-Type: application/x-www-form-urlencoded\r\n")
        h = dict(line.lower().split(": ", 1) for line in head.split("\r\n") if ": " in line and "cookie: " not in line.lower())
        for line in head.split("\r\n"):
            if line.lower().startswith("set-cookie:"):
                with open(os.environ["COOKIE"], "w", encoding="ascii") as f:
                    f.write(line.split(":", 1)[1].strip().split(";")[0] + "\nX-Con-Ng-Key: " + h.get("x-con-ng-key", ""))
        print("login:", st)
        return
    with open(os.environ["COOKIE"], encoding="ascii") as f:
        cookie = "Cookie: " + f.read().replace("\n", "\r\n") + "\r\n"  # and the key given with it
    kept = connect()
    ask(kept, "GET", "/api/network", more=cookie)
    with open(os.environ["JUMP"] + ".new", "w", encoding="ascii") as f:
        f.write(sys.argv[2])
    os.rename(os.environ["JUMP"] + ".new", os.environ["JUMP"])
    start = last = time.monotonic()
    gap, codes, session, resumed, used = 0.0, set(), None, 0, "no"
    asked = False
    while time.monotonic() - start < float(sys.argv[3] if len(sys.argv) > 3 else 12):
        if not asked and time.monotonic() - start > 2.5:  # (lighttpd has seen the jump)
            asked = True
            try:
                used = "yes" if ask(kept, "GET", "/api/network", more=cookie)[0] == 200 else "refused"
            except OSError:
                pass
        try:
            s = connect(session)
            codes.add(ask(s, "GET", "/api/network", more=cookie)[0])
            resumed += s.session_reused
            session = s.session if s.session and s.session.has_ticket else None
            s.close()
            now = time.monotonic()
            gap, last = max(gap, now - last), now
        except (OSError, ssl.SSLError):
            session = None
        time.sleep(0.25)
    gap = max(gap, time.monotonic() - last)
    print(f"jump: gap {gap:.1f} s, kept {used}, status {','.join(map(str, sorted(codes)))}, resumed {'yes' if resumed else 'no'}")


main()
