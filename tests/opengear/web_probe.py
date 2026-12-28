#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""What lighttpd does to the web UI's traffic (tests/opengear/test_lighttpd.sh, on the build VM).

  web_probe.py backend SOCKET [LOG]
      Plays con-consoled on the Unix socket SOCKET until killed, writing each request line
      it gets to LOG when given. Every answer carries the
      request head exactly as it arrived (base64, header X-Probe-Head); a plain request is
      answered 200 with the head as the body, once its body (Content-Length) is read whole;
      one with any Transfer-Encoding is answered 411 at once, as con-consoled answers it. A WebSocket handshake on /ws/... is answered 101
      (Sec-WebSocket-Accept from the key), then by path:
        /ws/echo   a binary frame 00 01 fe ff at once; then, for every piece of bytes that
                   arrives, a text frame with their hex; after a close frame has arrived, the
                   close frame 1008 "logged out";
        /ws/idle   nothing at all;
        /ws/ping   a ping frame every 50 s (R7's keepalive), nothing else;
        /ws/sink   nothing, and reads nothing (a terminal whose typing waits for a slow port).
      A plain request for /big/N is answered 200 with N bytes (big_body), written in pieces of
      64 KiB as fast as the socket takes them; after each, LOG.big holds the bytes written so
      far.

  web_probe.py probe NAME --cert PEM --https HOST:PORT --http HOST:PORT
                          [--https6 HOST:PORT] [--web DIR] [--pid PID] [--log LOG]
      Runs one probe against lighttpd and prints "fact NAME: VALUE" for what it found, then
      "ok: ..." or "FAIL: ..." for each check; exit 0 when no check failed. NAME is one of
      own-errors, backend-retry, static-headers, redirect-80, proxied-host, request-size, restore-size, xff, tls-header, tls-header-resumed, unclean-path, upgrade,
      idle-upgraded, big-answer, upgrade-inbound, rss. DIR is the web files of the target tree (usr/share/con-ng/web), PID
      lighttpd's (the qemu-arm process), PEM the certificate lighttpd was given (the only
      one the client trusts).

Python 3 standard library only.
"""

import base64
import gzip
import hashlib
import os
import select
import socket
import ssl
import stat
import sys
import threading
import time

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'")
FIRST_FRAME = b"\x82\x04\x00\x01\xfe\xff"
IDLE_LIMIT = 180

failures = 0


def fact(name, value):
    print(f"fact {name}: {value}", flush=True)


def check(cond, what):
    global failures
    if cond:
        print(f"ok: {what}", flush=True)
    else:
        failures += 1
        print(f"FAIL: {what}", flush=True)


# ---------------------------------------------------------------- frames

def frame(opcode, payload, mask=None):
    """One unfragmented frame; masked with the 4 bytes MASK when given (client to server)."""
    head = bytes([0x80 | opcode])
    n = len(payload)
    bit = 0x80 if mask else 0
    if n < 126:
        head += bytes([bit | n])
    elif n < 65536:
        head += bytes([bit | 126]) + n.to_bytes(2, "big")
    else:
        head += bytes([bit | 127]) + n.to_bytes(8, "big")
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        head += mask
    return head + payload


def read_frame(sock, buf):
    """(opcode, payload, raw bytes, rest of buf) of the next frame; None at end of stream."""
    def need(k):
        nonlocal buf
        while len(buf) < k:
            d = sock.recv(65536)
            if not d:
                return False
            buf += d
        return True
    if not need(2):
        return None
    n = buf[1] & 0x7F
    hl = 2
    if n == 126:
        hl = 4
    elif n == 127:
        hl = 10
    masked = buf[1] & 0x80
    if not need(hl):
        return None
    if n == 126:
        n = int.from_bytes(buf[2:4], "big")
    elif n == 127:
        n = int.from_bytes(buf[2:10], "big")
    if masked:
        hl += 4
    if not need(hl + n):
        return None
    raw = buf[:hl + n]
    payload = raw[hl:]
    if masked:
        m = raw[hl - 4:hl]
        payload = bytes(b ^ m[i % 4] for i, b in enumerate(payload))
    return raw[0] & 0x0F, payload, raw, buf[hl + n:]


# ---------------------------------------------------------------- the backend

def read_head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        d = conn.recv(65536)
        if not d:
            return None, b""
        data += d
        if len(data) > 65536:
            return None, b""
    head, _, rest = data.partition(b"\r\n\r\n")
    return head + b"\r\n\r\n", rest


def header(head, name):
    """Every value of header NAME in a raw head (bytes), in order."""
    out = []
    for line in head.split(b"\r\n")[1:]:
        k, sep, v = line.partition(b":")
        if sep and k.strip().lower() == name.lower().encode():
            out.append(v.strip().decode("latin-1"))
    return out


LOG = None
BIG_PIECE = 65536


def big_body(n):
    """The /big/N answer: a known pattern, so that the client can check it whole."""
    unit = b"".join(b"%08x" % i for i in range(BIG_PIECE // 8))
    return (unit * (n // len(unit) + 1))[:n]


def serve_big(conn, n):
    body = big_body(n)
    conn.sendall(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                  f"Content-Length: {n}\r\nConnection: close\r\n\r\n").encode())
    for off in range(0, n, BIG_PIECE):
        conn.sendall(body[off:off + BIG_PIECE])
        with open(LOG + ".big.new", "w") as f:
            f.write(str(min(n, off + BIG_PIECE)))
        os.replace(LOG + ".big.new", LOG + ".big")


def serve(conn):
    try:
        head, rest = read_head(conn)
        if head is None:
            return
        if LOG:
            with open(LOG, "a") as f:
                f.write(head.split(b"\r\n", 1)[0].decode("latin-1") + "\n")
        tag = base64.b64encode(head).decode()
        target = head.split(b"\r\n", 1)[0].split(b" ")[1].decode("latin-1")
        if target.startswith("/big/") and target[5:].isdigit():
            serve_big(conn, int(target[5:]))
            return
        if target.startswith("/ws/") and header(head, "Upgrade"):
            key = (header(head, "Sec-WebSocket-Key") or [""])[0].encode()
            accept = base64.b64encode(hashlib.sha1(key + GUID).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
                          f"X-Probe-Head: {tag}\r\n\r\n").encode())
            if target == "/ws/echo":
                conn.sendall(FIRST_FRAME)
                got = rest
                while True:
                    if got:
                        conn.sendall(frame(0x1, got.hex().encode()))
                        # A client's close frame (masked, opcode 8) ends it: our own close.
                        if got[0] == 0x88:
                            conn.sendall(frame(0x8, (1008).to_bytes(2, "big") + b"logged out"))
                            time.sleep(1)
                            return
                    got = conn.recv(65536)
                    if not got:
                        return
            elif target == "/ws/sink":
                time.sleep(40)  # reads nothing; the client is gone by then
            elif target == "/ws/ping":
                while True:
                    r, _, _ = select.select([conn], [], [], 50)
                    if r:
                        if not conn.recv(65536):
                            return
                    else:
                        conn.sendall(frame(0x9, b""))
            else:
                while conn.recv(65536):
                    pass
            return
        # As con-consoled: any Transfer-Encoding is refused 411 at once (W §11) and what
        # follows is read and dropped for 2 s; a body with Content-Length is read whole before
        # the answer (lighttpd streams bodies: server.stream-request-body = 2).
        if header(head, "Transfer-Encoding"):
            text = b"411 Length Required\n"
            conn.sendall(("HTTP/1.1 411 Length Required\r\nContent-Type: text/plain; charset=utf-8\r\n"
                          f"X-Probe-Head: {tag}\r\nContent-Length: {len(text)}\r\n"
                          "Connection: close\r\n\r\n").encode() + text)
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(2)
            while conn.recv(65536):
                pass
            return
        need = int(header(head, "Content-Length")[0]) if header(head, "Content-Length")[:1] and \
            header(head, "Content-Length")[0].isdigit() else 0
        need -= len(rest)
        while need > 0:
            d = conn.recv(min(65536, need))
            if not d:
                return
            need -= len(d)
        conn.sendall(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                      f"X-Probe-Head: {tag}\r\nContent-Length: {len(head)}\r\n"
                      "Connection: close\r\n\r\n").encode() + head)
    except OSError:
        pass
    finally:
        conn.close()


def backend(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chmod(path, 0o666)
    s.listen(64)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


# ---------------------------------------------------------------- the client

def split(hp):
    host, _, port = hp.rpartition(":")
    return host.strip("[]"), int(port)


CERT = None


def tls_context():
    # The unit's own certificate is the only one trusted; its name is not checked (CN=con-ng,
    # reached by address).
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.load_verify_locations(CERT)
    c.set_alpn_protocols(["http/1.1"])
    return c


def connect(hp, tls=True, source=None, timeout=60, rcvbuf=None):
    host, port = split(hp)
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    if rcvbuf:
        # set before the connect, it stays that size: a client that stops reading holds no more
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    if source:
        s.bind((source, 0))
    s.connect((host, port))
    if tls:
        s = tls_context().wrap_socket(s)
    return s


class Response:
    def __init__(self, raw):
        head, _, self.body = raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        parts = lines[0].decode("latin-1").split(" ", 2)
        self.status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        self.headers = []
        for line in lines[1:]:
            k, _, v = line.decode("latin-1").partition(":")
            self.headers.append((k.strip(), v.strip()))
        tag = self.get("X-Probe-Head")
        # What reached the backend, exactly; None when lighttpd answered by itself.
        self.backend = base64.b64decode(tag) if tag else None

    def get(self, name):
        vals = self.all(name)
        return vals[0] if vals else None

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]


def request(hp, target, host=None, extra=(), tls=True, method="GET", body=b""):
    """One request, Connection: close, the whole answer read."""
    s = connect(hp, tls)
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host or hp}"]
    lines += list(extra)
    lines += ["Connection: close", "", ""]
    try:
        s.sendall("\r\n".join(lines).encode() + body)
    except OSError:
        pass  # lighttpd may answer (a 413) and stop reading before the body is all sent
    raw = b""
    while True:
        try:
            d = s.recv(65536)
        except (ssl.SSLError, OSError):
            break
        if not d:
            break
        raw += d
    s.close()
    return Response(raw)


def head_text(raw):
    """A raw head for a fact line: CR LF shown as " | "."""
    return raw.decode("latin-1").rstrip("\r\n").replace("\r\n", " | ")


def request_line(raw):
    return raw.split(b"\r\n", 1)[0].decode("latin-1")


def bheader(raw, name):
    v = header(raw, name)
    return ", ".join(v) if v else "(none)"


# ---------------------------------------------------------------- the probes

def probe_own_errors(a):
    # Before the backend runs: lighttpd's own answer when con-consoled is not there.
    r = request(a.https, "/api/me")
    fact("own-errors", f"{r.status} with backend down; CSP {'yes' if r.get('Content-Security-Policy') == CSP else 'no'}, "
         f"nosniff {'yes' if r.get('X-Content-Type-Options') == 'nosniff' else 'no'}, "
         f"Referrer-Policy {r.get('Referrer-Policy')}, Cache-Control {r.get('Cache-Control')}")
    check(r.status in (502, 503), f"backend down: lighttpd answers 502/503 (got {r.status})")
    check(r.get("Content-Security-Policy") == CSP and r.get("X-Content-Type-Options") == "nosniff"
          and r.get("Referrer-Policy") == "same-origin" and r.get("Cache-Control") == "no-store",
          "lighttpd's own error carries W §2.6's headers and no-store")


def probe_backend_retry(a):
    # Right after the backend has come back: how long lighttpd goes on answering by itself.
    t0 = time.monotonic()
    while time.monotonic() - t0 < 60:
        r = request(a.https, "/api/me")
        if r.backend is not None:
            break
        time.sleep(0.25)
    dt = time.monotonic() - t0
    fact("backend-retry", f"the backend reached {dt:.1f} s after it was there again" if r.backend is not None
         else f"the backend not reached within {dt:.0f} s")
    check(r.backend is not None, "lighttpd uses the backend again once it is there")


IMMUTABLE = "public, max-age=31536000, immutable"


def probe_static_headers(a):
    # The pages name each file with the static files' version (templates/assets-version,
    # written by the image's build; etc/lighttpd/assets.conf holds the same): kept a year
    # with it, asked again each time without it or with another; the gzip copy (gz/) to a
    # browser that accepts gzip; lighttpd's ETag answers 304.
    with open(os.path.join(a.web, "templates", "assets-version")) as f:
        ver = f.read().strip()
    check(len(ver) == 16 and all(c in "0123456789abcdef" for c in ver), f"assets-version is a version ({ver!r})")
    want = {
        "/static/app.css": ("static/app.css", "text/css; charset=utf-8"),
        "/static/console.js": ("static/console.js", "text/javascript; charset=utf-8"),
        "/static/logo.svg": ("static/logo.svg", "image/svg+xml"),
        "/static/term/terminal.js": ("term/terminal.js", "text/javascript; charset=utf-8"),
        "/static/term/vendor/xterm.css": ("term/vendor/xterm.css", "text/css; charset=utf-8"),
        "/static/term/vendor/xterm.js": ("term/vendor/xterm.js", "text/javascript; charset=utf-8"),
    }
    extra = set()
    sizes = []
    for path, (file, ctype) in want.items():
        with open(os.path.join(a.web, file), "rb") as f:
            body = f.read()
        r = request(a.https, path)
        check(r.status == 200 and r.body == body and r.backend is None,
              f"{path}: 200, the file's bytes, from disk (status {r.status})")
        check(r.get("Content-Security-Policy") == CSP, f"{path}: CSP as W §2.6")
        check(r.get("X-Content-Type-Options") == "nosniff", f"{path}: nosniff")
        check(r.get("Referrer-Policy") == "same-origin", f"{path}: Referrer-Policy same-origin")
        check(r.get("Cache-Control") == "no-cache", f"{path} without a version: no-cache (got {r.get('Cache-Control')})")
        check(r.get("Vary") == "Accept-Encoding", f"{path}: Vary: Accept-Encoding (got {r.get('Vary')})")
        check(r.get("Content-Encoding") is None, f"{path} without Accept-Encoding: not encoded")
        check(r.get("Content-Type") == ctype, f"{path}: Content-Type {ctype} (got {r.get('Content-Type')})")
        for h in ("Last-Modified", "Accept-Ranges", "Server"):
            if r.get(h) is not None:
                extra.add(f"{h}: {r.get(h)}" if h in ("Accept-Ranges", "Server") else h)
        v = request(a.https, f"{path}?v={ver}")
        check(v.status == 200 and v.body == body and v.get("Cache-Control") == IMMUTABLE,
              f"{path}?v=VERSION: kept a year (got {v.status}, {v.get('Cache-Control')})")
        w = request(a.https, f"{path}?v=0000000000000000")
        check(w.status == 200 and w.get("Cache-Control") == "no-cache",
              f"{path} with another version: no-cache (got {w.get('Cache-Control')})")
        g = request(a.https, f"{path}?v={ver}", extra=["Accept-Encoding: gzip, deflate, br, zstd"])
        try:
            unzipped = gzip.decompress(g.body)
        except (OSError, EOFError):
            unzipped = None
        check(g.status == 200 and g.get("Content-Encoding") == "gzip" and unzipped == body and
              g.get("Content-Type") == ctype and g.get("Cache-Control") == IMMUTABLE and g.get("Vary") == "Accept-Encoding",
              f"{path}, Accept-Encoding gzip: the gzip copy (got {g.status}, {g.get('Content-Encoding')}, "
              f"{g.get('Content-Type')}, {len(g.body)} bytes)")
        check(g.get("ETag") is not None and g.get("ETag") != v.get("ETag"), f"{path}: the gzip copy has its own ETag")
        sizes.append(f"{file} {len(body)}/{len(g.body)}")
        for got, how in ((v, []), (g, ["Accept-Encoding: gzip"])):
            n = request(a.https, f"{path}?v={ver}", extra=how + [f"If-None-Match: {got.get('ETag')}"])
            check(n.status == 304 and not n.body and n.get("Cache-Control") == IMMUTABLE,
                  f"{path} {'gzip ' if how else ''}with its ETag: 304 (got {n.status}, {n.get('Cache-Control')})")
    # lighttpd's own answers under /static/ are never labelled gzip (assets.conf names each
    # copy by its path)
    for path in ("/static/nothing.js", "/static/term", "/static/term/vendor/"):
        g = request(a.https, path, extra=["Accept-Encoding: gzip, deflate, br, zstd"])
        check(g.status in (301, 403, 404) and g.get("Content-Encoding") is None,
              f"{path}, Accept-Encoding gzip: lighttpd's own {g.status}, not labelled gzip ({g.get('Content-Encoding')})")
    r = request(a.https, "/static/nothing.js")
    check(r.status == 404 and r.backend is None, f"/static/nothing.js: 404 from lighttpd (got {r.status})")
    t = request(a.https, "/templates/console.html")
    check(t.backend is not None, "/templates/console.html is not served from disk (it goes to the backend)")
    o = request(a.https, "/static/../templates/login.html")
    check(o.backend is not None, "/static/../templates/login.html is not served from disk")
    fact("static-headers", "CSP, nosniff, Referrer-Policy, Vary present; Cache-Control immutable for a year with "
         "?v=VERSION, no-cache without or with another; gzip copies to Accept-Encoding gzip, ETag 304; "
         "types css/js/svg as Go's; missing file 404 from lighttpd; plain/gzip bytes: " + ", ".join(sizes) +
         "; also sent: " + (", ".join(sorted(extra)) or "nothing else"))


def probe_redirect_80(a):
    r = request(a.http, "/port/3?x=1", host="con-ng.example", tls=False)
    loc = r.get("Location")
    fact("redirect-80", f"{r.status} Location {loc}; backend reached: {'yes' if r.backend else 'no'}")
    check(r.status == 301, f"port 80: 301 (got {r.status})")
    check(loc is not None and loc.startswith("https://con-ng.example/port/3"),
          f"port 80: to https:// + host + path (got {loc})")
    check(r.backend is None, "port 80: nothing reaches the backend")
    check(r.get("Content-Security-Policy") == CSP and r.get("X-Content-Type-Options") == "nosniff"
          and r.get("Referrer-Policy") == "same-origin" and r.get("Cache-Control") == "no-store",
          "port 80: the 301 carries W §2.6's headers and no-store "
          f"(Cache-Control {r.get('Cache-Control')}, Referrer-Policy {r.get('Referrer-Policy')})")
    p = request(a.http, "/api/users", host="con-ng.example", tls=False, method="POST",
                extra=["Content-Length: 0"])
    check(p.status == 301 and p.backend is None, f"port 80: a POST is redirected too, not forwarded (got {p.status})")


def backend_saw(a, target):
    with open(a.log) as f:
        return any(line.split(" ")[1:2] == [target] for line in f)


def slow_body(a, target, extra, first, rest, wait=2.0):
    """A POST whose body comes in two parts WAIT s apart: whether the backend had the request
    before the second part was sent, and the answer."""
    s = connect(a.https)
    lines = [f"POST {target} HTTP/1.1", f"Host: {a.https}"] + list(extra) + ["Connection: close", "", ""]
    s.sendall("\r\n".join(lines).encode() + first)
    time.sleep(wait)
    early = backend_saw(a, target)
    raw = b""
    try:
        s.sendall(rest)
    except OSError:
        pass  # the backend may have answered (411) and lighttpd closed
    while True:
        try:
            d = s.recv(65536)
        except (ssl.SSLError, OSError):
            break
        if not d:
            break
        raw += d
    s.close()
    return early, Response(raw)


def probe_restore_size(a):
    # Ruling R5: /api/settings/restore alone takes bodies up to 1100 KiB (the backup's 1 MiB
    # reaches con-consoled, which answers more with its own 413); every other path keeps 64 KiB.
    form = ["Content-Type: application/gzip"]
    n = 1100 * 1024
    ok = request(a.https, "/api/settings/restore", method="POST", extra=form + [f"Content-Length: {n}"],
                 body=b"x" * n)
    big = request(a.https, "/api/settings/restore", method="POST",
                  extra=form + [f"Content-Length: {n + 1}", "X-Probe: over"], body=b"x" * (n + 1))
    other = request(a.https, "/api/settings/restorex", method="POST", extra=form + ["Content-Length: 65537"],
                    body=b"x" * 65537)
    time.sleep(0.5)
    fact("restore-size", f"/api/settings/restore: {n} bytes {ok.status}, the backend gets Content-Length "
         f"{bheader(ok.backend or b'', 'Content-Length')}; {n + 1} bytes: {big.status} from "
         f"{'the backend' if big.backend else 'lighttpd'}; /api/settings/restorex 65537 bytes: "
         f"{other.status} from {'the backend' if other.backend else 'lighttpd'}")
    check(ok.backend is not None and header(ok.backend, "Content-Length") == [str(n)],
          f"1100 KiB to the restore reaches the backend (status {ok.status})")
    check(big.status == 413 and big.backend is None, f"1100 KiB + 1 to the restore: lighttpd's 413 (got {big.status})")
    check(other.status == 413 and other.backend is None, f"65537 bytes elsewhere: lighttpd's 413 (got {other.status})")
    # the firmware image: up to 13.5 MiB, the flash's partition
    n = 13824 * 1024
    ok = request(a.https, "/api/update/image", method="PUT", extra=[f"Content-Length: {n}"], body=b"x" * n)
    big = request(a.https, "/api/update/image", method="PUT", extra=[f"Content-Length: {n + 1}", "X-Probe: over"], body=b"x" * (n + 1))
    other = request(a.https, "/api/update/image/write", method="POST", extra=["Content-Length: 65537"], body=b"x" * 65537)
    check(ok.backend is not None, f"13.5 MiB to the update reaches the backend (status {ok.status})")
    check(big.status == 413 and big.backend is None, f"13.5 MiB + 1 to the update: lighttpd's 413 (got {big.status})")
    check(other.status == 413 and other.backend is None, f"65537 bytes to the update's write: lighttpd's 413 (got {other.status})")
    # the outside password check's certificates: up to 160 KiB (con-consoled takes 128)
    n = 160 * 1024
    for path in ("/api/aaa/cert", "/api/aaa/ca", "/api/aaa", "/api/aaa/test"):
        ok = request(a.https, path, method="PUT", extra=[f"Content-Length: {n}"], body=b"x" * n)
        big = request(a.https, path, method="PUT", extra=[f"Content-Length: {n + 1}", "X-Probe: over"], body=b"x" * (n + 1))
        check(ok.backend is not None, f"160 KiB to {path} reaches the backend (status {ok.status})")
        check(big.status == 413 and big.backend is None, f"160 KiB + 1 to {path}: lighttpd's 413 (got {big.status})")


def probe_request_size(a):
    # server.max-request-size = 64 (KiB): bodies are refused before anyone has logged in.
    form = ["Content-Type: application/x-www-form-urlencoded"]
    ok = request(a.https, "/login?size=65536", method="POST", extra=form + ["Content-Length: 65536"],
                 body=b"x" * 65536)
    big = request(a.https, "/login?size=65537", method="POST", extra=form + ["Content-Length: 65537"],
                  body=b"x" * 65537)
    chunk = b"x" * 70000
    chunked = request(a.https, "/login?size=chunked-70000", method="POST",
                      extra=form + ["Transfer-Encoding: chunked"],
                      body=f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n0\r\n\r\n")
    time.sleep(0.5)
    fact("request-size", f"a 65536-byte body: {ok.status}, the backend gets Content-Length "
         f"{bheader(ok.backend or b'', 'Content-Length')}; 65537 bytes: {big.status} from "
         f"{'the backend' if big.backend else 'lighttpd'}; 70000 bytes chunked: {chunked.status} from "
         f"{'the backend' if chunked.backend else 'lighttpd'}")
    check(ok.backend is not None and header(ok.backend, "Content-Length") == ["65536"],
          f"a 64 KiB body reaches the backend (status {ok.status})")
    check(big.status == 413 and big.backend is None, f"65537 bytes: lighttpd's 413 (got {big.status})")
    check(not backend_saw(a, "/login?size=65537"), "65537 bytes: the backend saw no request")
    # Streamed (server.stream-request-body = 2, ruling C-31), a chunked body goes to the
    # backend chunked as it comes, which con-consoled refuses (411, W §11) before reading it;
    # lighttpd's own 413 if the body passes 64 KiB first. Either way no route gets it.
    saw = backend_saw(a, "/login?size=chunked-70000")
    fact("request-size-chunked", f"70000 bytes chunked: {chunked.status}; the backend "
         f"{'saw the request' if saw else 'saw nothing'}")
    check(chunked.status in (411, 413), f"70000 bytes chunked: refused 411 or 413 (got {chunked.status})")
    # Streamed: the backend has the request while its body is still coming.
    form = ["Content-Type: application/x-www-form-urlencoded"]
    early, r = slow_body(a, "/login?body=slow", form + ["Content-Length: 32768"], b"x" * 1000, b"x" * 31768)
    early_c, rc = slow_body(a, "/login?body=slow-chunked", form + ["Transfer-Encoding: chunked"],
                            b"3e8\r\n" + b"x" * 1000 + b"\r\n", b"0\r\n\r\n")
    fact("body-streamed", f"a 32768-byte body sent in two parts 2 s apart: the backend had the request "
         f"{'before' if early else 'only after'} the second part; answered {r.status}, Content-Length "
         f"{bheader(r.backend or b'', 'Content-Length')}; the same chunked: the backend had it "
         f"{'before' if early_c else 'only after'} the second part, with Transfer-Encoding "
         f"{bheader(rc.backend or b'', 'Transfer-Encoding')}, Content-Length "
         f"{bheader(rc.backend or b'', 'Content-Length')}; answered {rc.status}")
    check(early and r.status == 200 and r.backend is not None and header(r.backend, "Content-Length") == ["32768"],
          "a body is passed on as it comes (server.stream-request-body = 2), Content-Length kept")
    check(early_c and rc.status == 411 and rc.backend is not None and header(rc.backend, "Transfer-Encoding") == ["chunked"],
          "a chunked body still coming is passed on chunked, which con-consoled refuses (411)")


def probe_proxied_host(a):
    out = []
    ok = True
    for host in (a.https, "Con-NG.Example", "con-ng.example:443"):
        r = request(a.https, "/api/me", host=host)
        got = header(r.backend or b"", "Host")
        out.append(f"{host!r} -> {', '.join(repr(g) for g in got) or '(none)'}")
        if host == a.https:
            ok = got == [host]
    fact("proxied-host", "; ".join(out))
    check(ok, f"Host {a.https!r} (as a browser sends it) reaches the backend unchanged")
    r = request(a.https, "/api/me?q=1", host=a.https,
                extra=["Origin: https://" + a.https, "Cookie: __Host-con-ng=00"])
    fact("backend-head", head_text(r.backend or b"(nothing)"))
    check(r.backend is not None and request_line(r.backend) == "GET /api/me?q=1 HTTP/1.1",
          "the request line reaches the backend as sent (HTTP/1.1)")
    check(header(r.backend or b"", "Origin") == ["https://" + a.https], "Origin reaches the backend unchanged")
    check(header(r.backend or b"", "Cookie") == ["__Host-con-ng=00"], "Cookie reaches the backend unchanged")
    p = request(a.https, "/login", host=a.https, method="POST",
                extra=["Content-Type: application/x-www-form-urlencoded", "Transfer-Encoding: chunked"],
                body=b"5\r\nuser=\r\n4\r\nroot\r\n0\r\n\r\n")
    fact("backend-body", f"a chunked POST arrives as: {request_line(p.backend or b'(nothing)')}; "
         f"Content-Length {bheader(p.backend or b'', 'Content-Length')}; "
         f"Transfer-Encoding {bheader(p.backend or b'', 'Transfer-Encoding')}; answered {p.status}")
    q = request(a.https, "/login?body=cl", host=a.https, method="POST",
                extra=["Content-Type: application/x-www-form-urlencoded", "Content-Length: 9"], body=b"user=root")
    fact("backend-body-length", f"a POST with Content-Length 9 arrives with Content-Length "
         f"{bheader(q.backend or b'', 'Content-Length')}, Transfer-Encoding "
         f"{bheader(q.backend or b'', 'Transfer-Encoding')}; answered {q.status}")
    check(q.status == 200 and q.backend is not None and header(q.backend, "Content-Length") == ["9"]
          and not header(q.backend, "Transfer-Encoding"),
          f"a body with Content-Length reaches the backend with it, not chunked (got {q.status})")


def probe_tls_header(a):
    # lighttpd's patch 0001: the browser's TLS told to the Crypto page's backend, on that path
    # alone; what a client writes into the header itself never arrives.
    forged = ["X-Con-Ng-Tls: TLSv1.3 forged forged forged forged", "x-con-ng-tls: again"]
    got = header(request(a.https, "/api/crypto", extra=forged).backend or b"", "X-Con-Ng-Tls")
    fact("tls-header", f"{got}")
    f = got[0].split(" ") if len(got) == 1 else []
    check(len(f) == 5 and f[0] == "TLSv1.3" and f[2] == "TLS_AES_256_GCM_SHA384" and f[1] in f[3].split(",")
          and "TLS_AES_128_GCM_SHA256" in f[4].split(",") and "forged" not in got[0],
          "/api/crypto: the connection and what the client offered, once, nothing of the client's own header")
    for path in ("/api/me", "/api/cryptox", "/api/crypto?x=1"):
        r = request(a.https, path, extra=forged)
        v = header(r.backend or b"", "X-Con-Ng-Tls")
        check(r.backend is not None and v == [], f"{path}: no such header, the client's taken out ({v})")
    for path in ("//api/crypto", "/api/./crypto"):  # (/api/crypto, once lighttpd has cleaned the path)
        v = header(request(a.https, path, extra=forged).backend or b"", "X-Con-Ng-Tls")
        check(v == got, f"{path}: as /api/crypto")


def probe_tls_header_resumed(a):
    # A session taken up again: OpenSSL then keeps nothing of a TLS 1.2 hello, the header says
    # all the same what it offered. (lighttpd with TLS 1.2 on, as test_lighttpd.sh starts it.)
    for name, version in (("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        ctx = tls_context()
        ctx.minimum_version = ctx.maximum_version = version
        session, seen = None, []
        for _ in range(2):
            raw = socket.create_connection(split(a.https), 60)
            s = ctx.wrap_socket(raw, session=session)
            s.sendall(f"GET /api/crypto HTTP/1.1\r\nHost: {a.https}\r\nConnection: close\r\n\r\n".encode())
            got = b""
            while True:
                try:
                    d = s.recv(65536)
                except (ssl.SSLError, OSError):
                    break
                if not d:
                    break
                got += d
            session = s.session
            seen.append((s.session_reused, header(Response(got).backend or b"", "X-Con-Ng-Tls")))
            s.close()
        (first, was), (again, now) = seen
        fact("tls-header-resumed", f"{name}: {now}")
        check(not first and again, f"{name}: the second connection takes the session up again")
        f = now[0].split(" ") if len(now) == 1 else []
        check(was == now and len(f) == 5 and f[0] == name and "secp384r1" in f[3].split(",") and "secp256r1" in f[3].split(",")
              and any("AES128" in x or "AES_128" in x for x in f[4].split(",")) and any("AES256" in x or "AES_256" in x for x in f[4].split(",")),
              f"{name}: the header of the session taken up again says the whole offer ({was}, {now})")


def probe_xff(a):
    plain = request(a.https, "/api/me")
    forged = request(a.https, "/api/me", extra=["X-Forwarded-For: 192.0.2.99"])
    twice = request(a.https, "/api/me", extra=["X-Forwarded-For: 192.0.2.1", "X-Forwarded-For: 192.0.2.2"])
    peer = split(a.https)[0]
    vals = {}
    for name, r in (("none sent", plain), ("192.0.2.99 sent", forged), ("two sent", twice)):
        vals[name] = header(r.backend or b"", "X-Forwarded-For")
    fact("xff", "; ".join(f"{k}: X-Forwarded-For {v}" for k, v in vals.items())
         + f"; Forwarded {bheader(forged.backend or b'', 'Forwarded')}")
    for k, v in vals.items():
        last = v[-1].split(",")[-1].strip() if v else None
        check(last == peer, f"X-Forwarded-For's last element is the true peer {peer} ({k}: {v})")
    if a.https6:
        r = request(a.https6, "/api/me", extra=["X-Forwarded-For: 192.0.2.99"])
        v = header(r.backend or b"", "X-Forwarded-For")
        fact("xff-ipv6", f"from {split(a.https6)[0]}: X-Forwarded-For {v}; Forwarded {bheader(r.backend or b'', 'Forwarded')}")
        last = v[-1].split(",")[-1].strip() if v else None
        check(last == split(a.https6)[0], f"over IPv6 the last element is {split(a.https6)[0]} ({v})")


def probe_unclean_path(a):
    out = []
    for path in ("//api/me", "/api/../api/me", "/api/./me", "/static/../api/me", "/api/me/", "/port/%33"):
        r = request(a.https, path)
        if r.backend is not None:
            out.append(f"{path} -> backend gets {request_line(r.backend).split(' ')[1]!r}")
        else:
            out.append(f"{path} -> lighttpd answers {r.status} itself")
    fact("unclean-path", "; ".join(out))


def ws_open(hp, path):
    s = connect(hp)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: {hp}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nOrigin: https://{hp}\r\n\r\n").encode())
    raw = b""
    while b"\r\n\r\n" not in raw:
        d = s.recv(65536)
        if not d:
            break
        raw += d
    head, _, rest = raw.partition(b"\r\n\r\n")
    r = Response(head + b"\r\n\r\n")
    want = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
    return s, r, rest, r.get("Sec-WebSocket-Accept") == want


def probe_upgrade(a):
    s, r, buf, accept_ok = ws_open(a.https, "/ws/echo")
    check(r.status == 101, f"the handshake: 101 reaches the browser (got {r.status})")
    check(accept_ok, "Sec-WebSocket-Accept passed through")
    b = r.backend or b""
    fact("upgrade-head", head_text(b) if b else "(nothing reached the backend)")
    check(header(b, "Upgrade") == ["websocket"], f"the backend sees Upgrade: websocket ({header(b, 'Upgrade')})")
    conn = ",".join(header(b, "Connection")).lower()
    check("upgrade" in [t.strip() for t in conn.split(",")], f"the backend sees Connection with upgrade ({conn})")
    ok = True
    f = read_frame(s, buf)
    if f is None or f[2] != FIRST_FRAME:
        ok = False
        check(False, f"the backend's first frame arrives unchanged (got {f and f[2]!r})")
    buf = f[3] if f else b""
    sent = [frame(0x1, b"break", os.urandom(4)),
            frame(0x2, bytes(range(256)) + bytes(44), os.urandom(4)),
            frame(0x8, (1000).to_bytes(2, "big"), os.urandom(4))]
    for out in sent:
        s.sendall(out)
        got = b""
        while len(got) < len(out):
            f = read_frame(s, buf)
            if f is None or f[0] != 0x1:
                break
            buf = f[3]
            got += bytes.fromhex(f[1].decode())
            # The backend's own text frame came through whole and unmasked.
            if f[2] != frame(0x1, f[1]):
                ok = False
        if got != out:
            ok = False
            check(False, f"a frame from the browser reaches the backend unchanged ({out[:12].hex()}...)")
    f = read_frame(s, buf)
    close_ok = f is not None and f[0] == 0x8 and f[1] == (1008).to_bytes(2, "big") + b"logged out"
    check(ok, "frames both ways unchanged (text 'break', binary 300 bytes, close 1000; the backend's text frames)")
    check(close_ok, "the backend's close 1008 'logged out' reaches the browser intact")
    s.close()
    fact("upgrade", f"101 passed; backend saw Upgrade {header(b, 'Upgrade')}, Connection {conn!r}; "
         f"frames both ways {'unchanged' if ok and close_ok else 'CHANGED'}")


def idle_watch(a, path, answer_pings, result):
    """Open PATH and wait for its end, up to IDLE_LIMIT s; answer the backend's pings when told."""
    try:
        s, r, buf, _ = ws_open(a.https, path)
    except OSError as e:
        result[path, answer_pings] = f"not opened ({e})"
        return
    if r.status != 101:
        result[path, answer_pings] = f"not opened ({r.status})"
        return
    t0 = time.monotonic()
    pings = 0
    s.settimeout(IDLE_LIMIT)
    try:
        while time.monotonic() - t0 < IDLE_LIMIT:
            s.settimeout(max(0.1, IDLE_LIMIT - (time.monotonic() - t0)))
            f = read_frame(s, buf)
            if f is None:
                break
            buf = f[3]
            if f[0] == 0x9:
                pings += 1
                if answer_pings:
                    s.sendall(frame(0xA, f[1], os.urandom(4)))
    except (socket.timeout, TimeoutError):
        pass
    except (ssl.SSLError, OSError):
        pass
    dt = time.monotonic() - t0
    s.close()
    state = f"open after {IDLE_LIMIT} s" if dt >= IDLE_LIMIT - 1 else f"closed after {dt:.0f} s"
    result[path, answer_pings] = state + (f" ({pings} pings, answered)" if answer_pings else f" ({pings} pings, not answered)")


def probe_idle_upgraded(a):
    result = {}
    cases = [("/ws/idle", False), ("/ws/ping", True), ("/ws/ping", False)]
    threads = [threading.Thread(target=idle_watch, args=(a, p, ans, result)) for p, ans in cases]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    fact("idle-upgraded", f"quiet both ways: {result[cases[0]]}; "
         f"backend pings every 50 s, browser answers: {result[cases[1]]}; "
         f"backend pings every 50 s, browser silent: {result[cases[2]]}")
    check(all(not v.startswith("not opened") for v in result.values()), "the three upgraded connections opened")


def vmrss(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


def own_memory(pid):
    """lighttpd's own memory in kB: Pss_Dirty of the mappings below 4 GiB (qemu-user puts the
    ARM program at address 0; above is qemu's), plus its temporary files (lighttpd-upload-*,
    or any regular file it holds open that has no name: in RAM on the unit)."""
    guest, low = 0, False
    with open(f"/proc/{pid}/smaps") as f:
        for line in f:
            first = line.split(" ", 1)[0]
            if "-" in first and ":" not in first:
                low = int(first.split("-")[0], 16) < 1 << 32
            elif low and line.startswith("Pss_Dirty:"):
                guest += int(line.split()[1])
    tmp = 0
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            link = os.readlink(f"/proc/{pid}/fd/{fd}")
            st = os.stat(f"/proc/{pid}/fd/{fd}")
            if stat.S_ISREG(st.st_mode) and ("lighttpd-upload-" in link or link.endswith(" (deleted)")):
                tmp += st.st_size // 1024
        except OSError:
            pass
    return guest, tmp


def backend_sent(a):
    try:
        with open(a.log + ".big") as f:
            return int(f.read() or 0)
    except (FileNotFoundError, ValueError):
        return 0


def big_answer(a, n):
    """GET /big/N by a client with a 64 KiB receive buffer that reads nothing for 6 s, then
    64 KiB every 10 ms: (lighttpd's own memory before, at its most while the client waited,
    the bytes the backend had written by then, whether the answer arrived whole)."""
    try:
        os.unlink(a.log + ".big")
    except FileNotFoundError:
        pass
    before = own_memory(a.pid)
    s = connect(a.https, rcvbuf=65536)
    s.sendall(f"GET /big/{n} HTTP/1.1\r\nHost: {a.https}\r\nConnection: close\r\n\r\n".encode())
    most = before
    for _ in range(30):
        time.sleep(0.2)
        m = own_memory(a.pid)
        most = (max(most[0], m[0]), max(most[1], m[1]))
    sent = backend_sent(a)
    raw = b""
    while True:
        try:
            d = s.recv(65536)
        except (ssl.SSLError, OSError):
            break
        if not d:
            break
        raw += d
        time.sleep(0.01)
    s.close()
    r = Response(raw)
    whole = r.status == 200 and r.body == big_body(n)
    return before, most, sent, whole, r.status, len(r.body)


def probe_big_answer(a):
    # server.stream-response-body = 2 (ruling C-23): lighttpd passes con-consoled's answer on
    # as the browser takes it, and stops reading it when the browser stops; it never holds an
    # answer whole. 1 MiB is a port-log answer's most (W §8); 8 MiB is more than the VM's
    # socket buffers take, so that the back-pressure reaches the backend.
    out = []
    for n in (1 << 20, 8 << 20):
        before, most, sent, whole, st, got = big_answer(a, n)
        grew = (most[0] - before[0]) + (most[1] - before[1])
        out.append(f"{n >> 20} MiB: lighttpd's own memory {before[0]} kB -> at most {most[0]} kB, its temporary files "
                   f"{before[1]} -> {most[1]} kB, while the client read nothing for 6 s; the backend had written "
                   f"{sent >> 10} of {n >> 10} KiB by then; the answer arrived {'whole' if whole else f'NOT whole ({st}, {got} bytes)'}")
        check(whole, f"a {n >> 20} MiB answer to a client that reads slowly arrives whole ({st}, {got} bytes)")
        check(grew < (n >> 10) // 4, f"{n >> 20} MiB: lighttpd does not hold the answer (its memory and files grew {grew} kB)")
        if n > 1 << 20:
            check(sent < n, f"{n >> 20} MiB: the backend is held back while the client does not read ({sent} of {n} bytes written)")
    fact("big-answer", "; ".join(out))


def probe_upgrade_inbound(a):
    # A web terminal whose typing con-consoled does not read (it waits for a slow port, or a
    # pong to go): what lighttpd holds of what the browser keeps sending (its upgrade buffer).
    before = own_memory(a.pid)
    s, r, _, _ = ws_open(a.https, "/ws/sink")
    check(r.status == 101, f"/ws/sink: 101 ({r.status})")
    sent = [0]
    piece = frame(0x2, b"x" * 16384, b"\x01\x02\x03\x04")

    def flood():
        try:
            for _ in range(512):  # 8 MiB
                s.sendall(piece)
                sent[0] += len(piece)
        except (OSError, ssl.SSLError):
            pass
    s.settimeout(30)
    t = threading.Thread(target=flood, daemon=True)
    t.start()
    most = before
    for _ in range(40):
        time.sleep(0.2)
        m = own_memory(a.pid)
        most = (max(most[0], m[0]), max(most[1], m[1]))
    grew = (most[0] - before[0]) + (most[1] - before[1])
    fact("upgrade-inbound", f"a browser sending to a terminal whose backend reads nothing: {sent[0] >> 10} KiB of 8192 "
         f"sent in 8 s; lighttpd's own memory {before[0]} kB -> at most {most[0]} kB, its temporary files "
         f"{before[1]} -> {most[1]} kB (+{grew} kB in all): lighttpd stops reading the browser, and what was sent "
         f"waits in the socket buffers (the VM's take megabytes; the unit's 64 KiB a socket, ruling C-30)")
    check(grew < 256, f"lighttpd does not hold the browser's typing that the backend does not read ({grew} kB)")
    s.close()


def is_open(s):
    try:
        s.setblocking(False)
        d = s.recv(1)
        return d != b""
    except ssl.SSLWantReadError:
        return True
    except BlockingIOError:
        return True
    except (ssl.SSLError, OSError):
        return False


MAX_CONNS = 32  # lighttpd.conf's server.max-connections (ruling C-26)


def probe_rss(a):
    before, own_before = vmrss(a.pid), own_memory(a.pid)[0]
    host = split(a.https)[0]
    socks = []
    t0 = time.monotonic()
    for i in range(MAX_CONNS):
        # 8 from each of four loopback addresses, as browsers on four hosts.
        socks.append(connect(a.https, source=f"127.0.0.{2 + i // 8}" if host == "127.0.0.1" else None))
    took = time.monotonic() - t0
    time.sleep(2)
    after, own_after = vmrss(a.pid), own_memory(a.pid)[0]
    still = sum(1 for s in socks if is_open(s))
    # One more: lighttpd is at server.max-connections.
    extra = "not tried"
    try:
        x = connect(a.https, source="127.0.0.9" if host == "127.0.0.1" else None, timeout=5)
        extra = "served (handshake done)"
        x.close()
    except (socket.timeout, TimeoutError):
        extra = "not served within 5 s"
    except (ssl.SSLError, OSError) as e:
        extra = f"refused ({e.__class__.__name__})"
    for s in socks:
        s.close()
    n = MAX_CONNS
    fact("rss", f"lighttpd's own memory (Pss_Dirty below 4 GiB) {own_before} kB idle, {own_after} kB with {n} idle TLS "
         f"connections (+{own_after - own_before} kB, {(own_after - own_before) / n:.0f} kB each); the qemu-arm process's "
         f"VmRSS {before} -> {after} kB (+{after - before}, the emulator's own included); {still} of {n} open after the "
         f"{took:.0f} s they took to open; one more: {extra}")
    check(still == n, f"{n} idle TLS connections held ({still})")
    check(extra != "served (handshake done)", f"connection {n + 1} is not served while {n} are open")


PROBES = {
    "own-errors": probe_own_errors,
    "backend-retry": probe_backend_retry,
    "static-headers": probe_static_headers,
    "redirect-80": probe_redirect_80,
    "proxied-host": probe_proxied_host,
    "request-size": probe_request_size,
    "restore-size": probe_restore_size,
    "xff": probe_xff,
    "tls-header": probe_tls_header,
    "tls-header-resumed": probe_tls_header_resumed,
    "unclean-path": probe_unclean_path,
    "upgrade": probe_upgrade,
    "idle-upgraded": probe_idle_upgraded,
    "big-answer": probe_big_answer,
    "upgrade-inbound": probe_upgrade_inbound,
    "rss": probe_rss,
}


class Args:
    def __init__(self, argv):
        self.https = self.http = self.https6 = self.web = self.pid = self.cert = self.log = None
        it = iter(argv)
        for k in it:
            name = k.lstrip("-")
            if name not in self.__dict__:
                raise SystemExit(f"web_probe.py: unknown option {k}")
            setattr(self, name, next(it))


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "backend":
        global LOG
        LOG = sys.argv[3] if len(sys.argv) > 3 else None
        backend(sys.argv[2])
        return 0
    if len(sys.argv) >= 3 and sys.argv[1] == "probe" and sys.argv[2] in PROBES:
        a = Args(sys.argv[3:])
        global CERT
        CERT = a.cert
        try:
            PROBES[sys.argv[2]](a)
        except (OSError, ValueError, IndexError) as e:
            check(False, f"{sys.argv[2]}: {e.__class__.__name__}: {e}")
        return 1 if failures else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
