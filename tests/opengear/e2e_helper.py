# SPDX-License-Identifier: GPL-2.0-only
"""test_e2e.sh's helper: the devices on the ports, and raw clients of the attach socket.

Run with python3 -I, on the build VM (native, not under qemu).

  ptys N DIR LINKDIR GID
      N pseudo-terminals, the devices on ports 1..N: LINKDIR/ttyK is a link to the slave
      of port K (owned by root, group GID, mode 0660, as a serial port with the group
      dialout), DIR/name-K holds the slave's name. What the service writes to port K (what
      a session typed) is appended to DIR/typed-K; a file DIR/send-K is written to port K
      (as the device's output) and removed. Runs until killed.

  attach SOCK PORT OUT HOLD [TEXT]
      One raw client: "ATTACH PORT", then everything the service sends appended to OUT as
      it comes, for HOLD seconds or until the service closes. TEXT, if given, is sent once
      the answer has come (what the person types).

  many SOCK PORT N OUT
      N clients of one port, one after the other, each kept open: OUT gets "I ANSWER" per
      client (the first line the service sent), then all are closed.

  web NAME [ARG...]
      One of the web checks, through lighttpd (HTTPS, the unit's certificate the only one
      trusted) to con-consoled: prints "ok: NAME: ..." or "FAIL: NAME: ..." for each thing
      checked and "fact NAME: ..." for what was measured; exit 1 if anything failed. The
      surroundings come from the environment: E2E_CERT (the certificate), E2E_HTTPS and
      E2E_HTTP (lighttpd's HOST:PORT), E2E_DIR (where the session cookies are kept, one file
      a name), E2E_PTYS (ptys' DIR), E2E_BREAKLOG (the breaks the service sent, one line a
      break: "TIOCSBRK DEVICE"), E2E_AUDIT (the activity log), E2E_SOCK (con-consoled's web
      socket), E2E_PIDS ("con-consoled PID lighttpd PID", the qemu-arm processes), E2E_LTLOG
      (lighttpd's error log). The names
      and their arguments are WEB_CHECKS' below.

  mem NAME LABEL PID [LABEL PID ...]
      Prints "fact NAME: LABEL: ..." with each process's VmRSS and the ARM program's own
      memory (Pss_Dirty of the mappings below 4 GiB, as the web checks measure it).

  peak NAME LABEL OUT PROGRAM [ARG...]
      Runs PROGRAM (its output to OUT), its memory looked at every 2 ms until it ends, and
      prints "fact NAME: LABEL: ..." with the most of it; exits with PROGRAM's status.
"""
import base64
import gzip
import hashlib
import html.parser
import io
import json
import os
import re
import select
import socket
import ssl
import subprocess
import sys
import tarfile
import termios
import threading
import time
import urllib.parse


def ptys(n, d, linkdir, gid):
    masters = {}
    for k in range(1, n + 1):
        m, s = os.openpty()
        name = os.ttyname(s)
        os.chown(name, 0, gid)
        os.chmod(name, 0o660)
        # The slave stays open here too: a pty whose slave nobody holds answers EIO.
        masters[m] = (k, s)
        with open(os.path.join(d, "name-%d" % k), "w") as f:
            f.write(name + "\n")
        link = os.path.join(linkdir, "tty%d" % k)
        os.symlink(name, link + ".new")
        os.rename(link + ".new", link)
    while True:
        r, _, _ = select.select(list(masters), [], [], 0.05)
        for m in r:
            k = masters[m][0]
            try:
                data = os.read(m, 4096)
            except OSError:
                data = b""
            if data:
                with open(os.path.join(d, "typed-%d" % k), "ab") as f:
                    f.write(data)
        for m, (k, _) in masters.items():
            p = os.path.join(d, "send-%d" % k)
            try:
                with open(p, "rb") as f:
                    data = f.read()
            except FileNotFoundError:
                continue
            os.unlink(p)
            os.write(m, data)


def connect(sock, port):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(sock)
    c.sendall(b"ATTACH %d\n" % port)
    return c


def attach(sock, port, out, hold, text=None):
    c = connect(sock, port)
    end = time.monotonic() + hold
    answered = False
    with open(out, "ab", buffering=0) as f:
        while time.monotonic() < end:
            r, _, _ = select.select([c], [], [], 0.1)
            if not r:
                continue
            data = c.recv(4096)
            if not data:
                break
            f.write(data)
            if not answered and b"\n" in data:
                answered = True
                if text is not None:
                    c.sendall(text.encode())
    c.close()


def first_line(c):
    line = b""
    c.settimeout(20)
    while not line.endswith(b"\n"):
        b = c.recv(1)
        if not b:
            break
        line += b
    return line.decode(errors="replace").rstrip("\n")


def many(sock, port, n, out):
    conns, lines = [], []
    for i in range(1, n + 1):
        c = connect(sock, port)
        conns.append(c)
        lines.append("%d %s" % (i, first_line(c)))
    with open(out, "w") as f:
        f.write("\n".join(lines) + "\n")
    for c in conns:
        c.close()


# ---------------------------------------------------------------- the web, through lighttpd

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'")
COOKIE = "__Host-con-ng"
KEY = "X-Con-Ng-Key"
keys = {}  # a login's cookie: its key
COOKIE_ATTRS = "; Path=/; HttpOnly; Secure; SameSite=Strict"
# What the Opengear offers (/api/me, the page's data-offers; service.h SERVICE_OFFERS, ruling R7)
OFFERS = ["aaa", "accept-ra", "alerts", "backup", "crypto", "devices", "dhcp-server", "erase-button",
          "findspeed", "mothership", "neighbours-send", "net-both", "network", "notes", "ntp-default", "offbox-backup", "panel",
          "password-policy", "power", "recovery-tftp", "snapshots", "systems", "telnet",
          "update-image", "ups", "usb-consoles"]
E = os.environ.get
failures = 0


def check(name, cond, what):
    global failures
    if not cond:
        failures += 1
    print(f"{'ok' if cond else 'FAIL'}: {name}: {what}", flush=True)
    return cond


def fact(name, value):
    print(f"fact {name}: {value}", flush=True)


def split(hp):
    host, _, port = hp.rpartition(":")
    return host.strip("[]"), int(port)


def web_connect(hp=None, tls=True, source=None, timeout=60, rcvbuf=None):
    """A connection to lighttpd; rcvbuf: the socket's receive buffer, set before the connect
    (it then stays that size: a browser that has stopped reading holds no more)."""
    hp = hp or E("E2E_HTTPS")
    host, port = split(hp)
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    if source:
        s.bind((source, 0))
    s.connect((host, port))
    if tls:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False  # CN=con-ng, reached by address: the certificate alone is trusted
        c.load_verify_locations(E("E2E_CERT"))
        c.set_alpn_protocols(["http/1.1"])
        s = c.wrap_socket(s)
    return s


class Resp:
    def __init__(self, raw):
        head, _, self.body = raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        parts = lines[0].decode("latin-1").split(" ", 2)
        self.status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        self.headers = []
        for line in lines[1:]:
            k, _, v = line.decode("latin-1").partition(":")
            self.headers.append((k.strip(), v.strip()))

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    def get(self, name):
        v = self.all(name)
        return v[0] if v else None

    def text(self):
        return self.body.decode("utf-8", "replace")

    def to(self):
        """Where it sends the browser: a redirect's Location, or the next page of the page after
        a login, which has the login's key as the header does; None: nowhere."""
        if self.status == 303:
            return self.get("Location")
        m = re.search(r' data-key="([0-9a-f]{96})" data-next="([^"]*)"', self.text())
        return m[2] if self.status == 200 and m and m[1] == self.get(KEY) else None

    def __str__(self):
        return f"{self.status} {self.text()[:120]!r}"


def auth(cookie):
    """The header lines of a login: its cookie, and the key given with it (docs: the login's guard)."""
    return f"Cookie: {COOKIE}={cookie}\r\n{KEY}: {keys.get(cookie, '')}"


def request(method, path, cookie=None, form=None, body=None, origin=True, extra=(), source=None,
            hp=None, tls=True, host=None, data=None, ctype=None):
    """One request, Connection: close, the whole answer read. data: the body's bytes as they
    are, of type ctype (the settings restore's upload)."""
    hp = hp or E("E2E_HTTPS")
    host = host or hp
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    if origin:
        lines.append(f"Origin: https://{host}")
    if cookie:
        lines.append(auth(cookie))
    if data is not None:
        lines.append(f"Content-Type: {ctype}")
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        lines.append("Content-Type: application/x-www-form-urlencoded")
    elif body is not None:
        data = json.dumps(body).encode()
        lines.append("Content-Type: application/json")
    else:
        data = b""
    if method not in ("GET", "HEAD"):
        lines.append(f"Content-Length: {len(data)}")
    lines += list(extra) + ["Connection: close", "", ""]
    s = web_connect(hp, tls, source)
    try:
        s.sendall("\r\n".join(lines).encode() + data)
    except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
        pass  # an answer before the whole body (a refusal from the head): read it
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
    return Resp(raw)


def token_of(r):
    """The session cookie a response sets ("" when it clears it, None when it sets none), and
    whether its attributes are the contract's."""
    for v in r.all("Set-Cookie"):
        if v.startswith(COOKIE + "="):
            value, _, attrs = v[len(COOKIE) + 1:].partition(";")
            keys[value] = r.get(KEY) or ""
            return value, ";" + attrs == COOKIE_ATTRS
    return None, False


def keep(name, token):
    with open(os.path.join(E("E2E_DIR"), "cookie-" + name), "w") as f:
        f.write(f"{token} {keys.get(token, '')}")


def kept(name):
    with open(os.path.join(E("E2E_DIR"), "cookie-" + name)) as f:
        token, _, key = f.read().strip().partition(" ")
    keys[token] = key
    return token


def login(user, password, source=None, extra=()):
    return request("POST", "/login", form={"name": user, "password": password}, source=source, extra=extra)


def frame(opcode, payload, mask=None):
    head = bytes([0x80 | opcode])
    n, bit = len(payload), 0x80 if mask else 0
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


class WS:
    """A browser's terminal: the handshake to /ws/port/N, then frames."""

    def __init__(self, port, cookie, source=None, rcvbuf=None):
        self.s = web_connect(source=source, rcvbuf=rcvbuf)
        hp = E("E2E_HTTPS")
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET /ws/port/{port} HTTP/1.1\r\nHost: {hp}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                        f"Origin: https://{hp}\r\n{auth(cookie)}\r\n\r\n").encode())
        raw = b""
        while b"\r\n\r\n" not in raw:
            d = self.s.recv(65536)
            if not d:
                break
            raw += d
        head, _, self.buf = raw.partition(b"\r\n\r\n")
        self.r = Resp(head + b"\r\n\r\n")
        want = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
        self.ok = self.r.status == 101 and self.r.get("Sec-WebSocket-Accept") == want
        self.got = b""       # every binary payload, joined
        self.close = None    # (code, reason) of the server's close frame
        self.ended = False   # the connection has ended

    def send(self, opcode, payload):
        self.s.sendall(frame(opcode, payload, os.urandom(4)))

    def _frame(self):
        b = self.buf
        if len(b) < 2:
            return None
        n, hl = b[1] & 0x7F, 2
        if n == 126:
            hl = 4
        elif n == 127:
            hl = 10
        if len(b) < hl:
            return None
        if n == 126:
            n = int.from_bytes(b[2:4], "big")
        elif n == 127:
            n = int.from_bytes(b[2:10], "big")
        if len(b) < hl + n:
            return None
        self.buf = b[hl + n:]
        return b[0] & 0x0F, b[hl:hl + n]

    def pump(self, until, timeout):
        """Read frames until until(self) holds, the connection ends, or timeout s pass; pings are
        answered. Whether until holds."""
        end = time.monotonic() + timeout
        while not until(self):
            f = self._frame()
            if f is not None:
                op, payload = f
                if op == 0x2 or op == 0x0:
                    self.got += payload
                elif op == 0x9:
                    self.send(0xA, payload)
                elif op == 0x8:
                    code = int.from_bytes(payload[:2], "big") if len(payload) >= 2 else None
                    self.close = (code, payload[2:].decode("utf-8", "replace"))
                continue
            if self.ended or time.monotonic() >= end:
                break
            self.s.settimeout(max(0.05, min(1.0, end - time.monotonic())))
            try:
                d = self.s.recv(65536)
            except (socket.timeout, TimeoutError):
                continue
            except (ssl.SSLError, OSError):
                d = b""
            if not d:
                self.ended = True
            self.buf += d
        return until(self)

    def has(self, text):
        return self.pump(lambda w: text in w.got, 30)

    def bye(self):
        try:
            self.send(0x8, (1000).to_bytes(2, "big"))
            self.pump(lambda w: w.close is not None or w.ended, 10)
        except OSError:
            pass
        self.s.close()


def typed(port):
    try:
        with open(os.path.join(E("E2E_PTYS"), f"typed-{port}"), "rb") as f:
            return f.read()
    except FileNotFoundError:
        return b""


def wait_typed(port, text, timeout=30):
    end = time.monotonic() + timeout
    while text not in typed(port) and time.monotonic() < end:
        time.sleep(0.1)
    return text in typed(port)


def device_sends(port, data):
    """Port PORT's device sends data (after what it was given before has gone)."""
    d = E("E2E_PTYS")
    p = os.path.join(d, f"send-{port}")
    end = time.monotonic() + 60
    while os.path.exists(p) and time.monotonic() < end:
        time.sleep(0.02)
    with open(p + ".new", "wb") as f:
        f.write(data)
    os.rename(p + ".new", p)


def breaks():
    try:
        with open(E("E2E_BREAKLOG")) as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []


def pty_name(port):
    with open(os.path.join(E("E2E_PTYS"), f"name-{port}")) as f:
        return f.read().strip()


# ---- the checks (test_e2e.sh calls them in this order)

def web_login_root_default(name):
    r = login("root", "default")
    tok, attrs = token_of(r)
    check(name, r.to() == "/password", f"root/default: 303 to /password ({r.status} {r.to()})")
    check(name, tok is not None and len(tok) == 64 and all(c in "0123456789abcdef" for c in tok) and attrs,
          f"the cookie: {COOKIE}, 64 lower-case hex digits{COOKIE_ATTRS} ({r.all('Set-Cookie')})")
    r = request("GET", "/api/ports", tok)
    check(name, r.status == 403 and r.body == b"the password must be changed first\n",
          f"/api/ports while must_change: 403 the password must be changed first ({r})")
    r = request("GET", "/", tok)
    check(name, r.to() == "/password", f"/ while must_change: 303 to /password ({r.status})")
    keep("root", tok or "")


def web_forced_change(name, new):
    old = kept("root")
    r = request("POST", "/password", old, form={"name": "root", "current": "default", "new": new, "again": new})
    tok, attrs = token_of(r)
    check(name, r.to() == "/" and tok and tok != old and attrs,
          f"the change: 303 to /, a new session ({r.status} {r.to()})")
    r = request("GET", "/api/me", old)
    check(name, r.status == 401 and r.body == b"not logged in\n", f"the old session ended: 401 not logged in ({r})")
    r = request("GET", "/", tok)
    page = r.text()
    check(name, r.status == 200 and r.get("Content-Type") == "text/html; charset=utf-8"
          and f'data-user="root" data-role="admin" data-offers="{" ".join(OFFERS)}"' in page,
          f"/ serves the console page, offers {' '.join(OFFERS)} ({r.status} {r.get('Content-Type')})")
    keep("root", tok or "")


def web_ports_list(name):
    tok = kept("root")
    r = request("GET", "/api/ports", tok)
    try:
        ports = json.loads(r.body)
    except ValueError:
        ports = None
    check(name, r.status == 200 and r.get("Content-Type") == "application/json" and isinstance(ports, list)
          and [p.get("n") for p in ports] == list(range(1, 49)),
          f"/api/ports for root: 48 ports, 1 to 48 ({r.status}, {len(ports) if isinstance(ports, list) else r.body[:80]!r})")
    r = request("GET", "/api/me", tok)
    try:
        me = json.loads(r.body)
    except ValueError:
        me = {}
    check(name, r.status == 200 and me.get("user") == "root" and me.get("offers") == OFFERS,
          f"/api/me: root, offers {OFFERS} ({r})")


def web_login(name, user, password):
    r = login(user, password)
    tok, _ = token_of(r)
    check(name, r.to() == "/" and tok, f"{user} logs in: on to / ({r.status} {r.to()})")
    keep(user, tok or "")


def web_terminal(name):
    w = WS(1, kept("og-alice"))
    check(name, w.ok, f"og-alice: /ws/port/1 answers 101 with the right Sec-WebSocket-Accept ({w.r.status})")
    check(name, w.has(b"live-3"), "the scrollback arrives (live-3)")
    w.send(0x2, b"typed-by-web\r")
    check(name, wait_typed(1, b"typed-by-web\r"), f"what the browser types reaches the device ({typed(1)[-60:]!r})")
    device_sends(1, b"web-live-4\r\n")
    check(name, w.has(b"web-live-4"), "the device's output arrives")
    dev, before = pty_name(1), len(breaks())
    w.send(0x1, b"break")
    end = time.monotonic() + 30
    while time.monotonic() < end and f"TIOCSBRK {dev}" not in breaks()[before:]:
        time.sleep(0.1)
    check(name, f"TIOCSBRK {dev}" in breaks()[before:], f"the text frame break: a break on port 1's device {dev} ({breaks()[before:]})")
    check(name, b"break" not in typed(1), "the word break did not reach the device as letters")
    r = request("GET", "/api/ports", kept("og-alice"))
    try:
        att = json.loads(r.body)[0]["attached"]
    except (ValueError, LookupError, TypeError):
        att = None
    check(name, isinstance(att, list) and any(a.get("user") == "og-alice" and a.get("via") == "web" for a in att),
          f"/api/ports shows og-alice on port 1 via web ({att})")
    w.bye()


def web_terminal_watch(name):
    w = WS(1, kept("og-bob"))
    check(name, w.ok, f"og-bob (watches port 1): 101 ({w.r.status})")
    before = len(breaks())
    w.send(0x2, b"typed-by-bob-web\r")
    w.send(0x1, b"break")
    device_sends(1, b"bob-sees-5\r\n")
    check(name, w.has(b"bob-sees-5"), "the watcher sees the device's output")
    time.sleep(3)
    check(name, b"typed-by-bob-web" not in typed(1), "the watcher's typing did not reach the device")
    check(name, len(breaks()) == before, f"the watcher's break was not sent ({breaks()[before:]})")
    w.bye()


WEB_TERMS = 4  # con-consoled's cap (R6, 4 by ruling C-28)


def web_terminal_cap(name):
    tok = kept("root")
    ws = [WS(n, tok) for n in range(3, 3 + WEB_TERMS)]
    check(name, all(w.ok for w in ws), f"{WEB_TERMS} web terminals (root, ports 3 to {2 + WEB_TERMS}): 101 each ({[w.r.status for w in ws]})")
    one_more = WS(3 + WEB_TERMS, tok)
    one_more.pump(lambda w: w.close is not None or w.ended, 30)
    text = f"the unit already has {WEB_TERMS} web terminals open"
    check(name, one_more.r.status == 101 and one_more.close == (1013, text),
          f"one more (port {3 + WEB_TERMS}): 101, then closed 1013 {text} ({one_more.r.status}, {one_more.close})")
    one_more.s.close()
    for w in ws:
        w.bye()


def web_logout_ends_terminal(name, password):
    r = login("root", password)
    tok, _ = token_of(r)
    w = WS(2, tok)
    check(name, w.ok, f"a second session of root: /ws/port/2 101 ({w.r.status})")
    t0 = time.monotonic()
    r = request("POST", "/logout", tok)
    gone, _ = token_of(r)
    check(name, r.to() == "/login" and gone == "", f"POST /logout: 303 to /login, the cookie cleared ({r.status})")
    w.pump(lambda x: x.close is not None or x.ended, 20)
    dt = time.monotonic() - t0
    fact(name, f"the terminal closed {dt:.1f} s after the logout (con-consoled checks each terminal every 10 s)")
    # The check runs every 10 s: up to 10 s after the logout, and the time qemu-user takes.
    check(name, w.close == (1008, "logged out") and dt <= 11, f"closed 1008 logged out within 10 s ({w.close}, {dt:.1f} s)")
    w.s.close()


def users_of(tok):
    r = request("GET", "/api/users", tok)
    try:
        return {u["name"]: u for u in json.loads(r.body)}
    except (ValueError, LookupError, TypeError):
        return {}


def web_user_admin(name, step):
    tok = kept("root")
    if step == "create":
        r = request("POST", "/api/users", tok, body={"name": "og-carol", "password": "carol-pass-1", "role": "user",
                                                     "ports": [1], "watch": [], "manage": [], "keys": []})
        check(name, r.status == 201, f"POST /api/users og-carol: 201 ({r})")
        u = users_of(tok).get("og-carol", {})
        check(name, u.get("role") == "user" and u.get("ports") == [1] and u.get("must_change") is True and "hash" not in u,
              f"GET /api/users lists og-carol, port 1, must_change ({u})")
    elif step == "change":
        r = request("PUT", "/api/users/og-carol", tok, body={"password": "carol-pass-2"})
        check(name, r.status == 200, f"PUT /api/users/og-carol (a new password): 200 ({r})")
    elif step == "own-password":
        # og-carol's first login: the password set by the administrator must be changed, on the password page
        r = login("og-carol", "carol-pass-2")
        tok, _ = token_of(r)
        check(name, r.to() == "/password", f"og-carol logs in: 303 to /password ({r.status})")
        r = request("POST", "/password", tok, form={"name": "og-carol", "current": "carol-pass-2", "new": "carol-pass-3",
                                                   "again": "carol-pass-3"})
        check(name, r.to() == "/", f"og-carol changes it: 303 to / ({r.status})")
    elif step == "delete":
        r = request("DELETE", "/api/users/og-carol", tok)
        check(name, r.status == 204 and r.body == b"", f"DELETE /api/users/og-carol: 204 ({r})")
        check(name, "og-carol" not in users_of(tok), "GET /api/users no longer lists og-carol")


def web_xff_forged(name):
    # From 127.0.0.7 (a browser elsewhere), each try with an X-Forwarded-For of its own: the
    # limiter counts the address lighttpd saw, so the sixth is held off.
    for i in range(5):
        r = login("og-bob", "wrong-password", source="127.0.0.7", extra=[f"X-Forwarded-For: 192.0.2.{10 + i}"])
        check(name, r.status == 401 and "Wrong user name or password." in r.text(), f"wrong password {i + 1} (forged 192.0.2.{10 + i}): 401 ({r.status})")
    r = login("og-bob", "default", source="127.0.0.7", extra=["X-Forwarded-For: 192.0.2.99"])
    check(name, r.status == 429 and "Too many attempts. Wait half a minute." in r.text(),
          f"the sixth, the right password, forged 192.0.2.99: 429 Too many attempts ({r.status})")
    r = login("og-bob", "default")
    check(name, r.to() == "/", f"from 127.0.0.1 og-bob still logs in: 303 ({r.status})")
    with open(E("E2E_AUDIT")) as f:
        lines = [l for l in f if " web login" in l and "og-bob" in l]
    refused = [l for l in lines if l.rstrip("\n").endswith(" og-bob 127.0.0.7 web login refused")]
    check(name, len(refused) == 5 and not any("192.0.2." in l for l in lines),
          f"the activity log: 5 refusals from 127.0.0.7, no forged address ({[l.strip() for l in lines]})")


def headers_once(name, path, r, cache):
    """W §2.6's headers once each, and Cache-Control: cache (a string), "no-store" (True) or none."""
    for h, v in (("Content-Security-Policy", CSP), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "same-origin")):
        check(name, r.all(h) == [v], f"{path}: {h} once, as W §2.6 ({r.all(h)})")
    want = [cache] if isinstance(cache, str) else ["no-store"] if cache else []
    check(name, r.all("Cache-Control") == want, f"{path}: Cache-Control {want or 'none'} ({r.all('Cache-Control')})")


def web_static_headers(name):
    for path, ctype in (("/static/app.css", "text/css; charset=utf-8"), ("/static/term/terminal.js", "text/javascript; charset=utf-8")):
        r = request("GET", path, origin=False)
        check(name, r.status == 200 and r.get("Content-Type") == ctype, f"{path}: 200 {ctype} ({r.status} {r.get('Content-Type')})")
        # without the static files' version: asked again each time (test_lighttpd.sh's
        # static-headers checks the versioned URLs and the gzip copies)
        headers_once(name, path, r, "no-cache")
    for path in ("/login", "/api/me"):
        r = request("GET", path, origin=False)
        check(name, r.status in (200, 401), f"{path}: con-consoled's answer ({r.status})")
        headers_once(name, path, r, True)


def web_80_redirect(name):
    r = request("GET", "/port/3?x=1", hp=E("E2E_HTTP"), tls=False, host="con-ng.example", origin=False)
    check(name, r.status == 301 and r.get("Location") == "https://con-ng.example/port/3?x=1",
          f"http://con-ng.example/port/3?x=1: 301 to https://con-ng.example/port/3?x=1 ({r.status} {r.get('Location')})")
    headers_once(name, "port 80", r, True)


def port_json(port, tok):
    try:
        return next(p for p in json.loads(request("GET", "/api/ports", tok).body) if p["n"] == port)
    except (ValueError, StopIteration, TypeError, KeyError):
        return {}


def error_of(r):
    try:
        return json.loads(r.body).get("error")
    except (ValueError, AttributeError):
        return None


LINE = {"baud": 9600, "data_bits": 8, "parity": "N", "stop_bits": 1}


def web_alerts(name):
    tok = kept("root")
    r = request("GET", "/api/devices", tok)
    try:
        types = {d["key"]: d for d in json.loads(r.body)}
    except (ValueError, KeyError, TypeError):
        types = {}
    check(name, len(types) == 16 and "Fatal trap" in types.get("juniper", {}).get("default", []),
          f"/api/devices: 16 device types with their texts ({len(types)})")
    r = request("PUT", "/api/ports/7", tok, body={"name": "core", "line": LINE, "device": "juniper", "alerts": ["Fatal trap", "db> "]})
    check(name, r.status == 200, f"port 7 set to alert on two texts ({r.status})")
    device_sends(7, b"ok\r\nFATAL trap 12: page")
    device_sends(7, b" fault\r\nfatal trap again\r\n")
    end = time.monotonic() + 30
    a = {}
    while time.monotonic() < end and not a.get("count"):
        time.sleep(0.2)
        a = port_json(7, tok).get("alert", {})
    time.sleep(0.5)
    a = port_json(7, tok).get("alert", {})
    check(name, a.get("count") == 1 and a.get("last") == "the device sent: FATAL trap 12: page fault",
          f"the device's line raises one alert, its repeat none ({a})")
    want = " - - ALERT port 7 (core): the device sent: FATAL trap 12: page fault\n"
    with open(E("E2E_AUDIT")) as f:
        check(name, f.read().count(want) == 1, "the activity log has it once")
    r = request("POST", "/api/ports/7/alerts/ack", tok, body={"seen": 1})
    check(name, r.status == 200 and port_json(7, tok).get("alert", {}).get("count") == 0, f"acknowledged ({r})")
    check(name, audit_has("acknowledged 1 alerts on port 7"), "the acknowledgement is in the activity log")


class Talker(threading.Thread):
    """Port PORT's device, talking at SPEED: a Return at it gets a prompt, at another garbage."""

    def __init__(self, port, speed):
        super().__init__(daemon=True)
        self.port, self.want, self.stop, self.seen = port, speed, False, []
        self.fd = os.open(pty_name(port), os.O_RDWR | os.O_NOCTTY)

    def speed(self):
        return termios.tcgetattr(self.fd)[5]

    def run(self):
        n = len(typed(self.port))
        while not self.stop:
            t = typed(self.port)
            if b"\r" in t[n:]:
                s = self.speed()
                self.seen.append(s)
                device_sends(self.port, b"\r\nswitch> " if s == self.want else b"\xff\x80\xfe\x01")
            n = len(t)
            time.sleep(0.02)


def web_find_speed(name):
    tok = kept("root")
    t = Talker(8, termios.B38400)
    t.start()
    before = t.speed()
    got = []
    first = threading.Thread(target=lambda: got.append(request("POST", "/api/ports/8/findspeed", tok)))
    t0 = time.monotonic()
    first.start()
    while t.speed() == before and time.monotonic() < t0 + 20:
        time.sleep(0.02)
    r = request("POST", "/api/ports/8/findspeed", tok)
    check(name, r.status == 409 and error_of(r) == "the port's speed is being found already", f"a second search meanwhile: 409 ({r})")
    r = request("GET", "/api/status", tok)
    check(name, r.status == 200, f"the service answers others meanwhile ({r.status})")
    first.join(60)
    took = time.monotonic() - t0
    try:
        f = json.loads(got[0].body)
    except (ValueError, IndexError):
        f = {}
    check(name, f.get("best") == 38400 and len(f.get("probes", [])) == 7, f"the device's speed found ({got and got[0]})")
    check(name, t.speed() == before == termios.B9600, f"the port is back at 9600 ({t.speed()}), after {took:.1f} s")
    check(name, len(t.seen) == 7 and len(set(t.seen)) == 7, f"seven speeds tried ({t.seen})")
    # the browser goes half way
    s = web_connect()
    hp = E("E2E_HTTPS")
    s.sendall((f"POST /api/ports/8/findspeed HTTP/1.1\r\nHost: {hp}\r\nOrigin: https://{hp}\r\n"
               f"{auth(tok)}\r\nContent-Length: 0\r\n\r\n").encode())
    t0 = time.monotonic()
    while t.speed() == before and time.monotonic() < t0 + 20:
        time.sleep(0.02)
    left = t.speed() != before
    s.close()
    t0 = time.monotonic()
    time.sleep(0.2)
    # its own speed again, and still a while later (a trial of 9600 comes once, first)
    while t.speed() != before and time.monotonic() < t0 + 30:
        time.sleep(0.05)
    took = time.monotonic() - t0
    time.sleep(2)
    check(name, left and t.speed() == before, "the browser gone half way: the port gets its own speed back")
    fact(name, f"after the browser had gone the port was back at 9600 in {took:.1f} s")
    t.stop = True
    t.join()
    os.close(t.fd)


def web_tags(name):
    tok = kept("root")
    state = os.path.dirname(E("E2E_AUDIT"))
    r = request("GET", "/api/tags", tok)
    check(name, r.status == 404 and error_of(r) == "the unit is not enrolled with a mothership", f"not enrolled: 404 ({r})")
    check(name, "tags" not in port_json(5, tok), "and no tags in /api/ports")
    st = os.stat(state)
    files = {"mothership.json": b'{"address":"ms:7022","name":"unit-1"}'}
    for f, doc in (("mothership-tags.json", {"version": 3, "generation": 1, "tag_list": [
            {"id": 7, "name": "firewall", "color": "#c0392b", "comment": "the edge"}, {"id": 9, "name": "dmz", "color": "#F1C40F", "comment": ""}]}),
            ("mothership-db.json", {"version": 8, "port_tags": {"5": [7, 9, 404]}})):
        files[f] = json.dumps({"db": base64.b64encode(json.dumps(doc).encode()).decode(), "sig": ""}).encode()
    try:
        for f, data in files.items():
            p = os.path.join(state, f)
            with open(p + ".new", "wb") as h:
                h.write(data)
            os.chown(p + ".new", st.st_uid, st.st_gid)
            os.chmod(p + ".new", 0o600)
            os.rename(p + ".new", p)
        end = time.monotonic() + 30
        while time.monotonic() < end and port_json(5, tok).get("tags") != [9, 7]:
            time.sleep(0.2)
        r = request("GET", "/api/ports", tok)
        check(name, port_json(5, tok).get("tags") == [9, 7] and r.get("Tags-Version") == "1.3",
              f"enrolled: port 5's tags by name, the table's version ({port_json(5, tok).get('tags')}, {r.get('Tags-Version')})")
        r = request("GET", "/api/tags", tok)
        check(name, r.status == 200 and [g["name"] for g in json.loads(r.body)["tags"]] == ["dmz", "firewall"], f"/api/tags ({r})")
        r = request("GET", "/port/5", tok)
        check(name, 'style="background:#c0392b;color:#ffffff" title="the edge">firewall</span>' in r.text(), "the port's page shows them")
        r = request("POST", "/api/ports/5/tags", tok, body={"tags": [7]})
        check(name, r.status == 503 and error_of(r) == "mothership cannot be reached", f"a change without con-uplink: 503 ({r})")
    finally:
        for f in files:
            try:
                os.unlink(os.path.join(state, f))
            except FileNotFoundError:
                pass
    check(name, "tags" not in port_json(5, tok), "left again: no tags")


def backend_answers():
    r = request("GET", "/login", origin=False)
    return r.status == 200 and b'name="password"' in r.body, r.status


def sockets_of(pid):
    n = 0
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            n += os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:")
        except OSError:
            pass
    return n


def web_connections():
    """The connections open on con-consoled's web socket, or waiting to be accepted. Their
    sockets have the listener's path but are of the network namespace of whoever connected:
    lighttpd's and ours, not the service's."""
    n = 0
    with open("/proc/net/unix") as f:
        for l in f.read().splitlines()[1:]:
            w = l.split(None, 7)  # Num RefCount Protocol Flags Type St Inode Path
            n += len(w) == 8 and w[5] in ("02", "03") and w[7] == E("E2E_SOCK")
    return n


def lighttpd_log():
    try:
        with open(E("E2E_LTLOG"), errors="replace") as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []


def web_seventeenth(name):
    # W §10 backend-retry: after a failed connection lighttpd answers 503 by itself for a
    # while. Does con-consoled's close of a 17th connection at accept (R6) count as one?
    pid = dict(zip(*[iter(E("E2E_PIDS").split())] * 2))["con-consoled"]
    ok, st = backend_answers()
    check(name, ok, f"before: /login is con-consoled's ({st})")
    # the request just made, and those before, off con-consoled's socket: one still open
    # would take one of the 16 places
    end = time.monotonic() + 30
    while web_connections() > 0 and time.monotonic() < end:
        time.sleep(0.02)
    left = web_connections()
    check(name, left == 0, f"no connection left on con-consoled's socket before the 16 ({left})")
    n0 = sockets_of(pid)
    t0 = time.monotonic()
    held = []
    for _ in range(16):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(E("E2E_SOCK"))
        held.append(c)
    while sockets_of(pid) < n0 + 16 and time.monotonic() - t0 < 5:
        time.sleep(0.05)
    taken = sockets_of(pid) - n0
    seen = web_connections()
    check(name, seen == 16, f"the 16 seen on con-consoled's socket, as the wait before looks for them ({seen})")
    # a 17th of our own, straight to the socket: closed at accept
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(E("E2E_SOCK"))
    c.settimeout(5)
    try:
        c.sendall(b"GET /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        raw = c.recv(64)
        raw17 = f"answered {raw[:12]!r}" if raw else "closed (end of stream)"
    except (ConnectionResetError, BrokenPipeError):
        raw17 = "closed (reset)"
    except (socket.timeout, TimeoutError):
        raw17 = "no answer in 5 s"
    c.close()
    log0 = len(lighttpd_log())
    t1 = time.monotonic()
    ok, st = backend_answers()
    took = time.monotonic() - t1
    held_for = time.monotonic() - t0
    for c in held:
        c.close()
    t2 = time.monotonic()
    tries = []
    while time.monotonic() - t2 < 30:
        back, st2 = backend_answers()
        tries.append(st2 if not back else "con-consoled")
        if back:
            break
        time.sleep(0.1)
    dt = time.monotonic() - t2
    said = [l.split(") ", 1)[-1] for l in lighttpd_log()[log0:]]
    fact(name, f"16 connections held on con-consoled's socket (it had taken {taken}); a 17th of our own: {raw17}; "
         f"a request through lighttpd meanwhile: {st} from {'con-consoled' if ok else 'lighttpd'} after {took:.1f} s "
         f"(the 16 held for {held_for:.1f} s in all; con-consoled ends a connection without a request after 10 s); "
         f"lighttpd logged: {said or 'nothing'}; once the 16 were closed, con-consoled answered again after {dt:.1f} s "
         f"(answers before that: {tries[:-1] if back else tries})")
    check(name, taken == 16 and raw17.startswith("closed"), f"con-consoled took 16 and closed a 17th at accept ({taken}, {raw17})")
    check(name, back, "con-consoled is reached again once the 16 are closed")


def mem(pid):
    """(VmRSS kB, the ARM program's own memory in kB): Pss_Dirty of the mappings below 4 GiB
    (qemu-user puts the guest at address 0; above is qemu's own)."""
    rss = guest = 0
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
    low = False
    with open(f"/proc/{pid}/smaps") as f:
        for line in f:
            first = line.split(" ", 1)[0]
            if "-" in first and ":" not in first:
                low = int(first.split("-")[0], 16) < 1 << 32
            elif low and line.startswith("Pss_Dirty:"):
                guest += int(line.split()[1])
    return rss, guest


def web_memory_idle(name):
    pids = dict(zip(*[iter(E("E2E_PIDS").split())] * 2))
    for k, v in pids.items():
        rss, guest = mem(v)
        fact(name, f"{k} before any web request: VmRSS {rss} kB; the ARM program's own (Pss_Dirty below 4 GiB) {guest} kB")
    check(name, all(os.path.exists(f"/proc/{v}") for v in pids.values()), "measured")


def web_memory(name):
    pids = dict(zip(*[iter(E("E2E_PIDS").split())] * 2))
    ports = list(range(3, 3 + WEB_TERMS))
    tok = kept("root")
    line = b"%02d %06d the device's output, a line of a port that talks a great deal ..........\r\n"
    # First each port's scrollback and port-log ring filled (128 KiB), which a terminal does
    # not add: then the baseline.
    for p in ports:
        device_sends(p, b"".join(line % (p, i) for i in range(1600)))
    time.sleep(10)
    base = {k: mem(v) for k, v in pids.items()}
    ws = []
    end = time.monotonic() + 30
    while len(ws) < WEB_TERMS and time.monotonic() < end:
        # 64 KiB of receive buffer, kept: the VM's own buffers (megabytes a socket on
        # loopback) would otherwise take everything, where the unit's browser is elsewhere
        w = WS(ports[len(ws)], tok, rcvbuf=65536)
        if w.ok:
            ws.append(w)
        else:
            w.s.close()
            time.sleep(0.5)  # the cap check's terminals still closing
    check(name, len(ws) == WEB_TERMS, f"{WEB_TERMS} web terminals open, none reading ({len(ws)})")
    peak = dict(base)
    sent, last_ping, t0 = 0, time.monotonic(), time.monotonic()
    for rnd in range(96):
        for p in ports:
            device_sends(p, b"".join(line % (p, 1600 + rnd * 800 + i) for i in range(800)))
        sent += 800 * len(line % (0, 0))
        for k, v in pids.items():
            m = mem(v)
            peak[k] = (max(peak[k][0], m[0]), max(peak[k][1], m[1]))
        if time.monotonic() - last_ping > 20:
            # lighttpd closes an upgraded connection after 60 s without a read from the
            # browser: a ping keeps it, and reads nothing.
            for w in ws:
                w.send(0x9, b"")
            last_ping = time.monotonic()
    for _ in range(20):
        time.sleep(0.5)
        for k, v in pids.items():
            m = mem(v)
            peak[k] = (max(peak[k][0], m[0]), max(peak[k][1], m[1]))
    took = time.monotonic() - t0
    for w in ws:
        w.pump(lambda x: x.close is not None or x.ended, 20)
    dropped = sum(1 for w in ws if w.close == (1008, "dropped: not reading the device's output fast enough"))
    got = [len(w.got) // 1024 for w in ws]
    for k in pids:
        fact(name, f"{k}: VmRSS {base[k][0]} kB -> {peak[k][0]} kB (+{peak[k][0] - base[k][0]}); the ARM program's own "
             f"(Pss_Dirty below 4 GiB) {base[k][1]} kB -> {peak[k][1]} kB (+{peak[k][1] - base[k][1]})")
    fact(name, f"{WEB_TERMS} terminals not reading (64 KiB receive buffers), {sent // 1024} KiB sent through each port in {took:.0f} s: {dropped} dropped "
         f"(1008 not reading fast enough); KiB each had received when read afterwards: {got}")
    for w in ws:
        w.s.close()
    check(name, all(os.path.exists(f"/proc/{v}") for v in pids.values()), "con-consoled and lighttpd still run")


# ---- network, crypto, backup and restore (plan 3)

class Needs(html.parser.HTMLParser):
    """The tab buttons of the page (data-tab), each with its text and data-needs."""

    def __init__(self):
        super().__init__()
        self.tabs, self.cur = [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "button" and "data-tab" in a:
            self.cur = [a.get("data-needs") or "", ""]
            self.tabs.append(self.cur)

    def handle_endtag(self, tag):
        if tag == "button":
            self.cur = None

    def handle_data(self, data):
        if self.cur is not None:
            self.cur[1] += data


def shown(needs, offers):
    """Whether ui.js applyOffers leaves an element of that data-needs ("!x": only without x)."""
    if not needs:
        return True
    return needs[1:] not in offers if needs.startswith("!") else any(n in offers for n in needs.split("|"))


def web_offers(name):
    tok = kept("root")
    r = request("GET", "/api/me", tok)
    try:
        offers = json.loads(r.body).get("offers")
    except (ValueError, AttributeError):
        offers = None
    check(name, r.status == 200 and offers == OFFERS, f"/api/me offers {OFFERS} ({offers})")
    r = request("GET", "/", tok)
    page = r.text()
    check(name, f'data-offers="{" ".join(OFFERS)}"' in page and 'id="settings-open"' in page,
          f"the page: data-offers \"{' '.join(OFFERS)}\", the ⚙ Settings button there ({r.status})")
    p = Needs()
    p.feed(page)
    left = [t.strip() for n, t in p.tabs if shown(n, OFFERS)]
    gone = [t.strip() for n, t in p.tabs if not shown(n, OFFERS)]
    check(name, all(t in left for t in ("Network", "Crypto", "Backup", "Login servers", "Mothership")),
          f"the Settings tabs Network, Crypto, Backup, Login servers and Mothership are left by the offers ({left}; {gone})")


R1 = {"hostname": "con-ng", "eth0": {"mode": "both", "address": "192.168.0.1/24"},
      "eth1": {"mode": "static", "address": "192.168.250.1/24"}}
# eth1 with its DHCP server turned on (off by default), on the suggested range.
ETH1_SERVER = dict(R1["eth1"], dhcp_server={"from": "192.168.250.100", "to": "192.168.250.199"})
# The change confirmed: eth0 fixed with a gateway (DHCP and 192.168.0.1 go), a name server, a
# time server, a host name, 4 minutes to confirm the next change; eth1's DHCP server on.
CHANGE1 = {"hostname": "con-ng-e2e", "eth0": {"mode": "static", "address": "192.0.2.50/24", "gateway": "192.0.2.1"},
           "eth1": ETH1_SERVER, "dns": ["192.0.2.53"], "ntp": ["192.0.2.123"], "syslog": "", "rollback_minutes": 4}
# The change not confirmed: eth1 (the emergency port) moved, with another range.
CHANGE2 = dict(CHANGE1, eth1={"mode": "static", "address": "192.168.251.1/24",
                              "dhcp_server": {"from": "192.168.251.100", "to": "192.168.251.150"}})


def jget(path, tok):
    r = request("GET", path, tok)
    try:
        return r, json.loads(r.body)
    except ValueError:
        return r, None


def stored(key, value=None):
    """A value kept between the steps of a check (E2E_DIR/key)."""
    p = os.path.join(E("E2E_DIR"), key)
    if value is not None:
        with open(p, "w") as f:
            f.write(value)
    with open(p) as f:
        return f.read()


def sent(c):
    """The settings as the service keeps them: what was sent, without the empty syslog."""
    return {k: v for k, v in c.items() if v not in ("", [], None)}


def audit_has(text):
    """Whether the activity log has such a line, or gets it within 10 s: the service's saver
    writes it, and the answer to the request does not wait for that."""
    end = time.monotonic() + 10
    while True:
        with open(E("E2E_AUDIT")) as f:
            if any(line.rstrip("\n").endswith(text) for line in f):
                return True
        if time.monotonic() > end:
            return False
        time.sleep(0.1)


def web_network_trial_confirm(name, step):
    tok = kept("root")
    if step == "before":
        r, d = jget("/api/network", tok)
        d = d or {}
        a = d.get("addresses", {})
        check(name, r.status == 200 and d.get("wanted") == R1 and d.get("good") is None and d.get("trial") is None
              and d.get("undone") is False, f"GET /api/network: R1's defaults wanted, no good settings, no trial ({r})")
        check(name, "192.168.0.1/24" in a.get("eth0", []) and any(x.startswith("192.0.2.1") for x in a.get("eth0", []))
              and a.get("eth1") == ["192.168.250.1/24"],
              f"the addresses: eth0 192.168.0.1/24 and its DHCP lease, eth1 192.168.250.1/24 ({a})")
    elif step == "put":
        r, d = None, None
        r = request("PUT", "/api/network", tok, body=CHANGE1)
        try:
            d = json.loads(r.body)
        except ValueError:
            d = {}
        tid = d.get("trial_id", "")
        check(name, r.status == 200 and len(tid) == 16 and d.get("wanted") == dict(sent(CHANGE1), trial=tid),
              f"PUT /api/network: 200, a trial id, the change as wanted ({r})")
        check(name, audit_has(f"network change applied with rollback {tid}: host name con-ng-e2e, eth0 static 192.0.2.50/24, "
                              "eth1 static 192.168.250.1/24, dns [192.0.2.53]; neighbours (LLDP, CDP): LLDP sent on no port, CDP sent on no port"), "the activity line of the change")
        stored("trial-1", tid)
    elif step == "shown":
        tid = stored("trial-1")
        r, d = jget("/api/network", tok)
        d = d or {}
        t = d.get("trial") or {}
        check(name, r.status == 200 and t.get("id") == tid and 0 < t.get("seconds_left", 0) <= 120 and d.get("undone") is False,
              f"GET /api/network: on trial, {tid}, at most 2 minutes left (no good settings) ({t})")
        check(name, d.get("addresses", {}).get("eth0") == ["192.0.2.50/24"],
              f"eth0's addresses: the change's alone ({d.get('addresses')})")
        r = request("POST", "/api/network/confirm", tok, body={"id": "0123456789abcdef"})
        check(name, r.status == 409 and json.loads(r.body or b"{}").get("error") == "no network change with that id is on trial",
              f"a confirmation of another id: 409 no network change with that id is on trial ({r})")
    elif step == "confirm":
        tid = stored("trial-1")
        r = request("POST", "/api/network/confirm", tok, body={"id": tid})
        check(name, r.status == 200 and r.body.strip() == json.dumps({"confirmed": tid}, separators=(",", ":")).encode(),
              f"POST /api/network/confirm: 200 {{\"confirmed\":\"{tid}\"}} ({r})")
        check(name, audit_has(f"network change {tid} confirmed"), "the activity line of the confirmation")
    elif step == "confirmed":
        tid = stored("trial-1")
        r, d = jget("/api/network", tok)
        d = d or {}
        want = dict(sent(CHANGE1), trial=tid)
        check(name, r.status == 200 and d.get("good") == want and d.get("wanted") == want and d.get("trial") is None
              and d.get("undone") is False, f"GET /api/network: the change is the good settings, nothing on trial ({r})")


def web_network_trial_undone(name, step):
    tok = kept("root")
    if step == "put":
        r = request("PUT", "/api/network", tok, body=CHANGE2)
        try:
            tid = json.loads(r.body).get("trial_id", "")
        except (ValueError, AttributeError):
            tid = ""
        check(name, r.status == 200 and len(tid) == 16, f"PUT /api/network (eth1 moved): 200, a trial id ({r})")
        stored("trial-2", tid)
    elif step == "shown":
        r, d = jget("/api/network", tok)
        t = (d or {}).get("trial") or {}
        check(name, t.get("id") == stored("trial-2") and 120 < t.get("seconds_left", 0) <= 240,
              f"on trial for the good settings' 4 minutes, not 2 ({t})")
    elif step == "undone":
        # The service says undone once network.json is older than root's round (10 s).
        st = os.stat(os.path.join(os.path.dirname(E("E2E_AUDIT")), "network.json"))
        time.sleep(max(0, st.st_mtime + 11 - time.time()))
        r, d = jget("/api/network", tok)
        d = d or {}
        good = dict(sent(CHANGE1), trial=stored("trial-1"))
        check(name, r.status == 200 and d.get("undone") is True and d.get("trial") is None and d.get("wanted") == good
              and d.get("good") == good, f"GET /api/network: undone, the good settings shown as the ones in use ({r})")
        check(name, d.get("addresses", {}).get("eth1") == ["192.168.250.1/24"],
              f"eth1's address is the good one again ({d.get('addresses')})")
        r = request("POST", "/api/network/confirm", tok, body={"id": stored("trial-2")})
        check(name, r.status == 409, f"a confirmation after the undoing: 409 ({r})")


CRYPTO = {"tls12": False, "tls_groups": ["SecP384r1MLKEM1024", "P-384"],
          "tls_ciphers": ["AES-256-GCM"], "ssh_kex": ["mlkem768x25519-sha256"],
          "ssh_ciphers": ["aes256-ctr"], "ssh_macs": ["hmac-sha2-512-etm@openssh.com"]}


def web_crypto_change(name, step):
    tok = kept("root")
    if step == "put":
        r, d = jget("/api/crypto", tok)
        d = d or {}
        this = d.get("this") or {}
        check(name, r.status == 200 and this.get("version") == "TLS 1.3" and this.get("cipher") == "AES-256-GCM"
              and this.get("group") in this.get("groups", []) and "AES-128-GCM" in this.get("ciphers", [])
              and (d.get("config") or {}).get("tls_ciphers") == ["AES-256-GCM", "AES-128-GCM"],
              f"GET /api/crypto: this browser's connection and offer, told by lighttpd, AES-256 and AES-128 both on ({d.get('this')})")
        r = request("PUT", "/api/crypto", tok, body=dict(CRYPTO, tls_groups=["SecP384r1MLKEM1024"]))
        check(name, r.status == 409 and str(json.loads(r.body or b"{}").get("error"))
              .startswith("this browser could not connect any more: keep one of its groups ("),
              f"a choice with none of this client's groups: 409 ({r})")
        r = request("PUT", "/api/crypto", tok, body=CRYPTO)
        try:
            cfg = json.loads(r.body).get("config")
        except (ValueError, AttributeError):
            cfg = None
        check(name, r.status == 200 and cfg == CRYPTO, f"PUT /api/crypto (P-384 and ML-KEM-1024, AES-128 off; SSH AES-256, HMAC-SHA2-512): 200 ({r})")
        check(name, audit_has("crypto: TLS 1.3, groups SecP384r1MLKEM1024,P-384, ciphers AES-256-GCM; SSH kex mlkem768x25519-sha256, "
                              "ciphers aes256-ctr, MACs hmac-sha2-512-etm@openssh.com"), "the activity line of the change")


def wait_backend(timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            ok, _ = backend_answers()
            if ok:
                return True
        except OSError:
            pass
        time.sleep(0.5)
    return False


def tar_names(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        return [(m.name, t.extractfile(m).read()) for m in t.getmembers()]


def web_backup_restore(name, step):
    tok = kept("root")
    if step == "backup":
        r = request("GET", "/api/settings/backup", tok)
        disp = r.get("Content-Disposition") or ""
        check(name, r.status == 200 and r.get("Content-Type") == "application/gzip"
              and disp.startswith('attachment; filename="con-ng-settings-con-ng-e2e-') and disp.endswith('.tar.gz"'),
              f"GET /api/settings/backup: 200 application/gzip, named for the host con-ng-e2e ({r.status} {disp})")
        try:
            files = tar_names(r.body)
        except (tarfile.TarError, OSError, EOFError) as e:
            files = [("?", str(e).encode())]
        names = [n for n, _ in files]
        check(name, names[:1] == ["con-ng-SETTINGS"] and files[0][1].startswith(b"con-ng settings 1\nhost con-ng-e2e\n")
              and all(n in names for n in ("users.json", "network.json", "tls-key.pem", "tls-cert.pem", "crypto.json")),
              f"the archive: the manifest first, then the settings ({names})")
        check(name, audit_has("settings backup downloaded"), "the activity line of the download")
        with open(os.path.join(E("E2E_DIR"), "backup.tar.gz"), "wb") as f:
            f.write(r.body)
        stored("restored", str(len(names) - 1))
        r, d = jget("/api/notice", tok)
        stored("notice", json.dumps((d or {}).get("text")))
    elif step == "change":
        r = request("PUT", "/api/notice", tok, body={"text": "Changed after the backup."})
        check(name, r.status == 200, f"PUT /api/notice (a change after the backup): 200 ({r})")
        r = request("POST", "/api/settings/restore", tok, data=b"not an archive\n" * 1000, ctype="application/gzip")
        check(name, r.status == 400 and json.loads(r.body or b"{}").get("error") == "not a settings backup (not gzip)",
              f"a restore of something else: 400 not a settings backup (not gzip) ({r})")
        r = request("POST", "/api/settings/restore", tok, data=b"\0" * ((1 << 20) + 1), ctype="application/gzip")
        check(name, r.status == 413 and r.body.strip() == b'{"error":"too large"}',
              f"an upload of 1 MiB and a byte (lighttpd lets 1100 KiB through): con-consoled's 413 too large ({r})")
    elif step == "restore":
        with open(os.path.join(E("E2E_DIR"), "backup.tar.gz"), "rb") as f:
            data = f.read()
        r = request("POST", "/api/settings/restore", tok, data=data, ctype="application/gzip")
        n = int(stored("restored"))
        # its own backup, with no defined system or USB console in it: nothing to tell
        want = {"notes": [], "restart": True, "restored": n}
        check(name, r.status == 200 and r.body.strip() == json.dumps(want, separators=(",", ":")).encode(),
              f"POST /api/settings/restore: 200 {want} ({r})")
        check(name, audit_has(f"settings restored ({n} files); the service starts again"), "the activity line of the restore")
    elif step == "after":
        check(name, wait_backend(), "con-consoled answers through lighttpd again")
        r = request("GET", "/api/me", tok)
        check(name, r.status == 401, f"the session before the restart has ended: 401 ({r.status})")
        r = login("root", E("E2E_ROOTPW", "w3b-pass-word"))
        tok, _ = token_of(r)
        check(name, r.to() and tok, f"root logs in again: 303 ({r.status})")
        keep("root", tok or "")
        r, d = jget("/api/notice", tok)
        check(name, r.status == 200 and json.dumps((d or {}).get("text")) == stored("notice"),
              f"the login notice is the one in the backup again ({(d or {}).get('text')!r})")
        r, d = jget("/api/network", tok)
        d = d or {}
        t, w = d.get("trial") or {}, d.get("wanted") or {}
        check(name, t.get("id") and t.get("id") == w.get("trial") and t.get("id") not in (stored("trial-1"), stored("trial-2")),
              f"the backup's network settings are on trial under a new id ({t})")
        stored("trial-3", t.get("id") or "")
        r = request("POST", "/api/network/confirm", tok, body={"id": t.get("id") or ""})
        check(name, r.status == 200, f"and confirmed ({r})")


def sample(pids, peak, stop):
    while not stop:
        for k, v in pids.items():
            try:
                m = mem(v)
            except OSError:
                continue
            peak[k] = (max(peak[k][0], m[0]), max(peak[k][1], m[1]))
        time.sleep(0.002)


def archive(files):
    """A settings archive (gzip, USTAR) of the manifest and files (name, bytes)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for n, d in [("con-ng-SETTINGS", b"con-ng settings 1\nhost con-ng\nmade 2026-12-14T00:00:00Z\n")] + files:
            i = tarfile.TarInfo(n)
            i.size, i.mode = len(d), 0o600
            t.addfile(i, io.BytesIO(d))
    return gzip.compress(buf.getvalue(), mtime=0)


def restore_peak(name, what, data, want):
    """A restore of data, con-consoled's and lighttpd's memory looked at every 2 ms meanwhile."""
    tok = kept("root")
    pids = dict(zip(*[iter(E("E2E_PIDS").split())] * 2))
    base = {k: mem(v) for k, v in pids.items()}
    peak, stop = dict(base), []
    th = threading.Thread(target=sample, args=(pids, peak, stop))
    th.start()
    t0 = time.monotonic()
    r = request("POST", "/api/settings/restore", tok, data=data, ctype="application/gzip")
    took = time.monotonic() - t0
    time.sleep(1)
    stop.append(1)
    th.join()
    check(name, r.status == 400 and json.loads(r.body or b"{}").get("error", "").startswith(want),
          f"{what}: 400 {want}... ({r})")
    for k in pids:
        fact(name, f"{k} during {what} ({took:.1f} s): VmRSS {base[k][0]} kB -> {peak[k][0]} kB "
             f"(+{peak[k][0] - base[k][0]}); the ARM program's own (Pss_Dirty below 4 GiB) {base[k][1]} kB -> {peak[k][1]} kB "
             f"(+{peak[k][1] - base[k][1]})")


def web_memory_restore(name):
    # The upload at its most: a valid archive just under 1 MiB, four files of random bytes
    # (nothing to compress), 1020 KiB kept (R5's 1 MiB); Prepare refuses the users file after
    # the archive was read whole.
    data = archive([(n, os.urandom(255 << 10)) for n in ("users.json", "ports.json", "network.json", "crypto.json")])
    restore_peak(name, f"a restore of {len(data)} bytes (the upload at its most, 1020 KiB kept)", data, "the users: ")
    # The parse at its most: a users file of 255 KiB that is all JSON values ("[0,0,...]": a
    # value every 2 bytes, each a node and its text in the parse), refused once parsed whole.
    n = (255 << 10) // 2
    data = archive([("users.json", b"[" + b"0," * (n - 1) + b"0]")])
    restore_peak(name, f"a restore whose users file is {n} JSON values in 255 KiB (the parse at its most)", data,
                 "the users: ")


WEB_CHECKS = {
    "web-login-root-default": (web_login_root_default, 0),
    "web-forced-change": (web_forced_change, 1),         # NEW-PASSWORD
    "web-ports-list": (web_ports_list, 0),
    "web-login": (web_login, 2),                         # USER PASSWORD
    "web-terminal": (web_terminal, 0),
    "web-terminal-watch": (web_terminal_watch, 0),
    "web-terminal-cap": (web_terminal_cap, 0),
    "web-logout-ends-terminal": (web_logout_ends_terminal, 1),  # ROOT'S PASSWORD
    "web-user-admin": (web_user_admin, 1),               # create | change | own-password | delete
    "xff-forged": (web_xff_forged, 0),
    "web-static-headers": (web_static_headers, 0),
    "web-80-redirect": (web_80_redirect, 0),
    "web-alerts": (web_alerts, 0),
    "web-find-speed": (web_find_speed, 0),
    "web-tags": (web_tags, 0),
    "web-seventeenth": (web_seventeenth, 0),
    "web-memory-idle": (web_memory_idle, 0),
    "web-memory": (web_memory, 0),
    "web-offers": (web_offers, 0),
    "web-network-trial-confirm": (web_network_trial_confirm, 1),  # before | put | shown | confirm | confirmed
    "web-network-trial-undone": (web_network_trial_undone, 1),    # put | shown | undone
    "web-crypto-change": (web_crypto_change, 1),                  # put
    "web-backup-restore": (web_backup_restore, 1),                # backup | change | restore | after
    "web-memory-restore": (web_memory_restore, 0),
}


def mem_facts(name, pairs):
    for label, pid in zip(pairs[::2], pairs[1::2]):
        try:
            rss, guest = mem(pid)
            fact(name, f"{label}: VmRSS {rss} kB; the ARM program's own (Pss_Dirty below 4 GiB) {guest} kB")
        except OSError as e:
            print(f"FAIL: {name}: {label} (pid {pid}): {e}", flush=True)
            return 1
    return 0


def peak_of(name, label, out, argv):
    """argv run, its output to out; its memory sampled every 2 ms until it ends."""
    with open(out, "wb") as f:
        p = subprocess.Popen(argv, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    best, n, t0 = (0, 0), 0, time.monotonic()
    while p.poll() is None:
        try:
            m = mem(p.pid)
            best = (max(best[0], m[0]), max(best[1], m[1]))
            n += 1
        except (OSError, ValueError):
            pass
        time.sleep(0.002)
    fact(name, f"{label}: at its most VmRSS {best[0]} kB; the ARM program's own (Pss_Dirty below 4 GiB) {best[1]} kB "
         f"({n} looks in {time.monotonic() - t0:.1f} s, exit {p.returncode})")
    return p.returncode


def web(argv):
    fn, nargs = WEB_CHECKS.get(argv[0], (None, -1))
    if fn is None or len(argv) != 1 + nargs:
        sys.stderr.write(__doc__)
        return 2
    try:
        fn(argv[0], *argv[1:])
    except (OSError, ValueError, KeyError) as e:
        check(argv[0], False, f"{e.__class__.__name__}: {e}")
    return 1 if failures else 0


def main(argv):
    if len(argv) >= 2 and argv[0] == "web":
        return web(argv[1:])
    if len(argv) >= 4 and len(argv) % 2 == 0 and argv[0] == "mem":
        return mem_facts(argv[1], argv[2:])
    if len(argv) >= 5 and argv[0] == "peak":
        return peak_of(argv[1], argv[2], argv[3], argv[4:])
    if len(argv) == 5 and argv[0] == "ptys":
        ptys(int(argv[1]), argv[2], argv[3], int(argv[4]))
    elif len(argv) in (5, 6) and argv[0] == "attach":
        attach(argv[1], int(argv[2]), argv[3], float(argv[4]), argv[5] if len(argv) == 6 else None)
    elif len(argv) == 5 and argv[0] == "many":
        many(argv[1], int(argv[2]), int(argv[3]), argv[4])
    else:
        sys.stderr.write(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
