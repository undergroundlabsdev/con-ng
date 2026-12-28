# SPDX-License-Identifier: GPL-2.0-only
"""test_aaa_service.sh's part inside the namespace: service.py CON_CONSOLED FOLDER"""
import hashlib
import hmac
import itertools
import json
import os
import pty
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

prog, W = sys.argv[1:]
WEB, PAM, SECRET = f"{W}/web.sock", f"{W}/state/pam.sock", b"s3cret-key"
bad = []


def check(ok, what):
    print("ok  " if ok else "FAIL", what, flush=True)
    if not ok:
        bad.append(what)


class Radius(threading.Thread):
    """Access-Accept to a name's password here, else a reject; nothing while silent."""
    logins = {}
    silent = False
    asked = 0

    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.addr = "127.0.0.1:%d" % self.s.getsockname()[1]

    def run(self):
        while True:
            q, a = self.s.recvfrom(4096)
            self.asked += 1
            if self.silent:
                continue
            at, f = 20, {}
            while at < len(q):
                f[q[at]] = q[at + 2:at + q[at + 1]]
                at += q[at + 1]
            pw, prev = b"", q[4:20]
            for i in range(0, len(f[2]), 16):
                pw += bytes(x ^ y for x, y in zip(f[2][i:i + 16], hashlib.md5(SECRET + prev).digest()))
                prev = f[2][i:i + 16]
            ok = self.logins.get(f[1].decode()) == pw.rstrip(b"\0").decode()
            head = struct.pack(">BBH", 2 if ok else 3, q[1], 38)
            ma = hmac.new(SECRET, head + q[4:20] + b"\x50\x12" + bytes(16), "md5").digest()
            attrs = b"\x50\x12" + ma
            self.s.sendto(head + hashlib.md5(head + q[4:20] + attrs + SECRET).digest() + attrs, a)


hosts = itertools.count(1)


def addr():
    """Another address each time: the limit on wrong tries is not what is tested."""
    return "198.51.100.%d" % next(hosts)


keys = {}  # a login's cookie: its key


def http(method, path, cookie=None, form=None, body=None, src=None):
    data = urllib.parse.urlencode(form).encode() if form else json.dumps(body).encode() if body is not None else b""
    kind = "application/x-www-form-urlencoded" if form else "application/json"
    h = [f"{method} {path} HTTP/1.1", "Host: unit", "Origin: https://unit", f"X-Forwarded-For: {src or (addr() if path == '/login' else '192.0.2.7')}", "X-Forwarded-Proto: https",
         "Connection: close"]
    if cookie:
        h.append(f"Cookie: __Host-con-ng={cookie}\r\nX-Con-Ng-Key: {keys.get(cookie, '')}")
    if method != "GET":
        h += [f"Content-Type: {kind}", f"Content-Length: {len(data)}"]
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(WEB)
    s.sendall("\r\n".join(h + ["", ""]).encode() + data)
    r = b""
    while d := s.recv(65536):
        r += d
    head, _, rest = r.partition(b"\r\n\r\n")
    m = re.search(rb"__Host-con-ng=([^;]+)", head)
    tok, st = m.group(1).decode() if m else None, int(head.split()[1])
    key = re.search(rb"\r\nX-Con-Ng-Key: (\w{96})", head)
    if key and tok:  # logged in: the page that keeps the key and goes on
        keys[tok] = key.group(1).decode()
        st = "in"
    return st, tok, head.decode(), rest.decode()


def login(name, pw, src=None):
    st, tok, head, _ = http("POST", "/login", form={"name": name, "password": pw}, src=src)
    return st, tok


def pam(name, pw):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(PAM)
    s.sendall(name.encode() + b"\0" + pw.encode() + b"\0" + addr().encode() + b"\0")
    return s.recv(10).decode().strip()


keep = []
for i in range(1, 3):
    m, sl = pty.openpty()
    keep += [m, sl]
    os.symlink(os.ttyname(sl), f"{W}/tty{i}")
os.mkdir(f"{W}/run")
r = Radius()
r.logins = {"root": "servers root", "ann": "servers ann", "eve": "servers eve", "new": "servers new"}
r.start()
log = open(f"{W}/log", "w")


def serve():
    for p in (WEB, PAM):
        if os.path.exists(p):
            os.unlink(p)
    s = subprocess.Popen([prog, "-state", f"{W}/state", "-ports", f"{W}/tty%d", "-first", "1", "-attach-socket", f"{W}/run/a.sock",
                          "-pam-socket", PAM, "-web-socket", WEB, "-web-files", f"{W}/web"], stdout=log, stderr=log)
    for _ in range(200):
        if os.path.exists(WEB) and os.path.exists(PAM):
            break
        time.sleep(0.05)
    return s


KEY = "/run/con-ng/key"


def unit_key(b):
    """The unit's master key, as con-key load leaves it: each byte b"""
    subprocess.run(["rm", "-rf", KEY], check=True)
    os.makedirs(KEY)
    for name, data in (("settings", b"\0\1" + bytes([b]) * 38), ("state", b"ok -\n\n"), ("form", b"sealed\n\n")):
        with open(f"{KEY}/{name}", "wb") as f:
            f.write(data)


def ends_as(want, name, pw):
    """Right after a start the key is not asked yet, and for 10 s after con-key failed it is not asked again"""
    for _ in range(150):
        got = pam(name, pw)
        if got == want:
            break
        time.sleep(0.1)
    return got == want


def unread_key():
    """A master key that is there and not readable just now: SSH's and the web's logins."""
    fix = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../console-c/tests/fixtures/aaa")
    state = f"{W}/state"
    for kind in ("shared secret", "TLS key"):
        unit_key(1)
        conf = {"mode": "radius", "servers": [r.addr], "secret": SECRET.decode(), "timeout_s": 2}
        if kind == "TLS key":
            conf = {"mode": "radius", "servers": ["127.0.0.1:1"], "transport": "tls", "timeout_s": 2}
            for name, parts in (("aaa-ca.pem", ["ca.pem"]), ("aaa-client.pem", ["chain.pem", "key.pem"])):
                with open(f"{state}/{name}", "w") as f:
                    f.write("".join(open(f"{fix}/{x}").read() for x in parts))
                os.chmod(f"{state}/{name}", 0o600)
        with open(f"{state}/aaa.json", "w") as f:
            json.dump(conf, f)
        done = subprocess.run([prog, "-state", state, "reform"], capture_output=True)
        name = "aaa-client.pem" if kind == "TLS key" else "aaa.json"
        check(done.returncode == 0 and "con-ng:1:" in open(f"{state}/{name}").read(), f"{kind}: encrypted ({done.returncode} {done.stderr})")
        for way in ("a folder in its place", "con-key load has not been", "its chip does not answer"):
            os.unlink(f"{KEY}/settings")
            if way.startswith("a folder"):
                os.mkdir(f"{KEY}/settings")
            elif way.startswith("its chip"):  # what con-key load says then
                with open(f"{KEY}/state", "w") as f:
                    f.write("unusable -\nplace 1 cannot be read\n")
            else:
                os.unlink(f"{KEY}/state")
            s, asked = serve(), r.asked
            try:
                got = [pam("ann", "own ann pw") for _ in range(3)]
                check(got == ["NO"] * 3, f"{kind}, {way}: SSH: the unit's own password is refused ({got})")
                st = login("root", "own root pw")[0]
                check(st == 401, f"{kind}, {way}: web: the same ({st})")
                check(pam("ann", "servers ann") == "NO" and r.asked == asked, f"{kind}, {way}: no server is asked")
                unit_key(1)
                if kind == "TLS key":  # nobody listens there: the unit's own, as with any silent server
                    check(ends_as("OK", "ann", "own ann pw"), f"{kind}, {way}: readable again, the servers are asked")
                else:
                    check(ends_as("OK", "ann", "servers ann"), f"{kind}, {way}: readable again, the server decides")
                    check(pam("ann", "own ann pw") == "NO", f"{kind}, {way}: and it alone")
            finally:
                s.terminate()
                s.wait(10)
        unit_key(2)
        s = serve()
        try:
            check(ends_as("OK", "ann", "own ann pw"), f"{kind}, lost for good: the unit's own password")
        finally:
            s.terminate()
            s.wait(10)


svc = serve()
# The one process it keeps for the link to a mothership (uprun.c), there before any login.
kept = open(f"/proc/{svc.pid}/task/{svc.pid}/children").read().split()
try:
    check(len(kept) <= 1, f"at the start no process of its own but the link's ({kept})")
    st, tok = login("root", "default")
    check(st == "in" and tok, f"the unit's own password before there is a server ({st})")
    st, tok2, head, _ = http("POST", "/password", tok, form={"current": "default", "new": "own root pw", "again": "own root pw"})
    tok = tok2 or login("root", "own root pw")[1]
    for n in ("ann", "new"):
        st, _, _, b = http("POST", "/api/users", tok, body={"name": n, "password": f"first {n} pw", "role": "user"})
        check(st in (200, 201), f"user {n} made ({st} {b[:100]})")
    st, _, _, _ = http("POST", "/password", login("ann", "first ann pw")[1],
                       form={"current": "first ann pw", "new": "own ann pw", "again": "own ann pw"})
    check(st == "in", f"ann's password changed ({st})")
    conf = {"mode": "radius", "servers": [r.addr], "secret": SECRET.decode(), "timeout_s": 2}
    st, _, _, b = http("PUT", "/api/aaa", tok, body=conf)
    check(st == 200 and SECRET.decode() not in b, f"PUT /api/aaa ({st} {b.strip()[:160]})")
    st, _, _, b = http("POST", "/api/aaa/test", tok, body={"user": "ann", "password": "servers ann"})
    check(st == 200 and json.loads(b)["ok"] is True, f"the panel's test ({b.strip()})")
    # the server decides
    known = "203.0.113.5"
    check(login("root", "servers root", known)[0] == "in", "web: the server's password")
    check(login("root", "own root pw")[0] == 401, "web: the unit's own is refused while the server answers")
    check(pam("ann", "servers ann") == "OK", "SSH: the server's password")
    check(pam("ann", "own ann pw") == "NO", "SSH: the unit's own is refused")
    check(pam("eve", "servers eve") == "NO", "SSH: the server's yes for a name that is no user here")
    check(login("eve", "servers eve")[0] == 401, "web: the same")
    check(pam("new", "servers new") == "NO", "SSH: a password still to be changed on the unit")
    st, t, _, page = http("POST", "/login", form={"name": "new", "password": "servers new"})
    check(st == "in" and 'data-next="/password"' in page, f"web: that user is sent to change it ({st})")
    # silent: the unit's own, and the rest goes on
    r.silent = True
    out = {}
    start = time.monotonic()

    def later(k, f, *a):
        out[k] = (f(*a), time.monotonic() - start)

    ts = [threading.Thread(target=later, args=x) for x in (("w1", login, "root", "own root pw", known), ("w2", login, "root", "servers root"),
                                                          ("s1", pam, "ann", "own ann pw"), ("s2", pam, "ann", "servers ann"),
                                                          ("s3", pam, "eve", "servers eve"))]
    # in this order: the unknown addresses share one place, and the third to come waits as long as
    # the queue does (4 s), so it may be refused as busy
    for t in ts:
        t.start()
        time.sleep(0.05)
    # the two places: one for an address that has logged in, one for all others together
    for src in (known, None):
        st, _ = login("root", "own root pw", src)
        check(st == 429, f"web: a second login meanwhile from {src or 'another unknown address'} ({st})")
    slowest, n = 0, 0
    while time.monotonic() - start < 1.8:
        a = time.monotonic()
        assert http("GET", "/api/ports", tok)[0] == 200
        slowest, n = max(slowest, time.monotonic() - a), n + 1
    for t in ts:
        t.join()
    check(n > 20 and slowest < 0.25, f"while a silent server is waited for: {n} other requests, the slowest {slowest * 1000:.0f} ms")
    check(out["w1"][0][0] == "in" and out["w2"][0][0] == 401, f"web, silent server: the unit's own password alone ({out['w1'][1]:.1f} s)")
    check(out["s1"][0] == "OK" and out["s2"][0] == "NO" and out["s3"][0] == "NO",
          f"SSH, silent server: the same ({out['s1'][1]:.1f}, {out['s2'][1]:.1f}, {out['s3'][1]:.1f} s)")
    r.silent = False
    time.sleep(0.1)
    check(login("root", "servers root")[0] == "in", "the server is back")
    kids = open(f"/proc/{svc.pid}/task/{svc.pid}/children").read().split()
    check(kids == kept, f"no helper is left, dead or alive ({kids}, at the start {kept})")
    audit = open(f"{W}/state/audit.log").read()
    log.flush()
    said = open(f"{W}/log").read()
    for s in ("web login (RADIUS server ", " accepted (RADIUS server ",
              "(the unit's own password (no RADIUS server answered))"):
        check(s in audit, f"the activity log: {s}")
    check("no RADIUS server answered" in said and "answers again" in said, "the service's log says so, and when it is back")
    words = [SECRET.decode()] + list(r.logins.values()) + ["own root pw", "own ann pw"]
    check(not [w for w in words if w in audit + said], "no password and no secret in either")
    check(svc.poll() is None, "the service is there")
except Exception:
    bad.append("stopped")
    traceback.print_exc()
finally:
    svc.terminate()
    check(svc.wait(10) == 0, "the service ends well")
if not bad:
    unread_key()
if bad:
    print(open(f"{W}/log").read()[-3000:])
    sys.exit("FAIL")
print("PASS")
