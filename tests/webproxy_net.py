#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""con-proxyd and con-proxydial with made-up devices and users: test_webproxy.sh starts this.

usage: webproxy_net.py PROGRAMS OPENSSL|- [NAME...]     as root, in name spaces of its own

PROGRAMS   the folder with con-proxyd and con-proxydial
OPENSSL    an openssl program that can still do SSL 3 (webproxy/build-openssl.sh with APPS=enable-apps), if
           con-proxydial has that library too; "-": it has the system's, without SSL 3

The programs run in a network name space of their own ("unit", 198.51.100.1); this program is all others: the
service (the account daemon), the users and the devices, each with an address.
"""
import contextlib, warnings, hashlib, json, os, pwd, resource, select, signal, socket, ssl, subprocess, sys, tempfile, threading, time, traceback

PROGS, OLD = sys.argv[1], None if sys.argv[2] == "-" else sys.argv[2]
UNIT, UNIT6 = "198.51.100.1", "2001:db8:1::1"
DEV, DEV6 = "198.51.100.50", "2001:db8:1::50"
ANN, BOB, EVE = "198.51.100.7", "198.51.100.8", "198.51.100.9"
ANN6, ANN6B = "2001:db8:1::7", "2001:db8:1::8"
SERVICE, FRONT, DIAL = "daemon", "bin", "games"
PORT = 3099
T = tempfile.mkdtemp(prefix="wp")
os.chmod(T, 0o755)
FRONT_SOCK, DEV_SOCK = T + "/front.sock", T + "/dev.sock"
DATA = os.environ.get("WP_DATA")  # MiB for each program: a build with sanitizers needs very much
GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:secp384r1"


def run(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("%s: %s" % (" ".join(a), r.stderr))
    return r.stdout


def network():
    run("mount", "-t", "tmpfs", "tmpfs", "/run")  # (a mount name space of our own: nothing is left behind)
    run("ip", "netns", "add", "unit")
    run("ip", "link", "add", "out", "type", "veth", "peer", "name", "eth0", "netns", "unit")
    for a in (DEV, ANN, BOB, EVE):
        run("ip", "addr", "add", a + "/24", "dev", "out")
    for a in (DEV6, ANN6, ANN6B):
        run("ip", "addr", "add", a + "/64", "dev", "out", "nodad")
    for a in (["link", "set", "lo", "up"], ["link", "set", "out", "up"]):
        run("ip", *a)
    for a in (["addr", "add", UNIT + "/24", "dev", "eth0"], ["addr", "add", UNIT6 + "/64", "dev", "eth0", "nodad"],
              ["link", "set", "lo", "up"], ["link", "set", "eth0", "up"]):
        run("ip", "-n", "unit", *a)


CERTS = {}


def cert(name):
    """The files and the SHA-384 of a certificate: rsa512, rsa1024, rsa2048, ec, and others by any name after a dash."""
    if name not in CERTS:
        kind = name.split("-")[0]
        f = "%s/%s" % (T, name)
        key = ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"] if kind == "ec" else ["rsa:" + kind[3:]]
        subj = "/CN=iLO\n<b>\"old\"</b>/O=Example"
        # (the system's openssl makes no key below 512 bits, and signs with those by SHA-1 only at level 0)
        subprocess.run(["openssl", "req", "-x509", "-newkey", *key, "-nodes", "-keyout", f + ".key", "-out", f + ".crt", "-days", "30",
                        "-subj", subj, "-sha1" if kind == "rsa512" else "-sha256"], check=True, capture_output=True)
        der = ssl.PEM_cert_to_DER_cert(open(f + ".crt").read())
        CERTS[name] = f, hashlib.sha384(der).hexdigest()
    return CERTS[name]


# --- devices ---

def echo(c):
    with contextlib.suppress(OSError):
        while (d := c.recv(65536)):
            c.sendall(d)


class Device:
    """A server at DEV; what it does with a connection is a function."""

    def __init__(self, does=echo, tls=None, crt="rsa2048", ciphers="ALL:@SECLEVEL=0", first=None, addr=DEV, listening=True):
        self.seen, self.does, self.first = [], does, first
        self.ctx = None
        self.resumed = 0
        if tls:
            f, self.sha = cert(crt)
            self.ctx = self.context(f, tls, ciphers)
        self.s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind((addr, 0))
        self.port = self.s.getsockname()[1]
        if listening:
            self.s.listen(64)
            threading.Thread(target=self.serve, daemon=True).start()

    @staticmethod
    def context(f, tls, ciphers):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.set_ciphers(ciphers)
        c.load_cert_chain(f + ".crt", f + ".key")
        c.minimum_version, c.maximum_version = tls
        c.options &= ~ssl.OP_NO_TICKET
        return c

    def serve(self):
        while True:
            try:
                c, who = self.s.accept()
            except OSError:
                return
            self.seen.append(who[0])
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            if self.first and not self.first(c):
                c.close()
                return
            if self.ctx:
                c = self.ctx.wrap_socket(c, server_side=True, suppress_ragged_eofs=False)
                self.resumed += c.session_reused
            self.does(c)
        except (OSError, ssl.SSLError):
            pass
        finally:
            with contextlib.suppress(OSError):
                if isinstance(c, ssl.SSLSocket) and self.does is echo:
                    c.unwrap()
            c.close()

    def stop(self):
        with contextlib.suppress(OSError):
            self.s.shutdown(socket.SHUT_RDWR)
        self.s.close()


warnings.simplefilter("ignore", DeprecationWarning)  # old TLS is what this is about
V = ssl.TLSVersion
ANY = (V.TLSv1_2, V.TLSv1_3)


class OldDevice:
    """openssl s_server -rev: a line comes back turned round."""

    def __init__(self, *args, crt="rsa1024"):
        f, self.sha = cert(crt)
        s = socket.socket()
        s.bind((DEV, 0))
        self.port = s.getsockname()[1]
        s.close()
        self.p = subprocess.Popen([OLD, "s_server", "-accept", "%s:%d" % (DEV, self.port), "-cert", f + ".crt", "-key", f + ".key", "-rev", "-quiet", "-provider", "legacy", "-provider", "default", *args],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            with contextlib.suppress(OSError):
                socket.create_connection((DEV, self.port)).close()
                return
            time.sleep(0.05)
        raise SystemExit("s_server did not start: %s" % (args,))

    def stop(self):
        self.p.kill()
        self.p.wait()


# --- the unit ---

@contextlib.contextmanager
def as_user(name):
    u = pwd.getpwnam(name).pw_uid
    os.seteuid(u)
    try:
        yield
    finally:
        os.seteuid(0)


class Line:
    """A connection to one of the two sockets, in lines of JSON."""

    def __init__(self, path, who):
        self.s = socket.socket(socket.AF_UNIX)
        with as_user(who):
            self.s.connect(path)
        self.s.settimeout(60)
        self.buf, self.fds, self.all = b"", [], []

    def tell(self, **o):
        self.s.sendall(json.dumps(o).encode() + b"\n")

    def hear(self, timeout=30):
        end = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = end - time.monotonic()
            if left <= 0 or not select.select([self.s], [], [], left)[0]:
                raise TimeoutError
            d, fds, _, _ = socket.recv_fds(self.s, 65536, 4)
            self.fds += fds
            if not d:
                raise EOFError
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        self.all.append(json.loads(line))
        return self.all[-1]

    def until(self, word, timeout=30):
        """The next answer with that member."""
        end = time.monotonic() + timeout
        while word not in (o := self.hear(max(0.01, end - time.monotonic()))):
            pass
        return o

    def ask(self, **o):
        self.tell(**o)
        return self.hear()

    def close(self):
        self.s.close()
        for f in self.fds:
            os.close(f)
        self.fds = []


class Unit:
    def __init__(self, front=(), dial=()):
        front, dial = ([*x, "-data", DATA] if DATA else x for x in (front, dial))
        self.d = self.start("con-proxydial", "-socket", DEV_SOCK, "-service-user", SERVICE, "-front-user", FRONT, "-user", DIAL, *dial)
        self.f = self.start("con-proxyd", "-socket", FRONT_SOCK, "-dial", DEV_SOCK, "-service-user", SERVICE, "-user", FRONT, *front)
        self.front, self.dev, self.list, self.ids = None, None, {}, 0

    @staticmethod
    def start(name, *args):
        path = args[1]
        with contextlib.suppress(OSError):
            os.unlink(path)
        p = subprocess.Popen(["ip", "netns", "exec", "unit", "%s/%s" % (PROGS, name), *args], stdin=subprocess.DEVNULL)
        for _ in range(200):
            if os.path.exists(path):
                time.sleep(0.05)
                return p
            time.sleep(0.02)
        raise SystemExit(name + " did not start")

    def service(self, aes128=True, tls12=False, crt="ec-unit", groups=GROUPS):
        self.dev = Line(DEV_SOCK, SERVICE)
        assert self.send_list()["ok"]
        self.front = Line(FRONT_SOCK, SERVICE)
        assert self.tls(aes128, tls12, crt, groups) == {"tls": True}

    def tls(self, aes128=True, tls12=False, crt="ec-unit", groups=GROUPS):
        f, _ = cert(crt)
        self.front.tell(op="tls", cert=open(f + ".crt").read(), key=open(f + ".key").read(), groups=groups, aes128=aes128, tls12=tls12)
        while True:
            o = self.front.hear()
            if "tls" in o or "error" in o:
                return o

    def send_list(self):
        return self.dev.ask(op="systems", list=list(self.list.values()))

    def system(self, n, device, tls="none", ver="", sha384=None, host=DEV):
        self.list[n] = dict(n=n, host=host, port=device.port, tls=tls, ver=ver, sha384=sha384 if sha384 is not None else device.sha if tls != "none" else "")
        o = self.send_list()
        assert o.get("ok") is True, o

    def open(self, n, *addrs, port=PORT, for_s=600):
        self.ids += 1
        self.front.tell(op="open", id=self.ids, n=n, port=port, addrs=list(addrs or (ANN,)), for_s=for_s)
        assert self.front.until("ok") == {"ok": self.ids}, self.front.all[-1]
        return self.ids

    def probe(self, device, tls, host=DEV):
        l = Line(DEV_SOCK, SERVICE)
        o = l.ask(op="probe", host=host, port=device if isinstance(device, int) else device.port, tls=tls)
        l.close()
        return o

    def pids(self):
        out = subprocess.run(["pgrep", "-r", "S,R,D", "-u", "%s,%s" % (FRONT, DIAL)], capture_output=True, text=True).stdout  # (no zombies)
        return [int(p) for p in out.split()]

    def stop(self):
        for p in (self.f, self.d):
            p.terminate()
            p.wait()
        for l in (self.front, self.dev):
            if l:
                l.close()


def tcp(frm=ANN, port=PORT, timeout=20):
    to = UNIT6 if ":" in frm else UNIT
    return socket.create_connection((to, port), timeout=timeout, source_address=(frm, 0))


def client(tls=(V.TLSv1_3, V.TLSv1_3), alpn=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    c.minimum_version, c.maximum_version = tls
    if alpn:
        c.set_alpn_protocols(alpn)
    return c


def user(frm=ANN, port=PORT, ctx=None, **k):
    return (ctx or client()).wrap_socket(tcp(frm, port), suppress_ragged_eofs=False, **k)


def exact(c, n):
    b = bytearray()
    while len(b) < n:
        d = c.recv(min(65536, n - len(b)))
        if not d:
            raise EOFError(len(b))
        b += d
    return bytes(b)


def works(frm=ANN, port=PORT, ctx=None, text=b"GET / HTTP/1.0\r\n"):
    with user(frm, port, ctx) as c:
        c.sendall(text)
        return exact(c, len(text)) == text


def ended(c):
    """How a connection ends: "proper" (close_notify), "broken", or what came."""
    try:
        d = c.recv(100)
        return "proper" if d == b"" else d
    except (ssl.SSLError, OSError) as e:
        return "open" if isinstance(e, TimeoutError) else "broken"


# --- tests ---

TESTS = []


def test(f):
    TESTS.append(f)
    return f


def needs_old(f):
    return test(f) if OLD else f


@contextlib.contextmanager
def unit(**k):
    u = Unit(**k)
    try:
        u.service()
        yield u
    finally:
        u.stop()


@test
def plain_tcp_and_two_people():
    d = Device()
    with unit() as u:
        u.system(103, d)
        assert_refused(ANN)
        a = u.open(103, ANN)
        assert works()
        # everybody else: closed without a byte, the device sees nothing, the service is told once
        n = len(d.seen)
        with tcp(BOB) as c:
            assert ended(c) in ("proper", "broken")
        with tcp(BOB) as c:
            assert ended(c) in ("proper", "broken")
        assert u.front.until("refused") == {"refused": BOB, "n": 103}
        assert len(d.seen) == n
        b = u.open(103, BOB)
        with user(ANN) as ca, user(BOB) as cb:
            for c in (ca, cb):
                c.sendall(b"x")
                assert exact(c, 1) == b"x"
            u.front.tell(op="close", id=a)
            t = time.monotonic()
            o = u.front.until("closed")
            assert o["closed"] == a and o["all"] == 2 and o["in"] > 1 and o["out"] > 1, o
            assert ended(ca) == "broken" and time.monotonic() - t < 2
            cb.sendall(b"y")
            assert exact(cb, 1) == b"y"
        assert works(BOB)
        u.front.tell(op="close", id=b)
        u.front.until("closed")
        assert_refused(BOB)
        assert all(o["refused"] != BOB for o in u.front.all if "refused" in o and u.front.all.index(o) > 20)


def assert_refused(frm, port=PORT):
    try:
        tcp(frm, port).close()
    except ConnectionRefusedError:
        return
    raise AssertionError("the port listens")


@test
def ipv6_and_changed_addresses():
    d = Device(addr=DEV6)
    with unit() as u:
        u.system(103, d, host=DEV6)
        a = u.open(103, ANN)
        with tcp(ANN6) as c:
            assert ended(c) in ("proper", "broken")
        assert u.front.until("refused")["refused"] == ANN6
        u.front.tell(op="open", id=a, n=103, port=PORT, addrs=[ANN, ANN6], for_s=600)
        assert u.front.until("ok") == {"ok": a}
        assert works(ANN6) and works(ANN)
        with tcp(ANN6B) as c:  # the same /64
            assert ended(c) in ("proper", "broken")


@test
def the_time_is_up():
    d = Device()
    with unit() as u:
        u.system(103, d)
        u.open(103, for_s=2)
        t = time.monotonic()
        with user() as c:
            c.sendall(b"x")
            exact(c, 1)
            assert ended(c) == "broken"
        assert 1.5 < time.monotonic() - t < 4
        u.front.until("closed")
        assert_refused(ANN)


@test
def the_service_goes_and_comes():
    d = Device()
    with unit() as u:
        u.system(103, d)
        u.open(103)
        with user() as c:
            c.sendall(b"x")
            exact(c, 1)
            u.front.close()
            assert ended(c) == "broken"
        assert_refused(ANN)
        u.dev.close()
        time.sleep(0.2)
        l = Line(DEV_SOCK, FRONT)  # the list has gone with it
        assert l.ask(op="connect", n=103)["error"] == "request"
        u.service()
        u.open(103)
        assert works()


@test
def who_may_ask():
    d = Device()
    with unit() as u:
        u.system(103, d)
        for path in (FRONT_SOCK, DEV_SOCK):
            for who in ("nobody", "root", DIAL) + ((FRONT,) if path == FRONT_SOCK else ()):
                l = Line(path, who)
                try:
                    l.s.sendall(b'{"op":"connect","n":103}\n')
                    o = l.hear()
                    assert path == DEV_SOCK and o["error"] == "request", o
                except (EOFError, OSError):
                    pass
        assert not d.seen
        for o in (dict(op="systems", list=[]), dict(op="probe", host=DEV, port=d.port, tls="none"), dict(op="connect", n=104),
                  dict(op="connect", n=103, host=DEV), dict(op="connect"), dict(op="x")):
            assert Line(DEV_SOCK, FRONT).ask(**o)["error"] == "request", o
        assert not d.seen
        u.open(103)
        assert works()


@test
def answers_have_their_numbers():
    d = Device(tls=ANY)
    with unit() as u:
        u.system(103, d, "new", "1.3")
        good = dict(op="open", id=5, n=103, port=PORT, addrs=[ANN], for_s=60)
        assert u.front.ask(**good, req=12) == {"ok": 5, "req": 12}
        o = u.front.ask(**{**good, "port": 80}, req=13)
        assert "error" in o and o["req"] == 13, o
        assert "error" in u.front.ask(**good, req="x")
        f, _ = cert("ec-unit")
        assert u.front.ask(op="tls", cert="x", key="y", groups=GROUPS, req=14)["req"] == 14
        assert u.front.ask(op="tls", cert=open(f + ".crt").read(), key=open(f + ".key").read(), groups=GROUPS, req=15) == {"tls": True, "req": 15}
        o = u.dev.ask(op="systems", list=list(u.list.values()), req=7)
        assert o["ok"] is True and o["req"] == 7, o
        for tls, ok in (("new", True), ("none", True), ("x", False)):
            l = Line(DEV_SOCK, SERVICE)
            o = l.ask(op="probe", host=DEV, port=d.port, tls=tls, req=8)
            assert ("ok" in o) == ok and o["req"] == 8, o
        assert works()


@test
def a_person_has_so_many_places():
    d, e = Device(), Device()
    with unit(front=("-max", "8", "-max-one", "8", "-max-person", "3")) as u:
        u.system(103, d)
        u.system(104, e)
        for i, n, port, who, frm in ((1, 103, PORT, 1, ANN), (2, 104, PORT + 1, 1, ANN), (3, 103, PORT, 2, BOB)):
            u.front.tell(op="open", id=i, n=n, port=port, who=who, addrs=[frm], for_s=600)
            u.front.until("ok")
        many = [user(ANN, PORT + i % 2) for i in range(6)]  # more than three: there is room
        for x in many:
            x.sendall(b"x")
            assert exact(x, 1) == b"x"
        t = time.monotonic()
        x = tcp(ANN)
        x.sendall(b"\x16")
        with user(BOB) as c:
            c.sendall(b"x")
            assert exact(c, 1) == b"x" and works(BOB)  # the last places are for others
        assert ended(x) in ("broken", "proper") and 8 < time.monotonic() - t < 13
        o = u.front.until("failed")
        assert o["failed"] == 1 and o["code"] == "busy", o
        many.pop().close()
        time.sleep(0.5)
        assert works(ANN)
        for x in many:
            x.close()
        time.sleep(0.5)
        assert works(ANN)


@test
def who_says_nothing_is_not_waited_for():
    d = Device()
    with unit() as u:
        u.system(103, d)
        t = time.monotonic()
        for l in [Line(DEV_SOCK, w) for w in (FRONT, SERVICE)]:
            try:
                raise AssertionError(l.hear(12))
            except EOFError:
                pass
        assert 3 < time.monotonic() - t < 8
        time.sleep(2)
        u.open(103)  # the service's own connection has said something: it stays
        assert works()


@test
def no_place_no_port():
    d = Device()
    with unit() as u:
        u.system(103, d)
        for _ in range(64):
            u.open(103)
        o = u.front.ask(op="open", id=99, n=103, port=PORT + 1, addrs=[ANN], for_s=60)
        assert "error" in o, o
        assert_refused(ANN, PORT + 1)
        assert works()


@test
def bad_requests():
    d = Device()
    with unit() as u:
        u.system(103, d)
        good = dict(op="open", id=90, n=103, port=PORT, addrs=[ANN], for_s=60)
        for bad in (dict(port=443), dict(port=1023), dict(port=65536), dict(addrs=[]), dict(addrs=[ANN] * 5), dict(addrs=["x"]), dict(addrs=ANN),
                    dict(for_s=0), dict(for_s=86401), dict(n=0), dict(id=0), dict(id="1")):
            o = u.front.ask(**{**good, **bad})
            assert "error" in o, (bad, o)
        for line in (b"\n", b"x\n", b"[]\n", b'{"op":1}\n'):
            u.front.s.sendall(line)
            assert "error" in u.front.hear()
        hold = subprocess.Popen(["ip", "netns", "exec", "unit", sys.executable, "-c", "import socket,time; s=socket.socket(); s.setsockopt(1,2,1); s.bind(('',%d)); s.listen(); print(1,flush=True); time.sleep(60)" % PORT], stdout=subprocess.PIPE)
        hold.stdout.readline()
        o = u.front.ask(**good)
        assert o == {"error": "TCP port 3099 cannot be opened: Address already in use", "id": 90}, o
        hold.kill()
        hold.wait()
        assert u.front.ask(**good) == {"ok": 90}
        assert works()
        for bad in (dict(host=DEV, port=1, tls="old", ver="1.0", sha384="00"), dict(host="", port=1, tls="none"), dict(host=DEV, port=0, tls="none"),
                    dict(host=DEV, port=1, tls="new", ver="1.3", sha384=""), dict(host=DEV, port=1, tls="x")):
            l = Line(DEV_SOCK, SERVICE)
            assert "error" in l.ask(op="systems", list=[{"n": 1, "ver": "", "sha384": "", **bad}]), bad
        assert works(), "a bad list changes nothing"


@test
def never_the_unit_itself():
    with unit() as u:
        for host in ("127.0.0.1", "127.9.9.9", "0.0.0.0", "::", "::1", "::ffff:127.0.0.1", UNIT, UNIT6, "::ffff:" + UNIT, "224.0.0.1", "ff02::1", "255.255.255.255", "localhost", "::127.0.0.1"):
            o = u.probe(22, "none", host)
            assert o.get("error") == "device", (host, o)


@test
def a_look_at_a_device():
    with unit() as u:
        d = Device(tls=ANY)
        o = u.probe(d, "new")
        assert o["ok"] and o["ver"] == "1.3" and o["sha384"] == d.sha and o["key"] == "RSA 2048 bits" and o["cipher"].startswith("TLS_AES"), o
        assert "\n" not in o["subject"] and "iLO" in o["subject"] and o["issuer"] == o["subject"], o
        assert len(o["from"]) == 10 and o["until"] > o["from"]
        o = u.probe(Device(tls=ANY, crt="ec"), "new")
        assert o["key"] == "EC 384 bits", o
        o = u.probe(Device(tls=ANY, crt="rsa1024"), "new")
        assert o["error"] == "tls" and "1024 bits" in o["text"] and "old SSL/TLS" in o["text"], o
        o = u.probe(Device(tls=(V.TLSv1, V.TLSv1_1), crt="rsa1024"), "new")
        assert o["error"] == "tls" and "Old SSL/TLS may" in o["text"], o
        o = u.probe(Device(tls=(V.TLSv1, V.TLSv1_1), crt="rsa1024"), "old")
        assert o["ver"] == "1.1" and o["key"] == "RSA 1024 bits", o
        o = u.probe(Device(tls=(V.TLSv1, V.TLSv1_2), crt="rsa512"), "old")
        assert o["key"] == "RSA 512 bits", o
        d = Device(tls=(V.TLSv1, V.TLSv1), crt="rsa1024", first=old_only)
        o = u.probe(d, "old")
        assert o["ver"] == "1.0" and len(d.seen) == 2, (o, d.seen)
        assert u.probe(Device(), "none") == {"ok": True}
        shut = Device(listening=False)
        for tls in ("none", "new", "old"):
            o = u.probe(shut, tls)
            assert o["error"] == "device" and o["text"], o
        t = time.monotonic()
        o = u.probe(Device(does=lambda c: time.sleep(60)), "new")
        assert o["error"] == "tls" and "did not answer" in o["text"] and 15 < time.monotonic() - t < 25, o


def old_only(c):
    """A device that breaks off if anything newer than TLS 1.0 is offered."""
    h = b""
    while len(h) < 11:
        h = c.recv(11, socket.MSG_PEEK)
        if not h:
            return False
    return h[9:11] <= b"\3\1"


@test
def the_accepted_version_alone():
    """Once 1.2 is accepted, a device (or somebody between) that does 1.0 only gets nothing."""
    with unit() as u:
        good, low = Device(tls=(V.TLSv1_2, V.TLSv1_2), crt="rsa1024"), Device(tls=(V.TLSv1, V.TLSv1_1), crt="rsa1024")
        assert good.sha == low.sha
        u.system(103, good, "old", "1.2")
        u.open(103)
        assert works()
        u.system(103, low, "old", "1.2")
        assert lost() == "broken"
        o = u.front.until("failed")
        assert o["code"] == "tls" and "do not fit" in o["why"], o
        u.system(103, low, "old", "1.1")
        assert works()


def lost():
    """A user's connection that comes to nothing: how it ends."""
    with user() as c:
        c.settimeout(40)
        with contextlib.suppress(OSError):
            c.sendall(b"x")
        return ended(c)


@test
def another_certificate():
    got = []

    def keeps(c):
        while (d := c.recv(1000)):
            got.append(d)
    with unit() as u:
        for tls, ver, versions in (("new", "1.3", ANY), ("new", "1.2", (V.TLSv1_2, V.TLSv1_2)), ("old", "1.0", (V.TLSv1, V.TLSv1))):
            d = Device(keeps, tls=versions)
            u.system(103, d, tls, ver, sha384="0" * 96)
            if ver == "1.3":
                u.open(103)
            assert lost() == "broken"
            o = u.front.until("failed")
            assert o["code"] == "cert" and o["sha384"] == d.sha and o["failed"] == 1, o
        # one that new TLS would not take anyway is another one all the same: the service closes the port for it
        d = Device(keeps, tls=(V.TLSv1_2, V.TLSv1_2), crt="rsa1024")
        u.system(103, d, "new", "1.2", sha384="0" * 96)
        assert lost() == "broken"
        o = u.front.until("failed")
        assert o["code"] == "cert" and o["sha384"] == d.sha, o
        assert not got


@test
def hostile_devices():
    def says_first(c):
        c.sendall(b"HTTP/1.1 200 OK\r\n\r\nhello\n" * 100)
        time.sleep(1)

    def slow(c):
        with contextlib.suppress(OSError):
            while True:
                c.sendall(b"\x16")
                time.sleep(1)
    rubbish = os.urandom(70000)
    with unit() as u:
        f, sha = cert("rsa2048")
        for does, code in ((says_first, "tls"), (lambda c: c.close(), "tls"), (lambda c: c.sendall(rubbish), "tls"), (slow, "tls"), (lambda c: time.sleep(60), "tls")):
            d = Device(does)
            for tls, ver in (("new", "1.3"), ("old", "1.0")):
                u.system(103, d, tls, ver, sha384=sha)
                if u.ids == 0:
                    u.open(103)
                t = time.monotonic()
                assert lost() == "broken"
                o = u.front.until("failed")
                assert o["code"] == code and o["why"], o
                assert time.monotonic() - t < 25
        ok = Device(tls=ANY)
        u.system(103, ok, "new", "1.3")
        assert works()


@test
def closing():
    def answers_after_the_end(c):
        n = 0
        while (d := c.recv(1000)):
            n += len(d)
        c.sendall(b"%d" % n)

    def one_word(c):
        c.sendall(b"word")
        c.unwrap() if isinstance(c, ssl.SSLSocket) else c.shutdown(socket.SHUT_WR)
        time.sleep(3)

    def breaks(c):
        c.sendall(b"word")
        time.sleep(0.3)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
        socket.socket.close(c) if not isinstance(c, ssl.SSLSocket) else os.close(c.detach())
    with unit() as u:
        for tls in (None, (V.TLSv1_3, V.TLSv1_3), (V.TLSv1_2, V.TLSv1_2)):
            how = dict(tls="new", ver="1.2" if tls and tls[0] == V.TLSv1_2 else "1.3") if tls else {}
            u.system(103, Device(one_word, tls=tls), **how)
            if u.ids == 0:
                u.open(103)
            with user() as c:
                assert exact(c, 4) == b"word"
                assert ended(c) == "proper", tls
            u.system(103, Device(breaks, tls=tls), **how)
            with user() as c:
                assert exact(c, 4) == b"word"
                assert ended(c) == "broken", tls
        # the user ends first, and reads the answer afterwards (python's ssl cannot: openssl's own does)
        u.system(103, Device(answers_after_the_end))
        a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
        s, c = tcp(), None
        c = client().wrap_bio(a, b)

        def step(f):
            while True:
                try:
                    return f()
                except ssl.SSLWantReadError:
                    s.sendall(b.read())
                    d = s.recv(65536)
                    a.write(d) if d else a.write_eof()
                finally:
                    s.sendall(b.read())
        step(c.do_handshake)
        c.write(b"12345")
        with contextlib.suppress(ssl.SSLWantReadError, ssl.SSLSyscallError):
            c.unwrap()
        s.sendall(b.read())
        s.settimeout(5)
        seen = b""
        while (d := s.recv(65536)):
            seen += d
        assert len(seen) > 20, "the answer came after the user's end"


@test
def fifty_megabytes_both_ways():
    data = os.urandom(50 << 20)
    want = hashlib.sha256(data).digest()
    with unit() as u:
        d = Device(tls=ANY)
        u.system(103, d, "new", "1.3")
        u.open(103)
        with user() as c:
            h, n = hashlib.sha256(), 0
            c.setblocking(False)
            sent, end = 0, time.monotonic() + 100
            while n < len(data):
                assert time.monotonic() < end, (sent, n)
                select.select([c], [c] if sent < len(data) else [], [], 1)
                with contextlib.suppress(ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    if sent < len(data):
                        sent += c.send(data[sent:sent + 65536])
                with contextlib.suppress(ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    got = c.recv(1 << 20)
                    assert got
                    h.update(got)
                    n += len(got)
            assert h.digest() == want


@test
def users_tls():
    d = Device()
    with unit() as u:
        u.system(103, d)
        u.open(103)
        ctx = client(alpn=["h2", "http/1.1"])
        with user(ctx=ctx) as c:
            assert c.selected_alpn_protocol() is None and c.version() == "TLSv1.3" and c.cipher()[0] == "TLS_AES_256_GCM_SHA384"
            assert ssl.PEM_cert_to_DER_cert(open(cert("ec-unit")[0] + ".crt").read()) == c.getpeercert(True)
            c.sendall(b"x")
            exact(c, 1)
            s = c.session
            assert s.has_ticket
        with user(ctx=ctx, session=s) as c:
            assert c.session_reused
        try:
            user(ctx=client((V.TLSv1_2, V.TLSv1_2)))
            raise AssertionError("TLS 1.2 is off")
        except ssl.SSLError:
            pass

        def only(*a):
            r = subprocess.run(["openssl", "s_client", "-connect", "%s:%d" % (UNIT, PORT), "-bind", ANN, *a], input="", capture_output=True, text=True)
            return "Cipher is (NONE)" not in r.stdout and "New," in r.stdout, r.stdout
        for g in GROUPS.split(":"):
            ok, out = only("-groups", g)
            assert ok and g.lower() in out.lower().replace("ecdh, secp384r1", "secp384r1"), (g, out)
        for a in (["-groups", "X25519"], ["-groups", "P-256"], ["-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]):
            assert not only(*a)[0], a
        assert only("-ciphersuites", "TLS_AES_128_GCM_SHA256")[0]
        with user() as c:  # open while the settings change
            c.sendall(b"x")
            exact(c, 1)
            assert u.tls(aes128=False, tls12=True, crt="ec-second") == {"tls": True}
            c.sendall(b"y")
            assert exact(c, 1) == b"y"
        assert not only("-ciphersuites", "TLS_AES_128_GCM_SHA256")[0]
        with user(ctx=client((V.TLSv1_2, V.TLSv1_2))) as c:
            assert "AES256-GCM" in c.cipher()[0], c.cipher()
            assert cert("ec-second")[1] == hashlib.sha384(c.getpeercert(True)).hexdigest()
        for cipher in ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES256-SHA384"):
            assert not only("-tls1_2", "-cipher", cipher)[0], cipher
        # a key that does not belong to the certificate: said, and what was there stays
        a, b = cert("ec-unit")[0], cert("ec-second")[0]
        o = u.front.ask(op="tls", cert=open(a + ".crt").read(), key=open(b + ".key").read(), groups=GROUPS, aes128=True, tls12=False)
        while "error" not in o:
            o = u.front.hear()
        assert o["error"] == "the unit's certificate or its key was not taken"
        assert works()


@test
def many_who_say_nothing():
    d = Device()
    with unit() as u:
        u.system(103, d)
        u.open(103)
        before = rss(u)
        cs = [tcp() for _ in range(200)]
        time.sleep(0.5)
        open_ = 0
        for c in cs:
            c.settimeout(0.01)
            open_ += ended(c) == "open"
        assert open_ == 8, open_  # of one address
        assert not d.seen
        cs[0].close()
        for c in cs[1:]:
            c.close()
        time.sleep(0.3)
        assert works()
        assert rss(u) - before < 3000, (before, rss(u))


def rss(u):
    """What the programs have of their own, in kB."""
    k = 0
    for p in u.pids():
        with contextlib.suppress(OSError):
            for line in open("/proc/%d/smaps_rollup" % p):
                if line.startswith(("Private_Dirty", "Private_Clean")):
                    k += int(line.split()[1])
    return k


@test
def places_and_a_reader_who_does_not_read():
    def floods(c):
        b = b"z" * 65536
        with contextlib.suppress(OSError):
            for _ in range(1600):
                c.sendall(b)
    d = Device(tls=ANY)
    with unit(front=("-max", "6", "-max-one", "4"), dial=("-max", "6", "-max-one", "4")) as u:
        flood = Device(floods, tls=ANY)
        u.system(103, d, "new", "1.3")
        u.system(104, flood, "new", "1.3")
        u.open(103)
        u.open(104, port=3100)
        cs = [user() for _ in range(4)]
        for c in cs:
            c.sendall(b"x")
            exact(c, 1)
        t = time.monotonic()
        try:
            user().close()
            raise AssertionError("a fifth place")
        except OSError:
            assert 8 < time.monotonic() - t < 13
        # one who waits gets the place that becomes free
        threading.Timer(1, cs[0].close).start()
        t = time.monotonic()
        assert works()
        assert time.monotonic() - t < 4
        fl = [user(port=3100), user(port=3100)]
        time.sleep(2)
        assert rss(u) < 9000, rss(u)
        cs[1].sendall(b"still")
        assert exact(cs[1], 5) == b"still"
        for c in cs[1:] + fl:
            c.close()
        time.sleep(1)
        # the dialler counts as well, whoever asks; one that leaves gives the place back
        ls = []
        for i in range(4):
            ls.append(Line(DEV_SOCK, FRONT))
            assert ls[-1].ask(op="connect", n=103) == {"ok": True}
        t = time.monotonic()
        assert Line(DEV_SOCK, FRONT).ask(op="connect", n=103)["error"] == "busy" and time.monotonic() - t < 1
        ls[0].close()
        time.sleep(0.2)
        o = Line(DEV_SOCK, FRONT).ask(op="connect", n=103)
        assert o == {"ok": True}, o


@test
def one_child_and_its_session():
    for versions, ver in (((V.TLSv1_2, V.TLSv1_2), "1.2"), ((V.TLSv1_3, V.TLSv1_3), "1.3"), ((V.TLSv1, V.TLSv1), "1.0")):
        d = Device(tls=versions)
        with unit() as u:
            u.system(103, d, "new" if ver != "1.0" else "old", ver)
            u.open(103)
            for _ in range(4):
                assert works()
            assert d.resumed == 3, (ver, d.resumed)
            assert len(u.pids()) == 3, u.pids()
            d.ctx = d.context(cert("rsa2048")[0], versions, "ALL:@SECLEVEL=0")  # restarted: it has forgotten the session
            assert works() and works()
            u.system(103, d, "new" if ver != "1.0" else "old", ver, sha384="1" * 96)  # changed: another child, no session, no byte
            assert lost() == "broken"


@test
def programs_that_end():
    d = Device(tls=ANY)
    with unit() as u:
        u.system(103, d, "new", "1.3")
        u.open(103)
        with user() as c:
            c.sendall(b"x")
            exact(c, 1)
            child = [p for p in u.pids() if open("/proc/%d/cmdline" % p).read().split("\0")[1] == "tls"]
            assert len(child) == 1
            os.kill(child[0], signal.SIGKILL)
            assert ended(c) == "broken"
        assert works()
        # the front goes: the devices' sockets are closed
        with user() as c:
            c.sendall(b"x")
            exact(c, 1)
            u.d.kill()
            u.d.wait()
            assert ended(c) == "broken"
        assert lost() == "broken"
        assert u.front.until("failed")["code"] == "program"


@test
def what_the_programs_are():
    """Accounts, limits, no rights, and a child in its pen."""
    d = Device(tls=ANY)
    with unit() as u:
        u.system(103, d, "new", "1.3")
        u.open(103)
        with user() as c:
            c.sendall(b"x")
            exact(c, 1)
            pids = u.pids()
            assert len(pids) == 3, pids
            for p in pids:
                st = dict(l.split(":\t", 1) for l in open("/proc/%d/status" % p).read().splitlines() if ":\t" in l)
                args = open("/proc/%d/cmdline" % p).read().split("\0")
                assert "0" not in st["Uid"].split() and int(st["CapEff"], 16) == 0 and st["NoNewPrivs"].strip() == "1" and not st["Groups"].strip(), st
                assert open("/proc/%d/oom_score_adj" % p).read().strip() == "600"
                assert resource.prlimit(p, resource.RLIMIT_DATA)[0] == int(DATA or 24) << 20 and resource.prlimit(p, resource.RLIMIT_CORE)[0] == 0
                assert os.getpriority(os.PRIO_PROCESS, p) == 5
                if args[1] == "tls":
                    assert st["Seccomp"].strip() == "2", st["Seccomp"]
                    fds = [os.readlink("/proc/%d/fd/%s" % (p, f)) for f in os.listdir("/proc/%d/fd" % p)]
                    assert len(fds) == 6 and sum(f.startswith("socket") for f in fds) == 3, fds
                    assert DEV not in " ".join(args) and open("/proc/%d/environ" % p).read() == ""


@needs_old
def ssl3_and_its_ciphers():
    with unit() as u:
        assert u.dev.all[0] == {"ok": True, "ssl3": True}
        for cipher in ("RC4-SHA", "DES-CBC3-SHA"):
            d = OldDevice("-ssl3", "-cipher", cipher + ":@SECLEVEL=0")
            try:
                o = u.probe(d, "old")
                assert o.get("ver") == "ssl3" and o["cipher"] == cipher, o
                assert u.probe(d, "new")["error"] == "tls"
                u.system(103, d, "old", "ssl3")
                if u.ids == 0:
                    u.open(103)
                with user() as c:
                    c.sendall(b"abc\n")
                    assert exact(c, 4) == b"cba\n"
                u.system(103, d, "old", "1.0")
                assert lost() == "broken"
            finally:
                d.stop()


@test
def without_ssl3():
    if OLD:
        return
    with unit() as u:
        assert u.dev.all[0] == {"ok": True, "ssl3": False}
        o = u.probe(Device(lambda c: c.sendall(b"\x15\x03\x00\x00\x02\x02\x28")), "old")
        assert o["error"] == "tls" and "SSL 3, RC4 or 3DES" in o["text"], o


@test
def a_child_that_hangs():
    """No word from a system's child: it is ended, and the next connection has a new one."""
    with unit() as u:
        d = Device(echo, ANY)
        u.system(103, d, "new", "1.3")
        u.open(103, ANN)
        before = set(u.pids())
        assert works()
        child, = set(u.pids()) - before
        os.kill(child, signal.SIGSTOP)  # (this test's own, started a moment ago)
        with contextlib.suppress(OSError, EOFError):
            assert not works(), "a stopped child answered"  # the browser gives up first, after 20 s
        end = time.monotonic() + 50
        while os.path.exists("/proc/%d" % child) and time.monotonic() < end:
            time.sleep(0.2)
        assert not os.path.exists("/proc/%d" % child), "the child is still there"  # (pids() leaves a stopped one out)
        assert works(), "no new child"


@test
def a_child_with_a_silent_device():
    """A device that says nothing any more, and browsers that give up: the child does not hang, and its good connections stay."""
    with unit() as u:
        d = Device(echo, ANY)
        u.system(103, d, "new", "1.3")
        u.open(103, ANN)
        with user() as c:
            c.sendall(b"one")
            assert exact(c, 3) == b"one"
            d.first = lambda c: time.sleep(90)
            for _ in range(3):
                with user() as gone:
                    gone.sendall(b"x")
                    time.sleep(0.3)
            time.sleep(63)
            c.sendall(b"two")
            assert exact(c, 3) == b"two"


def main():
    network()
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    bad = []
    only = sys.argv[3:]
    for t in TESTS:
        if only and t.__name__ not in only:
            continue
        start = time.monotonic()
        try:
            t()
            print("ok   %s (%.1f s)" % (t.__name__, time.monotonic() - start), flush=True)
        except Exception:
            bad.append(t.__name__)
            print("FAIL %s" % t.__name__)
            traceback.print_exc(file=sys.stdout)
            sys.stdout.flush()
    print("FAIL: " + " ".join(bad) if bad else "PASS", flush=True)
    subprocess.run(["rm", "-rf", T])
    os._exit(1 if bad else 0)


main()
