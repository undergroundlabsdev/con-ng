#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The systems reached through a TCP port of the unit, tried on a running unit (real or emulated) from one
machine beside it, which plays the users and the devices. An ordinary account and Python 3 are enough; not on a
workstation: it listens.

usage: check.py [options] HOST[:PORT] [PART...]        (no PART: sandbox tcp tls old refused full burst)

  --make slc|im4248     whose limits and ciphers to expect (slc)
  --device ADDRESS      this machine's address as the unit reaches it (default: the one it has towards HOST)
  --listen ADDRESS      where the made-up devices listen (default: --device's)
  --other ADDRESS       another address of this machine, for a user who is not let in (without: left out)
  --forwarded           between here and the unit something takes every connection (an emulator's port forwarding)
  --ports N             the first of eight free TCP ports of the unit, from 1024 (3971)
  --old PROGRAM         an openssl that can do SSL 3, RC4 and 3DES (console-c/webproxy/build-openssl.sh with
                        APPS=enable-apps); without it these three are left out
  --user NAME           an administrator (admin); the password is in the variable UNIT_PASSWORD
  --second NAME         another account, for all places taken (UNIT_PASSWORD2), an administrator too
  --first-password      the unit is new: UNIT_NEW_PASSWORD is set as the password first

  sandbox  the program that speaks TLS with a device lives in its seccomp sandbox: a look, and a connection
  tcp      plain TCP                          tls      TLS 1.3 and 1.2, new and resumed, with their times
  old      TLS 1.0 and 1.1; SSL 3, RC4, 3DES (SLC), or that the IM4248 says what it lacks
  refused  a changed certificate, another address, an old TLS from the user, after closing
  full     every place taken: the memory, and that the next one is refused
  burst    as many new connections at once as one system may have (the unit takes 8 unfinished ones from one address:
           for the SLC's 16 it needs --other): the times
  hang     a child that hangs is replaced after a minute (start `unit.sh hang` on the unit first)

It changes nothing on the unit but systems named check-..., at numbers and ports that were free, and removes them
at the end, also after a failure or Ctrl-C. Prints a line for each expectation and PASS or FAIL at the end."""
import argparse, contextlib, hashlib, http.client, json, os, shutil, signal, socket, ssl, statistics, subprocess, sys, tempfile, threading, time, urllib.parse, warnings

warnings.simplefilter("ignore", DeprecationWarning)  # old TLS is what this is about
V = ssl.TLSVersion
LIMITS = {"slc": dict(one=16, person=24, all=32), "im4248": dict(one=8, person=9, all=12)}
bad = []


def say(*a):
    print(*a, flush=True)


def want(cond, what, got=""):
    say(("ok:   " if cond else "FAIL: ") + what + (f"   [{got}]" if got != "" else ""))
    if not cond:
        bad.append(what)
    return cond


# ---- the devices

def echo(c):
    while d := c.recv(65536):
        c.sendall(d)


class Device:
    """A server on this machine: plain, or with TLS of these versions."""

    def __init__(self, where, tmp, tls=None, crt=None):
        self.tmp, self.versions, self.ctx, self.took, self.crt = tmp, tls, None, 0, None
        if tls:
            self.show(crt)
        self.s = socket.create_server((where, 0), family=socket.AF_INET6 if ":" in where else socket.AF_INET, backlog=64)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def show(self, crt):
        f = certificate(self.tmp, crt)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.set_ciphers("ALL:@SECLEVEL=0")
        c.load_cert_chain(f + ".crt", f + ".key")
        c.minimum_version, c.maximum_version = self.versions
        self.ctx, self.crt = c, crt

    def serve(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        with contextlib.suppress(OSError):
            with (self.ctx.wrap_socket(c, server_side=True) if self.ctx else c) as c:
                while d := c.recv(65536):
                    self.took += len(d)
                    c.sendall(d)


class OldDevice:
    """openssl s_server -rev: a line comes back turned round."""

    def __init__(self, where, tmp, program, *args):
        f = certificate(tmp, "rsa:1024")
        with socket.create_server((where, 0)) as s:
            self.port = s.getsockname()[1]
        self.p = subprocess.Popen([program, "s_server", "-accept", f"{where}:{self.port}", "-cert", f + ".crt", "-key", f + ".key", "-rev", "-quiet",
                                   "-provider", "legacy", "-provider", "default", *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        if self.p.poll() is not None:
            raise SystemExit("s_server did not start: " + " ".join(args))

    def stop(self):
        self.p.kill()
        self.p.wait()


def certificate(tmp, key):
    f = os.path.join(tmp, key.replace(":", ""))
    if not os.path.exists(f + ".crt"):
        kind = ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"] if key.startswith("ec") else [key.split("-")[0]]
        subprocess.run(["openssl", "req", "-x509", "-newkey", *kind, "-nodes", "-keyout", f + ".key", "-out", f + ".crt", "-days", "30", "-sha256", "-subj",
                        "/CN=check " + key.replace(":", " ")], check=True, capture_output=True)
    return f


# ---- the unit

class Refused(Exception):
    pass


class Login:
    """A login of the web UI, by requests."""

    def __init__(self, unit, name, password, new=None):
        self.unit, self.jar, self.key, self.c, self.lock, self.clicks = unit, {}, "", None, threading.Lock(), []
        self.form("/login", name=name, password=password)
        if new:
            self.form("/password", current=password, new=new, again=new)
        st, t = self.ask("GET", "/api/status")
        if st != 200:
            raise SystemExit(f"the login as {name} did not work: {st} {t[:200]}")

    def form(self, path, **f):
        self.ask("POST", path, urllib.parse.urlencode(f), "application/x-www-form-urlencoded")

    def ask(self, method, path, body=None, kind="application/json"):
        with self.lock:
            for again in (True, False):
                try:
                    if not self.c:
                        self.c = http.client.HTTPSConnection(self.unit.host, self.unit.web, timeout=180, context=self.unit.trust)
                    h = {"Origin": self.unit.origin, "Cookie": "; ".join(f"{k}={v}" for k, v in self.jar.items()), "X-Con-Ng-Key": self.key}
                    if body is not None:
                        h["Content-Type"] = kind
                    self.c.request(method, path, body, h)
                    r = self.c.getresponse()
                    t = r.read().decode(errors="replace")
                    break
                except (http.client.HTTPException, OSError):
                    self.c = None
                    if not again:
                        raise
            for v in r.headers.get_all("Set-Cookie") or []:
                k, _, x = v.split(";")[0].partition("=")
                self.jar[k] = x
            self.key = r.getheader("X-Con-Ng-Key") or self.key
            return r.status, t

    def do(self, method, path, o=None):
        st, t = self.ask(method, path, None if o is None else json.dumps(o))
        if not 200 <= st < 300:
            raise Refused(f"{st} {t.strip()[:300]}")
        return json.loads(t) if t.strip()[:1] in ("{", "[") else t

    def open(self, n):
        """A click: the unit takes ten a minute from one person."""
        self.clicks = [t for t in self.clicks if t > time.monotonic() - 62]
        if len(self.clicks) >= 9:
            time.sleep(max(0, self.clicks[0] + 62 - time.monotonic()))
        self.clicks.append(time.monotonic())
        return self.do("POST", f"/api/ports/{n}/open", {})

    def state(self, n):
        return self.do("GET", f"/api/ports/{n}/open")

    def close(self, n):
        with contextlib.suppress(Refused):
            self.do("DELETE", f"/api/ports/{n}/open")


class Unit:
    def __init__(self, a):
        self.host, _, web = a.host.partition(":")
        self.web = int(web or 443)
        self.origin = f"https://{self.host}" + (f":{self.web}" if self.web != 443 else "")
        self.trust = ssl._create_unverified_context()
        with socket.create_connection((self.host, self.web), timeout=20) as c:
            here = c.getsockname()[0]
        self.device = a.device or here
        self.listen = a.listen or self.device
        self.forwarded = a.forwarded
        self.other, self.old, self.make, self.ports = a.other, a.old, a.make, a.ports
        self.tmp = tempfile.mkdtemp(prefix="check")
        self.mine, self.stops = {}, []
        self.me = Login(self, a.user, os.environ["UNIT_PASSWORD"], os.environ["UNIT_NEW_PASSWORD"] if a.first_password else None)
        self.second = Login(self, a.second, os.environ["UNIT_PASSWORD2"]) if a.second else None
        self.stay = Device(self.listen, self.tmp)

    def begin(self):
        """One system stays from the first part to the last: with the last such system the unit ends the two programs."""
        t = time.monotonic()
        n, _ = self.system("stay", "tcp", self.stay)
        self.works(n, "the first such system, opened at once: the unit starts its two programs meanwhile")
        say(f"    ({time.monotonic() - t:.1f} s; 15 s is what it waits)")

    def system(self, name, protocol, device, accept=True):
        """A system of ours; its number."""
        used = {s["n"]: s["name"] for s in self.me.do("GET", "/api/systems")}
        n = next((n for n in range(116, 100, -1) if n not in used), 0)
        if not n:
            raise SystemExit("no free number for a system")
        port = next(p for p in range(self.ports, self.ports + 8) if p not in self.mine.values())
        self.mine[n] = port
        self.me.do("POST", "/api/systems", dict(n=n, name="check-" + name, host=self.device, tcp_port=device.port, protocol=protocol,
                                                ssh_port=port, ssh_off=True))
        if accept and "tls" in protocol:
            return n, self.accept(n)
        return n, None

    def look(self, n):
        return self.me.do("POST", f"/api/systems/{n}/cert/fetch", {})

    def accept(self, n):
        o = self.look(n)
        self.me.do("POST", f"/api/systems/{n}/cert/accept", dict(sha384=o["shown"]["sha384"], tls=o["shown"]["tls"], place=o["place"]))
        return o["shown"]

    def remove(self, n):
        for i in range(3):
            try:
                self.me.do("DELETE", f"/api/systems/{n}")
                break
            except (Refused, OSError, http.client.HTTPException) as e:
                if "404" in str(e):
                    break
                if i == 2:
                    want(False, f"the test system {n} is removed", e)
                time.sleep(2)
        self.mine.pop(n, None)

    def end(self):
        for s in self.stops:
            s()
        for n in list(self.mine):
            self.remove(n)
        left = [s for s in self.me.do("GET", "/api/systems") if s["name"].startswith("check-")]
        want(not left, "none of the test systems is left")
        self.me.ask("POST", "/logout")
        shutil.rmtree(self.tmp, ignore_errors=True)

    def memory(self):
        return self.me.do("GET", "/api/status").get("mem_used_pct")

    def connect(self, n, tls=(V.TLSv1_3, V.TLSv1_3), source=None, timeout=90):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        c.set_ciphers("ALL:@SECLEVEL=0")
        c.minimum_version, c.maximum_version = tls
        s = socket.create_connection((self.host, self.mine[n]), timeout=timeout, source_address=(source, 0) if source else None)
        try:
            return c.wrap_socket(s)
        except BaseException:
            s.close()
            raise

    def talk(self, c, turned=False):
        c.sendall(b"check 123\n")
        b = b""
        while len(b) < 10:
            d = c.recv(100)
            if not d:
                raise EOFError("closed after %d bytes" % len(b))
            b += d
        return b == (b"321 kcehc\n" if turned else b"check 123\n")

    def silent(self, n, what):
        try:
            if self.forwarded:
                self.once(n)
            else:
                socket.create_connection((self.host, self.mine[n]), timeout=10).close()
            want(False, what)
        except (OSError, EOFError) as e:
            want(self.forwarded or isinstance(e, ConnectionRefusedError), what, type(e).__name__)

    def once(self, n, turned=False, source=None):
        """One connection there and back: seconds until the unit's TLS stands, and until the device answered."""
        t = time.monotonic()
        with self.connect(n, source=source) as c:
            a = time.monotonic()
            good = self.talk(c, turned)
            return good, a - t, time.monotonic() - t

    def works(self, n, what, times=1, turned=False):
        """It is open, and so many connections pass; closed again."""
        try:
            self.me.open(n)
            got = [self.once(n, turned) for _ in range(times)]
            want(all(g[0] for g in got), what + ": what is sent comes back", "TLS with the unit / with the device's answer: " + ", ".join(f"{a:.1f}/{b:.1f} s" for _, a, b in got))
            return got
        except (Refused, OSError, EOFError) as e:
            why = ""
            with contextlib.suppress(Refused):
                why = self.me.state(n).get("failure", "")
            want(False, what + ": what is sent comes back", f"{e!r} {why}")
        finally:
            self.me.close(n)


# ---- the parts

def sandbox(u):
    d = Device(u.listen, u.tmp, (V.TLSv1_2, V.TLSv1_3), "ec")
    n, _ = u.system("sandbox", "tls", d, accept=False)
    try:
        s = u.look(n)["shown"]
        want(s["tls"] == "1.3" and "check ec" in s["subject"], "the look at a device (first child, in its sandbox)", f'{s["tls"]} {s["cipher"]} {s["key"]}')
    except Refused as e:
        want(False, "the look at a device (first child, in its sandbox)", e)
        say("      -> TLS and old SSL/TLS cannot be switched on for this unit. Plain TCP does not use the sandbox: part tcp.")
        u.remove(n)
        return
    u.accept(n)
    u.works(n, "a connection (second child, in its sandbox)", 2)
    u.remove(n)


def tcp(u):
    n, _ = u.system("tcp", "tcp", Device(u.listen, u.tmp))
    u.works(n, "plain TCP", 3)
    u.remove(n)


def tls(u):
    for name, v, crt in (("1.3", V.TLSv1_3, "ec"), ("1.2", V.TLSv1_2, "rsa:2048")):
        n, s = u.system("tls", "tls", Device(u.listen, u.tmp, (v, v), crt))
        want(s["tls"] == name, f"the unit finds TLS {name}", f'{s["tls"]} {s["cipher"]}')
        u.works(n, f"TLS {name}, {crt} (the 2nd and 3rd resume with the device)", 3)
        u.remove(n)


def old(u):
    for name, v in (("1.0", V.TLSv1), ("1.1", V.TLSv1_1)):
        n, s = u.system("old", "oldtls", Device(u.listen, u.tmp, (v, v), "rsa:1024"))
        want(s["tls"] == name, f"the unit finds TLS {name}", f'{s["tls"]} {s["cipher"]}')
        u.works(n, f"TLS {name}, RSA 1024", 2)
        u.remove(n)
    if not u.old:
        return say("left out: SSL 3, RC4 and 3DES (no --old PROGRAM)")
    for name, args in (("SSL 3 with RC4", ("-ssl3", "-cipher", "RC4-SHA:@SECLEVEL=0")), ("SSL 3 with 3DES", ("-ssl3", "-cipher", "DES-CBC3-SHA:@SECLEVEL=0")),
                       ("TLS 1.0 with 3DES", ("-tls1", "-cipher", "DES-CBC3-SHA:@SECLEVEL=0"))):
        d = OldDevice(u.listen, u.tmp, u.old, *args)
        try:
            n, _ = u.system("old", "oldtls", d, accept=False)
            if u.make == "slc":
                s = u.accept(n)
                want(s["cipher"].startswith(("RC4", "DES-CBC3")), f"the unit finds {name}", f'{s["tls"]} {s["cipher"]}')
                u.works(n, name, 2, turned=True)
            else:
                try:
                    want(False, f"{name}: the IM4248 cannot", u.look(n)["shown"])
                except Refused as e:
                    want("SSL 3, RC4 or 3DES" in str(e), f"{name}: the IM4248 says what it lacks", e)
            u.remove(n)
        except Refused as e:
            want(False, name, e)
        finally:
            d.stop()


def refused(u):
    d = Device(u.listen, u.tmp, (V.TLSv1_2, V.TLSv1_3), "ec")
    n, _ = u.system("refused", "tls", d)

    def closed(what, how):
        try:
            with how() as c:
                c.settimeout(60)
                c.sendall(b"not for you\n")
                got = c.recv(100)
                want(not got, what, got or "closed")
        except (OSError, EOFError) as e:
            want(True, what, type(e).__name__)
    u.silent(n, "nothing listens before somebody opened the system")
    u.me.open(n)
    want(u.once(n)[0], "open: it works")
    closed("a user with TLS 1.1 is refused", lambda: u.connect(n, (V.TLSv1_1, V.TLSv1_1)))
    if u.other:
        closed("another address is refused", lambda: u.connect(n, source=u.other))
        time.sleep(1)
        want(u.other in [r["address"] for r in u.me.state(n)["refused"]], "and the page is told of it")
    else:
        say("left out: another address (no --other ADDRESS)")
    took = d.took
    d.show("ec-other")
    closed("the device shows another certificate: the connection ends", lambda: u.connect(n))
    time.sleep(1)
    want(d.took == took, "and the device got no byte of the user's")
    s = u.me.state(n)
    want(not s["open"] and "another certificate" in s["failure"], "the system is closed, and says why", s["failure"])
    try:
        u.me.open(n)
        want(False, "nobody can open it until an administrator has looked")
    except Refused as e:
        want("certificate" in str(e), "nobody can open it until an administrator has looked", e)
    d.show("ec")
    o = u.look(n)
    want(o["same"], "the accepted certificate again: known as the same")
    u.works(n, "and it works again")
    time.sleep(0.5)  # the click's answer does not wait for the program that listens: about 20 ms on the SLC16
    u.silent(n, "closed: nothing listens")
    u.remove(n)


def many(u, how, count, held):
    """count connections one after another, up to four at a time; what came of each."""
    out, lock = [], threading.Lock()
    todo = iter(range(count))

    def work():
        while True:
            with lock:
                if next(todo, None) is None:
                    return
            try:
                c = how()
                good = u.talk(c)
                held.append(c)
            except (OSError, EOFError) as e:
                good = repr(e)
            with lock:
                out.append(good)
    ts = [threading.Thread(target=work) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


def full(u):
    lim, held = LIMITS[u.make], []
    a, _ = u.system("full-tls", "tls", Device(u.listen, u.tmp, (V.TLSv1_3, V.TLSv1_3), "ec"))
    b, _ = u.system("full-tcp", "tcp", Device(u.listen, u.tmp))
    before = u.memory()
    for n in (a, b):
        u.me.open(n)
    if u.second:
        for n in (a, b):
            u.second.open(n)
    # (both logins come from this one address: which of them a connection counts for is the unit's choice)
    most = lim["person"]
    got = many(u, lambda: u.connect(a), lim["one"], held)
    want(got.count(True) == lim["one"], f'{lim["one"]} connections by TLS', [g for g in got if g is not True] or "")
    got = many(u, lambda: u.connect(b, timeout=30), most - lim["one"], held)
    want(got.count(True) == most - lim["one"], f'and {most - lim["one"]} by plain TCP: all that one person may have', [g for g in got if g is not True] or "")
    time.sleep(2)
    t = time.monotonic()
    used = u.memory()
    want(used is not None and used < 95, "memory in use, before and with all places taken", f"{before} % and {used} %; the page answered in {time.monotonic() - t:.1f} s")
    got = many(u, lambda: u.connect(b, timeout=30), 1, [])
    want(got[0] is not True, "one more is refused", got[0])
    good = 0
    for c in held:
        with contextlib.suppress(OSError, EOFError):
            good += u.talk(c)
    want(good == len(held), "every one of them still passes what is sent", f"{good} of {len(held)}")
    for c in held:
        c.close()
    time.sleep(3)
    want(u.once(b)[0], "all closed: there is room again")
    say(f"      memory in use afterwards: {u.memory()} %")
    for n in (a, b):
        u.me.close(n)
        u.remove(n)


def burst(u):
    one = LIMITS[u.make]["one"] if u.other else 8
    n, _ = u.system("burst", "tls", Device(u.listen, u.tmp, (V.TLSv1_3, V.TLSv1_3), "ec"))
    u.me.open(n)
    if one > 8:  # the second address: refused once, then let in, as the page does it
        with contextlib.suppress(OSError):
            u.once(n, source=u.other)
        time.sleep(2)
        u.me.do("POST", f"/api/ports/{n}/open/allow", dict(address=u.other))
    for turn in ("first", "again"):
        time.sleep(3)  # (the last ones are gone)
        got, gate, lock, start = [], threading.Barrier(one), threading.Lock(), [0.0]

        def work(source):
            gate.wait()
            start[0] = start[0] or time.monotonic()
            try:
                good, _, total = u.once(n, source=source)
            except (OSError, EOFError) as e:
                good, total = repr(e), 0
            with lock:
                got.append((good, total, time.monotonic()))
        ts = [threading.Thread(target=work, args=(u.other if i >= 8 else None,)) for i in range(one)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        fine = sorted(g[1] for g in got if g[0] is True)
        ends = [start[0]] + sorted(g[2] for g in got if g[0] is True)
        gap = max((y - x for x, y in zip(ends, ends[1:])), default=0)
        want(len(fine) == one, f"{one} new connections at once ({turn}): each works", [g[0] for g in got if g[0] is not True] or f"first {fine[0]:.1f} s, median {statistics.median(fine):.1f} s, last {fine[-1]:.1f} s")
        want(fine and gap < 20, "the longest time without one finished is far below the 60 s after which a child counts as hanging", f"{gap:.1f} s")
    u.me.close(n)
    u.remove(n)


def hang(u):
    n, _ = u.system("hang", "tls", Device(u.listen, u.tmp, (V.TLSv1_3, V.TLSv1_3), "ec"))
    u.me.open(n)
    want(u.once(n)[0], "a connection works; now `unit.sh hang` stops the child")
    stopped = None
    end = time.monotonic() + 150
    while time.monotonic() < end:
        try:
            with u.connect(n, timeout=12) as c:
                good = u.talk(c)
        except (OSError, EOFError):
            good = False
        if not good:
            stopped = stopped or time.monotonic()
        elif stopped:
            took = time.monotonic() - stopped
            # (a child that hangs is ended after 60 s, and a connection here gives up after 12)
            if want(took >= 20, "connections stopped working for a while (is `unit.sh hang` running on the unit?)", f"{took:.0f} s"):
                want(took < 100, "the child that hung was replaced: connections work again", f"{took:.0f} s after the first that did not")
            return u.remove(n)
        time.sleep(2)
    want(False, "the child that hung was replaced: connections work again" if stopped else "a child was stopped (is `unit.sh hang` running on the unit?)")
    u.remove(n)


PARTS = dict(sandbox=sandbox, tcp=tcp, tls=tls, old=old, refused=refused, full=full, burst=burst, hang=hang)


def main():
    p = argparse.ArgumentParser(usage=__doc__.split("usage: ")[1].split("  (no")[0], add_help=False)
    p.add_argument("host")
    p.add_argument("parts", nargs="*")
    p.add_argument("--make", choices=list(LIMITS), default="slc")
    for o in ("device", "listen", "other", "old", "second"):
        p.add_argument("--" + o)
    p.add_argument("--ports", type=int, default=3971)
    p.add_argument("--user", default="admin")
    p.add_argument("--first-password", action="store_true")
    p.add_argument("--forwarded", action="store_true")
    if len(sys.argv) < 2 or "--help" in sys.argv:
        raise SystemExit(__doc__)
    a = p.parse_intermixed_args()
    parts = a.parts or ["sandbox", "tcp", "tls", "old", "refused", "full", "burst"]
    if any(x not in PARTS for x in parts):
        raise SystemExit("parts: " + " ".join(PARTS))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("ended"))
    u = Unit(a)
    try:
        u.begin()
        for x in parts:
            t = time.monotonic()
            say(f"--- {x}")
            try:
                PARTS[x](u)
            except Exception as e:  # the next part may still tell something
                want(False, f"part {x} came to its end", repr(e))
                for n in list(u.mine)[1:]:
                    u.remove(n)
            say(f"    ({time.monotonic() - t:.0f} s)")
    finally:
        u.end()
    say("FAIL: " + "; ".join(bad) if bad else "PASS")
    os._exit(1 if bad else 0)


main()
