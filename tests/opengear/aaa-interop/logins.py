# SPDX-License-Identifier: GPL-2.0-only
"""test_aaa_logins.sh's parts inside the namespaces: logins.py FOLDER PARTS_FOLDER TARGET PART"""
import hashlib
import itertools
import json
import os
import pty
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
import without_service  # noqa: E402

W, P, T, PART = sys.argv[1:]
STATE = "/run/con-ng/state"
WEB = "/run/con-ng/web/web.sock"
PAM = f"{STATE}/pam.sock"
AUDIT = f"{STATE}/audit.log"
OWN, SERVERS = "default", "the servers word"
bad = []


def check(ok, what):
    print("ok  " if ok else "FAIL", what, flush=True)
    if not ok:
        bad.append(what)


# ---- servers ----

class Tacacs(threading.Thread):
    """A TACACS+ server: yes to root's password SERVERS alone, after self.wait seconds; nothing
    while silent."""

    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.create_server(("127.0.0.1", 0), backlog=32)
        self.addr = "127.0.0.1:%d" % self.s.getsockname()[1]
        self.silent, self.wait, self.asked = False, 0, threading.Event()
        self.start()

    def run(self):
        while True:
            threading.Thread(target=self.one, args=(self.s.accept()[0],), daemon=True).start()

    def pad(self, h, n):
        out = prev = b""
        while len(out) < n:
            prev = hashlib.md5(h[4:8] + b"k" + h[0:1] + h[2:3] + prev).digest()
            out += prev
        return out[:n]

    def one(self, c):
        try:
            h = c.recv(12, socket.MSG_WAITALL)
            n = struct.unpack(">I", h[8:12])[0]
            b = bytes(x ^ y for x, y in zip(c.recv(n, socket.MSG_WAITALL), self.pad(h, n)))
            ul, pl, rl, dl = b[4:8]
            user, pw = b[8:8 + ul], b[8 + ul + pl + rl:][:dl]
            self.asked.set()
            if self.silent:
                c.recv(1)
                return
            time.sleep(self.wait)
            ok = user == b"root" and pw == SERVERS.encode()
            r = struct.pack(">BBHH", 1 if ok else 2, 0, 0, 0)
            h = h[:2] + b"\2\0" + h[4:8] + struct.pack(">I", len(r))
            c.sendall(h + bytes(x ^ y for x, y in zip(r, self.pad(h, len(r)))))
        except (OSError, struct.error, ValueError):
            pass
        finally:
            c.close()


def setting(**c):
    with open(f"{STATE}/aaa.new", "w") as f:
        json.dump(c, f)
    os.chmod(f"{STATE}/aaa.new", 0o600)
    os.rename(f"{STATE}/aaa.new", f"{STATE}/aaa.json")


# ---- clients ----

def ssh(pw, typing, out, key, port=22, src="127.0.0.1"):
    """One login as root, the password given after typing seconds."""
    ask = f"{P}/ask-{key}"
    with open(ask, "w") as f:
        f.write(f"#!/bin/sh\nsleep {typing}\necho '{pw}'\n")
    os.chmod(ask, 0o700)
    start = time.monotonic()
    p = subprocess.run(["setsid", "ssh", "-F", "/dev/null", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                        "-o", "LogLevel=ERROR", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                        "-o", "NumberOfPasswordPrompts=1", "-b", src, "-p", str(port), "root@127.0.0.1", "echo in"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
                       env={"SSH_ASKPASS": ask, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "PATH": os.environ["PATH"]})
    out[key] = (p.stdout == b"in\n", time.monotonic() - start, p.stderr.decode().strip()[-100:], p.returncode)


hosts = itertools.count(0)


def source():
    """Another address each time: the limits for one address are not what is tested."""
    n = next(hosts)
    return "127.1.%d.%d" % (n // 250, n % 250 + 1)


def leave(s, how):
    """The client's end of a login that has been sent: "half" closes the sending half alone,
    "reset" the connection."""
    if how == "half":
        s.shutdown(socket.SHUT_WR)
    elif how == "reset":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()


def web(path, how, when, pw, asked):
    """A web login over HTTP/1.1; how: stay, half, notify (TLS's own close, then the half) or
    reset; when: "at once" or "asked" (the server has the question). "session", the status, or
    None."""
    body = urllib.parse.urlencode({"name": "root", "password": pw}).encode()
    a = source()
    req = ("POST /login HTTP/1.1\r\nHost: unit\r\nOrigin: https://unit\r\nContent-Type: application/x-www-form-urlencoded\r\n"
           f"Content-Length: {len(body)}\r\n" + (f"X-Forwarded-For: {a}\r\nX-Forwarded-Proto: https\r\n" if path == "straight" else "") +
           "\r\n").encode() + body
    tls = None
    if path == "straight":
        s = socket.socket(socket.AF_UNIX)
        s.connect(WEB)
        s.sendall(req)
    else:
        s = socket.create_connection(("127.0.0.1", 443), 30, source_address=(a, 0))
        x = ssl.create_default_context(cafile=f"{W}/c.pem")
        i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = x.wrap_bio(i, o, server_hostname="unit")
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                s.sendall(o.read())
                i.write(s.recv(65536))
        tls.write(req)
        s.sendall(o.read())
    if when == "asked" and not asked.wait(20):
        raise RuntimeError("the server was not asked")
    if how == "notify":
        try:
            tls.unwrap()
        except ssl.SSLError:
            pass
        s.sendall(o.read())
        how = "half"
    leave(s, how)
    if how == "reset":
        return None
    s.settimeout(30)
    got = b""
    try:
        while b"\r\n\r\n" not in got:
            d = s.recv(65536)
            if not d:
                break
            if not tls:
                got += d
                continue
            i.write(d)
            try:
                while d := tls.read(65536):
                    got += d
            except ssl.SSLWantReadError:
                pass
    except (OSError, ssl.SSLError) as e:
        if not isinstance(e, (ConnectionError, ssl.SSLError)):
            raise
    s.close()
    if not got:
        return None
    return "session" if re.search(rb"(?i)set-cookie: __Host-con-ng=[^;]{8}", got) else int(got.split()[1])


def pam(how, pw):
    s = socket.socket(socket.AF_UNIX)
    s.connect(PAM)
    s.sendall(b"root\0" + pw.encode() + b"\0" + source().encode() + b"\0")
    leave(s, how)
    if how == "reset":
        return None
    s.settimeout(30)
    return s.recv(10).decode().strip() or None


def ssh_through(port, how, pw, asked):
    """An SSH login through a relay here that ends the client's side once the server has the
    question. "in" when the client got in."""
    l = socket.create_server(("127.0.0.1", 0))
    a = source()

    def relay():
        c = l.accept()[0]
        u = socket.create_connection(("127.0.0.1", port), 10, source_address=(a, 0))
        ended = False
        try:
            while True:
                if how != "stay" and not ended and asked.is_set():
                    ended = True
                    leave(u, how)
                    if how == "reset":
                        return
                for x in select.select([u] if ended else [c, u], [], [], 0.02)[0]:
                    d = x.recv(65536)
                    if not d:
                        return
                    (c if x is u else u).sendall(d)
        except OSError:
            pass
        finally:
            c.close()
            u.close()

    th = threading.Thread(target=relay, daemon=True)
    th.start()
    r = {}
    ssh(pw, 0, r, "x", port=l.getsockname()[1])
    th.join(60)
    l.close()
    # a device port runs con-attach, which is not here: any end but ssh's own (255) is a login
    return "in" if (r["x"][0] if port == 22 else r["x"][3] != 255) else None


# ---- the service, sshd, lighttpd, inetd's part ----

def start():
    global svc
    for x in (PAM, WEB):
        if os.path.exists(x):
            os.unlink(x)
    svc = subprocess.Popen([f"{W}/con-consoled", "-state", STATE, "-ports", f"{P}/tty%d", "-first", "1", "-attach-socket", "/run/con-ng/run/a.sock",
                            "-pam-socket", PAM, "-web-socket", WEB, "-web-files", f"{W}/web"], stdout=log, stderr=log)
    for _ in range(200):
        if all(map(os.path.exists, (PAM, WEB, f"{STATE}/users.json"))):
            break
        time.sleep(0.05)


def service():
    m, s = pty.openpty()
    os.symlink(os.ttyname(s), f"{P}/tty1")
    os.mkdir("/run/con-ng/run")
    start()
    # the one process it keeps for the link to a mothership (uprun.c), there before any login
    svc.kept = open(f"/proc/{svc.pid}/task/{svc.pid}/children").read().split()
    if len(svc.kept) > 1:
        raise RuntimeError(f"more than the link's process at the start: {svc.kept}")
    # root's password, no longer one to be changed
    with open(f"{STATE}/users.json") as f:
        users = json.load(f)
    for u in users["users"]:
        u.pop("must_change", None)
    with open(f"{STATE}/users.new", "w") as f:
        json.dump(users, f)
    os.chmod(f"{STATE}/users.new", 0o600)
    os.rename(f"{STATE}/users.new", f"{STATE}/users.json")
    return m, s


def listening(port):
    for _ in range(240):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError(f"nothing listens on port {port}")


def lighttpd():
    p = subprocess.Popen(["qemu-arm", "-cpu", "ti925t", "-L", T, "-E", f"LD_PRELOAD={W}/novdso.so", f"{T}/usr/sbin/lighttpd", "-D",
                          "-f", f"{W}/lighttpd.conf"], stdout=log, stderr=log)
    listening(443)
    return p


def device_ports():
    """Port 3001 through ssh-gate, which starts "sshd -i" on the connection."""
    with open(f"{P}/sshd-i", "w") as f:
        f.write('#!/bin/sh\nexec /usr/sbin/sshd -e "$@" 2>> "$SSHD_LOG"\n')
    os.chmod(f"{P}/sshd-i", 0o755)
    l = socket.create_server(("127.0.0.1", 3001))

    def serve():
        while True:
            c = l.accept()[0]
            subprocess.Popen(["sh", f"{W}/ssh-gate", "1"], stdin=c, stdout=c, stderr=log,
                             env={**os.environ, "CON_NG_SSHD": f"{P}/sshd-i", "SSHD_LOG": f"{P}/log"})
            c.close()

    threading.Thread(target=serve, daemon=True).start()


# ---- the parts ----

def restart():
    server = Tacacs()
    device_ports()

    def stop():
        svc.kill()  # as when memory runs out: the sockets' names stay
        svc.wait()

    # a device port runs con-attach, which is not here: any end but ssh's own (255) is a login
    without_service.run(W, PAM, OWN, "ttyAM0", [(22, "root"), (3001, "root")], "root", stop, start, setting,
                        dict(mode="tacacs", servers=[server.addr], secret="k", timeout_s=2), check,
                        lambda port, p: p.stdout == b"in\n" if port == 22 else p.returncode != 255, SERVERS)

def silent():
    # datagrams nobody reads, connections nobody answers
    socks = []
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        for _ in range(3):
            x = socket.socket(socket.AF_INET, kind)
            x.bind(("127.0.0.1", 0))
            if kind == socket.SOCK_STREAM:
                x.listen(16)
            socks.append(x)
    udp, tcp = (["127.0.0.1:%d" % x.getsockname()[1] for x in socks[i:i + 3]] for i in (0, 3))
    r = {}
    ssh(OWN, 0, r, "none", src=source())  # (listening()'s own connection may still wait: one for an address)
    check(r["none"][0], f"no server set: the unit's own password ({r['none']})")
    for name, c in (("3 RADIUS servers of 10 s", dict(mode="radius", servers=udp, secret="k", timeout_s=10)),
                    ("3 TACACS+ servers of 10 s", dict(mode="tacacs", servers=tcp, secret="k", timeout_s=10)),
                    ("3 TACACS+ servers of 5 s", dict(mode="tacacs", servers=tcp, secret="k", timeout_s=5))):
        setting(**c)
        for typing in (0, 10):
            ssh(OWN, typing, r, "x")
            check(r["x"][0], f"{name}, all silent, {typing} s to type: the unit's own password ({r['x']})")
    ssh("wrong", 0, r, "x")
    check(not r["x"][0], f"a wrong one is refused ({r['x']})")
    setting(mode="radius", servers=udp[:1], secret="k")
    from_ = {"a": source(), "b": source(), "c": source()}
    for k in "abc":
        ssh(OWN, 0, r, k, src=from_[k])
        check(r[k][0], f"one server, as set by default: {from_[k]} logs in ({r[k]})")

    def at_once(keys, srcs):
        ts = [threading.Thread(target=ssh, args=(OWN, 0, r, k), kwargs={"src": s}) for k, s in zip(keys, srcs)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()

    at_once("abc", [from_[k] for k in "abc"])
    check(all(r[k][0] for k in "abc"), f"three logins at once, from addresses that have logged in ({[r[k] for k in 'abc']})")
    at_once("ab", [from_["a"]] * 2)
    # sshd_config: one connection of an address may wait for its login (PerSourceMaxStartups 1)
    check(sorted(r[k][0] for k in "ab") == [False, True] and all(r[k][0] or r[k][3] == 255 and r[k][1] < 2 for k in "ab"),
          f"two at once from one address: one logs in, the other is refused at once ({[r[k] for k in 'ab']})")
    ssh(OWN, 0, r, "a", src=from_["a"])
    check(r["a"][0], f"and the next one from there, after that login, gets in ({r['a']})")


def settle(more):
    """The question is over: no helper is left, and what follows it is written down."""
    end = time.monotonic() + 30
    while open(f"/proc/{svc.pid}/task/{svc.pid}/children").read().split() != svc.kept:
        if time.monotonic() > end:
            raise RuntimeError("a helper stays")
        time.sleep(0.02)
    time.sleep(more)


def hangup():
    first, second = Tacacs(), Tacacs()
    front = lighttpd()
    device_ports()
    asked = first.asked
    ways = {"web, straight": lambda how, when, pw: web("straight", how, when, pw, asked),
            "web, lighttpd": lambda how, when, pw: web("lighttpd", how, when, pw, asked),
            "PAM socket": lambda how, when, pw: pam(how, pw),
            "port 22": lambda how, when, pw: ssh_through(22, how, pw, asked),
            "port 3001": lambda how, when, pw: ssh_through(3001, how, pw, asked)}
    # the first server silent, the second too, seconds until they answer
    kinds = {"refuses": (False, False, 0), "answers after 2 s": (False, False, 2),
             "first silent, second refuses": (True, False, 0), "all silent": (True, True, 0)}
    try:
        for kind, (first.silent, second.silent, wait) in kinds.items():
            answers = not second.silent
            first.wait = second.wait = wait
            setting(mode="tacacs", servers=[first.addr, second.addr], secret="k", timeout_s=3 if wait else 1)
            for way, login in ways.items():
                for how in ("stay", "half", "notify", "reset"):
                    if how == "notify" and way != "web, lighttpd":
                        continue
                    for when in ("at once", "asked") if way.startswith("web") and how != "stay" else ("asked",):
                        many = 20 if kind == "refuses" and how != "stay" else 2
                        for pw, whose in ((OWN, "the unit's own"), (SERVERS, "the server's"), ("neither", "a wrong")):
                            n = many if pw == OWN else 1
                            got, new = [], ""
                            for _ in range(n):
                                asked.clear()
                                at = os.path.getsize(AUDIT) if os.path.exists(AUDIT) else 0
                                got.append(login(how, when, pw))
                                # reset at once: perhaps before the request was read; then
                                # nobody is asked
                                if not asked.wait(0.3 if how == "reset" and when == "at once" else 5) and how != "reset":
                                    raise RuntimeError(f"{kind}; {way}; {how}: the server was not asked")
                                settle(0.15 if answers else 0.6)
                                if os.path.exists(AUDIT):
                                    with open(AUDIT, errors="replace") as f:
                                        f.seek(at)
                                        new += f.read()
                            let_in = [x for x in got if x in ("session", "OK", "in")]
                            took = re.findall(r"(?:web login|accepted) \((.*)\)$", new, re.M)
                            own = [x for x in took if x.startswith("the unit's own")]
                            what = f"{kind}; {way}; {how}, {when}; {whose} password, {n} times: {sorted(set(map(str, got)))}, let in by {sorted(set(took))}"
                            if pw == SERVERS and answers:
                                # a client that is still there gets in; one that is not may
                                check(not own and (how != "stay" or len(let_in) == n), what)
                            elif pw == OWN and not answers:
                                check(len(own) == len(took) and (how != "stay" or len(let_in) == n), what)
                            else:
                                check(not let_in and not took, what)
    finally:
        front.terminate()
    # the words a login is known by above were in the log when one got in
    with open(AUDIT, errors="replace") as f:
        text = f.read()
    for s in ("web login (TACACS+ server ", "accepted (TACACS+ server ", "web login (the unit's own password (no TACACS+",
              "accepted (the unit's own password (no TACACS+"):
        check(s in text, f"the activity log has: {s}")


def sources():
    def hold(addr, n):
        """n connections from addr that never log in: those that sshd lets begin."""
        got = []
        six = ":" in addr
        for _ in range(n):
            s = socket.socket(socket.AF_INET6 if six else socket.AF_INET)
            s.bind((addr, 0))
            s.settimeout(3)
            try:
                s.connect(("::1" if six else "127.0.0.1", 22))
                if s.recv(8).startswith(b"SSH-2.0"):
                    got.append(s)
                    continue
            except OSError:
                pass
            s.close()
        return got

    def drop(*ls):
        for l in ls:
            for s in l:
                s.close()
        time.sleep(1.5)

    for net in ("fd00:1:1:1", "fd00:1:1:2", "fd00:1:1:3"):
        for h in range(1, 13):
            subprocess.run(["ip", "addr", "add", f"{net}::{h}/64", "dev", "lo", "nodad"], check=True)
    # sshd_config: one waiting place for an address (IPv6: for a network of /64), five in all
    a = hold("127.0.1.1", 12)
    check(len(a) == 1, f"one IPv4 address holds {len(a)} of the 5 places")
    drop(a)
    a = [s for h in range(1, 13) for s in hold(f"fd00:1:1:1::{h}", 1)]
    check(len(a) == 1, f"twelve addresses of one IPv6 network hold {len(a)}")
    drop(a)
    a = [s for h in range(2, 6) for s in hold(f"127.0.1.{h}", 1)]
    check(len(a) == 4, f"four IPv4 addresses hold {len(a)}")
    # with four waiting sshd refuses half of the new ones by chance, so it is tried often
    b = hold("127.0.1.6", 60)
    check(len(b) == 1, f"a fifth holds {len(b)}")
    c = hold("127.0.1.7", 20)
    check(not c, f"then a sixth gets {len(c)}")
    drop(a, b, c)
    a = hold("fd00:1:1:2::1", 3)
    b = [s for _ in range(6) for h in range(1, 13) for s in hold(f"fd00:1:1:3::{h}", 1)]
    check(len(a) == len(b) == 1, f"two IPv6 networks hold {len(a)} + {len(b)}")
    drop(a, b)


log = open(f"{P}/log", "a")
svc = None
keep = service()
sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e"], stdout=log, stderr=log)
try:
    listening(22)
    {"silent": silent, "hangup": hangup, "sources": sources, "restart": restart}[PART]()
    check(svc.poll() is None, "the service is there")
except Exception:
    bad.append("stopped")
    traceback.print_exc()
finally:
    sshd.terminate()
    svc.terminate()
if bad:
    print(open(f"{P}/log", errors="replace").read()[-3000:])
    print(*bad, sep="\n")
    sys.exit("FAIL")
print("PASS")
