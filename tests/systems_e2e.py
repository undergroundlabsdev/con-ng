# SPDX-License-Identifier: GPL-2.0-only
"""test_systems_e2e.sh's checks: the defined systems end to end, on the build VM.

Run by test_systems_e2e.sh as root, in a mount namespace of its own, with python3 -I:

  systems_e2e.py run W [opengear]
      W is the run's directory: W/t the copy of the image's target tree (the chroot the
      image's con-consoled, con-attach, ssh and con-askpass run in, each a MIPS program the
      VM's binfmt_misc hands to qemu-mipsel), W/sshtestd the test's SSH server (this VM's
      architecture). Prints "ok NAME", "FAIL NAME: why" or "SKIP NAME: why" for each check;
      exit 1 if any failed. With "opengear" the image is the Opengear's (the console service in
      C, ARM programs under qemu-arm): its web side is a Unix socket (lighttpd is not run), its
      serial ports terminals of the chroot's with a device played here, its administrator root,
      with the check of the open systems' cap and without mothership's (it has none).

  systems_e2e.py msock SOCK SECONDS REQUEST
      (as the service's account, which the mothership socket answers alone) one request to
      con-consoled's mothership socket, as con-uplink sends them for a mothership; prints each
      line that comes within SECONDS.

Every process it starts is recorded (W/pids) and ended by its pid; every listener is on the
loopback (the web UI on 127.0.0.1, the devices on 127.0.0.2).
"""
import base64
import fcntl
import gzip
import hashlib
import http.client
import io
import json
import os
import pty
import re
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import threading
import time
import tty
import urllib.parse

OPENGEAR = len(sys.argv) == 4 and sys.argv[1] == "run" and sys.argv[3] == "opengear"
COOKIE = "__Host-con-ng"
keys = {}  # a login's cookie: its key
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEV_HOST = "127.0.0.2"
SYS_USER = "netops"
LEGACY_NAME, MODERN_NAME = "edge-legacy", "core-modern"
LEGACY_PW, MODERN_PW, WRONG_PW = "legacy-pass-4821", "modern-pass-7350", "wrong-pass-1906"
ADMIN_PW = "e2e admin password 1"
CONSOLED_UID, CONSOLE_GID = 101, 102
ALICE_UID, BOB_UID = (2000, 2001) if OPENGEAR else (2001, 2002)  # root is uid 0 there
RUN_IN = "/run/con-ng/console"           # the service's run-time folder, in the chroot
STATE_IN = "/var/lib/con-ng/console"     # the state, in the chroot
STATE2_IN = "/var/lib/con-ng/console2"   # the clean state a backup is restored on
SECRET_MARK = b"PRIVATE KEY"             # every PEM private key's markers hold it
# The service's own words (fixed texts since E-28/E-32).
NO_KEY_NOTICE = "no host key is accepted for it yet: an administrator makes the first connection in Settings › Systems"
REFUSED_NOTICE = "connection closed: the login was refused"
HELD_NOTICE = "the login was refused: an administrator tests the connection in Settings › Systems"
NOT_OFFERED = "this unit does not offer its systems to a mothership"
LOGS_IN = "/var/lib/con-ng/e2e-logs"     # the port logs' storage, in the chroot
START_FAILED_NOTICE = "the connection could not be started: see the unit's log"
NOT_LOADED_EVENT = "a part of the settings could not be loaded: see the unit's log"
CHROOT = "/usr/sbin/chroot" if os.path.exists("/usr/sbin/chroot") else "/usr/bin/chroot"

ADMIN = "root" if OPENGEAR else "admin"
ADMIN_FIRST = "default" if OPENGEAR else "admin"
WEBSOCK_IN = "/run/con-ng/web/web.sock"  # the Opengear's web socket, in the chroot
NSERIAL = 2 if OPENGEAR else 16
OPEN_MAX = 4                             # the Opengear's systems open at once
CAP_WORDS = "the unit already has 4 systems open" # of its refusal of one more

failures = []
answers = []   # every API answer's body, searched for private keys


def say(line):
    print(line, flush=True)


def ok(name, what=""):
    say(f"ok {name}" + (f" ({what})" if what else ""))


def fail(name, why):
    failures.append(name)
    say(f"FAIL {name}: {why}")


def skip(name, why):
    say(f"SKIP {name}: {why}")


class Failed(Exception):
    pass


def need(cond, why):
    if not cond:
        raise Failed(why)


# ---- processes ----------------------------------------------------------------------------

class Procs:
    """The processes the test started, each recorded in W/pids as "PID STARTTIME NAME" while it
    has not been reaped (the shell's cleanup ends only those still the same process)."""

    def __init__(self, w):
        self.w = w
        self.live = {}
        self.file = os.path.join(w, "pids")
        self.ended_at_end = []

    def _write(self):
        with open(self.file + ".new", "w") as f:
            for name, p in self.live.items():
                f.write(f"{p.pid} {start_time(p.pid)} {name}\n")
        os.replace(self.file + ".new", self.file)

    def start(self, name, argv, **kw):
        p = subprocess.Popen(argv, **kw)
        self.live[name] = p
        self._write()
        return p

    def reap(self):
        """Drop the processes that have ended (and been waited for) from the record."""
        gone = [n for n, p in self.live.items() if p.poll() is not None]
        for n in gone:
            del self.live[n]
        if gone:
            self._write()

    def stop(self, name, sig=signal.SIGTERM, wait=20):
        p = self.live.get(name)
        if p is None:
            return None
        if p.poll() is None:
            p.send_signal(sig)
            try:
                p.wait(wait)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(5)
        del self.live[name]
        self._write()
        return p.returncode

    def stop_all(self):
        self.reap()
        for name in list(self.live):
            self.ended_at_end.append(f"{name} ({self.live[name].pid})")
            self.stop(name, wait=10)


def start_time(pid):
    """The process's start time (field 22 of /proc/PID/stat), "-" if it is gone."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return "-"


def free_port(host="127.0.0.1"):
    s = socket.socket()
    s.bind((host, 0))
    p = s.getsockname()[1]
    s.close()
    return p


def own_pids(env, program):
    """The processes running program (a path in the image, under qemu) in this run's chroot:
    another run on this machine has the same programs in a chroot of its own."""
    top = os.stat(env.t)
    found = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
            if program.encode() not in argv:
                continue
            root = os.stat(f"/proc/{d}/root")
        except OSError:
            continue
        if (root.st_dev, root.st_ino) == (top.st_dev, top.st_ino):
            found.append(int(d))
    return found


def client_pids(env):
    """This run's outbound SSH clients (the image's /usr/libexec/con-ng/ssh)."""
    return own_pids(env, "/usr/libexec/con-ng/ssh")


# ---- the devices --------------------------------------------------------------------------

class Device:
    """sshtestd on 127.0.0.2: a legacy or a modern device."""

    def __init__(self, env, mode, name):
        self.env, self.mode, self.name = env, mode, name
        self.dir = os.path.join(env.w, "dev-" + name)
        os.makedirs(self.dir, exist_ok=True)
        self.log = os.path.join(self.dir, "log")
        self.auth = os.path.join(self.dir, "authorized")
        self.pwfile = os.path.join(self.dir, "password")
        open(self.log, "a").close()
        open(self.auth, "a").close()
        # The device runs as nobody: its folder (host keys, fingerprint, port) and log are its.
        for p in (self.dir, self.log):
            os.chown(p, 65534, 65534)
        self.port = free_port(DEV_HOST)
        self.fp = None
        self.keyn = 0

    def set_password(self, pw):
        with open(self.pwfile, "w") as f:
            f.write(pw + "\n")

    def add_key(self, line):
        with open(self.auth, "a") as f:
            f.write(line.strip() + "\n")

    def start(self, new_key=False):
        if new_key:
            self.keyn += 1
        hk = os.path.join(self.dir, f"hostkey-{self.keyn}.pem")
        fp = os.path.join(self.dir, "fingerprint")
        pf = os.path.join(self.dir, "port")
        for f in (fp, pf):
            if os.path.exists(f):
                os.unlink(f)
        # As nobody: the test's devices need no privilege.
        self.env.procs.start("dev-" + self.name, [
            "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
            self.env.sshtestd, "-mode", self.mode, "-addr", f"{DEV_HOST}:{self.port}", "-user", SYS_USER,
            "-password-file", self.pwfile, "-authorized", self.auth, "-hostkey", hk,
            "-fingerprint", fp, "-portfile", pf, "-log", self.log],
            stdout=open(os.path.join(self.dir, "stderr"), "ab"), stderr=subprocess.STDOUT)
        end = time.monotonic() + 20
        while not os.path.exists(pf):
            need(time.monotonic() < end, f"the {self.name} device did not start: "
                 + open(os.path.join(self.dir, "stderr"), errors="replace").read()[-300:])
            time.sleep(0.1)
        with open(fp) as f:
            self.fp = f.read().strip()

    def stop(self):
        self.env.procs.stop("dev-" + self.name)

    def mark(self):
        with open(self.log, "rb") as f:
            return len(f.read())

    def since(self, mark):
        with open(self.log, "rb") as f:
            return f.read()[mark:].decode(errors="replace").splitlines()

    @staticmethod
    def count(lines, kind, method=None):
        n = 0
        for line in lines:
            f = line.split()
            if not f or f[0] != kind:
                continue
            if method is None or (len(f) > 2 and f[2] == method):
                n += 1
        return n


class TelnetDevice(threading.Thread):
    """A device by Telnet on 127.0.0.2: it asks for a terminal type, a window size and the
    environment, says "login: ", and answers each line; "bye" ends the session, "loop" makes it
    negotiate without end. What it received is kept, whole."""

    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket()
        self.s.bind((DEV_HOST, 0))
        self.port = self.s.getsockname()[1]
        self.s.listen(5)
        self.got = []  # one bytearray for each connection
        self.lock = threading.Lock()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            got = bytearray()
            with self.lock:
                self.got.append(got)
            threading.Thread(target=self.serve, args=(c, got), daemon=True).start()

    @staticmethod
    def serve(c, got):
        try:
            # DO terminal type, window size, NEW-ENVIRON; WILL echo, suppress go-ahead; an offer it must refuse
            c.sendall(b"\xff\xfd\x18\xff\xfd\x1f\xff\xfd\x27\xff\xfb\x01\xff\xfb\x03\xff\xfb\x56"
                      b"\xff\xfa\x18\x01\xff\xf0\xff\xfa\x27\x01\xff\xf0tel login: ")
            line = b""
            while True:
                d = c.recv(4096)
                if not d:
                    return
                got += d
                if b"\xff\xf3" in d:
                    c.sendall(b"BREAK SEEN\r\n")
                # what is typed, without the client's answers (each is whole in one read here)
                line += re.sub(rb"\xff\xfa.*?\xff\xf0|\xff[\xfb-\xfe].|\xff[\xf1-\xf9]", b"", d, flags=re.S)
                while b"\r" in line:
                    word, _, line = line.partition(b"\r")
                    word = bytes(x for x in word if 32 <= x < 127)
                    if word.endswith(b"bye"):
                        return
                    if word.endswith(b"loop"):
                        while True:
                            c.sendall(b"\xff\xfd\x01\xff\xfe\x01" * 100)
                    c.sendall(b"you typed: " + word[-20:] + b"\r\n")
        except OSError:
            pass
        finally:
            c.close()

    def all(self):
        with self.lock:
            return [bytes(g) for g in self.got]


# ---- the web UI -----------------------------------------------------------------------------

class Resp:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body
        answers.append(body)

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None

    def text(self):
        return self.body.decode("utf-8", "replace")

    def get(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None

    def cookie(self):
        for k, v in self.headers:
            if k.lower() == "set-cookie" and v.startswith(COOKIE + "="):
                tok = v[len(COOKIE) + 1:].split(";", 1)[0]
                keys[tok] = self.get("X-Con-Ng-Key") or ""
                return tok
        return None

    def to(self):
        """The page a login goes on to, or None: it did not work."""
        m = re.search(r' data-key="[0-9a-f]{96}" data-next="([^"]*)"', self.text())
        return m[1] if m and self.status == 200 and self.get("X-Con-Ng-Key") else None

    def __str__(self):
        return f"{self.status} {self.text()[:300]!r}"


class UnixHTTP(http.client.HTTPConnection):
    """HTTP on the Opengear's web socket, as lighttpd speaks to it."""

    def __init__(self, path):
        super().__init__("unit", timeout=120)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class SerialDevices(threading.Thread):
    """The Opengear's serial ports in the chroot: a terminal each (of its devpts), /dev/ttyS1
    up, with a device behind it that prompts "sim-NN> " and repeats what is typed."""

    def __init__(self, t, n):
        super().__init__(daemon=True)
        self.fds = {}  # unlocked and numbered below by TIOCSPTLCK and TIOCGPTN
        self.keep = []
        for i in range(1, n + 1):
            m = os.open(t + "/dev/pts/ptmx", os.O_RDWR | os.O_NOCTTY)
            fcntl.ioctl(m, 0x40045431, struct.pack("i", 0))
            k = struct.unpack("i", fcntl.ioctl(m, 0x80045430, struct.pack("i", 0)))[0]
            slave = f"{t}/dev/pts/{k}"
            self.keep.append(os.open(slave, os.O_RDWR | os.O_NOCTTY))  # no hang-up while the service is stopped
            tty.setraw(self.keep[-1])
            os.chown(slave, CONSOLED_UID, CONSOLE_GID)
            link = f"{t}/dev/ttyS{i}"
            if os.path.lexists(link):
                os.unlink(link)
            os.symlink(f"pts/{k}", link)
            self.fds[m] = i
        self.start()

    def run(self):
        while True:
            for m in select.select(list(self.fds), [], [])[0]:
                d = os.read(m, 4096)
                os.write(m, d.replace(b"\r", f"\r\nsim-{self.fds[m]:02d}> ".encode()))


class Web:
    def __init__(self, port, cert, sock=None):
        self.port, self.hp, self.sock = port, f"127.0.0.1:{port}", sock
        self.conns = {}
        if sock:
            return
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.check_hostname = False  # the unit's own certificate, reached by address
        self.ctx.load_verify_locations(cert)

    def raw_socket(self, timeout=60):
        if self.sock:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(timeout)
            s.connect(self.sock)
            return s
        s = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
        return self.ctx.wrap_socket(s)

    def req(self, method, path, cookie=None, body=None, form=None, data=None, ctype=None, origin=True):
        headers = {}
        payload = None
        if origin:
            headers["Origin"] = "https://" + self.hp
        if self.sock:  # what lighttpd adds
            headers["Host"], headers["X-Forwarded-For"] = self.hp, "127.0.0.1"
        if cookie:
            headers["Cookie"] = f"{COOKIE}={cookie}"
            headers["X-Con-Ng-Key"] = keys.get(cookie, "")
        if form is not None:
            payload = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        elif data is not None:
            payload = data
            headers["Content-Type"] = ctype or "application/octet-stream"
        if method not in ("GET", "HEAD") and payload is None:
            payload = b""
        key = cookie or "-"
        for attempt in (1, 2):
            c = self.conns.get(key)
            reused = c is not None
            if c is None:
                c = UnixHTTP(self.sock) if self.sock else http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=120)
                self.conns[key] = c
            try:
                c.request(method, path, body=payload, headers=headers)
                r = c.getresponse()
                body_ = r.read()
                if r.getheader("Connection", "").lower() == "close":
                    c.close()
                    self.conns.pop(key, None)
                return Resp(r.status, r.getheaders(), body_)
            except (http.client.HTTPException, OSError) as e:
                c.close()
                self.conns.pop(key, None)
                # Only a kept connection the service had closed meanwhile is tried again.
                if not reused or attempt == 2:
                    raise Failed(f"{method} {path}: {type(e).__name__}: {e}")
        raise AssertionError("unreachable")

    def close(self):
        for c in self.conns.values():
            c.close()
        self.conns = {}

    def login(self, user, password):
        r = self.req("POST", "/login", form={"name": user, "password": password})
        return r, r.cookie()

    def login_changing(self, user, first, new):
        """A login that must change the password first (a new user, the default admin)."""
        r, tok = self.login(user, first)
        need(r.to() and tok, f"{user} logs in with the first password: {r}")
        if r.to() == "/":
            return tok
        need(r.to() == "/password", f"{user}: on to {r.to()}")
        r = self.req("POST", "/password", tok, form={"name": user, "current": first, "new": new, "again": new})
        tok2 = r.cookie()
        need(r.to() and tok2, f"{user} changes the password: {r}")
        return tok2


def frame(opcode, payload, mask):
    head = bytes([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    else:
        head += bytes([0x80 | 127]) + n.to_bytes(8, "big")
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


class WS:
    """A browser's terminal on /ws/port/N: binary frames both ways."""

    def __init__(self, web, port, cookie):
        self.s = web.raw_socket()
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET /ws/port/{port} HTTP/1.1\r\nHost: {web.hp}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                        f"Origin: https://{web.hp}\r\nCookie: {COOKIE}={cookie}\r\nX-Con-Ng-Key: {keys.get(cookie, '')}\r\n\r\n").encode())
        raw = b""
        while b"\r\n\r\n" not in raw:
            d = self.s.recv(65536)
            if not d:
                break
            raw += d
        head, _, self.buf = raw.partition(b"\r\n\r\n")
        first = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = first.split(" ")
        self.status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        want = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
        self.head = head.decode("latin-1")
        self.ok = self.status == 101 and ("sec-websocket-accept: " + want.lower()).encode() in head.lower()
        self.got = b""
        self.close = None
        self.ended = not self.ok

    def brk(self):
        self.s.sendall(frame(0x1, b"break", os.urandom(4)))

    def type(self, text):
        self.s.sendall(frame(0x2, text.encode(), os.urandom(4)))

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
        end = time.monotonic() + timeout
        while not until(self):
            f = self._frame()
            if f is not None:
                op, payload = f
                if op in (0x0, 0x2):
                    self.got += payload
                elif op == 0x9:
                    self.s.sendall(frame(0xA, payload, os.urandom(4)))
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

    def wait(self, text, timeout=60):
        t = text.encode() if isinstance(text, str) else text
        return self.pump(lambda w: t in w.got, timeout)

    def idle(self, seconds):
        self.pump(lambda w: False, seconds)

    def text(self):
        return self.got.decode("utf-8", "replace")

    def bye(self):
        try:
            self.s.sendall(frame(0x8, (1000).to_bytes(2, "big"), os.urandom(4)))
            self.pump(lambda w: w.close is not None or w.ended, 10)
        except OSError:
            pass
        self.s.close()


# ---- the unit -----------------------------------------------------------------------------

class Env:
    def __init__(self, w):
        self.w = w
        self.t = os.path.join(w, "t")
        self.sshtestd = os.path.join(w, "sshtestd")
        self.procs = Procs(w)
        self.web_port = free_port()
        self.web = None
        self.state_in = STATE_IN
        self.runs = 0
        self.svc_log = None
        self.serial = SerialDevices(self.t, NSERIAL) if OPENGEAR else None

    def path(self, inside):
        return self.t + inside

    def state(self, name=""):
        return self.path(self.state_in) + ("/" + name if name else "")

    def chroot(self, argv, user=None):
        pre = [CHROOT]
        if user is not None:
            pre += [f"--userspec={user}:{CONSOLE_GID}", f"--groups={CONSOLE_GID}"]
        return pre + [self.t] + argv

    def start_service(self, state_in=None):
        if state_in:
            self.state_in = state_in
        self.runs += 1
        self.svc_log = os.path.join(self.w, f"consoled-{self.runs}.log")
        # The port logs' storage (a log card's place): the service's own folder.
        os.makedirs(self.path(LOGS_IN), exist_ok=True)
        os.chown(self.path(LOGS_IN), CONSOLED_UID, CONSOLE_GID)
        argv = self.chroot(["/usr/sbin/con-consoled", "-state", self.state_in, "-sim", "-logs", LOGS_IN,
                            "-listen", f"127.0.0.1:{self.web_port}",
                            "-attach-socket", RUN_IN + "/attach.sock",
                            "-mothership-socket", RUN_IN + "/mothership.sock",
                            "-uplink-socket", RUN_IN + "/uplink.sock", "-user", "consoled"])
        if OPENGEAR:
            argv = self.chroot(["/usr/sbin/con-consoled", "-state", self.state_in, "-ports", "/dev/ttyS%d",
                                "-first", "1", "-attach-socket", RUN_IN + "/attach.sock",
                                "-web-socket", WEBSOCK_IN, "-web-files", "/usr/share/con-ng/web",
                                "-user", "consoled", "-logs", LOGS_IN, "-logs-max", "2"])
            # As S70console starts it: kept from the kernel's choice when memory runs out.
            argv = ["sh", "-c", 'echo -900 > /proc/self/oom_score_adj; exec "$@"', "sh"] + argv
        self.procs.start("consoled", argv, stdout=open(self.svc_log, "ab"), stderr=subprocess.STDOUT,
                         env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        end = time.monotonic() + 120
        while True:
            p = self.procs.live.get("consoled")
            need(p is not None and p.poll() is None,
                 f"con-consoled ended at its start: {self.log_text()[-600:]}")
            if (OPENGEAR or os.path.exists(self.state("tls-cert.pem"))) and self.web_up():
                break
            need(time.monotonic() < end, f"con-consoled's web UI did not answer in 120 s: {self.log_text()[-600:]}")
            time.sleep(0.5)
        if self.web:
            self.web.close()
        self.web = Web(self.web_port, self.state("tls-cert.pem"), self.path(WEBSOCK_IN) if OPENGEAR else None)
        # The attach socket comes before the web UI; wait for it all the same.
        end = time.monotonic() + 20
        while not os.path.exists(self.path(RUN_IN + "/attach.sock")):
            need(time.monotonic() < end, "no attach socket")
            time.sleep(0.2)

    def web_up(self):
        try:
            if OPENGEAR:
                s = socket.socket(socket.AF_UNIX)
                s.settimeout(20)
                s.connect(self.path(WEBSOCK_IN))
                s.sendall(b"GET /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                got = s.recv(64)
                s.close()
                return got.startswith(b"HTTP/1.1 200")
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            s = c.wrap_socket(socket.create_connection(("127.0.0.1", self.web_port), timeout=20))
            s.sendall(b"GET /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            got = s.recv(64)
            s.close()
            return got.startswith(b"HTTP/1.1 200")
        except OSError:
            return False

    def stop_service(self):
        rc = self.procs.stop("consoled", wait=30)
        if self.web:
            self.web.close()
        return rc

    def wait_service_end(self, timeout=30):
        p = self.procs.live.get("consoled")
        if p is None:
            return None
        try:
            p.wait(timeout)
        except subprocess.TimeoutExpired:
            return None
        self.procs.live.pop("consoled", None)
        return p.returncode

    def log_text(self):
        try:
            with open(self.svc_log, errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def msock(self, request, seconds=3):
        """One request to the mothership socket, as the service's account (con-uplink's)."""
        r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "msock",
                            self.path(RUN_IN + "/mothership.sock"), str(seconds), json.dumps(request)],
                           capture_output=True, user=CONSOLED_UID, group=CONSOLE_GID, extra_groups=[],
                           timeout=seconds + 30)
        lines = [l for l in r.stdout.decode(errors="replace").splitlines() if l.strip()]
        return lines

    def attach_pty(self, uid, port_arg):
        """con-attach (the image's) on a terminal of its own, as uid; returns (process, master)."""
        master, slave = pty.openpty()
        p = self.procs.start(f"attach-{uid}-{port_arg}", self.chroot(
            ["/usr/bin/con-attach", "-socket", RUN_IN + "/attach.sock", port_arg], user=uid),
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "TERM": "vt100"})
        os.close(slave)
        return p, master


def read_master(master, until, timeout):
    got = b""
    end = time.monotonic() + timeout
    while time.monotonic() < end and not until(got):
        r, _, _ = select.select([master], [], [], 0.5)
        if r:
            try:
                d = os.read(master, 65536)
            except OSError:
                break
            if not d:
                break
            got += d
    return got


# ---- the API, as the checks use it ----------------------------------------------------------

def systems_of(env, tok):
    r = env.web.req("GET", "/api/systems", tok)
    need(r.status == 200, f"GET /api/systems: {r}")
    return {s["n"]: s for s in r.json()}


def put_def(env, tok, n, **change):
    v = systems_of(env, tok)[n]
    req = {k: v[k] for k in ("name", "host", "tcp_port", "username", "ssh_off") if k in v}
    for k in ("ssh_port", "log_off", "idle_min", "alerts", "key"):
        if k in v:
            req[k] = v[k]
    req["algorithms"] = v.get("algorithms") or {}
    req.update(change)
    r = env.web.req("PUT", f"/api/systems/{n}", tok, body=req)
    need(r.status == 200, f"PUT /api/systems/{n} {change}: {r}")
    return r.json()


def set_password(env, tok, n, pw):
    r = env.web.req("PUT", f"/api/systems/{n}/secret", tok, body={"password": pw})
    need(r.status == 200, f"the password of {n}: {r}")
    need(pw.encode() not in r.body if pw else True, "the answer holds the password")
    return r.json()


def make_key(env, tok, name, kind):
    r = env.web.req("POST", "/api/system-keys", tok, body={"name": name, "type": kind})
    need(r.status == 202, f"make the key {name} ({kind}): {r}")
    end = time.monotonic() + 300
    while True:
        r = env.web.req("GET", "/api/system-keys", tok)
        need(r.status == 200, f"GET /api/system-keys: {r}")
        a = r.json()
        job = a.get("job") or {}
        keys = {k["name"]: k for k in a.get("keys") or []}
        if job.get("name") == name and job.get("done"):
            need(not job.get("error"), f"the key {name} was not made: {job.get('error')}")
            need(name in keys, f"the key {name} made, not listed: {a}")
            return keys[name]
        need(time.monotonic() < end, f"the key {name} was not made in 300 s: {a}")
        time.sleep(1)


def fresh_session(w, dev, mark, prompt="legacy> ", timeout=90):
    """Until the device has started a new shell since mark and its prompt has come after it
    (what the scrollback replays first is not it)."""
    end = time.monotonic() + timeout
    while Device.count(dev.since(mark), "shell") < 1:
        if time.monotonic() >= end:
            return False
        w.idle(0.5)
    before = w.got.count(prompt.encode())
    w.idle(1)
    return w.pump(lambda x: x.got.count(prompt.encode()) > before or x.got.endswith(prompt.encode()), 10)


def audit_text(env, tok):
    r = env.web.req("GET", "/api/audit", tok)
    return r.text() if r.status == 200 else ""


def notices(text):
    return re.findall(r"\[([^\]\r\n]*)\]", text)


# ---- the checks ---------------------------------------------------------------------------

def run(w):
    env = Env(w)
    legacy = Device(env, "legacy", "legacy")
    modern = Device(env, "modern", "modern")
    st = {}
    try:
        say("== the devices: a legacy one and a modern one, on 127.0.0.2")
        legacy.set_password(LEGACY_PW)
        modern.set_password(MODERN_PW)
        legacy.start(new_key=True)
        modern.start(new_key=True)
        say(f"legacy device on {DEV_HOST}:{legacy.port}, host key {legacy.fp}")
        say(f"modern device on {DEV_HOST}:{modern.port}, host key {modern.fp}")
        say("== the image's con-consoled (qemu-mipsel), state " + STATE_IN)
        env.start_service()
        st["admin"] = env.web.login_changing(ADMIN, ADMIN_FIRST, ADMIN_PW)
        checks = [
            ("define-system", check_define),
            ("first-connection-legacy", check_first_legacy),
            ("first-connection-modern", check_first_modern),
            ("terminal", check_terminal),
            ("end-notice", check_end_notice),
            ("telnet", check_telnet),
            ("key-login", check_key_login),
            ("key-cancel", check_key_cancel),
            ("start-failure-keeps-the-service", check_start_failure),
            ("host-key-changed", check_hostkey_changed),
            ("wrong-password", check_wrong_password),
            ("log-set-aside", check_log_aside),
            ("backup-no-secrets", check_backup),
            ("mothership-safe-state", check_mothership),
            ("factory-reset", check_reset),
            ("damaged-file", check_damaged),
        ]
        if OPENGEAR:
            checks = [c for c in checks if c[0] != "mothership-safe-state"]
            checks.insert(6, ("open-cap", check_cap))
        for name, fn in checks:
            say(f"== {name}")
            t0 = time.monotonic()
            try:
                what = fn(env, legacy, modern, st)
                ok(name, (what + ", " if what else "") + f"{time.monotonic() - t0:.0f} s")
            except Failed as e:
                fail(name, str(e))
            except Exception as e:  # a check's own fault: said, and the rest go on
                fail(name, f"{type(e).__name__}: {e}")
        say("== every API answer: no private key")
        bad = [a[:120] for a in answers if SECRET_MARK in a]
        privs = st.get("privs") or []
        forms = [f for n in privs for f in number_forms(n)]
        leaks = [i for i, a in enumerate(answers) if any(f in a for f in forms)]
        if bad:
            fail("no-private-key-in-answers", f"{len(bad)} answers hold '{SECRET_MARK.decode()}': {bad[:2]}")
        elif len(privs) < 4:
            fail("no-private-key-in-answers", f"only {len(privs)} private numbers to look for (key-login gives 4)")
        elif leaks:
            fail("no-private-key-in-answers", f"answers {leaks[:5]} hold a key's private number")
        else:
            ok("no-private-key-in-answers", f"{len(answers)} answers searched for the marker and "
               f"{len(privs)} private numbers in {len(forms)} forms")
    except Failed as e:
        fail("setup", str(e))
    finally:
        env.procs.stop_all()
        say("ended at the run's end: " + (", ".join(env.procs.ended_at_end) or "nothing (all already stopped)"))
    if failures:
        say(f"{len(failures)} failed: {' '.join(failures)}")
        for i in range(1, env.runs + 1):
            try:
                with open(os.path.join(w, f"consoled-{i}.log"), errors="replace") as f:
                    say(f"the service's log, run {i}:\n" + f.read()[-3000:])
            except OSError:
                pass
        return 1
    say("all passed")
    return 0


def check_define(env, legacy, modern, st):
    adm = st["admin"]
    r = env.web.req("POST", "/api/systems", adm, body={"n": 101, "name": LEGACY_NAME, "host": DEV_HOST,
                                                       "tcp_port": legacy.port, "username": SYS_USER})
    need(r.status == 201, f"POST /api/systems NET-A: {r}")
    v = set_password(env, adm, 101, LEGACY_PW)
    need(v.get("password_set") is True, f"password_set after the password: {v}")
    r = env.web.req("GET", "/api/ports", adm)
    ports = {p["n"]: p for p in r.json()}
    need(101 in ports and ports[101].get("kind") == "system", f"/api/ports for admin lacks 101 as a system: {r}")
    need(all(ports[n].get("kind") == "serial" for n in range(1, NSERIAL + 1)), "the serial ports are not listed as serial")
    for name, grant in (("alice", {"101": "use"}), ("bob", None)):
        body = {"name": name, "password": f"{name}-first-pass-1", "role": "user", "ports": None}
        if grant:
            body["systems"] = grant
        r = env.web.req("POST", "/api/users", adm, body=body)
        need(r.status == 201, f"POST /api/users {name}: {r}")
        st[name] = env.web.login_changing(name, f"{name}-first-pass-1", f"{name}-second-pass-2")
    # bob: all ports, no grant
    r = env.web.req("GET", "/api/ports", st["bob"])
    bob_ports = [p["n"] for p in r.json()]
    need(r.status == 200 and 1 in bob_ports and 101 not in bob_ports, f"bob's /api/ports: {bob_ports}")
    w = WS(env.web, 101, st["bob"])
    need(not w.ok and w.status == 404, f"bob's terminal on 101: status {w.status}")
    w.bye()
    r = env.web.req("GET", "/port/101", st["bob"])
    need(r.status == 404, f"bob's page /port/101: {r.status}")
    # Not given NET-A, bob is told no such port, as for a label with no system (M8).
    p, m = env.attach_pty(BOB_UID, "NET-A")
    out = read_master(m, lambda g: b"no such port" in g, 30)
    p.wait(30)
    env.procs.reap()
    os.close(m)
    need(b"no such port" in out and p.returncode != 0, f"bob's con-attach NET-A: rc {p.returncode}, {out[-200:]!r}")
    # alice: granted use
    r = env.web.req("GET", "/api/ports", st["alice"])
    alice_ports = {p["n"]: p for p in r.json()}
    need(101 in alice_ports and alice_ports[101].get("kind") == "system", f"alice's /api/ports: {list(alice_ports)}")
    mk = legacy.mark()
    w = WS(env.web, 101, st["alice"])
    need(w.ok, f"alice's terminal on 101: {w.head!r}")
    seen = w.wait(NO_KEY_NOTICE, 30)
    w.bye()
    need(seen, f"alice, before a key is accepted: no [{NO_KEY_NOTICE}] notice: {w.text()[-200:]!r}")
    need(Device.count(legacy.since(mk), "conn") == 0, "the device was reached with no host key accepted")
    return "NET-A defined; bob (all ports) neither sees nor opens it; alice (use) opens it"


def check_first_legacy(env, legacy, modern, st):
    adm = st["admin"]
    r = env.web.req("POST", "/api/systems/101/connect", adm)
    need(r.status == 200, f"First connection: {r}")
    a = r.json()
    got = sorted((s["list"], s["name"]) for s in a.get("set") or [])
    want = sorted([("kex", "diffie-hellman-group1-sha1"), ("hostkeys", "ssh-rsa"), ("ciphers", "aes128-cbc")])
    need(got == want, f"connect set {got}, not {want}")
    need(all(s.get("legacy") for s in a["set"]), f"the choices are not marked legacy: {a['set']}")
    need(a.get("fingerprint") == legacy.fp, f"connect's fingerprint {a.get('fingerprint')}, the device's {legacy.fp}")
    need(a.get("key_type") == "ssh-rsa" and a.get("accepted") is False, f"connect: {a}")
    v = systems_of(env, adm)[101]
    alg = {k: x for k, x in (v.get("algorithms") or {}).items() if x}
    need(alg == {"kex": ["diffie-hellman-group1-sha1"], "ciphers": ["aes128-cbc"], "hostkeys": ["ssh-rsa"]},
         f"saved algorithms: {alg}")
    need(v.get("host_key_fingerprint") == "", f"a key pinned before accept: {v.get('host_key_fingerprint')}")
    with open(env.state("systems.json")) as f:
        saved = f.read()
    need('"host_key"' not in saved, f"systems.json holds a host key before accept: {saved[:300]}")
    wrong = "SHA256:" + "A" * 43
    r = env.web.req("POST", "/api/systems/101/hostkey/accept", adm, body={"fingerprint": wrong})
    need(r.status == 409 and "the system's host key is not the one shown" in r.text(),
         f"accept with a wrong fingerprint: {r}")
    r = env.web.req("POST", "/api/systems/101/hostkey/accept", adm, body={"fingerprint": legacy.fp})
    need(r.status == 200 and r.json().get("host_key_fingerprint") == legacy.fp, f"accept: {r}")
    mk = legacy.mark()
    r = env.web.req("POST", "/api/systems/101/test", adm)
    res = r.json() or {}
    need(r.status == 200 and res.get("ok") is True and res.get("how") == "password", f"test: {r}")
    lines = legacy.since(mk)
    pw = Device.count(lines, "auth", "password")
    need(pw == 1 and Device.count(lines, "login") == 1, f"the device saw {pw} password attempts, "
         f"{Device.count(lines, 'login')} logins: {lines}")
    return f"set {', '.join(n for _, n in want)}; key {legacy.fp[:20]}...; login test ok, 1 password attempt"


def check_first_modern(env, legacy, modern, st):
    adm = st["admin"]
    r = env.web.req("POST", "/api/systems", adm, body={"n": 102, "name": MODERN_NAME, "host": DEV_HOST,
                                                       "tcp_port": modern.port, "username": SYS_USER})
    need(r.status == 201, f"POST /api/systems NET-B: {r}")
    set_password(env, adm, 102, MODERN_PW)
    r = env.web.req("POST", "/api/systems/102/connect", adm)
    a = r.json() or {}
    need(r.status == 200 and a.get("set") == [], f"connect on the modern device: {r}")
    need(a.get("fingerprint") == modern.fp and a.get("key_type") == "ecdsa-sha2-nistp384", f"connect: {a}")
    v = systems_of(env, adm)[102]
    need(not any((v.get("algorithms") or {}).values()), f"algorithms set on a modern device: {v.get('algorithms')}")
    r = env.web.req("POST", "/api/systems/102/hostkey/accept", adm, body={"fingerprint": modern.fp})
    need(r.status == 200, f"accept: {r}")
    r = env.web.req("POST", "/api/systems/102/test", adm)
    need(r.status == 200 and (r.json() or {}).get("ok") is True, f"test: {r}")
    return "nothing set; ecdsa-sha2-nistp384 key accepted; login test ok"


def check_terminal(env, legacy, modern, st):
    mk = legacy.mark()
    a = WS(env.web, 101, st["alice"])
    need(a.ok and a.wait("legacy> ", 90), f"alice's terminal: no prompt ({a.status}, {a.text()[-200:]!r})")
    b = WS(env.web, 101, st["admin"])
    need(b.ok, f"admin's terminal: {b.status}")
    b.idle(1)
    a.type("shared-one\r")
    need(a.wait("you said: shared-one") and b.wait("you said: shared-one"),
         f"the line typed by alice reaches both: alice {a.text()[-120:]!r}, admin {b.text()[-120:]!r}")
    b.type("from-admin\r")
    need(a.wait("you said: from-admin"), "the line typed by admin does not reach alice")
    p, m = env.attach_pty(ALICE_UID, "NET-A")
    got = read_master(m, lambda g: b"leave]" in g, 30)
    note = f"[NET-A: {LEGACY_NAME}. Ctrl-] twice: leave]".encode()
    need(note in got, f"con-attach NET-A's notice: {got[-200:]!r}")
    os.write(m, b"via-attach\r")
    need(a.wait("you said: via-attach"), "what con-attach typed does not reach the web terminal")
    lines = legacy.since(mk)
    need(Device.count(lines, "conn") == 1 and Device.count(lines, "login") == 1,
         f"one shared session: the device saw {Device.count(lines, 'conn')} connections: {lines}")
    clients = client_pids(env)
    need(len(clients) == 1, f"the outbound clients running: {clients}")
    env.procs.stop(f"attach-{ALICE_UID}-NET-A")
    os.close(m)
    a.bye()
    b.bye()
    left = time.monotonic()
    time.sleep(45)
    need(not any(l.startswith("end ") for l in legacy.since(mk)) and client_pids(env),
         "the connection ended within 45 s of the last person leaving")
    while time.monotonic() - left < 90:
        if any(l.startswith("end ") for l in legacy.since(mk)) and not client_pids(env):
            break
        time.sleep(1)
    after = time.monotonic() - left
    need(any(l.startswith("end ") for l in legacy.since(mk)) and not client_pids(env),
         f"the connection still open 90 s after the last person left: {legacy.since(mk)[-3:]}, clients {client_pids(env)}")
    need(55 <= after <= 75, f"closed {after:.0f} s after the last person left, not about 60 s")
    return f"one session for 3 people (2 web, con-attach NET-A); closed {after:.0f} s after the last left"


def check_end_notice(env, legacy, modern, st):
    mk = legacy.mark()
    w = WS(env.web, 101, st["admin"])
    need(w.ok and fresh_session(w, legacy, mk), f"no new session: {w.text()[-200:]!r}")
    w.type("exit\r")
    seen = w.pump(lambda x: re.search(rb"\[connection closed: [^\]]*\]", x.got) is not None, 30)
    text = w.text()
    w.bye()
    need(seen, f"no end notice after exit: {text[-300:]!r}")
    end = [n for n in notices(text) if n.startswith("connection closed: ")]
    need(end == ["connection closed: the session ended"], f"the end notice: {end}")
    need("post-quantum" not in text and "WARNING" not in text, f"a warning reached the people: {text!r}")
    return f"[{end[0]}]"


def private_kb(pid):
    with open(f"/proc/{pid}/smaps_rollup") as f:
        return sum(int(l.split()[1]) for l in f if l.startswith("Private_"))


def check_telnet(env, legacy, modern, st):
    """A system by Telnet: the notice, the terminal in the browser and by con-attach, the break,
    what the device is told, no key and no password for it, and the ends."""
    dev = TelnetDevice()
    dev.start()
    try:
        return telnet_checks(env, st["admin"], dev, st)
    finally:  # its session must not count in the checks after this one
        dev.s.close()
        env.web.req("DELETE", "/api/systems/116", st["admin"])


def telnet_checks(env, adm, dev, st):
    r = env.web.req("POST", "/api/systems", adm, body={"n": 116, "name": "old-switch", "host": DEV_HOST,
                                                       "tcp_port": dev.port, "protocol": "telnet"})
    need(r.status == 201 and r.json().get("protocol") == "telnet" and r.json().get("username") == ""
         and r.json().get("needs_credentials") is False, f"define NET-P: {r}")
    for path, body in (("connect", None), ("test", None), ("hostkey/fetch", None)):
        r = env.web.req("POST", f"/api/systems/116/{path}", adm, body=body)
        need(r.status == 400 and "reached by Telnet" in r.text(), f"{path} on it: {r}")
    r = env.web.req("PUT", "/api/systems/116/secret", adm, body={"password": "never-kept-55"})
    need(r.status == 400 and "nothing is saved for it" in r.text(), f"a password for it: {r}")
    need(dev.all() == [], "the device was reached before anybody opened it")
    r = env.web.req("GET", "/api/ports", adm)
    need([p for p in r.json() if p["n"] == 116][0].get("protocol") == "telnet", f"/api/ports does not say Telnet: {r}")
    need(env.web.req("GET", "/port/116", st["alice"]).status == 404, "alice, not given it, sees its page")
    need('id="break"' in env.web.req("GET", "/port/116", adm).text(), "no break button on its page")
    a = WS(env.web, 116, adm)
    need(a.ok and a.wait("tel login: ", 60), f"no prompt: {a.status}, {a.text()[-300:]!r}")
    notice = "not encrypted"
    need(notice in a.text() and a.text().index(notice) < a.text().index("tel login: "), f"no notice first: {a.text()!r}")
    a.type("operator\r")
    need(a.wait("you typed: operator", 30), f"the line typed: {a.text()[-300:]!r}")
    a.brk()
    need(a.wait("BREAK SEEN", 30), f"the break: {a.text()[-300:]!r}")
    p, m = env.attach_pty(0, "NET-P") if OPENGEAR else (None, None)
    if m is not None:  # its administrator is root; the SLC's has no account in the chroot
        got = read_master(m, lambda g: b"BREAK SEEN" in g and g.count(b"not encrypted") > 0, 30)
        need(b"not encrypted" in got, f"con-attach's notice: {got[-300:]!r}")
        os.write(m, b"via-attach\r")
        need(a.wait("you typed: via-attach", 30), "what con-attach typed does not come")
        env.procs.stop("attach-0-NET-P")
        os.close(m)
    kids = [p for p in own_pids(env, "/usr/sbin/con-consoled") if p_args(p)[1:2] == ["telnet"]]
    kb = ""
    if OPENGEAR:
        need(len(kids) == 1 and p_uid(kids[0]) == CONSOLED_UID, f"the Telnet client's processes: {kids}")
        kb = f"; its program (with qemu's own) {private_kb(kids[0])} kB"
    a.type("bye\r")
    need(a.wait("connection closed: the session ended", 30), f"the end: {a.text()[-300:]!r}")
    a.bye()
    w = WS(env.web, 116, adm)
    need(w.ok and w.pump(lambda x: x.text().count("tel login: ") > 1, 60), f"opened again: {w.text()[-300:]!r}")
    w.type("loop\r")
    need(w.wait("connection closed: the system does not stop negotiating]", 60), f"endless negotiation not ended: {w.text()[-300:]!r}")
    end = [n for n in notices(w.text()) if n.startswith("connection closed: ")][-1]
    w.bye()
    raw = dev.all()
    need(raw[0].startswith(b"\xff\xfb\x18"), f"the first answer is not WILL terminal type: {raw[0][:40]!r}")
    need(b"\xff\xfc\x27" in raw[0] and b"\xff\xfb\x27" not in raw[0] and b"\xff\xfa\x27" not in raw[0],
         f"NEW-ENVIRON is not refused: {raw[0]!r}")
    need(b"\xff\xfe\x56" in raw[0] and b"xterm" in raw[0], f"the answers: {raw[0]!r}")
    for g in raw:
        need(not any(x in g.lower() for x in (b"admin", b"root", b"con-ng", b"127.0.0.1", b"never-kept")), f"a name reached the device: {g[:200]!r}")
    with open(env.state("systems.json")) as f:
        saved = json.load(f)["systems"][-1]
    need(saved.get("protocol") == "telnet" and saved.get("username") == "telnet(no-login)", f"saved: {saved}")
    log = audit_text(env, adm)
    for what in ("system NET-P defined", "by Telnet (not encrypted)", "system NET-P connected by Telnet: not encrypted"):
        need(what in log, f"the activity record lacks {what!r}: {log[-1500:]}")
    r = env.web.req("DELETE", "/api/systems/116", adm)
    need(r.status == 204, f"remove NET-P: {r}")
    return f"typed, break, [{end}]; NEW-ENVIRON refused; nothing saved{kb}"


def p_args(pid):
    with open(f"/proc/{pid}/cmdline", "rb") as f:
        a = f.read().decode(errors="replace").split("\0")
    while a and "con-consoled" not in a[0]:  # qemu's own first words
        a = a[1:]
    while len(a) > 1 and "con-consoled" in a[1]:
        a = a[1:]
    return a


def p_uid(pid):
    return os.stat(f"/proc/{pid}").st_uid


def check_key_login(env, legacy, modern, st):
    adm = st["admin"]
    k = make_key(env, adm, "e2e-p384", "ecdsa-p384")
    need(k["public"].startswith("ecdsa-sha2-nistp384 ") and k.get("private") is True, f"the P-384 key: {k}")
    modern.add_key(k["public"])
    v = put_def(env, adm, 102, key="e2e-p384")
    need(v.get("key") == "e2e-p384", f"NET-B names its key: {v}")
    v = set_password(env, adm, 102, "")
    need(v.get("password_set") is False and v.get("needs_credentials") is False, f"NET-B without a password: {v}")
    mk = modern.mark()
    r = env.web.req("POST", "/api/systems/102/test", adm)
    res = r.json() or {}
    need(res.get("ok") is True and res.get("how") == "key" and res.get("key") == "e2e-p384", f"test with the P-384 key: {r}")
    lines = modern.since(mk)
    need(any(l.split()[2:4] == ["publickey", "ok"] for l in lines if l.startswith("auth "))
         and Device.count(lines, "auth", "password") == 0, f"the modern device's log: {lines}")
    k2 = make_key(env, adm, "e2e-rsa2048", "rsa-2048")
    with open(env.state("systems-secrets.json"), "rb") as f:
        st["privs"] = private_numbers(f.read())
    need(k2["public"].startswith("ssh-rsa "), f"the RSA key: {k2}")
    legacy.add_key(k2["public"])
    put_def(env, adm, 101, key="e2e-rsa2048")
    set_password(env, adm, 101, "")
    mk = legacy.mark()
    r = env.web.req("POST", "/api/systems/101/test", adm)
    res = r.json() or {}
    need(res.get("ok") is True and res.get("how") == "key", f"test with the RSA key on the legacy device: {r}")
    lines = legacy.since(mk)
    need(any(l.split()[2:4] == ["publickey", "ok"] for l in lines if l.startswith("auth "))
         and Device.count(lines, "auth", "password") == 0, f"the legacy device's log: {lines}")
    bad = [a[:80] for a in answers if SECRET_MARK in a]
    need(not bad, f"an answer holds a private key: {bad[:1]}")
    # NET-A goes back to its password for the next checks.
    put_def(env, adm, 101, key="")
    set_password(env, adm, 101, LEGACY_PW)
    return "ECDSA P-384 on the modern device, RSA 2048 (ssh-rsa signatures) on the legacy one; no private key in any answer"


def oom_score(pid):
    with open(f"/proc/{pid}/oom_score_adj") as f:
        return int(f.read())


def check_cap(env, legacy, modern, st):
    """The Opengear's: OPEN_MAX systems open at once, one more is refused in words and opens
    once another has closed; the serial ports work meanwhile."""
    adm = st["admin"]
    more = range(103, 101 + OPEN_MAX + 1)
    for n in more:
        r = env.web.req("POST", "/api/systems", adm, body={"n": n, "name": f"cap-{n}", "host": DEV_HOST,
                                                           "tcp_port": modern.port, "username": SYS_USER})
        need(r.status == 201, f"define {n}: {r}")
        set_password(env, adm, n, MODERN_PW)
        r = env.web.req("POST", f"/api/systems/{n}/connect", adm)
        need(r.status == 200, f"connect {n}: {r}")
        r = env.web.req("POST", f"/api/systems/{n}/hostkey/accept", adm, body={"fingerprint": modern.fp})
        need(r.status == 200, f"accept {n}: {r}")
    # The web terminals have a cap of their own (4 on all ports together): each is closed
    # again, and its system stays open for 60 s.
    open_, last = [], 101 + OPEN_MAX
    try:
        for n in range(101, last):
            mk = legacy.mark()
            w = WS(env.web, n, adm)
            open_.append(w)
            # NET-A's scrollback has prompts of before: one who left at that would leave no client
            need(w.ok and (fresh_session(w, legacy, mk) if n == 101 else w.wait("> ", 90)),
                 f"system {n}: {w.status}, {w.text()[-200:]!r}")
            w.bye()
        need(len(client_pids(env)) == OPEN_MAX, f"{len(client_pids(env))} clients with {OPEN_MAX} systems open")
        scores = {oom_score(p) for p in client_pids(env)}
        need(oom_score(env.procs.live["consoled"].pid) == -900 and scores == {1000},
             f"oom_score_adj: the service {oom_score(env.procs.live['consoled'].pid)}, its clients {scores}")
        w = WS(env.web, last, adm)
        open_.append(w)
        need(w.ok and w.wait(CAP_WORDS, 30), f"one more: {w.status}, {w.text()[-300:]!r}, close {w.close}, "
             f"clients {len(client_pids(env))}, the log: {env.log_text()[-300:]!r}; the tile: "
             f"{[p for p in env.web.req('GET', '/api/ports', adm).json() if p['n'] == last]}")
        said = notices(w.text())[-1]
        need(len(client_pids(env)) == OPEN_MAX, f"{len(client_pids(env))} clients after the refusal")
        s1 = WS(env.web, 1, adm)
        s1.type("beside-the-systems\r")
        seen = s1.wait("beside-the-systems", 30)
        s1.bye()
        need(seen, "serial port 1 does not answer with the systems open")
        w2 = WS(env.web, 102, adm)
        open_.append(w2)
        w2.idle(1)
        w2.type("exit\r")
        need(w2.wait("[connection closed: ", 30), f"system 102 did not end: {w2.text()[-200:]!r}")
        w2.bye()
        time.sleep(6)
        w.bye()
        w = WS(env.web, last, adm)
        open_.append(w)
        need(w.ok and w.pump(lambda x: x.got.count(b"modern> ") > 0, 60), f"after one closed: {w.text()[-300:]!r}")
    finally:
        for w in open_:
            w.bye()
        for n in more:
            env.web.req("DELETE", f"/api/systems/{n}", adm)
    end = time.monotonic() + 100
    while client_pids(env) and time.monotonic() < end:
        time.sleep(1)
    need(not client_pids(env), f"clients left: {client_pids(env)}")
    return f"{OPEN_MAX} open; one more: [{said}]; it opened after another closed; port 1 answered"


def check_hostkey_changed(env, legacy, modern, st):
    adm = st["admin"]
    old = legacy.fp
    # NET-A may still be open from the check before (it closes 60 s after the last person
    # left). With the device gone its client ends, but on a busy machine not at once: who
    # attaches before that is told that connection's end, and a key typed makes the next.
    legacy.stop()
    legacy.start(new_key=True)
    need(legacy.fp != old, "the device's new host key is the old one")
    end = time.monotonic() + 120
    while client_pids(env) and time.monotonic() < end:
        time.sleep(0.2)
    need(not client_pids(env), "the client of the connection before still runs 120 s after its device went")
    mk = legacy.mark()
    w = WS(env.web, 101, adm)
    end = time.monotonic() + 180
    while not (seen := w.wait("the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection", 10)):
        if w.ended or time.monotonic() >= end:
            break
        w.type("\r")
    w.bye()
    need(seen, f"no changed-key notice: {w.text()[-300:]!r}")
    lines = legacy.since(mk)
    need(Device.count(lines, "conn") >= 1 and Device.count(lines, "auth") == 0,
         f"the device saw a login attempt with a changed key: {lines}")
    need("NET-A refused: the host key has changed" in audit_text(env, adm), "no audit line of the refusal")
    r = env.web.req("POST", "/api/systems/101/connect", adm)
    a = r.json() or {}
    need(r.status == 200 and a.get("fingerprint") == legacy.fp and a.get("accepted") is True and a.get("same") is False,
         f"Test connection offers the new key: {r}")
    r = env.web.req("POST", "/api/systems/101/hostkey/accept", adm, body={"fingerprint": legacy.fp})
    need(r.status == 200, f"accept the new key: {r}")
    r = env.web.req("POST", "/api/systems/101/test", adm)
    need((r.json() or {}).get("ok") is True, f"test after the new key: {r}")
    return "refused before any login attempt; the new key offered, accepted, login ok"


def check_wrong_password(env, legacy, modern, st):
    adm = st["admin"]
    set_password(env, adm, 101, WRONG_PW)
    mk = legacy.mark()
    w = WS(env.web, 101, adm)
    need(w.ok, f"terminal: {w.status}")
    refused = w.pump(lambda x: b"[connection closed: " in x.got, 180)
    need(refused, f"no refused notice: {w.text()[-300:]!r}")
    at = time.monotonic()
    # Held (I2): typing tries nothing, and says why; nor do three more attaches.
    for _ in range(5):
        w.type("\r")
        w.idle(1)
    need(w.wait(f"[{HELD_NOTICE}]", 15), f"no held notice after typing: {w.text()[-300:]!r}")
    for i in range(3):
        a = WS(env.web, 101, adm)
        need(a.ok, f"attach {i + 1} while held: {a.status}")
        seen = a.wait(f"[{HELD_NOTICE}]", 15)
        a.bye()
        need(seen, f"attach {i + 1} while held: no held notice: {a.text()[-300:]!r}")
    # 30 s from the refused login, whether or not the terminal stays open meanwhile.
    w.idle(max(0, 30 - (time.monotonic() - at)))
    left = 30 - (time.monotonic() - at)
    if left > 0:
        time.sleep(left)
    waited = time.monotonic() - at
    need(waited >= 30, f"the device's log read {waited:.1f} s after the refusal, not 30")
    text = w.text()
    w.bye()
    lines = legacy.since(mk)
    conns, pw = Device.count(lines, "conn"), Device.count(lines, "auth", "password")
    need(conns == 1 and pw == 1, f"5 keystrokes and 3 attaches over 30 s: the device saw {conns} connections and {pw} password attempts: {lines}")
    ends = [n for n in notices(text) if n.startswith("connection closed: ")]
    need(ends == [REFUSED_NOTICE], f"the refused notice: {notices(text)}")
    need("Permission denied" not in text, "the SSH client's own line reached the people on the system")
    aud = audit_text(env, adm)
    need("NET-A: the SSH client said:" in aud and "Permission denied" in aud,
         "the client's own line is not in the unit's activity record")
    held = systems_of(env, adm)[101].get("login_refused")
    tile = [p for p in env.web.req("GET", "/api/ports", adm).json() if p["n"] == 101]
    need(held and tile and tile[0].get("refused") == held, f"login refused not shown: systems {held!r}, the tile {tile}")
    # The device now takes the saved password (as after a fix on its side): an
    # administrator's Test connection logs in (one attempt) and lets the hold go.
    legacy.set_password(WRONG_PW)
    try:
        mk2 = legacy.mark()
        r = env.web.req("POST", "/api/systems/101/test", adm)
        need(r.status == 200 and r.json().get("ok") is True, f"Test connection: {r}")
        need(Device.count(legacy.since(mk2), "conn") == 1, f"Test connection: {legacy.since(mk2)}")
        need(not systems_of(env, adm)[101].get("login_refused"), "still held after a Test connection that worked")
        mk3 = legacy.mark()
        w = WS(env.web, 101, adm)
        opened = w.ok and fresh_session(w, legacy, mk3)
        w.bye()
        need(opened, f"NET-A after the Test connection: {w.text()[-300:]!r}")
    finally:
        legacy.set_password(LEGACY_PW)
    set_password(env, adm, 101, LEGACY_PW)
    return (f"one attempt in {waited:.0f} s after the refusal, 5 keystrokes and 3 attaches told [{HELD_NOTICE}]; "
            f"[{ends[0]}]; a Test connection that worked let it go, NET-A opened")


def check_log_aside(env, legacy, modern, st):
    """A removed system's log is set aside: the next system at its label (the first free one,
    again) shows none of it on any route (I1)."""
    adm = st["admin"]
    before = set(systems_of(env, adm))
    r = env.web.req("POST", "/api/systems", adm, body={"name": "e2e-gone", "host": DEV_HOST, "username": SYS_USER})
    need(r.status == 201, f"define e2e-gone: {r}")
    n = r.json()["n"]
    label = "NET-" + chr(ord("A") + n - 101)
    folder = env.path(f"{LOGS_IN}/port-{n}")
    os.makedirs(folder, exist_ok=True)
    os.chown(folder, CONSOLED_UID, CONSOLE_GID)
    day = os.path.join(folder, "2026-12-01.log")
    with open(day, "w") as f:
        f.write("10:00:00 gone-router# show running-config\n")
    os.chown(day, CONSOLED_UID, CONSOLE_GID)
    def asides():
        return {d for d in os.listdir(env.path(LOGS_IN)) if d.startswith(f"port-{n}.removed-")}
    old = asides()
    r = env.web.req("DELETE", f"/api/systems/{n}", adm)
    need(r.status == 204, f"remove {label}: {r}")
    # The C service moves it from its loop, soon after the answer; the Go one before it.
    end = time.monotonic() + (15 if OPENGEAR else 0)
    while not asides() - old and time.monotonic() < end:
        time.sleep(0.2)
    aside = sorted(asides() - old)
    need(len(aside) == 1, f"the log set aside: {os.listdir(env.path(LOGS_IN))}")
    with open(os.path.join(env.path(LOGS_IN), aside[0], "2026-12-01.log")) as f:
        need("gone-router#" in f.read(), "the aside folder lacks the old day")
    r = env.web.req("POST", "/api/systems", adm, body={"name": "e2e-next", "host": DEV_HOST, "username": SYS_USER})
    need(r.status == 201 and r.json()["n"] == n, f"the next system: {r}")
    r = env.web.req("GET", f"/api/ports/{n}/logs", adm)
    need(r.status == 200 and r.json().get("days") == [], f"the next system's days: {r}")
    for path in (f"/api/ports/{n}/logs/2026-12-01", f"/api/ports/{n}/logs/2026-12-01?q=gone"):
        r = env.web.req("GET", path, adm)
        need(r.status != 200 and b"gone-router" not in r.body, f"GET {path}: {r}")
    need(f"system {label} removed: its log is kept aside as {aside[0]}" in audit_text(env, adm),
         "the activity record does not say the log was set aside")
    r = env.web.req("DELETE", f"/api/systems/{n}", adm)
    need(r.status == 204 and set(systems_of(env, adm)) == before, f"the next system removed again: {r}")
    with open(env.state("audit.log.keep")) as f:
        kept = f.read()
    for what in (f"system {label} defined", f"system {label} removed", "credentials changed: password set", "host key accepted"):
        need(what in kept, f"the record's second file lacks {what!r}: {kept[-1500:]}")
    need(" opened by " not in kept and "kept aside" not in kept, "a session's line is in the record's second file")
    return f"{label} removed: its log kept aside as {aside[0]}; the next {label}'s log is empty, the old day served by no route"


def check_backup(env, legacy, modern, st):
    adm = st["admin"]
    before = {k["name"]: k for k in env.web.req("GET", "/api/system-keys", adm).json()["keys"]}
    with open(env.state("systems-secrets.json"), "rb") as f:
        secrets = f.read()
    r = env.web.req("GET", "/api/settings/backup", adm)
    need(r.status == 200, f"the backup: {r.status}")
    archive = r.body
    raw = gzip.decompress(archive)
    names = tarfile.open(fileobj=io.BytesIO(archive)).getnames()
    need("systems.json" in names and "system-keys.json" in names, f"the archive's files: {names}")
    need("systems-secrets.json" not in names, f"the archive holds the secrets file: {names}")
    for pw in (LEGACY_PW, MODERN_PW, WRONG_PW):
        need(pw.encode() not in raw, "the archive holds a saved password")
    # The web UI's own TLS key is in a backup by design (the guide says to keep it safe), and
    # the AAA client key if there is one: every other file is looked at for a private key.
    tf = tarfile.open(fileobj=io.BytesIO(archive))
    for m in tf.getmembers():
        if m.name in ("tls-key.pem", "aaa-client.pem"):
            continue
        need(SECRET_MARK not in tf.extractfile(m).read(), f"{m.name} in the archive holds a private key's marker")
    # The private numbers of each key the unit keeps (an RSA key's d, p and q, an ECDSA key's
    # d: a private key's DER also holds its public numbers, which the backup has by design),
    # looked for raw, in hex and in base64 at each of the three alignments.
    privs = private_numbers(secrets)
    need(len(privs) >= 4, f"the secrets file gave {len(privs)} private numbers to look for (2 keys: 4 wanted)")
    for i, num in enumerate(privs):
        for form in number_forms(num):
            need(form not in raw, f"the archive holds private number {i} of the keys ({form[:12]!r}...)")
    say(f"   the archive: {names}, {len(raw)} bytes inflated, {len(privs)} private numbers looked for")
    # A clean state: the backup restored there.
    env.stop_service()
    os.makedirs(env.path(STATE2_IN), mode=0o700)
    os.chown(env.path(STATE2_IN), CONSOLED_UID, CONSOLE_GID)
    env.start_service(STATE2_IN)
    tok = env.web.login_changing(ADMIN, ADMIN_FIRST, "a passing admin pw 3")
    # Not asked for: no system comes back, and the answer says so. Then asked for.
    for query, notes in (("", ("This backup is from another unit", "Not restored: 2 defined systems")),
                         ("?systems_settings=1&systems_rights=1", ("This backup is from another unit",))):
        r = env.web.req("POST", "/api/settings/restore" + query, tok, data=archive, ctype="application/gzip")
        need(r.status == 200 and (r.json() or {}).get("restart") is True, f"the restore{query}: {r}")
        said = r.json().get("notes")
        need(len(said) == len(notes) and all(a.startswith(b) for a, b in zip(said, notes)), f"the restore{query} says {said}")
        rc = env.wait_service_end(60)
        need(rc is not None, "the service did not stop to start again after the restore")
        env.start_service(STATE2_IN)
        r, tok = env.web.login(ADMIN, ADMIN_PW)
        need(r.to() and tok, f"the restored administrator logs in: {r}")
        if not query:
            need(systems_of(env, tok) == {}, f"systems restored that nobody asked for: {systems_of(env, tok)}")
    st["admin"] = tok
    sy = systems_of(env, tok)
    need(set(sy) == {101, 102}, f"the restored systems: {sorted(sy)}")
    for n in (101, 102):
        need(sy[n]["password_set"] is False and sy[n]["needs_credentials"] is True,
             f"system {n} after the restore: password_set {sy[n]['password_set']}, needs_credentials {sy[n]['needs_credentials']}")
    after = {k["name"]: k for k in env.web.req("GET", "/api/system-keys", tok).json()["keys"]}
    need(set(after) == set(before), f"the keys after the restore: {sorted(after)}")
    for name, k in after.items():
        need(k["public"] == before[name]["public"] and k.get("private") is False,
             f"the key {name} after the restore: {k}")
    if os.path.exists(env.state("systems-secrets.json")):
        with open(env.state("systems-secrets.json"), "rb") as f:
            s2 = f.read()
        need(LEGACY_PW.encode() not in s2 and SECRET_MARK not in s2, "the restored unit holds a secret")
    return (f"archive holds {', '.join(n for n in names if 'system' in n)}; no password or private key; "
            "restored: 2 systems needing credentials, 2 keys (public halves only)")


def der(b, i):
    """One DER element at i: (tag, content, next index)."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, b[i:i + n], i + n


def der_list(b):
    out, i = [], 0
    while i < len(b):
        tag, c, i = der(b, i)
        out.append((tag, c))
    return out


def private_numbers(secrets):
    """The private numbers of the PKCS#8 keys in the secrets file (as stored: PEM in JSON)."""
    nums = []
    for m in re.finditer(r"-----BEGIN PRIVATE[ ]KEY-----(.*?)-----END PRIVATE KEY-----",
                         secrets.decode().replace("\\n", "\n"), re.S):
        d = base64.b64decode("".join(m.group(1).split()))
        _, body, _ = der(d, 0)
        items = der_list(body)              # version, algorithm, privateKey
        algo = der_list(items[1][1])[0][1]  # the algorithm's OID
        inner = der_list(der(items[2][1], 0)[1])
        if algo == bytes.fromhex("2a864886f70d010101"):    # rsaEncryption: d, p, q
            nums += [inner[3][1], inner[4][1], inner[5][1]]
        else:                                               # ecPublicKey: d
            nums.append(inner[1][1])
    return [n.lstrip(b"\0") for n in nums]


def number_forms(num):
    forms = [num, num.hex().encode(), num.hex().upper().encode()]
    for k in range(3):
        b64 = base64.b64encode(num[k:])
        forms.append(b64[4:min(len(b64) - 4, 44)])  # whole characters only, away from the edges
    return [f for f in forms if len(f) >= 16]


def msock_ports(env, setting_note, level="use"):
    lines = env.msock({"op": "ports", "user": "e2e-ms", "level": level, "systems": True})
    need(lines, f"no answer to ports ({setting_note})")
    a = json.loads(lines[0])
    need(a.get("ok") is True, f"ports ({setting_note}): {lines[0]}")
    return a.get("ports") or []


def check_mothership(env, legacy, modern, st):
    adm = st["admin"]
    # Events about the systems in this run of the service: a password saved, a connection, a login test.
    set_password(env, adm, 101, LEGACY_PW)
    mk = legacy.mark()
    w = WS(env.web, 101, adm)
    need(w.ok and fresh_session(w, legacy, mk), f"NET-A after the restore: {w.text()[-200:]!r}")
    w.type("for-the-events\r")
    w.wait("you said: for-the-events")
    w.bye()
    r = env.web.req("POST", "/api/systems/101/test", adm)
    # the setting, by the image's con-mothership (root's command)
    wrap = os.path.join(env.w, "consoled-wrap")
    with open(wrap, "w") as f:
        f.write(f"#!/bin/sh\nshift 2\nexec chroot {env.t} /usr/sbin/con-consoled -state {env.state_in} \"$@\"\n")
    os.chmod(wrap, 0o755)

    def policy_run(value):
        r = subprocess.run(["sh", env.path("/usr/sbin/con-mothership"), "policy", "systems", value],
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "CON_NG_STATE_DIR": env.state(),
                                "CON_NG_CONSOLED": wrap}, capture_output=True, timeout=60)
        return r.returncode, (r.stdout + r.stderr).decode(errors="replace")

    def policy(value):
        rc, out = policy_run(value)
        need(rc == 0 and f"systems {value}" in out, f"con-mothership policy systems {value}: rc {rc}, {out!r}")
        st_ = os.stat(env.state("mothership-systems.json"))
        need(st_.st_uid == CONSOLED_UID, "mothership-systems.json is not the service's")

    # Whether the unit offers its systems to a mothership at all (I3): the socket says, as
    # con-uplink asks it.
    lines = env.msock({"op": "offers"})
    need(lines and json.loads(lines[0]).get("ok") is True, f"offers: {lines[:1]}")
    offered = json.loads(lines[0]).get("systems") is True
    if not offered:
        # The setting cannot be set, by the command or the page's route; nothing is written.
        # (A restore that gave a number to another system has left the file, with no access in it.)
        def setting():
            try:
                with open(env.state("mothership-systems.json")) as f:
                    return f.read()
            except FileNotFoundError:
                return None
        was = setting()
        need(was is None or json.loads(was).get("systems") in ("", "none"), f"a mothership has access although not offered: {was!r}")
        rc, out = policy_run("use")
        need(rc != 0 and NOT_OFFERED in out, f"con-mothership policy systems use, not offered: rc {rc}, {out!r}")
        need(setting() == was, f"the setting's file was written although not offered: {setting()!r}")
        r = env.web.req("PUT", "/api/mothership/systems", adm, body={"systems": "use"})
        need(r.status == 409 and NOT_OFFERED in r.text(), f"PUT /api/mothership/systems, not offered: {r}")
        r = env.web.req("GET", "/api/me", adm)
        need("mship-systems" not in (r.json().get("offers") or []), f"the page is offered the setting: {r}")
        # The file as an older build (or a restore) may have left it: still nothing offered.
        with open(env.state("mothership-systems.json"), "w") as f:
            f.write('{\n  "systems": "use"\n}\n')
        os.chown(env.state("mothership-systems.json"), CONSOLED_UID, CONSOLE_GID)
        os.chmod(env.state("mothership-systems.json"), 0o600)
    else:
        policy("use")
    ports = msock_ports(env, "systems use")
    need([p["n"] for p in ports if p.get("kind") == "serial"] == list(range(1, 17)),
         f"the serial ports for mothership: {[p['n'] for p in ports]}")
    wired = any(p["n"] >= 101 for p in ports)
    banned = ["NET-A", "NET-B", LEGACY_NAME, MODERN_NAME, DEV_HOST, SYS_USER, "e2e-p384", "e2e-rsa2048",
              "the SSH client said", "Permission denied"]

    def no_system_events(note):
        lines = env.msock({"op": "events", "systems": True}, seconds=4)
        need(len(lines) >= 3 and json.loads(lines[0]).get("ok") is True, f"the events stream ({note}): {lines[:3]}")
        evs = [json.loads(l) for l in lines[2:]]
        leaks = [e for e in evs if any(b in json.dumps(e) for b in banned) or 101 <= (e.get("port") or 0) <= 116]
        need(not leaks, f"events naming a system reach mothership ({note}): {leaks[:3]}")
        return len(evs)

    def attach_refused(note):
        for sysflag in (True, False):
            lines = env.msock({"op": "attach", "user": "e2e-ms", "level": "use", "port": 101, "systems": sysflag}, seconds=3)
            need(lines and json.loads(lines[0]).get("ok") is False, f"attach 101 ({note}, systems {sysflag}): {lines[:2]}")
        return json.loads(lines[0]).get("error")

    need(wired == offered or not wired, f"the socket says offers {offered} but lists systems {[p['n'] for p in ports]}")
    if not wired:
        n = no_system_events("systems use, not wired")
        why = attach_refused("systems use, not wired")
        st["wired"] = False
        skip("mothership-positive", "the image's con-consoled offers mothership no system and says so (offers: systems "
             f"{str(offered).lower()}): the msock.Server in cmd/con-consoled/main.go is not given Systems and SystemsPolicy "
             "(held for the owner's decision); this check runs by itself once a ports request with "
             "systems lists NET-A under the setting use")
        said = f"offers: systems false; the setting refused by con-mothership and the route ({NOT_OFFERED}); " if not offered else ""
        return f"{said}setting file use: 16 serial ports, no system; attach 101 refused ({why}); {n} events, none about a system"
    st["wired"] = True
    # Wired: the safe state is the setting none; then the positive check under use.
    policy("none")
    time.sleep(3)
    ports = msock_ports(env, "systems none")
    need(not any(p["n"] >= 101 for p in ports), f"setting none: systems listed: {[p['n'] for p in ports]}")
    attach_refused("systems none")
    no_system_events("systems none")
    say("ok mothership-safe-state-none (setting none: no system listed, attached or named in an event)")
    policy("use")
    time.sleep(3)
    ports = msock_ports(env, "systems use")
    sysp = [p for p in ports if p["n"] >= 101]
    if not (any(p["n"] == 101 and p.get("kind") == "system" for p in sysp) and all(not p.get("host") for p in sysp)):
        fail("mothership-positive", f"setting use: the systems listed: {sysp}")
    else:
        mlines = env.msock({"op": "attach", "user": "e2e-ms", "level": "use", "port": 101, "systems": True}, seconds=20)
        joined = "\n".join(mlines)
        policy("manage")  # all that can go to a mothership
        time.sleep(3)
        everything = joined + "\n".join(env.msock({"op": "events", "systems": True}, seconds=4)) \
            + json.dumps(msock_ports(env, "systems manage", level="manage"))
        policy("use")
        if LEGACY_PW in everything or MODERN_PW in everything:
            fail("mothership-positive", "a saved password went to the mothership socket")
        elif mlines and json.loads(mlines[0]).get("ok") is True and "legacy>" in joined:
            ok("mothership-positive", "setting use: NET-A listed without its host, opened, its prompt came; no saved password in anything sent, also at manage")
        else:
            fail("mothership-positive", f"attach 101 under use: {mlines[:3]}")
    return "wired: none offers nothing; use checked above"


def check_reset(env, legacy, modern, st):
    if OPENGEAR:  # the mothership check saves it on the SLC
        set_password(env, st["admin"], 101, LEGACY_PW)
    for f in ("systems.json", "system-keys.json", "systems-secrets.json") + (() if OPENGEAR else ("mothership-systems.json",)):
        need(os.path.exists(env.state(f)), f"before the reset there is no {f}")
    env.stop_service()
    stub = os.path.join(env.w, "reset-bin")
    os.makedirs(stub, exist_ok=True)
    calls = os.path.join(env.w, "reset-calls")
    for c in ("reboot", "logger", "ssh-keygen", "S70console"):
        with open(os.path.join(stub, c), "w") as f:
            f.write(f"#!/bin/sh\necho \"{c} $*\" >> {calls}\n")
        os.chmod(os.path.join(stub, c), 0o755)
    mnt = os.path.join(env.w, "reset-mnt")
    root = os.path.join(env.w, "reset-root")
    for d in (mnt, root):
        os.makedirs(d, exist_ok=True)
        os.chown(d, CONSOLED_UID, CONSOLE_GID)
    with open(os.path.join(env.w, "reset-mounts"), "w") as f:
        f.write(f"/dev/sda2 {mnt} ext4 rw 0 0\n")
    open(calls, "w").close()
    os.chmod(calls, 0o666)
    # The image's con-reset, by this VM's sh (never the image's BusyBox: its reboot is the
    # real one), as the service's account, with stand-ins for reboot, logger, ssh-keygen and
    # S70console: nothing of the VM is touched.
    r = subprocess.run(["setpriv", f"--reuid={CONSOLED_UID}", f"--regid={CONSOLE_GID}", "--clear-groups",
                        "sh", env.path("/usr/sbin/con-reset"), "-y"],
                       env={"PATH": stub + ":/usr/bin:/bin", "CON_NG_STATE_DIR": env.state(),
                            "CON_NG_RUN": env.path("/run/con-ng"), "CON_NG_S70": os.path.join(stub, "S70console"),
                            "CON_NG_NET_GOOD": os.path.join(root, "network.good.json"),
                            "CON_NG_ROOT_HASH": os.path.join(root, "root.hash"),
                            "CON_NG_LOGS_DIR": env.path(LOGS_IN), "CON_NG_SSH_KEYDIR": os.path.join(root, "ssh"),
                            "CON_NG_SEED_DIR": os.path.join(root, "seedrng"),
                            # the Opengear's: it is that account already; no drive, no flash here
                            "CON_NG_AS_CONSOLED": "1", "CON_NG_SETTINGS_DIR": root,
                            "CON_NG_CONSOLE": os.path.join(root, "console"), "CON_NG_CMDLINE": "/dev/null",
                            **{v: os.path.join(root, "none") for v in ("CON_NG_CON_USB", "CON_NG_CON_FLASH", "CON_NG_SECOND")},
                            "CON_NG_STATE_MNT": mnt, "CON_NG_MOUNTS": os.path.join(env.w, "reset-mounts")},
                       capture_output=True, timeout=120)
    out = (r.stdout + r.stderr).decode(errors="replace")
    need(r.returncode == 0, f"con-reset -y: rc {r.returncode}: {out}")
    left = [f for f in ("systems.json", "system-keys.json", "systems-secrets.json", "mothership-systems.json", "users.json")
            if os.path.exists(env.state(f))]
    need(not left, f"the reset left {left}")
    need(not os.path.exists(env.path(RUN_IN + "/systems")), "the reset left the service's run-time systems folder")
    with open(calls) as f:
        need("reboot" in f.read(), "the reset did not ask for a restart (the stand-in)")
    return "systems.json, system-keys.json, systems-secrets.json, mothership-systems.json removed"


def check_damaged(env, legacy, modern, st):
    p = env.state("systems.json")
    with open(p, "w") as f:
        f.write("{this is not a systems file\n")
    os.chown(p, CONSOLED_UID, CONSOLE_GID)
    os.chmod(p, 0o600)
    env.start_service()
    need("ALERT: the defined systems could not be loaded" in env.log_text(),
         f"no ALERT line in the service's log: {env.log_text()[-600:]}")
    tok = env.web.login_changing(ADMIN, ADMIN_FIRST, "after the reset 4")
    r = env.web.req("GET", "/api/systems", tok)
    need(r.status == 503, f"/api/systems with a damaged file: {r}")
    w = WS(env.web, 1, tok)
    if OPENGEAR:  # its device prompts when typed to
        w.type("\r")
    need(w.ok and w.wait("sim-01> ", 30), f"serial port 1: {w.status}, {w.text()[-200:]!r}")
    w.type("hello-serial\r")
    seen = w.wait("hello-serial", 30)
    w.bye()
    need(seen, f"serial port 1 does not echo: {w.text()[-200:]!r}")
    alert = [l for l in env.log_text().splitlines() if "ALERT" in l][0]
    need("invalid character" in alert, f"the log's ALERT does not give the reason: {alert}")
    if OPENGEAR:
        return f"started; port 1 works; the log: {alert.split('ALERT: ', 1)[-1][:110]}"
    # What a mothership could be sent: the fixed text, never the reason or the file.
    for flag in (True, False):
        lines = env.msock({"op": "events", "systems": flag}, seconds=4)
        alerts = [l for l in lines if "could not be loaded" in l]
        need(alerts and all(NOT_LOADED_EVENT in l for l in alerts), f"the alert for mothership (systems {flag}): {alerts or lines[:4]}")
        need(not any(x in l for l in lines for x in ("invalid character", "defined system", "systems.json", "/var/lib")),
             f"the reason reached the events stream (systems {flag}): {[l for l in lines if 'invalid' in l or 'json' in l][:2]}")
    return f"started; port 1 works; the log: {alert.split('ALERT: ', 1)[-1][:110]}; mothership's event: [{NOT_LOADED_EVENT}]"


def keygen_pids(env):
    return own_pids(env, "/usr/libexec/con-ng/ssh-keygen")


def check_key_cancel(env, legacy, modern, st):
    adm = st["admin"]
    run = env.path(RUN_IN + "/systems")
    before = {k["name"] for k in env.web.req("GET", "/api/system-keys", adm).json()["keys"]}
    with open(env.state("systems-secrets.json"), "rb") as f:
        secrets_before = f.read()
    r = env.web.req("POST", "/api/system-keys", adm, body={"name": "e2e-cancelled", "type": "rsa-4096"})
    need(r.status == 202, f"start an RSA 4096 job: {r}")
    end = time.monotonic() + 20
    while not keygen_pids(env):
        need(time.monotonic() < end, "no ssh-keygen running 20 s after the job started")
        time.sleep(0.2)
    pids = keygen_pids(env)
    time.sleep(1)
    r = env.web.req("DELETE", "/api/system-keys/job", adm)
    need(r.status == 204, f"cancel: {r}")
    end = time.monotonic() + 15
    while True:
        a = env.web.req("GET", "/api/system-keys", adm).json()
        job = a.get("job") or {}
        if job.get("done"):
            break
        need(time.monotonic() < end, f"the job did not end 15 s after the cancel: {job}")
        time.sleep(0.5)
    need(job.get("name") == "e2e-cancelled" and job.get("error") == "cancelled", f"the job after the cancel: {job}")
    need("e2e-cancelled" not in {k["name"] for k in a["keys"]}, "the cancelled key is listed")
    need({k["name"] for k in a["keys"]} == before, f"the keys changed: {[k['name'] for k in a['keys']]}")
    end = time.monotonic() + 5
    while any(os.path.exists(f"/proc/{p}") for p in pids) and time.monotonic() < end:
        time.sleep(0.2)
    need(not keygen_pids(env) and not any(os.path.exists(f"/proc/{p}") for p in pids), f"ssh-keygen still there: {keygen_pids(env)}")
    left = [f for f in os.listdir(run) if f.startswith("keygen")]
    need(not left, f"files left in the run-time folder: {left}")
    with open(env.state("systems-secrets.json"), "rb") as f:
        need(f.read() == secrets_before, "the secrets file changed")
    r = env.web.req("DELETE", "/api/system-keys/job", adm)
    need(r.status == 404, f"cancel with no job: {r}")
    k = make_key(env, adm, "e2e-after-cancel", "ecdsa-p384")
    need(k["public"].startswith("ecdsa-sha2-nistp384 "), f"the key after the cancel: {k}")
    r = env.web.req("DELETE", "/api/system-keys/e2e-after-cancel", adm)
    need(r.status == 204, f"remove the key after the cancel: {r}")
    return "RSA 4096 job cancelled: job cancelled, no key, no file, ssh-keygen gone; a new job made a P-384 key"


def check_start_failure(env, legacy, modern, st):
    adm = st["admin"]
    run = env.path(RUN_IN + "/systems")
    mode = os.stat(run).st_mode & 0o7777
    mk = legacy.mark()
    # The service's run-time folder, unwritable for the service (as root, from outside): the
    # client's files cannot be written, so the open fails after its first step.
    os.chmod(run, 0o500)
    try:
        w = WS(env.web, 101, adm)
        need(w.ok, f"terminal: {w.status}")
        seen = w.wait(f"[{START_FAILED_NOTICE}]", 30)
        w.bye()
        need(seen, f"no start-failure notice: {w.text()[-300:]!r}")
        p = env.procs.live.get("consoled")
        need(p is not None and p.poll() is None, f"the service ended: {env.log_text()[-800:]}")
        need("panic" not in env.log_text(), f"a panic in the service's log: {env.log_text()[-800:]}")
        need(Device.count(legacy.since(mk), "conn") == 0, "the device was reached although the start failed")
        s1 = WS(env.web, 1, adm)
        need(s1.ok, f"serial port 1: {s1.status}")
        s1.type("still-here\r")
        ok1 = s1.wait("still-here", 30)
        s1.bye()
        need(ok1, f"serial port 1 does not answer: {s1.text()[-200:]!r}")
    finally:
        os.chmod(run, mode)
    time.sleep(6)  # the hub tries again only after 5 s
    mk = legacy.mark()
    w = WS(env.web, 101, adm)
    got = w.ok and fresh_session(w, legacy, mk)
    w.bye()
    need(got, f"NET-A after the cause was removed: {w.text()[-300:]!r}")
    detail = [l for l in env.log_text().splitlines() if "NET-A" in l and "permission denied" in l.lower()]
    return f"[{START_FAILED_NOTICE}]; service up, port 1 answers, then NET-A opens; the log: {(detail or ['(no detail line)'])[0].split('con-consoled: ', 1)[-1][:120]}"


# ---- the mothership socket's client (run as the service's account) -------------------------

def msock_main(sock, seconds, request):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    s.sendall(request.encode() + b"\n")
    s.settimeout(0.5)
    end = time.monotonic() + float(seconds)
    buf = b""
    while time.monotonic() < end:
        try:
            d = s.recv(65536)
        except (socket.timeout, TimeoutError):
            continue
        if not d:
            break
        buf += d
    s.close()
    sys.stdout.write(buf.decode(errors="replace"))
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["run"] and (len(sys.argv) == 3 or OPENGEAR):
        sys.exit(run(sys.argv[2]))
    if len(sys.argv) == 5 and sys.argv[1] == "msock":
        sys.exit(msock_main(*sys.argv[2:]))
    sys.exit(__doc__)
