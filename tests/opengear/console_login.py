# SPDX-License-Identifier: GPL-2.0-only
"""test_console_login.sh's half: the states of the unit's accounts, and the logins at a terminal.

console_login.py W CONSOLED   (W/t the unit's tree, CONSOLED this tree's con-consoled)
"""
import json, os, pty, re, select, shutil, signal, socket, subprocess, sys, threading, time

W, CONSOLED = sys.argv[1:3]
T = W + "/t"
ACC = T + "/etc/accounts"
failures = 0


def check(what, ok, more=""):
    global failures
    print(("ok: " if ok else "FAIL: ") + what + ("" if ok else f": {more!r}"), flush=True)
    failures += not ok


# ---- what the console service is told (pam_con_console) ----

told = []


def service():
    """The service's socket in the unit's tree: each note taken and answered."""
    path = T + "/var/lib/con-ng/console/pam.sock"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.lexists(path):
        os.unlink(path)
    l = socket.socket(socket.AF_UNIX)
    l.bind(path)
    l.listen(8)

    def serve():
        while True:
            try:
                c, _ = l.accept()
            except OSError:
                return
            c.settimeout(5)
            d = b""
            while d.count(b"\0") < 3:
                more = c.recv(2048)
                if not more:
                    break
                d += more
            f = d.split(b"\0")
            told.append(" ".join(x.decode(errors="replace") for x in f[1:3]))
            c.sendall(b"OK\n")
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    return l, path


def took(what, *want):
    end = time.monotonic() + 10
    while len(told) < len(want) and time.monotonic() < end:
        time.sleep(0.05)
    time.sleep(0.3)
    check(what, told == list(want), told)
    told.clear()


# ---- what goes to the system log ----

logged = []


def syslog():
    """The unit's /dev/log: what login and its PAM modules say there."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    if os.path.lexists(T + "/dev/log"):
        os.unlink(T + "/dev/log")  # (the image's is a link to where syslogd has it)
    s.bind(T + "/dev/log")

    def serve():
        while True:
            logged.append(s.recv(4096).decode(errors="replace").strip("\0\n"))

    threading.Thread(target=serve, daemon=True).start()


# ---- the terminal ----

class Login:
    """login NAME on /dev/TTY of the unit, as getty starts it."""

    def __init__(self, name, tty="ttyAM0"):
        self.node = f"{T}/dev/{tty}"
        self.m, s = pty.openpty()
        open(self.node, "a").close()
        subprocess.run(["mount", "--bind", os.ttyname(s), self.node], check=True)
        self.seen = b""
        self.pid = os.fork()
        if self.pid == 0:
            try:
                os.setsid()
                os.close(self.m)
                os.close(s)
                os.chroot(T)
                os.chdir("/")
                fd = os.open("/dev/" + tty, os.O_RDWR)  # the controlling terminal
                for n in (0, 1, 2):
                    os.dup2(fd, n)
                os.execve("/bin/login", ["login", name], {"PATH": "/bin:/sbin:/usr/bin:/usr/sbin", "TERM": "vt100"})
            finally:
                os._exit(99)
        self.s = s  # kept open: a terminal nobody has open yet reads as ended

    def until(self, pattern, seconds=60):
        """What came up to pattern (or all there was in that time), and the match."""
        end = time.monotonic() + seconds
        while True:
            m = re.search(pattern, self.seen)
            if m:
                got, self.seen = self.seen[:m.end()], self.seen[m.end():]
                return got, m
            left = end - time.monotonic()
            if left <= 0:
                return self.seen, None
            if select.select([self.m], [], [], left)[0]:
                self.seen += os.read(self.m, 4096)

    def send(self, text):
        os.write(self.m, text.encode() + b"\n")

    def wait(self, seconds=30):
        """login's own end, after the shell's."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                return
            if select.select([self.m], [], [], 0.05)[0]:
                try:
                    self.seen += os.read(self.m, 4096)
                except OSError:
                    time.sleep(0.05)
        check("login ends after its shell", False, self.seen)

    def close(self):
        try:
            os.killpg(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(self.pid, 0)
        os.close(self.m)
        os.close(self.s)
        subprocess.run(["umount", self.node], check=True)


def login(name, password, tty="ttyAM0"):
    """("shell", UID), ("refused", SECONDS), ("text", WHAT) of one try."""
    c = Login(name, tty)
    try:
        got, m = c.until(rb"assword: |Login incorrect")
        if m is None:
            return "text", got
        if m.group() == b"Login incorrect":
            return "refused", 0
        time.sleep(0.3)
        began = time.monotonic()
        c.send(password)
        # a shell answers this; a login that waits for the next name does not
        got, m = c.until(rb"Login incorrect|device ports only|[#$] ")
        if m is None:
            return "text", got
        if m.group() == b"Login incorrect":
            return "refused", time.monotonic() - began
        if m.group() == b"device ports only":
            c.wait()
            return "ports only", None
        c.send("echo uid=$(id -u) tty=$(tty).")
        got, m = c.until(rb"uid=(\d+) tty=(\S+)\.")
        r = ("shell", int(m.group(1))) if m and m.group(2).decode() == "/dev/" + tty else ("text", got)
        # Ctrl-C at the shell's prompt ends nothing but the line: login waits on
        os.write(c.m, b"\x03")
        time.sleep(0.3)
        c.send("exit")
        c.wait()
        return r
    finally:
        c.close()


def refused(what, name, password, tty="ttyAM0"):
    r = login(name, password, tty)
    check(what, r[0] == "refused", r)
    return r


def let_in(what, name, password, uid):
    r = login(name, password)
    check(what, r == ("shell", uid), r)


# ---- the accounts ----

state = W + "/state"
RUN = W + "/accounts"


def consoled(*args, stdin="", ok=True):
    """con-consoled as con-users, S70console and console-sync call it."""
    p = subprocess.run([CONSOLED, "-state", state, "-accounts-out", RUN, "-accounts-base",
                        T + "/usr/share/con-ng/accounts-base", "-root-hash", W + "/root.hash", *args],
                       input=stdin, capture_output=True, text=True)
    if (p.returncode == 0) != ok:
        print(f"FAIL: con-consoled {args}: {p.returncode} {p.stderr}")
        sys.exit(1)
    return p.stderr


def users(must_change):
    """must_change of these users set in the file, as the service and the web UI set it."""
    with open(state + "/users.json") as f:
        d = json.load(f)
    for u in d["users"]:
        if u["name"] in must_change:
            u["must_change"] = must_change[u["name"]]
    with open(state + "/users.json", "w") as f:
        json.dump(d, f)


def field(name):
    with open(ACC + "/shadow") as f:
        return next(l.split(":")[1] for l in f if l.startswith(name + ":"))


def fresh():
    """A unit without settings: its start before the service made its first user."""
    shutil.rmtree(state, ignore_errors=True)
    os.mkdir(state, 0o700)
    if os.path.exists(W + "/root.hash"):
        os.unlink(W + "/root.hash")


OWN = "root's own word"

listener, sock = service()
syslog()

print("== the image's own accounts: early at start, or the service's never written", flush=True)
refused("root/default", "root", "default")
took("the service is told of the refused login", "console-refused root")
refused("root with an empty password", "root", "")
told.clear()

fresh()
consoled("accounts")
subprocess.run(["mount", "--bind", RUN, ACC], check=True)
print("== no users yet: a new unit, or one after a factory reset, before the service made root/default", flush=True)
check("root has a random password", field("root").startswith("$6$"), field("root"))
refused("root/default", "root", "default")

print("== the factory password, still to be changed (the service made it)", flush=True)
consoled("passwd", "root", stdin="default\n")
users({"root": True})
consoled("accounts")
check("root's field is *", field("root") == "*", field("root"))
refused("root/default", "root", "default")

print("== the factory password given to root again by hand (nothing to be changed)", flush=True)
said = consoled("passwd", "root", stdin="default\n")
check("con-users says so", "root's password is the factory one" in said, said)
refused("root/default", "root", "default")

print("== root's own password, an administrator, an ordinary user", flush=True)
consoled("passwd", "root", stdin=OWN + "\n")
consoled("passwd", "alice", stdin="alice's word\n")
consoled("role", "alice", "admin")
consoled("passwd", "bob", stdin="bob's word\n")
told.clear()
let_in("root with its own password", "root", OWN, 0)
took("... told of the login and the logout", "console-accepted root", "console-logout root")
r = refused("root with a wrong one", "root", OWN + "x")
check("refused after 4 s or more", r[0] == "refused" and r[1] >= 4, r)
refused("root/default", "root", "default")
refused("root with an empty one", "root", "")
refused("root on a terminal that is not the serial console", "root", OWN, "ttyS1")
let_in("the administrator", "alice", "alice's word", 2000)
refused("the administrator, a wrong password", "alice", "bob's word")
told.clear()
r = login("bob", "bob's word")
check("the ordinary user: no shell", r[0] == "ports only", r)
took("... told as login takes it (the service records it as refused)", "console-accepted bob", "console-logout bob")
refused("nobody's name", "mallory", "default")
took("... told as typed (the service records \"?\")", "console-refused mallory")
logged.clear()
refused("a password typed as the name", "Typed-By-Mistake9", "x")
took("... told as typed", "console-refused Typed-By-Mistake9")
check("... is not in the system log", logged and not any("Mistake" in l for l in logged), logged)
check("... but the refused login is", any("authentication failure" in l and "tty=ttyAM0" in l for l in logged), logged)
c = Login("root")
c.until(rb"assword: ")
time.sleep(0.3)
c.send("wrong")
c.until(rb"login: ")
time.sleep(0.3)
logged.clear()
c.send("Typed-By-Mistake9")
c.until(rb"assword: ")
time.sleep(0.3)
c.send("x")
c.until(rb"Login incorrect")
c.close()
time.sleep(0.3)
check("... nor when it is typed at login's own prompt", any("call failed" in l for l in logged) and not any("Mistake" in l for l in logged), logged)
logged.clear()
refused("a user's name, a wrong password", "alice", "x")
check("... is in the system log with the name", any("authentication failure" in l and "user=alice" in l for l in logged), logged)

print("== passwords an administrator set, to be changed", flush=True)
users({"root": True, "alice": True})
consoled("accounts")
refused("root", "root", OWN)
refused("the administrator", "alice", "alice's word")

print("== three tries, then login ends", flush=True)
told.clear()
c = Login("root")
for n in range(3):
    c.until(rb"assword: ")
    time.sleep(0.3)
    c.send("wrong")
    c.until(rb"Login incorrect")
    if n < 2:
        c.until(rb"login: ")
        time.sleep(0.3)
        c.send("root")
got, m = c.until(rb"login: ", 10)
check("no fourth try", m is None, got)
c.close()
took("... each of the three told", "console-refused root", "console-refused root", "console-refused root")

print("== the service is not there", flush=True)
users({"root": False, "alice": False})
consoled("accounts")
listener.close()
os.unlink(sock)
began = time.monotonic()
let_in("root gets in all the same", "root", OWN, 0)
check("... without waiting", time.monotonic() - began < 15, time.monotonic() - began)
refused("... a wrong password refused as ever", "root", OWN + "x")
told.clear()

print("== users.json damaged", flush=True)
users({"root": False, "alice": False})
consoled("accounts")
with open(state + "/users.json", "w") as f:
    f.write('{"users": [')
consoled("accounts", ok=False)
refused("root/default", "root", "default")
refused("root with its own password (it is not known now)", "root", OWN)

print("== after a factory reset", flush=True)
fresh()
consoled("accounts")
refused("root/default", "root", "default")
refused("root with its password from before", "root", OWN)

print(f"test_console_login: {failures} failure(s)" if failures else "test_console_login: all passed")
sys.exit(1 if failures else 0)
