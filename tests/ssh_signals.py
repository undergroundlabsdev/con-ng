# SPDX-License-Identifier: GPL-2.0-only
"""A break, SysRq and hang-up over SSH, end to end: a real OpenSSH client, our own patched sshd
with the image's configuration of the device ports' SSH, the image's shell for the ports' users,
con-attach and con-consoled, all built for this machine. As root, in a network and a mount
namespace of its own (test_ssh_signals.sh starts it so): nothing listens outside it and nothing of
the machine's is changed. The Go service has its simulated devices, the C one pseudo-terminals
with ssh_signals_shim.c telling what a device would see.
  python3 -I tests/ssh_signals.py go|c SSHD_DIR CON_CONSOLED CON_ATTACH [SHIM]"""
import json, os, pty, re, select, shutil, signal, subprocess, sys, tempfile, time

MAKE, SSHD_DIR, CONSOLED, ATTACH = sys.argv[1:5]
SHIM = sys.argv[5] if len(sys.argv) > 5 else ""
if any(os.environ.get("SIGNALS_NOT_" + k, os.readlink("/proc/self/ns/" + k)) == os.readlink("/proc/self/ns/" + k) for k in ("net", "mnt")):
    sys.exit("ssh_signals: not in namespaces of its own: start it with test_ssh_signals.sh")
OVERLAY = "br-external/board/con-ng/rootfs-overlay" if MAKE == "go" else "br-external/board/opengear-im42xx/rootfs-overlay"
CONF = OVERLAY + "/etc/ssh/sshd_config_ports"
if not os.path.exists(CONF): CONF = "br-external/board/con-ng/rootfs-overlay/etc/ssh/sshd_config_ports"
SHELL = OVERLAY + "/usr/lib/con-ng/ports-shell"
failures = 0
def check(ok, what, *more):
    global failures
    print(("ok   " if ok else "FAIL ") + f"{MAKE}: {what}" + ("" if ok else f": {more}"), flush=True); failures += not ok
def run(*a): subprocess.run(a, check=True)
kids = []
def start(argv, log, **kw):
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=open(log, "a"), stderr=subprocess.STDOUT, **kw); kids.append(p); return p
def until(cond, wait=10):
    end = time.monotonic() + wait
    while not cond() and time.monotonic() < end: time.sleep(0.02)
    return cond()

run("ip", "link", "set", "lo", "up")
run("mount", "-t", "tmpfs", "none", "/run")
T = "/run/t"; os.mkdir(T)
for d in ("up", "work", "var/empty", "varwork"): os.makedirs(f"{T}/{d}")
os.chmod(f"{T}/var/empty", 0o755)
shutil.copy(ATTACH, f"{T}/up/con-attach"); os.chmod(f"{T}/up/con-attach", 0o755)
shutil.copy(SHELL, f"{T}/up/ports-shell"); os.chmod(f"{T}/up/ports-shell", 0o755)
run("mount", "-t", "overlay", "overlay", "-o", f"lowerdir=/usr/bin,upperdir={T}/up,workdir={T}/work", "/usr/bin")
if not os.path.isdir("/var/empty"): run("mount", "-t", "overlay", "overlay", "-o", f"lowerdir=/var,upperdir={T}/var,workdir={T}/varwork", "/var")
people = {"alice": 2001, "wanda": 2002}
for f, more in (("passwd", [f"{n}:x:{u}:1999::/:/usr/bin/ports-shell" for n, u in people.items()]), ("shadow", [f"{n}:*:20000::::::" for n in people]), ("group", ["console:x:1999:"])):
    open(f"{T}/{f}", "w").write(open(f"/etc/{f}").read().rstrip("\n") + "\n" + "\n".join(more) + "\n")
    os.chmod(f"{T}/{f}", 0o644 if f != "shadow" else 0o600); run("mount", "--bind", f"{T}/{f}", f"/etc/{f}")
shells = open("/etc/shells").read() if os.path.exists("/etc/shells") else ""
open(f"{T}/shells", "w").write(shells + "/usr/bin/ports-shell\n"); run("mount", "--bind", f"{T}/shells", "/etc/shells")
RUN = "/run/con-ng/console"; os.makedirs(RUN); os.makedirs("/run/con-ng/accounts/keys"); os.makedirs("/run/sshd", exist_ok=True)
STATE = f"{T}/state"; os.mkdir(STATE, 0o700)
users = [{"name": "alice", "hash": "x", "role": "user", "uid": 2001, "ports": [1, 2, 3]}, {"name": "wanda", "hash": "x", "role": "user", "uid": 2002, "ports": [], "watch": [2]}]
users.insert(0, {"name": "root", "hash": "x", "role": "admin", "uid": 0, "ports": None} if MAKE == "c" else {"name": "admin", "hash": "x", "role": "admin", "uid": 2000, "ports": None})
json.dump({"users": users, "next_uid": 2003}, open(f"{STATE}/users.json", "w")); os.chmod(f"{STATE}/users.json", 0o600)
for k in ("host", "key"): run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{T}/{k}")
for n in people: shutil.copy(f"{T}/key.pub", f"/run/con-ng/accounts/keys/{n}"); os.chmod(f"/run/con-ng/accounts/keys/{n}", 0o644)

# ---- the service, and what its devices see: a string for port n of "B" (a break), "D" (DTR down) and the bytes typed
SOCK = RUN + "/attach.sock"; masters = {}; SEEN = f"{T}/seen"
if MAKE == "go":
    service = start([CONSOLED, "-state", STATE, "-sim", "-listen", "127.0.0.1:8443", "-attach-socket", SOCK, "-mothership-socket", f"{T}/m.sock"], f"{T}/service.log")
else:
    for n in range(3):
        m, s = pty.openpty(); masters[n + 1] = (m, os.ttyname(s)); os.symlink(os.ttyname(s), f"{T}/ttyM{n}"); os.set_blocking(m, False)
    service = start([CONSOLED, "-state", STATE, "-ports", f"{T}/ttyM%d", "-attach-socket", SOCK], f"{T}/service.log", env=dict(os.environ, LD_PRELOAD=SHIM, SIGNALS_LOG=SEEN))
if not until(lambda: os.path.exists(SOCK)): sys.exit("ssh_signals: no service: " + open(f"{T}/service.log").read())
os.chown(SOCK, 0, 1999); os.chmod(RUN, 0o755); os.chmod("/run/con-ng", 0o755)

SSH = ["ssh", "-F", "/dev/null", "-i", f"{T}/key", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
conf = [l for l in open(CONF).read().splitlines() if not re.match(r"(UsePAM|ForceCommand|Include|Banner|HostKey) ", l)]
open(f"{T}/conf", "w").write("\n".join(conf) + f"\nListenAddress 127.0.0.1\nHostKey {T}/host\nPidFile none\nStrictModes no\n")
def server(n):
    # as ssh-gate starts it, but for the connection on its standard input
    start([f"{SSHD_DIR}/sshd", "-D", "-e", "-p", str(3000 + n), "-f", f"{T}/conf", "-o", f"ForceCommand /usr/bin/con-attach -no-leave {n}"], f"{T}/sshd.log")
for n in (1, 2, 3): server(n)

class Session:
    """A person's OpenSSH client, on a terminal."""
    def __init__(self, n, who="alice", first=b"", args=()):
        self.pid, self.fd = pty.fork()
        if self.pid == 0: os.execvp("ssh", [*SSH, "-tt", "-p", str(3000 + n), *args, f"{who}@127.0.0.1"])
        self.out = b""; self.status = None
        if first: time.sleep(0.05); self.type(first)
    def type(self, b): os.write(self.fd, b)
    def read(self, wait=0.0):
        end = time.monotonic() + wait
        while True:
            r, _, _ = select.select([self.fd], [], [], max(0, end - time.monotonic()))
            if not r: return self.out
            try: b = os.read(self.fd, 65536)
            except OSError: b = b""
            if not b: return self.out
            self.out += b
    def until(self, what, wait=15):
        end = time.monotonic() + wait
        while what not in self.out and time.monotonic() < end: self.read(0.05)
        return what in self.out
    def close(self):
        self.type(b"\r~."); self.read(1); 
        try: os.close(self.fd)
        except OSError: pass
        for _ in range(100):
            p, _ = os.waitpid(self.pid, os.WNOHANG)
            if p: return True
            time.sleep(0.05)
        os.kill(self.pid, signal.SIGKILL); os.waitpid(self.pid, 0); return False
watch = {}
def seen(n):
    if MAKE == "go":
        t = watch[n].read(0.05).decode(errors="replace"); prompt = f"sim-0{n}> "
        t = t.split("[port ", 1)[-1].split("]", 1)[-1]
        t = re.sub(r"\r\n\[(DTR dropped|SysRq . sent) by \w+\]\r\n", "", t) # the service's notices
        return re.sub(r"\s", "", t.replace(f"\r\n[break received]\r\n{prompt}", "B").replace(f"\r\n[hung up]\r\n{prompt}", "D").replace(prompt, "").replace("% Unknown command", ""))
    m, tty = masters[n]; t = ""
    try: os.read(m, 65536)
    except OSError: pass
    for l in open(SEEN).read().splitlines() if os.path.exists(SEEN) else ():
        w = l.split()
        if w[0] == tty: t += w[1] if w[1] in "BD" else bytes.fromhex(w[2]).decode("latin1") if w[1] == "w" else ""
    return re.sub(r"\s", "", t)
def grown(n, was, want, wait=10):
    """What the device has seen since was; it ends the wait when it is want."""
    until(lambda: seen(n)[len(was):] == want, wait); return seen(n)[len(was):]
def ssh(n, *words, who="alice"):
    r = subprocess.run([*SSH, "-p", str(3000 + n), f"{who}@127.0.0.1", *words], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60); return r.returncode, r.stdout, r.stderr
def record(): return "".join(open(f"{d}/{f}").read() for d, _, fs in os.walk(STATE) for f in fs if f == "audit.log")
def attached():
    return subprocess.run(["pgrep", "-x", "con-attach", "--ns", str(os.getpid()), "--nslist", "net"], capture_output=True, text=True).stdout.split()
BANNER = b"To leave, close the connection"
try:
    if not until(lambda: ssh(1, "nothing")[0] == 2, 15): sys.exit(f"ssh_signals: no SSH to port 1: {ssh(1, 'nothing')} " + open(f"{T}/sshd.log").read()[-2000:])
    if MAKE == "go":
        for n in (1, 2, 3): watch[n] = Session(n); watch[n].until(BANNER)
        time.sleep(0.5)
    a = Session(3)
    check(a.until(BANNER), "a person is on port 3", a.out, open(f"{T}/sshd.log").read()[-1500:])
    time.sleep(0.3); was = seen(3)
    a.type(b"\r"); time.sleep(0.2); a.type(b"~B")
    got = grown(3, was, "B"); check(got == "B", "~B is one break at the device", got, a.out)
    time.sleep(0.5); was = seen(3); a.type(b"\r~B"); time.sleep(0.05); a.type(b"h")
    got = grown(3, was, "Bh"); check(got == "Bh", "a letter typed after ~B comes after the break (SysRq)", got)
    wrong = []
    for _ in range(20):
        time.sleep(0.4); was = seen(3); a.type(b"\r~Bs"); wrong.append(grown(3, was, "Bs", 3))
    check(set(wrong) == {"Bs"}, "... also in one go with it, 20 times (where the Enter before them ends up is not looked at)", wrong)
    # thousands of them
    time.sleep(0.5); was = seen(3); began = time.monotonic(); a.type(b"\r")
    for _ in range(40): a.type(b"~B" * 100); a.read(0.02)
    time.sleep(2); got = seen(3)[len(was):]; took = time.monotonic() - began
    check(re.fullmatch("B+", got) and 2 <= len(got) <= (took / 0.3 + 2 if MAKE == "c" else 1000), # (a simulated device's break takes no time)
          f"4000 ~B: {len(got)} breaks in {took:.1f} s, one after another", got)
    was = seen(1); r = ssh(1, "break"); check(r == (0, "", "sent to port 1: break\n") and grown(1, was, "B") == "B", "... port 1 takes a break meanwhile, by command", r)
    time.sleep(1.5); was = seen(3); a.type(b"on"); check(grown(3, was, "on") == "on", "... and the session goes on")
    # commands beside the open session
    for words, want, said in ((["break"], "B", "break"), (["sysrq", "h"], "Bh", "SysRq h"), (["sysrq c"], "Bc", "SysRq c"), (["dtr"], "D", "DTR dropped")):
        time.sleep(0.5); was = seen(3); r = ssh(3, *words); got = grown(3, was, want)
        check(r == (0, "", f"sent to port 3: {said}\n") and got == want, f"'{' '.join(words)}': {want!r}, what and where on standard error, exit 0", r, got)
    a.read(0.5); check(all(l in a.out for l in (b"[SysRq h sent by alice]", b"[SysRq c sent by alice]", b"[DTR dropped by alice]")), "who sent a SysRq or hung up is told at the port", a.out[-600:])
    log = record(); check(all(log.count(f" alice 127.0.0.1 {l} port {n} by SSH\n") == 1 for l, n in (("break sent to", 1), ("break sent to", 3), ("SysRq h sent to", 3), ("SysRq c sent to", 3), ("DTR dropped on", 3))) and log.count("break") == 2, "the commands are in the activity record, the ~B are not", log[-1500:])
    # given up: the client killed while the service does not answer
    was = seen(3); before = len(attached()); os.kill(service.pid, signal.SIGSTOP)
    try:
        p = subprocess.Popen([*SSH, "-p", "3003", "alice@127.0.0.1", "sysrq b"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        there = until(lambda: len(attached()) == before + 1)
        time.sleep(0.3); p.kill(); p.wait()
        check(there and until(lambda: len(attached()) == before, 5), "a command whose client is killed ends at the unit", before, attached())
    finally: os.kill(service.pid, signal.SIGCONT)
    time.sleep(1.5); check(seen(3) == was and "SysRq b" not in record(), "... and is not sent when the service is back", seen(3)[len(was):])
    was = seen(3)
    for words in (["reboot"], ["break", "now"], ["sysrq"], ["sysrq", "z"], ["sysrq", "H"], ["break;", "dtr"]):
        r = ssh(3, *words); check(r[0] == 2 and r[1] == "" and "this port takes these commands" in r[2], f"'{' '.join(words)}': the help, exit 2", r)
    r = subprocess.run(["scp", "-O", *SSH[1:], "-P", "3003", f"{T}/conf", "alice@127.0.0.1:/x"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    check(r.returncode != 0, "scp -O ends with an error", r)
    r = subprocess.run(["sftp", *SSH[1:], "-P", "3003", "alice@127.0.0.1"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    check(r.returncode != 0, "sftp ends with an error", r)
    time.sleep(0.3); check(seen(3) == was, "nothing of these reached the device", seen(3)[len(was):])
    # who only watches
    w = Session(2, "wanda"); w.until(BANNER); w.until(b"watching only"); was = seen(2); w.type(b"\r~B")
    check(w.until(b"[no break sent: you may only watch this port]"), "a watcher's ~B is refused, and said", w.out)
    r = ssh(2, "break", who="wanda"); check(r == (1, "", "con-attach: port 2: you may only watch this port\n"), "... and the command: exit 1", r)
    r = ssh(1, "dtr", who="wanda"); check(r == (1, "", "con-attach: port 1: not allowed on this port\n"), "a port that is not hers", r)
    check(seen(2) == was, "... nothing reached the device"); check(w.close(), "the watcher leaves")
    # ~B before con-attach is there
    ok = True
    for _ in range(8):
        e = Session(1, first=b"\r~B~B~B"); time.sleep(0.2); e.type(b"\r~B"); ok &= e.until(BANNER); was = seen(1); e.type(b"k"); ok &= until(lambda: "k" in seen(1)[len(was):], 5); e.close()
    check(ok, "~B at once at login does no harm, 8 times")
    # what one costs
    pids = attached()
    print("     con-attach:", next((l.strip() for l in open(f"/proc/{pids[-1]}/smaps_rollup") if l.startswith("Private_Dirty")), "?") if pids else "?")
    check(a.close(), "the first session ends as always")
    check(service.poll() is None, "the service still runs", open(f"{T}/service.log").read()[-2000:])
    check("rror" not in open(f"{T}/service.log").read() or MAKE == "go", "nothing in its log", open(f"{T}/service.log").read()[-2000:])
finally:
    for s in watch.values(): s.close()
    for p in reversed(kids): p.terminate()
    for p in kids: p.wait()
print("ssh_signals:", "all passed" if not failures else f"{failures} failure(s)")
sys.exit(failures > 0)
