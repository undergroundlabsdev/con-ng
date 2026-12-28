# SPDX-License-Identifier: GPL-2.0-only
"""The units' own SSH (port 22) under a flood of connections that never log in: the OpenSSH server
of the images, with our patches, built for this machine (tests/patched-sshd.sh; SSHD is its
folder), with the limits of the unit's sshd_config, and
flooding addresses that take every place they are given (127.0.1.N, one connection after
another). For the make (con-ng: the SLC; opengear-im42xx):
  - one person may open as many connections at once as the make allows;
  - an administrator at an address of their own logs in while any number of addresses flood: at
    the first try while there is one place they cannot take (or one of them has more than its
    share), else within a minute or two, and from then on at the first try;
  - while they flood, who has a place has 20 s to log in; one at an address somebody has logged in
    from, all of LoginGraceTime (its password may wait for silent login servers);
  - the unit's own look (con-answers, for boot-confirm) finds the server working also while every place is
    taken, and not one that hangs;
  - however many addresses flood, they hold no more places than the unit has memory for.
In a network namespace of its own: nothing listens outside it. On the build VM (make test,
make opengear-smoke; up to a few minutes each). From the repository root:
  python3 -I tests/ssh_flood.py MAKE SSHD [SSHD_CONFIG]"""
import os, re, shutil, socket, subprocess, sys, tempfile, threading, time
BR = "br-external"
MAKES = {
    # What a connection that waits takes was measured in the emulated units: 740 kB (SLC,
    # 128 MB), 400 kB (Opengear, 48 MB). person: connections at once from one address.
    "con-ng": dict(conf=BR + "/package/openssh-lean/sshd_config", places=30, person=4, floods=(2, 6, 8, 29), more=(40, 70), renewing=40),
    "opengear-im42xx": dict(conf=BR + "/board/opengear-im42xx/rootfs-overlay/etc/ssh/sshd_config", places=5, person=1, floods=(2, 4), more=(5, 8, 40), renewing=12),
}
WAIT = 300
if len(sys.argv) not in (3, 4) or sys.argv[1] not in MAKES:
    sys.exit(__doc__)
if "CON_NG_FLOOD_NS" not in os.environ:
    os.environ["CON_NG_FLOOD_NS"] = os.readlink("/proc/self/ns/net")
    os.execvp("unshare", ["unshare", "-U", "-n", "--map-current-user", "--keep-caps", "sh", "-c", 'ip link set lo up && exec "$@"', "sh", sys.executable, "-I", *sys.argv])
if os.environ["CON_NG_FLOOD_NS"] == os.readlink("/proc/self/ns/net"):
    sys.exit("ssh_flood: not in a network namespace of its own")
make = MAKES[sys.argv[1]]
SSHD = os.path.abspath(sys.argv[2]) + "/sshd"
conf = sys.argv[3] if len(sys.argv) > 3 else make["conf"]
lines = [l for l in open(conf).read().splitlines() if re.match(r"(MaxStartups|PerSource\w+|LoginGraceTime|MaxAuthTries) ", l)]
failures = 0
def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + f"{sys.argv[1]}: {what}", flush=True); failures += not ok
T = tempfile.mkdtemp(prefix="ssh-flood.")
PORT = 2222
server = None
def connect(address):
    """A connection from that address, and whether the server gave it a place."""
    c = socket.socket(); c.settimeout(5)
    try:
        c.bind((address, 0)); c.connect(("127.0.0.1", PORT))
        return c, c.recv(100).startswith(b"SSH-")
    except OSError: return c, False
def flood(n, stop, held, keep=1e9):
    """One connection of the address 127.0.1.n after another, each kept until the server ends it,
    or for keep seconds."""
    while not stop.is_set():
        me = object(); c, ok = connect(f"127.0.1.{n}")
        if ok:
            held[me] = n; c.settimeout(0.2); end = time.monotonic() + keep
            while not stop.is_set() and time.monotonic() < end:
                try:
                    if not c.recv(100): break
                except TimeoutError: pass
                except OSError: break
        held.pop(me, None); c.close(); stop.wait(0.1)
def login():
    r = subprocess.run(["ssh", "-F", "/dev/null", "-b", "127.0.2.1", "-p", str(PORT), "-i", f"{T}/key", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR",
                        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "127.0.0.1", "echo in-$((40+2))"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    return "in-42" in r.stdout
def start():
    global server
    if server is not None: server.terminate(); server.wait()
    server = subprocess.Popen([SSHD, "-D", "-e", "-f", f"{T}/conf"], stderr=open(f"{T}/log", "a"))
    for _ in range(100):
        c, ok = connect("127.0.3.1"); c.close()
        if ok: time.sleep(0.3); return
        time.sleep(0.05)
    sys.exit("ssh_flood: sshd did not start: " + open(f"{T}/log").read())
try:
    for k in ("host", "key"): subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{T}/{k}"], check=True)
    shutil.copy(f"{T}/key.pub", f"{T}/authorized")
    open(f"{T}/conf", "w").write("\n".join(lines) + f"\nPort {PORT}\nListenAddress 127.0.0.1\nHostKey {T}/host\nPidFile none\nAuthorizedKeysFile {T}/authorized\n"
                                 "StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-o", f"{T}/con-answers", BR + "/package/con-ng-pam/src/power/con-answers.c"], check=True)
    def works(port=PORT): # (no console service here: its word is "no" always)
        return "ssh=yes" in subprocess.run([f"{T}/con-answers", str(port), f"{T}/none"], capture_output=True, text=True).stdout
    hung = socket.socket(); hung.bind(("127.0.0.1", 0)); hung.listen()
    start(); some = [connect("127.0.2.1") for _ in range(make["person"])]
    check(all(ok for _, ok in some), f"{sum(ok for _, ok in some)} of {len(some)} connections opened at once from one address have a place")
    for c, _ in some: c.close()
    for addresses in make["floods"] + make["more"]:
        start(); stop, held = threading.Event(), {}
        th = [threading.Thread(target=flood, args=(1 + a, stop, held)) for a in range(addresses) for _ in range(make["person"] + 2)]
        for t in th: t.start()
        time.sleep(3); most = len(held); began = time.monotonic(); tries = 1
        while not login() and time.monotonic() - began < WAIT: tries += 1; time.sleep(1)
        took = time.monotonic() - began; again = [login() for _ in range(5)]; most = max(most, len(held))
        looks = [works() for _ in range(20)]
        check(all(looks), f"{addresses} flooding addresses: the unit's own look finds the server working, {sum(looks)} times of {len(looks)}")
        what = f"{addresses} flooding addresses: the administrator is in at try {tries}, after {took:.0f} s"
        check(tries == 1 if addresses in make["floods"] else took < WAIT, what)
        check(all(again), f"... and then at the first try: {again}")
        if addresses == make["more"][-1]:
            for _ in range(WAIT): # an address nobody has logged in from
                c, ok = connect("127.0.4.1"); since = time.monotonic()
                if ok: break
                c.close(); time.sleep(1)
            c.settimeout(18)
            try: ended = not c.recv(100)
            except TimeoutError: ended = False
            except OSError: ended = True
            check(ok and not ended, f"... who has a place keeps it for 18 s at least ({time.monotonic() - since:.0f} s)"); c.close()
        check(0 < most <= make["places"], f"... they hold {most} places, of {make['places']} there is memory for")
        stop.set(); [t.join() for t in th]
        # nobody's helper stays behind (sshd-auth waits for its client, whatever became of sshd-session)
        for _ in range(50):
            left = subprocess.run(["pgrep", "-c", "--ns", str(os.getpid()), "--nslist", "net", "-f", "^sshd-(auth|session):"], capture_output=True, text=True).stdout.strip()
            if left == "0": break
            time.sleep(0.1)
        check(left == "0", f"... and nothing of theirs stays ({left} processes)")
    check(not works(hung.getsockname()[1]), "a server that takes the connection and says nothing does not work"); hung.close()
    # An administrator whose password takes longer than the 20 s, while more addresses than there are
    # places come anew before their own 20 s are over: this one is the oldest there is.
    start(); stop, held = threading.Event(), {}
    if not login(): check(False, "a login without a flood")
    th = [threading.Thread(target=flood, args=(1 + a, stop, held, 12)) for a in range(make["renewing"])]
    for t in th: t.start(); time.sleep(12 / len(th))
    for _ in range(WAIT):
        c, ok = connect("127.0.2.1"); since = time.monotonic()
        if ok: break
        c.close(); time.sleep(0.5)
    c.settimeout(35)
    try: ended = not c.recv(100)
    except TimeoutError: ended = False
    except OSError: ended = True
    check(ok and not ended, f"{len(th)} addresses that come anew every 12 s: the administrator keeps the place for 35 s ({time.monotonic() - since:.0f} s)")
    c.close(); stop.set(); [t.join() for t in th]
finally:
    if server is not None: server.terminate(); server.wait()
    shutil.rmtree(T)
print("ssh_flood:", "all passed" if not failures else f"{failures} failure(s)")
sys.exit(failures > 0)
