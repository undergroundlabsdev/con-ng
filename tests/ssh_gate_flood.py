# SPDX-License-Identifier: GPL-2.0-only
"""The device ports' SSH under a flood of connections that never log in: the make's own ssh-gate,
run for each connection as inetd does (BusyBox's shell and programs), and a real OpenSSH server
(the machine's own, 9.8 or later). For the make (con-ng: the SLC; opengear-im42xx):
  - somebody who opens as many terminals at once as there are sessions, and types a passphrase
    in each, gets them all; one more is refused;
  - while one address floods, and then one /64 of IPv6 and three addresses, a person at an
    address of their own logs in, and has the last session there is; the sessions stay;
  - the connections that wait hold no more SSH servers than the unit has memory for.
In a network namespace of its own: nothing listens outside it. On the build VM, from the
repository root:  python3 -I tests/ssh_gate_flood.py MAKE [GATE]"""
import os, re, shutil, socket, subprocess, sys, tempfile, threading, time
MAKES = {  # sessions at once; SSH servers for those who have not logged in, for one address and in all
    "con-ng": dict(board="con-ng", sessions=32, one=8, places=16),
    "opengear-im42xx": dict(board="opengear-im42xx", sessions=8, one=2, places=6),
}
if len(sys.argv) not in (2, 3) or sys.argv[1] not in MAKES:
    sys.exit(__doc__)
if "CON_NG_FLOOD_NS" not in os.environ:
    os.environ["CON_NG_FLOOD_NS"] = os.readlink("/proc/self/ns/net")
    os.execvp("unshare", ["unshare", "-U", "-n", "--map-current-user", "--keep-caps", "sh", "-c",
                          'ip link set lo up && ip addr add fd00:0:0:2::1/64 dev lo nodad && for i in 1 2 3 4 5 6 7 8 9; do ip addr add fd00:0:0:1::$i/64 dev lo nodad || exit; done; exec "$@"',
                          "sh", sys.executable, "-I", *sys.argv])
if os.environ["CON_NG_FLOOD_NS"] == os.readlink("/proc/self/ns/net"):
    sys.exit("ssh_gate_flood: not in a network namespace of its own")
make = MAKES[sys.argv[1]]
overlay = f"br-external/board/{make['board']}/rootfs-overlay"
gate = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else overlay + "/usr/lib/con-ng/ssh-gate")
limits = [l for l in open(overlay + "/etc/ssh/sshd_config_ports").read().splitlines() if re.match(r"(LoginGraceTime|MaxAuthTries|MaxSessions) ", l)]
PORTS = range(3001, 3005)
failures = 0
def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + f"{sys.argv[1]}: {what}", flush=True); failures += not ok
mine = open("/proc/self/cmdline", "rb").read()
T = tempfile.mkdtemp(prefix="ssh-gate-flood.")
def script(name, text):
    open(f"{T}/{name}", "w").write("#!/bin/sh\n" + text + "\n"); os.chmod(f"{T}/{name}", 0o755)
def title(pid, logged_in=()):
    """Shows the gate a process as the unit's OpenSSH (10.6) titles it: this machine's may go on
    saying "[priv]" after the login."""
    try:
        t = open(f"/proc/{pid}/cmdline", "rb").read()
        if t == mine: t = b"" # not yet the gate: this test's own, which the unit's /proc never shows the gate
        if pid in logged_in: t = t.replace(b"[priv]", b"[postauth]")
        os.makedirs(f"{T}/proc/{pid}", exist_ok=True)
        if t: open(f"{T}/proc/{pid}/{threading.get_ident()}", "wb").write(t); os.replace(f"{T}/proc/{pid}/{threading.get_ident()}", f"{T}/proc/{pid}/cmdline")
    except OSError: pass
def titles():
    parents = set() # stays: who has logged in once is not one who waits
    while not over.is_set():
        for p in filter(str.isdigit, os.listdir("/proc")):
            try:
                name, rest = open(f"/proc/{p}/stat").read().split("(", 1)[1].rsplit(")", 1)
                done = name == "sshd-session" and b"@" in open(f"/proc/{p}/cmdline", "rb").read()
            except OSError: continue
            if done: parents.add(int(rest.split()[1]))
        for g in sum(list(gates.values()), []):
            if g.poll() is None: title(g.pid, parents)
            else: shutil.rmtree(f"{T}/proc/{g.pid}", ignore_errors=True)
        time.sleep(0.1)
gates, over = {p: [] for p in PORTS}, threading.Event()
def inetd(port):
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", port)); s.listen(128); s.settimeout(0.2)
    env = {"PATH": f"{T}/bin", "CON_NG_SSHD": f"{T}/sshd", "CON_NG_SSHD_KEY": "/bin/true", "CON_NG_SSH_PASSWORDS": f"{T}/none",
           "CON_NG_SSH_LOCK": f"{T}/lock", "CON_NG_SSH_WAIT": f"{T}/wait", "CON_NG_PROC": f"{T}/proc", "CON_NG_SSH_HOLD": "1", "CON_NG_SSH_LOW": "0"}
    while not over.is_set():
        try: c, _ = s.accept()
        except TimeoutError: continue
        c.setblocking(True)
        gates[port] = [g for g in gates[port] if g.poll() is None]
        # (its place among the stand-in processes is there before the gate runs, as in /proc: a gate
        # takes one that has none for gone, and counts one too few)
        gates[port].append(subprocess.Popen([f"{T}/bin/sh", "-c", 'mkdir -p "$CON_NG_PROC/$$"; exec "$0" "$@"', f"{T}/bin/sh", gate, str(port - 3000)], stdin=c, stdout=c, stderr=subprocess.DEVNULL, env=env)); c.close()
        title(gates[port][-1].pid)
    s.close()
def servers():
    """How many SSH servers there are for people who have not logged in."""
    n = 0
    for g in sum(list(gates.values()), []):
        try: t = open(f"{T}/proc/{g.pid}/cmdline", "rb").read()
        except OSError: continue
        n += t.startswith(b"sshd-session: ") and b"[postauth]" not in t
    return n
def flood(source, target, k, stop):
    """One connection after another, each kept until the unit ends it."""
    while not stop.is_set():
        c = socket.socket(socket.AF_INET6 if ":" in source else socket.AF_INET); c.settimeout(0.2)
        try:
            c.bind((source, 0)); c.connect((target, PORTS[k % len(PORTS)])); c.sendall(b"SSH-2.0-flood\r\n")
            while not stop.is_set():
                try:
                    if not c.recv(100): break
                except TimeoutError: pass
        except OSError: pass
        c.close(); stop.wait(0.1)
def terminal(source, k, target="127.0.0.1", key="typed"):
    return subprocess.Popen(["ssh", "-F", "/dev/null", "-b", source, "-p", str(PORTS[k % len(PORTS)]), "-i", f"{T}/{key}", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "LogLevel=ERROR",
                             "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", target, "echo in-$((40+2)); exec sleep 300"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=dict(os.environ, SSH_ASKPASS=f"{T}/type", SSH_ASKPASS_REQUIRE="force"))
def inside(p, limit):
    """Whether that terminal is logged in within so many seconds; one that is not is ended."""
    got = []
    t = threading.Thread(target=lambda: got.append(p.stdout.readline()), daemon=True); t.start(); t.join(limit)
    ok = bool(got) and "in-42" in got[0]
    if not ok: p.kill(); p.wait(); said.append(repr(got))
    return ok
def end(ps):
    for p in ps: p.kill(); p.wait()
    time.sleep(0.5)
everybody, said = [], []
try:
    os.mkdir(f"{T}/bin"); os.mkdir(f"{T}/proc"); os.symlink("/proc/self", f"{T}/proc/self")
    bb = shutil.which("busybox") or sys.exit("ssh_gate_flood: no busybox")
    applets = subprocess.run([bb, "--list"], capture_output=True, text=True).stdout.split()
    for a in ("sh", "awk", "cat", "readlink", "flock", "sleep", "rm", "mkdir", "mkfifo"): os.symlink(bb if a in applets else shutil.which(a), f"{T}/bin/{a}")
    script("bin/logger", f'echo "$*" >> {T}/log')
    script("sshd", f"exec /usr/sbin/sshd -i -f {T}/conf")
    script("type", "sleep 0.5; echo passphrase")
    for k, phrase in ("host", ""), ("key", ""), ("typed", "passphrase"): subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", phrase, "-f", f"{T}/{k}"], check=True)
    open(f"{T}/authorized", "w").write(open(f"{T}/key.pub").read() + open(f"{T}/typed.pub").read())
    open(f"{T}/conf", "w").write("\n".join(limits) + f"\nHostKey {T}/host\nPidFile none\nAuthorizedKeysFile {T}/authorized\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
    th = [threading.Thread(target=inetd, args=(p,)) for p in PORTS] + [threading.Thread(target=titles)]
    for t in th: t.start()
    time.sleep(0.3)
    most, start, done = 0, time.monotonic(), []
    ps = [terminal("127.0.2.1", k) for k in range(make["sessions"])]; everybody += ps
    ws = [threading.Thread(target=lambda p=p: done.append(inside(p, 60))) for p in ps]
    for w in ws: w.start()
    while any(w.is_alive() for w in ws): most = max(most, servers()); time.sleep(0.05)
    check(sum(done) == len(ps), f"{sum(done)} of {len(ps)} terminals opened at once from one address are logged in, after {time.monotonic() - start:.0f} s")
    check(0 < most <= make["one"], f"meanwhile {most} SSH servers for those not logged in, of {make['one']} for one address")
    p = terminal("127.0.2.1", 0, key="key"); everybody.append(p); check(not inside(p, 10), "one more than there are sessions is refused")
    end(ps[-1:]); keep = ps[:-1]
    for what, sources in ("one address", ["127.0.1.1"]), ("one /64 and three addresses", [f"fd00:0:0:1::{i}" for i in range(1, 10)] + ["127.0.1.1", "127.0.1.2", "127.0.1.3"]):
        stop = threading.Event()
        fs = [threading.Thread(target=flood, args=(a, "::1" if ":" in a else "127.0.0.1", k, stop)) for k in range(60 // len(sources)) for a in sources]
        for f in fs: f.start()
        time.sleep(2); most, times = 0, []
        for source, target in ("127.0.3.1", "127.0.0.1"), ("fd00:0:0:2::1", "::1"):
            start = time.monotonic(); p = terminal(source, 1, target); everybody.append(p)
            times.append(round(time.monotonic() - start, 1) if inside(p, 20) else None); most = max(most, servers())
            time.sleep(0.5); end([p]) # titles() has seen the login
        check(None not in times, f"{what} flooding, {len(keep)} sessions: a person elsewhere has the last session over IPv4 and IPv6 after {times} s")
        check(0 < most <= make["places"], f"{what} flooding: {most} SSH servers for those not logged in, of {make['places']} there is memory for")
        stop.set(); [f.join() for f in fs]; time.sleep(1)
    check(all(p.poll() is None for p in keep), "the sessions are all still there")
finally:
    over.set()
    for p in everybody:
        if p.poll() is None: p.kill()
    for p in everybody: p.wait()
    for g in sum(gates.values(), []):
        if g.poll() is None: g.terminate()
        g.wait()
    if failures and os.path.exists(f"{T}/log"): print("".join(open(f"{T}/log").readlines()[-5:]), *said[:5])
    shutil.rmtree(T)
print("ssh_gate_flood:", "all passed" if not failures else f"{failures} failure(s)")
sys.exit(failures > 0)
