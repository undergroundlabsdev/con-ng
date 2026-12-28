# SPDX-License-Identifier: GPL-2.0-only
"""test_pushed_users_e2e.sh's part inside the namespaces: pushed_users_e2e.py FOLDER go|c [unit|mothership]"""
import glob
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import without_service  # noqa: E402

W, MAKE, OLD = sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else ""
RUN, STATE = "/run/con-ng", "/run/con-ng/state"
# (the C unit's con-uplink has an account of its own, as on the unit)
PAM, ATTACH, MSOCK, STATUS, USOCK = f"{STATE}/pam.sock", f"{RUN}/console/attach.sock", f"{RUN}/mothership/m.sock", f"{RUN}/uplink/uplink.json", f"{RUN}/u.sock"
UPSTATE = STATE if MAKE == "go" else f"{W}/uplink"
AS_UPLINK = [] if MAKE == "go" else ["-user", "uplink"]
UPLINK, CONSOLE = 104, 1000
PORT22, PORTS, UNITWEB, MSWEB, MSLINK = 2222, 3001, 8443, 9443, 9444
ROOT1 = "a password of the unit"
WORDS = {n: f"the long password of {n}" for n in ("admin", "alice", "bob", "carl", "kate")}
SECRET = b"radius secret"
MANY = int(os.environ.get("MANY") or 0)  # so many more people, and what the service then takes
bad, procs = [], {}
log = open(f"{W}/log", "ab")


def check(ok, what):
    print("ok  " if ok else "FAIL", what, flush=True)
    if not ok:
        bad.append(what)


def wait(what, f, secs=30):
    end = time.monotonic() + secs
    start = time.monotonic()
    while not f():
        if time.monotonic() > end:
            check(False, f"{what} (not within {secs} s)")
            return False
        time.sleep(0.2)
    check(True, f"{what} ({time.monotonic() - start:.1f} s)")
    return True


def run(*args, text="", ok=True):
    p = subprocess.run(args, input=text, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if ok and p.returncode:
        raise SystemExit(f"FAIL: {args}: {p.stdout}")
    return p.stdout


def ms(*args, text=""):
    return run(f"{W}/mothership", "-state", f"{W}/ms", *args, text=text)


def cc(*args, text=""):
    return run(f"{W}/con-consoled", "-state", STATE, *args, text=text)


def start(name, *args):
    procs[name] = subprocess.Popen(args, stdout=log, stderr=log, stdin=subprocess.DEVNULL)


def stop(name, how="terminate"):
    p = procs.pop(name)
    getattr(p, how)()
    p.wait(20)


# ---- the programs ----

def start_ms():
    start("mothership", f"{W}/mothership", "-state", f"{W}/ms", "-listen", f"127.0.0.1:{MSWEB}", "-link", f"127.0.0.1:{MSLINK}")
    wait("mothership answers", lambda: subprocess.run([f"{W}/mothership", "-state", f"{W}/ms", "devices"], capture_output=True).returncode == 0)


def start_unit():
    for f in (PAM, ATTACH, MSOCK):
        if os.path.exists(f):
            os.unlink(f)
    a = [f"{W}/con-consoled", "-state", STATE, "-attach-socket", ATTACH, "-pam-socket", PAM, "-mothership-socket", MSOCK, "-uplink-status", STATUS]
    if MAKE == "go":
        a += ["-sim", "-listen", f"127.0.0.1:{UNITWEB}", "-uplink-socket", USOCK, "-uplink", "/usr/bin/con-uplink"]
    else:
        a += ["-ports", f"{W}/tty%d", "-first", "1", "-web-socket", f"{RUN}/web.sock", "-web-files", f"{W}/web", "-uplink-state", UPSTATE, "-uplink-user", "uplink"]
    start("unit", *a)
    wait("the unit's service is there", lambda: all(os.path.exists(f) for f in (PAM, ATTACH, MSOCK)))
    os.chown(ATTACH, 0, CONSOLE)  # (the service's own group on a unit)


def start_uplink():
    a = ["/usr/bin/con-uplink", "-state", UPSTATE, "-status", STATUS, "-mothership-socket", MSOCK]
    if MAKE == "c":
        a += ["-ports", f"{W}/tty%d", "-first", "1", *AS_UPLINK]
    else:
        a += ["-uplink-socket", USOCK]
    start("uplink", *a)


def syncing():
    """Root's half, as console-sync runs it: every 2 s."""
    with open(f"{W}/sync", "w") as f:
        f.write(f'BIN="{W}/cc" STATE={STATE} RUN={RUN} PROC=/proc KILL=kill ACCOUNTS_MNT=/etc/accounts\n'
                'seen=$RUN/console-sync.users seenr=$RUN/console-sync.root\nlogger() { shift 2; if [ $# -gt 0 ]; then echo "sync: $*"; else sed "s/^/sync: /"; fi; }\n')
        f.write(open(f"{W}/sync-functions").read())
        f.write("while :; do users; sleep 2; done\n")
    with open(f"{W}/cc", "w") as f:
        f.write(f'#!/bin/sh\nexec {W}/con-consoled -accounts-base {W}/base -root-hash {W}/root.hash "$@"\n')
    os.chmod(f"{W}/cc", 0o755)
    start("sync", "sh", f"{W}/sync")


# ---- the web pages ----

class Unix(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect(f"{RUN}/web.sock")


source = 0


class Page:
    """Somebody's login at a web page."""

    def __init__(self, where, name, password):
        global source
        source += 1
        self.where, self.cookie, self.key, self.addr = where, "", "", f"192.0.2.{source % 250 + 1}"
        self.host = {"unit": f"127.0.0.1:{UNITWEB}" if MAKE == "go" else "og1", "ms": f"127.0.0.1:{MSWEB}"}[where]
        self.status, self.text = self.ask("POST", "/login", {"name": name, "password": password})
        self.ok = bool(self.cookie) and self.status in (200, 303)

    def ask(self, method, path, form=None, body=None):
        ctx = ssl._create_unverified_context()
        if self.where == "unit" and MAKE == "c":
            c = Unix("og1")
        else:
            c = http.client.HTTPSConnection(self.host, context=ctx, timeout=60)
        h = {"Origin": f"https://{self.host}", "Cookie": self.cookie, "X-Con-Ng-Key": self.key, "Host": self.host}
        if self.where == "unit" and MAKE == "c":
            h["X-Forwarded-For"], h["X-Forwarded-Proto"] = self.addr, "https"
        if form is not None:
            body, h["Content-Type"] = urllib.parse.urlencode(form, doseq=True), "application/x-www-form-urlencoded"
        elif body is not None:
            body, h["Content-Type"] = json.dumps(body), "application/json"
        c.request(method, path, body, h)
        r = c.getresponse()
        t = r.read().decode(errors="replace")
        if path == "/login":
            self.cookie, self.key = (r.getheader("Set-Cookie") or "").split(";")[0], r.getheader("X-Con-Ng-Key") or ""
        c.close()
        return r.status, t


def web(name, password=None):
    return Page("unit", name, password or WORDS.get(name, "x")).ok


# ---- SSH and the serial console ----

def ssh(user, port, password=None, key=None):
    def let_in(_, p):
        log.write(f"ssh {user} {port}: {p.returncode} {p.stdout} {p.stderr}\n".encode())
        log.flush()
        return b"in\n" in p.stdout or b"this port takes these commands" in p.stderr  # (con-attach's answer to "echo in")
    return without_service.ssh(W, let_in, user, port, key=key, password=password)[0]


def console(user, password=None, service="login"):
    return without_service.ask_pam(user, password or WORDS[user], "ttyS0", service)


def ports_listener():
    """A device port's SSH, as inetd starts it: sshd -i for each connection."""
    s = socket.create_server(("127.0.0.1", PORTS))
    while True:
        c, _ = s.accept()
        subprocess.Popen(["/usr/sbin/sshd", "-i", "-e", "-f", f"{W}/ports_config", "-o", "ForceCommand /usr/bin/con-attach -no-leave -ssh"], stdin=c, stdout=c, stderr=log)
        c.close()


class Session:
    """A shell on port 22, or a port, that stays open."""

    def __init__(self, user, port, key):
        self.out = open(f"{W}/session-{user}-{port}", "w+b")
        self.p = subprocess.Popen(["ssh", "-tt", "-F", "/dev/null", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
                                   "-i", key, "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey", "-p", str(port), f"{user}@127.0.0.1"],
                                  stdin=subprocess.PIPE, stdout=self.out, stderr=self.out)
        if port == PORT22:
            self.p.stdin.write(b"echo shell-$((4000+711))\n")
            self.p.stdin.flush()
        self.want = b"shell-4711" if port == PORT22 else b"port 1"

    def there(self):
        with open(self.out.name, "rb") as f:
            return self.p.poll() is None and self.want in f.read().lower()

    def ended(self):
        return self.p.poll() is not None


def key_of(name):
    k = f"{W}/key-{name}"
    if not os.path.exists(k):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"comment-of-{name}-key", "-f", k], check=True)
    return k


# ---- RADIUS ----

class Radius(threading.Thread):
    """Access-Accept to a name's password here, else a reject."""
    logins = {}

    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.start()

    def run(self):
        while True:
            q, a = self.s.recvfrom(4096)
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
            attrs = b"\x50\x12" + hmac.new(SECRET, head + q[4:20] + b"\x50\x12" + bytes(16), "md5").digest()
            self.s.sendto(head + hashlib.md5(head + q[4:20] + attrs + SECRET).digest() + attrs, a)


def outside(**c):
    f = f"{STATE}/aaa.json"
    with open(f + ".new", "w") as o:
        json.dump(c, o)
    os.chmod(f + ".new", 0o600)
    os.rename(f + ".new", f)


# ---- what is where ----

def accounts():
    try:
        with open(f"{RUN}/accounts/passwd") as f:
            return {x.split(":")[0]: x for x in f}
    except OSError:
        return {}


def unit_state():
    return json.loads(root.ask("GET", "/api/mothership/policy")[1]).get("users") or {}


def user_id(name):
    t = boss.ask("GET", "/users")[1]
    m = re.search(r'<tr[^>]*>(?:(?!</tr>).)*?>%s\s*<(?:(?!</tr>).)*?/users/([0-9a-f]{32})/' % re.escape(name), t, re.S)
    return m and m.group(1)


def groups():
    t = boss.ask("GET", "/users")[1]
    return {n.strip(): i for i, n in re.findall(r'name="groups" value="([0-9a-f]{32})"[^>]*>\s*([^<]+)<', t)}


def add(name, group):
    s, t = boss.ask("POST", "/users", {"name": name, "password": WORDS[name], "again": WORDS[name], "groups": [groups()[group]]})
    if s not in (200, 303):
        raise SystemExit(f"FAIL: user {name} on mothership: {s} {t[-600:]}")


def lacks_password(name):
    """name as a user from before the passwords were long enough to be sent (mothership is stopped)."""
    n = 0
    for f in (f"{W}/ms/db/snapshot.json", f"{W}/ms/db/changes.log", f"{W}/ms/snapshot.json", f"{W}/ms/changes.log"):
        if not os.path.exists(f):
            continue
        with open(f) as o:
            t = o.read()

        def walk(v):
            nonlocal n
            if isinstance(v, dict):
                if v.get("Name") == name and v.pop("LongPassword", None):
                    n += 1
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
            return v
        out = "".join(json.dumps(walk(json.loads(x)), separators=(",", ":")) + "\n" for x in t.splitlines() if x)
        with open(f, "w") as o:
            o.write(out)
    check(n > 0, f"{name} has an old password")


def refused_everywhere(name, password, key, why):
    check(not web(name, password), f"{why}: {name} is refused on the web page")
    check(not ssh(name, PORT22, password=password), f"{why}: {name}'s password is refused on port 22")
    check(not ssh(name, PORTS, password=password), f"{why}: {name}'s password is refused on a port")
    check(not ssh(name, PORT22, key=key), f"{why}: {name}'s key is refused on port 22")
    check(not ssh(name, PORTS, key=key), f"{why}: {name}'s key is refused on a port")
    for s in ("login", "doas"):
        if os.path.exists(f"/etc/pam.d/{s}"):
            check(not console(name, password, s), f"{why}: {name} is refused by {s}")


def leaks(hashes, seeds):
    """The planted words, in the logs, the records, the backups, the arguments of processes, and mothership's events."""
    places = [f"{W}/log", STATUS, *glob.glob(f"{STATE}/audit*"), *glob.glob(f"{W}/ms/**/events/**/*", recursive=True)]
    texts = {p: open(p, "rb").read() for p in places if os.path.isfile(p)}
    texts["the arguments of the processes"] = b"".join(open(p, "rb").read() for p in glob.glob("/proc/[0-9]*/cmdline"))
    texts["the unit's page"] = "".join(root.ask("GET", p)[1] for p in ("/api/users", "/api/mothership/policy", "/api/mothership", "/")).encode()
    texts["mothership's pages"] = "".join(boss.ask("GET", p)[1] for p in ("/users", f"/d/{device}", f"/d/{device}/events", "/")).encode()
    if MAKE == "go":
        f = f"{W}/backup.tar.gz"
        cc("settings-backup", f)
        texts["the backup"] = subprocess.run(["tar", "-xzOf", f], capture_output=True, check=True).stdout
        names = run("tar", "-tzf", f)
        check("mothership-users" not in names and "pushed" not in names, "neither the switch nor the list is in the backup")
    words = {"a hash": [h.encode() for h in hashes], "a seed": [s.encode() for s in seeds], "a key's comment": [b"comment-of-"],
             "a password": [w.encode() for w in WORDS.values()]}
    for what, w in words.items():
        at = [p for p, t in texts.items() if any(x in t for x in w) and (what, p) != ("a key's comment", "mothership's pages")]  # (its Users page shows the keys)
        check(bool(w) and not at, f"no leak: {what} is nowhere else {at or ''}")


# ---- the course ----

def begin():
    global root, boss, device
    os.makedirs(STATE, 0o700)
    os.makedirs(f"{RUN}/uplink", exist_ok=True)
    os.makedirs(f"{RUN}/console", exist_ok=True)
    os.makedirs(UPSTATE, 0o700, exist_ok=True)
    os.makedirs(f"{RUN}/mothership", exist_ok=True)
    os.makedirs(f"{W}/ms", 0o700)
    if MAKE == "c":
        for d in (UPSTATE, os.path.dirname(STATUS)):
            os.chown(d, UPLINK, CONSOLE)
        import pty
        for n in range(1, 49):
            m, s = pty.openpty()
            begin.kept.append((m, s))
            os.symlink(os.ttyname(s), f"{W}/tty{n}")
    with open(f"{RUN}/sshd-crypto.conf", "w"), open(f"{RUN}/sshd-recovery.conf", "w"):
        pass
    with open(f"{RUN}/sshd-passwords.conf", "w") as f:
        f.write("PasswordAuthentication yes\n")
    cc("passwd", "root1", text=f"{ROOT1}\n{ROOT1}\n")
    cc("role", "root1", "admin")
    cc("policy", "ports", "manage")
    syncing()
    wait("the accounts are written", lambda: "root1" in accounts() and os.path.exists("/etc/accounts/shadow"))
    for f in ("passwd", "group", "shadow"):
        os.unlink(f"/etc/{f}")
        os.symlink(f"accounts/{f}", f"/etc/{f}")
    start_unit()
    start("sshd", "/usr/sbin/sshd", "-D", "-e", "-f", f"{W}/sshd_config")
    threading.Thread(target=ports_listener, daemon=True).start()
    ms("-name", "127.0.0.1", "-link", f"127.0.0.1:{MSLINK}", "init")
    start_ms()
    ms("passwd", "admin", text=f"{WORDS['admin']}\n" * 2)
    line = next(x for x in ms("adddevice", "og1").splitlines() if "con-mothership join" in x).split()
    addr, _, code, fp = line[line.index("join") + 1:][:4]
    run("/usr/bin/con-uplink", "-state", UPSTATE, "-status", STATUS, *AS_UPLINK, "join", addr, "og1", "-", fp, text=code + "\n")
    if MAKE == "c":
        cc("joined")
    start_uplink()
    wait("og1 is online", lambda: "online" in ms("devices"))
    root, boss = Page("unit", "root1", ROOT1), Page("ms", "admin", WORDS["admin"])
    check(root.ok and boss.ok, "the logins of the unit's administrator and mothership's")
    device = re.search(r"/d/([0-9a-f]{32})", boss.ask("GET", "/devices")[1]).group(1)
    return fp


begin.kept = []


def new_unit_and_mothership(fp):
    if "viewers" not in groups():
        boss.ask("POST", "/groups", {"name": "viewers"})
        r = re.search(r"/b/([0-9a-f]{32})", boss.ask("GET", "/devices")[1] + boss.ask("GET", f"/d/{device}")[1]).group(1)
        s, t = boss.ask("POST", f"/b/{r}/edit", {"name": "Root", "color": "#336699", "admins": [groups()["administrators"]], "viewers": [groups()["viewers"]]})
        check(s in (200, 303), f"the group viewers may watch ({s}) {re.findall('class="(?:err|error)[^>]*>([^<]*)', t)}")
    add("alice", "administrators")
    add("bob", "viewers")
    add("kate", "viewers")
    stop("mothership")
    lacks_password("kate")
    start_ms()
    boss.__init__("ms", "admin", WORDS["admin"])
    for n in ("alice", "bob"):
        with open(key_of(n) + ".pub") as f:
            s, t = boss.ask("POST", f"/users/{user_id(n)}/keys", {"keys": f.read()})
        check(s in (200, 303), f"{n}'s key on mothership ({s})")
    wait("og1 is online", lambda: "online" in ms("devices"))
    # Off by default: nothing comes.
    time.sleep(4)
    check("alice" not in accounts() and not web("alice"), "switched off: nobody from mothership")
    s, t = root.ask("PUT", "/api/mothership/users", body={"level": "administrators", "fingerprint": fp})
    check(s == 200, f"the switch turned on ({s} {t if s != 200 else ''})")

    def shown():
        global boxes
        boxes = re.findall(r'name="unit" value="([^"]+)"', boss.ask("GET", "/users")[1])
        return bool(boxes)
    if not wait("the key waits on mothership's page", shown):
        return
    time.sleep(3)
    check("alice" not in accounts(), "a key that nobody accepted: nothing comes")
    mine = json.dumps(unit_state()).replace(" ", "").lower()
    check(boxes[0].split()[1][:32] in mine, f"the key's fingerprint is the one on the unit's page {boxes[0]} {mine[:300]}")
    boss.ask("POST", "/users/units/accept", {"unit": boxes})
    wait("the list has come, and the accounts are written", lambda: {"alice", "bob", "kate"} <= set(accounts()))
    with open(f"{RUN}/accounts/group") as f:
        wheel = next(x for x in f if x.startswith("wheel:")).strip().split(":")[3].split(",")
    check("alice" in wheel and "bob" not in wheel, f"alice alone is an administrator from mothership ({wheel})")

    for service in ("running", "away"):
        if service == "away":
            stop("unit", "kill")
        else:
            check(web("alice"), "alice at the web page")
            check(web("bob"), "bob at the web page")
        check(ssh("alice", PORT22, password=WORDS["alice"]), f"service {service}: alice's password on port 22")
        check(ssh("alice", PORT22, key=key_of("alice")), f"service {service}: alice's key on port 22")
        check(not ssh("bob", PORT22, password=WORDS["bob"]) and not ssh("bob", PORT22, key=key_of("bob")), f"service {service}: bob, no administrator, not on port 22")
        check(console("alice") and not console("alice", "wrong"), f"service {service}: alice at the serial console")
        if service == "running":
            check(ssh("bob", PORTS, password=WORDS["bob"]), "bob's password on a port")
            check(ssh("bob", PORTS, key=key_of("bob")), "bob's key on a port")
        check(not ssh("kate", PORTS, password=WORDS["kate"]) and not console("kate"), f"service {service}: kate, with neither password nor key here, is refused by SSH and at the console")
        if service == "away":
            start_unit()
    root.__init__("unit", "root1", ROOT1)
    refused_everywhere("kate", WORDS["kate"], key_of("kate"), "neither hash nor key")
    # A server that says yes to her: in, with mothership's level.
    Radius.logins = {"kate": WORDS["kate"]}
    r = Radius()
    outside(mode="radius", servers=["127.0.0.1:%d" % r.s.getsockname()[1]], secret=SECRET.decode(), timeout_s=3)
    k = Page("unit", "kate", WORDS["kate"])
    check(k.ok, f"RADIUS says yes: kate is in at the web page ({k.status} {'' if k.ok else k.text[-900:]})")
    s, t = k.ask("PUT", "/api/mothership/users", body={"level": "off"})
    check(s == 403, f"... and no administrator ({s})")
    check(ssh("kate", PORTS, password=WORDS["kate"]) and not ssh("kate", PORT22, password=WORDS["kate"]), "... on a port, not on port 22")
    check(not Page("unit", "kate", "another password").ok, "... with that password alone")
    outside(mode="off", servers=None, secret="", timeout_s=0)

    hashes = [h.split(":")[1] for h in open(f"{RUN}/accounts/shadow") if h.startswith(("alice:", "bob:"))]
    with open(f"{STATE}/mothership-users.json") as f:
        sw = json.load(f)
    seeds = [v for x, v in sw.items() if x.lower() in ("seed", "private") and isinstance(v, str)]
    if not seeds:
        print("the switch's file has", list(sw))
    check(all(h.startswith("$6$") for h in hashes) and len(hashes) == 2, "the hashes to look for")
    leaks(hashes, seeds)

    # Local wins.
    old = accounts()["bob"].split(":")[2]
    on_port = Session("bob", PORTS, key_of("bob"))
    if not wait("bob has port 1 open", on_port.there):
        print(open(on_port.out.name, "rb").read())
    root.ask("POST", "/api/users", body={"name": "bob", "password": "the unit's own bob 42", "role": "user"})
    wait("a user bob made on the unit takes the name", lambda: accounts()["bob"].split(":")[2] != old)
    wait("... and the other bob's session is ended", on_port.ended)
    check(not web("bob") and web("bob", "the unit's own bob 42"), "... with his password alone at the web page")
    check(not ssh("bob", PORTS, password=WORDS["bob"]) and not ssh("bob", PORTS, key=key_of("bob")), "... and neither mothership's password nor key on a port")
    root.ask("DELETE", "/api/users/bob")
    wait("removed on the unit, mothership's is back", lambda: accounts().get("bob", "::").split(":")[2] == old)

    # An outage: mothership off, the unit started anew.
    stop("mothership")
    stop("uplink")
    stop("unit")
    subprocess.run(["rm", "-rf", f"{RUN}/pushed", f"{RUN}/console-sync.users", *glob.glob(f"{RUN}/accounts/*")])  # (the folder is mounted)
    for f in ("passwd", "group", "shadow"):  # what the image has until they are written
        shutil.copy(f"{W}/base/{f}", f"{RUN}/accounts/{f}")
    start_unit()
    start_uplink()
    wait("started without mothership: the accounts are there", lambda: {"alice", "bob"} <= set(accounts()))
    got = web("alice"), ssh("alice", PORT22, password=WORDS["alice"]), ssh("alice", PORT22, key=key_of("alice")), console("alice")
    check(all(got), f"started without mothership: alice at the web page, by SSH with password and key, at the console {got}")
    start_ms()
    boss.__init__("ms", "admin", WORDS["admin"])
    root.__init__("unit", "root1", ROOT1)
    wait("og1 is online again", lambda: "online" in ms("devices"), 200)  # (con-uplink waits longer after each try)

    if MANY:
        def own():
            with open(f"/proc/{procs['unit'].pid}/status") as f:
                return " ".join(x.split()[1] for x in f if x.startswith(("VmRSS", "RssAnon")))
        print("the service's memory, KB, all and its own, with", len(accounts()), "accounts:", own(), flush=True)
        g = [groups()["viewers"]]
        for i in range(MANY):
            boss.ask("POST", "/users", {"name": f"many{i}", "password": f"the long password {i}", "again": f"the long password {i}", "groups": g})
        wait(f"{MANY} more people are on the unit", lambda: len([x for x in accounts() if x.startswith("many")]) == MANY, 120)
        time.sleep(3)
        print("... with", len(accounts()), "accounts:", own(), flush=True)
        size = sum(os.stat(f).st_blocks * 512 for f in glob.glob(f"{RUN}/accounts/**", recursive=True) if os.path.isfile(f))
        print("the files for the accounts:", size >> 10, "KB; the list in clear:", os.path.getsize(f"{RUN}/pushed/users.json") >> 10, "KB", flush=True)

    # Removed while a shell, a port and a web page are open.
    page = Page("unit", "alice", WORDS["alice"])
    shell, port = Session("alice", PORT22, key_of("alice")), Session("alice", PORTS, key_of("alice"))
    wait("alice has a shell", shell.there)
    wait("alice has port 1", port.there)
    check(page.ok and page.ask("GET", "/api/ports")[0] == 200, "alice has a page")
    s, t = boss.ask("POST", f"/users/{user_id('alice')}/delete", {"confirm": "yes"})
    check(s in (200, 303), f"alice is removed on mothership ({s})")
    wait("her account is gone", lambda: "alice" not in accounts())
    wait("her shell is ended", shell.ended)
    wait("her port is closed", port.ended)
    check(page.ask("GET", "/api/ports")[0] in (401, 303, 403), "her page is over")
    refused_everywhere("alice", WORDS["alice"], key_of("alice"), "removed")
    check(web("bob"), "bob stays")

    # Off.
    s, _ = root.ask("PUT", "/api/mothership/users", body={"level": "off"})
    check(s == 200, "the switch turned off")
    wait("nobody from mothership is left", lambda: not {"bob", "kate", "admin"} & set(accounts()))
    check(not web("bob") and not glob.glob(f"{STATE}/pushed-users.box") and not os.path.exists(f"{RUN}/pushed/users.json"), "... and no list")
    check(web("root1", ROOT1), "the unit's own administrator all the same")


def with_an_old(fp):
    if OLD == "mothership":
        s, t = root.ask("PUT", "/api/mothership/users", body={"level": "administrators", "fingerprint": fp})
        check(s == 200, f"the switch turned on with an older mothership ({s})")
    else:
        t = boss.ask("GET", f"/d/{device}")[1]
        check("does not know users" in t, "the unit's page on mothership says that its version does not know users")
    time.sleep(8)
    check("online" in ms("devices"), "the unit is online")
    check("admin" not in accounts() and not Page("unit", "admin", WORDS["admin"]).ok, "nobody from mothership is on the unit")
    check(web("root1", ROOT1), "the unit's own administrator is")
    if OLD == "mothership":
        check(root.ask("PUT", "/api/mothership/users", body={"level": "off"})[0] == 200, "the switch turned off")


try:
    fingerprint = begin()
    (with_an_old if OLD else new_unit_and_mothership)(fingerprint)
finally:
    for x in list(procs):
        try:
            stop(x)
        except Exception as e:
            print(x, e)
if bad:
    print(open(f"{W}/log", errors="replace").read()[-6000:])
    sys.exit(f"FAIL ({len(bad)})")
print("PASS")
