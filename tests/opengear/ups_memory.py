#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""test_ups_memory.sh's half: the whole image in qemu with 48 MB, eight terminals, and an encrypted UPS.

    ups_memory.py IMAGE.BIN ZIMAGE DTB

The unit's eth0 is qemu's own network, which reaches nothing but the two servers played here: a NUT
server with STARTTLS, and a mothership. Its 48 ports are serial ports with nobody at the other end.
"""
import argparse
import importlib.util
import os
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import boot_image  # noqa: E402
from boot_image import Guest, UNIT_FLASH, WINDOW, WINDOW_AT, result  # noqa: E402

PASSWORD = "a memory test 1"
WEB, SSH = (1, 2, 3, 4), (5, 6, 7, 8)  # the ports of the eight terminals (four on the web is its most)
NUT_AT, SHIP_AT = "10.0.2.120", "10.0.2.110"
FEWER = 2  # so many terminals fewer with the UPS are allowed (the design's gate)

# Beside the image's own files: eth1, the console's own port, and a shell on qemu's serial line.
FIRST = """#!/bin/sh
[ "$1" = start ] || exit 0
ip link set dummy0 name eth1
ln -s ttyS51 /dev/ttyAM0
# S10settings' own, which wants the flash:
mkdir -p /var/lib/con-ng/logs
mount -t tmpfs -o size=7m,mode=0750,nosuid,nodev,noexec tmpfs /var/lib/con-ng/logs
"""
LAST = """#!/bin/sh
[ "$1" = start ] || exit 0
(
exec < /dev/ttyAMA0 > /dev/ttyAMA0 2>&1
i=0; while [ $i -lt 300 ]; do
  [ -S /run/con-ng/web/web.sock ] && pidof lighttpd > /dev/null && pidof sshd > /dev/null && pidof inetd > /dev/null && break
  sleep 2; i=$((i+2)); done
echo "UNIT-UP"; exec /bin/sh
) &
"""
FILL = r"""d=$(date +%F); y=$(date -d "@$(($(date +%s) - 86400))" +%F); cd /var/lib/con-ng/logs || exit
yes "12:00:00 a line of a port's log, as long as a usual one of a switch or router" | head -c 65000 > /run/f; echo >> /run/f
for n in $(seq 1 48); do p=port-$(printf %02d $n); mkdir -p $p; cat /run/f >> $p/$d.log; head -c 32000 /run/f > $p/$y.log; done 2> /dev/null
rm /run/f; chown -R consoled:console .; cd /; df -k /var/lib/con-ng/logs | tail -n 1"""


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


class Upsd:
    """A NUT server that offers encryption; status is what it says."""

    def __init__(self, work):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=nas", "-days", "30",
                        "-keyout", work + "/nut.key", "-out", work + "/nut.crt"], check=True, stderr=subprocess.DEVNULL)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(work + "/nut.crt", work + "/nut.key")
        self.status, self.read, self.links = "OL", 0, 0
        s = socket.create_server(("127.0.0.1", 0))
        self.port = s.getsockname()[1]

        def listen():
            while True:
                threading.Thread(target=self.one, args=(s.accept()[0],), daemon=True).start()
        threading.Thread(target=listen, daemon=True).start()

    def one(self, c):
        try:
            c.settimeout(120)
            f = c.makefile("rb")
            while True:
                line = f.readline().decode("latin1").strip()
                if not line:
                    return
                if line == "STARTTLS":
                    c.sendall(b"OK STARTTLS\n")
                    c = self.ctx.wrap_socket(c, server_side=True)
                    f = c.makefile("rb")
                    self.links += 1
                elif line == "LIST UPS":
                    c.sendall(b'BEGIN LIST UPS\nUPS ups "Rack"\nEND LIST UPS\n')
                elif line.endswith(" ups.status"):
                    self.read += 1
                    c.sendall(b'VAR ups ups.status "%s"\n' % self.status.encode())
                elif line.endswith(" battery.charge"):
                    c.sendall(b'VAR ups battery.charge "50"\n')
                elif line.startswith("GET "):
                    c.sendall(b"ERR VAR-NOT-SUPPORTED\n")
                else:
                    c.sendall(b"OK\n")
        except (OSError, ValueError):
            pass
        finally:
            c.close()


class Unit(Guest):
    """boot_image's guest, with a network and serial ports, and the added files behind the image's archive."""

    def __init__(self, a, work, mem, forward, reach):
        nic = "user,model=smc91c111,restrict=on," + ",".join("hostfwd=tcp:127.0.0.1:%d-:%d" % (h, g) for g, h in forward.items())
        nic += "".join(",guestfwd=tcp:%s:%d-cmd:nc 127.0.0.1 %d" % (at, port, here) for at, port, here in reach)
        args = [os.environ.get("QEMU", "qemu-system-arm")] + shlex.split(os.environ.get("QEMU_ARGS", ""))
        args += ["-M", "versatilepb", "-cpu", "arm926", "-m", "64", "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                 "-nic", nic, "-kernel", a.zimage, "-dtb", a.dtb,
                 "-append", "console=ttyAMA0 panic=1 mem=%dK initrd=0x%08x,8M con-ng.boot=flash" % (mem, WINDOW_AT),
                 "-device", "loader,file=%s,addr=0x%08x,force-raw=on" % (work + "/window", WINDOW_AT)]
        for i in range(13):
            for k in range(4):
                args += ["-chardev", "null,id=n%d" % (4 * i + k)]
            args += ["-device", "pci-serial-4x," + ",".join("chardev%d=n%d" % (k + 1, 4 * i + k) for k in range(4))]
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(work + "/qemu.err", "ab"))
        self.text = ""

    def number(self, command):
        m = re.search(r"(?m)^N=(\d+)$", self.run("echo N=$(%s)" % command))
        return int(m.group(1)) if m else -1

    def room(self):
        return self.number("awk '/^MemAvailable/{print $2}' /proc/meminfo")

    def killed(self):
        return re.findall(r".*(?:Out of memory: Killed|oom-kill|page allocation failure).*", self.text)


def window(a, work):
    """The image's archive as it is in the flash, and a small one behind it."""
    data = open(a.image, "rb").read()
    payload = data[8:struct.unpack_from("<I", data, 4)[0]]
    add = work + "/add"
    os.makedirs(add + "/etc/init.d")
    for name, text in (("S00test", FIRST), ("S99ztest", LAST)):
        with open(add + "/etc/init.d/" + name, "w") as f:
            f.write(text)
        os.chmod(add + "/etc/init.d/" + name, 0o755)
    if os.environ.get("OVER"):
        subprocess.run(["cp", "-a", os.environ["OVER"] + "/.", add], check=True)
    more = subprocess.run("chmod -R go-w . && find . -mindepth 1 | LC_ALL=C sort | cpio -o -H newc --owner 0:0 --quiet | xz --check=crc32 --lzma2=dict=1MiB",
                          shell=True, check=True, cwd=add, stdout=subprocess.PIPE).stdout
    whole = payload + bytes(-len(payload) % 4) + more
    if len(whole) > WINDOW:
        raise SystemExit("FAIL: the archives do not fit in the window: %d bytes" % len(whole))
    with open(work + "/window", "wb") as f:
        f.write(whole + bytes(WINDOW - len(whole)))


class Terminals:
    """Eight people at eight ports, and who of them is still there."""

    def __init__(self, e2e, web, tok, work, forward):
        self.e2e, self.web, self.tok, self.work, self.forward = e2e, web, tok, work, forward
        self.ws, self.ssh = [], []

    def open(self):
        for n in WEB:
            try:
                w = self.e2e.WS(self.web, n, self.tok)
                if w.ok:
                    self.ws.append(w)
                else:
                    print("   web terminal %d: not opened, %s" % (n, w.status))
            except OSError as e:
                print("   web terminal %d: not opened, %s" % (n, e))
        for n in SSH:
            if not self.person(n):
                time.sleep(28)  # (the login's own limit for one address, not the memory)
                self.person(n) or print("   SSH to port %d: refused twice: %r" % (n, open(self.said(n), "rb").read()[-120:]))
        time.sleep(15)
        return self.there()

    def said(self, n):
        return "%s/ssh-%d" % (self.work, n)

    def person(self, n):
        ask = self.work + "/ask"
        with open(ask, "w") as f:
            f.write("#!/bin/sh\necho '%s'\n" % PASSWORD)
        os.chmod(ask, 0o700)
        p = subprocess.Popen(["setsid", "ssh", "-tt", "-F", "/dev/null", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                              "-o", "LogLevel=ERROR", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                              "-o", "NumberOfPasswordPrompts=1", "-p", str(self.forward[3000 + n]), "root@127.0.0.1"],
                             stdin=subprocess.PIPE, stdout=open(self.said(n), "wb"), stderr=subprocess.STDOUT,
                             env={"SSH_ASKPASS": ask, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "PATH": os.environ["PATH"]})
        end = time.time() + 40
        while p.poll() is None and time.time() < end and os.path.getsize(self.said(n)) == 0:
            time.sleep(1)
        time.sleep(3)
        if p.poll() is not None:
            return False
        self.ssh.append(p)
        return True

    def there(self):
        for w in self.ws:
            w.idle(0.2)
        return sum(not w.ended and w.close is None for w in self.ws) + sum(p.poll() is None for p in self.ssh)

    def stay(self, seconds):
        """They look on, as browsers do: the service's pings are answered."""
        end = time.time() + seconds
        while time.time() < end:
            self.there()
            time.sleep(1)

    def leave(self):
        for w in self.ws:
            w.bye()
        for p in self.ssh:
            if p.poll() is None:
                p.terminate()
            p.wait()
        self.ws, self.ssh = [], []


def end_to_end(work):
    """tests/systems_e2e.py's web client."""
    was, sys.argv = sys.argv, ["x", "run", work, "opengear"]
    spec = importlib.util.spec_from_file_location("systems_e2e", os.path.join(HERE, "..", "systems_e2e.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    sys.argv = was
    return m


def mothership(work):
    """(the program, its link's port, the line that joins a unit), or None without a Go."""
    go = os.environ.get("GO")
    if not go:
        print("SKIP: no mothership (set GO)")
        return None
    prog, state, link, web = work + "/mothership", work + "/ship", free_port(), free_port()
    subprocess.run([go, "build", "-trimpath", "-o", prog, "./cmd/mothership"], check=True, cwd=os.path.join(HERE, "../../console"),
                   env=dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="-mod=vendor", CGO_ENABLED="0"))
    os.mkdir(state, 0o700)

    def ship(*words, given=None):
        return subprocess.run([prog, "-state", state] + list(words), input=given, check=True, capture_output=True, text=True).stdout
    ship("-name", SHIP_AT, "-link", "%s:%d" % (SHIP_AT, link), "init")
    p = subprocess.Popen([prog, "-state", state, "-listen", "127.0.0.1:%d" % web, "-link", "127.0.0.1:%d" % link],
                         stdout=open(work + "/ship.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(5)
    ship("passwd", "admin", given="correct horse battery\n" * 2)
    ship("addbranch", "Lab")
    line = next(l for l in ship("adddevice", "og1", "-branch", "Lab").splitlines() if "con-mothership join " in l)
    return p, link, line[line.index("con-mothership join "):]


def until(what, limit, f):
    end = time.time() + limit
    while not f():
        if time.time() > end:
            return result(False, "%s: not within %d s" % (what, limit))
        time.sleep(2)
    return True


def check(g, a, work, forward, nut, ship):
    if not g.until(r"\nUNIT-UP\n", 400):
        result(False, "the unit starts: " + g.text[-1500:])
        return
    g.run("echo 1 > /proc/sys/kernel/printk; export PATH=/bin:/sbin:/usr/bin:/usr/sbin; date -u -s @%d" % time.time())
    print("   up, %d kB available" % g.room(), flush=True)
    if not until("eth0 has its address", 120, lambda: "10.0.2.15" in g.run("ip -4 addr show eth0")):
        return
    if ship:
        said = g.run(ship[2], 200)
        time.sleep(60)
        result('"connected": true' in g.run("con-mothership status --json") and g.number("pidof con-uplink | wc -w") > 0, "it has joined the mothership: " + said.strip().splitlines()[-1])
    print("   the logs, as full as they get: " + g.run(FILL, 200).strip().splitlines()[-1], flush=True)
    e2e = end_to_end(work)
    web = e2e.Web.__new__(e2e.Web)
    web.port, web.hp, web.sock, web.conns = forward[443], "127.0.0.1:%d" % forward[443], None, {}
    web.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    web.ctx.check_hostname, web.ctx.verify_mode = False, ssl.CERT_NONE  # the emulated unit's own, new at each start
    tok = web.login_changing("root", "default", PASSWORD)
    people = Terminals(e2e, web, tok, work, forward)
    state = lambda: web.req("GET", "/api/ups", tok).json()

    without = people.open()
    print("   without a UPS: %d terminals, %d kB available" % (without, g.room()), flush=True)
    result(without == len(WEB + SSH), "without a UPS, eight terminals: %d" % without)

    # The UPS is set while they are there: the worst moment for it.
    entry = {"server": NUT_AT, "port": 3493, "name": "ups", "link": "tls", "cert": "", "user": "", "clear_password": False, "feeds": True}
    r = web.req("PUT", "/api/ups", tok, body={"entries": [entry], "shutdown": True, "wait": 600})
    result(r.status == 200, "the UPS is set: %s" % r)
    began = time.time()
    r = web.req("POST", "/api/ups/1/test", tok)
    cert = (r.json().get("certificate") or {}).get("fingerprint", "") if r.status == 200 else ""
    result(len(cert) == 96, "its certificate is shown after %.0f s: %s" % (time.time() - began, r))
    r = web.req("POST", "/api/ups/1/accept", tok, body={"fingerprint": cert})
    result(r.status == 200, "and accepted: %s" % r)
    until("the UPS is read", 120, lambda: state()["entries"][0]["now"]["state"] == "mains")
    pid = g.number("pidof con-ups-tls")
    result(people.there() == without, "the terminals that were open stay: %d" % people.there())
    print("   with it: %d terminals, %d kB available" % (people.there(), g.room()), flush=True)
    people.leave()
    time.sleep(30)
    within = people.open()
    result(within >= without - FEWER, "with the UPS set before, terminals: %d (without it %d, %d fewer are allowed)" % (within, without, FEWER))
    print("   opened anew with it: %d terminals, %d kB available" % (within, g.room()), flush=True)
    print("   con-ups-tls: %d kB of its own" % g.number("awk '/^Private_Dirty/{d+=$2} END{print d}' /proc/%d/smaps" % pid))

    reads = nut.read
    people.stay(120)
    result(nut.read - reads >= 9 and nut.links <= 3, "read all the while with them open: %d readings in 120 s, %d links in all" % (nut.read - reads, nut.links))
    # The cut, with everybody there: seen, and the wait begins (none does in a unit's first ten minutes).
    while g.number("cut -d. -f1 /proc/uptime") < 610:
        people.stay(10)
    nut.status = "OB LB"
    if until("the low battery is seen", 60, lambda: state()["down"]["phase"] == "wait"):
        result(True, "the low battery is seen with %d terminals open: the wait begins" % people.there())
    nut.status = "OL"
    until("mains back calls it off", 60, lambda: state()["down"]["phase"] == "")
    result(people.there() == within, "the terminals are still there: %d" % people.there())
    result(pid > 0 and g.number("pidof con-ups-tls") == pid, "con-ups-tls was never started again")
    result(not g.killed(), "nothing was killed for memory" + "".join("\n   " + k for k in g.killed()[:5]))
    result(web.req("GET", "/login").status == 200, "the web UI answers")
    people.leave()


def main():
    ap = argparse.ArgumentParser()
    for n in ("image", "zimage", "dtb"):
        ap.add_argument(n)
    a = ap.parse_args()
    work, g, ship, people = tempfile.mkdtemp(prefix="ups-memory-"), None, None, None
    try:
        window(a, work)
        mem = boot_image.memory(a, work, 0, UNIT_FLASH)[0]
        nut, ship = Upsd(work), mothership(work)
        forward = {n: free_port() for n in [443] + [3000 + n for n in SSH]}
        reach = [(NUT_AT, 3493, nut.port)] + ([(SHIP_AT, ship[1], ship[1])] if ship else [])
        g = Unit(a, work, mem, forward, reach)
        check(g, a, work, forward, nut, ship)
    except Exception as e:  # noqa: BLE001 (whatever it is, it is this test's failure)
        result(False, "%s: %s" % (type(e).__name__, e))
        if g:
            print(g.text[-1500:])
    finally:
        if g:
            if os.environ.get("BOOT_LOG"):
                with open(os.environ["BOOT_LOG"], "w") as f:
                    f.write(g.text)
            g.end()
        if ship:
            ship[0].terminate()
            ship[0].wait()
        shutil.rmtree(work, ignore_errors=True)
    print("FAIL (%d)" % boot_image.failures if boot_image.failures else "PASS")
    sys.exit(1 if boot_image.failures else 0)


if __name__ == "__main__":
    main()
