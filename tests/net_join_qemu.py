#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""usr/lib/con-ng/net-join on a real kernel: a machine in QEMU with two network cards, each with its
cable in a switch made here (addresses learnt, a port shut for a while after its link came, as with
spanning tree), a gateway and a DHCP server in each network. Run on the build VM:

    net_join_qemu.py KERNEL TARGET-TREE [NAME...]

KERNEL: a vmlinux for QEMU's Malta board (PCI_QUIRKS: its interrupts need it) with e1000 built in and bonding.ko beside it or below it.
TARGET-TREE: the image's file tree (its BusyBox and C library). NAME: only those tests.
"""
import json, os, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OVERLAY = HERE + "/br-external/board/con-ng/rootfs-overlay"
BCAST = b"\xff" * 6
MAC = [bytes.fromhex("020000000010"), bytes.fromhex("020000000011")]


def ip4(s):
    return socket.inet_aton(s)


def ip6(s):
    return socket.inet_pton(socket.AF_INET6, s)


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


class Net:
    """A network: hosts by their MAC address, and the unit's ports that are in it."""

    def __init__(self, gw="192.0.2.1", mac="0200000000fe", gw6="fe80::1", dhcp=None, pings=True):
        self.gw, self.mac, self.gw6 = ip4(gw), bytes.fromhex(mac), ip6(gw6)
        self.dhcp, self.pings, self.alive = dhcp and ip4(dhcp), pings, True
        self.where = {}  # MAC address -> port
        self.ports = []
        self.unit = None  # the unit's MAC address by its last ARP answer
        self.echoes = 0
        self.naks = False  # its DHCP server refuses all
        self.prefix = None  # its router advertises this /64

    def out(self, frame, src=None):
        """A frame from a host, or from a port (src), to the ports it is for."""
        p = self.where.get(frame[:6])
        for q in self.ports:
            if q is not src and (frame[0] & 1 or p is None or p is q):
                q.send(frame)

    def got(self, port, f):
        self.where[f[6:12]] = port
        self.out(f, port) if f[0] & 1 and f[:3] != b"\x01\x80\xc2" else None
        if not self.alive or not (f[0] & 1 or f[:6] == self.mac):
            return
        t = f[12:14]
        if t == b"\x08\x06":
            op, smac, sip, tip = struct.unpack("!H", f[20:22])[0], f[22:28], f[28:32], f[38:42]
            if op == 1 and tip == self.gw and sip != self.gw:
                self.out(smac + self.mac + b"\x08\x06\0\1\x08\0\6\4\0\2" + self.mac + self.gw + smac + sip)
            if op == 2:
                self.unit = smac
        elif t == b"\x08\0" and f[23] == 1 and f[34] == 0:
            self.echoes += 1
        elif t == b"\x08\0" and f[23] == 1 and f[34] == 8 and f[30:34] == self.gw and self.pings:
            ic = b"\0\0\0\0" + f[38:]
            ic = ic[:2] + struct.pack("!H", csum(ic)) + ic[4:]
            self.out(f[6:12] + self.mac + self.ip(self.gw, f[26:30], 1, ic))
        elif t == b"\x08\0" and f[23] == 17 and f[36:38] == b"\0\x43" and self.dhcp:
            self.lease(f)
        elif t == b"\x86\xdd" and f[20] == 58 and f[54] == 133 and self.prefix:
            ra = b"\x86\0\0\0\x40\0\x07\x08" + b"\0" * 8 + b"\1\1" + self.mac + b"\3\4\x40\xc0" + struct.pack("!III", 3600, 1800, 0) + ip6(self.prefix)
            dst = ip6("ff02::1")
            ra = ra[:2] + struct.pack("!H", csum(self.gw6 + dst + struct.pack("!II", len(ra), 58) + ra)) + ra[4:]
            self.out(b"\x33\x33\0\0\0\1" + self.mac + b"\x86\xdd\x60\0\0\0" + struct.pack("!HBB", len(ra), 58, 255) + self.gw6 + dst + ra)
        elif t == b"\x86\xdd" and f[20] == 58 and f[54] == 135 and f[62:78] == self.gw6:
            dst, src = f[22:38], self.gw6
            na = b"\x88\0\0\0\x60\0\0\0" + self.gw6 + b"\2\1" + self.mac
            c = csum(src + dst + struct.pack("!II", len(na), 58) + na)
            na = na[:2] + struct.pack("!H", c) + na[4:]
            self.out(f[6:12] + self.mac + b"\x86\xdd\x60\0\0\0" + struct.pack("!HBB", len(na), 58, 255) + src + dst + na)

    def ip(self, src, dst, proto, data):
        h = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(data), 1, 0, 64, proto, 0) + src + dst
        return b"\x08\0" + h[:10] + struct.pack("!H", csum(h)) + h[12:] + data

    def lease(self, f):
        b = f[42:]
        opts, i, kind = b[240:], 0, None
        while i < len(opts) and opts[i] != 255:
            if opts[i] == 0:
                i += 1
                continue
            if opts[i] == 53:
                kind = opts[i + 2]
            i += 2 + opts[i + 1]
        if kind not in (1, 3):
            return
        if self.naks:
            r = b"\2\1\6\0" + b[4:8] + b"\0\0\x80\0" + b"\0" * 16 + b[28:44] + b"\0" * 192 + b"\x63\x82\x53\x63\x35\1\6\x36\4" + self.gw + b"\xff"
            return self.out(BCAST + self.mac + self.ip(self.gw, b"\xff" * 4, 17, struct.pack("!HHHH", 67, 68, 8 + len(r), 0) + r))
        o = bytes([53, 1, 2 if kind == 1 else 5, 54, 4]) + self.gw + b"\x33\4\0\0\x0e\x10\1\4\xff\xff\xff\0\3\4" + self.gw + b"\xff"
        r = b"\2\1\6\0" + b[4:8] + b"\0\0\0\0" + b"\0" * 4 + self.dhcp + self.gw + b"\0" * 4 + b[28:44] + b"\0" * 192 + b"\x63\x82\x53\x63" + o
        udp = struct.pack("!HHHH", 67, 68, 8 + len(r), 0) + r
        self.out(BCAST + self.mac + self.ip(self.gw, b"\xff" * 4, 17, udp))

    def ask(self, unit, port=None):
        """The gateway asks by ARP who has the unit's address; by one port only, or all."""
        f = BCAST + self.mac + b"\x08\x06\0\1\x08\0\6\4\0\1" + self.mac + self.gw + b"\0" * 6 + ip4(unit)
        port.send(f) if port else self.out(f)

    def reaches(self, unit, wait=3.0):
        """Whether somebody here gets an answer from the unit."""
        self.unit, n, end = None, self.echoes, time.time() + wait
        while time.time() < end:
            self.ask(unit)
            time.sleep(0.2)
            if self.unit:
                ic = b"\x08\0\0\0\0\1\0\1" + b"x" * 16
                ic = ic[:2] + struct.pack("!H", csum(ic)) + ic[4:]
                self.out(self.unit + self.mac + self.ip(self.gw, ip4(unit), 1, ic))
                time.sleep(0.2)
                if self.echoes > n:
                    return True
        return False


class Port:
    """A switch port with the cable of one of the machine's cards."""

    def __init__(self, d, n):
        self.mine, self.theirs, self.n = f"{d}/p{n}", f"{d}/q{n}", n
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.s.bind(self.mine)
        self.net, self.opens, self.blocks, self.seen = None, 0, 0, []
        threading.Thread(target=self.run, daemon=True).start()

    def put(self, net):
        if self.net:
            self.net.ports.remove(self)
            self.net.where = {k: v for k, v in self.net.where.items() if v is not self}
        self.net = net
        if net:
            net.ports.append(self)

    def shut(self):
        """The link came: the port forwards only after "blocks" seconds."""
        self.opens = time.time() + self.blocks
        if self.net:
            self.net.where = {k: v for k, v in self.net.where.items() if v is not self}

    def send(self, f):
        if time.time() < self.opens:
            return
        try:
            self.s.sendto(f, self.theirs)
        except OSError:
            pass

    def run(self):
        while True:
            f = self.s.recv(65536)
            self.seen.append((time.time(), f))
            if self.net and time.time() >= self.opens:
                self.net.got(self, f)


INIT = r"""#!/bin/busybox sh
/bin/busybox mount -t proc p /proc; /bin/busybox mount -t sysfs s /sys; /bin/busybox mount -t devtmpfs d /dev
/bin/busybox --install -s /bin; export PATH=/bin PS1= PS2= CON_NG_NET_ADDR=/bin/net-addr CON_NG_RUN=/run CON_NG_NET_ROUTES=/bin/net-routes; exec > /dev/ttyS0 2>&1 < /dev/ttyS0
stty -echo -F /dev/ttyS0; ip link set lo up; for i in eth0 eth1; do echo 0 > /proc/sys/net/ipv6/conf/$i/accept_ra; done; echo ready-now; exec sh
"""
# set-net HOW [MODE]: the network's files as con-consoled network-files makes them: eth0's settings HOW
# ("static", "dhcp", "auto": DHCP, IPv6 by advertisement and a static route, "lone": no gateway; eth1 is the emergency port), joined by MODE.
SETNET = r"""#!/bin/sh
f=/run/net; mkdir -p $f; dev=eth0; rm -f $f/joined
[ -z "$2" ] || { dev=bond0; echo $2 > $f/joined; }
{ echo "auto $dev"
case $1 in
dhcp | auto) echo "iface $dev inet dhcp"; [ $dev = eth0 ] || printf "\tscript /bin/net-lease\n" ;;
static) printf "iface $dev inet static\n\taddress 192.0.2.10\n\tnetmask 255.255.255.0\n\tgateway 192.0.2.1\niface $dev inet6 static\n\taddress 2001:db8::10\n\tnetmask 64\n\tgateway fe80::1\n" ;;
lone) printf "iface $dev inet static\n\taddress 192.0.2.10\n\tnetmask 255.255.255.0\n" ;;
esac
[ -n "$2" ] || printf "\nauto eth1\niface eth1 inet static\n\taddress 192.168.250.1\n\tnetmask 255.255.255.0\n"; } > $f/interfaces
case $1 in static) six=static ;; auto) six=auto ;; *) six=local ;; esac
: > $f/routes; [ $1 != auto ] || echo "$dev 203.0.113.0/24 192.0.2.254" > $f/routes
if [ -n "$2" ]; then printf "bond0 $six\neth0 off\neth1 off\n"; else printf "eth0 $six\neth1 local\n"; fi > $f/ipv6
"""
# join MODE [WORD]: as console-sync has it done; unjoin.
JOIN = r"""#!/bin/sh
read -r how < /etc/eth0
case ${0##*/} in
join) set-net $how $1; exec ${NJ:-net-join} up "$@" ;;
*) set-net $how; exec net-join down ;;
esac
"""
FAST = "CON_NG_JOIN_TREE_WAIT=3 CON_NG_JOIN_ASK_WAIT=8 CON_NG_JOIN_SILENT=60 CON_NG_JOIN_PAUSE=60"
# (Never less than the 45 s for which the kernel holds a neighbour for good: a shorter silence would hide that.)


class Machine:
    def __init__(self, kernel, target, d):
        self.d = d
        r = d + "/root"
        for n in "bin lib proc sys dev etc/network/if-pre-up.d etc/network/if-up.d etc/network/if-down.d etc/network/if-post-down.d run m tmp usr/lib/con-ng usr/share var/lib/con-ng".split():
            os.makedirs(f"{r}/{n}")
        shutil.copy(target + "/bin/busybox", r + "/bin/")
        for n in ("lib", "usr/lib"):
            for f in os.listdir(f"{target}/{n}"):
                if re.match(r"(ld-musl|libc\.so|libpam|libcrypto\.so|libssl\.so|libatomic|libz)", f):
                    shutil.copy(f"{target}/{n}/{f}", f"{r}/lib/{f}", follow_symlinks=False)
        ko = [os.path.join(p, "bonding.ko") for p, _, fs in os.walk(os.path.dirname(kernel)) if "bonding.ko" in fs]
        shutil.copy(sorted(ko, key=os.path.getsize)[0], r + "/m/bonding.ko")
        for n, text in (("init", INIT), ("bin/set-net", SETNET), ("bin/join", JOIN), ("bin/unjoin", JOIN),
                        ("bin/modprobe", "#!/bin/sh\n[ ! -e /etc/no-module ] && exec insmod /m/$1.ko $2\n"),
                        ("bin/logger", '#!/bin/sh\nshift 2; echo "$(cut -d. -f1 /proc/uptime) $*" >> /run/log\n')):
            with open(f"{r}/{n}", "w") as f:
                f.write(text)
            os.chmod(f"{r}/{n}", 0o755)
        for n in ("net-join", "net-addr", "net-lease", "net-routes"):
            shutil.copy(f"{OVERLAY}/usr/lib/con-ng/{n}", f"{r}/bin/{n}")
            os.chmod(f"{r}/bin/{n}", 0o755)
        shutil.copytree(target + "/usr/share/udhcpc", r + "/usr/share/udhcpc")
        shutil.copytree(OVERLAY + "/usr/share/udhcpc", r + "/usr/share/udhcpc", dirs_exist_ok=True)
        for link, to in (("sbin", "bin"), ("usr/lib/con-ng/net-routes", "/bin/net-routes"), ("var/run", "../run"), ("etc/resolv.conf", "../run/resolv.conf")):
            os.symlink(to, f"{r}/{link}")
        open(r + "/usr/lib/con-ng/joins-1", "w").close()
        with open(d + "/cpio", "wb") as o:
            names = subprocess.run(["find", "."], cwd=r, capture_output=True, check=True).stdout
            subprocess.run(["cpio", "-o", "-H", "newc", "--quiet", "--owner", "0:0"], cwd=r, input=names, stdout=o, check=True)
        self.ports = [Port(d, 0), Port(d, 1)]
        a = ["qemu-system-mipsel", "-M", "malta", "-cpu", "24Kf", "-m", "128", "-kernel", kernel, "-initrd", d + "/cpio",
             "-append", "console=ttyS0 rdinit=/init quiet panic=1", "-display", "none", "-vga", "none", "-no-reboot", "-monitor", "none",
             "-serial", "stdio", "-qmp", f"unix:{d}/qmp,server=on,wait=off", "-nic", "none"]
        for n in (0, 1):
            m = ":".join("%02x" % b for b in MAC[n])
            a += ["-netdev", f"dgram,id=n{n},local.type=unix,local.path={d}/q{n},remote.type=unix,remote.path={d}/p{n}",
                  "-device", f"e1000,netdev=n{n},id=c{n},mac={m},addr={0x13 + n:#x}"]
        self.p = subprocess.Popen(a, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(d + "/qemu.err", "wb"))
        self.text, self.all, self.lock = b"", b"", threading.Condition()
        threading.Thread(target=self.read, daemon=True).start()
        self.until(b"ready-now", 120)
        self.q = socket.socket(socket.AF_UNIX)
        self.q.connect(d + "/qmp")
        self.qf = self.q.makefile("rw")
        self.qf.readline()
        self.qmp("qmp_capabilities")

    def read(self):
        while b := os.read(self.p.stdout.fileno(), 4096):
            with self.lock:
                self.text += b
                self.all += b
                self.lock.notify()

    def until(self, what, wait):
        end = time.time() + wait
        with self.lock:
            while what not in self.text:
                if time.time() > end or self.p.poll() is not None:
                    raise Exception(f"no {what!r} within {wait} s: {self.text[-1500:].decode(errors='replace')} {open(self.d + '/qemu.err').read()[-300:]}")
                self.lock.wait(1)
            t, self.text = self.text.split(what, 1)
            return t.replace(b"\r", b"").decode(errors="replace")

    def sh(self, cmd, wait=90):
        self.k = getattr(self, "k", 0) + 1
        self.p.stdin.write(f"{cmd}\necho \"=\"{self.k}=\n".encode())
        self.p.stdin.flush()
        return self.until(f"={self.k}=".encode(), wait).strip()

    def qmp(self, c, **a):
        self.qf.write(json.dumps({"execute": c, "arguments": a}) + "\n")
        self.qf.flush()
        while True:
            r = json.loads(self.qf.readline())
            if "return" in r or "error" in r:
                assert "return" in r, r
                return r["return"]

    def cable(self, n, on):
        if on:
            self.ports[n].shut()
        self.qmp("set_link", name=f"n{n}", up=on)

    def end(self):
        self.p.kill()
        self.p.wait()


tests, failures = [], 0


def test(f):
    tests.append(f)
    return f


def check(ok, what, m=None):
    global failures
    if not ok:
        failures += 1
        print(f"  FAIL: {what}")
        if m and not getattr(m, "told", False):  # once a machine: the rest follows from it
            m.told = True
            print("   ", m.sh("net-join state; tail -n 20 /run/log; cat /run/net-join.watch; ip addr show; ip -4 route; ip neigh; dmesg | tail -n 8").replace("\n", "\n    "))
    return ok


def fresh(m, how="static", one=None, two=None, blocks=0):
    """Two sockets apart, as the unit runs before: eth0 by its settings, eth1 the emergency port."""
    m.sh("unjoin; for i in eth0 eth1; do net-addr down $i; done; rm -rf /run/*; ln -s . /run/con-ng; rm -rf /etc/no-module /var/lib/con-ng/*; : > /run/log")
    m.sh(f"echo {how} > /etc/eth0; set-net {how}")
    for p, n in zip(m.ports, (one, two)):
        p.put(n)
        p.blocks = blocks
        m.cable(p.n, True)
    m.sh("for i in eth0 eth1; do net-addr up $i; done; sleep 3")
    for p in m.ports:
        p.seen.clear()


def apart(m, what):
    """eth0 on its settings, eth1 with its own MAC address, no bond0, no driver."""
    s = m.sh("ls /sys/class/net; cat /sys/class/net/eth0/address /sys/class/net/eth1/address; lsmod; ip addr show eth0; ls /run/net-join.busy 2>/dev/null")
    return check("bond" not in s and "02:00:00:00:00:10\n02:00:00:00:00:11" in s and "192.0.2.10/24" in s and "busy" not in s, f"{what}: not apart: {s}", m)


def left(port, unit="192.0.2.10"):
    """The frames that left by a port with eth0's MAC address, but the driver's own."""
    return [f.hex() for _, f in port.seen if f[6:12] == MAC[0] and f[:3] != b"\x01\x80\xc2"]


@test
def failover(m):
    a = Net()
    fresh(m, "static", a, a, blocks=2)
    check(a.reaches("192.0.2.10"), "before", m)
    t = m.sh(f"{FAST} join failover; echo rc $?; net-join state")
    check("rc 0" in t and "result=ok" in t and "joined=yes" in t, f"up: {t}", m)
    v = m.sh("cd /sys/class/net/bond0/bonding; for f in mode miimon updelay downdelay fail_over_mac num_grat_arp arp_interval primary; do echo $f $(cat $f); done; cd /")
    check(v == "mode active-backup 1\nmiimon 100\nupdelay 0\ndowndelay 0\nfail_over_mac none 0\nnum_grat_arp 3\narp_interval 0\nprimary", f"the values: {v}")
    check(m.sh("cat /sys/class/net/eth0/address /sys/class/net/eth1/address /sys/class/net/bond0/address") == "\n".join(["02:00:00:00:00:10"] * 3), "MAC addresses", m)
    check(a.reaches("192.0.2.10"), "joined", m)
    t = m.sh(f"{FAST} net-join test; net-join state", 120)
    check("eth0=answers 192.0.2.1 02:00:00:00:00:fe" in t and "eth1=answers 192.0.2.1 02:00:00:00:00:fe" in t and "active=eth0" in t, f"test: {t}", m)
    m.cable(0, False)
    check(a.reaches("192.0.2.10", 5), "eth0's cable out", m)
    m.cable(0, True)
    time.sleep(3)
    check("active=eth1" in m.sh("net-join state"), "it swings back by itself", m)
    m.cable(1, False)
    check(a.reaches("192.0.2.10", 5), "eth1's cable out", m)
    m.cable(1, True)
    m.sh("unjoin")
    apart(m, "down")
    check(a.reaches("192.0.2.10", 6), "apart again", m)


@test
def quiet_while_joining(m):
    a = Net()
    fresh(m, "static", a, a)
    m.sh("CON_NG_JOIN_TREE_WAIT=8 join failover > /dev/null 2>&1 &")
    n, before = 0, []
    for _ in range(40):  # eth1 in, eth0 still carrying
        so_far = left(m.ports[1])
        s = m.sh("cat /sys/class/net/bond0/bonding/slaves /sys/class/net/bond0/bonding/mii_status 2>/dev/null; ip -4 addr show eth0 | grep -c 192.0.2.10")
        if re.match(r"eth1\s*\nup\n1", s):
            n, before = n + 1, so_far
            a.ask("192.0.2.10", m.ports[1])
            check(a.reaches("192.0.2.10", 4), "eth0 no longer carries the network while eth1 is joining", m) if n == 2 else None
        elif n:
            break
        time.sleep(0.3)
    check(n >= 3, f"the test saw the time between only {n} times")
    m.sh("while [ -e /run/net-join.busy ]; do sleep 1; done")
    check(not before, f"frames by eth1 with eth0's address before step 4: {before[:4]}")
    check(a.reaches("192.0.2.10", 5), "joined", m)


@test
def at_a_start(m):
    a, b = Net(), Net(mac="0200000000fd")
    fresh(m, "static", a, b)
    m.cable(0, False)
    m.sh("for i in eth0 eth1; do net-addr down $i; done")
    t = time.time()
    m.sh(f"join failover start")
    check(time.time() - t < 8, f"a start took {time.time() - t:.0f} s")
    check("active=eth1" in m.sh("sleep 4; net-join state"), "one cable: not by eth1", m)
    m.cable(0, True)
    m.sh("sleep 3; net-join watch; sleep 3; net-join watch")
    check("active=eth0" in m.sh("net-join state") and a.reaches("192.0.2.10"), "eth0 not made the active one after a start", m)
    # eth1 in the same network works: eth0's cable, days later, does not move the unit (its port would be shut).
    fresh(m, "static", a, a, blocks=20)
    m.sh(f"echo '{A_GW}' > /var/lib/con-ng/network.gateway")
    m.cable(0, False)
    m.sh("for i in eth0 eth1; do net-addr down $i; done; join failover start; sleep 20")
    rounds_of(m, 30)
    there(m, "one cable, the known gateway", "eth1")
    m.cable(0, True)
    rounds_of(m, 40)
    there(m, "eth0's cable days later", "eth1")
    check(a.reaches("192.0.2.10"), "not reachable by eth1", m)


@test
def undone_from_each_step(m):
    a = Net()
    # Killed at the n-th program it starts that changes something, for each n.
    m.sh(r"""for p in ip modprobe net-addr; do [ -e /bin/$p.real ] || { mv /bin/$p /bin/$p.real; [ $p != ip ] || ln -sf busybox /bin/ip; }; done
cat > /bin/step <<'E'
#!/bin/sh
p=${0##*/}; if [ -s /run/die ] && [ -s /run/net-join.busy ]; then case "$*" in *" show"*|dynamic*) ;; *)
 n=$(cat /run/die); n=$((n-1)); echo $n > /run/die; if [ $n -le 0 ]; then rm /run/die; echo "$p $*" > /run/died; read -r k x < /run/net-join.busy; kill -9 $k $PPID; exit 1; fi ;; esac; fi
if [ $p = ip ]; then exec busybox ip "$@"; else exec /bin/$p.real "$@"; fi
E
chmod 755 /bin/step; for p in ip modprobe net-addr; do rm -f /bin/$p; ln -s step /bin/$p; done""")
    try:
        for mode in ("failover", "lacp"):
            for n in range(1, 40):
                fresh(m, "static", a, a)
                m.sh(f"echo {n} > /run/die; CON_NG_JOIN_TREE_WAIT=1 join {mode} > /dev/null 2>&1; rm -f /run/die")
                died = m.sh("cat /run/died 2>/dev/null")
                if not died:
                    check(n > 6, f"only {n} steps")
                    break
                rc = m.sh("CON_NG_JOIN_TREE_WAIT=1 net-join check; echo $?").split("\n")[-1]
                check(rc == "0", f"check after '{died}': {rc}")
                if not apart(m, f"{mode}, killed at step {n} ({died})"):
                    break
                check(a.reaches("192.0.2.10", 5), f"{mode}, killed at step {n} ({died}): not reachable", m)
            print(f"  {mode}: killed at each of {n - 1} steps")
    finally:
        m.sh("for p in modprobe net-addr; do mv -f /bin/$p.real /bin/$p; done; rm -f /bin/ip; ln -s busybox /bin/ip; rm -f /bin/ip.real /bin/step")


@test
def what_fails(m):
    a = Net()
    fresh(m, "static", a, a)
    m.sh("rmmod bonding 2>/dev/null; touch /etc/no-module")
    t = m.sh(f"{FAST} join failover; echo rc $?; net-join state")
    check("rc 1" in t and "result=failed the kernel's bonding driver could not be loaded" in t, f"no module: {t}")
    apart(m, "no module")
    m.sh("rm /etc/no-module")
    # A value that does not hold: the script is given one the driver does not take.
    m.sh("sed 's/value miimon 100/value miimon -7/' /bin/net-join > /bin/nj2; chmod 755 /bin/nj2")
    t = m.sh(f"{FAST} NJ=nj2 join failover; echo rc $?; net-join state")
    check("rc 1" in t and "the driver did not take miimon -7 (it has '0')" in t, f"a value: {t}")
    apart(m, "a value does not hold")
    # A member that is refused: one that is up (the kernel says so).
    m.sh("sed 's/set \"$1\" down/set \"$1\" up/' /bin/net-join > /bin/nj3; chmod 755 /bin/nj3")
    t = m.sh(f"{FAST} NJ=nj3 join failover; echo rc $?; net-join state")
    check("rc 1" in t and "could not be made a member of the bond" in t, f"a member refused: {t}")
    apart(m, "a member refused")
    # Stopped: check lets it be for a while, then takes all apart.
    m.sh("CON_NG_JOIN_TREE_WAIT=300 join failover > /dev/null 2>&1 &")
    time.sleep(4)
    check(m.sh("net-join check; echo $?") == "1", "check while it works")
    m.sh("CON_NG_JOIN_LONG=2 net-join check")
    apart(m, "stopped")
    check("did not come to an end" in m.sh("net-join state; cat /run/log"), "stopped, and not said")
    m.sh("rm /usr/lib/con-ng/joins-1")
    check(m.sh("join failover; echo $?").endswith("3"), "a board that does not join")
    m.sh("touch /usr/lib/con-ng/joins-1")
    apart(m, "a board that does not join")


@test
def one_cable(m):
    a = Net()
    fresh(m, "static", a, None)
    m.cable(1, False)
    t = m.sh(f"CON_NG_JOIN_LINK_WAIT=2 join failover; CON_NG_JOIN_LINK_WAIT=4 {FAST} net-join test; net-join state")
    check("eth0=answers" in t and "eth1=nolink" in t and "active=eth0" in t, f"one cable: {t}", m)
    check(a.reaches("192.0.2.10", 5), "one cable: not reachable", m)


@test
def other_network(m):
    """C1: eth1's cable is in a network without the gateway."""
    a, b = Net(pings=False), Net(gw="198.51.100.1", mac="0200000000aa", gw6="fe80::77")
    fresh(m, "static", a, b)
    t = m.sh(f"{FAST} join failover; {FAST} net-join test; net-join known; net-join state", 120)
    check("eth0=answers 192.0.2.1" in t and "eth1=silent" in t and "active=eth0" in t, f"another network: {t}", m)
    # eth0's switch restarts: eth1 takes over, eth0 comes back: the unit finds back.
    m.cable(0, False)
    m.sh("sleep 5")
    check("active=eth1" in m.sh("net-join state"), "eth1 did not take over", m)
    m.cable(0, True)
    t = m.sh(f"for i in $(seq 40); do {FAST} net-join watch; sleep 1; done; cat /run/log", 120)
    check("active=eth0" in m.sh("net-join state") and a.reaches("192.0.2.10"), f"it does not find back: {t}", m)
    check(t.count("eth0 has a link, and by eth1") == 1, f"the changes: {t}")
    # A different device with the same address.
    b2 = Net(mac="0200000000bb")
    fresh(m, "static", a, b2)
    t = m.sh(f"{FAST} join failover; {FAST} net-join test; net-join state", 120)
    check("eth0=answers 192.0.2.1 02:00:00:00:00:fe" in t and "eth1=other 192.0.2.1 02:00:00:00:00:bb" in t and "active=eth0" in t, f"a different device: {t}", m)


@test
def only_ipv6_answers(m):
    a = Net()
    a.gw = ip4("192.0.2.99")
    fresh(m, "static", a, a)
    t = m.sh(f"{FAST} join failover; {FAST} net-join test; net-join state", 120)
    check("eth0=answers fe80::1" in t and "eth1=answers fe80::1" in t, f"IPv6's gateway alone: {t}", m)


@test
def no_gateway(m):
    a = Net()
    fresh(m, "lone", a, a)
    t = m.sh(f"{FAST} join failover; {FAST} net-join test; net-join watch; net-join state", 60)
    check("eth0=links" in t and "eth1=links" in t and "watch=links" in t, f"no gateway: {t}", m)


@test
def dhcp_starts(m):
    """S1: a start with eth1 in a network without DHCP, and in one with another server."""
    for name, b in (("without DHCP", Net(gw="198.51.100.1", mac="0200000000aa", gw6="fe80::77")),
                    ("with another server", Net(gw="198.51.100.1", mac="0200000000aa", gw6="fe80::77", dhcp="198.51.100.50"))):
        a = Net(dhcp="192.0.2.10")
        fresh(m, "dhcp", a, b)
        m.sh("echo '192.0.2.1 02:00:00:00:00:fe' > /var/lib/con-ng/network.gateway")
        # eth0's port takes long, as with spanning tree: the first lease comes by eth1, if at all.
        m.cable(0, False)
        m.sh("for i in eth0 eth1; do net-addr down $i; done; join failover start; sleep 4")
        m.ports[0].blocks = 6
        m.cable(0, True)
        t0 = time.time()
        while time.time() - t0 < 400 and not a.reaches("192.0.2.10", 1):
            m.sh(f"{FAST} net-join watch; sleep 1")
        check(time.time() - t0 < 400, f"a start, eth1 {name}: not reachable by eth0", m)
        print(f"  eth1 {name}: reachable after {time.time() - t0:.0f} s")
        if time.time() - t0 > 40:  # (slower than one try)
            print("   ", m.sh("cat /run/log /run/net-join.state /run/net-join.watch /run/net-lease.*; dmesg | tail -n 12; ps | grep '[u]dhcpc'").replace("\n", "\n    "))
        # And eth1 in use with eth0 linked: silence, or the wrong gateway, sends it back.
        m.sh("echo eth1 > /sys/class/net/bond0/bonding/active_slave; net-addr renew bond0; sleep 3")
        t0 = time.time()
        while time.time() - t0 < 400 and not a.reaches("192.0.2.10", 1):
            m.sh(f"{FAST} net-join watch; sleep 1")
        check(time.time() - t0 < 400, f"in service, eth1 {name}: not back on eth0", m)


def rounds_of(m, seconds):
    """As console-sync does it: a look every 10 s."""
    end = time.time() + seconds
    while time.time() < end:
        t = time.time()
        m.sh(f"{FAST} net-join watch", 120)
        time.sleep(max(0, 10 - (time.time() - t)))


def there(m, what, active="eth0", gw="192.0.2.1"):
    s = m.sh("net-join state; ip -4 route")
    return check(f"active={active}" in s and f"default via {gw} dev bond0" in s, f"{what}: {s}", m)


KNOWN = "cat /var/lib/con-ng/network.gateway"
A_GW, B_GW = "192.0.2.1 02:00:00:00:00:fe", "198.51.100.1 02:00:00:00:00:aa"


def two_networks(dhcp):
    return (Net(dhcp="192.0.2.10" if dhcp else None),
            Net(gw="198.51.100.1", mac="0200000000aa", gw6="fe80::77", dhcp="198.51.100.50") if dhcp else Net(mac="0200000000bb"))


@test
def nobody_answers(m):
    """The tries come at 1, 2 and 4 pauses, never faster; a new router is said, and known only once confirmed."""
    a, b = Net(), Net()
    fresh(m, "static", a, b)
    m.sh(f"{FAST} join failover; net-join known")
    check(m.sh(KNOWN).startswith(A_GW), "the gateway is not known", m)
    rounds_of(m, 20)
    a.alive = b.alive = False
    t0 = int(m.sh("cut -d. -f1 /proc/uptime"))
    rounds_of(m, 620)
    at = [int(x) for x in m.sh("grep 'is tried' /run/log | cut -d' ' -f1").split()]
    gaps = [y - x for x, y in zip(at, at[1:])]
    check(at and 60 <= at[0] - t0 <= 125, f"first tried {at and at[0] - t0} s after the silence began", m)
    check(len(gaps) >= 2 and 59 <= gaps[0] <= 85 and 119 <= gaps[1] <= 145 and all(g >= 239 for g in gaps[2:]), f"pauses: {gaps}", m)
    print(f"  tried after {at and at[0] - t0} s, pauses {gaps}")
    # The router is replaced: another MAC address by both.
    a.mac = b.mac = bytes.fromhex("0200000000cc")
    a.alive = b.alive = True
    rounds_of(m, 60)
    s = m.sh("net-join state")
    check("active=eth0" in s and "watch=other eth0" in s and "foreign=192.0.2.1 02:00:00:00:00:cc eth0" in s, f"a new router: {s}", m)
    check(m.sh(KNOWN).startswith(A_GW) and a.reaches("192.0.2.10"), "a new router is known by itself, or the unit is not reachable", m)
    check(m.sh("grep -c 'is not the known gateway' /run/log") == "1", "a new router is not said once", m)
    m.sh("net-join known")
    rounds_of(m, 10)
    s = m.sh(f"{KNOWN}; net-join state")
    check("192.0.2.1 02:00:00:00:00:cc" in s and "watch=answers eth0" in s and "foreign=1" not in s, f"confirmed: {s}", m)


@test
def silent_switch(m):
    """What failover by the gateway is for: eth0's switch has its link, but nothing comes through."""
    a = Net()
    fresh(m, "static", a, a)
    m.sh(f"{FAST} join failover; net-join known")
    rounds_of(m, 30)
    m.ports[0].opens = time.time() + 100000
    t0 = time.time()
    while time.time() - t0 < 200 and "active=eth0" in m.sh("net-join state"):
        rounds_of(m, 10)
    print(f"  by eth1 after {time.time() - t0:.0f} s")
    there(m, "eth1 has the known gateway", "eth1")
    check(time.time() - t0 < 140 and a.reaches("192.0.2.10"), "not reachable by eth1", m)
    m.ports[0].opens = 0
    rounds_of(m, 60)
    there(m, "it stays where it works", "eth1")


@test
def cable_lost_in_a_round(m):
    """eth0's cable goes while a round is at work: its answer is not taken for eth1's in the next one."""
    a, b = two_networks(False)
    fresh(m, "static", a, b)
    m.sh(f"{FAST} join failover; {FAST} net-join test; net-join known", 200)
    m.sh(f"{FAST} net-join watch; sleep 9; {FAST} net-join watch; sleep 9")
    # The round stops for a while after it has looked: "good" is written down slowly.
    m.sh("sed 's/^        put watch \"answers $a\"/        sleep 4\\n&/' /bin/net-join > /bin/njslow; chmod 755 /bin/njslow; cmp -s /bin/njslow /bin/net-join && echo same > /run/log")
    m.sh(f"{FAST} njslow watch > /dev/null 2>&1 &")
    time.sleep(1.5)
    m.cable(0, False)
    m.sh("sleep 5")
    check("active=eth1" in m.sh("net-join state") and " eth0 " in m.sh("cat /run/net-join.watch"), f"the round's memory: {m.sh('cat /run/net-join.watch /run/log')}", m)
    m.sh(f"{FAST} net-join watch; sleep 9; {FAST} net-join watch")
    s = m.sh("net-join state")
    check("answers eth1" not in s and "eth1=answers" not in s, f"eth0's answer taken for eth1's: {s}", m)


@test
def silence_after_an_old_answer(m):
    """I2: an entry the kernel has held for long: the minute counts from the first question all the same."""
    a = Net()
    fresh(m, "static", a, a)
    m.sh(f"{FAST} join failover; net-join known; {FAST} net-join watch")
    time.sleep(100)  # nobody asked: the last answer is older than the minute
    a.alive = False
    t0 = time.time()
    rounds_of(m, 40)
    check("is tried" not in m.sh("cat /run/log"), "eth1 is tried at the first question", m)
    a.alive = True
    rounds_of(m, 60)
    check("is tried" not in m.sh("cat /run/log"), "a silence of 40 s", m)
    there(m, "a silence of 40 s")


def away_and_back(m, dhcp, how):
    """C1, C2: eth0's network is in trouble, eth1 is in one with a gateway of its own."""
    a, b = two_networks(dhcp)
    fresh(m, "dhcp" if dhcp else "static", a, b)
    m.sh(f"{FAST} join failover; sleep 3; {FAST} net-join test; net-join known", 200)
    rounds_of(m, 20)
    check(m.sh(KNOWN).split("\n")[0] == A_GW, f"known: {m.sh(KNOWN)}", m)
    there(m, "joined")
    if how == "router":  # its router is away, the link is there
        a.alive = False
        rounds_of(m, 200)
        there(m, "eth0's router away: not on eth0")
    else:  # the cable, or the switch without power; its router comes later than the switch
        a.alive = False
        m.cable(0, False)
        rounds_of(m, 60)
        # The DHCP client asks again meanwhile, as at the half of its lease.
        m.sh("[ ! -s /var/run/udhcpc.bond0.pid ] || kill -USR1 $(cat /var/run/udhcpc.bond0.pid); sleep 5")
        there(m, "eth0's cable out: the lease or the gateway changed", "eth1")
        if dhcp:
            check("192.0.2.10/24" in m.sh("ip addr show bond0") and "its lease is not taken" in m.sh("cat /run/log"), "another server's lease", m)
        m.cable(0, True)
        rounds_of(m, 20)
        there(m, "eth0's cable in again: not back at once")
        rounds_of(m, 150)
    check(m.sh(KNOWN).split("\n")[0] == A_GW, f"made known by itself: {m.sh(KNOWN)}", m)
    a.alive = True
    t0 = time.time()
    while time.time() - t0 < 120 and not a.reaches("192.0.2.10", 1):
        rounds_of(m, 5)
    check(time.time() - t0 < 60, f"{time.time() - t0:.0f} s until it is reachable again", m)
    print(f"  reachable {time.time() - t0:.0f} s after the router is back")
    rounds_of(m, 100)
    there(m, "at the end")
    said = m.sh("grep -c 'is not the known gateway' /run/log")
    check(int(said) <= 1, f"the foreign gateway was said {said} times", m)


@test
def router_away_dhcp(m):
    away_and_back(m, True, "router")


@test
def router_away_same_address(m):
    away_and_back(m, False, "router")


@test
def cable_out_dhcp(m):
    away_and_back(m, True, "cable")


@test
def cable_out_same_address(m):
    away_and_back(m, False, "cable")


@test
def server_by_eth1_refuses(m):
    """A server in eth1's network says no to the unit's address (NAK): the lease stays while it is valid."""
    a, b = two_networks(True)
    b.naks = True
    fresh(m, "dhcp", a, b)
    m.sh(f"{FAST} join failover; sleep 3; net-join known")
    there(m, "joined")
    m.cable(0, False)
    rounds_of(m, 10)
    m.sh("kill -USR1 $(cat /var/run/udhcpc.bond0.pid); sleep 8")
    there(m, "after the refusal", "eth1")
    check("192.0.2.10/24" in m.sh("ip addr show bond0"), "the address went", m)
    m.cable(0, True)
    rounds_of(m, 20)
    there(m, "eth0 again")
    check(a.reaches("192.0.2.10"), "not reachable", m)


@test
def test_with_dhcp(m):
    """I3: each socket judged by its own answer, right after the joining, with two DHCP servers."""
    a, b = two_networks(True)
    fresh(m, "dhcp", a, b)
    t = m.sh(f"{FAST} join failover; {FAST} net-join test; net-join state", 200)
    check(f"eth0=answers {A_GW}" in t and "eth1=silent" in t and "active=eth0" in t, f"test: {t}", m)
    there(m, "after the test")
    check(a.reaches("192.0.2.10"), "not reachable", m)
    # One network behind both.
    fresh(m, "dhcp", a, a)
    t = m.sh(f"{FAST} join failover; {FAST} net-join test; net-join state", 200)
    check(f"eth0=answers {A_GW}" in t and f"eth1=answers {A_GW}" in t and "active=eth0" in t, f"one network: {t}", m)


@test
def advertisements_and_routes(m):
    """IPv6 by router advertisement, and a static route: eth1's network leaves nothing behind."""
    a, b = two_networks(True)
    a.prefix, b.prefix = "2001:db8:a::", "2001:db8:b::"
    fresh(m, "auto", a, b)
    m.sh(f"{FAST} join failover; {FAST} net-join test; net-routes /run/net/routes; net-join known", 200)
    look = "ip -6 addr show dev bond0; ip -6 route; ip -4 route"
    def own(what):
        s = m.sh(look)
        check("2001:db8:a:" in s and "default via fe80::1 dev bond0" in s and "203.0.113.0/24 via 192.0.2.254 dev bond0" in s and "2001:db8:b:" not in s and "fe80::77" not in s, f"{what}: {s}", m)
    own("joined")
    m.cable(0, False)
    rounds_of(m, 20)
    there(m, "eth0's cable out", "eth1")
    check("203.0.113.0/24 via 192.0.2.254" in m.sh(look), "the static route went", m)
    m.cable(0, True)
    rounds_of(m, 30)
    there(m, "eth0 again")
    own("eth0 again")


@test
def confirmed_by_eth1(m):
    """Nothing known, eth0 without a cable: a person confirms on eth1, and that gateway is the known one."""
    a = Net()
    fresh(m, "static", None, a)
    m.cable(0, False)
    m.sh(f"rm -f /run/net-join.trust; CON_NG_JOIN_LINK_WAIT=2 {FAST} join failover; CON_NG_JOIN_LINK_WAIT=2 {FAST} net-join test", 200)
    rounds_of(m, 20)
    check(m.sh(KNOWN + " 2>/dev/null") == "" and "watch=other eth1" in m.sh("net-join state"), "known by itself", m)
    m.sh("net-join known")
    rounds_of(m, 10)
    check(m.sh(KNOWN).startswith(A_GW) and "watch=answers eth1" in m.sh("net-join state"), "not known after the confirmation", m)


@test
def another_change_by_eth1(m):
    """N1: a change of something else is confirmed while eth1 is used, with another device at the gateway's address there."""
    a, b = two_networks(False)
    fresh(m, "static", a, b)
    m.sh(f"{FAST} join failover; {FAST} net-join test", 200)
    # The first confirmation comes with eth0's cable out already: what eth0 taught before the joining is kept.
    m.cable(0, False)
    rounds_of(m, 20)
    there(m, "eth0's cable out", "eth1")
    m.sh("net-join known")
    check(m.sh(KNOWN).split("\n")[0] == A_GW, f"first confirmed by eth1: {m.sh(KNOWN)}", m)
    m.sh("net-join known; rm -f /run/net-join.trust; net-join known")
    check(m.sh(KNOWN).split("\n")[0] == A_GW and "02:00:00:00:00:bb" not in m.sh(KNOWN), f"confirmed by eth1: {m.sh(KNOWN)}", m)
    m.cable(0, True)
    rounds_of(m, 60)
    there(m, "eth0's cable in again")
    check(a.reaches("192.0.2.10"), "not reachable in its own network", m)
    # The router learnt anew by a person's word: only the device that was shown, by the socket that is used.
    m.cable(0, False)
    rounds_of(m, 40)
    check("foreign=192.0.2.1 02:00:00:00:00:bb eth1" in m.sh("net-join state"), "the other device is not said", m)
    for wrong in ("192.0.2.1 02:00:00:00:00:cc eth1", "192.0.2.1 02:00:00:00:00:bb eth0", "192.0.2.9 02:00:00:00:00:bb eth1"):
        s = m.sh(f"net-join learn {wrong}; net-join state; {KNOWN}", 120)
        check("learnt=no " in s and A_GW in s, f"learnt, though it is not there: {wrong}: {s}", m)
    s = m.sh(f"net-join learn 192.0.2.1 02:00:00:00:00:bb eth1; net-join state; {KNOWN}", 120)
    check("learnt=no " not in s and "foreign=1" not in s and A_GW not in s and "192.0.2.1 02:00:00:00:00:bb" in s, f"learnt: {s}", m)
    m.cable(0, True)
    rounds_of(m, 40)
    there(m, "eth0's cable in, eth1's router the known one", "eth1")
    check("watch=answers eth1" in m.sh("net-join state") and b.reaches("192.0.2.10"), "not reachable by eth1", m)


@test
def confirmed_without_a_gateway(m):
    """N1b: a change is confirmed while no gateway is there, or only IPv6's: the known router stays, and no foreign one takes its place."""
    # Only IPv6's is heard: many routers have fe80::1 with one MAC address in every network they serve.
    a, b = two_networks(True)
    fresh(m, "dhcp", a, b)
    m.sh(f"{FAST} join failover; {FAST} net-join test; net-join known", 200)
    rounds_of(m, 20)
    check(A_GW in m.sh(KNOWN), "the gateway is not known", m)
    server, a.dhcp = a.dhcp, None
    m.sh("net-addr down bond0; ip link set bond0 up; net-addr up bond0; sleep 5", 120)
    check("192.0.2." not in m.sh("ip -4 addr show dev bond0; ip -4 route"), "still a lease", m)
    m.sh("ip -6 route add default via fe80::1 dev bond0; net-join known", 60)
    check(A_GW in m.sh(KNOWN), f"only IPv6's was heard: {m.sh(KNOWN)}", m)
    # Nothing is heard at all.
    m.sh("ip -6 route del default via fe80::1 dev bond0; net-join known", 60)
    check(A_GW in m.sh(KNOWN), f"nothing was heard: {m.sh(KNOWN)}", m)
    # eth0's cable out: a second confirmation with a foreign network by eth1.
    m.cable(0, False)
    rounds_of(m, 60)
    m.sh("net-join known", 60)
    k = m.sh(KNOWN)
    check(A_GW in k and B_GW not in k, f"the foreign router: {k}", m)
    a.dhcp = server
    m.cable(0, True)
    end, ok = time.time() + 240, False
    while time.time() < end and not ok:
        rounds_of(m, 10)
        ok = a.reaches("192.0.2.10", 1)
    check(ok, "eth0 is well again: not reachable in its own network after 240 s", m)
    there(m, "eth0 well again")


@test
def virtual_router(m):
    """VRRP: another router takes over the virtual address; HSRP's second one on eth1 is learnt at the confirmation."""
    a = Net(mac="00005e000107")
    fresh(m, "static", a, a)
    m.sh(f"{FAST} join failover; {FAST} net-join test; net-join known", 200)
    rounds_of(m, 20)
    check("watch=answers eth0" in m.sh("net-join state") and "00:00:5e:00:01:07" in m.sh(KNOWN), "a virtual router", m)
    a, b = Net(mac="00000c07ac01"), Net(mac="00000c07ac02")
    fresh(m, "static", a, b)
    m.sh(f"{FAST} join failover; {FAST} net-join test; net-join known", 200)
    k = m.sh(KNOWN)
    check("ac:01" in k and "ac:02" in k, f"two virtual addresses: {k}", m)
    # Another change is confirmed later, after a start (nothing of the test is left), and then while nobody answers.
    m.sh("rm -f /run/net-join.other; net-join known")
    check(sorted(m.sh(KNOWN).split("\n")) == sorted(k.split("\n")), f"confirmed again: {m.sh(KNOWN)}", m)
    a.alive = b.alive = False
    m.sh("net-join known")
    check("ac:01" in m.sh(KNOWN), f"confirmed while the router is silent: {m.sh(KNOWN)}", m)
    a.alive = b.alive = True
    m.cable(0, False)
    rounds_of(m, 30)
    check("watch=answers eth1" in m.sh("net-join state"), "the second virtual address is not known", m)


@test
def lock_not_inherited(m):
    """I5: what a watch starts does not keep its lock."""
    a, b = two_networks(True)
    a.alive = False  # (its lease is to be another one's: asked for anew below)
    fresh(m, "dhcp", a, b)
    a.alive = True
    m.sh(f"{FAST} join failover; sleep 3; net-join known; echo eth1 > /sys/class/net/bond0/bonding/active_slave; echo '- 0' > /run/net-lease.bond0")
    m.sh(f"{FAST} net-join watch; sleep 9; {FAST} net-join watch; sleep 1")
    s = m.sh("(exec 9> /run/net-join.lock; flock -n 9 && echo free || echo held); for p in $(pidof udhcpc) $(pidof ping) $(pidof ping6); do ls -l /proc/$p/fd; done")
    check(s.startswith("free") and "net-join.lock" not in s, f"the lock: {s}", m)
    there(m, "back on eth0")
    # up and down wait for a watch that is at work, not for ever.
    m.sh("(exec 9> /run/net-join.lock; flock -n 9; sleep 6) & sleep 1")
    t0 = time.time()
    m.sh("unjoin")
    check(4 < time.time() - t0 < 40, f"down beside a watch: {time.time() - t0:.0f} s")


@test
def killed_while_dhcp(m):
    """up is killed while bond0's DHCP client asks and nobody answers."""
    a = Net(dhcp="192.0.2.10")
    fresh(m, "dhcp", a, a)
    a.dhcp = None
    m.sh("CON_NG_JOIN_TREE_WAIT=1 join failover > /dev/null 2>&1 &")
    for _ in range(100):
        if "bond0" in m.sh("ps | grep '[u]dhcpc'"):
            break
        time.sleep(0.3)
    a.dhcp = ip4("192.0.2.10")
    m.sh("read -r k x < /run/net-join.busy; kill -9 $k; net-join check; sleep 8")
    check(m.sh("ps | grep '[u]dhcpc' | grep -c bond0") == "0", "bond0's client goes on", m)
    apart(m, "killed while bond0 comes up")
    check(a.reaches("192.0.2.10", 5), "not reachable", m)


@test
def release_fails(m):
    """M1: eth0 cannot be released by its name. M2: an empty mark is not for ever."""
    a = Net()
    fresh(m, "static", a, a)
    m.sh(f"{FAST} join failover")
    m.sh("sed 's/! member eth0 || { echo -eth0/! member eth0 || { echo -ethX/' /bin/net-join > /bin/nj5; chmod 755 /bin/nj5; cmp -s /bin/nj5 /bin/net-join && echo same; set-net static; nj5 down")
    apart(m, "release of eth0 failed")
    check(a.reaches("192.0.2.10", 5), "not reachable", m)
    m.sh(f"{FAST} join failover; set-net static; : > /run/net-join.busy; net-join check")
    apart(m, "an empty mark")


@test
def change_of_mode(m):
    a = Net()
    fresh(m, "static", a, a)
    m.sh(f"{FAST} join failover")
    t = m.sh(f"{FAST} join lacp; echo rc $?; net-join state")
    check("rc 0" in t and "mode=lacp" in t and a.reaches("192.0.2.10", 8), f"failover to LACP: {t}", m)


@test
def lacp_left(m):
    """I4: LACP, no switch that answers, eth1 in another network: eth0 alone within some minutes if
    the unit is not reachable; it stays if it is."""
    a, b = Net(), Net(gw="198.51.100.1", mac="0200000000aa", gw6="fe80::77")
    for start in ("", "start"):
        fresh(m, "static", a, b)
        m.sh(f"{FAST} join lacp {start}; {FAST} net-join test; net-join known; echo '{A_GW}' > /var/lib/con-ng/network.gateway", 200)
        # Its choice falls on eth1: eth0's switch restarts.
        m.cable(0, False)
        rounds_of(m, 10)
        m.cable(0, True)
        t0 = time.time()
        while time.time() - t0 < 300 and not a.reaches("192.0.2.10", 1):
            rounds_of(m, 10)
        print(f"  reachable by eth0 after {time.time() - t0:.0f} s, {'joined' if 'joined=yes' in m.sh('net-join state') else 'taken apart'}")
        check(time.time() - t0 < 200, "LACP: not reachable by eth0", m)
    # No switch answers, but the gateway does: it is left alone.
    fresh(m, "static", a, a)
    m.sh(f"{FAST} join lacp; {FAST} net-join test; net-join known", 200)
    rounds_of(m, 120)
    check("joined=yes" in m.sh("net-join state") and a.reaches("192.0.2.10"), "LACP that works is taken apart", m)
    # Nobody at all: apart, said, and eth0's own again.
    a.alive = False
    rounds_of(m, 160)
    s = m.sh("net-join state; ls /run/net-join.undone")
    check("result=failed the switch does not answer by LACP" in s and "undone" in s, f"LACP, nobody: {s}", m)
    a.alive = True
    apart(m, "LACP taken apart")
    check(a.reaches("192.0.2.10"), "not reachable", m)


@test
def lacp_silent_switch(m):
    a = Net()
    fresh(m, "static", a, a)
    t = m.sh(f"{FAST} join lacp; echo rc $?; sleep 2; net-join state", 60)
    check("rc 0" in t and "partner=no\ngroup=apart" in t, f"lacp: {t}", m)
    v = m.sh("cd /sys/class/net/bond0/bonding; for f in mode miimon lacp_rate xmit_hash_policy min_links; do echo $f $(cat $f); done; cd /")
    check(v == "mode 802.3ad 4\nmiimon 100\nlacp_rate slow 0\nxmit_hash_policy layer2+3 2\nmin_links 0", f"lacp's values: {v}")
    check(a.reaches("192.0.2.10", 6), "lacp, a switch that is silent: not reachable", m)
    m.sh("unjoin")
    apart(m, "lacp undone")
    # Undone while it still waits.
    m.sh("CON_NG_JOIN_TREE_WAIT=300 join lacp > /dev/null 2>&1 &")
    time.sleep(5)
    m.sh("CON_NG_JOIN_LONG=1 net-join check")
    apart(m, "lacp undone while it waits")


@test
def cost(m):
    """What joined sockets cost in memory: the first time only, for what a removed module held is
    given back lazily by the kernel."""
    a = Net()
    fresh(m, "static", a, a)
    m.sh("mem() { echo 3 > /proc/sys/vm/drop_caches; sleep 5; echo 3 > /proc/sys/vm/drop_caches; sleep 1; awk '/^MemFree/ {f = $2} END {print f}' /proc/meminfo; }")
    # Every program that will run has run, and the start's own work is over.
    m.sh("touch /etc/no-module; join failover start; rm /etc/no-module; unjoin")
    looks = [int(m.sh("mem")) for _ in range(6)]
    m.sh("join failover start")
    on = [int(m.sh("mem")) for _ in range(3)]
    print(f"  free apart {looks}, joined {on} kB: {min(looks[-3:]) - max(on)} to {max(looks[-3:]) - min(on)} kB")


@test
def rounds(m):
    """Up and down 100 times: nothing is lost from round 5 on. (ROUNDS: fewer.)"""
    a = Net()
    fresh(m, "static", a, a)
    n = int(os.environ.get("ROUNDS", "100"))
    m.sh("mem() { sync; echo 3 > /proc/sys/vm/drop_caches; sleep 5; echo 3 > /proc/sys/vm/drop_caches; sleep 1; awk '/^MemFree|^SUnreclaim/ {printf \"%s \", $2}' /proc/meminfo; echo; }")
    got = []
    looks = {0, 1, 5, 6, n // 2, n // 2 + 1, n - 2, n - 1}  # each way
    for i in range(n):
        mode = "lacp" if i % 2 else "failover"
        if i in looks:
            apart_ = m.sh("mem").split()
        m.sh(f"join {mode} start")
        if i in looks:
            on = m.sh("mem").split()
            got.append((i, *map(int, apart_), *map(int, on)))
            print(f"  round {i}: free {apart_[0]} kB apart, {on[0]} joined ({int(apart_[0]) - int(on[0])} kB, {mode}); slab {apart_[1]} -> {on[1]}")
        m.sh("unjoin; rm -f /run/log /run/addr.log")
    apart(m, f"{n} rounds")
    five = next(g for g in got if g[0] >= 5)
    check(five[1] - got[-1][1] < 150, f"memory lost: {got}")


def main():
    kernel, target, names = sys.argv[1], sys.argv[2], sys.argv[3:]
    for f in tests:
        if names and f.__name__ not in names:
            continue
        d = tempfile.mkdtemp(prefix="nj.")
        t, before, m = time.time(), failures, None
        try:
            m = Machine(kernel, target, d)
            f(m)
        except Exception as e:  # the next test has a machine of its own
            check(False, f"{type(e).__name__}: {e}")
        finally:
            if m:
                m.end()
            shutil.rmtree(d, ignore_errors=True)
        print(f"{'ok' if failures == before else 'FAILED'} {f.__name__} ({time.time() - t:.0f} s)", flush=True)
    print("PASS" if not failures else f"{failures} failure(s)")
    sys.exit(1 if failures else 0)


main()
