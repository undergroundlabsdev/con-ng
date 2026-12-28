#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""con-neighbours on real sockets: two veth pairs in a network namespace of its own, the unit's
ends named eth0 and eth1. Started by tests/test_neighbours.sh as root on the build VM:
neighbours_net.py PROGRAM FOLDER (a tmpfs of ours). Frames are sent from the other ends."""
import json
import os
import pwd
import re
import signal
import socket
import struct
import subprocess
import sys
import time

prog, folder = sys.argv[1:3]
runner = os.environ.get("NEIGH_RUNNER", "").split()  # qemu-mipsel, for the unit's own binary
USER = "nobody"
acct = pwd.getpwnam(USER)
failures = 0


def check(ok, what):
    global failures
    print(("ok: " if ok else "FAIL: ") + what, flush=True)
    failures += not ok


def sh(*a):
    subprocess.run(a, check=True)


for i in (0, 1):
    sh("ip", "link", "add", f"eth{i}", "type", "veth", "peer", "name", f"far{i}")
    for d in (f"eth{i}", f"far{i}"):
        open(f"/proc/sys/net/ipv6/conf/{d}/disable_ipv6", "w").write("1")
        sh("ip", "link", "set", d, "up")
sh("ip", "addr", "add", "192.0.2.10/24", "dev", "eth0")
far = []
for i in (0, 1):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((f"far{i}", 3))
    s.settimeout(0.2)
    far.append(s)


def heard(i, seconds):
    """What the unit sent on port i."""
    out, end = [], time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            f, a = far[i].recvfrom(2000)
        except TimeoutError:
            continue
        if a[2] != socket.PACKET_OUTGOING:
            out.append(f)
    return out


def tlv(kind, v):
    return struct.pack(">H", kind << 9 | len(v)) + v


SRC = bytes.fromhex("001b54aabb01")


def lldp(name, ttl=120, more=b""):
    return bytes.fromhex("0180c200000e") + SRC + b"\x88\xcc" + tlv(1, b"\x07" + name) + tlv(2, b"\x05Gi1/0/7") + \
        tlv(3, struct.pack(">H", ttl)) + tlv(5, name) + more + tlv(0, b"")


def cdp(name, ttl=180, pid=b"\x20\x00"):
    f = lambda k, v: struct.pack(">HH", k, len(v) + 4) + v
    b = bytes.fromhex("aaaa0300000c") + pid + bytes([2, ttl, 0, 0]) + f(1, name) + f(3, b"GigabitEthernet0/7") + f(6, b"cisco WS-C2960")
    return (bytes.fromhex("01000ccccccc") + SRC + struct.pack(">H", len(b)) + b).ljust(60, b"\0")


def start(*args):
    p = subprocess.Popen(runner + [prog, "-user", USER, "-dir", folder, *args], stderr=open(folder + "/../log", "ab"))
    for _ in range(100):
        if os.path.exists(folder + "/neighbours.json") or p.poll() is not None:
            break
        time.sleep(0.1)
    check(p.poll() is None, "it runs with " + " ".join(args))
    return p


def stop(p):
    p.send_signal(signal.SIGTERM)
    check(p.wait(10) == 0, "it ends when told to")
    check(os.listdir(folder) == [], "it leaves nothing behind")


def names(port):
    d = json.load(open(folder + "/neighbours.json"))
    return sorted(n["name"] for p in d["ports"] if p["port"] == port for n in p["neighbours"])


def status(p, key):
    return re.search(rf"^{key}:\s*(.*)$", open(f"/proc/{p.pid}/status").read(), re.M).group(1)


def cpu(p):
    f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


# --- Listening only.
for s in far:
    s.setblocking(False)
    try:
        while True:
            s.recv(2000)
    except BlockingIOError:
        s.settimeout(0.2)
p = start("-listen", "eth0,eth1")
ids = f"{acct.pw_uid}\t" * 3 + str(acct.pw_uid)
for t in os.listdir(f"/proc/{p.pid}/task"):
    st = open(f"/proc/{p.pid}/task/{t}/status").read()
    if not (f"Uid:\t{ids}\n" in st and "CapPrm:\t0000000000000000" in st and "CapEff:\t0000000000000000" in st and
            re.search(r"^Groups:\s*$", st, re.M) and ("NoNewPrivs:\t1" in st)):
        check(False, "a thread has rights: " + st)
check(True, "every thread is the account's: no capabilities, no groups, no_new_privs")
check(os.readlink(f"/proc/{p.pid}/root") == os.path.realpath(folder), "its root is its status folder")
far[0].send(lldp(b"sw-lldp"))
far[0].send(cdp(b"sw-cdp"))
far[1].send(lldp(b"other"))
far[0].send(lldp(b"no", more=b"\x0a\xffabc"))
far[0].send(cdp(b"vtp", pid=b"\x20\x03"))
time.sleep(2.6)
check(names("eth0") == ["sw-cdp", "sw-lldp"] and names("eth1") == ["other"], f"heard on each port: {names('eth0')} {names('eth1')}")
far[0].send(lldp(b"short", ttl=5))
time.sleep(2.5)
check("short" in names("eth0"), "one with a TTL of 5 s is there")
time.sleep(5)
check("short" not in names("eth0"), "and is gone when it is over")
far[0].send(lldp(b"sw-lldp", ttl=0))
time.sleep(2.5)
check(names("eth0") == ["sw-cdp"], "one that says it goes is gone")
sh("ip", "link", "set", "eth1", "down")
time.sleep(0.5)
sh("ip", "link", "set", "eth1", "up")
time.sleep(0.5)
far[1].send(lldp(b"after-down"))
time.sleep(2.5)
check("after-down" in names("eth1"), "a port that was down is listened to again")

# Frames of other kinds do not wake it: VTP to CDP's address, spanning tree to LLDP's, broadcast.
time.sleep(1)
before = int(status(p, "voluntary_ctxt_switches"))
stp = bytes.fromhex("0180c2000000") + SRC + struct.pack(">H", 38) + bytes.fromhex("424203") + bytes(43)
for _ in range(3000):
    far[0].send(cdp(b"vtp", pid=b"\x20\x03"))
    far[0].send(stp)
    far[0].send(b"\xff" * 6 + SRC + b"\x08\x06" + bytes(46))
time.sleep(0.5)
woken = int(status(p, "voluntary_ctxt_switches")) - before
check(woken < 20, f"9000 other frames wake it {woken} times")

# A flood on one port: bounded work and memory, and the other port is still heard.
was, t0, n = cpu(p), time.monotonic(), 0
while time.monotonic() - t0 < 6:
    for _ in range(200):
        n += 1
        try:
            far[0].send(lldp(b"f%d" % n, more=tlv(6, b"x" * 500) * 2))
        except OSError:
            pass
    if n % 20000 == 0:
        far[1].send(lldp(b"calm"))
far[1].send(cdp(b"calm2"))
time.sleep(2.5)
used = cpu(p) - was
check(used < (3 if runner else 0.5), f"{n} frames in 6 s cost it {used:.2f} s of the processor")
check("calm2" in names("eth1"), f"the other port is heard meanwhile: {names('eth1')}")
check(len(names("eth0")) == 16, f"{len(names('eth0'))} neighbours kept of the flooded port")
check(os.path.getsize(folder + "/neighbours.json") < 128 << 10, "the file is under the reader's limit")
print("memory after the flood: VmRSS", status(p, "VmRSS"), "RssAnon", status(p, "RssAnon"), "threads", status(p, "Threads"), flush=True)
check(runner or int(status(p, "RssAnon").split()[0]) < 8192, "under 8 MB of its own")
for s in far:
    heard(0, 0.3), heard(1, 0.3)
sent = []
check(not (sent := heard(0, 3) + heard(1, 32)), f"listening, it has sent nothing: {sent[:1]}")
stop(p)
sent = heard(0, 0.5) + heard(1, 0.5)
check(not sent, "nor when it ended")

# --- Sending: LLDP on eth0 alone, CDP on eth0 alone, nothing on eth1.
p = start("-listen", "eth0,eth1", "-lldp", "eth0", "-cdp", "eth0", "-model", "Lantronix SLC16")
got = heard(0, 2)
kinds = sorted(f[:6].hex() for f in got)
check(kinds == ["01000ccccccc", "0180c200000e"], f"both protocols are sent on eth0: {kinds}")
check(heard(1, 0.5) == [], "nothing is sent on eth1")
with open(folder + "/../sent.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for g in got:
        f.write(struct.pack("<IIII", 0, 0, len(g), len(g)) + g)
try:
    out = subprocess.run(os.environ.get("TCPDUMP", "tcpdump").split() + ["-nvvvr", folder + "/../sent.pcap"], capture_output=True, text=True)
except OSError as e:
    out = subprocess.CompletedProcess([], 127, "", f"not to be run ({e}): set TCPDUMP")
if out.returncode == 0:
    host = os.uname().nodename
    for want in ("checksum: 0x", "Lantronix SLC16", "192.0.2.10", host, "Interface Name", "TTL 120s"):
        check(want in out.stdout, f"tcpdump reads {want!r}")
    # ("unverified" is all tcpdump ever says of CDP's checksum: neigh_test.go checks it.)
    check(not re.search(r"incorrect|invalid|malformed|\[\|", out.stdout), "and finds nothing wrong: " + out.stdout)
else:
    check(False, "tcpdump: " + out.stderr)
stop(p)
bye = heard(0, 1)
check(sorted(f[:6].hex() for f in bye) == ["01000ccccccc", "0180c200000e"], "when it ends it says so, in both")

# --- Sending on eth1, which has no address: eth0's is not told there, in no frame. Then with one
# of its own: that one, and still not eth0's.
ours, theirs = socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.20")
for addr in (None, "198.51.100.20/24"):
    if addr:
        sh("ip", "addr", "add", addr, "dev", "eth1")
    p = start("-listen", "eth0,eth1", "-lldp", "eth1", "-cdp", "eth1", "-model", "Lantronix SLC16")
    got = heard(1, 2)
    stop(p)
    got += heard(1, 1)
    check(len(got) == 4, f"eth1, address {addr}: both protocols, sent and taken back: {len(got)} frames")
    check(not any(ours in f for f in got), f"eth1, address {addr}: eth0's address is not told")
    check(sum(theirs in f for f in got) >= (2 if addr else 0), f"eth1, address {addr}: its own is told")
check(heard(0, 0.5) == [], "nothing was sent on eth0")

print(f"{failures} failure(s)")
sys.exit(failures != 0)
