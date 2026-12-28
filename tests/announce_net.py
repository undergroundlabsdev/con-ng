#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""con-announce on real sockets: two veth pairs in a network namespace of its own, the unit's
ends named eth0 and eth1. Started by tests/test_announce_net.sh as root on the build VM:
announce_net.py PROGRAM EMPTYDIR CON-NEIGHBOURS ITSDIR SHIM. What is sent is read at the other
ends by a socket here, by tcpdump and by con-neighbours."""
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

prog, empty, listener, folder, shim = sys.argv[1:6]
runner = os.environ.get("NEIGH_RUNNER", "").split()  # qemu-arm, for the unit's own binary
work = os.path.dirname(folder)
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
    s.settimeout(0.1)
    far.append(s)


def heard(i, seconds=0.3):
    out, end = [], time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            f, a = far[i].recvfrom(2000)
        except OSError:  # nothing yet; or, said once, that the port has been down
            continue
        if a[2] != socket.PACKET_OUTGOING:
            out.append(f)
    return out


def run(*args, env=None):
    before = [*args[:1]] if args[:1] == ("bye",) else []
    p = subprocess.run(runner + [prog, *before, "-user", USER, "-dir", empty, *args[len(before):]], capture_output=True, text=True, timeout=20)
    # qemu-user has no seccomp for its guest: said, and no failure
    err = "\n".join(x for x in p.stderr.splitlines() if not (runner and "without seccomp" in x))
    return p.returncode, err


def tcpdump(frames):
    with open(work + "/sent.pcap", "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for g in frames:
            f.write(struct.pack("<IIII", 0, 0, len(g), len(g)) + g)
    try:
        p = subprocess.run(os.environ.get("TCPDUMP", "tcpdump").split() + ["-nvvvr", work + "/sent.pcap"], capture_output=True, text=True)
        return p.stdout if p.returncode == 0 else "tcpdump: " + p.stderr
    except OSError as e:
        return f"tcpdump: {e} (set TCPDUMP)"


kinds = lambda fs: sorted({"01000ccccccc": "cdp", "0180c200000e": "lldp"}.get(f[:6].hex(), f[:6].hex()) for f in fs)
heard(0), heard(1)

# One frame of each protocol on each chosen port, and the end.
rc, err = run("-lldp", "eth0", "-cdp", "eth0,eth1", "-model", "Opengear IM4248", "-version", "1.2.3")
a, b = heard(0), heard(1)
check((rc, err) == (0, ""), f"exit {rc} {err}")
check(kinds(a) == ["cdp", "lldp"] and kinds(b) == ["cdp"], f"sent: eth0 {kinds(a)}, eth1 {kinds(b)}")
out = tcpdump(a)
for want in ("Opengear IM4248", "192.0.2.10", os.uname().nodename, "Interface Name", "TTL 240s", "con-ng 1.2.3", "Station Only"):
    check(want in out, f"tcpdump reads {want!r}" + ("" if want in out else ": " + out))
check(not re.search(r"incorrect|invalid|malformed|\[\|", out), "and finds nothing wrong")
check(re.search(r"CDPv2, ttl: 180s", out), "CDP's hold time is 180 s")
check(not any(socket.inet_aton("192.0.2.10") in f for f in b), "eth1 does not tell eth0's address")

# con-neighbours hears it at the other ends, and forgets it at the last frame.
p = subprocess.Popen([listener, "-user", USER, "-dir", folder, "-listen", "far0,far1"])

time.sleep(1)
run("-lldp", "eth0,eth1", "-cdp", "eth0", "-model", "Opengear IM4248")
time.sleep(2.6)
d = json.load(open(folder + "/neighbours.json"))
got = {q["port"]: q["neighbours"] for q in d["ports"]}
check(len(got["far0"]) >= 1 and len(got["far1"]) == 1, f"con-neighbours hears it on both: {json.dumps(got)[:700]}")
check(all(n["name"] == os.uname().nodename for q in got.values() for n in q), "by its name")
check("192.0.2.10" in json.dumps(got["far0"]) and "192.0.2.10" not in json.dumps(got["far1"]), "eth0's address is told on eth0 alone")
heard(0), heard(1)
rc, err = run("bye", "-lldp", "eth0,eth1", "-cdp", "eth0")
a, b = heard(0), heard(1)
check(rc == 0 and kinds(a) == ["cdp", "lldp"] and kinds(b) == ["lldp"], f"bye: exit {rc} {err}: {kinds(a)} {kinds(b)}")
check("TTL 0s" in tcpdump(b), "tcpdump reads a TTL of 0")
time.sleep(2.6)
d = json.load(open(folder + "/neighbours.json"))
check(not any(q["neighbours"] for q in d["ports"]), f"con-neighbours has forgotten it: {json.dumps(d['ports'])[:300]}")
p.send_signal(signal.SIGTERM)
p.wait(10)

# Ports down, without a link, or not there; an address that is only the link's.
heard(0), heard(1)
sh("ip", "link", "set", "far1", "down")
check(run("-lldp", "eth1") == (0, ""), "no link: no trouble")
sh("ip", "link", "set", "far1", "up")
sh("ip", "link", "set", "eth1", "down")
check(run("-lldp", "eth1") == (0, ""), "a port that is down: no trouble")
sh("ip", "link", "set", "eth1", "up")
rc, err = run("-lldp", "eth7,eth0")
check(rc == 0 and err == "con-announce: eth7 is not there" and kinds(heard(0)) == ["lldp"], f"one of two not there: {rc} {err}")
check(run("-lldp", "lo") == (1, "con-announce: lo is not there"), "a port that is no Ethernet")
sh("ip", "addr", "add", "169.254.7.7/16", "dev", "eth1")
heard(1)
run("-lldp", "eth1", "-cdp", "eth1")
got = heard(1)
check(len(got) == 2 and not any(bytes([169, 254, 7, 7]) in f for f in got), "a link-local address is not told")
sh("ip", "addr", "add", "198.51.100.20/24", "dev", "eth1")
run("-lldp", "eth1", "-cdp", "eth1")
check(sum(socket.inet_aton("198.51.100.20") in f for f in heard(1)) == 2, "the port's own address is")

# The Opengear's eth0: its fixed address first, then what DHCP gives, as its scripts add and remove them.
sh("ip", "addr", "flush", "dev", "eth0")
sh("ip", "addr", "add", "192.168.0.1/24", "dev", "eth0")


def told():
    heard(0)
    run("-lldp", "eth0", "-cdp", "eth0", "-spare", "192.168.0.1")
    got = heard(0)
    return [a for a in ("192.168.0.1", "203.0.113.40", "203.0.113.50") if len(got) == 2 and all(socket.inet_aton(a) in f for f in got)]


check(told() == ["192.168.0.1"], "no lease: the fixed address is told")
sh("ip", "addr", "replace", "203.0.113.40/24", "dev", "eth0")
check(told() == ["203.0.113.40"], "a lease beside it: the lease's alone")
sh("ip", "addr", "del", "203.0.113.40/24", "dev", "eth0")
sh("ip", "addr", "replace", "203.0.113.50/16", "dev", "eth0")
check(told() == ["203.0.113.50"], "another lease")
sh("ip", "addr", "del", "203.0.113.50/16", "dev", "eth0")
check(told() == ["192.168.0.1"], "the lease lost: the fixed address again")
sh("ip", "addr", "replace", "192.168.0.1/16", "dev", "eth0")
check(told() == ["192.168.0.1"], "a lease of that very address")
rc, err = run("-lldp", "eth0", "-dir", "x")
check(rc == 2, "an option twice: refused")

# What it is at the moment it sends: the shim's write() stays there, using the processor.
if not runner:
    p = subprocess.Popen([prog, "-user", USER, "-dir", empty, "-lldp", "eth0", "-cdp", "eth1"], env={"LD_PRELOAD": shim}, stderr=subprocess.PIPE)
    t0 = time.monotonic()
    time.sleep(1)
    st = open(f"/proc/{p.pid}/status").read()
    line = lambda k: re.search(rf"^{k}:[ \t]*(.*)$", st, re.M).group(1).split()
    check(line("Uid") == [str(acct.pw_uid)] * 4 and line("Gid") == [str(acct.pw_gid)] * 4 and line("Groups") == [], "it is the account's, with no groups")
    check(all(int(line(c)[0], 16) == 0 for c in ("CapPrm", "CapEff", "CapInh", "CapAmb")), "no capabilities")
    check(line("NoNewPrivs") == ["1"] and line("Seccomp") == ["1"], "no_new_privs, and seccomp's strict mode")
    check(os.readlink(f"/proc/{p.pid}/root") == os.path.realpath(empty), "its root is the empty folder")
    fds = {f: os.readlink(f"/proc/{p.pid}/fd/{f}") for f in os.listdir(f"/proc/{p.pid}/fd")}
    check(len(fds) == 5 and sum(v.startswith("socket:") for v in fds.values()) == 2, f"two sockets and its standard ones: {fds}")
    for _ in range(300):  # LLDP, CDP and broadcast, all of it for the unit
        for d in ("0180c200000e", "01000ccccccc", "ffffffffffff"):
            far[0].send(bytes.fromhex(d) + bytes(6) + b"\x88\xcc" + bytes(100))
    mine = {v[8:-1] for v in fds.values() if v.startswith("socket:")}
    rows = [r.split() for r in open("/proc/net/packet").read().splitlines()[1:]]
    rows = [r for r in rows if r[8] in mine]
    check(len(rows) == 2 and all(r[3] == "0000" and r[6] == "0" for r in rows), f"its sockets take no frame (protocol 0, nothing received): {rows}")
    p.wait(10)
    check(p.returncode == -signal.SIGALRM and time.monotonic() - t0 < 6.5, f"one that hangs is ended by the kernel after 5 s ({p.returncode}, {time.monotonic() - t0:.1f} s)")

print(f"{failures} failure(s)")
sys.exit(failures != 0)
