# SPDX-License-Identifier: GPL-2.0-only
"""test_aaa_sshd.sh's part inside the namespaces: aaa_sshd.py FOLDER"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import without_service  # noqa: E402

W = sys.argv[1]
STATE = f"{W}/state"
PORT22, PORTS = 2222, 3001
OWN = "own password"
bad = []


def check(ok, what):
    print("ok  " if ok else "FAIL", what, flush=True)
    if not ok:
        bad.append(what)


def ssh(user, port, pw, typing):
    """One login, the password given after typing seconds."""
    ask = f"{W}/ask"
    with open(ask, "w") as f:
        f.write(f"#!/bin/sh\nsleep {typing}\necho '{pw}'\n")
    os.chmod(ask, 0o700)
    start = time.monotonic()
    p = subprocess.run(["setsid", "ssh", "-F", "/dev/null", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                        "-o", "LogLevel=ERROR", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                        "-o", "NumberOfPasswordPrompts=1", "-p", str(port), f"{user}@127.0.0.1", "echo in"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=200,
                       env={"SSH_ASKPASS": ask, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "PATH": os.environ["PATH"]})
    return p.stdout == b"in\n", f"{time.monotonic() - start:.1f} s {p.stderr.decode().strip()[-80:]}"


def setting(**c):
    with open(f"{STATE}/aaa.new", "w") as f:
        json.dump(c, f)
    os.chmod(f"{STATE}/aaa.new", 0o600)
    os.rename(f"{STATE}/aaa.new", f"{STATE}/aaa.json")


def inetd(log):
    """A device port's listener, as inetd starts it: sshd -i for each connection."""
    s = socket.create_server(("127.0.0.1", PORTS))
    while True:
        c, _ = s.accept()
        subprocess.Popen(["/usr/sbin/sshd", "-i", "-f", f"{W}/ports_config", "-h", f"{W}/key", "-o", "ForceCommand echo in"], stdin=c, stdout=c, stderr=log)
        c.close()


def held(source, n):
    """n connections from source that never log in; how many get the server's banner."""
    out = []
    for _ in range(n):
        c = socket.create_connection(("127.0.0.1", PORT22), source_address=(source, 0))
        c.settimeout(2)
        try:
            if c.recv(4) == b"SSH-":
                out.append(c)
        except OSError:
            pass
    return out


# silent servers: datagrams nobody reads, connections nobody answers
silent = []
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    for _ in range(3):
        x = socket.socket(socket.AF_INET, kind)
        x.bind(("127.0.0.1", 0))
        if kind == socket.SOCK_STREAM:
            x.listen(16)
        silent.append(x)
udp, tcp = (["127.0.0.1:%d" % x.getsockname()[1] for x in silent[i:i + 3]] for i in (0, 3))
log = open(f"{W}/log", "w")
for name, role in (("amy", "admin"), ("bob", "user")):
    subprocess.run([f"{W}/con-consoled", "-state", STATE, "passwd", name], input=b"own password\n", check=True, stdout=log, stderr=log)
    subprocess.run([f"{W}/con-consoled", "-state", STATE, "role", name, role], check=True, stdout=log, stderr=log)
svc = None


def start():
    global svc
    if os.path.exists(f"{STATE}/pam.sock"):
        os.unlink(f"{STATE}/pam.sock")
    svc = subprocess.Popen([f"{W}/con-consoled", "-state", STATE, "-sim", "-listen", "127.0.0.1:8443", "-attach-socket", f"{W}/a.sock",
                            "-pam-socket", f"{STATE}/pam.sock", "-mothership-socket", f"{W}/m.sock"], stdout=log, stderr=log)
    for _ in range(200):
        if os.path.exists(f"{STATE}/pam.sock"):
            break
        time.sleep(0.05)


def stop():
    svc.kill() # as when memory runs out: the socket's name stays
    svc.wait()


start()
sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", f"{W}/sshd_config"], stdout=log, stderr=log)
threading.Thread(target=inetd, args=(log,), daemon=True).start()
time.sleep(1)
where = (("a device port", "bob", PORTS), ("port 22", "amy", PORT22))
try:
    for what, user, port in where:
        ok, how = ssh(user, port, "own password", 0)
        check(ok, f"{what}, no server set: the unit's own password ({how})")
    without_service.run(W, f"{STATE}/pam.sock", OWN, "ttyS0", [(PORTS, "bob"), (PORT22, "amy")], "amy", stop, start, setting,
                        dict(mode="tacacs", servers=tcp[:1], secret="k", timeout_s=1), check, lambda port, p: p.stdout == b"in\n")
    for name, c in (("1 RADIUS server as set by default", dict(mode="radius", servers=udp[:1], secret="k")),
                    ("3 TACACS+ servers of 3 s", dict(mode="tacacs", servers=tcp, secret="k", timeout_s=3)),
                    ("3 RADIUS servers of 10 s", dict(mode="radius", servers=udp, secret="k", timeout_s=10))):
        setting(**c)
        for what, user, port in where:
            for typing in (0, 12):
                ok, how = ssh(user, port, "own password", typing)
                check(ok, f"{what}, {name}, all silent, {typing} s to type: the unit's own password ({how})")
    ok, how = ssh("bob", PORTS, "wrong", 0)
    check(not ok, f"a wrong one is refused ({how})")
    a = held("127.0.0.7", 30)
    b = held("127.0.0.8", 1)
    check(len(a) == 4 and len(b) == 1, f"port 22: one address holds {len(a)} of 30 connections it opened; another then gets {len(b)} of 1")
finally:
    sshd.terminate()
    svc.terminate()
if bad:
    log.flush()
    print(open(f"{W}/log").read()[-3000:])
    sys.exit("FAIL")
print("PASS")
