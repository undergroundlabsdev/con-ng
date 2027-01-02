#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# port1.py SOCKET CONSOLE.LOG USER PASSWORD: somebody with a terminal on port 1 of the rehearsal's unit (port1.sh), once the
# unit's console says READY. Root is tried first, then USER, who asks con-port1 with doas and makes /tmp/port1-done. Prints
# "ok: ..." or "BAD: ...", and all that the port said, for whoever looks for the reason.
import re
import socket
import sys
import time

path, log, user, password = sys.argv[1:]
said = b""


def until(pattern, seconds):
    """What came up to the pattern's end, or None."""
    global said
    end = time.time() + seconds
    got = b""
    while time.time() < end:
        try:
            b = s.recv(4096)
        except socket.timeout:
            continue
        if not b:
            break
        said += b
        got += b
        if re.search(pattern, got):
            return got
    return None


def check(what, good):
    print(("ok: " if good else "BAD: ") + what, flush=True)
    return good


def login(name, secret):
    """The login's answer, up to the next prompt of either kind."""
    s.sendall(b"\r")
    if until(rb"login: *$", 30) is None:
        return None
    s.sendall(name.encode() + b"\r")
    if until(rb"[Pp]assword: *$", 30) is None:
        return None
    s.sendall(secret.encode() + b"\r")
    return until(rb"incorrect|[$#] $", 60)


end = time.time() + 600
while b"\nREADY" not in open(log, "rb").read():
    if time.time() > end:
        sys.exit("BAD: the unit was never ready")
    time.sleep(1)
s = socket.socket(socket.AF_UNIX)
s.connect(path)
s.settimeout(1)
got = login("root", "default")
check("root has no login on port 1", got is not None and b"incorrect" in got)
time.sleep(4)
got = login(user, password)
if check("an administrator logs in on port 1", got is not None and b"incorrect" not in got):
    s.sendall(b"tty; id -un; pwd\r")
    got = until(rb"\n/[a-z/]*\r?\n", 20) or b""
    check("on ttyS0, as " + user, b"/dev/ttyS0" in got and user.encode() in got)
    s.sendall(b"doas con-port1\r")
    if until(rb"[Pp]assword: *$", 20) is not None:
        s.sendall(password.encode() + b"\r")
    got = until(rb"port 1 is [^\r\n]*[\r\n]", 30) or b""
    check("doas con-port1 there: " + got.decode(errors="replace").strip()[-60:], b"port 1 is the unit's own console" in got)
    s.sendall(b"touch /tmp/port1-done; exit\r")
    check("a login prompt again after it", until(rb"login: *$", 30) is not None)
print("SAID " + repr(said))
