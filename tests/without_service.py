# SPDX-License-Identifier: GPL-2.0-only
"""What a login does while con-consoled is away, with and without an outside password check set:
the part that test_aaa_sshd.sh (SLC) and opengear/test_aaa_logins.sh (Opengear) share. Inside
their namespaces, with /etc/passwd and /etc/shadow files of the test's own."""
import contextlib
import functools
import os
import socket
import subprocess
import sys
import threading
import time

LOGIN_PAM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "login_pam.py")


def ssh(W, let_in, user, port, key=None, password=None, prompts=1):
    """One login with ssh, at once: let in or not, and the seconds it took."""
    ask = f"{W}/ask-r"
    with open(ask, "w") as f:
        f.write(f"#!/bin/sh\necho '{password}'\n")
    os.chmod(ask, 0o700)
    how = ["-i", key, "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey"] if key else [
        "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"]
    start = time.monotonic()
    p = subprocess.run(["setsid", "ssh", "-F", "/dev/null", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                        "-o", "LogLevel=ERROR", "-o", f"NumberOfPasswordPrompts={prompts}", *how, "-p", str(port), f"{user}@127.0.0.1", "echo in"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=200,
                       env={"SSH_ASKPASS": ask, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "PATH": os.environ["PATH"]})
    return let_in(port, p), round(time.monotonic() - start, 1)


def ask_pam(user, password, tty, service="login", *address):
    """The serial console's login (pam.d/login); or whether pam.d/sshd takes the password."""
    return subprocess.run([sys.executable, "-I", LOGIN_PAM, user, password, f"/dev/{tty}", service, *address]).returncode == 0


def account(path, line):
    """line in place of the account's own (the file is mounted: written where it is)."""
    name = line.split(":")[0] + ":"
    with open(path) as f:
        rest = [x for x in f if not x.startswith(name)]
    with open(path, "w") as f:
        f.writelines([*rest, line + "\n"])


@contextlib.contextmanager
def full(path):
    """A socket at path that nobody takes connections from, and no room for one more."""
    if os.path.exists(path):
        os.unlink(path)
    with contextlib.ExitStack() as stack:
        s = stack.enter_context(socket.socket(socket.AF_UNIX))
        s.bind(path)
        s.listen(0)
        for _ in range(10):
            c = stack.enter_context(socket.socket(socket.AF_UNIX))
            c.setblocking(False)
            try:
                c.connect(path)
            except BlockingIOError:
                break
        else:
            raise RuntimeError("the socket takes every connection")
        yield
    os.unlink(path)


def limits(OWN, tty, user, admin, check):
    """No service and no check set: what the module holds the own passwords to by itself."""
    def sshd(password, address, who=user):
        return ask_pam(who, password, tty, "sshd", address)

    wrong = [sshd("wrong", "192.0.2.1", f"nobody{i}" if i % 2 else user) for i in range(5)]
    check(not any(wrong) and not sshd(OWN, "192.0.2.1"), "no service: after five wrong passwords from an address the right one is held off too")
    check(sshd(OWN, "192.0.2.2"), "... not from another address")
    check(ask_pam(admin, OWN, tty), f"... nor {admin}'s at the serial console")
    time.sleep(31)
    check(sshd(OWN, "192.0.2.1"), "... and after 30 s the address may try again")
    with open("/etc/shadow") as f:
        line = next(x.rstrip("\n") for x in f if x.startswith(admin + ":"))
    today = int(time.time() // 86400)
    try:
        for day, takes in ((today, False), (today - 400, False), (today + 1, True), ("", True)):
            account("/etc/shadow", f"{line.rsplit(':', 1)[0]}:{day}")
            check(sshd(OWN, "192.0.2.3", admin) == takes, f"no service: a password with the last day {day or '-'} (today is {today}) is {'taken' if takes else 'refused'}")
            check(ask_pam(admin, OWN, tty), "... and taken at the serial console")
    finally:
        account("/etc/shadow", line)


def run(W, pam, OWN, tty, where, admin, stop, start, setting, on, check, let_in, server_password=None):
    """Logins while the service is away. pam: its PAM socket, in the state folder; OWN: every
    account's own password; where: (port, user); admin: who may log in at the console (tty);
    on: an outside check, for setting; let_in(port, ssh's end): whether that was a login;
    server_password: what its server takes (None: it is silent, and the unit's own password
    decides once the service is there)."""
    STATE = os.path.dirname(pam)
    reach = functools.partial(ssh, W, let_in)

    def console(user, password):
        return ask_pam(user, password, tty)

    aaa = f"{STATE}/aaa.json"
    key = f"{W}/user-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    os.makedirs("/run/con-ng/accounts/keys", exist_ok=True)
    for _, user in where:
        with open(key + ".pub") as f, open(f"/run/con-ng/accounts/keys/{user}", "w") as g:
            g.write(f.read())
    if os.path.exists(aaa):
        os.unlink(aaa)
    stop()
    for port, user in where:
        r = reach(user, port, password=OWN)
        check(r[0] and r[1] < 5, f"no service, no check set: {user} on {port} with the own password, at once ({r})")
        r = reach(user, port, password="wrong")
        check(not r[0], f"no service, no check set: {user} on {port}, a wrong one ({r})")
    limits(OWN, tty, where[0][1], admin, check)
    setting(mode="off", servers=None, secret="", timeout_s=0)
    r = reach(where[0][1], where[0][0], password=OWN)
    check(r[0] and r[1] < 5, f"no service, check off: the own password, at once ({r})")

    def damaged():
        with open(aaa, "w") as f:
            f.write('{"mode": "rad')

    def pipe():
        os.unlink(aaa)
        os.mkfifo(aaa, 0o600)

    for name, make in (("check on", lambda: setting(**on)), ("a damaged setting", damaged), ("a pipe for the setting", pipe)):
        make()
        for port, user in where:
            r = reach(user, port, password=OWN)
            check(not r[0] and 9.5 < r[1] < 13, f"no service, {name}: {user} on {port}, the own password is refused after 10 s ({r})")
            r = reach(user, port, key=key)
            check(r[0] and r[1] < 5, f"no service, {name}: {user} on {port} with a key ({r})")
        check(console(admin, OWN), f"no service, {name}: {admin} at the serial console with the own password")
        check(not console(admin, "wrong"), f"no service, {name}: {admin} at the serial console, a wrong one")
    os.unlink(aaa)
    setting(**on)
    # the recovery store's device account has no part in the check; a person of that name has
    for uid, whose, takes in ((1990, "the device account", True), (2001, "a person called recovery", False)):
        account("/etc/passwd", f"recovery:x:{uid}:{uid}::/:/bin/sh")
        begun = time.monotonic()
        ok = ask_pam("recovery", OWN, tty, "sshd")
        took = time.monotonic() - begun
        check(ok == takes and (took < 2 if takes else 9.5 < took < 13), f"no service, check on: {whose}, its own password ({ok}, {took:.1f} s)")
    account("/etc/passwd", "recovery:x:1990:1990::/:/bin/sh")
    check(not ask_pam("recovery", "wrong", tty, "sshd"), "no service, check on: the device account, a wrong one")
    # a service that is there and takes no connections
    port, user = where[0]
    with full(pam):
        r = reach(user, port, password=OWN)
        check(not r[0] and 9.5 < r[1] < 16, f"a service that takes no connections, check on: the own password is refused after 10 s ({r})")
        setting(mode="off", servers=None, secret="", timeout_s=0)
        r = reach(user, port, password=OWN)
        check(r[0] and r[1] < 8, f"a service that takes no connections, check off: the own password ({r})")
    setting(**on)
    r = reach(user, port, password=OWN, prompts=3)
    check(not r[0] and 9.5 < r[1] < 18, f"no service, check on: three tries on one connection wait 10 s in all ({r})")
    for port, user in where:
        for pw in (OWN, server_password) if server_password else (OWN,):
            late = threading.Timer(4, start)
            late.start()
            r = reach(user, port, password=pw)
            late.join()
            check(r[0] == (pw != OWN or not server_password) and r[1] > 3.5,
                  f"the service comes back after 4 s, check on: {user} on {port}, the {'own' if pw == OWN else 'server'} password: its answer holds ({r})")
            stop()
    damaged()
    start()
    for port, user in where:
        r = reach(user, port, password=OWN)
        check(r[0], f"the service started with a damaged setting: the unit's own passwords ({user} on {port}: {r})")
