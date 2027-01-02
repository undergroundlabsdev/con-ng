# SPDX-License-Identifier: GPL-2.0-only
"""test_ldap_sshd.sh's part inside the namespaces: ldap_sshd.py FOLDER"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

W = sys.argv[1]
STATE, RUN, DIR, PORT = f"{W}/state", "/run/con-ng", f"{W}/dir", 3001
KEYS = f"{RUN}/console/ldap-keys.json"
CONSOLED = [f"{W}/con-consoled", "-state", STATE, "-accounts-out", f"{RUN}/accounts", "-accounts-base", f"{W}/base"]
bad, log = [], open(f"{W}/log", "w")
svc = serve = None
address = ""


def check(ok, what):
    print("ok  " if ok else "FAIL", what, flush=True)
    if not ok:
        bad.append(what)


def public(k):
    with open(f"{W}/{k}.pub") as f:
        return " ".join(f.read().split()[:2])


def put(path, text):
    with open(path + ".new", "w") as f:
        f.write(text)
    os.chmod(path + ".new", 0o600)
    os.rename(path + ".new", path)


def people(**who):
    put(f"{DIR}/people.json", json.dumps(who))
    time.sleep(0.3)


def ssh(user, key=None, pw=None):
    with open(f"{W}/ask", "w") as f:
        f.write(f"#!/bin/sh\necho '{pw}'\n")
    os.chmod(f"{W}/ask", 0o700)
    how = ["-i", f"{W}/{key}", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey"] if key else [
        "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1"]
    p = subprocess.run(["setsid", "ssh", "-F", "/dev/null", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                        "-o", "LogLevel=ERROR", *how, "-p", str(PORT), f"{user}@127.0.0.1", "x"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=log, timeout=200,
                       env={"SSH_ASKPASS": f"{W}/ask", "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "PATH": os.environ["PATH"]})
    return p.stdout == b"in\n"


def until(seconds, what, f):
    start = time.monotonic()
    while not f():
        if time.monotonic() - start > seconds:
            return check(False, f"{what} (not in {seconds} s)")
        time.sleep(0.5)
    check(True, f"{what} ({time.monotonic() - start:.1f} s)")


def inetd():
    s = socket.create_server(("127.0.0.1", PORT))
    while True:
        c, _ = s.accept()
        subprocess.Popen(["/usr/sbin/sshd", "-i", "-f", f"{W}/ports_config", "-h", f"{W}/key", "-o", "ForceCommand echo in"], stdin=c, stdout=c, stderr=log)
        c.close()


runs = 0


def sync():
    """console-sync's part: the accounts when one of its files is another (tests/test_console_sync.sh)."""
    global runs
    seen = None
    while True:
        now = []
        for f in (f"{STATE}/users.json", f"{STATE}/aaa.json", KEYS):
            try:
                s = os.lstat(f)
                now.append((s.st_ino, s.st_mtime_ns))
            except OSError:
                now.append(None)
        if now != seen:
            seen, runs = now, runs + 1
            subprocess.run([*CONSOLED, "accounts"], stdout=log, stderr=log)
            for f in ("passwd", "group", "shadow"): # (mounted: written where they are)
                with open(f"{RUN}/accounts/{f}") as a, open(f"{W}/etc-{f}", "r+") as b:
                    # (this machine does not have the shell of who has the device ports only)
                    b.write(re.sub(r":/var/empty:.*", ":/var/empty:/bin/sh", a.read()))
                    b.truncate()
        time.sleep(2)


def start():
    global svc
    if os.path.exists(f"{STATE}/pam.sock"):
        os.unlink(f"{STATE}/pam.sock")
    svc = subprocess.Popen([f"{W}/con-consoled", "-state", STATE, "-sim", "-listen", "127.0.0.1:8443", "-attach-socket", f"{RUN}/console/a.sock",
                            "-pam-socket", f"{STATE}/pam.sock", "-mothership-socket", f"{W}/m.sock", "-ldap-program", f"{W}/con-aaa-tls"],
                           stdout=log, stderr=log)
    for _ in range(400):
        if os.path.exists(f"{STATE}/pam.sock"):
            return
        time.sleep(0.05)


def stop():
    svc.terminate()
    svc.wait()


def directory(on):
    global serve, address
    if not on:
        serve.kill()
        serve.wait()
        os.unlink(f"{DIR}/addr")
        return
    serve = subprocess.Popen([f"{W}/aaa.test", "-test.run", "^TestLDAPServe$", "-test.timeout", "30m"], cwd=DIR, stdout=log, stderr=log,
                             env={"LDAP_SERVE": DIR, "PATH": os.environ["PATH"]})
    for _ in range(100):
        if os.path.exists(f"{DIR}/addr") and os.path.getsize(f"{DIR}/addr"):
            break
        time.sleep(0.1)
    with open(f"{DIR}/addr") as f:
        address = f.read()


def setting(**more):
    own = more.pop("own", None)
    ldap = dict(kind="ad", encryption="ldaps", account="cn=reader,dc=example,dc=com", password="reader's own", base="dc=example,dc=com",
                filter="(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))", group="", keys=True, key_field="sshPublicKey", keep_hours=24)
    with open(f"{STATE}/aaa-ca.pem", "rb") as f: # (the password counts only with the CA it was entered with)
        ldap["ca_sha256"] = hashlib.sha256(f.read()).hexdigest()
    ldap.update(more)
    c = dict(mode="ldap", servers=[address], secret="", timeout_s=2, ldap=ldap)
    if own:
        c["own"] = own
    put(f"{STATE}/aaa.json", json.dumps(c))


for f in ("passwd", "group", "shadow"):
    with open(f"{W}/base/{f}") as a, open(f"{W}/etc-{f}", "w") as b:
        b.write(a.read())
    subprocess.run(["mount", "--bind", f"{W}/etc-{f}", f"/etc/{f}"], check=True)
try:
    for name, role in (("amy", "admin"), ("bob", "user"), ("eve", "user")):
        subprocess.run([*CONSOLED, "passwd", name], input=b"own password\n", check=True, stdout=log, stderr=log)
        subprocess.run([*CONSOLED, "role", name, role], check=True, stdout=log, stderr=log)
    subprocess.run([*CONSOLED, "keys", "amy"], input=public("own").encode() + b" amy\n", check=True, stdout=log, stderr=log)
    with open(f"{STATE}/users.json") as f:
        uid = {u["name"]: u["uid"] for u in json.load(f)["users"]}
    amy = dict(password="theirs", keys=[public("two"), public("own")])
    people(amy=amy, bob=dict(password="theirs", keys=[public("one")]), eve=dict(password="theirs", keys=[]))
    directory(True)
    subprocess.run(["cp", f"{DIR}/ca.pem", f"{STATE}/aaa-ca.pem"], check=True)
    os.chmod(f"{STATE}/aaa-ca.pem", 0o600)
    setting()
    start()
    threading.Thread(target=inetd, daemon=True).start()
    threading.Thread(target=sync, daemon=True).start()
    until(10, "amy with her own key, before any round", lambda: ssh("amy", "own"))
    until(150, "bob with his key from the directory, after the start's round", lambda: ssh("bob", "one"))
    with open(f"{RUN}/accounts/keys/amy") as f:
        lines = f.read().split("\n")
    check(lines[0] == public("own") + " amy" and lines[1] == public("two") and lines[2:] == [""], "her own key first, each once, no comment on the other")
    check(not ssh("eve", "one"), "eve does not get in with bob's key")
    check(ssh("bob", pw="theirs"), "bob with the directory's password")
    check(not ssh("bob", pw="own password"), "bob's own password is refused while the directory answers")
    n = runs
    time.sleep(7)
    check(runs == n, "no write and no run while nothing changes")
    people(amy=amy, bob=dict(password="theirs", keys=[public("one"), public("two")]), eve=dict(password="theirs", keys=[]))
    check(not ssh("bob", "two"), "a new key is not there before he was asked for")
    ssh("bob", pw="theirs")
    until(5, "a new key once he was", lambda: ssh("bob", "two"))
    people(amy=amy, bob=dict(password="theirs", keys=[public("one")], disabled=True), eve=dict(password="theirs", keys=[]))
    check(not ssh("bob", pw="theirs"), "bob is disabled: his password")
    until(5, "and his key", lambda: not ssh("bob", "one"))
    setting(own=dict(name="amy", uid=uid["amy"]))
    until(75, "amy is chosen: her key from the directory goes", lambda: not ssh("amy", "two"))
    check(ssh("amy", pw="own password") and not ssh("amy", pw="theirs"), "and the unit's own password alone decides")
    check(ssh("amy", "own"), "her own key stays")
    setting()
    people(amy=amy, bob=dict(password="theirs", keys=[public("one")]), eve=dict(password="theirs", keys=[]))
    ssh("bob", pw="theirs")
    until(75, "bob is back", lambda: ssh("bob", "one"))
    stop()
    check(ssh("bob", "one") and ssh("amy", "own"), "the service is stopped: the keys work")
    directory(False)
    start()
    time.sleep(5)
    check(ssh("bob", "one"), "no directory, the service started anew: the kept key works")
    check(ssh("bob", pw="own password"), "and the unit's own password")
    setting(keep_hours=0)
    until(75, "0 hours: his key goes", lambda: not ssh("bob", "one"))
    directory(True)
    subprocess.run(["cp", f"{DIR}/ca.pem", f"{STATE}/aaa-ca.pem"], check=True)
    setting()
    until(150, "the directory is back: so is his key", lambda: ssh("bob", "one"))
    put(f"{STATE}/aaa.json", '{"mode":"off"}')
    until(75, "switched off: nobody has a key from there", lambda: not ssh("bob", "one"))
    until(75, "and the file has nobody", lambda: open(KEYS).read() == '{"people":[]}\n')
    check(ssh("amy", "own") and ssh("bob", pw="own password"), "and the unit's own go on")
    setting()
    put(KEYS, "{")
    time.sleep(4)
    check(ssh("amy", "own"), "a damaged file of keys: her own works")
    with open(f"{W}/log") as f:
        text = f.read()
    check("reader's own" not in text and "theirs" not in text, "no password in the log")
finally:
    for p in (svc, serve):
        if p and p.poll() is None:
            p.kill()
if bad:
    log.flush()
    print(open(f"{W}/log").read()[-5000:])
    sys.exit("FAIL")
print("PASS")
