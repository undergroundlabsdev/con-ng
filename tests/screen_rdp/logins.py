#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# The service's side of con-devtls for tests/screen_rdp/logins.sh: SOCKET HOST.
import base64, hashlib, json, socket, struct, sys, time

path, host = sys.argv[1:]
bad = 0


def ask(*lines):
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(30)
    c.connect(path)
    for o in lines:
        c.sendall(json.dumps(o).encode() + b"\n")
    return c


def look(port):
    c = ask({"op": "probe", "host": host, "port": port, "kind": "rdp", "tls": "new"})
    b = b""
    while not b.endswith(b"\n"):
        p = c.recv(65536)
        if not p:
            break
        b += p
    return json.loads(b)


def frame(c):
    h = c.recv(3, socket.MSG_WAITALL)
    if len(h) < 3:
        return None, b""
    n = struct.unpack(">H", h[1:])[0]
    return h[0], c.recv(n, socket.MSG_WAITALL) if n else b""


# A session: the child's word, and its socket if it is open.
def session(port, sec, sha, user, domain, password, ver=""):
    place = ask({"op": "systems", "list": [{"n": 101, "kind": "rdp", "host": host, "port": port, "tls": "new", "ver": ver, "sha384": sha, "sec": sec,
                                            "view": False, "idle_s": 3600}]}, {"op": "screen", "n": 101, "access": "use"})
    got, fds, _, _ = socket.recv_fds(place, 4096, 1)
    if not fds:
        return json.loads(got), None, place
    c = socket.socket(fileno=fds[0])
    c.settimeout(30)
    p = json.dumps({"user": user, "domain": domain, "password": password}).encode() if user else b"{}"
    c.sendall(bytes([5]) + struct.pack(">H", len(p)) + p)
    kind, word = frame(c)
    return json.loads(word), c, place


def check(what, ok, more=""):
    global bad
    print("ok" if ok else "FAIL", what, "" if ok else more, flush=True)
    bad |= not ok


sha = {}
for port, sec in (3389, "nla"), (3390, "tls"), (3392, "nla"):
    o = look(port)
    check(f"a look at {port}", o.get("sec") == [sec] and o.get("cert") and o.get("ver") == "1.3", o)
    sha[port] = hashlib.sha384(base64.b64decode(o.get("cert", ""))).hexdigest()
o = look(3391)
check("only the old encryption: refused", o.get("error") == "refused" and "old encryption" in o.get("text", ""), o)

for user, domain, password in ("tester", "", "Rdp-Pass-1"), ("jörg", "EXAMPLE", "pä€😀!"):
    began = time.monotonic()
    w, c, place = session(3389, "nla", sha[3389], user, domain, password)
    check(f"{user} logs in", w == {"ok": True, "sec": "nla", "tls": "1.3", "view": False}, w)
    print(f"  after {time.monotonic() - began:.2f} s")
    if w.get("ok"):
        kind, p = frame(c)
        check("the server's answer comes first, as it was", kind == 0 and len(p) == 19 and p[:2] == b"\3\0" and p[5] == 0xD0 and p[15] in (2, 8), p)
        # RDP itself: a request to join, with nothing in it that the server knows: it closes
        m = bytes.fromhex("0300000c02f0807f65000000")
        c.sendall(b"\0" + struct.pack(">H", len(m)) + m)
        kind, p = frame(c)
        check("then it is the server's and the browser's", kind in (0, 3), (kind, p))
    place.close()
for what, user, domain, password in ("a wrong password", "tester", "", "Rdp-Pass-2"), ("an unknown name", "nobody", "", "Rdp-Pass-1"), \
        ("another case in the password", "tester", "", "rdp-pass-1"), ("a wrong password with other letters", "jörg", "EXAMPLE", "pä€😁!"):
    w, c, place = session(3389, "nla", sha[3389], user, domain, password)
    check(f"{what} is refused", w.get("error") == "login", w)
    place.close()

w, c, place = session(3392, "nla", sha[3389], "tester", "", "Rdp-Pass-1")
check("another certificate", w.get("error") == "cert", w)
place.close()
w, c, place = session(3390, "nla", sha[3390], "tester", "", "Rdp-Pass-1")
check("a server without NLA, where NLA was accepted", w.get("error") == "weaker", w)
place.close()
w, c, place = session(3390, "tls", sha[3390], "", "", "")
check("a server without NLA", w == {"ok": True, "sec": "tls", "tls": "1.3", "view": False}, w)
place.close()
w, c, place = session(3389, "tls", sha[3389], "", "", "")
check("a server that wants NLA, where none was accepted", w.get("error") == "weaker", w)
place.close()
sys.exit(bad)
