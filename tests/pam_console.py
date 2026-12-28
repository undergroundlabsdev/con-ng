# SPDX-License-Identifier: GPL-2.0-only
"""test_pam_console.sh's half: logins through each make's pam.d/login, and what the console
service is told on its socket.

pam_console.py W REPO
"""
import os, socket, subprocess, sys, threading, time

W, REPO = sys.argv[1:3]
SOCK = W + "/pam.sock"
failures = 0
told = []


def check(what, ok, more=""):
    global failures
    print(("ok: " if ok else "FAIL: ") + what + ("" if ok else f": {more!r}"), flush=True)
    failures += not ok


class Service:
    """The service's socket; answer False: one that takes the line and says nothing."""

    def __init__(self, answer=True):
        self.answer, self.kept = answer, []
        if os.path.lexists(SOCK):
            os.unlink(SOCK)
        self.l = socket.socket(socket.AF_UNIX)
        self.l.bind(SOCK)
        self.l.listen(8)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.l.accept()
            except OSError:
                return
            c.settimeout(5)
            d = b""
            while d.count(b"\0") < 3:
                more = c.recv(2048)
                if not more:
                    break
                d += more
            told.append(d)
            if self.answer:
                c.sendall(b"OK\n")
                c.close()
            else:
                self.kept.append(c)

    def close(self):
        self.l.close()
        os.unlink(SOCK)


def login(conf, user, password):
    began = time.monotonic()
    p = subprocess.run([W + "/login", conf, user, password], capture_output=True, text=True, timeout=30)
    return p.stdout.strip(), time.monotonic() - began


def note(event, name):
    return b"\0" + event.encode() + b"\0" + name.encode() + b"\0"


def took(what, *want):
    time.sleep(0.1)
    check(what, told == list(want), told)
    told.clear()


for board in ("con-ng", "opengear-im42xx"):
    with open(f"{REPO}/br-external/board/{board}/busybox.fragment") as f:
        check(f"{board}: login stays for the logout", "\nCONFIG_LOGIN_SESSION_AS_CHILD=y\n" in f.read())
    conf = f"{W}/{board}"
    os.mkdir(conf)
    with open(f"{REPO}/br-external/board/{board}/rootfs-overlay/etc/pam.d/login") as f:
        text = f.read()
    check(f"{board}: pam.d/login names the module", text.count("pam_con_console.so") == 2, text)
    with open(conf + "/login", "w") as f:
        f.write(text.replace("pam_con_console.so", f"{W}/pam_con_console.so socket={SOCK}"))

    s = Service()
    r, _ = login(conf, "alice", "alice's word")
    check(f"{board}: in", r == "shell", r)
    took(f"{board}: the login and the logout", note("console-accepted", "alice"), note("console-logout", "alice"))
    r, _ = login(conf, "alice", "wrong")
    check(f"{board}: a wrong password", r == "refused", r)
    took(f"{board}: the refused login", note("console-refused", "alice"))
    r, _ = login(conf, "nobody-here", "x")
    took(f"{board}: a name the unit does not know (the service's to hide)", note("console-refused", "nobody-here"))
    check(f"{board}: no password is told", not any(b"alice's word" in d or b"wrong" in d for d in told))
    s.close()

    r, took_s = login(conf, "alice", "alice's word")
    check(f"{board}: no service: in, without waiting", r == "shell" and took_s < 1.5, (r, took_s))
    r, took_s = login(conf, "alice", "wrong")
    check(f"{board}: no service: refused as ever", r == "refused", r)
    with open(SOCK, "w"):
        pass
    r, took_s = login(conf, "alice", "alice's word")
    check(f"{board}: a plain file at the socket's name: in", r == "shell" and os.path.getsize(SOCK) == 0, r)
    os.unlink(SOCK)

    s = Service(answer=False)
    r, took_s = login(conf, "alice", "alice's word")
    check(f"{board}: a service that does not answer: in, about a second later at most", r == "shell" and took_s < 2.5, (r, took_s))
    took(f"{board}: it was told all the same", note("console-accepted", "alice"), note("console-logout", "alice"))
    s.close()

print(f"test_pam_console: {failures} failure(s)" if failures else "test_pam_console: all passed")
sys.exit(1 if failures else 0)
