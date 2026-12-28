# SPDX-License-Identifier: GPL-2.0-only
"""The virtual keyboard in a real browser: its keys pressed with the mouse, into a VNC server's terminal,
and into an RDP server that notes what it is sent. See run.sh (DRIVE=keyboard.py)."""
import json
import os
import sys
import time

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from page import *  # noqa: E402,F403

d = 6 if browser == "chrome" else 16
RDP = 3700 + d
got, mode = work + "/keys-got", work + "/keys-mode"
BOARD = "document.getElementById('keyboard')"
KEYS = "[...document.querySelectorAll('#keys button')]"


def device_got():
    return open(got, "rb").read() if os.path.exists(got) else b""


def rdp_got():
    """The scan codes that the RDP server was sent: [(code, down), ...]; from 0xe000 on the extended ones."""
    b, at, keys = open(work + "/typed", "rb").read(), 0, []
    while at + 3 < len(b):
        n = b[at + 2] << 8 | b[at + 3] if b[at] == 3 else b[at + 1] if b[at + 1] < 128 else (b[at + 1] & 127) << 8 | b[at + 2]
        if at + n > len(b):
            break
        if b[at] & 3 == 0:
            i, end = at + (2 if b[at + 1] < 128 else 3), at + n
            while i < end:
                kind, flags = b[i] >> 5, b[i] & 31
                if kind == 0:
                    keys.append(((0xe000 if flags & 2 else 0) + b[i + 1], not flags & 1))
                i += {0: 2, 1: 7, 2: 7, 3: 1, 4: 3, 5: 7}.get(kind, 1)
        at += n
    return keys


def define(tab, n, port, kind):
    api(tab, "DELETE", f"/api/systems/{n}")
    r = api(tab, "POST", "/api/systems", {"n": n, "name": f"keys-{n}", "host": "10.66.1.2", "tcp_port": port, "protocol": kind, "idle_min": 30,
                                         "screen": {"user": "", "domain": "", "view_only": False}})
    if r["status"] != 201:
        raise SystemExit(f"define: {r}")


def hit(tab, *names):
    """Presses the keys that say so, one after the other, with the mouse."""
    for name in names:
        x, y = tab.js(f"(r => [r.left + r.width / 2, r.top + r.height / 2])({KEYS}.find(b => b.textContent === {json.dumps(name)}).getBoundingClientRect())")
        click(tab, x, y)
        time.sleep(0.05)


def gives(tab, names, want, text):
    was = len(device_got())
    hit(tab, *names)
    t = time.monotonic()
    while len(device_got()) - was < len(want) and time.monotonic() - t < 5:
        time.sleep(0.05)
    time.sleep(0.15)
    have = device_got()[was:]
    check(have == want, f"VNC: {text}: {have!r}")


servers = []
try:
    vncpw = work + "/keys-vncpw"
    open(vncpw, "wb").write(out(["tigervncpasswd", "-f"], input=b"Vnc-Pass"))
    os.chmod(vncpw, 0o600)
    servers.append(device(["Xtigervnc", f":{d}", "-rfbport", str(5900 + d), "-SecurityTypes", "VncAuth", "-PasswordFile", vncpw, "-geometry", "1000x700", "-depth", "24", "-AlwaysShared"]))
    for _ in range(100):
        if os.path.exists(f"/tmp/.X11-unix/X{d}"):
            break
        time.sleep(0.1)
    servers.append(device(["unshare", "--user", "--map-user=1000", "--map-group=1000", "xterm", "-u8", "-xrm", "XTerm*metaSendsEscape: true", "-bg", "white", "-fg", "black",
                           "-geometry", "100x40+0+0", "-e", "sh", "-c", f"stty raw -echo; exec dd bs=1 conv=notrunc oflag=append of={got} 2> /dev/null"],
                          env={**os.environ, "DISPLAY": f":{d}", "HOME": work, "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}))
    admin = login("admin", "Admin-pass-1")
    define(admin, 113, 5900 + d, "vnc")
    first_connection(admin, 113, "vnc", "")
    admin.wait(BOARD + " !== null", "the page")
    check(admin.js(BOARD + ".hidden"), "no Keyboard button before the screen is there")
    enter(admin, "Vnc-Pass")
    live(admin, "VNC")
    x, y = middle(admin)
    click(admin, x - 150, y)
    tall = admin.js("document.getElementById('picture').getBoundingClientRect().height")
    press(admin, "Keyboard")
    admin.wait("!document.getElementById('keys').hidden", "the keyboard")
    time.sleep(0.7)
    r = admin.js("(k => [document.getElementById('picture').getBoundingClientRect().bottom, k.getBoundingClientRect().top, k.getBoundingClientRect().bottom, innerHeight, k.scrollWidth, k.clientWidth])(document.getElementById('keys'))")
    check(r[0] <= r[1] + 1 and r[2] <= r[3] + 1 and r[4] <= r[5], f"it stands below the picture and on the page ({r}; the picture was {tall:.0f} high)")
    shot(admin, "keyboard")
    x, y = middle(admin)
    click(admin, x - 100, y)
    time.sleep(0.4)
    gives(admin, ["a", "1", "Space", "/", "Enter"], b"a1 /\r", "letters, a figure, Space, Enter")
    gives(admin, ["Esc", "Tab", "↑", "Del"], b"\x1b\t\x1b[A\x1b[3~", "Esc, Tab, an arrow, Delete")
    gives(admin, ["F2", "F12"], b"\x1bOQ\x1b[24~", "F2 and F12")
    gives(admin, ["Shift", "A", "b"], b"Ab", "Shift once: for one key")
    gives(admin, ["Shift", "@", "2"], b"@2", "Shift and a figure")
    gives(admin, ["Ctrl", "c", "c"], b"\x03c", "Ctrl+C, and then a plain c")
    gives(admin, ["Shift", "Shift", "A", "B", "Shift", "c"], b"ABc", "Shift twice: until it is pressed again")
    gives(admin, ["Alt", "x"], b"\x1bx", "Alt+X")
    check(admin.js("document.activeElement.tagName") == "IFRAME", "a press on a key leaves the keyboard to the screen")
    was = device_got()
    admin.type("q")
    time.sleep(0.5)
    check(device_got()[len(was):] == b"q", "and the person's own keys go there as before")
    # held: once, and after half a second again and again
    was = len(device_got())
    x, y = admin.js(f"(r => [r.left + r.width / 2, r.top + r.height / 2])({KEYS}.find(b => b.textContent === 'z').getBoundingClientRect())")
    if browser == "chrome":
        admin.ask("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
        admin.ask("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1})
        time.sleep(1.3)
        admin.ask("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})
    else:
        admin.link.ask("input.performActions", {"context": admin.target, "actions": [{"type": "pointer", "id": "m", "actions": [
            {"type": "pointerMove", "x": round(x), "y": round(y)}, {"type": "pointerDown", "button": 0}, {"type": "pause", "duration": 1300}, {"type": "pointerUp", "button": 0}]}]})
    time.sleep(0.5)
    n = len(device_got()) - was
    time.sleep(0.7)
    check(4 <= n <= 40 and set(device_got()[was:]) == {ord("z")} and len(device_got()) - was == n, f"a key that is held comes again, and stops when it is let go ({n} times)")
    hit(admin, "Ctrl", "Ctrl")
    press(admin, "Keyboard")
    check(admin.js("document.getElementById('keys').hidden"), "the button takes it away again")
    was = len(device_got())
    admin.type("c")
    time.sleep(0.5)
    check(device_got()[was:] == b"c", f"and no Ctrl is left held ({device_got()[was:]!r})")

    api(admin, "DELETE", "/api/users/looker")
    api(admin, "POST", "/api/users", {"name": "looker", "password": "Watch-pass-1", "role": "user", "ports": [], "systems": {"113": "watch"}})
    who = login("looker", "Watch-pass-1")
    who.go(f"{BASE}/screen/113")
    enter(who, "Vnc-Pass")
    live(who, "watch")
    was = len(device_got())
    check(who.js(BOARD + ".hidden"), "who may only watch has no Keyboard button")
    who.js("(document.getElementById('keys').hidden = false, 1)")
    hit(who, "a", "Enter")
    time.sleep(1)
    check(len(device_got()) == was, "and nothing arrives if the keys are pressed all the same")

    open(mode, "w").write("typed")
    servers.append(device(["python3", "-I", here + "/../screen_rdp/hostile_server.py", "10.66.1.2", str(RDP), mode, work]))
    time.sleep(1)
    admin.front()
    define(admin, 114, RDP, "rdp")
    first_connection(admin, 114, "tls", "")
    live(admin, "RDP")
    press(admin, "Keyboard")
    time.sleep(0.5)
    for names, want, text in ((["Win", "r"], [(0xe05b, 1), (0x13, 1), (0x13, 0), (0xe05b, 0)], "Windows+R"),
                              (["Alt", "F4"], [(0x38, 1), (0x3e, 1), (0x3e, 0), (0x38, 0)], "Alt+F4"),
                              (["Ctrl", "Alt", "Del"], [(0x1d, 1), (0x38, 1), (0xe053, 1), (0xe053, 0), (0x38, 0), (0x1d, 0)], "Ctrl+Alt+Del"),
                              (["Win", "Win", "Win"], [(0xe05b, 1), (0xe05b, 0)], "Windows alone, for the Start menu")):
        was = len(rdp_got())
        hit(admin, *names)
        time.sleep(0.8)
        have = [(c, int(on)) for c, on in rdp_got()[was:]]
        check(have == want, f"RDP: {text}: {[(hex(c), on) for c, on in have]}")
finally:
    B.close()
    for s in servers:
        s.terminate()
sys.exit(1 if bad else 0)
