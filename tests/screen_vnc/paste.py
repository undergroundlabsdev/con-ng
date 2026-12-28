# SPDX-License-Identifier: GPL-2.0-only
"""The Paste button in a real browser: a text on the person's clipboard, typed into a VNC server's
terminal, and into an RDP server that notes what it is sent. See run.sh (DRIVE=paste.py)."""
import json
import os
import struct
import sys
import time

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from page import *  # noqa: E402,F403

d = 5 if browser == "chrome" else 15
RDP = 3600 + d
got, mode = work + "/got", work + "/mode"
BUTTON = "document.getElementById('paste')"
NOTE = "(document.getElementById('note').hidden ? '' : document.getElementById('note-text').textContent)"
PLAIN = "show version | include Up\n"
MIXED = "User: Admin_1 {[~`!@#$%^&*()-=+\\\\|;:'\",.<>/?]}\n\tif x > 0:\n\n  rm -rf ./Old \n"
FOREIGN = "Gr\u00fc\u00dfe \u00c9t\u00e9 5 \u20ac \u0436 \u6f22\n"
LONG = "".join(f"line {i}: The quick Brown fox; $HOME\n" for i in range(40))


def device_got():
    """The text that the VNC server's terminal has had: a line's end is what Enter gives."""
    return open(got, "rb").read().decode("utf-8", "replace").replace("\r", "\n") if os.path.exists(got) else ""


def rdp_got(raw=False):
    """The same of what the RDP server was sent: letters, and a few keys. None may be held."""
    b, at, text, down, half, others = open(work + "/typed", "rb").read(), 0, "", set(), b"", []
    while at + 3 < len(b):
        n = struct.unpack(">H", b[at + 2:at + 4])[0] if b[at] == 3 else b[at + 1] if b[at + 1] < 128 else (b[at + 1] & 127) << 8 | b[at + 2]
        if at + n > len(b):
            break
        if b[at] & 3 == 0:
            i, end = at + (2 if b[at + 1] < 128 else 3), at + n
            while i < end:
                kind, flags = b[i] >> 5, b[i] & 31
                if kind == 4:
                    if flags & 1:
                        down.discard(("letter", b[i + 1:i + 3]))
                    else:
                        down.add(("letter", b[i + 1:i + 3]))
                        half += b[i + 1:i + 3]
                        try:
                            text += half.decode("utf-16-le")
                            half = b""
                        except UnicodeDecodeError:
                            pass  # the first of two
                elif kind == 0:
                    (down.discard if flags & 1 else down.add)(("key", b[i + 1]))
                    if not flags & 1:
                        text += {0x1c: "\n", 0x0f: "\t"}.get(b[i + 1], "")
                        others += [b[i + 1]] if b[i + 1] not in (0x1c, 0x0f) else []
                i += {0: 2, 1: 7, 2: 7, 3: 1, 4: 3, 5: 7}.get(kind, 1)
        at += n
    return (text, down, others) if raw else text


def copy(tab, text):
    """As if the person had copied it."""
    if browser == "chrome":
        tab.link.ask("Browser.grantPermissions", {"permissions": ["clipboardReadWrite", "clipboardSanitizedWrite"], **tab.person.context})
    tab.front()
    tab.js("(window.focus(), navigator.clipboard.writeText(" + json.dumps(text) + ").then(() => 1))")


def push(tab):
    """A click with the mouse on the button in the bar."""
    x, y = tab.js(f"(r => [r.left + r.width / 2, r.top + r.height / 2])({BUTTON}.getBoundingClientRect())")
    click(tab, round(x), round(y))


def over(tab, timeout=120):
    tab.wait(BUTTON + ".textContent === 'Paste'", "the paste is at its end", timeout)


def arrives(read, want, what, timeout=10):
    end = time.monotonic() + timeout
    while read() != want and time.monotonic() < end:
        time.sleep(0.1)
    have = read()
    check(have == want, what if have == want else f"{what}: {have[:300]!r} in place of {want[:300]!r}")


def escape(tab):
    if browser == "chrome":
        for t in ("rawKeyDown", "keyUp"):
            tab.ask("Input.dispatchKeyEvent", {"type": t, "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27})
    else:
        tab.type("\ue00c")


def define(tab, n, port, kind):
    api(tab, "DELETE", f"/api/systems/{n}")
    r = api(tab, "POST", "/api/systems", {"n": n, "name": f"paste-{n}", "host": "10.66.1.2", "tcp_port": port, "protocol": kind, "idle_min": 30,
                                         "screen": {"user": "", "domain": "", "view_only": False}})
    if r["status"] != 201:
        raise SystemExit(f"define: {r}")


def round_of(tab, kind, read, fresh):
    """What holds for both kinds of screen. fresh() has the device forget what it had."""
    tab.wait(f"!{BUTTON}.hidden", "the Paste button")
    for text, what in ((PLAIN, "plain text with its Enter"), (MIXED, "several lines, tabs, and what needs Shift"), (FOREIGN, "letters that are not ASCII")):
        fresh()
        copy(tab, text)
        push(tab)
        arrives(read, text, f"{kind}: {what}")
        over(tab)
        check(tab.js(NOTE) == "" and tab.js(CARD) == "", f"{kind}: no question and no warning")
    fresh()
    copy(tab, "a\r\nb\x01\x02c")
    push(tab)
    tab.wait(NOTE + " === '2 characters could not be sent: there is no key for them.'", "what has no key is said")
    arrives(read, "a\nbc", f"{kind}: what has no key is said, the rest arrives")

    # the browser refuses: a box
    fresh()
    tab.js("(navigator.clipboard.readText = () => Promise.reject(new Error('refused')), 1)")
    push(tab)
    tab.wait("document.querySelector('#card textarea') !== null", "the box")
    check(tab.js("document.activeElement === document.querySelector('#card textarea')"), f"{kind}: without the clipboard there is a box, ready to paste into")
    shot(tab, f"box-{kind}")
    tab.js("(window.old = document.querySelector('#card textarea'), old.value = " + json.dumps(MIXED) + ", 1)")
    press(tab, "Type it")
    arrives(read, MIXED, f"{kind}: from the box")
    over(tab)
    check(tab.js("old.value === '' && document.getElementById('card').hidden"), f"{kind}: the box is empty after it")
    tab.js("(delete navigator.clipboard.readText, 1)")

    # long, with somebody typing beside it
    fresh()
    copy(tab, LONG)
    push(tab)
    began = time.monotonic()
    tab.wait(BUTTON + ".textContent.includes('(1')", "it says how far it is")
    shot(tab, f"pasting-{kind}")
    tab.type("zzz")
    arrives(read, LONG, f"{kind}: {len(LONG)} characters, whole, and no other key among them", 120)
    print(f"     {len(LONG)} characters in {time.monotonic() - began:.0f} s")
    over(tab)

    # stopped by the button and by Esc
    for how, stop in (("the button", push), ("Esc", escape)):
        fresh()
        copy(tab, LONG)
        push(tab)
        tab.wait(BUTTON + ".textContent.includes('(1')", "it is on its way")
        stop(tab)
        tab.wait(NOTE + ".startsWith('The paste was stopped after ')", f"stopped by {how}")
        time.sleep(1)
        have = read()
        time.sleep(1)
        said = int(tab.js(NOTE).split(" after ")[1].split()[0])
        check(0 < len(have) < len(LONG) and LONG.startswith(have) and read() == have and said == len(have), f"{kind}: stopped by {how} after {said}: nothing comes after it ({len(have)})")
    # no Shift is left: a small letter stays one
    if kind == "VNC":
        fresh()
        tab.type("a")
        arrives(read, "a", f"{kind}: the keyboard is as before")

    # the screen is closed in the middle
    fresh()
    copy(tab, LONG)
    push(tab)
    tab.wait(BUTTON + ".textContent.includes('(1')", "it is on its way")
    press(tab, "Disconnect")
    tab.wait(CARD + ".includes('The paste was cut off after ')", "said on the card")
    time.sleep(1)
    have = read()
    time.sleep(1)
    check(0 < len(have) < len(LONG) and LONG.startswith(have) and read() == have and tab.js(BUTTON + ".hidden"), f"{kind}: closed in the middle: it ends, and the card says so")


servers = []
try:
    vncpw = work + "/vncpw"
    open(vncpw, "wb").write(out(["tigervncpasswd", "-f"], input=b"Vnc-Pass"))
    os.chmod(vncpw, 0o600)
    servers.append(device(["Xtigervnc", f":{d}", "-rfbport", str(5900 + d), "-SecurityTypes", "VncAuth", "-PasswordFile", vncpw, "-geometry", "1000x700", "-depth", "24", "-AlwaysShared"]))
    for _ in range(100):
        if os.path.exists(f"/tmp/.X11-unix/X{d}"):
            break
        time.sleep(0.1)
    servers.append(device(["unshare", "--user", "--map-user=1000", "--map-group=1000", "xterm", "-u8", "-bg", "white", "-fg", "black", "-geometry", "100x40+0+0", "-e", "sh", "-c",
                           f"stty raw -echo; exec dd bs=1 conv=notrunc oflag=append of={got} 2> /dev/null"],
                          env={**os.environ, "DISPLAY": f":{d}", "HOME": work, "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}))
    admin = login("admin", "Admin-pass-1")
    define(admin, 111, 5900 + d, "vnc")
    first_connection(admin, 111, "vnc", "")
    enter(admin, "Vnc-Pass")
    live(admin, "VNC")
    x, y = middle(admin)
    click(admin, x - 200, y)
    time.sleep(0.5)
    round_of(admin, "VNC", device_got, lambda: (time.sleep(0.3), open(got, "w").close()))

    # who may only watch
    api(admin, "DELETE", "/api/users/watcher")
    api(admin, "POST", "/api/users", {"name": "watcher", "password": "Watch-pass-1", "role": "user", "ports": [], "systems": {"111": "watch"}})
    who = login("watcher", "Watch-pass-1")
    who.go(f"{BASE}/screen/111")
    enter(who, "Vnc-Pass")
    live(who, "watch")
    open(got, "w").close()
    check(who.js(BUTTON + ".hidden"), "VNC: who may only watch has no Paste button")
    copy(who, PLAIN)
    who.js("(" + BUTTON + ".click(), 1)")
    time.sleep(2)
    check(device_got() == "" and who.js(NOTE + " + " + CARD) == "", "VNC: and nothing is typed if it is pressed all the same")

    open(mode, "w").write("typed")
    servers.append(device(["python3", "-I", here + "/../screen_rdp/hostile_server.py", "10.66.1.2", str(RDP), mode, work]))
    time.sleep(1)
    admin.front()
    define(admin, 112, RDP, "rdp")
    first_connection(admin, 112, "tls", "")
    live(admin, "RDP")

    # The server goes on noting: what it had before is passed over.
    seen = [""]
    round_of(admin, "RDP", lambda: rdp_got()[len(seen[0]):], lambda: (time.sleep(0.5), seen.__setitem__(0, rdp_got())))
    text, down, others = rdp_got(raw=True)
    check(not down and not others, f"RDP: no key is left held ({down}), and no other was sent ({others})")

    open(mode, "w").write("notext")
    press(admin, "Connect again")
    live(admin, "a server that takes no letters")
    copy(admin, PLAIN)
    push(admin)
    admin.wait(NOTE + ".startsWith('This server takes no text typed as keys')", "said")
    check(rdp_got() == "", "RDP: a server that takes no text as keys: said, and nothing sent")

    log_text = open(W + "/state/audit.log").read() + open(W + "/service.log").read() + open(W + "/devtls.log").read()
    check(not any(t in log_text for t in ("show version", "Admin_1", "quick Brown")), "the logs have nothing of the texts")
finally:
    B.close()
    for s in servers:
        s.terminate()
sys.exit(1 if bad else 0)
