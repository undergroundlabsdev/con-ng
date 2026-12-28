# SPDX-License-Identifier: GPL-2.0-only
"""What the tests of con-ng's screens in a real browser share: the browser, con-ng's pages and
forms, and programs in the devices' network. See run.sh."""
import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import time
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../guard_browser"))
import browsers  # noqa: E402

browser, work = sys.argv[1:3]
W, FAR = os.environ["W"], os.environ["FAR"]
BASE = "https://unit.test:8443"  # the name that browsers.py makes the browsers find
bad = []
log = open(work + "/devices.log", "ab")
B = {"chrome": browsers.Chrome, "firefox": browsers.Firefox}[browser](
    os.environ[browser.upper()], work + "/profile", **({"lib": os.environ.get("CHROME_LIB")} if browser == "chrome" else {}))


def check(ok, text):
    bad.append(1) if not ok else None
    print(("ok   " if ok else "FAIL ") + browser + ": " + text, flush=True)


def out(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True, **kw).stdout


def device(args, **kw):
    return subprocess.Popen(["nsenter", f"--net=/proc/{FAR}/ns/net", *args], stdout=log, stderr=log, start_new_session=True, **kw)


def certificate(name):
    out(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", f"{work}/{name}.key",
         "-out", f"{work}/{name}.pem", "-days", "2", "-subj", f"/CN={name}"])
    der = base64.b64decode("".join(open(f"{work}/{name}.pem").read().split("-----")[2].split()))
    return hashlib.sha384(der).hexdigest()


def login(name, password):
    tab = B.person().tab()
    for k in range(10):
        tab.go(BASE + "/login")
        try:
            tab.wait("document.querySelector('input[name=password]') !== null", "the login page", 5)
            break
        except Exception as e:  # the service may still be starting
            if k == 9:
                raise SystemExit(f"no login page: {e}")
            time.sleep(0.3)
    tab.js(f"(document.querySelector('input[name=name]').value = {json.dumps(name)}, document.querySelector('input[name=password]').value = {json.dumps(password)},"
           " setTimeout(() => document.querySelector('form').requestSubmit(), 50), 1)")
    tab.wait("location.pathname !== '/login'", "logged in")
    if tab.js("location.pathname === '/password'"):  # somebody new chooses a password
        tab.wait("document.querySelectorAll('input[type=password]').length >= 3", "the form for a new password")
        tab.js("(document.querySelectorAll('input[type=password]').forEach((e, i) => { e.value = i ? 'Own-pass-22' : " + json.dumps(password) + "; }),"
               " setTimeout(() => document.querySelector('form').requestSubmit(), 50), 1)")
    tab.at("/", "logged in")
    return tab


def shot(tab, name):
    """A picture of the page into the folder SHOTS, for a person to look at."""
    if not os.environ.get("SHOTS"):
        return
    if browser == "chrome":
        data = tab.ask("Page.captureScreenshot")["data"]
    else:
        data = tab.link.ask("browsingContext.captureScreenshot", {"context": tab.target})["data"]
    open(f"{os.environ['SHOTS']}/{browser}-{name}.png", "wb").write(base64.b64decode(data))


def api(tab, method, path, body=None):
    return tab.js(f"fetch({json.dumps(path)}, {{method: {json.dumps(method)}, headers: {{'Content-Type': 'application/json'}}, "
                  f"body: {json.dumps(json.dumps(body)) if body is not None else 'undefined'}}}).then(async r => ({{status: r.status, text: await r.text()}}))")


CARD = "(document.getElementById('card').hidden ? '' : document.getElementById('card').innerText)"


def press(tab, text):
    tab.wait(f"[...document.querySelectorAll('button')].some(b => !b.hidden && !b.disabled && b.textContent.startsWith({json.dumps(text)}))", f"the button {text}")
    tab.js(f"([...document.querySelectorAll('button')].find(b => !b.hidden && b.textContent.startsWith({json.dumps(text)})).click(), 1)")


def click(tab, x, y):
    if browser == "chrome":
        for t in ("mouseMoved", "mousePressed", "mouseReleased"):
            tab.ask("Input.dispatchMouseEvent", {"type": t, "x": x, "y": y, "button": "none" if t == "mouseMoved" else "left", "clickCount": 1})
    else:
        tab.link.ask("input.performActions", {"context": tab.target, "actions": [{"type": "pointer", "id": "m", "actions": [
            {"type": "pointerMove", "x": x, "y": y}, {"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0}]}]})


def pixel(tab, x, y):
    """The colour of one point of the page as the browser shows it."""
    clip = {"x": x, "y": y, "width": 2, "height": 2}
    if browser == "chrome":
        data = tab.ask("Page.captureScreenshot", {"clip": {**clip, "scale": 1}})["data"]
    else:
        data = tab.link.ask("browsingContext.captureScreenshot", {"context": tab.target, "clip": {"type": "box", **clip}})["data"]
    b, at, idat = base64.b64decode(data), 8, b""
    while at < len(b):
        n, kind = struct.unpack(">I4s", b[at:at + 8])
        idat += b[at + 8:at + 8 + n] if kind == b"IDAT" else b""
        at += n + 12
    return tuple(zlib.decompress(idat)[1:4])  # the first point of the first line: as it is, whatever the filter


def live(tab, what):
    tab.wait("document.getElementById('status').className.includes('live')", what + ": the picture")


def middle(tab):
    return tab.js("(r => [r.left + r.width / 2, r.top + r.height / 2])(document.getElementById('picture').getBoundingClientRect())")


def form(tab, n):
    """The system's form in the settings, where alone a device is asked and accepted."""
    tab.go(BASE + "/")
    tab.wait(f"[...document.querySelectorAll('#strip .tile')].length >= {n - 100}", "the tiles")
    tab.js("(document.getElementById('settings-open').click(), 1)")
    tab.wait("document.querySelector('[data-tab=systems]') !== null", "the settings")
    tab.js("(document.querySelector('[data-tab=systems]').click(), 1)")
    label = "NET-" + chr(ord("A") + n - 101)
    row = f"[...document.querySelectorAll('#sys-list tr')].find(r => r.textContent.includes({json.dumps(label)}))"
    tab.wait(f"!!({row})", f"{label} in the list")
    tab.js(f"(({row}).querySelector('button').click(), 1)")
    tab.wait("!document.getElementById('sys-form').hidden && !document.getElementById('sys-screen-ask').disabled", "its form")


OFFER = "document.getElementById('sys-screen-offer').innerText"


def look(tab):
    tab.js("(document.getElementById('sys-screen-ask').click(), 1)")
    tab.wait("!document.getElementById('sys-screen-accept').hidden", "what the device offers", 50)
    return tab.js("[document.querySelector('input[name=sys_screen_sec]:checked').value, " + OFFER + "]")


def accept(tab, n):
    tab.js("(document.getElementById('sys-screen-accept').click(), 1)")
    # the offer goes when the unit has answered; an error would stand there
    tab.wait(OFFER + " === '' && document.getElementById('sys-screen-state').textContent.startsWith('Accepted')", "accepted")
    tab.go(f"{BASE}/screen/{n}")


def first_connection(tab, n, sec, text):
    tab.go(f"{BASE}/screen/{n}")
    tab.wait(CARD + ".includes('Nothing is accepted for this device yet')", "the screen's page says that it is not set up")
    form(tab, n)
    got = look(tab)
    check(got[0] == sec and text in got[1], f"{sec}: proposed at First connection, in words")
    shot(tab, "first-connection-" + sec)
    accept(tab, n)


def enter(tab, password, user=None):
    tab.wait("document.querySelector('input[name=device-password]') !== null", "the login's form")
    if user is not None:
        tab.js(f"(document.querySelector('input[name=device-user]').value = {json.dumps(user)}, 1)")
    tab.js(f"(document.querySelector('input[name=device-password]').value = {json.dumps(password)}, 1)")
    press(tab, "Connect")


def people():
    """How many are at work, as the unit's automatic restart asks it (con-answers)."""
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(5)
        c.connect(W + "/state/attach.sock")
        c.sendall(b"PEOPLE\n")
        return c.makefile().readline().strip()
