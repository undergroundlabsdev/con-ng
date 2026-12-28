# SPDX-License-Identifier: GPL-2.0-only
"""FreeRDP's server, opened from con-ng's page in a real browser: First connection, the login, the
picture, keys and the mouse, a changed certificate, and a console beside it. See
../screen_vnc/run.sh (DRIVE=../screen_rdp/drive.py)."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../screen_vnc"))
from page import *  # noqa: E402,F403

d = 21 if browser == "chrome" else 31
NLA, TLS, OLD = 3300 + d, 3400 + d, 3500 + d
servers, X = {}, None


def server(port, sec, folder=None):  # each has a certificate of its own in its folder
    home = f"{work}/{folder or port}"
    os.makedirs(home, exist_ok=True)
    servers[port] = device(["freerdp-shadow-cli3", f"/port:{port}", "/bind-address:10.66.1.2", f"/sec:{sec}", f"/sam-file:{work}/sam", *(["-auth"] if sec == "tls" else [])],
                           env={**os.environ, "DISPLAY": f":{d}", "HOME": home, "XDG_CONFIG_HOME": home})
    for _ in range(200):
        if f":{port:04X} " in open(f"/proc/{FAR}/net/tcp").read():
            return
        time.sleep(0.1)
    raise SystemExit("FreeRDP's server does not listen")


CODES = {"-": "Minus", ".": "Period", "\r": "Enter", " ": "Space"}


def typed(tab, name, first_click=True, script=None):
    """Types a command into the device's terminal, by keys as a keyboard has them: whether it arrived."""
    if first_click:
        x, y = middle(tab)
        click(tab, x - 200, y)
        time.sleep(0.3)
    text = (script or f"touch {name}") + "\r"
    if browser == "chrome":
        for ch in text:
            key = {"key": "Enter" if ch == "\r" else ch, "code": CODES.get(ch) or ("Digit" if ch.isdigit() else "Key") + ch.upper()}
            for t in ("rawKeyDown", "keyUp"):
                tab.ask("Input.dispatchKeyEvent", {"type": t, **key})
    else:
        tab.type(text)
    until = time.monotonic() + 8
    while time.monotonic() < until:
        if os.path.exists(f"{work}/{name}"):
            return True
        time.sleep(0.1)
    print("     the page said:", repr(tab.js(CARD)), tab.js("document.getElementById('status').innerText"))
    shot(tab, "not-typed-" + name)
    return False


def define(tab, n, port, user="", domain=""):
    api(tab, "DELETE", f"/api/systems/{n}")
    r = api(tab, "POST", "/api/systems", {"n": n, "name": f"win-{n}", "host": "10.66.1.2", "tcp_port": port, "protocol": "rdp", "idle_min": 30,
                                         "screen": {"user": user, "domain": domain, "view_only": False}})
    if r["status"] != 201:
        raise SystemExit(f"define: {r}")


def white(tab, what):
    x, y = middle(tab)
    until = time.monotonic() + 10
    while time.monotonic() < until:
        seen = {pixel(tab, x - 250 + 7 * k, y) for k in range(5)}
        if any(min(c) > 0xf0 for c in seen):
            time.sleep(1)  # Chrome drops a click on a frame that moved just before, and a picture of a part of the page moves it
            return check(True, what + ": the terminal's white is on the page")
        time.sleep(0.3)
    shot(tab, "not-white")
    check(False, f"{what}: the terminal's white is on the page ({seen}); {tab.js(CARD)!r}")


try:
    open(work + "/sam", "wb").write(out(["winpr-hash3", "-u", "tester", "-p", "Rdp-Pass-1", "-f", "sam"]) + out(["winpr-hash3", "-u", "anna", "-d", "OFFICE", "-p", "Rdp-Pass-2", "-f", "sam"]))
    X = subprocess.Popen(["Xtigervnc", f":{d}", "-SecurityTypes", "None", "-geometry", "1000x700", "-depth", "24"], stdout=log, stderr=log)
    while not os.path.exists(f"/tmp/.X11-unix/X{d}"):
        time.sleep(0.1)
    subprocess.Popen(["unshare", "--user", "--map-user=1000", "--map-group=1000", "xterm", "-fn", "fixed", "-bg", "white", "-fg", "black", "-geometry", "100x50+0+0", "-e", "sh"],
                     stdout=log, stderr=log, cwd=work, env={**os.environ, "DISPLAY": f":{d}", "HOME": work})
    open(work + "/mouse.sh", "w").write("stty raw -echo; printf '\\033[?1000h'; touch ready; dd bs=1 count=18 of=mouse 2>/dev/null; printf '\\033[?1000l'; stty sane\n")
    server(NLA, "nla")
    server(TLS, "tls")
    server(OLD, "rdp")
    admin = login("admin", "Admin-pass-1")
    check("rdp" in json.loads(api(admin, "GET", "/api/me")["text"])["screens"], "the unit offers RDP")

    define(admin, 101, NLA, "tester")
    first_connection(admin, 101, "nla", "")
    enter(admin, "wrong")
    admin.wait(CARD + ".includes('refused')", "a wrong password is said")
    enter(admin, "Rdp-Pass-1")
    live(admin, "NLA")
    white(admin, "nla")
    check(typed(admin, "hello-1"), "nla: what is typed arrives")
    shot(admin, "nla")
    # The terminal tells of the mouse: 3 bytes for each press, release and notch of the wheel.
    check(typed(admin, "ready", script="sh mouse.sh"), "the terminal listens to the mouse")
    x, y = middle(admin)
    click(admin, x - 200, y)
    if browser == "chrome":
        admin.ask("Input.dispatchMouseEvent", {"type": "mouseWheel", "x": x - 200, "y": y, "deltaX": 0, "deltaY": 120})
    else:
        admin.link.ask("input.performActions", {"context": admin.target, "actions": [{"type": "wheel", "id": "w", "actions": [
            {"type": "scroll", "x": round(x - 200), "y": round(y), "deltaX": 0, "deltaY": 120}]}]})
    until, got = time.monotonic() + 8, b""
    while len(got) < 18 and time.monotonic() < until:
        time.sleep(0.2)
        got = open(work + "/mouse", "rb").read()
    told = [(m[0] - 32, m[1] - 33, m[2] - 33) for m in got.split(b"\x1b[M")[1:]]
    # where the click is on the desktop, in the terminal's letters of 6 x 13 points
    at = admin.js(f"(r => {{ const s = 1000 / 700 > r.width / r.height ? r.width / 1000 : r.height / 700;"
                  f" return [({x - 200} - r.left - (r.width - 1000 * s) / 2) / s, ({y} - r.top - (r.height - 700 * s) / 2) / s]; }})(document.getElementById('picture').getBoundingClientRect())")
    check([m[0] for m in told] == [0, 3, 65] and abs(told[0][1] - at[0] / 6) < 2 and abs(told[0][2] - at[1] / 13) < 2, f"press, release and the wheel arrive at their place ({told}, {at})")
    check(people() == "OK 1", "it counts as a person")
    press(admin, "Disconnect")
    admin.wait(CARD + ".includes('You disconnected')", "disconnected")
    check(admin.js("performance.getEntriesByType('resource').filter(e => e.name.includes('con-ng-rdp.wasm')).length") > 0, "the page fetched the viewer")
    admin.go(f"{BASE}/screen/101")
    admin.wait("document.querySelector('input[name=device-password]') !== null", "the login's form again")
    check(admin.js("performance.getEntriesByType('resource').filter(e => e.name.includes('con-ng-rdp.wasm')).length") == 0, "the next visit has it from the browser's own store")

    # another user, with a domain
    admin.wait("document.querySelector('input[name=device-domain]') !== null", "the form asks for the domain")
    admin.js("(document.querySelector('input[name=device-domain]').value = 'OFFICE', 1)")
    enter(admin, "Rdp-Pass-2", "anna")
    live(admin, "a domain's user")
    white(admin, "a domain's user")
    check(typed(admin, "hello-0", False), "a domain's user: one can type without a click first")
    check(typed(admin, "hello-2"), "a domain's user: what is typed arrives")
    press(admin, "Disconnect")

    # without NLA people log in on the screen itself: nothing is asked here
    define(admin, 102, TLS)
    first_connection(admin, 102, "tls", "")
    live(admin, "without NLA")
    white(admin, "tls")
    check("no NLA" in admin.js("document.getElementById('marks').innerText"), "the bar says that there is no NLA")
    press(admin, "Disconnect")

    for k in range(30):  # with an OffscreenCanvas, Firefox showed a black screen now and then
        admin.go(f"{BASE}/screen/102")
        time.sleep(0.3)
        live(admin, "without NLA")
        x, y = middle(admin)
        until = time.monotonic() + 5
        while (c := pixel(admin, x - 250, y))[0] < 0xf0 and time.monotonic() < until:
            time.sleep(0.1)
        if c[0] < 0xf0:
            break
    check(c[0] >= 0xf0, f"30 openings, each with its picture ({k + 1})")
    # only the old encryption: refused, with the list beside it
    define(admin, 103, OLD)
    form(admin, 103)
    admin.js("(document.getElementById('sys-screen-ask').click(), 1)")
    admin.wait("document.getElementById('sys-form').innerText.includes('old encryption')", "a server with the old encryption only is refused in words")
    shot(admin, "refused")
    check(admin.js("[...document.querySelectorAll('#sys-form details')].some(e => e.offsetParent && e.innerText.startsWith('Which Windows'))"), "with the list of what can be reached")
    check(admin.js("document.querySelector('[name=sys_view_only]').offsetParent === null && document.querySelector('[name=sys_domain]').offsetParent !== null"),
          "the form has a domain and no view only")

    # somebody who may only watch gets no RDP
    api(admin, "DELETE", "/api/users/watcher")
    api(admin, "POST", "/api/users", {"name": "watcher", "password": "Watch-pass-1", "role": "user", "ports": [], "systems": {"101": "watch"}})
    who = login("watcher", "Watch-pass-1")
    r = api(who, "POST", "/api/ports/101/screen", {"password": "Rdp-Pass-1"})
    check(r["status"] == 403, f"somebody who may only watch is refused ({r['status']} {r['text'][:120]})")

    # another certificate: nobody gets in; accepted, the saved password goes on being used
    now = [s for s in json.loads(api(admin, "GET", "/api/systems")["text"]) if s["n"] == 101][0]
    check(bool(now["cert"].get("until")), f"the certificate's last day is kept ({now['cert'].get('until')})")
    place = {"protocol": "rdp", "host": now["host"], "tcp_port": now["tcp_port"], "user": "tester", "domain": "", "sec": "nla", "tls": now["screen"]["tls"], "pin": now["cert"]["sha384"]}
    r = api(admin, "PUT", "/api/systems/101/secret", {"password": "Rdp-Pass-1", "for": place})
    check(r["status"] == 200, f"the password is saved ({r['status']})")
    servers[NLA].terminate()
    servers[NLA].wait()
    server(NLA, "nla", "another")
    admin.go(f"{BASE}/screen/101")
    admin.wait(CARD + ".includes('certificate has changed')", "a changed certificate is said")
    check("no password was sent" in admin.js(CARD), "and no password was sent")
    time.sleep(10)  # one look in 10 s
    form(admin, 101)
    look(admin)
    accept(admin, 101)
    live(admin, "accepted anew, with the saved password")
    check(typed(admin, "hello-3"), "accepted anew, and it works")

    # the server goes away
    servers[NLA].terminate()
    admin.wait(CARD + " !== ''", "the end is said")
    check(True, "the server goes away: " + repr(admin.js(CARD)[:90]))
    text = open(W + "/state/audit.log").read() + open(W + "/service.log").read()
    check("Rdp-Pass" not in text and "screen of NET-A opened" in text, "the logs have who and when, and no password")
finally:
    B.close()
    for s in servers.values():
        s.terminate()
    if X:
        X.terminate()
sys.exit(1 if bad else 0)
