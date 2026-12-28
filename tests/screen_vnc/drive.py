# SPDX-License-Identifier: GPL-2.0-only
"""VNC servers of every kind of login, opened from con-ng's page in a real browser: First
connection, the login, the picture, typing, view only, another certificate. See run.sh."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from page import *  # noqa: E402,F403

# --- The devices ---
vncpw = work + "/vncpw"
open(vncpw, "wb").write(out(["tigervncpasswd", "-f"], input=b"Vnc-Pass"))
os.chmod(vncpw, 0o600)
prints = {n: certificate(n) for n in ("one", "two")}
first = 1 if browser == "chrome" else 11
servers = {}


def terminal(d, place, inside):
    # Not as root: xterm would then set its groups, which this name space refuses, and end without a word.
    device(["unshare", "--user", "--map-user=1000", "--map-group=1000", "xterm", "-fn", "fixed", "-bg", "white", "-fg", "black", "-geometry", place,
            "-e", "sh", "-c", inside], env={**os.environ, "DISPLAY": f":{d}", "HOME": work})


def server(d, types, cert="one", inside="sh"):
    args = ["Xtigervnc", f":{d}", "-rfbport", str(5900 + d), "-SecurityTypes", types, "-PasswordFile", vncpw, "-geometry", "1000x700", "-depth", "24",
            "-AlwaysShared", "-PlainUsers", "*", "-pam_service", "vnc"]
    if "X509" in types:
        args += ["-X509Cert", f"{work}/{cert}.pem", "-X509Key", f"{work}/{cert}.key"]
    servers[d] = device(args)
    for _ in range(100):
        if os.path.exists(f"/tmp/.X11-unix/X{d}"):
            break
        time.sleep(0.1)
    terminal(d, "100x50+0+0", inside)


def typed(tab, d, text):
    """Types a command into the device's terminal: whether it arrived there."""
    f = f"{work}/typed-{d}-{text}"
    x, y = middle(tab)
    click(tab, x - 100, y)
    time.sleep(0.3)
    tab.type(f"echo {text} > {f}\r")
    end = time.monotonic() + 6
    while time.monotonic() < end:
        if os.path.exists(f) and open(f).read() == text + "\n":
            return True
        time.sleep(0.1)
    return False


def define(tab, n, d):
    r = api(tab, "POST", "/api/systems", {"n": n, "name": f"desk-{d}", "host": "10.66.1.2", "tcp_port": 5900 + d, "protocol": "vnc", "idle_min": 30,
                                         "screen": {"user": "", "domain": "", "view_only": False}})
    if r["status"] != 201:
        raise SystemExit(f"define: {r}")


try:
    server(first, "VncAuth")
    server(first + 1, "TLSVnc")
    server(first + 2, "X509Vnc")
    server(first + 3, "X509Plain")
    server(first + 4, "None")
    server(first + 5, "TLSPlain")
    server(first + 6, "X509None")
    admin = login("admin", "Admin-pass-1")
    offers = json.loads(api(admin, "GET", "/api/me")["text"])["screens"]
    check("vnc" in offers, f"the unit offers {offers}")
    plan = [(0, "vnc", None, "Vnc-Pass", "worked out by somebody who records"), (1, "tls-vnc", None, "Vnc-Pass", "pretend to be this device"),
            (2, "x509-vnc", None, "Vnc-Pass", prints["one"]), (3, "x509-plain", "tester", "Plain-Pass-1", prints["one"]),
            (4, "none", None, None, "Anybody who reaches this device"), (5, "tls-plain", "tester", "Plain-Pass-1", "cannot be saved"),
            (6, "x509-none", None, None, prints["one"])]
    for i, sec, user, pw, text in plan:
        n, d = 101 + i, first + i
        if browser == "firefox":
            api(admin, "DELETE", f"/api/systems/{n}")
        define(admin, n, d)
        first_connection(admin, n, sec, text)
        if pw:
            enter(admin, "wrong", user)
            admin.wait(CARD + ".includes('refused')", f"{sec}: a wrong password is said")
            enter(admin, pw, user)
        live(admin, sec)
        check(typed(admin, d, "hello"), f"{sec}: the picture is there, and what is typed arrives")
        shot(admin, sec)
        x, y = middle(admin)
        seen = {pixel(admin, x - 250 + 7 * k, y) for k in range(5)}
        check((255, 255, 255) in seen, f"{sec}: the terminal's white is on the page ({seen})")
        press(admin, "Disconnect")
        admin.wait(CARD + ".includes('You disconnected')", "disconnected")

    # Somebody who may only watch.
    api(admin, "DELETE", "/api/users/watcher")
    r = api(admin, "POST", "/api/users", {"name": "watcher", "password": "Watch-pass-1", "role": "user", "ports": [], "systems": {"101": "watch"}})
    check(r["status"] in (200, 201, 204), f"a user who may watch: {r['status']}")
    who = login("watcher", "Watch-pass-1")
    who.go(f"{BASE}/screen/101")
    enter(who, "Vnc-Pass")
    live(who, "watch")
    check("view only" in who.js("document.getElementById('marks').innerText"), "the bar says view only")
    check(not typed(who, first, "watched"), "what a watcher types does not arrive")
    admin.go(f"{BASE}/screen/101")
    enter(admin, "Vnc-Pass")
    live(admin, "a second one")
    admin.wait("document.getElementById('others').innerText.includes('watcher')", "who else is there")
    check(typed(admin, first, "both"), "two at once: the other one types")
    check(people() == "OK 2", f"both count as people for the automatic restart ({people()})")
    ports = json.loads(api(admin, "GET", "/api/ports")["text"])
    s = [p for p in ports if p["n"] == 101][0]["screen"]
    other = [o for o in s["open"] if o["who"] == "watcher"][0]
    r = api(admin, "POST", "/api/ports/101/screen/end", {"screen": other["id"]})
    who.wait(CARD + ".includes('admin (administrator) ended this screen')", "the one who loses it is told")
    check(who.js("document.getElementById('stage').className.includes('gone') && document.querySelector('#picture iframe') !== null"), "and the last picture stays, greyed")

    press(admin, "Disconnect")
    if browser == "chrome":
        # The echo of a key beside something that moves on the same screen.
        server(9, "None", inside="stty raw -echo; while :; do printf '\\033[41m\\033[2J'; dd bs=1 count=1 2>/dev/null >/dev/null; printf '\\033[42m\\033[2J'; dd bs=1 count=1 2>/dev/null > /dev/null; done")
        terminal(9, "60x50+620+0", "while :; do head -c 3000 /dev/urandom | base64; sleep 0.05; done")
        define(admin, 109, 9)
        first_connection(admin, 109, "none", "Anybody")
        live(admin, "moving")
        x, y = middle(admin)
        click(admin, x - 200, y)
        time.sleep(4)
        late = []
        for k in range(12):
            was = pixel(admin, x - 200, y)
            t = time.monotonic()
            admin.type("x")
            while pixel(admin, x - 200, y) == was and time.monotonic() - t < 15:
                time.sleep(0.02)
            late.append(round(time.monotonic() - t, 2))
            time.sleep(0.7)
        check(max(late) <= 2, f"a key beside something that moves is seen after {late} s")
        press(admin, "Disconnect")

    end = time.monotonic() + 15
    while people() != "OK 0" and time.monotonic() < end:
        time.sleep(0.2)
    check(people() == "OK 0", "nobody at a screen any more: nobody counts")

    # A viewer that does not load is said at once, and not laid to the browser.
    admin.go(f"{BASE}/screen/101")
    enter(admin, "Vnc-Pass")
    live(admin, "before the frame is lost")
    press(admin, "Disconnect")
    frame = admin.js("(s => { const was = s.dataset.frame; s.dataset.frame = '/static/not-there'; return was; })(document.getElementById('stage'))")
    press(admin, "Connect again")
    began = time.monotonic()
    admin.wait(CARD + ".includes('The viewer did not load. The network may have changed')", "a viewer that is not there")
    check(time.monotonic() - began < 8, f"a viewer that is not there is said after {time.monotonic() - began:.1f} s")
    admin.js(f"(document.getElementById('stage').dataset.frame = {json.dumps(frame)}, 1)")
    press(admin, "Connect again")

    # A login typed for what the system was before is not sent.
    enter(admin, "wrong")
    admin.wait(CARD + ".includes('refused')", "refused")
    now = [s for s in json.loads(api(admin, "GET", "/api/systems")["text"]) if s["n"] == 101][0]
    r = api(admin, "PUT", "/api/systems/101", {"n": 101, "name": now["name"], "host": "10.66.1.2", "tcp_port": 5900 + first, "protocol": "vnc", "idle_min": 30,
                                               "screen": {"user": "somebody", "domain": "", "view_only": False}})
    check(r["status"] == 200, f"the system is changed meanwhile: {r}")
    enter(admin, "Vnc-Pass")
    admin.wait(CARD + ".includes('changed while you typed')", "the page says that the system was changed")
    enter(admin, "Vnc-Pass")
    live(admin, "typed anew")
    press(admin, "Disconnect")

    # The device shows another certificate: no connection for anybody, and no question there. In the
    # settings it can be accepted, and then the saved password goes on being used.
    now = [s for s in json.loads(api(admin, "GET", "/api/systems")["text"]) if s["n"] == 103][0]
    place = {"protocol": "vnc", "host": now["host"], "tcp_port": now["tcp_port"], "user": now["screen"]["user"], "domain": now["screen"].get("domain", ""),
             "sec": now["screen"]["sec"], "tls": now["screen"]["tls"], "pin": now["cert"]["sha384"]}
    r = api(admin, "PUT", "/api/systems/103/secret", {"password": "Vnc-Pass", "for": place})
    check(r["status"] == 200, f"the password is saved: {r['status']} {r['text'][:200] if r['status'] != 200 else ''}")
    servers[first + 2].terminate()
    servers[first + 2].wait()
    server(first + 2, "X509Vnc", cert="two")
    admin.go(f"{BASE}/screen/103")
    admin.wait(CARD + ".includes('certificate has changed')", "a changed certificate is said")
    check("no password was sent" in admin.js(CARD) and admin.js("[...document.querySelectorAll('#card button')].map(b => b.textContent).join()") == "Try again",
          "no connection, and nothing to accept there")
    time.sleep(10)  # one look in 10 s
    form(admin, 103)
    got = look(admin)
    check(prints["two"] in got[1] and "not the accepted certificate" in got[1], "the settings show the new certificate, and that it is another one")
    accept(admin, 103)
    live(admin, "accepted anew, with the saved password")
    check(typed(admin, first + 2, "again"), "accepted anew, and it works")
    log_text = open(W + "/state/audit.log").read() + open(W + "/service.log").read()
    check("Vnc-Pass" not in log_text and "Plain-Pass" not in log_text and "screen of NET-A opened" in log_text, "the logs have who and when, and no password")
finally:
    B.close()
    for s in servers.values():
        s.terminate()
sys.exit(1 if bad else 0)
