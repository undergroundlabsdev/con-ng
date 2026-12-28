# SPDX-License-Identifier: GPL-2.0-only
"""run.sh's checks: a unit's web UI (in Go, in C behind lighttpd) or mothership's, a hostile device
on another port of the same name, and a real browser between them.

  guard_browser.py MAKE BROWSER W NEW [OLD]
      MAKE go, c or mothership; BROWSER chrome or firefox (its program in $CHROME, $FIREFOX);
      W a work folder; NEW and OLD the builds run.sh made, OLD of a tree without the guard: with
      it the device must first get a working login there, and the two change places under an
      open page, as in an update and back.
Everything listens on the loopback and is ended by its process id."""
import http.client
import json
import os
import pty
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import tty

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from browsers import Chrome, Firefox, Gone  # noqa: E402
from device import Device, Thief  # noqa: E402

MAKE, BROWSER, W, NEW = sys.argv[1:5]
OLD = sys.argv[5] if len(sys.argv) > 5 else None
MS = MAKE == "mothership"
COOKIE = "__Host-mothership" if MS else "__Host-con-ng"
ADMIN, FIRST = {"go": ("admin", "admin"), "c": ("root", "default"), "mothership": ("admin", "admin")}[MAKE]
PW = "a password for the test"
PORT = "/port/1"  # a port's address; mothership's is known once its unit is there
ONLY = [x for x in os.environ.get("ONLY", "").split(";") if x]  # these steps alone, by their names; SHOTS: a folder for pictures
failed = []


def say(kind, name, what=""):
    print(f"{kind:4} {MAKE} {BROWSER}: {name}{': ' + str(what) if what else ''}", flush=True)


def ok(name, what=""):
    say("ok", name, what)


def fact(name, what):
    say("fact", name, what)


def need(cond, what):
    if not cond:
        raise AssertionError(what)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---- what is tested

class Procs:
    def __init__(self):
        self.procs = []

    def run(self, name, *argv):
        log = open(f"{W}/{name}.log", "ab")
        self.procs.append(subprocess.Popen(argv, stdout=log, stderr=log, stdin=subprocess.DEVNULL))

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        self.procs = []


class Service(Procs):
    """The service of one of the two builds, always on the same port and state."""

    def __init__(self):
        super().__init__()
        self.port, self.state, self.beside = free_port(), W + "/state", Procs()
        self.url = f"https://unit.test:{self.port}"
        os.mkdir(self.state, 0o700)
        if MAKE == "c":
            self.ptys = {}
            for i in range(1, 5):
                m, s = pty.openpty()
                tty.setraw(s)
                self.ptys[m] = (i, s)
                os.symlink(os.ttyname(s), f"{W}/tty{i}")
            threading.Thread(target=self.devices, daemon=True).start()
        if MS:
            self.link, self.unit = free_port(), W + "/unit"
            os.mkdir(self.unit, 0o700)
            self.ms("-name", "127.0.0.1", "-link", f"127.0.0.1:{self.link}", "init")

    def devices(self):
        while True:
            for m in select.select(list(self.ptys), [], [])[0]:
                d = os.read(m, 4096)
                os.write(m, d.replace(b"\r", f"\r\nsim-{self.ptys[m][0]:02d}> ".encode()))

    def ms(self, *a, give=None):
        r = subprocess.run([NEW + "/mothership", "-state", self.state, *a], input=give, capture_output=True, text=True, timeout=60)
        need(r.returncode == 0, f"mothership {a}: {r.stdout} {r.stderr}")
        return r.stdout

    def start(self, build):
        listen = f"127.0.0.1:{self.port}"
        if MAKE == "go":
            self.run("service", build + "/con-consoled", "-state", self.state, "-sim", "-listen", listen,
                     "-mothership-socket", W + "/m.sock", "-uplink-socket", W + "/u.sock")
        elif MS:
            self.run("service", build + "/mothership", "-state", self.state, "-listen", listen, "-link", f"127.0.0.1:{self.link}")
        else:
            self.run("service", build + "/con-consoled-c", "-state", self.state, "-ports", W + "/tty%d", "-first", "1",
                     "-mothership-socket", W + "/m.sock", "-web-socket", W + "/web.sock", "-web-files", build + "/web")
            with open(build + "/lighttpd.conf") as f:
                conf = f.read()
            for a, b in (("@W@", W), ("@WEB@", build + "/web"), ("@PORT@", str(self.port))):
                conf = conf.replace(a, b)
            with open(W + "/lighttpd.conf", "w") as f:
                f.write(conf)
            self.run("lighttpd", *os.environ["LIGHTTPD"].split(), "-D", "-f", W + "/lighttpd.conf")
        end = time.monotonic() + 60
        while True:
            try:
                if Thief(self.port, COOKIE, "x").ask("GET", "/login")[0] == 200:
                    return
            except OSError:
                pass
            need(time.monotonic() < end and all(p.poll() is None for p in self.procs), f"the service did not start: see {W}/service.log")
            time.sleep(0.2)

    def swap(self, build):
        self.stop()
        self.start(build)
        if MS:  # con-uplink waits longer after each lost link: a fresh one
            old = self.beside.procs.pop()
            old.terminate()
            old.wait(20)
            self.beside.run("uplink", *self.uplink)
            self.online()

    def enrol(self):
        """mothership's unit: con-consoled with simulated ports, and con-uplink."""
        sock = ("-mothership-socket", W + "/m.sock", "-uplink-socket", W + "/u.sock")
        self.beside.run("unit", NEW + "/con-consoled", "-state", self.unit, "-sim", "-listen", f"127.0.0.1:{free_port()}", *sock)
        link = [NEW + "/con-uplink", "-state", self.unit, "-status", self.unit + "/uplink.json", *sock]
        self.ms("addbranch", "Lab")
        join = re.search(r"^doas con-mothership join (\S+) (\S+) (\S+) (\S+)", self.ms("adddevice", "sim1", "-branch", "Lab"), re.M)
        r = subprocess.run(link + ["join", join[1], join[2], "-", join[4]], input=join[3] + "\n", capture_output=True, text=True, timeout=60)
        need(r.returncode == 0, r.stderr)
        self.uplink = link
        self.beside.run("uplink", *link)
        self.online()

    def online(self):
        end = time.monotonic() + 120
        while not re.search(r"^sim1 Root/Lab online", self.ms("devices"), re.M):
            need(time.monotonic() < end, "the unit is not online")
            time.sleep(0.5)


def routes():
    """Every route of the service, from the source."""
    here = os.path.dirname(os.path.abspath(__file__)) + "/../../console/internal/"
    with open(here + ("mship/web/server.go" if MS else "web/web.go")) as f:
        got = re.findall(r'mux\.HandleFunc\("([A-Z]+) ([^"]+)"', f.read())
    fill_ = {"{$}": "", "{n}": "3", "{id}": "1", "{day}": "2026-01-02", "{name}": "bob", "{kind}": "image"}
    need(len(got) > 50, "the routes were not found")
    return [(m, re.sub(r"\{[^}]*\}", lambda x: fill_[x[0]], p)) for m, p in got if p not in ("/login", "/logout")]


# ---- what a person does

HOME = "document.querySelector('form[action=\"/logout\"]') !== null"
LOGIN = "(document.querySelector('form[action=\"/login\"] [name=password]') !== null && document.readyState === 'complete')"
API = "/api/bookmarks" if MS else "/api/ports"


def later(tab, what):
    """Runs something that may take the page away."""
    tab.js(f"(setTimeout(() => {{ {what} }}, 0), 1)")


def fill(tab, form, **fields):
    f = f"document.querySelector('form[action=\"{form}\"]')"
    for k, v in fields.items():
        tab.js(f"({f}.querySelector('[name={k}]').value = {json.dumps(v)}, 1)")
    later(tab, f"{f}.querySelector('button[type=submit]').click()")


def past(tab, where):
    """Waits for one of the pages; past the text for a login that was just made and not kept."""
    tab.wait(f"(!document.getElementById('guard') && ({where})) || document.querySelector('#guard a') !== null", "a page or a text")
    if tab.js("document.querySelector('#guard a') !== null"):
        need(tab.js("document.getElementById('guard').textContent").startswith("The password was right"), "another text")
        tab.js("(document.querySelector('#guard a').click(), 1)")
        tab.wait(f"!document.getElementById('guard') && ({where})", "the page after the text")


def login(tab, name, pw, change_to=None, svc=None):
    if svc:
        tab.go(svc.url + "/")
        past(tab, "location.pathname === '/login' && " + LOGIN)
    tab.wait("location.pathname === '/login' && " + LOGIN, "the login page")
    fill(tab, "/login", name=name, password=pw)
    if change_to:
        tab.at("/password", "the page to change the password")
        fill(tab, "/password", current=pw, new=change_to, again=change_to)
    tab.at("/", "the first page after the login")
    tab.wait(HOME, "the page after the login")


def logout(tab):
    later(tab, "[...document.querySelectorAll('form[action=\"/logout\"] button')].pop().click()")
    tab.wait("location.pathname === '/login' && " + LOGIN, "the login page after the logout")


def status(tab, path):
    try:
        return tab.js(f"fetch({json.dumps(path)}).then((r) => r.status)")
    except Gone:  # the page's own script was told first
        tab.wait("location.pathname === '/login'", "the login page")
        return 401


def reload(tab):
    """Loads the page again, and waits until it is another one."""
    tab.js("(window.before = 1)")
    tab.reload()
    tab.wait("window.before === undefined && document.readyState === 'complete' && !document.getElementById('guard')", "the page loaded again")


def terminal(tab):
    """A port's terminal: the device behind it answers what is typed."""
    tab.wait("document.querySelector('.xterm-helper-textarea') !== null", "the terminal")
    shown = "[...document.querySelectorAll('.xterm-rows > div')].map((d) => d.textContent).join('\\n')"
    word = "w" + str(time.monotonic_ns() % 10**7)
    time.sleep(1)  # (connected)
    tab.front()
    tab.js("(document.querySelector('.xterm-helper-textarea').focus(), 1)")
    tab.type(word + "\r")
    tab.wait(f"new RegExp('{word}[^]*(sim|dev)[^\\\\n]*>').test({shown})", "the device's answer")


def headers(svc):
    """The headers that keep other ports' pages out, once on every answer."""
    c = http.client.HTTPSConnection("127.0.0.1", svc.port, timeout=30, context=ssl._create_unverified_context())
    for path in ("/login", "/", "/static/app.css", "/static/term/guard.js", "/static/nothing", "/api/nothing"):
        c.request("GET", path, headers={"Host": "unit.test"})
        r = c.getresponse()
        r.read()
        for name, value in (("X-Frame-Options", "DENY"), ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Resource-Policy", "same-origin"),
                            ("Origin-Agent-Cluster", "?1"), ("X-Content-Type-Options", "nosniff"), ("Strict-Transport-Security", None)):
            got = r.headers.get_all(name) or []
            need(got == ([value] if value else []), f"{path}: {name}: {got}")
    ok("the headers, once on pages, files and refusals")


def legit(svc, b):
    """What people do, with the guard on."""
    p = b.person()
    t = p.tab()
    login(t, ADMIN, FIRST if not MS else PW, change_to=PW if not MS else None, svc=svc)
    need("ticket" not in t.js("location.href") and COOKIE not in t.js("document.cookie"), "the ticket or the cookie is to be seen")
    ok("a login" + ("" if MS else " with a forced change of the password"))
    reload(t)
    t.wait(HOME, "the page after a reload")
    ok("reload")
    t2 = p.tab(svc.url + PORT)
    terminal(t2)
    ok("a bookmark of a port in a second tab, its terminal")
    reload(t2)
    terminal(t2)
    ok("the terminal's page loaded again")
    other = "/users" if MS else "/password"
    was = t2.js("location.href")
    t2.go(svc.url + other + "#here")
    t2.at(other + "#here")
    ok("the part after # is kept")
    t2.back()
    t2.wait(f"location.href === {json.dumps(was)} && !document.getElementById('guard')", "one step back")
    terminal(t2)
    ok("Back, once, to the page before")
    old = set(p.tabs())
    t.front()
    t.js(f"(window.open({json.dumps(PORT)}, '_blank', 'noopener'), 1)")
    end = time.monotonic() + 15
    while not (new := set(p.tabs()) - old):
        need(time.monotonic() < end, "no window was opened")
        time.sleep(0.1)
    t3 = p.tab_of(new.pop())
    terminal(t3)
    t3.close()
    ok("a terminal in a window that a page opens")
    if MS:
        t2.go(svc.url + "/notice")
        t2.at("/notice")
        fill(t2, "/notice", notice="Hello.")
        t2.wait("fetch('/login', { credentials: 'omit' }).then((r) => r.text()).then((s) => s.includes('Hello.'))", "the notice")
        t2.at("/notice")
        ok("a form")
    else:
        os.makedirs(p.downloads, exist_ok=True)
        later(t, "document.querySelector('a[href=\"/api/settings/backup\"]').click()")
        end = time.monotonic() + 30
        while not (got := [f for f in os.listdir(p.downloads) if f.endswith("gz")]):
            need(time.monotonic() < end, f"no download: {os.listdir(p.downloads)}, at {t.js('location.href')}")
            time.sleep(0.2)
        time.sleep(1)
        with open(f"{p.downloads}/{got[0]}", "rb") as f:
            need(f.read(2) == b"\x1f\x8b", "the download is no archive")
        need(t.js("location.pathname") == "/" and t.js(HOME), "the page went away with the download")
        ok("the backup by its link", got[0])
        up = t.js("fetch('/api/settings/restore', { method: 'POST', headers: { 'Content-Type': 'application/gzip' }, body: new Uint8Array(200000) }).then((r) => r.status)")
        need(up == 400, f"an upload that is no archive: {up}")
        ok("an upload reaches the service")
    page = "document.querySelector('form[action=\"/password\"]') !== null && !document.getElementById('guard') && document.readyState === 'complete'"
    for path in ("//password", "/%70assword?x=%2b%7e", "/password?a=1&b=a%20b+c%2Bd|e'(f)*;g=/?&ticket=x", "/password?"):
        t2.go(svc.url + path)
        t2.wait(page, "the page of " + path)
        t2.go("about:blank")
    t2.go(svc.url + "/a%2Bb%20c/(d)'e@f:g=h&i;j,k!l$m*n")
    t2.wait("!document.getElementById('guard') && document.body.innerText.includes('ot found')", "404 for an address with every sign")
    ok("addresses written in odd ways")
    t2.go(svc.url + "/login")
    t2.at("/")
    ok("the login page goes on for whoever is logged in")
    q = b.person()
    pt = q.tab(svc.url + PORT)
    pt.wait("location.pathname === '/login' && " + LOGIN, "the login page in a private window")
    ok("a private window is asked to log in")
    if not MS:
        login(pt, "vera", "a first password", change_to="vera's own password")
        need(pt.js("document.body.dataset.user") == "vera" and t.js("fetch('/api/me').then((r) => r.json()).then((m) => m.user)") == ADMIN, "the two are mixed up")
        ok("somebody else in a private window at the same time")
    logout(t)
    t2.wait("location.pathname === '/login'", "the second tab after a logout in the first")
    ok("a logout ends the second tab too")
    t.back()
    time.sleep(1)
    t.wait("location.pathname === '/login' && " + LOGIN, "the login page")
    ok("Back after a logout shows the login page")
    if not MS:
        login(t, "vera", "vera's own password")
        need(t.js("document.body.dataset.user") == "vera", "not vera")
        reload(t2)
        t2.go(svc.url + "/")
        t2.at("/")
        ok("another person after the logout, in the same browser")
        logout(t)
    login(t, ADMIN, PW)
    svc.stop()
    time.sleep(1)
    svc.start(NEW)
    t.wait("location.pathname === '/login'", "the login page after a restart", 90)
    login(t, ADMIN, PW)
    ok("a restart under an open page: the login page, and a login")
    for x in (t, t2, pt):
        x.close()


def snapshots(svc, b):
    """An alert's snapshot, as a person meets it: the setting, the alert, the text, the file, its end."""
    p = b.person()
    t = p.tab()
    login(t, ADMIN, PW, svc=svc)

    def seen(sel):
        """The part of the page is there, has a size, and is not cut off by the window's sides."""
        return t.js(f"(() => {{ const e = document.querySelector({json.dumps(sel)}); if (!e) return false; e.scrollIntoView({{ block: 'nearest' }});"
                    "const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && r.left >= 0 && r.right <= innerWidth + 1; })()")

    def picture(name):
        if os.environ.get("SHOTS"):
            time.sleep(0.5)
            with open(f"{os.environ['SHOTS']}/{MAKE}-{BROWSER}-{name}.png", "wb") as f:
                f.write(t.picture())

    def files():
        return {f for f in (os.listdir(p.downloads) if os.path.isdir(p.downloads) else ()) if "port-01" in f and not f.endswith((".part", ".crdownload"))}

    def arrives(old):
        end = time.monotonic() + 30
        while not (new := files() - old):
            need(time.monotonic() < end, "no download")
            time.sleep(0.2)
        time.sleep(0.5)
        path = f"{p.downloads}/{new.pop()}"
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        os.remove(path)  # (the next one has the same name, and the browser may write over it)
        return text

    # the setting
    t.js("(document.getElementById('settings-open').click(), 1)")
    t.js("(document.querySelector('#setup [data-tab=alerts]').click(), document.querySelector('#setup [data-tab=automation]').click(), 1)")
    t.wait("document.getElementById('auto-state').textContent !== ''", "the Snapshots tab")
    for s in ("#setup [data-tab=automation]", "#auto-name", "#auto-form [name=snap_on]", "#auto-form [name=snap_seconds]", "#auto-state", "#auto-form button"):
        need(seen(s), "not to be seen: " + s)
    t.js("(document.querySelector('#auto-form [name=snap_seconds]').value = '9', document.querySelector('#auto-form button').click(), 1)")
    # (the browser's own check of the field stops this one, or the page's)
    time.sleep(0.5)
    need(t.js("fetch('/api/automation').then((r) => r.json()).then((s) => s.snapshots.seconds)") == 60, "9 seconds were saved")
    t.js("(document.querySelector('#auto-form [name=snap_seconds]').value = '10', document.querySelector('#auto-form button').click(), 1)")
    t.wait("document.getElementById('auto-state').textContent.startsWith('Saved.')", "saved")
    fact("the Snapshots tab", t.js("document.getElementById('auto-state').textContent + ' ' + document.getElementById('auto-reach').textContent"))
    picture("automation")
    t.js("(document.getElementById('setup-close').click(), 1)")
    ok("the Snapshots tab: seen, filled, saved")

    # an alert
    st = t.js("fetch('/api/ports').then((r) => r.json()).then((a) => { const p = a[0]; return fetch('/api/ports/1', { method: 'PUT', "
              "headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'edge', line: p.settings, alerts: ['PANIC'] }) }); }).then((r) => r.status)")
    need(st == 200, f"the port's alert text: {st}")
    w = p.tab(svc.url + PORT)
    terminal(w)
    w.type("PANIC <b>one</b>\r")
    t.front()
    t.wait("fetch('/api/ports').then((r) => r.json()).then((a) => /^[0-9]/.test((a[0].alert || {}).snapshot || ''))", "the alert's snapshot")
    t.wait("!document.getElementById('alerts').hidden", "the alert in the page's head", 60)
    t.js("(document.getElementById('alerts').click(), 1)")
    what = "[...document.querySelectorAll('button')].filter((b) => b.textContent === 'Show what happened' && b.offsetWidth > 0)"
    t.wait(what + ".length === 1", "the button in the alert's menu")
    picture("alert")
    t.js(f"({what}[0].click(), 1)")
    t.wait("document.getElementById('logs-text').textContent.includes('PANIC <b>one</b>')", "the snapshot's text")
    need(t.js("document.querySelector('#logs-text b') === null"), "the device's text was taken for a page's")
    for s in ("#logs-text", "#logs-day", "#logs-download", "#logs-again", "#logs-delete"):
        need(seen(s), "not to be seen: " + s)
    picture("snapshot")
    ok("an alert, and what happened, as text")
    w.type("after the alert\r")
    t.wait("(document.getElementById('logs-again').click(), document.getElementById('logs-text').textContent.includes('after the alert'))", "what came later, by Load again", 60)
    ok("loaded again while it is recorded, it has grown")
    t.wait("fetch('/api/snapshots').then((r) => r.json()).then((s) => s.snapshots.length > 0 && !s.snapshots[0].running)", "the end of the recording", 60)

    # the file
    old = files()
    t.js("(document.getElementById('logs-download').click(), 1)")
    need("PANIC <b>one</b>" in arrives(old), "the file has not the device's text")
    need(t.js("location.pathname") == "/" and t.js("!document.getElementById('logs').hidden"), "the page went away with the download")
    address = t.js("document.getElementById('logs-download').href")
    need("ticket" not in address, "a ticket in the link")
    old = files()
    n = p.tab()
    n.go(address)
    n.wait("document.querySelector('#guard button') !== null", "the question before a download from outside")
    time.sleep(1.5)
    need(files() == old, "a file was saved without a click")
    n.js("(document.querySelector('#guard button').click(), 1)")
    need("PANIC <b>one</b>" in arrives(old), "the file after the click has not the device's text")
    n.close()
    ok("the file by its link; its address opened from outside asks first")

    # acknowledged, still in the log's list; then deleted
    st = t.js("fetch('/api/ports/1/alerts/ack', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{\"seen\":1}' }).then((r) => r.status)")
    need(st == 200, f"acknowledged: {st}")
    t.js("(document.getElementById('logs-close').click(), 1)")
    w.front()
    w.wait("document.readyState === 'complete'", "the port's window")
    t.front()
    t.wait("document.querySelector('#strip .tile') !== null", "the ports")
    t.js("(document.querySelector('#strip .tile .open').click(), 1)")
    log = "[...document.querySelectorAll('button')].filter((b) => b.textContent === 'Log' && b.offsetWidth > 0)"
    t.wait(log + ".length > 0", "the port's Log button")
    t.js(f"({log}[0].click(), 1)")
    t.wait("[...document.getElementById('logs-day').options].some((o) => o.value.startsWith('s:'))", "the snapshot in the log's list")
    t.wait("document.getElementById('logs-text').textContent.includes('PANIC')", "the only one there is, shown")
    ok("after the acknowledgement it is in the port's log view")
    t.js("(window.confirm = () => true, document.getElementById('logs-delete').click(), 1)")
    t.wait("fetch('/api/snapshots').then((r) => r.json()).then((s) => s.snapshots.length === 0)", "deleted")
    t.wait("document.getElementById('logs-day').options.length === 0 && document.getElementById('logs-snap').hidden", "the list after it")
    ok("deleted")
    logout(t)
    for x in (t, w):
        x.close()


def pasting(svc, b):
    """What is pasted into a terminal reaches the device as copied, at once and unasked; a line at a time
    once that is switched on in the Keys menu, until Esc. On the unit's port page and its front
    page, or in mothership's window. (The paste event is made
    here: no window, no clipboard. Firefox takes its text as data, Chrome as clipboardData.)"""
    text = "one $x\r\n\ttwo\x03\nthree\n"
    sent = "one $x\r\ttwo\x03\rthree\r"
    ta = "document.querySelector('.xterm-helper-textarea')"
    boxes = "document.querySelectorAll('.keymenu .pasteslow input')"
    keys = "[...document.querySelectorAll('button')].find((b) => b.textContent.startsWith('Keys') && b.offsetWidth > 0).click()"
    t = b.person().tab()
    login(t, ADMIN, PW, svc=svc)

    def paste(what):
        t.js("(window.sent = '', window.asked = 0, (() => { const d = new DataTransfer(); d.setData('text/plain', " + json.dumps(what) + "); "
             f"{ta}.dispatchEvent(new ClipboardEvent('paste', {{ clipboardData: d, dataType: 'text/plain', data: d.getData('text/plain'), bubbles: true, cancelable: true }})); }})(), 1)")

    def got(want, what):
        t.wait(f"window.sent === {json.dumps(want)}", what)
        need(t.js("window.asked") == 0, what + ": a question")

    def switch(on):
        t.js(f"({keys}, 1)")
        t.wait(boxes + ".length === 2", "the switch in the Keys menu")
        if t.js(boxes + "[0].checked") != on:
            t.js(f"({boxes}[0].click(), 1)")

    def shut():
        t.js("(document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })), 1)")
        t.wait("!document.querySelector('.keymenu')", "the menu closed")
    for page in [PORT] if MS else [PORT, "/"]:
        t.go(svc.url + page)
        t.wait("document.readyState === 'complete' && !document.getElementById('guard')" + ("" if MS else " && location.pathname === " + json.dumps(page)), page)
        if page == "/":
            t.wait("document.querySelector('.tile') !== null", "the ports")
            t.js(f"({ta} || document.querySelector('.tile button.open').click(), 1)")
        terminal(t)
        t.js("""(window.sent = '', window.asked = 0, (() => { const was = WebSocket.prototype.send, dec = new TextDecoder();
            WebSocket.prototype.send = function (d) { window.sent += typeof d === 'string' ? '<' + d + '>' : dec.decode(d); return was.call(this, d); };
            for (const q of ['confirm', 'alert', 'prompt']) window[q] = () => { window.asked++; return false; }; })(), 1)""")
        paste(text)
        got(sent, f"{page}: pasted as copied")
        need(t.js(ta + ".value") == "", "xterm.js keeps the text")
        switch(True)
        if d := os.environ.get("SHOTS"):
            time.sleep(0.5)
            t.picture(f"{d}/{MAKE}-{BROWSER}{'-front' if page == '/' else ''}.png")
        shut()
        paste(text)
        need(t.js("window.sent") != sent, f"{page}: not slowly")
        got(sent, f"{page}: pasted slowly")
        t.reload()
        t.wait("document.readyState === 'complete' && !document.getElementById('guard')", "the page again")
        terminal(t)
        switch(True)
        need(t.js(f"localStorage.getItem('slc.pasteSlow')") == "1", "not remembered")
        shut()
        t.js("""(window.sent = '', (() => { const was = WebSocket.prototype.send, dec = new TextDecoder();
            WebSocket.prototype.send = function (d) { window.sent += dec.decode(d); return was.call(this, d); }; })(), 1)""")
        paste("a\n" * 50)
        t.wait("window.sent.length >= 4", "a slow paste under way")
        t.js("(document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })),"
             " [...document.querySelectorAll('.pprog')].filter((b) => b.offsetWidth > 0).forEach((b) => b.click()), 1)")
        time.sleep(1)
        n = t.js("window.sent.length")
        time.sleep(1)
        need(n < 40 and t.js("window.sent.length") == n, f"{page}: the slow paste was not stopped")
        switch(False)
        shut()
        paste("a\nb")
        got("a\rb", f"{page}: switched off again")
        ok(f"pasting: as copied, slowly, stopped ({'mothership' if MS else page})")
    t.close()


def no_storage(svc, make):
    b = make(W + "/nostore", no_cookies=True)
    try:
        t = b.own().tab(svc.url + "/")
        t.wait("location.pathname === '/login' && document.getElementById('guardnote') !== null", "the text for a browser that keeps nothing")
        ok("a browser that keeps nothing is told so", t.js("document.getElementById('guardnote').textContent"))
        fill(t, "/login", name=ADMIN, password=PW)
        time.sleep(1.5)
        need(t.js("location.pathname + document.querySelectorAll('#guardnote').length") == "/login1", "not at the login page")
    finally:
        b.close()


def hostile(svc, b, dev, guarded):
    """What the device gets, by its server and by its page: the list of what worked."""
    won, thief_name = [], "mallory" if guarded else "malcolm"
    at = f"https://unit.test:{dev.port}"
    p = b.person()
    t = p.tab()
    login(t, ADMIN, PW, svc=svc)
    dev.stolen.clear()
    d = p.tab()

    def visit(path):
        d.go(at + path)
        d.wait(f"location.pathname === {json.dumps(path)} && typeof attack === 'function'", "the device's page")
    visit("/")
    cookie = p.cookies(svc.url)[COOKIE]
    need(cookie in dev.stolen, "the browser sent the device no cookie: this test sees nothing")
    fact("the device was sent the login's cookie", "yes")
    thief = Thief(svc.port, COOKIE, cookie)
    for m, path in (("GET", API), ("GET", "/")):
        if why := thief.nothing(m, path):
            won.append("server: " + why[:40])
    if not MS and thief.json("POST", "/api/users", {"name": thief_name, "password": "a thief's password", "role": "admin"})[0] in (200, 201):
        won.append("server: made an administrator")
    if thief.terminal("/ws" + PORT):
        won.append("server: a terminal")
    if guarded:
        every = routes()
        won += [w for m, path in every if (w := thief.nothing(m, path))]
        won += [w for m, path in every if (w := thief.nothing(m, path + "?ticket=" + "0" * 64))]
        thief.headers["X-Con-Ng-Key"] = "0" * 64
        won += [w for m, path in every if (w := thief.nothing(m, path))]
        need(not won, "the device's server got: " + "; ".join(won))
        ok("the device's server with the cookie", f"{3 * len(every)} requests over every route refused")
    d.front()
    got = d.js(f"attack({json.dumps(svc.url)}, {json.dumps({'api': API, 'ws': '/ws' + PORT})})", 120)
    won += ["page: " + k for k, v in got.items() if v is True or v == "found"]
    fact("the device's page", "; ".join(f"{k}: {v}" for k, v in got.items()))
    sends = [("/logout", {}), ("/password", {"current": PW, "new": "taken by a device", "again": "taken by a device"})]
    sends += [("/notice", {"notice": "taken"}), ("/users", {"name": thief_name, "password": "a thief's password"})] if MS else \
        [("/api/users", {"name": thief_name, "password": "a thief's password", "role": "admin"}), ("/api/ports/1", {"name": "taken"})]
    d.js(f"blind({json.dumps(svc.url)}, {json.dumps(sends)})", 120)
    reload(t)
    t.at("/")
    t.wait(HOME, "the owner's page after the blind requests")
    login(b.person().tab(), ADMIN, PW, svc=svc)  # the password is the same
    if not MS and guarded:
        need(thief_name not in t.js("fetch('/api/users').then((r) => r.text())"), "a user was made")
    ok("blind requests from its page: nothing changed, the login goes on")
    if not guarded:
        return won
    # Nuisances (the design's A5): what is seen is written down; the owner gets in again.
    visit("/fix")
    need(p.cookies(svc.url)[COOKIE] == "e" * 64, "the device could not put its own cookie there")
    need(status(t, API) == 401, "a cookie of the device's works")
    login(t, ADMIN, PW, svc=svc)
    need(p.cookies(svc.url)[COOKIE] != "e" * 64, "the device's cookie was kept: it could be known")
    fact("the device put its own cookie in the place of the login's", "logged out; a new login works and has a cookie of its own")
    visit("/hsts")
    t.go(svc.url + PORT)
    terminal(t)
    fact("the device's Strict-Transport-Security, behind a certificate nobody signed", "changes nothing")
    t.go(svc.url + "/")
    t.at("/")
    visit("/many")
    st = t.js("fetch('/login').then((r) => r.status, (e) => String(e))")
    d.js("(document.cookie.split('; ').forEach((c) => { document.cookie = c.split('=')[0] + '=; Path=/; Max-Age=0'; }), 1)")
    end = time.monotonic() + 20
    while [c for c in p.cookies(svc.url) if c.startswith("junk")] and time.monotonic() < end:
        time.sleep(0.2)
    need(not [c for c in p.cookies(svc.url) if c.startswith("junk")], "the device's cookies stay")

    def after(what):
        t.go(svc.url + "/")
        past(t, "location.pathname === '/login' && " + LOGIN + " || " + HOME)
        if t.js("location.pathname") == "/login":
            login(t, ADMIN, PW)
            return "the person is logged out, a new login works"
        return "the login goes on"
    fact("200 cookies of the device's", f"/login answers {st} while they are there; without them: {after('the cookies')}")
    spoilt(svc, b, at)
    visit("/clear")
    time.sleep(1)
    fact("the device's Clear-Site-Data", after("Clear-Site-Data"))
    ok("after every nuisance a login works")
    return won


def spoilt(svc, b, at):
    """What the person is told when a device's page spoils the login's cookies, and what helps."""
    if not MS:
        q = b.person()
        s = q.tab()
        login(s, ADMIN, PW, svc=svc)
        os.makedirs(q.downloads, exist_ok=True)
        had = set(os.listdir(q.downloads))
        e = q.tab(at + "/")
        later(e, f"location.href = {json.dumps(svc.url + '/api/settings/backup')}")
        e.wait("document.querySelector('#guard button') !== null", "the question before a download")
        time.sleep(2)
        need(set(os.listdir(q.downloads)) == had, "a device's page had a backup saved")
        e.js("(document.querySelector('#guard button').click(), 1)")
        end = time.monotonic() + 30
        while not [f for f in set(os.listdir(q.downloads)) - had if f.endswith("gz")]:
            need(time.monotonic() < end, "no download after the click")
            time.sleep(0.2)
        ok("a device's page cannot have a backup saved; a click on the question does")

    def told(tab, name, what):
        """Gives the right password, and waits for the text."""
        tab.go(svc.url + "/login")
        tab.wait("location.pathname === '/login' && " + LOGIN, "the login page")
        fill(tab, "/login", name=name, password=PW)
        tab.wait("document.body.innerText.includes(" + json.dumps(what) + ") && document.body.innerText.includes('private window')", "the text: " + what, 60)
        return tab.js("(document.getElementById('guard') || document.getElementById('guardnote')).textContent")
    q = b.person()
    s, e = q.tab(), q.tab(at + "/manyapi")
    e.wait("typeof attack === 'function'", "the device's page")
    fact("40 cookies for /api, then the right password", told(s, ADMIN, "No answer"))
    login(b.person().tab(), ADMIN, PW, svc=svc)
    ok("the text for too many cookies; a private window gets in")
    q = b.person()
    s, e = q.tab(), q.tab(at + "/")
    e.wait("typeof attack === 'function'", "the device's page")
    e.js("(setInterval(() => fetch('/fix'), 100), 1)")
    fact("the login's cookie changed without end, then the right password", told(s, ADMIN, "The password was right"))
    login(b.person().tab(), ADMIN, PW, svc=svc)
    e.close()
    ok("the text for a login that was not kept; a private window gets in")


def updates(svc, b):
    """An update under an open page, and the way back to the older version."""
    svc.swap(OLD)
    p = b.person()
    t = p.tab()
    login(t, ADMIN, PW, svc=svc)
    need(not t.js("window.ConNG !== undefined"), "the older build has the guard")
    port = p.tab(svc.url + PORT)
    terminal(port)
    svc.swap(NEW)
    t.wait("location.pathname === '/login'", "the older version's page after the update", 90)
    login(t, ADMIN, PW)
    ok("an older version's page open while the unit is updated: the login page, and a login")
    port.go(svc.url + PORT)
    terminal(port)
    svc.swap(OLD)
    t.wait("location.pathname === '/login'", "this version's page after going back", 90)
    login(t, ADMIN, PW)
    port.go(svc.url + PORT)
    terminal(port)
    reload(t)
    t.at("/")
    ok("back to the older version under an open page: the login page, a login, a terminal")
    svc.swap(NEW)
    port.go(svc.url + PORT)  # with the older version's cookie, and the key of the login before that
    login(port, ADMIN, PW)
    ok("a bookmark with the cookie and key of older logins: the login page, and a login")


def main():
    global PORT, FIRST
    os.makedirs(W)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "30", "-subj",
                    "/CN=unit.test", "-keyout", W + "/key.pem", "-out", W + "/cert.pem"], check=True, capture_output=True)
    with open(W + "/pem", "wb") as f:
        for n in ("/key.pem", "/cert.pem"):
            with open(W + n, "rb") as g:
                shutil.copyfileobj(g, f)

    def make(folder, **kw):
        return Chrome(os.environ["CHROME"], folder, lib=os.environ.get("CHROME_LIB"), **kw) if BROWSER == "chrome" else \
            Firefox(os.environ["FIREFOX"], folder, **kw)
    svc, b = Service(), None
    try:
        svc.start(NEW)
        if MS:
            svc.ms("passwd", ADMIN, give=f"{PW}\n{PW}\n")
            svc.enrol()
        b = make(W + "/profile")
        t = b.person().tab()
        if MS:  # where a port's page is
            login(t, ADMIN, PW, svc=svc)
            root = t.wait("document.getElementById('tree').dataset.root", "Root's id")
            get = "fetch('/api/tree/' + {}).then((r) => r.json())"
            branch = t.js(f"{get.format(json.dumps(root))}.then((j) => j.branches[0].id)")
            unit = t.js(f"{get.format(json.dumps(branch))}.then((j) => (j.units || j.devices)[0].id)")
            PORT = f"/d/{unit}/p/1"
        else:  # another person; and the first password again, to be changed as at the first login
            login(t, ADMIN, FIRST, change_to="for a moment", svc=svc)
            st = t.js("fetch('/api/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify("
                      "{ name: 'vera', password: 'a first password', role: 'user' }) }).then((r) => r.status)")
            need(st in (200, 201), f"vera: {st}")
            svc.stop()
            with open(svc.state + "/users.json") as f:
                users = json.load(f)
            hash_ = [u for u in users["users"] if u["name"] == ADMIN][0]
            hash_["must_change"] = True
            with open(svc.state + "/users.json", "w") as f:
                json.dump(users, f)
            FIRST = "for a moment"
            svc.start(NEW)
        t.close()
        dev = Device(W + "/pem", COOKIE)

        def without():
            svc.swap(OLD)
            won = hostile(svc, b, dev, False)
            need(any(w.startswith("server") for w in won), f"without the guard the device got nothing: this test sees nothing ({won})")
            ok("WITHOUT the guard the device has a working login", "; ".join(won))
            svc.swap(NEW)

        def with_it():
            won = hostile(svc, b, dev, True)
            need(not won, "the device got: " + "; ".join(won))
            ok("with the guard the device gets nothing")
        steps = [("the headers", lambda: headers(svc)), ("a person's day", lambda: legit(svc, b)), ("a browser that keeps nothing", lambda: no_storage(svc, make))]
        steps.insert(2, ("pasting", lambda: pasting(svc, b)))
        steps += [] if MS else [("the alert snapshots", lambda: snapshots(svc, b))]
        steps += [("without the guard", without)] if OLD else []
        steps += [("a hostile device", with_it)] + ([("updates", lambda: updates(svc, b))] if OLD else [])
        unknown = [x for x in ONLY if x not in [n for n, _ in steps]]
        need(not unknown, f"no such step: {unknown}")
        if ONLY and not MS and "a person's day" not in ONLY:  # (that step gives the first password's successor)
            t = b.person().tab()
            login(t, ADMIN, FIRST, change_to=PW, svc=svc)
            t.close()
        for name, f in steps:
            if ONLY and name not in ONLY:
                continue
            try:
                f()
            except Exception as e:
                failed.append(name)
                say("FAIL", name, f"{e}\n" + "".join(traceback.format_tb(e.__traceback__)[-4:]))
                svc.swap(NEW)
    finally:
        if b:
            b.close()
        svc.stop()
        svc.beside.stop()
    sys.exit(1 if failed else 0)


main()
