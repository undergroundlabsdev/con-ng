# SPDX-License-Identifier: GPL-2.0-only
"""A hostile VNC server in con-ng's page: whatever it sends, the page around the viewer goes on,
and the screen can be closed. See run.sh (DRIVE=hostile.py)."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../guard_browser"))
import browsers  # noqa: E402

browser, work = sys.argv[1:3]
W, FAR = os.environ["W"], os.environ["FAR"]
BASE = "https://unit.test:8443"
LONGEST = float(os.environ.get("LONGEST", "2"))  # seconds that the page may stand still
HOLD = float(os.environ.get("HOLD", "12"))  # seconds that each is looked at
# The unit sends 100 KB a second: a megabyte, or a memory that fills, takes longer.
LONGER = {"scans": 25, "scan21": 25, "segments": 60, "scan": 60, "rrequeue": 60, "small": 60, "h264": 40, "copied": 25, "tables": 20, "png": 25, "queue": 60, "tight": 30, "rre": 30, "fill": 30 if os.environ.get("KIND") == "rdp" else 0, "frames": 40, "answers": 60, "changing": 20, "fills": 20}
MOST = int(os.environ.get("MOST", "1000"))  # MB more than before it
MORE = {"sizes": 1300}  # Firefox keeps the canvases of a screen that changes its size for a while: about 1 GB, and no more after that
RDP = os.environ.get("KIND") == "rdp"  # by screen_rdp/hostile.py
HERE = os.path.dirname(os.path.abspath(__file__))
port = 5950 if browser == "chrome" else 5951
# What each comes to: "goes on" until it is closed, or what the page says at its end.
# (RDP: "frames" runs into the 256 MB, "surfaces" into the library's own limit.)
NOT_DRAWN = "does not understand"
MODES = (("", "goes on"), ("outside", NOT_DRAWN), ("size", NOT_DRAWN), ("pointer", NOT_DRAWN), ("text", NOT_DRAWN), ("fill", "goes on"), ("copy", "goes on"),
         ("rre", "goes on"), ("sizes", "goes on"), ("zrle", "goes on"), ("colours", "goes on"), ("tight", "goes on"), ("hextile", "goes on"), ("queue", "goes on"),
         ("none", NOT_DRAWN), ("broken", NOT_DRAWN), ("scans", NOT_DRAWN), ("scan21", NOT_DRAWN), ("passes", "goes on"), ("honest", "goes on"), ("larger", NOT_DRAWN),
         ("segments", NOT_DRAWN), ("scan", NOT_DRAWN), ("rrequeue", NOT_DRAWN), ("small", "goes on"), ("h264", NOT_DRAWN), ("copied", "goes on"),
         ("tables", NOT_DRAWN), ("png", NOT_DRAWN))
RDP_MODES = (("", "goes on"), ("fill", "busy for too long"), ("fills", "goes on"), ("frames", "The screen is closed"), ("surfaces", "goes on"), ("rubbish", NOT_DRAWN),
             ("pointers", "goes on"), ("changing", "goes on"), ("answers", "sent more than a viewer does"),
             ("taken", "Somebody else has connected"), ("closed", "The screen is closed"))
bad = 0


def check(ok, text):
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + browser + ": " + text, flush=True)


def api(tab, method, path, body=None):
    return tab.js(f"fetch({json.dumps(path)}, {{method: {json.dumps(method)}, headers: {{'Content-Type': 'application/json'}}, "
                  f"body: {json.dumps(json.dumps(body)) if body is not None else 'undefined'}}}).then(async r => ({{status: r.status, text: await r.text()}}))")


def memory():
    """The MB that this browser's processes hold, shared ones counted once."""
    parent, own = {}, {os.getpid()}
    for d in os.listdir("/proc"):
        try:
            parent[int(d)] = int(open(f"/proc/{d}/stat").read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError):
            pass
    while more := {p for p, up in parent.items() if up in own} - own:
        own |= more
    kb = 0
    for p in own - {os.getpid(), far.pid}:
        try:
            kb += sum(int(line.split()[1]) for line in open(f"/proc/{p}/smaps_rollup") if line.startswith("Pss:"))
        except OSError:
            pass
    return kb // 1024


open(work + "/mode", "w").write("")
log = open(work + "/devices.log", "wb")
far = subprocess.Popen(["nsenter", f"--net=/proc/{FAR}/ns/net", "python3", "-I", os.path.join(HERE, "../screen_rdp/hostile_server.py" if RDP else "hostile_server.py"),
                        "10.66.1.2", str(port), work + "/mode", work], stdout=log, stderr=log)
B = {"chrome": browsers.Chrome, "firefox": browsers.Firefox}[browser](
    os.environ[browser.upper()], work + "/profile", **({"lib": os.environ.get("CHROME_LIB")} if browser == "chrome" else {}))
CARD = "(document.getElementById('card').hidden ? '' : document.getElementById('card').innerText)"
# the longest time between two turns of the page itself, and the most bytes that waited for the unit
WATCH = ("(window.sent = 0, window.waiting = 0, window.send0 = window.send0 || WebSocket.prototype.send, WebSocket.prototype.send = function (b) { "
         "window.send0.call(this, b); window.sent += b.byteLength || 0; window.waiting = Math.max(window.waiting, this.bufferedAmount); }, "
         "window.worst = 0, window.last = performance.now(), window.timer = setInterval(() => { const t = performance.now(); "
         "window.worst = Math.max(window.worst, t - window.last); window.last = t; }, 20), 1)")
try:
    tab = B.person().tab()
    for k in range(20):
        tab.go(BASE + "/login")
        try:
            tab.wait("document.querySelector('input[name=password]') !== null", "the login page", 5)
            break
        except Exception:  # the service may still be starting
            time.sleep(0.3)
    tab.js("(document.querySelector('input[name=name]').value = 'admin', document.querySelector('input[name=password]').value = 'Admin-pass-1',"
           " setTimeout(() => document.querySelector('form').requestSubmit(), 50), 1)")
    tab.at("/", "logged in")
    n = 115 if browser == "chrome" else 116
    r = api(tab, "POST", "/api/systems", {"n": n, "name": f"hostile-{browser}", "host": "10.66.1.2", "tcp_port": port, "protocol": "rdp" if RDP else "vnc", "idle_min": 30,
                                         "screen": {"user": "", "domain": "", "view_only": False}})
    r2 = api(tab, "POST", f"/api/systems/{n}/screen/look", {"tls": "new"})
    r3 = api(tab, "POST", f"/api/systems/{n}/screen/accept", {"sec": "none", "sha384": "", "tls": "new", "ver": ""} if not RDP else
             {"sec": "tls", "sha384": json.loads(r2["text"])["cert"]["sha384"], "tls": "new", "ver": json.loads(r2["text"])["cert"]["tls"]})
    if r["status"] != 201 or r3["status"] != 200:
        raise SystemExit(f"{r} {r2} {r3}")
    idle = 0
    for mode, end in RDP_MODES if RDP else MODES:
        if mode and os.environ.get("MODES") and mode not in os.environ["MODES"].split():
            continue
        open(work + "/mode", "w").write(mode)
        what = mode or "nothing at all"
        try:
            before = memory()
            tab.go(f"{BASE}/screen/{n}")
            # A device that took nothing keeps its place for 15 s, and 5 s for its logout.
            t, taken = time.monotonic(), False
            while RDP and time.monotonic() - t < 25:
                tab.wait("document.getElementById('status').className.includes('live') || " + CARD + " !== ''", "the screen or a card")
                if "No place is free" not in tab.js(CARD):
                    break
                taken = True
                time.sleep(1)
                tab.go(f"{BASE}/screen/{n}")
            if taken:
                print(f"     {browser}: {what}: the place was free after {time.monotonic() - t:.0f} s", flush=True)
            tab.wait("document.getElementById('status').className.includes('live')", "the screen")
            tab.js(WATCH)
            most, until = 0, time.monotonic() + max(HOLD, LONGER.get(mode, 0))
            while time.monotonic() < until and not (end != "goes on" and tab.js(CARD)):
                most = max(most, memory())
                time.sleep(0.3)
            idle = idle or most
            print(f"     {browser}: {what}: the browser held {most} MB at most, {most - idle} more than with a quiet server, {most - before} more than before it", flush=True)
            check(most - before < MORE.get(mode, MOST), f"{what}: {most - before} MB more than before it")
            worst, card, sent, waiting, status = tab.js(f"[window.worst, {CARD}, window.sent, window.waiting, document.getElementById('status').textContent]")
            print(f"     {browser}: {what}: the viewer sent {sent >> 10} KB, {waiting >> 10} KB waited at most; {status}", flush=True)
            check(worst < 1000 * LONGEST, f"{what}: the page stood still for {worst / 1000:.2f} s at most")
            if end != "goes on":
                check(end in card, f"{what}: the screen was ended ({card[:80]!r})")
            else:
                check(card == "", f"{what}: it goes on ({card[:80]!r})")
                t = time.monotonic()
                tab.js("(document.getElementById('leave').click(), 1)")
                tab.wait(CARD + ".includes('You disconnected')", "disconnected")
                check(time.monotonic() - t < 2 * LONGEST, f"{what}: closed after {time.monotonic() - t:.1f} s")
        except Exception as e:
            check(False, f"{what}: {str(e)[:200]}")
finally:
    B.close()
    far.terminate()
sys.exit(1 if bad else 0)
