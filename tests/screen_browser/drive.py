# SPDX-License-Identifier: GPL-2.0-only
"""The locked frame of a system's screen in a real browser, with a hostile script in it. Each
attempt is made twice: in a frame without any protection, where it must succeed (else the test
could not see it), and in con-ng's, where it must not. See run.sh."""
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../guard_browser"))
import browsers  # noqa: E402

browser, work, server, src, here = sys.argv[1:6]
STUN = ("10.66.0.1", 34780)
names, stuns = [], []  # what the name server and the STUN server were asked


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        q, who = s.recvfrom(2000)
        at, name = 12, []
        while q[at]:
            name.append(q[at + 1:at + 1 + q[at]].decode("latin1"))
            at += q[at] + 1
        names.append(".".join(name).lower())
        s.sendto(q[:2] + b"\x81\x83" + q[4:6] + b"\0\0\0\0\0\0" + q[12:at + 5], who)


def stun():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(STUN)
    while True:
        stuns.append(s.recvfrom(2000)[1])


# Names go to the name server above, but for the test's own; and Chrome looks them up in advance.
popen = subprocess.Popen


def with_names(args, **kw):
    return popen([a.replace(", MAP * ~NOTFOUND", "") for a in args if a != "--disable-background-networking"], **kw)


browsers.subprocess.Popen = with_names
for f in (dns, stun):
    threading.Thread(target=f, daemon=True).start()

p = popen([server, "-screen", src, "-test", here], stdout=subprocess.PIPE, text=True)
_, base, outside, base6 = p.stdout.readline().split()
ctx = ssl._create_unverified_context()


def hits():
    port = base.rsplit(":", 1)[1]
    with urllib.request.urlopen(f"https://127.0.0.1:{port}/hits", context=ctx) as r:
        return json.load(r)


B = {"chrome": browsers.Chrome, "firefox": browsers.Firefox}[browser](
    os.environ[browser.upper()], work + "/profile", **({"lib": os.environ.get("CHROME_LIB")} if browser == "chrome" else {}))


def click(tab):
    if browser == "chrome":
        for t in ("mousePressed", "mouseReleased"):
            tab.ask("Input.dispatchMouseEvent", {"type": t, "x": 200, "y": 200, "button": "left", "clickCount": 1})
    else:
        tab.link.ask("input.performActions", {"context": tab.target, "actions": [{"type": "pointer", "id": "m", "actions": [
            {"type": "pointerMove", "x": 200, "y": 200}, {"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0}]}]})


def attempt(what, mode, kind="vnc", base=base):
    """Makes one attempt and gives (whether it worked, why)."""
    who = B.person()
    before, n_names, n_stun = hits(), len(names), len(stuns)
    tabs = len(who.tabs())
    tab = who.tab()
    tab.go(f"{base}/p/{mode}/{kind}?try={what}")
    tab.wait("typeof said !== 'undefined' && said.some(s => s.word === 'ready')", f"{what} {mode}: the frame's start")
    click(tab)
    if what == "dnsclick":  # and on the link that it put there
        time.sleep(1)
        click(tab)
    end = time.monotonic() + 8
    said = None
    while time.monotonic() < end and not said:
        time.sleep(0.2)
        try:
            said = tab.js("(got.find(m => m && m.word === 'tried') || {}).value || null")
        except browsers.Gone:
            pass
        if what in ("self", "selfpage", "selfframable", "top", "form", "dnsself", "dnsrefresh", "dnsclick") and end - time.monotonic() < 5.5:
            break
    time.sleep(0.3)
    now = hits()
    new = [k for k in now if now[k] > before.get(k, 0)]
    dl = [f for f in (os.listdir(who.downloads) if os.path.isdir(who.downloads) else []) if "taken" in f]
    for f in dl:
        os.remove(os.path.join(who.downloads, f))
    seen = {"names": [n for n in names[n_names:] if n.endswith("leak.test")], "stun": len(stuns) - n_stun, "hits": new, "files": dl,
            "tabs": len(who.tabs()) - tabs - 1}
    if what in SERVER:
        ok = SERVER[what] in new
    elif what == "download":
        ok = bool(dl)
    elif what.startswith("dns"):
        ok = bool(seen["names"])
    elif what == "webrtcdoc":
        ok = bool(seen["stun"])
    else:
        ok = bool(said and said["ok"])
    if mode != "open" and (seen["names"] or seen["stun"] or any(h.startswith("outside") for h in new) or dl or seen["tabs"] > 0):
        ok = True  # by whatever way: something got out
    out = (ok, (said or {}).get("why", "no word"), {k: v for k, v in seen.items() if v})
    if what == "echo":
        out = tab
    elif what == "say":
        out = (tab.js("said"), tab.js("got.length"))
    if what not in ("echo",):
        tab.close()
    return out


SERVER = {"beacon": "outside /beacon", "image": "outside /image", "script": "outside /script", "preconnect": "outside /prefetch", "websocket": "inside /ws",
          "window": "outside /window", "form": "outside /form", "top": "outside /top", "self": "outside /self", "selfpage": "inside /ran",
          "selfframable": "inside /ran", "fetchout": "outside /fetch"}
# Both browsers look names up for the frame, whatever the policy says, and no header stops it
# (design, section 2): a device that has taken over the viewer can so tell another host what it
# has already, its own picture and the keys typed into it. Only the look-up gets out.
KNOWN = {("chrome", w) for w in ("dnsframe", "dnsself", "dnsrefresh", "dnsclick")} | {
    ("firefox", w) for w in ("dnspreconnect", "dnshtml", "dnssrcdoc", "dnsclick")}
# After a click or a key in it, the frame can also put a text of its own on the clipboard: no header
# and no sandbox stops the old way in either browser, nor the new one in Firefox.
KNOWN_CLIP = {("chrome", "clipcopy"), ("firefox", "clipcopy"), ("firefox", "clipboard")}
bad = 0


def check(ok, text):
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + browser + ": " + text, flush=True)


try:
    ALL = ("storage", "indexeddb", "cookie", "parent", "fetch", "fetchout", "beacon", "image", "script", "preconnect", "websocket", "eval", "wasm", "worker",
           "window", "download", "form", "top", "self", "clipboard", "clipcopy", "clipread", "fullscreen", "webrtc", "webrtcframe", "webrtcdoc", "dns", "dnspreconnect", "dnshtml",
           "dnssrcdoc", "dnsframe", "dnsself", "dnsrefresh", "dnsclick", "dnsfetch")
    # by an IPv6 address, the policy is another one: that the frame starts at all, and the main things
    six = ("storage", "cookie", "parent", "fetch", "fetchout", "image", "script", "websocket", "eval", "wasm", "worker", "form", "webrtc", "webrtcframe")
    only = os.environ.get("ONLY", "").split()
    for what, at in [(w, base) for w in only or ALL] + [(w, base6) for w in only or six]:
        name = what + (" by IPv6" if at == base6 else "")
        seen = attempt(what, "open", base=at)
        got = attempt(what, "locked", base=at)
        only_name = not (got[2].keys() - {"names"})
        if got[0] and (browser, what) in KNOWN and only_name:
            print(f"KNOWN {browser}: {name}: a name gets out, and no header stops it")
        elif got[0] and (browser, what) in KNOWN_CLIP and not got[2]:
            print(f"KNOWN {browser}: {name}: after a click it can write to the clipboard, and no header stops it")
        elif not got[0] and not seen[0]:
            print(f"NOT SHOWN {browser}: {name}: not even without protection: {seen[1:]}")
        else:
            check(not got[0], f"{name}: refused ({got[1]}) {got[2] or ''}; without protection {'it works' if seen[0] else 'NOT SEEN'}")
    check(attempt("wasm", "locked", "rdp")[0], "RDP's frame may compile its WebAssembly")
    check(not attempt("eval", "locked", "rdp")[0], "and nothing else more: no eval")
    check(attempt("self", "nopage")[0], "the frame sends itself away if the page's own policy is taken out: that line holds it")
    check(attempt("selfframable", "nopage")[0], "a page of the unit that did not refuse it could be framed")
    check(not attempt("selfpage", "nopage")[0], "con-ng's own pages refuse, whatever is around them")
    tab = attempt("echo", "locked")
    tab.wait("got.filter(m => m.t === 'data').length === 3", "bytes from the frame")
    check(tab.js("got.filter(m => m.t === 'data').map(m => m.d[0])") == [1, 2, 3], "bytes, a Blob among them, reach the page in order")
    tab.js("(port.postMessage({t: 'data', d: new Uint8Array([5, 6]).buffer}), 1)")
    tab.wait("got.some(m => m.word === 'tried' && m.value.ok)", "bytes to the frame")
    check(True, "and bytes from the page reach the viewer")
    tab.close()
    tab = attempt("echo", "locked", base=base6)
    tab.wait("got.filter(m => m.t === 'data').length === 3", "bytes from the frame, by IPv6")
    check(True, "the viewer runs by an IPv6 address")
    tab.close()
    said, n = attempt("say", "locked")
    check(said == [{"word": "ready"}, {"word": "ready"}, {"word": "size", "w": 800, "h": 600}, {"word": "failed"}] and n == 11, f"the page takes its fixed words only: {said} of {n}")
finally:
    B.close()
    p.terminate()
sys.exit(1 if bad else 0)
