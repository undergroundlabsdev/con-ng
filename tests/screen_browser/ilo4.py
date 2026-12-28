# SPDX-License-Identifier: GPL-2.0-only
"""iLO 4's viewer (webterm/screen/src/ilo4.js) in its locked frame in a real browser, fed with
bytes made here: that it draws, that keys and mouse come out, and that the page around it goes on
whatever the device sends. No iLO, and nothing that speaks for one. See run.sh (DRIVE=ilo4.py).
ONLY="NAME,NAME": these streams alone. HOLD=S: the seconds that each hostile stream lasts (8). RATE=B: its bytes a second (100000, the unit's)."""
import base64
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import time
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../guard_browser"))
import browsers  # noqa: E402

browser, work, server, src, here = sys.argv[1:6]
HOLD, RATE = float(os.environ.get("HOLD", "8")), int(os.environ.get("RATE", "100000"))
bad = 0


def check(ok, text):
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + browser + ": " + text, flush=True)


# --- the iLO's bits, in the order in which they are read ---
def pack(s):
    s += "0" * (-len(s) % 8)
    return bytes(int(s[i:i + 8][::-1], 2) for i in range(0, len(s), 8))


def mode(w, h, extra=0):
    return f"101100{w:07b}{h:07b}{extra:04b}"


def fw(*b):
    return "10111" + "".join(f"{v:08b}" + ("1" if i < len(b) - 1 else "0") for i, v in enumerate(b))


TIMEOUT = "101101"  # with it a part ends at a byte
REST = "1" * 13  # the last colour 255 times more


def line(*parts):
    return b"".join(pack(p + TIMEOUT) for p in parts)


def rgb(r, g, b):
    return f"0001{r:05b}{g:05b}{b:05b}" + REST


HEADER, END, COPY = fw(0, 0, 7, 9, 13), fw(128), "10100"
MANY = f"101011{127:07b}"  # 127 copies, a whole row
BIG = mode(127, 100)


def moved(x, y):
    return f"11{x:07b}{y:07b}"


rnd = random.Random(5)


def noise(n):
    """Blocks of 256 pixels without two alike, all over the picture."""
    out, all_ = "", [v for v in range(32768) if v >> 10 != v & 31]
    rnd.shuffle(all_)  # a colour that is still in the cache must not come as a new one
    while len(out) < n * 8:
        now, all_ = all_[:256], all_[256:] + all_[:256]
        out += moved(rnd.randrange(127), rnd.randrange(100)) + "0"
        out += "".join(f"001{v:015b}0" for v in now)
    return out


# --- the browser ---
def serve(folder):
    p = subprocess.Popen([server, "-screen", folder, "-test", here], stdout=subprocess.PIPE, text=True)
    return p, p.stdout.readline().split()[1]


def opened(base):
    tab = B.person().tab()
    tab.go(f"{base}/p/locked/ilo4")
    tab.wait("typeof said !== 'undefined' && said.some(s => s.word === 'ready')", "the viewer's start")
    tab.js("""(window.feed = (b64, times) => { const u = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
        for (let k = 0; k < (times || 1); k++) { const d = u.slice().buffer; port.postMessage({t: 'data', d}, [d]); } },
        window.out = () => got.splice(0).filter(m => m && m.t === 'data').map(m => m.d), 1)""")
    return tab


def feed(tab, data, times=1):
    tab.js(f"(feed({json.dumps(base64.b64encode(data).decode())}, {times}), 1)")


def pixel(tab, x, y):
    clip = {"x": x, "y": y, "width": 1, "height": 1}
    if browser == "chrome":
        data = tab.ask("Page.captureScreenshot", {"clip": {**clip, "scale": 1}})["data"]
    else:
        data = tab.link.ask("browsingContext.captureScreenshot", {"context": tab.target, "clip": {"type": "box", **clip}})["data"]
    b, at, idat = base64.b64decode(data), 8, b""
    while at < len(b):
        n, kind = struct.unpack(">I4s", b[at:at + 8])
        idat += b[at + 8:at + 8 + n] if kind == b"IDAT" else b""
        at += n + 12
    return tuple(zlib.decompress(idat)[1:4])


def until(f, want, seconds=8):
    end = time.monotonic() + seconds
    while (v := f()) != want and time.monotonic() < end:
        time.sleep(0.1)
    return v


def mouse(tab, x, y, buttons):
    """Moves there, presses and lets go if buttons."""
    if browser == "chrome":
        for t in ["mouseMoved"] + ["mousePressed", "mouseReleased"] * buttons:
            tab.ask("Input.dispatchMouseEvent", {"type": t, "x": x, "y": y, "button": "none" if t == "mouseMoved" else "left", "clickCount": 1})
    else:
        tab.link.ask("input.performActions", {"context": tab.target, "actions": [{"type": "pointer", "id": "m", "actions": [
            {"type": "pointerMove", "x": x, "y": y}] + [{"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0}] * buttons}]})


def wheel(tab, x, y, dy):
    if browser == "chrome":
        tab.ask("Input.dispatchMouseEvent", {"type": "mouseWheel", "x": x, "y": y, "deltaX": 0, "deltaY": dy})
    else:
        tab.link.ask("input.performActions", {"context": tab.target, "actions": [{"type": "wheel", "id": "w", "actions": [
            {"type": "scroll", "x": x, "y": y, "deltaX": 0, "deltaY": dy}]}]})


def key(tab):
    if browser == "chrome":
        for t in ("keyDown", "keyUp"):
            tab.ask("Input.dispatchKeyEvent", {"type": t, "key": "a", "code": "KeyA", "windowsVirtualKeyCode": 65})
    else:
        tab.type("a")


# the longest time between two turns of the page itself
WATCH = ("(window.worst = 0, window.last = performance.now(), clearInterval(window.timer), window.timer = setInterval(() => { const t = performance.now(); "
         "window.worst = Math.max(window.worst, t - window.last); window.last = t; }, 5), 1)")


def flood(tab, unit, seconds, rate):
    """Sends unit over and over from the page, in messages of 4 KB as the unit does. How long the page stood still, in ms, and whether the viewer gave up."""
    whole = line(unit * max(1, 32768 * 8 // len(unit)))  # ends at a byte, so that it can come again
    tab.js(WATCH)
    tab.js(f"""(window.flood = (() => {{ const u = Uint8Array.from(atob({json.dumps(base64.b64encode(whole).decode())}), c => c.charCodeAt(0));
        const from = performance.now(); let at = 0; window.sent = 0;
        const t = setInterval(() => {{ const s = (performance.now() - from) / 1000; if (s > {seconds}) {{ clearInterval(t); return; }}
          while (window.sent < s * {rate} || at > 0) {{ const d = u.slice(at, at + 4096).buffer; sent += d.byteLength; at += d.byteLength; if (at >= u.length) at = 0; port.postMessage({{t: 'data', d}}, [d]); }} }}, 10); }})(), 1)""")
    time.sleep(seconds + 0.2)
    gone = tab.js("said.some(s => s.word === 'failed')", 300)
    behind = None if gone else answer(tab, 3)
    return tab.js("Math.round(window.worst)", 300), gone, behind


def answer(tab, seconds=60):
    """Asks the viewer for an ack, as an iLO does: the time until it is there. So it has read all that came before, and has read it right."""
    tab.js("(out(), 1)")
    t = time.monotonic()
    feed(tab, line(fw(16)))
    while time.monotonic() < t + seconds:
        if [4] in tab.js("out()", 120):
            return time.monotonic() - t
        time.sleep(0.05)
    return None


B = {"chrome": browsers.Chrome, "firefox": browsers.Firefox}[browser](
    os.environ[browser.upper()], work + "/profile", **({"lib": os.environ.get("CHROME_LIB")} if browser == "chrome" else {}))
servers = []
try:
    p, base = serve(src)
    servers.append(p)
    tab = opened(base)
    ox, oy = tab.js("(r => [Math.round(r.left), Math.round(r.top)])(document.getElementById('frame').getBoundingClientRect())")  # 600 x 400
    # 800 x 400 points on 600 x 400: 3 to 4, at the top
    feed(tab, line(HEADER, mode(50, 25), rgb(31, 0, 0), moved(49, 24), rgb(0, 31, 0), moved(25, 12), rgb(0, 0, 31), END))
    seen = until(lambda: [pixel(tab, ox + x, oy + y) for x, y in ((3, 3), (596, 296), (303, 147), (100, 100))], [(255, 0, 0), (0, 255, 0), (0, 0, 255), (0, 0, 0)])
    check(seen == [(255, 0, 0), (0, 255, 0), (0, 0, 255), (0, 0, 0)], f"the picture is drawn, in its places and colours ({seen})")
    check(tab.js("said.filter(s => s.word === 'size')") == [{"word": "size", "w": 800, "h": 400}], "its size is told")
    tab.wait("got.some(m => m && m.t === 'data')", "the request for the picture")
    check([3] in tab.js("out()"), "it asks for the full picture")
    for k in range(20):  # Chrome gives a new frame's first events to the page around it
        mouse(tab, ox + 290 + k % 2, oy + 150, 0)
        time.sleep(0.2)
        if any(x[0] == 2 for x in tab.js("out()")):
            break
    mouse(tab, ox + 300, oy + 150, 1)
    time.sleep(0.3)
    m = [x for x in tab.js("out()") if x[0] == 2]
    check([x[7] for x in m][-2:] == [1, 0] and all(abs(x[1] + 256 * x[2] - 1500) < 8 and abs(x[3] + 256 * x[4] - 1500) < 16 for x in m), f"a click in the middle ({m})")
    wheel(tab, ox + 300, oy + 150, 120)
    time.sleep(0.3)
    m = [x[8] for x in tab.js("out()") if x[0] == 2]
    check(m[-1:] == [256 - 120], f"the wheel, down ({m})")
    key(tab)
    time.sleep(0.3)
    m = [x for x in tab.js("out()") if x[0] == 1]
    check(m == [[1, 0, 4, 0, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0, 0, 0]], f"a key ({m})")
    tab.js("(document.body.append(document.createElement('input')), document.querySelector('input').focus(), 1)")
    time.sleep(0.3)
    m = tab.js("out()")
    check([1, 0, 0, 0, 0, 0, 0, 0] in m, f"all keys up when the page takes the focus ({m})")
    feed(tab, line(fw(5)))
    black = until(lambda: pixel(tab, ox + 3, oy + 3), (0, 0, 0))
    check(black == (0, 0, 0), f"power off: black at once ({black})")
    feed(tab, line(mode(20, 20), rgb(31, 31, 0), END))  # another size, smaller, in the same memory
    seen = until(lambda: pixel(tab, ox + 103, oy + 3), (255, 255, 0))
    check(seen == (255, 255, 0), f"another mode ({seen})")
    feed(tab, line(fw(1)))
    tab.wait("said.some(s => s.word === 'exit')", "the end")
    check(True, "the device's end is told")
    tab.close()

    START = line(fw(0, 0, 7, 1, 13), BIG, rgb(31, 0, 0))  # not in half height: blocks of 16 x 16
    streams = {"quiet": "", "clear and a copy": fw(6) + moved(5, 5) + COPY, "another mode and a copy": BIG + COPY + mode(126, 100) + COPY, "whole rows of copies": MANY + moved(0, 1),
               "whole rows and an end of frame each": MANY + END + moved(0, 50), "noise": noise(120000), "long texts": fw(2) + f"{4:08b}" + f"{65:08b}" * 300 + "0" * 8,
               "ends of frames": END, "the same mode": BIG}
    only = os.environ.get("ONLY", "").split(",")
    for what, unit in [(w, u) for w, u in streams.items() if only == [""] or w in only]:
        tab = opened(base)
        feed(tab, START)
        time.sleep(1)
        if not unit:
            tab.js(WATCH)
            time.sleep(HOLD)
            print(f"     {browser}: {what}: the page's longest pause {tab.js('Math.round(window.worst)')} ms", flush=True)
        else:
            feed(tab, line(unit * max(1, 16384 // len(unit))))  # 2 KB of it, or one: read right?
            took = answer(tab)
            check(took is not None, f"{what}: read, and the viewer still answers")
            worst, gone, behind = flood(tab, unit, HOLD, RATE)
            check(worst < 500, f"{what}: the page's longest pause {worst} ms; " + (
                "the viewer gave up: too much waited" if gone else "the viewer more than 3 s behind" if behind is None else f"the viewer {behind:.1f} s behind"))
            t = time.monotonic()
            tab.js("(document.getElementById('frame').remove(), 1)")
            check(time.monotonic() - t < 1, f"{what}: the frame can be taken away, after {time.monotonic() - t:.2f} s")
        tab.close()

    # The same without the pauses: does a busy frame hold up the page around it in this browser?
    whole = work + "/unsliced"
    shutil.copytree(src, whole)
    text = open(whole + "/ilo4.js").read()
    assert text.count("var SLICE = 32;") == 1
    open(whole + "/ilo4.js", "w").write(text.replace("var SLICE = 32;", "var SLICE = 1 << 22;"))
    p, base = serve(whole)
    servers.append(p)
    tab = opened(base)
    feed(tab, START)
    time.sleep(1)
    tab.js(WATCH)
    feed(tab, line((fw(6) + moved(5, 5) + COPY) * 15000))  # 64 KB
    try:
        busy = answer(tab)
        print(f"     {browser}: 64 KB of clears and copies in one go, without slices: the viewer was busy for {busy or 60:.1f} s, "
              f"the page's longest pause {tab.js('Math.round(window.worst)', 120)} ms", flush=True)
    except browsers.Gone as e:
        print(f"     {browser}: the same without slices: the page did not answer: {e}", flush=True)
finally:
    B.close()
    for p in servers:
        p.terminate()
sys.exit(1 if bad else 0)
