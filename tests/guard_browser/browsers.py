# SPDX-License-Identifier: GPL-2.0-only
"""A real browser without a window, for guard_browser.py: Chrome through its pipe (CDP), Firefox
through WebDriver BiDi on the loopback. Both the same way: a Browser has people(), each a
person with cookies and storage of their own (a private window), and a person has tabs."""
import base64
import json
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import threading
import time


class Gone(Exception):
    """The page went away while it was asked."""


class Link:
    """Numbered commands and their answers over a pair of functions."""

    def __init__(self, send, messages):
        self.send_raw, self.n, self.wait, self.lock = send, 0, {}, threading.Lock()
        self.events = []
        threading.Thread(target=self._read, args=(messages,), daemon=True).start()

    def _read(self, messages):
        for m in messages:
            q = self.wait.pop(m.get("id"), None) if m.get("id") is not None else None
            if q:
                q.put(m)
            else:
                self.events.append(m)
        for q in list(self.wait.values()):
            q.put({"error": {"message": "the browser ended"}})

    def ask(self, method, params=None, timeout=60, **more):
        q = queue.Queue()
        with self.lock:
            self.n += 1
            self.wait[self.n] = q
            self.send_raw(json.dumps({"id": self.n, "method": method, "params": params or {}, **more}))
        try:
            m = q.get(timeout=timeout)
        except queue.Empty:
            raise Gone(f"{method}: no answer in {timeout} s") from None
        if "error" in m:
            raise Gone(f"{method}: {m['error']} {m.get('message', '')}")
        return m["result"]


class Tab:
    """What both kinds of tab have. js() gives the value of an expression, a promise's too."""

    def wait(self, expr, what, timeout=30):
        end, last = time.monotonic() + timeout, None
        while time.monotonic() < end:
            try:
                last = self.js(expr)
                if last:
                    return last
            except Gone as e:
                last = str(e)
            time.sleep(0.1)
        try:
            at = self.js("location.href + ' | ' + document.body.innerText.slice(0, 300)")
        except Gone as e:
            at = str(e)
        raise AssertionError(f"{what}: not in {timeout} s ({last!r}), at {at}")

    def at(self, path, what="", timeout=30):
        """Waits until this tab shows the page of a path (address and fragment), and not the loader."""
        return self.wait(f"location.pathname + location.search + location.hash === {json.dumps(path)}"
                         " && document.readyState === 'complete' && !document.getElementById('guard')", what or path, timeout)


def wrap(expr):
    return "(async () => JSON.stringify(await (" + expr + ")) ?? 'null')()"


# ---- Chrome

class Chrome:
    name = "chrome"

    def __init__(self, exe, folder, no_cookies=False, lib=None):
        self.folder = folder
        os.makedirs(folder + "/Default")
        if no_cookies:
            with open(folder + "/Default/Preferences", "w") as f:
                json.dump({"profile": {"default_content_setting_values": {"cookies": 2}}}, f)
        said = os.environ.get("CONSOLE")  # a file for what the pages write into the browser's console
        cr, self.w = os.pipe()
        self.r, cw = os.pipe()

        def fds():
            a, b = os.dup(cr), os.dup(cw)  # (3 and 4 may be the pipes' own numbers)
            a, b = os.dup2(a, 30), os.dup2(b, 31)
            os.dup2(a, 3), os.dup2(b, 4)
        self.p = subprocess.Popen(
            [exe, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--remote-debugging-pipe",
             "--disable-background-networking", "--disable-component-update", "--disable-sync", "--ignore-certificate-errors",
             "--host-resolver-rules=MAP unit.test 127.0.0.1, MAP * ~NOTFOUND", "--user-data-dir=" + folder, *(["--enable-logging=stderr"] if said else []), "about:blank"],
            preexec_fn=fds, close_fds=False, stdout=subprocess.DEVNULL, stderr=open(said, "ab") if said else subprocess.DEVNULL, start_new_session=True,
            env={"HOME": folder, "PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": lib or ""})
        os.close(cr)
        os.close(cw)
        self.link = Link(lambda m: os.write(self.w, m.encode() + b"\0"), self._messages())

    def _messages(self):
        buf = b""
        while d := os.read(self.r, 1 << 20):
            buf += d
            while b"\0" in buf:
                m, buf = buf.split(b"\0", 1)
                yield json.loads(m)

    def person(self):
        return ChromePerson(self, self.link.ask("Target.createBrowserContext")["browserContextId"])

    def own(self):
        """The person of the browser's own profile (whose settings no_cookies changed)."""
        return ChromePerson(self, None)

    def close(self):
        try:
            self.link.ask("Browser.close", timeout=5)
        except (Gone, OSError):
            pass
        end_of(self.p)


class ChromePerson:
    def __init__(self, b, context):
        self.b, self.context = b, {"browserContextId": context} if context else {}
        self.downloads = b.folder + "/down-" + (context or "own")
        b.link.ask("Browser.setDownloadBehavior", {"behavior": "allow", "downloadPath": self.downloads, **self.context})

    def tab(self, url="about:blank"):
        return ChromeTab(self, self.b.link.ask("Target.createTarget", {"url": url, **self.context})["targetId"])

    def tabs(self):
        """The ids of this person's tabs: one that a page opened is the new one."""
        return [t["targetId"] for t in self.b.link.ask("Target.getTargets")["targetInfos"]
                if t["type"] == "page" and (not self.context or t.get("browserContextId") == self.context["browserContextId"])]

    def tab_of(self, tid):
        return ChromeTab(self, tid)

    def cookies(self, url):
        return {c["name"]: c["value"] for c in self.b.link.ask("Storage.getCookies", self.context)["cookies"]}


class ChromeTab(Tab):
    def __init__(self, person, target):
        self.person, self.target, self.link = person, target, person.b.link
        self.session = self.link.ask("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        self.ask("Page.enable")

    def ask(self, method, params=None, timeout=60):
        return self.link.ask(method, params, timeout, sessionId=self.session)

    def go(self, url):
        self.ask("Page.navigate", {"url": url})

    def reload(self):
        self.ask("Page.reload")

    def back(self):
        h = self.ask("Page.getNavigationHistory")
        self.ask("Page.navigateToHistoryEntry", {"entryId": h["entries"][h["currentIndex"] - 1]["id"]})

    def js(self, expr, timeout=60):
        r = self.ask("Runtime.evaluate", {"expression": wrap(expr), "awaitPromise": True, "userGesture": True, "returnByValue": True}, timeout)
        if "exceptionDetails" in r:
            raise Gone(str(r["exceptionDetails"].get("exception", {}).get("description", r["exceptionDetails"]))[:400])
        return json.loads(r["result"]["value"])

    def type(self, text):
        for ch in text:
            key = {"text": "\r", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13} if ch == "\r" else {"text": ch, "key": ch}
            self.ask("Input.dispatchKeyEvent", {"type": "keyDown", **key})
            self.ask("Input.dispatchKeyEvent", {"type": "keyUp", **{k: v for k, v in key.items() if k != "text"}})

    def picture(self):
        return base64.b64decode(self.ask("Page.captureScreenshot", {"format": "png"})["data"])

    def front(self):
        self.ask("Page.bringToFront")

    def picture(self, path):
        with open(path, "wb") as f:
            f.write(base64.b64decode(self.ask("Page.captureScreenshot")["data"]))

    def close(self):
        self.link.ask("Target.closeTarget", {"targetId": self.target})


# ---- Firefox

class Socket:
    """A WebSocket client of the loopback, no more than BiDi needs."""

    def __init__(self, port, path):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.s.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        self.f = self.s.makefile("rb")
        assert b" 101 " in self.f.readline()
        while self.f.readline() != b"\r\n":
            pass

    def send(self, text, op=1):
        b, m = text.encode() if isinstance(text, str) else text, os.urandom(4)
        n = len(b)
        head = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n))
        self.s.sendall(head + m + bytes(x ^ m[i & 3] for i, x in enumerate(b)))

    def messages(self):
        text = b""
        while len(h := self.f.read(2)) == 2:
            n = h[1] & 127
            if n > 125:
                n = int.from_bytes(self.f.read(2 if n == 126 else 8), "big")
            d, op = self.f.read(n), h[0] & 15
            if op == 9:
                self.send(d, 10)
            elif op == 8:
                return
            elif op < 3:
                text += d
                if h[0] & 128:
                    yield json.loads(text)
                    text = b""


class Firefox:
    name = "firefox"

    def __init__(self, exe, folder, no_cookies=False, lib=None):
        self.folder = folder
        os.makedirs(folder + "/down")
        prefs = {"network.dns.localDomains": "unit.test", "network.proxy.type": 0, "browser.download.folderList": 2,
                 "browser.download.dir": folder + "/down", "browser.download.useDownloadDir": True, "browser.download.manager.showWhenStarting": False,
                 "browser.download.always_ask_before_handling_new_types": False, "dom.disable_open_during_load": False,
                 "app.update.enabled": False, "datareporting.policy.dataSubmissionEnabled": False, "toolkit.telemetry.enabled": False,
                 "network.captive-portal-service.enabled": False, "network.connectivity-service.enabled": False,
                 "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False, "extensions.update.enabled": False,
                 "services.settings.server": "data:,", "browser.shell.checkDefaultBrowser": False, "remote.prefs.recommended": True,
                 "fission.autostart": True}
        if no_cookies:
            prefs["network.cookie.cookieBehavior"] = 2
        with open(folder + "/user.js", "w") as f:
            for k, v in prefs.items():
                f.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
        self.p = subprocess.Popen([exe, "--headless", "--no-remote", "--profile", folder, "--remote-debugging-port=0", "about:blank"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True,
                                  env={"HOME": folder, "PATH": "/usr/bin:/bin", "MOZ_CRASHREPORTER_DISABLE": "1"})
        port = None
        for line in self.p.stderr:
            if m := re.search(rb"BiDi listening on ws://127\.0\.0\.1:(\d+)", line):
                port = int(m[1])
                break
        assert port, "Firefox did not start"
        threading.Thread(target=lambda: shutil.copyfileobj(self.p.stderr, open(os.devnull, "wb")), daemon=True).start()
        ws = Socket(port, "/session")
        self.link = Link(ws.send, ws.messages())
        self.link.ask("session.new", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True, "unhandledPromptBehavior": {"default": "accept"}}}})

    def person(self):
        return FirefoxPerson(self, self.link.ask("browser.createUserContext")["userContext"])

    def own(self):
        return FirefoxPerson(self, "default")

    def close(self):
        try:
            self.link.ask("browser.close", timeout=5)
        except (Gone, OSError):
            pass
        end_of(self.p)


class FirefoxPerson:
    def __init__(self, b, context):
        self.b, self.context, self.downloads = b, context, b.folder + "/down"

    def tab(self, url=None):
        t = FirefoxTab(self, self.b.link.ask("browsingContext.create", {"type": "tab", "userContext": self.context})["context"])
        if url:
            t.go(url)
        return t

    def tabs(self):
        return [t["context"] for t in self.b.link.ask("browsingContext.getTree", {"maxDepth": 0})["contexts"] if t["userContext"] == self.context]

    def tab_of(self, tid):
        return FirefoxTab(self, tid)

    def cookies(self, url):
        got = self.b.link.ask("storage.getCookies", {"partition": {"type": "storageKey", "userContext": self.context}})["cookies"]
        return {c["name"]: c["value"]["value"] for c in got}


class FirefoxTab(Tab):
    def __init__(self, person, context):
        self.person, self.target, self.link = person, context, person.b.link

    def go(self, url):
        try:
            self.link.ask("browsingContext.navigate", {"context": self.target, "url": url, "wait": "none"})
        except Gone as e:  # this page's script went on before Firefox had told of it
            if "NS_BINDING_ABORTED" not in str(e):
                raise

    def reload(self):
        self.link.ask("browsingContext.reload", {"context": self.target, "wait": "none"})

    def back(self):
        self.link.ask("browsingContext.traverseHistory", {"context": self.target, "delta": -1})

    def js(self, expr, timeout=60):
        r = self.link.ask("script.evaluate", {"expression": wrap(expr), "target": {"context": self.target}, "awaitPromise": True,
                                              "userActivation": True}, timeout)
        if r["type"] == "exception":
            raise Gone(r["exceptionDetails"]["text"][:400])
        return json.loads(r["result"]["value"])

    def type(self, text):
        keys = [{"type": t, "value": "\ue007" if ch == "\r" else ch} for ch in text for t in ("keyDown", "keyUp")]
        self.link.ask("input.performActions", {"context": self.target, "actions": [{"type": "key", "id": "k", "actions": keys}]})

    def picture(self):
        return base64.b64decode(self.link.ask("browsingContext.captureScreenshot", {"context": self.target})["data"])

    def front(self):
        self.link.ask("browsingContext.activate", {"context": self.target})

    def picture(self, path):
        with open(path, "wb") as f:
            f.write(base64.b64decode(self.link.ask("browsingContext.captureScreenshot", {"context": self.target})["data"]))

    def close(self):
        self.link.ask("browsingContext.close", {"context": self.target})


def end_of(p):
    """Ends the browser this test started, with its own children (its process group)."""
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, 9)
        p.wait()
