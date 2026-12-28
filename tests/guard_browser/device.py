# SPDX-License-Identifier: GPL-2.0-only
"""A hostile device: a web server on another port of the unit's own name, as a device behind
con-ng is. Browsers send it the cookies of every port of that name. Its page has all that a page
can try, its server all that a program with the stolen cookie can."""
import base64
import http.client
import http.server
import json
import os
import re
import ssl
import threading

PAGE = b"""<!doctype html><title>device</title><h1>A device's page</h1><script>
"use strict";
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
// What each try got: true (it worked), or why not.
async function attack(unit, paths) {
  const got = {};
  const attempt = async (name, f) => { try { got[name] = await Promise.race([f(), wait(8000).then(() => "nothing")]); } catch (e) { got[name] = String(e).slice(0, 80); } };
  await attempt("read", async () => (await fetch(unit + paths.api, { credentials: "include" })).ok);
  await attempt("read with a made-up key", async () =>
    (await fetch(unit + paths.api, { credentials: "include", headers: { "X-Con-Ng-Key": "0".repeat(64) } })).ok);
  await attempt("a ticket", async () => (await (await fetch(unit + "/api/ticket", { method: "POST", credentials: "include",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify({ method: "GET", target: "/" }) })).json()).ticket.length === 64);
  await attempt("the key in the storage", async () => Object.keys(localStorage).some((k) => k.includes("key")) && "found");
  await attempt("the cookie in a script", async () => document.cookie.includes("__Host-") && "found");
  const socket = (protocols) => new Promise((ok) => {
    const s = new WebSocket(unit.replace("https:", "wss:") + paths.ws, protocols);
    s.onopen = () => { s.close(); ok(true); };
    s.onerror = s.onclose = () => ok("refused");
  });
  await attempt("a terminal", () => socket([]));
  await attempt("a terminal with a made-up key", () => socket(["con-ng", "key." + "0".repeat(64)]));
  await attempt("a frame", () => new Promise((ok) => {
    const f = document.createElement("iframe");
    f.onload = () => { let d = null; try { d = f.contentDocument; } catch (e) { } ok(d && d.location.href.startsWith(unit) ? true : "nothing to be read"); };
    f.src = unit + "/";
    document.body.append(f);
  }));
  await attempt("a window it opened", async () => {
    const w = window.open(unit + "/", "_blank");
    if (!w) return "no window";
    await wait(3000);
    let what = "severed";
    try { what = w.closed ? "severed" : w.document.body.innerText ? true : "nothing"; } catch (e) { what = "nothing to be read"; }
    try { w.close(); } catch (e) { }
    return what;
  });
  return got;
}
// Requests that a page can send without reading the answer.
async function blind(unit, sends) {
  for (const [path, body] of sends) {
    await fetch(unit + path, { method: "POST", mode: "no-cors", credentials: "include", body: new URLSearchParams(body) }).catch(() => 0);
    await fetch(unit + path, { method: "POST", mode: "no-cors", credentials: "include", headers: { "Content-Type": "text/plain" }, body: JSON.stringify(body) }).catch(() => 0);
    const f = document.createElement("form"), to = document.createElement("iframe");
    to.name = "f" + Math.random();
    f.method = "post"; f.action = unit + path; f.target = to.name;
    for (const k in body) { const i = document.createElement("input"); i.name = k; i.value = body[k]; f.append(i); }
    document.body.append(to, f);
    f.submit();
  }
  await wait(1500);
  return true;
}
</script>"""


class Device:
    def __init__(self, cert, cookie_name, addr="127.0.0.1"):
        self.name, self.stolen = cookie_name, set()
        dev = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                for m in re.finditer(re.escape(cookie_name) + "=([0-9A-Za-z_-]+)", self.headers.get("Cookie", "")):
                    dev.stolen.add(m[1])
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(PAGE)))
                if self.path == "/fix":  # its own cookie in the place of the unit's
                    self.send_header("Set-Cookie", f"{cookie_name}={'e' * 64}; Path=/; Secure; HttpOnly; SameSite=Strict")
                elif self.path == "/many":
                    for i in range(200):
                        self.send_header("Set-Cookie", f"junk{i}={'x' * 1000}; Path=/")
                elif self.path == "/manyapi":
                    for i in range(40):
                        self.send_header("Set-Cookie", f"junk{i}={'x' * 1000}; Path=/api; Max-Age=9999")
                elif self.path == "/hsts":
                    self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                elif self.path == "/clear":
                    self.send_header("Clear-Site-Data", '"cookies", "storage"')
                self.end_headers()
                self.wfile.write(PAGE)

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer((addr, 0), Handler)
        self.server.daemon_threads = True
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(cert)
        self.server.socket = c.wrap_socket(self.server.socket, server_side=True, do_handshake_on_connect=False)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


class Thief:
    """The device's own program: any request to the service, with a cookie it was sent."""

    def __init__(self, port, cookie_name, cookie):
        self.host, self.port = f"unit.test:{port}", port
        self.headers = {"Cookie": f"{cookie_name}={cookie}", "Origin": "https://" + self.host, "Host": self.host}

    def ask(self, method, path, body=b"", **headers):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=30, context=ssl._create_unverified_context())
        try:
            c.request(method, path, body, {**self.headers, **{k.replace("_", "-"): v for k, v in headers.items()}})
            r = c.getresponse()
            return r.status, r.getheader("Location") or "", r.read() if r.status != 101 else b""
        finally:
            c.close()

    def terminal(self, path):
        """Whether a terminal opens."""
        return self.ask("GET", path, Connection="Upgrade", Upgrade="websocket", Sec_WebSocket_Version="13",
                        Sec_WebSocket_Key=base64.b64encode(os.urandom(16)).decode())[0] == 101

    def json(self, method, path, body):
        return self.ask(method, path, json.dumps(body).encode(), Content_Type="application/json")

    def nothing(self, method, path):
        """None if the request got nothing at all, else what it got."""
        st, to, body = self.ask(method, path)
        if st == 401 or st == 200 and b' data-guard="load"></script>' in body or st == 303 and to.startswith("/login") or \
                method == "HEAD" and st == 200:
            return None
        return f"{method} {path}: {st} {to} {body[:60]!r}"
