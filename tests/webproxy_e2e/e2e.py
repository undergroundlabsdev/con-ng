# SPDX-License-Identifier: GPL-2.0-only
"""run.sh's checks: con-consoled, con-proxyd and con-proxydial with their own accounts, a real browser, and
made-up devices in a network of their own.

usage: e2e.py BROWSER PROGRAM W [NAME...]     as root, in name spaces of its own (run.sh)"""
import base64, contextlib, ctypes, hashlib, http.server, json, os, pty, re, socket, ssl, struct, subprocess, sys, threading, time, traceback, tty, warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../guard_browser")
from browsers import Chrome, Firefox, Gone  # noqa: E402
from device import Device, Thief  # noqa: E402

warnings.simplefilter("ignore", DeprecationWarning)  # old TLS is what this is about
BROWSER, PROGRAM, W = sys.argv[1:4]
ONLY = sys.argv[4:]
C = os.environ.get("MAKE") == "c"  # the Opengear's service, behind its lighttpd
ADMIN, FIRST_PW = ("root", "default") if C else ("admin", "admin")
BOARD = HERE + "/../../br-external/board/%s/rootfs-overlay/usr/lib/con-ng" % ("opengear-im42xx" if C else "con-ng")
PROXIES = BOARD + "/proxies"
UNIT, DEV = "198.51.100.1", "198.51.100.50"
COOKIE, PW = "__Host-con-ng", "a password for the test"
WEB = 8443
URL = f"https://unit.test:{WEB}"
OLD, MODERN, PLAIN = 3201, 3202, 3203
libc = ctypes.CDLL(None, use_errno=True)


def run(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    assert r.returncode == 0, f"{a}: {r.stdout} {r.stderr}"
    return r.stdout


def need(cond, what):
    if not cond:
        raise AssertionError(what)


def until(f, what, timeout=20):
    end = time.monotonic() + timeout
    while not (got := f()):
        need(time.monotonic() < end, f"{what}: not in {timeout} s")
        time.sleep(0.1)
    return got


@contextlib.contextmanager
def outside():
    """In the devices' network: sockets made here are there."""
    with open("/proc/thread-self/ns/net") as here, open("/run/netns/outside") as there:
        assert libc.setns(there.fileno(), 0x40000000) == 0, "setns"
        try:
            yield
        finally:
            assert libc.setns(here.fileno(), 0x40000000) == 0, "setns back"


def network():
    run("mount", "-t", "tmpfs", "tmpfs", "/run")
    run("ip", "netns", "add", "outside")
    run("ip", "link", "add", "eth0", "type", "veth", "peer", "name", "eth0", "netns", "outside")
    for ns, addr in (((), UNIT), (("-n", "outside"), DEV)):
        run("ip", *ns, "addr", "add", addr + "/24", "dev", "eth0")
        # No IPv6 address that comes a moment later by itself: Chrome gives up its requests when one appears.
        run("ip", *ns, "link", "set", "eth0", "addrgenmode", "none")
        for dev in ("lo", "eth0"):
            run("ip", *ns, "link", "set", dev, "up")
    # The unit's accounts, for the programs of this name space alone.
    with open("/etc/passwd") as f:
        users = f.read()
    with open(W + "/passwd", "w") as f:
        f.write(users + "consoled:x:60101:60102::/:/bin/false\ncondial:x:60109:60109::/:/bin/false\nconproxy:x:60108:60108::/:/bin/false\n")
    run("mount", "--bind", W + "/passwd", "/etc/passwd")


# ---- the devices

PAGE = b"""<!doctype html><title>An old switch</title><h1>An old switch</h1><script>window.parts = 0;
function talk(seconds) { return new Promise((ok, no) => {
  const s = new WebSocket("wss://" + location.host + "/ws"); let n = 0; const t0 = Date.now();
  s.onopen = () => s.send("m0");
  s.onmessage = (e) => { if (e.data !== "echo m" + n) return no("another answer: " + e.data); n++;
    if (Date.now() - t0 > seconds * 1000) { s.close(); ok(n); } else setTimeout(() => s.send("m" + n), 200); };
  s.onerror = s.onclose = () => no("ended after " + n + " messages, " + (Date.now() - t0) + " ms"); }); }
async function upload(size) {
  const b = new Uint8Array(size); for (let i = 0; i < size; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(size, i + 65536)));
  const mine = [...new Uint8Array(await crypto.subtle.digest("SHA-256", b))].map((x) => x.toString(16).padStart(2, "0")).join("");
  return mine === await (await fetch("/upload", { method: "POST", body: b })).text();
}
async function load(size) { return (await (await fetch("/file/" + size)).arrayBuffer()).byteLength; }
</script>""" + b"".join(b'<script src="/part/%d"></script>' % i for i in range(60))


class Switch:
    """A device with a page of 60 parts, a WebSocket and an upload: with TLS 1.0 and a small key, or without TLS."""

    def __init__(self, crt, port=0):
        self.hosts, self.open, self.most, self.conns = set(), 0, 0, set()
        dev, lock = self, threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                with lock:
                    dev.open += 1
                    dev.conns.add(self.connection)
                    dev.most = max(dev.most, dev.open)

            def finish(self):
                with lock:
                    dev.open -= 1
                    dev.conns.discard(self.connection)
                with contextlib.suppress(OSError):
                    super().finish()

            def answer(self, body, kind="text/html"):
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                dev.hosts.add(self.headers.get("Host"))
                if self.path == "/ws":
                    return self.ws()
                if self.path.startswith("/part/"):
                    return self.answer(b"window.parts++;//" + b"x" * 20000, "text/javascript")
                if self.path.startswith("/file/"):
                    return self.answer(b"y" * int(self.path[6:]), "application/octet-stream")
                self.answer(PAGE if self.path == "/" else b"")

            def do_POST(self):
                h, left = hashlib.sha256(), int(self.headers["Content-Length"])
                while left > 0 and (d := self.rfile.read(min(left, 65536))):
                    h.update(d)
                    left -= len(d)
                self.answer(h.hexdigest().encode(), "text/plain")

            def ws(self):
                key = self.headers["Sec-WebSocket-Key"].encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                self.send_response(101)
                for k, v in (("Upgrade", "websocket"), ("Connection", "Upgrade"),
                             ("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key).digest()).decode())):
                    self.send_header(k, v)
                self.end_headers()
                while len(h := self.rfile.read(2)) == 2 and h[0] & 15 == 1:
                    n = h[1] & 127
                    if n == 126:
                        n = struct.unpack(">H", self.rfile.read(2))[0]
                    m = self.rfile.read(4)
                    text = b"echo " + bytes(x ^ m[i & 3] for i, x in enumerate(self.rfile.read(n)))
                    self.wfile.write(bytes([0x81, len(text)]) + text)
                self.close_connection = True

            def log_message(self, *a):
                pass

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads, allow_reuse_address = True, True

            def handle_error(self, *a):
                pass
        with outside():
            self.server = Server((DEV, port), Handler)
        if crt:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.set_ciphers("ALL:@SECLEVEL=0")
            c.load_cert_chain(crt)
            c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1
            self.server.socket = c.wrap_socket(self.server.socket, server_side=True, do_handshake_on_connect=False)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        for c in list(self.conns):
            with contextlib.suppress(OSError):
                c.shutdown(socket.SHUT_RDWR)


def certificate(name, *key):
    f = f"{W}/{name}.pem"
    run("openssl", "req", "-x509", "-newkey", *key, "-nodes", "-days", "30", "-subj", "/CN=" + name, "-sha256", "-keyout", f + ".key", "-out", f)
    with open(f, "a") as out, open(f + ".key") as k:
        out.write(k.read())
    return f


# ---- the unit

class Unit:
    def __init__(self):
        self.run_dir, self.state = W + "/run", W + "/state"
        run("rm", "-rf", self.run_dir, self.state)
        os.mkdir(self.run_dir, 0o755)
        for d, mode in ((self.run_dir + "/console", 0o750), (self.state, 0o700)):
            os.mkdir(d, mode)
            os.chown(d, 60101, 60102)
        self.service = self.lighttpd = None
        limits = ""
        if C:
            self.opengear()
            with open(BOARD + "/console-sync") as f:
                limits = "".join(line for line in f if re.match(r"PROXY(D|DIAL)_LIMITS=", line))
            need(limits.count("\n") == 2, "console-sync's limits")
        self.start()
        # console-sync's part, as in its loop
        self.sync = subprocess.Popen(
            ["sh", "-c", f'''now() {{ cut -d. -f1 /proc/uptime; }}; logger() {{ shift 2; echo "log: $*"; }}; KILL=kill; PROC=/proc; {limits}. "{PROXIES}"
             install() {{ command install -d -o root -g root -m 0711 "$RUN/proxy"; }}
             while [ ! -e "$RUN/console.stopped" ]; do proxies; sleep 1; done; proxies_stop'''],
            env={"PATH": os.environ["PATH"], "RUN": self.run_dir, "CON_NG_PROXYD": W + "/con-proxyd", "CON_NG_PROXYDIAL": W + "/con-proxydial"},
            stdin=subprocess.DEVNULL, stdout=open(W + "/sync.log", "ab"), stderr=subprocess.STDOUT)

    def opengear(self):
        """What the Opengear has beside its service: serial ports, and lighttpd with the state's pair (S60lighttpd)."""
        self.ptys = [pty.openpty() for _ in range(4)]
        for i, (_, s) in enumerate(self.ptys, 1):
            tty.setraw(s)
            os.chown(os.ttyname(s), 60101, 60102)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f"{W}/tty{i}")
            os.symlink(os.ttyname(s), f"{W}/tty{i}")
        key, crt = self.state + "/tls-key.pem", self.state + "/tls-cert.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "30", "-subj", "/CN=con-ng", "-keyout", key, "-out", crt)
        os.chmod(key, 0o600)
        with open(W + "/pem", "w") as f:
            for n in (key, crt):
                os.chown(n, 60101, 60102)
                with open(n) as g:
                    f.write(g.read())
        with open(W + "/lighttpd.in") as f:
            conf = f.read()
        for a, b in (("@W@/web.sock", self.run_dir + "/console/web.sock"), ("@W@", W), ("@WEB@", W + "/web"), ("@PORT@", str(WEB))):
            conf = conf.replace(a, b)
        with open(W + "/lighttpd.conf", "w") as f:
            f.write(conf)
        self.lighttpd = subprocess.Popen([*os.environ["LIGHTTPD"].split(), "-D", "-f", W + "/lighttpd.conf"],
                                         stdin=subprocess.DEVNULL, stdout=open(W + "/service.log", "ab"), stderr=subprocess.STDOUT)

    def start(self):
        r = self.run_dir
        web = (["-ports", W + "/tty%d", "-first", "1", "-web-socket", r + "/console/web.sock", "-web-files", W + "/web"] if C
               else ["-sim", "-listen", f"127.0.0.1:{WEB}", "-uplink-socket", r + "/u.sock"])
        self.service = subprocess.Popen(
            [W + "/con-consoled", "-state", self.state, *web, "-attach-socket", r + "/console/attach.sock",
             "-mothership-socket", r + "/console/m.sock", "-user", "consoled", "-proxy-dir", r + "/proxy"],
            stdin=subprocess.DEVNULL, stdout=open(W + "/service.log", "ab"), stderr=subprocess.STDOUT)

        def answers():
            need(self.service.poll() is None, "the service ended: " + open(W + "/service.log").read()[-600:])
            with contextlib.suppress(OSError):
                return Thief(WEB, COOKIE, "x").ask("GET", "/login")[0] == 200
        until(answers, "the service", 60)

    def pid(self, name):
        with contextlib.suppress(OSError, IndexError):
            return int(open(f"{self.run_dir}/{name}.run").read().split()[0])

    def stop(self):
        self.service.terminate()
        self.service.wait(20)
        open(self.run_dir + "/console.stopped", "w").close()
        self.sync.wait(20)
        if self.lighttpd:
            self.lighttpd.terminate()
            self.lighttpd.wait(20)


def listens(port):
    with open("/proc/net/tcp6") as f:
        return any(re.search(r"^ *\d+: 0+:%04X .* 0A " % port, line) for line in f)


# ---- what a person does

LOGIN = "(document.querySelector('form[action=\"/login\"] [name=password]') !== null && document.readyState === 'complete')"
HOME = "document.querySelector('form[action=\"/logout\"]') !== null && !document.getElementById('guard')"


def later(tab, what):
    tab.js(f"(setTimeout(() => {{ {what} }}, 0), 1)")


def fill(tab, form, **fields):
    f = f"document.querySelector('form[action=\"{form}\"]')"
    for k, v in fields.items():
        tab.js(f"({f}.querySelector('[name={k}]').value = {json.dumps(v)}, 1)")
    later(tab, f"{f}.querySelector('button[type=submit]').click()")


def login(tab, name, pw, new=None):
    tab.go(URL + "/login")
    tab.wait("location.pathname === '/login' && " + LOGIN, "the login page")
    fill(tab, "/login", name=name, password=pw)
    if new:
        tab.at("/password", "the page to change the password")
        fill(tab, "/password", current=pw, new=new, again=new)
    tab.at("/", "the first page")
    tab.wait(HOME, "the page after the login")


def call(tab, method, path, body=None, status=None):
    """The page's own request (it has the login's key)."""
    opts = {"method": method}
    if body is not None:
        opts |= {"headers": {"Content-Type": "application/json"}, "body": json.dumps(body)}
    st, text = tab.js(f"fetch({json.dumps(path)}, {json.dumps(opts)}).then(async (r) => [r.status, await r.text()])")
    need(st == status if status else 200 <= st < 300, f"{method} {path}: {st} {text[:300]}")
    return json.loads(text) if text.strip().startswith(("{", "[")) else text


def people():
    """How many are at work, as the unit's automatic restart asks it (con-answers)."""
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(5)
        c.connect(W + "/run/console/attach.sock")
        c.sendall(b"PEOPLE\n")
        m = re.fullmatch(r"OK (\d+)\n", c.makefile().readline())
        need(m, "no answer to PEOPLE")
        return int(m[1])


def accept(tab, n):
    seen = call(tab, "POST", f"/api/systems/{n}/cert/fetch", {})
    s = seen["shown"]
    call(tab, "POST", f"/api/systems/{n}/cert/accept", {"sha384": s["sha384"], "tls": s["tls"], "place": seen["place"]})
    return s


def new_tab(person, do, timeout=20):
    old = set(person.tabs())
    do()
    return person.tab_of(until(lambda: set(person.tabs()) - old, "a new window", timeout).pop())


# ---- the checks, in their order

class Checks:
    def __init__(self, unit, browser):
        self.unit = unit
        self.person = browser.person()
        self.home = self.person.tab()
        self.browser = browser
        rsa = certificate("old-switch", "rsa:1024")
        self.switch, self.plain = Switch(rsa), Switch(None)
        self.modern_crt = certificate("modern", "ec", "-pkeyopt", "ec_paramgen_curve:P-384")
        with outside():
            self.hostile = Device(self.modern_crt, COOKIE, DEV)

    @contextlib.contextmanager
    def room(self, third):
        """The Opengear has two systems open at once: a third is refused, and 101 is closed for it meanwhile."""
        if C:
            st, text = self.home.js(f"fetch('/api/ports/{third}/open', {{ method: 'POST' }}).then(async (r) => [r.status, await r.text()])")
            need(st >= 400 and "too many are open" in text, f"a third system: {st} {text}")
            call(self.home, "DELETE", "/api/ports/101/open")
        yield
        if C:
            call(self.home, "DELETE", f"/api/ports/{third}/open")
            until(lambda: not listens(PLAIN), f"{third} is closed")
            call(self.home, "POST", "/api/ports/101/open", {})

    def t01_define(self):
        t = self.home
        login(t, ADMIN, FIRST_PW, PW)
        need(self.unit.pid("con-proxyd") is None, "the programs run, and no such system is defined")
        for n, name, proto, present, port, at in ((101, "old-switch", "web-oldtls", "both", self.switch.port, OLD),
                                                  (102, "modern", "web-tls", "link", self.hostile.port, MODERN),
                                                  (103, "plain", "web-tcp", "both", self.plain.port, PLAIN)):
            call(t, "POST", "/api/systems", {"n": n, "name": name, "host": DEV, "tcp_port": port, "protocol": proto, "present": present,
                                             "ssh_port": at if present != "link" else 0, "ssh_off": True})
        until(lambda: self.unit.pid("con-proxyd") and self.unit.pid("con-proxydial"), "the two programs")

    def t02_programs(self):
        """Their accounts, rights and limits, as the unit gives them."""
        for name, uid in (("con-proxyd", 60108), ("con-proxydial", 60109)):
            pid = self.unit.pid(name)
            until(lambda: f"\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n" in open(f"/proc/{pid}/status").read(), f"{name}'s account")
            st = dict(line.split(":\t", 1) for line in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in line)
            need(st["Groups"].strip() in ("", str(uid)) and st["Gid"].split() == [str(uid)] * 4, f"{name}: groups {st['Groups']} {st['Gid']}")
            need(int(st["CapEff"], 16) == int(st["CapPrm"], 16) == 0 and st["NoNewPrivs"] == "1", f"{name}: {st['CapEff']} {st['NoNewPrivs']}")
            need(open(f"/proc/{pid}/oom_score_adj").read().strip() == "600" and os.getpriority(os.PRIO_PROCESS, pid) == 5, f"{name}: oom, nice")
            need(re.search(r"Max data size +\d+ ", open(f"/proc/{pid}/limits").read()), f"{name}: no limit to its memory")
        # Another account may go to the sockets, and is not listened to.
        for sock, line in (("front.sock", b'{"op":"open","id":1,"n":101,"port":3999,"addrs":["127.0.0.1"],"for_s":60}\n'),
                           ("dev.sock", b'{"op":"connect","n":101}\n')):
            out = run("setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups", "python3", "-c",
                      "import socket,sys\ns=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])\n"
                      "try: s.sendall(eval(sys.argv[2])); print(s.recv(200))\nexcept (BrokenPipeError, ConnectionResetError): print(b'')",
                      f"{self.unit.run_dir}/proxy/{sock}", repr(line))
            need(b'"ok"' not in eval(out) and not listens(3999), f"{sock}: another account got {out}")

    def t03_certificate(self):
        t = self.home
        s = accept(t, 101)
        need(s["tls"] == "1.0" and "old-switch" in s["subject"], f"the look: {s}")
        s = accept(t, 102)
        need(s["tls"] == "1.3", f"the look: {s}")

    def t04_the_link(self):
        """From the tile to the device's page, in a window of its own."""
        t = self.home
        t.go(URL + "/")
        t.wait(HOME, "the main page")
        tile = "[...document.querySelectorAll('.tile')].find((e) => e.textContent.includes('modern'))"
        t.wait(f"{tile} !== undefined", "the tile")
        p = new_tab(self.person, lambda: t.js(f"({tile}.querySelector('button.open').click(), 1)"))
        p.wait("typeof attack === 'function'", "the device's page")
        at = p.js("location.href")
        need(re.fullmatch(r"https://unit\.test:\d+/", at) and at != URL + "/", f"the page is at {at}")
        need(p.js("window.opener === null && document.referrer.indexOf('/open') < 0"), f"the device's page reaches back: {p.js('document.referrer')}")
        self.link, self.at = p, at

    def t05_a_page_an_old_device(self):
        t = self.home
        before = people()
        st = call(t, "POST", "/api/ports/101/open", {})
        need(st["open"] and st["port"] == OLD and st["web"], f"{st}")
        need(people() == before + 1, f"{people()} people with one system more open than when there were {before}")
        d = self.person.tab(f"https://unit.test:{OLD}/")
        d.wait("window.parts === 60 && document.readyState === 'complete'", "a page of 60 parts")
        need(self.switch.hosts == {f"unit.test:{OLD}"}, f"the device was asked for {self.switch.hosts}")
        s = float(os.environ.get("SOCKET_S", "20"))
        n = d.js(f"talk({s})", s + 30)
        need(n > s, f"{n} messages in {s} s")
        need(d.js("upload(20 << 20)", 120) is True, "the upload arrived changed")
        need(d.js("load(20 << 20)", 120) == 20 << 20, "the download is not whole")
        until(lambda: (got := call(t, "GET", "/api/ports/101/open"))["in"] > 20 << 20 and got["out"] > 20 << 20 and got["all"] > 0, "counted whole")
        print(f"     {BROWSER}: {self.switch.most} connections at once, {n} messages", flush=True)
        self.old = d

    def t06_without_tls_there(self):
        with self.room(103):
            call(self.home, "POST", "/api/ports/103/open", {})
            d = self.person.tab(f"https://unit.test:{PLAIN}/")
            d.wait("window.parts === 60", "the page of a device without TLS")
            d.close()

    def t07_a_hostile_device(self):
        """The login's guard once more, the device behind the real proxy."""
        cookie = self.person.cookies(URL)[COOKIE]
        self.link.reload()
        self.link.wait("typeof attack === 'function' && document.readyState === 'complete'", "the device's page again")
        need(cookie in self.hostile.stolen, "the browser sent the device no cookie: this test sees nothing")
        thief = Thief(WEB, COOKIE, cookie)
        won = [w for m, path in (("GET", "/api/ports"), ("GET", "/"), ("POST", "/api/ports/101/open"), ("GET", "/open/101"), ("DELETE", "/api/ports/101/open"))
               if (w := thief.nothing(m, path))]
        if thief.terminal("/ws/port/1"):
            won.append("a terminal")
        got = self.link.js(f"attack({json.dumps(URL)}, {json.dumps({'api': '/api/ports', 'ws': '/ws/port/1'})})", 120)
        won += [k for k, v in got.items() if v is True or v == "found"]
        need(not won and len(got) > 8, f"the device got: {won} ({got})")
        need(call(self.home, "GET", "/api/ports/101/open")["open"], "the device closed another system")

    def t08_a_page_opens_nothing(self):
        """A device's page sends its tab to the link of a system that is closed: nothing opens without a click."""
        t = self.home
        if not C:  # (there it is closed already)
            call(t, "DELETE", "/api/ports/103/open")
        until(lambda: not listens(PLAIN), "103 is closed")
        for how in (f"location.href = '{URL}/open/103'", f"location.href = '{URL}/port/103'",
                    f"localStorage.setItem('con-ng.opening.103', String(Date.now())); location.href = '{URL}/open/103'"):
            self.link.go(self.at)
            self.link.wait("typeof attack === 'function'", "the device's page")
            later(self.link, how)
            b = "document.getElementById('opening-again')"
            self.link.wait(f"location.pathname === '/open/103' && {b} !== null && !{b}.hidden", "the link's page, with its button")
            time.sleep(2)
            need(self.link.js("location.pathname") == "/open/103" and not listens(PLAIN), f"a device's page opened another system: {how}")
            need(not call(t, "GET", "/api/ports/103/open")["open"], "open for the login")
        self.link.wait(f"!{b}.disabled && {b}.textContent === 'Open NET-C'", "the button")
        with self.room(103):
            later(self.link, f"{b}.click()")
            self.link.wait(f"location.port === '{PLAIN}' && window.parts === 60", "the system's page, after the click")
        self.link.go(self.at)

    def t09_another_address(self):
        """The devices' network has no login."""
        with outside():
            c = socket.create_connection((UNIT, OLD), 5)
        c.settimeout(10)
        with contextlib.suppress(ConnectionResetError):
            need(c.recv(100) == b"", "it was answered")
        st = until(lambda: (s := call(self.home, "GET", "/api/ports/101/open"))["refused"] and s, "the refusal in the page")
        need([r["address"] for r in st["refused"]] == [DEV], f"{st}")
        call(self.home, "POST", "/api/ports/101/open/allow", {"address": DEV})
        c = ssl._create_unverified_context()
        with outside():
            s = socket.create_connection((UNIT, OLD), 5)
        s = c.wrap_socket(s)
        s.sendall(b"GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        need(s.recv(100).startswith(b"HTTP/1.1 200"), "let in, and not answered")
        s.close()

    def t10_another_certificate(self):
        """The device gets another certificate: nothing passes until it is accepted, by what was shown."""
        t, port = self.home, self.switch.port
        self.switch.stop()
        self.switch = Switch(certificate("changed", "rsa:1024"), port)
        with contextlib.suppress(Gone):
            self.old.js("fetch('/x').then(() => 1, () => 0)", 60)
        st = until(lambda: (s := call(t, "GET", "/api/ports/101/open"))["failure"] and s, "the failure in the page", 60)
        need("certificate" in st["failure"], f"{st}")
        need(not self.switch.hosts, "a request reached the device with another certificate")
        seen = call(t, "POST", "/api/systems/101/cert/fetch", {})
        call(t, "POST", "/api/systems/101/cert/accept", {"sha384": seen["accepted"]["sha384"], "tls": "1.0", "place": seen["place"]}, 409)
        need(accept(t, 101)["subject"].find("changed") >= 0, "the other certificate")
        call(t, "POST", "/api/ports/101/open", {})
        self.old.go(f"https://unit.test:{OLD}/")
        self.old.wait("window.parts === 60", "the page, once accepted")

    def t11_the_programs_end(self):
        """Killed, they are started again, and a click opens as before."""
        for name in ("con-proxydial", "con-proxyd"):
            pid = self.unit.pid(name)
            os.kill(pid, 9)  # (this test's own: read from the unit it started a moment ago)
            until(lambda: (p := self.unit.pid(name)) and p != pid and os.path.exists(f"/proc/{p}"), f"{name} again", 30)

            def opens():
                st, text = self.home.js("fetch('/api/ports/101/open', { method: 'POST' }).then(async (r) => [r.status, await r.text()])")
                return st == 200 and json.loads(text)["open"]
            until(opens, f"{name}: open again", 30)
            self.old.go(f"https://unit.test:{OLD}/?{name}")
            self.old.wait(f"location.search === '?{name}'", f"the page after {name} was killed")

    def t12_the_service_ends(self):
        """Killed: every port closes with it; nothing is open after its start."""
        self.old.go(f"https://unit.test:{OLD}/")
        self.old.wait("window.parts === 60", "the page")
        self.unit.service.kill()
        self.unit.service.wait()
        until(lambda: not listens(OLD) and not listens(PLAIN), "the ports closed without the service", 10)
        until(lambda: self.switch.open == 0, "the device's connections closed", 10)
        self.unit.start()
        login(self.home, ADMIN, PW)
        need(not call(self.home, "GET", "/api/ports/101/open")["open"], "still open")

    def t13_logout(self):
        t = self.home
        until(lambda: t.js("fetch('/api/ports/101/open', { method: 'POST' }).then((r) => r.status)") == 200 and listens(OLD), "opens", 30)
        self.old.go(f"https://unit.test:{OLD}/")
        self.old.wait("window.parts === 60", "the page")
        later(t, "[...document.querySelectorAll('form[action=\"/logout\"] button')].pop().click()")
        t.wait("location.pathname === '/login'", "the login page")
        until(lambda: not listens(OLD) and self.switch.open == 0, "closed after the logout", 10)

    def t14_removed(self):
        """The last such system is taken away: the programs end."""
        t = self.home
        login(t, ADMIN, PW)
        for n in (101, 102, 103):
            call(t, "DELETE", f"/api/systems/{n}")
        until(lambda: self.unit.pid("con-proxyd") is None and self.unit.pid("con-proxydial") is None, "the programs ended", 20)

    def t15_logs(self):
        """No secret in what the programs say, nor in their command lines."""
        text = open(W + "/service.log").read() + open(W + "/sync.log").read()
        with open(f"{self.unit.state}/audit.log") as f:
            text += f.read()
        need("PRIVATE KEY" not in text and PW not in text, "a secret in a log")
        need("old-switch" in text and ADMIN in text, "nothing about the openings in the activity log")


def main():
    network()
    os.mkdir(f"{W}/{BROWSER}")
    unit = browser = None
    bad = 0
    try:
        unit = Unit()
        browser = (Chrome(PROGRAM, f"{W}/{BROWSER}/profile", lib=os.environ.get("BROWSER_LIB")) if BROWSER == "chrome" else Firefox(PROGRAM, f"{W}/{BROWSER}/profile"))
        c = Checks(unit, browser)
        for name in sorted(n for n in dir(c) if re.match(r"t\d\d_", n)):
            if ONLY and not any(o in name for o in ONLY):
                continue
            try:
                getattr(c, name)()
                print(f"ok   {BROWSER}: {name[4:]}", flush=True)
            except Exception as e:
                bad += 1
                print(f"FAIL {BROWSER}: {name[4:]}: {e}\n" + "".join(traceback.format_tb(e.__traceback__)[-3:]), flush=True)
                if name < "t06":
                    break  # (the others need it)
    finally:
        if browser:
            browser.close()
        if unit:
            unit.stop()
        if bad:
            for f in ("service.log", "sync.log"):
                print(f"--- {f}\n" + open(f"{W}/{f}").read()[-2500:])
    sys.exit(1 if bad else 0)


main()
