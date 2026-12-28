# SPDX-License-Identifier: GPL-2.0-only
"""A stand-in for root's update helper (con-consoled update-helper) in tests/test_mothership_e2e.sh:
update_helper.py ROOT RUN CTL. It answers as the helper does (console/internal/sysupdate) for the
bank that ROOT's boot loader record says is not running, writes the images to CTL/bankN-KIND instead of
a card, and instead of restarting anything it makes CTL/restart with the bank's number."""
import hashlib
import json
import os
import socket
import sys
import time

root, run, ctl = sys.argv[1:4]
request, path, written = os.path.join(run, "console/update.request"), os.path.join(run, "update.sock"), os.path.join(run, "update")


def bank_running():
    with open(os.path.join(root, "proc/cmdline")) as f:
        return 1 if "x15.bank=1" in f.read().split() else 2


def put(name, text):
    with open(name + ".new", "w") as f:
        f.write(text)
    os.rename(name + ".new", name)


def noted(kind):
    try:
        with open(os.path.join(written, kind + ".json")) as f:
            return json.load(f)
    except OSError:
        return {}


def do(conn):
    r = conn.makefile("rb")
    req, bank = json.loads(r.readline()), 3 - bank_running()

    def say(**kw):
        conn.sendall(json.dumps({"bank": bank, "text": "", "error": "", **kw}).encode() + b"\n")

    if not req.get("job"):
        return say(error="the test asks for a mothership's updates alone")
    if req["op"] == "write":
        h, left = hashlib.sha256(), req["size"]
        with open(os.path.join(ctl, "bank%d-%s" % (bank, req["kind"])), "wb") as f:
            while left:
                b = r.read(min(left, 65536))
                if not b:
                    return say(error="the image ended early")
                h.update(b)
                f.write(b)
                left -= len(b)
        if h.hexdigest() != req["sha256"]:
            return say(error="the image has another SHA-256")
        os.makedirs(written, exist_ok=True)
        put(os.path.join(written, req["kind"] + ".json"),
            json.dumps({"bank": bank, "sha256": req["sha256"], "with": req["with"], "size": req["size"], "at": int(time.time())}))
        return say(text="written and verified")
    if noted("kernel").get("sha256") != req["sha256"] or noted("rootfs").get("sha256") != req["with"]:
        return say(error="the bank does not hold these images")
    say(ready=True)
    if r.readline() != b"go\n":
        return None
    put(os.path.join(root, "sys/bus/i2c/devices/0-0057/bank"), "%d\n" % bank)
    say(text="the unit restarts now.")
    return put(os.path.join(ctl, "restart"), "%d\n" % bank)


put(os.path.join(ctl, "ready"), "yes\n")
while True:
    if not os.path.exists(request):
        time.sleep(0.1)
        continue
    os.remove(request)
    if os.path.exists(path):
        os.remove(path)
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(path)
        s.listen(1)
        s.settimeout(30)
        try:
            c, _ = s.accept()
            with c:
                c.settimeout(120)
                do(c)
                c.shutdown(socket.SHUT_WR)
                while c.recv(65536):
                    pass
        except OSError as e:
            print("update_helper:", e, flush=True)
