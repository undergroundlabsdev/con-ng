#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The systems reached through a TCP port of the unit, with an image.bin made with PROXY=1, on an ARM kernel in
qemu and with the memory the IM4248 has: tests/webproxy_unit's parts, unit.sh watching. It shows above all that
the sandbox (seccomp) lets con-proxydial's children do their work on a real ARM kernel.

    emu_proxy.py IMAGE.BIN ZIMAGE DTB [PART...]

After test_boot_image.sh, which makes the kernel; QEMU, QEMU_ARGS, BOOT_LOG as there. OLD: an openssl of this
machine that can do SSL 3, RC4 and 3DES (see check.py)."""
import base64
import gzip
import os
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types

import boot_image as b

UNIT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "webproxy_unit")
FIRST, NEW = "default", "made-up-Passw0rd-1"


def main():
    a = types.SimpleNamespace(image=sys.argv[1], zimage=sys.argv[2], dtb=sys.argv[3])
    data = open(a.image, "rb").read()
    payload = data[8:struct.unpack_from("<I", data, 4)[0]]
    web, ports = 30000 + os.getpid() % 9000, 40000 + os.getpid() % 9000
    nic = "user,hostfwd=tcp:127.0.0.1:%d-:443" % web + "".join(",hostfwd=tcp:127.0.0.1:%d-:%d" % (p, p) for p in range(ports, ports + 8))
    check = [sys.executable, "-B", UNIT + "/check.py", "--make", "im4248", "--device", "10.0.2.2", "--listen", "127.0.0.1", "--forwarded",
             "--ports", str(ports), "--user", "root"] + (["--old", os.environ["OLD"]] if os.environ.get("OLD") else []) + ["127.0.0.1:%d" % web]
    with tempfile.TemporaryDirectory() as work:
        with open(work + "/window", "wb") as f:
            f.write(payload + bytes(b.WINDOW - len(payload)))
        g = b.Guest(a, work, "rdinit=/bin/sh con-ng.boot=flash", b.memory(a, work, 0, b.UNIT_FLASH), nic)
        try:
            if not g.until(r"Run /bin/sh as init process[\s\S]*# $", 200):
                raise SystemExit("FAIL: no shell: " + g.text[-800:])
            g.run("export PATH=/bin:/sbin:/usr/bin:/usr/sbin")
            text = base64.b64encode(gzip.compress(open(UNIT + "/unit.sh", "rb").read())).decode()
            for i in range(0, len(text), 160):
                g.run("echo %s >> /unit.b64" % text[i:i + 160])
            # (the watch goes on beside the image's own start)
            g.run("base64 -d /unit.b64 | gunzip > /unit.sh; rm /unit.b64; [ -e /dev/null ] || mknod -m 666 /dev/null c 1 3")
            g.p.stdin.write(b"(sleep 40; sh /unit.sh watch %d; exec sh /unit.sh hang) 2>&1 & exec /init\n" % int(os.environ.get("WATCH", "600")))
            g.p.stdin.flush()
            up = g.until(r"Starting sshd: OK[\s\S]*console: |Starting inetd", 400)
            b.result(bool(up), "the image starts")
            threading.Thread(target=g.until, args=(r"(?!)", 10 ** 6), daemon=True).start()
            rc = 1
            for _ in range(12):  # (the web server comes last)
                p = subprocess.run(["curl", "-sk", "-m", "20", "-o", "/dev/null", "https://127.0.0.1:%d/login" % web])
                if p.returncode == 0:
                    rc = subprocess.run(check + ["--first-password"] + sys.argv[4:], env={**os.environ, "UNIT_PASSWORD": FIRST, "UNIT_NEW_PASSWORD": NEW}).returncode
                    break
            b.result(rc == 0, "check.py")
            end = time.time() + int(os.environ.get("WATCH", "600"))
            while "the logs' last lines" not in g.text and time.time() < end:
                time.sleep(1)
            hang = subprocess.run(check + ["hang"], env={**os.environ, "UNIT_PASSWORD": NEW}).returncode
            time.sleep(5)
            b.result(hang == 0 and "ok: it was ended after" in g.text, "a child that hangs is ended after a minute")
            said = g.text[g.text.rfind("available memory:"):]
            print("\n".join(l for l in said.split("\n") if "/dev/ttyAM" not in l))
            b.result(re.search(r" [1-9]\d* times in their sandbox", said) and "(Seccomp: 2)" in said, "the children were in their sandbox")
            b.result("a child asked for what it may not have" not in g.text and "Out of memory" not in g.text, "no word of the sandbox or of no memory")
        finally:
            if os.environ.get("BOOT_LOG"):
                open(os.environ["BOOT_LOG"], "w").write(g.text)
            g.end()
    print("FAIL (%d)" % b.failures if b.failures else "PASS")
    sys.exit(1 if b.failures else 0)


if __name__ == "__main__":
    main()
