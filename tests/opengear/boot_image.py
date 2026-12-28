#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""test_boot_image.sh's half: image.bin's archive unpacked by a real kernel in qemu, in the
unit's own memory layout, and every file compared with the archive.

    boot_image.py IMAGE.BIN ZIMAGE DTB [--before]

The archive lies where the boot stub puts it (8 MiB at 0x01000000, zeros after it), and the
memory of the booted image (at 0x01800000) is reserved, as the unit's kernel does, here by
"crashkernel=". This kernel needs other memory for itself than the unit's: "mem=" is changed until
it says that it has just as much available.
"""
import hashlib
import os
import re
import select
import shlex
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from imagebin_check import parse_newc, xz_decompress  # noqa: E402

# "Memory: NNNK/49152K available" on the IM4248 (2026-12-24): from the flash, and with an image of
# 7336K kept.
UNIT_FLASH, UNIT_RAM, UNIT_HELD = 35716, 28380, 7336
WINDOW, HELD_AT, WINDOW_AT = 8 << 20, 0x01800000, 0x01000000

failures = 0


def result(good, what):
    global failures
    failures += not good
    print(("ok: " if good else "FAIL: ") + what, flush=True)
    return good


class Guest:
    def __init__(self, a, work, words, memory, nic="none"):
        args = shlex.split(os.environ.get("QEMU_ARGS", ""))
        line = "console=ttyAMA0 panic=1 mem=%dK initrd=0x%08x,8M %s %s" % (
            memory[0], WINDOW_AT, "crashkernel=%dK@0x%08x" % (memory[1], HELD_AT) if memory[1] else "", words)
        self.p = subprocess.Popen(
            [os.environ.get("QEMU", "qemu-system-arm")] + args +
            ["-M", "versatilepb", "-cpu", "arm926", "-m", "64", "-display", "none", "-monitor", "none", "-serial", "stdio",
             "-no-reboot", "-nic", nic, "-kernel", a.zimage, "-dtb", a.dtb, "-append", line,
             "-device", "loader,file=%s,addr=0x%08x,force-raw=on" % (work + "/window", WINDOW_AT)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(work + "/qemu.err", "ab"))
        self.text = ""

    def until(self, pattern, limit):
        """Read until PATTERN is there; its match, or None (time over, or qemu ended)."""
        end = time.time() + limit
        while True:
            m = re.search(pattern, self.text)
            if m or time.time() > end:
                return m
            if select.select([self.p.stdout], [], [], 1)[0]:
                b = os.read(self.p.stdout.fileno(), 65536)
                if not b:
                    return re.search(pattern, self.text)
                self.text += b.decode("latin1").replace("\r", "")

    def run(self, command, limit=300):
        """A command in the guest's shell; what it printed."""
        at = len(self.text)
        self.p.stdin.write((command + "; echo EN''D-OF-IT\n").encode())
        self.p.stdin.flush()
        end = time.time() + limit
        while "END-OF-IT\n" not in self.text[at:] and time.time() < end and self.p.poll() is None:
            self.until(r"(?!)", 0.2)
        got = self.text[at:]
        if "END-OF-IT\n" not in got:
            raise RuntimeError("no answer to %r: %s" % (command, got[-400:]))
        return got.split("\n", 1)[1].split("END-OF-IT")[0]

    def end(self):
        self.p.kill()
        self.p.wait()


def memory(a, work, held, target):
    """(mem=, the held image) in KiB, with TARGET KiB available."""
    mem = 48 << 10
    for _ in range(8):
        g = Guest(a, work, "rdinit=/bin/sh", (mem, held))
        m = g.until(r"Memory: (\d+)K/", 60)
        g.end()
        if not m:
            raise SystemExit("FAIL: the kernel does not start: " + g.text[-600:] + open(work + "/qemu.err").read()[-600:])
        if int(m.group(1)) == target:
            return mem, held
        mem += target - int(m.group(1))
    raise SystemExit("FAIL: the memory cannot be made %dK (%s, mem=%dK)" % (target, m.group(0), mem))


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("zimage")
    ap.add_argument("dtb")
    ap.add_argument("--before", action="store_true")
    a = ap.parse_args()
    data = open(a.image, "rb").read()
    size = struct.unpack_from("<I", data, 4)[0]
    payload = data[8:size]
    want, whole, err = parse_newc(xz_decompress(payload))
    want = {n: v for n, v in want.items() if n not in (".", "proc")} # (/proc is mounted over)
    if err or not whole:
        raise SystemExit("FAIL: the image's archive: %s" % err)
    held = (len(data) + 4095) // 4096 * 4
    before = " initramfs_options=" if a.before else ""
    with tempfile.TemporaryDirectory() as work:
        with open(work + "/window", "wb") as f:
            f.write(payload + bytes(WINDOW - len(payload)))
        ram = UNIT_RAM + UNIT_HELD - held
        for name, target, kept, words in (
                ("from the flash", UNIT_FLASH, 0, "con-ng.boot=flash"),
                ("from RAM, the image kept", ram, held, "con-ng.boot=net"),
                ("network recovery, with U-Boot's root=", ram, held, "root=/dev/ram0 con-ng.boot=net")):
            files(a, work, name, target, kept, words + before, want)
        mem = memory(a, work, held, ram)
        cut_off(a, work, mem)
        whole_start(a, work, mem, before)
    print("FAIL (%d)" % failures if failures else "PASS: the image's files unpacked and compared")
    sys.exit(1 if failures else 0)


def files(a, work, name, target, kept, words, want):
    print("-- %s: %dK available" % (name, target))
    g = Guest(a, work, "rdinit=/bin/sh " + words, memory(a, work, kept, target))
    try:
        if not g.until(r"Run /bin/sh as init process[\s\S]*# $", 200):
            bad = re.search(r"Initramfs unpacking failed.*", g.text)
            result(False, "%s: %s" % (name, bad.group(0) if bad else "no shell: " + g.text[-500:]))
            print("\n".join(g.text.split("Freeing unused")[-1].split("\n")[:6]))
            return
        m = re.search(r"Memory: (\d+)K/", g.text)
        result(int(m.group(1)) == target, "%s: the kernel has the unit's %dK" % (name, target))
        bad = re.search(r"Initramfs unpacking failed.*", g.text)
        result(not bad, "%s: the kernel unpacked it%s" % (name, ": " + bad.group(0) if bad else ""))
        g.run("/bin/mount -t proc proc /proc")
        g.run("echo 1 > /proc/sys/kernel/printk")
        g.run("export PATH=/bin:/sbin:/usr/bin:/usr/sbin")
        got = {}
        for l in g.run("find / -xdev -exec stat -c '=%f %u %g %s %n' {} +").split("\n"):
            m = re.match(r"=([0-9a-f]+) (\d+) (\d+) (\d+) /(.+)$", l)
            if m:
                got[m.group(5)] = (int(m.group(1), 16), int(m.group(4)))
        sums = dict((n, s) for s, n in re.findall(r"^([0-9a-f]{64})  /(.+)$", g.run("find / -xdev -type f -exec sha256sum {} +", 900), re.M))
        links = dict(re.findall(r"^=(.+) -> (.*)$", g.run("find / -xdev -type l | while read -r l; do echo \"=${l#/} -> $(readlink \"$l\")\"; done", 900), re.M))
        wrong = []
        for n, (mode, body) in want.items():
            kind = mode & 0o170000
            if n not in got or got[n][0] != mode:
                wrong.append(n + (" (mode)" if n in got else " (missing)"))
            elif kind == 0o100000 and body and sums.get(n) != hashlib.sha256(body).hexdigest():
                wrong.append(n + " (content)")
            elif kind == 0o120000 and links.get(n) != body.decode():
                wrong.append(n + " (link)")
        result(not wrong, "%s: %d of the archive's %d entries are there as they should be%s"
               % (name, len(want) - len(wrong), len(want), "" if not wrong else "; not: " + ", ".join(wrong[:8]) + (" ..." if len(wrong) > 8 else "")))
        free = lambda: int(re.search(r"MemFree:\s+(\d+)", g.run("cat /proc/meminfo")).group(1))
        left = free()
        print("   memory free once it is unpacked, the image kept: %dK" % left)
        if wrong or bad:
            return
        g.run("/bin/mount -t devtmpfs devtmpfs /dev")
        said = g.run("dd if=/dev/zero of=/fill bs=4096 2>&1; echo \"rc $?\"")
        low = free()
        full = re.search(r"Shmem:\s+(\d+)", g.run("cat /proc/meminfo")).group(1)
        again = g.run("rm /fill; /usr/sbin/con-second 2>&1 | head -n 1; ls /etc/init.d | wc -l")
        good = "No space left" in said and "Out of memory" not in g.text and "usage" in again and low >= 3072
        result(good, '%s: "/" filled: no room, nothing killed, %dK of memory left ("/" and /dev/shm hold %sK)' % (name, low, full))
        if not good:
            print(said + again)
    except (RuntimeError, OSError) as e:
        result(False, "%s: %s" % (name, e))
    finally:
        g.end()


def cut_off(a, work, mem):
    """The image's own /init, with too little room: the second image restarts at once."""
    g = Guest(a, work, "con-ng.boot=net con-ng.second=trial initramfs_options=size=9m", mem)
    t = time.time()
    g.until(r"Restarting system|Attempted to kill init", 240)
    m = re.search(r"boot: ALERT this system was not unpacked whole \(the kernel says: write error\)", g.text)
    start = re.search(r"\[ *([\d.]+)\] Run /init", g.text)
    down = re.search(r"\[ *([\d.]+)\] reboot: Restarting system", g.text)
    took = float(down.group(1)) - float(start.group(1)) if start and down else -1
    if not result(bool(m) and 0 <= took < 40, "a second image cut off is noticed, said, and gives way %.0f s after init's start" % took):
        print(g.text[-1500:])
    g.end()


def whole_start(a, work, mem, before):
    """The image's own start scripts, all of them: none lacks a file."""
    g = Guest(a, work, "con-ng.boot=net" + before, mem)
    g.until(r"(?m)^console: .*|Starting inetd", 400)
    g.until(r"(?!)", 60)
    # (the qemu machine has none of the unit's own serial ports)
    lacks = re.findall(r"(?m)^(?!.*ttyAM\d).*(?:not found|Text file busy|No such file|not unpacked whole|Out of memory|can't open).*$", g.text)
    sshd = "Starting sshd: OK" in g.text
    if not result(sshd and not lacks, "the start scripts run to their end, sshd starts"):
        print("\n".join(lacks[:20]))
        print(g.text[-2500:])
    if os.environ.get("BOOT_LOG"):
        open(os.environ["BOOT_LOG"], "w").write(g.text)
    g.end()


if __name__ == "__main__":
    main()
