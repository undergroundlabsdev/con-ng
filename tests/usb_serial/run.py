#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""run.py LOG MONITOR-SOCKET SERIAL-SOCKET LIMIT QEMU ARGS...

Run the guest: its "@ COMMAND" lines go to qemu's monitor, what the adapter sends comes back to
it (the chardev c1 on SERIAL-SOCKET), its results go to standard output, all of it to LOG.
"""
import os, re, select, socket, subprocess, sys, time

log, mon, ser, limit, cmd = open(sys.argv[1], "wb"), sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5:]
p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


# What the kernel says when something is wrong, over the whole run (its own buffer is too small).
BAD = re.compile(r"BUG|WARNING:|Oops|blocked for more|bad port count|port count = |sleeping function|"
                 r"nobody cared|Object \S+ on|Redzone|Poison overwritten|refcount_t")


def connect(path):
    for _ in range(100):
        try:
            s = socket.socket(socket.AF_UNIX)
            s.connect(path)
            s.setblocking(False)
            return s
        except OSError:
            time.sleep(0.1)
    sys.exit("no " + path)


words = ""


end, rc, buf, bad, heard = time.time() + limit, 1, b"", 0, time.time()
try:
    m, s = connect(mon), connect(ser)
    while time.time() < end:
        ready, _, _ = select.select([p.stdout, m, s], [], [], 1)
        # (a driver that loops in an interrupt says nothing any more)
        if time.time() - heard > 300:
            print("FAIL: nothing from the guest for 300 s; its last words: " + words)
            m.sendall(b"info registers\n")
            time.sleep(2)
            for line in m.recv(65536).decode("latin-1").split("\n"):
                if "R15=" in line or "PSR=" in line or line.startswith("pc="):
                    print("fact: qemu says " + line.strip())
            break
        if m in ready:
            log.write(b"monitor: " + m.recv(4096) + b"\n")
        if s in ready:
            d = s.recv(4096)
            s.setblocking(True)
            s.sendall(d)
            s.setblocking(False)
        if p.stdout in ready:
            d = os.read(p.stdout.fileno(), 4096)
            if not d:
                print("FAIL: the guest ended")
                break
            log.write(d)
            log.flush()
            heard = time.time()
            buf += d
            *lines, buf = buf.split(b"\n")
            for line in lines:
                line = line.rstrip(b"\r").decode("latin-1")
                words = line or words
                if line.startswith("@ "):
                    m.sendall(line[2:].encode() + b"\n")
                elif line.startswith(("ok:", "fact ", "FAIL:", "==", "guest:")):
                    print(line, flush=True)
                if BAD.search(line):
                    bad += 1
                    print("FAIL: the kernel: " + line)
                if line == "guest: all passed":
                    rc = 1 if bad else 0
                if line.startswith("@end") or "Kernel panic" in line:
                    if "panic" in line:
                        print("FAIL: " + line)
                        rc = 1
                    raise SystemExit(rc)
    else:
        print("FAIL: not done in %d s" % limit)
finally:
    p.kill()
    p.wait()
sys.exit(rc)
