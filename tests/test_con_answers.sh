#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-answers (br-external/package/con-ng-pam/src/power/con-answers.c), which boot-confirm asks whether the unit
# can be logged in to, against servers that answer, answer something else, say nothing, or are not there.
# On the build VM only: it listens (on 127.0.0.1). Run from the repository root.
set -u
[ -d /srv/slc16 ] || { echo "SKIP: con-answers: on the build VM only"; exit 0; }
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'rm -rf "${T:?}"' EXIT
${CC:-cc} -std=gnu11 -Wall -Wextra -Werror -DLIMIT=1 -o "$T/con-answers" br-external/package/con-ng-pam/src/power/con-answers.c || exit 1
timeout 120 python3 -I - "$T" << 'PY'
import os, socket, subprocess, sys, threading, time
t = sys.argv[1]
bad = 0
def serve(s, say, ask):
    def one(c):
        if ask:
            got = c.recv(100)
            asked.append(got)
        if say is None:
            time.sleep(5)
        else:
            try:
                for part in say:
                    c.sendall(part); time.sleep(0.05)
            except OSError: pass # (it has heard enough)
        c.close()
    def run():
        while True:
            try: c, _ = s.accept()
            except OSError: return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
asked = []
n = 0
def case(ssh, con, want, rc):
    """ssh, con: what each says (a list of parts), None: takes the connection and is silent,
    "none": nobody there, "full": a queue of connections that nobody takes"""
    global bad, n
    n += 1
    a = socket.socket(); a.bind(("127.0.0.1", 0)); port = a.getsockname()[1]
    if ssh == "none": a.close()
    else: a.listen(5); serve(a, ssh, False)
    path = f"{t}/s{n}"
    b = socket.socket(socket.AF_UNIX); held = []
    if con != "none":
        b.bind(path)
        if con == "full":
            b.listen(0)
            for _ in range(5):
                c = socket.socket(socket.AF_UNIX); c.setblocking(False); held.append(c)
                try: c.connect(path)
                except BlockingIOError: break
        else: b.listen(5); serve(b, con, True)
    t0 = time.time()
    p = subprocess.run([t + "/con-answers", str(port), path], capture_output=True, text=True)
    if p.stdout.strip() != want or p.returncode != rc or time.time() - t0 > 4:
        bad += 1; print(f"FAIL: ssh {ssh}, console {con}: {p.stdout!r}, exit {p.returncode}, {time.time() - t0:.1f} s; wanted {want}")
    a.close(); b.close()
good, refusal, me = [b"SSH-2.0-OpenSSH_10.6\r\n"], [b"ERR bad request\n"], os.getpid()
full = b"Not allowed at this time\r\n" # sshd's, when all its places before the login are taken: it works
case(good, refusal, f"ssh=yes console=yes people=0 pid={me}", 0)
case([b"SSH-", b"2.0-x\r\n"], [b"O", b"K 1", b"2\n"], f"ssh=yes console=yes people=12 pid={me}", 0)
case([full], [b"OK 0\n"], f"ssh=yes console=yes people=0 pid={me}", 0)
case([full[:11], full[11:]], [b"OK 3\n"], f"ssh=yes console=yes people=3 pid={me}", 0)
case([b"Not allowed\r\n"], refusal, f"ssh=no console=yes people=0 pid={me}", 1)
case([b"Not allowed "], refusal, f"ssh=no console=yes people=0 pid={me}", 1)
for odd in (b"OK x\n", b"OK -1\n", b"OK 1", b"OK 1234567\n", b"OK \n", b"OK 1x\n"):
    case(good, [odd], f"ssh=yes console=yes people=0 pid={me}", 0)
case(good, "none", "ssh=yes console=no people=0 pid=0", 1)
case(good, None, "ssh=yes console=no people=0 pid=0", 1)
case(good, "full", "ssh=yes console=no people=0 pid=0", 1)
case(good, [b"?"], "ssh=yes console=no people=0 pid=0", 1)
case("none", refusal, f"ssh=no console=yes people=0 pid={me}", 1)
case([b"HTTP/1.1 400 Bad Request\r\n"], refusal, f"ssh=no console=yes people=0 pid={me}", 1)
case(None, refusal, f"ssh=no console=yes people=0 pid={me}", 1)
case([], None, "ssh=no console=no people=0 pid=0", 1)
if set(asked) != {b"PEOPLE\n"}:
    bad += 1; print("FAIL: asked:", set(asked))
for args in ([], ["22"], ["0", "x"], ["70000", "x"], ["22x", "x"]):
    if subprocess.run([t + "/con-answers", *args], capture_output=True).returncode != 2:
        bad += 1; print("FAIL: taken:", args)
print(f"{bad} failure(s)" if bad else "PASS: con-answers")
sys.exit(bad != 0)
PY
