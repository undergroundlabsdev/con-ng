#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of usr/lib/con-ng/syslogd-watch (a syslogd that hangs is ended and another started), with a
# clock, a log-ask, a kill and a /proc of its own, and of log-ask (con-ng-pam's src/log/) on a real socket.
# From the repository root. The images' own programs: tests/test_log_hangs.sh.
set -u
SLC=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng OG=$PWD/br-external/board/opengear-im42xx/rootfs-overlay/usr/lib/con-ng
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
cmp -s "$OG/syslogd-watch" "$SLC/syslogd-watch" || fail "the two boards' syslogd-watch differ"
for d in "$OG" "$SLC"; do
    sed -n '/^round() {/,/^}/p' "$d/console-sync" | grep -q '^    log_watch$' || fail "$d/console-sync does not call it"
done
mkdir -p "$T/bin" "$T/proc"
printf '#!/bin/sh\necho "$*" >> "%s/log"\n' "$T" > "$T/bin/logger"
# log-ask: 1 while process 101 "hangs", else the answer in the file, "0 2 ..." being those of the next calls
printf '#!/bin/sh\necho x >> "%s/asked"\n[ ! -e "%s/hangs" ] || exit 1\nread -r a rest < "%s/answers"; [ -z "$rest" ] || echo "$rest" > "%s/answers"\nexit "$a"\n' "$T" "$T/proc/101" "$T" "$T" > "$T/bin/log-ask"
printf '#!/bin/sh\necho "kill $*" >> "%s/calls"\n[ -e "%s/D" ] || rm -rf "%s/proc/$2"\n' "$T" "$T" "$T" > "$T/bin/kill"
chmod +x "$T"/bin/*
PATH=$T/bin:$PATH CON_NG_LOG_ASK=$T/bin/log-ask CON_NG_PROC=$T/proc CON_NG_KILL=$T/bin/kill SYSLOGD_PID=$T/syslogd.pid
export PATH CON_NG_PROC CON_NG_KILL
T_NOW=1000 pid=100
now() { echo $T_NOW; }
start_one() { pid=$((pid + 1)); mkdir "$T/proc/$pid"; echo syslogd > "$T/proc/$pid/comm"; echo $pid > "$SYSLOGD_PID"; }
syslogd_again() { # as the callers do it: one that hangs does not end at TERM
    echo "again $T_NOW" >> "$T/calls"
    syslogd_pid "$SYSLOGD_PID"
    syslogd_end "$SYSLOGD_PID"
    [ ! -e "$SYSLOGD_PID" ] || fail "the pid file is still there: start-stop-daemon would start nothing"
    start_one
}
. "$SLC/syslogd-watch"
to() { while [ $T_NOW -lt "$1" ]; do T_NOW=$((T_NOW + 2)); log_watch; done; } # rounds until then
calls() { cat "$T/calls" 2> /dev/null; }
logged() { cat "$T/log" 2> /dev/null; }
new() { rm -f "$T/calls" "$T/log" "$T/asked"; }

start_one; echo 0 > "$T/answers"; new
to 1100
[ -z "$(calls)$(logged)" ] || fail "one that takes lines: $(calls) $(logged)"
[ "$(wc -l < "$T/asked")" = 10 ] || fail "asked $(wc -l < "$T/asked") times in 100 s"

# It hangs: another one 30 to 40 s after the last line it took, and one ALERT.
: > "$T/proc/101/hangs"; echo '2 2 0' > "$T/answers"; new; to 1120
[ -z "$(calls)" ] || fail "ended after 20 s"
to 1150
[ "$(calls | grep -c again)" = 1 ] && calls | grep -q "^kill -KILL 101$" || fail "one that hangs: $(calls)"
[ "$(logged | grep -c .)" = 1 ] && logged | grep -q '^-t console -p user.warning ALERT syslogd hung: for at most [34][0-9] s nothing was logged, then another one was started$' || fail "the alert: $(logged)"
new; to 1300
[ -z "$(calls)$(logged)" ] || fail "the new one takes lines: $(calls) $(logged)"

# It hangs too, and cannot be killed: the next not before 5 minutes, then an hour each.
: > "$T/D"; echo 1 > "$T/answers"; new; to 9000
[ "$(calls | grep -c again)" = 3 ] || fail "ones that cannot be killed, in 2 h: $(calls)"
[ -z "$(logged)" ] || fail "said to a log that takes nothing: $(logged)"
echo 0 > "$T/answers"; to 9020
[ "$(logged | grep -c ALERT)" = 1 ] || fail "not said once it takes lines: $(logged)"
logged | grep -q 'for at most 77[0-9][0-9] s nothing' || fail "for how long: $(logged)"

# Slow: takes some now and then. Let be; that lines may be missing is said, not as an alert.
rm "$T/D"; T_NOW=20000; to 20050; new; echo '1 1 0 1 1 0 1 0 1 1 0 0' > "$T/answers"; to 20200
[ -z "$(calls)" ] || fail "a slow one was ended: $(calls)"
[ "$(logged | grep -c 'took nothing for a while')" = 4 ] && ! logged | grep -q ALERT || fail "slow: $(logged)"

# Long rounds (a card's mount, a store's trimming): the time without a question is not one without
# lines, and one or two questions in a row that found no room are not enough.
echo 0 > "$T/answers"; to 20210; new; echo '1 0' > "$T/answers"
T_NOW=$((T_NOW + 40)); for i in 1 2 3 4 5; do log_watch; done
[ -z "$(calls)" ] || fail "ended at the first question without room, after long rounds: $(calls)"
to 20270; new; echo '1 1 0' > "$T/answers"
for i in 1 2 3 4 5 6 7 8 9 10; do T_NOW=$((T_NOW + 8)); log_watch; done
[ -z "$(calls)" ] || fail "ended after two questions, in long rounds: $(calls)"
to 20380

# Stopped (no pid file), or ended (others_alive starts it again): not this one's.
echo 2 > "$T/answers"; new; rm "$SYSLOGD_PID"; to 20400
[ -z "$(calls)" ] && [ ! -e "$T/asked" ] || fail "stopped: $(calls)"
echo 99 > "$SYSLOGD_PID"; to 20600
[ -z "$(calls)" ] || fail "ended: $(calls)"

# log-ask itself.
if command -v "${CC:-cc}" > /dev/null && command -v python3 > /dev/null; then
    "${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -o "$T/ask" br-external/package/con-ng-pam/src/log/log-ask.c || fail "log-ask does not build"
    python3 -I - "$T/ask" "$T/s" << 'PY' || fail "log-ask"
import os, socket, subprocess, sys, threading, time
ask, path = sys.argv[1:]
def rc():
    t = time.monotonic(); r = subprocess.run([ask, path]).returncode
    return r, time.monotonic() - t
bad = 0
def want(what, r, w, lo, hi):
    global bad
    if r[0] != w or not lo <= r[1] < hi:
        print("log-ask,", what, r); bad = 1
want("no socket", rc(), 2, 0, 1)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(path)
want("free", rc(), 0, 0, 1)
if s.recv(10) != b"": print("log-ask said something"); bad = 1
# New senders until one can send nothing: a sender's own room may end before the socket's does.
keep, sent = [], 1
while sent:
    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); c.connect(path); c.setblocking(False)
    keep.append(c); sent = 0
    try:
        while True: c.send(b"x"); sent += 1
    except BlockingIOError: pass
want("full", rc(), 1, 1.8, 4)
# Flooded by writers that wait, read slowly: its turn comes.
stop = False
def flood():
    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); c.connect(path); c.settimeout(5)
    try:
        while not stop: c.send(b"x")
    except OSError: pass
def read():
    while not stop: s.recv(10); time.sleep(0.02)
ts = [threading.Thread(target=f) for f in [flood] * 8 + [read]]
[t.start() for t in ts]
time.sleep(0.5)
for i in range(5): want("flooded", rc(), 0, 0, 2)
stop = True; s.setblocking(False)
for t in ts:
    while t.is_alive():
        try: s.recv(10)
        except BlockingIOError: time.sleep(0.01)
s.close()
want("nobody there any more", rc(), 2, 0, 1)
sys.exit(bad)
PY
fi
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
