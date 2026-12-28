#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# While syslogd takes nothing, the programs that write to its socket go on: con-uplink (either
# make's) says something and still ends at SIGTERM, con-recovery refuses a wrong command line.
# /dev/log is a full socket of the test's own, in a mount namespace of its own.
#
#   test_blocked_log.sh CON_UPLINK [CON_RECOVERY]
set -eu
if [ -z "${BLOCKED_LOG_INSIDE:-}" ]; then
    [ $# -ge 1 ] || { echo "usage: $0 CON_UPLINK [CON_RECOVERY]" >&2; exit 2; }
    unshare -rm true 2> /dev/null || { echo "SKIP: no user and mount namespaces here"; exit 0; }
    BLOCKED_LOG_INSIDE=1 exec unshare -rm sh "$0" "$@"
fi
uplink=$1 recovery=${2:-}
work=$(mktemp -d)
pids=""
trap 'for p in $pids; do kill -9 "$p" 2> /dev/null || :; done; rm -rf "$work"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

# syslogd's socket, full: python keeps it open and never reads.
python3 -I - "$work" << 'EOF' &
import os, socket, sys, time
d = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(d + "/log")
os.chmod(d + "/log", 0o666)
cs, sent = [], 1
while sent: # each sender has a limit of its own: until a new one can send nothing
    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    c.connect(d + "/log")
    c.setblocking(False)
    cs.append(c)
    sent = 0
    try:
        while True:
            c.send(b"x")
            sent += 1
    except BlockingIOError:
        pass
open(d + "/full", "w").close()
time.sleep(600)
EOF
pids="$pids $!"
i=0
while [ ! -e "$work/full" ]; do i=$((i + 1)); [ $i -lt 100 ] || fail "no socket"; sleep 0.1; done
log=$(readlink -f /dev/log || echo /dev/log)
if [ -L /dev/log ] || [ -d "${log%/*}" ] && [ "${log%/*}" != /dev ]; then
    mount -t tmpfs tmpfs "${log%/*}"
    : > "$log"
fi
[ -e "$log" ] || fail "no /dev/log here"
mount --bind "$work/log" "$log"

# ended PID SECONDS: whether it ends within that time.
ended() {
    n=$(($2 * 10))
    while kill -0 "$1" 2> /dev/null && [ "$(cut -d ' ' -f 3 "/proc/$1/stat" 2> /dev/null)" != Z ]; do
        n=$((n - 1))
        [ $n -gt 0 ] || return 1
        sleep 0.1
    done
}

mkdir -m 700 "$work/state"
echo '{' > "$work/state/mothership.json" # it has something to say of this
"$uplink" -state "$work/state" -status "$work/status.json" -mothership-socket "$work/m.sock" -uplink-socket "$work/u.sock" \
    > "$work/out" 2>&1 < /dev/null &
pid=$!
pids="$pids $pid"
sleep 2
kill -0 "$pid" 2> /dev/null || fail "con-uplink ended by itself: $(cat "$work/out")"
kill "$pid"
ended "$pid" 10 || fail "con-uplink waits for the log: no end within 10 s of SIGTERM"
echo "ok: con-uplink"

[ -n "$recovery" ] || exit 0
"$recovery" tftp > "$work/out" 2>&1 < /dev/null &
pid=$!
pids="$pids $pid"
ended "$pid" 10 || fail "con-recovery waits for the log"
grep -q "say tftp" "$work/out" || fail "con-recovery said: $(cat "$work/out")"
echo "ok: con-recovery"
