#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The log's way on an image: BusyBox's syslogd at /dev/log, con-consoled's words through a pipe to
# BusyBox's logger, con-uplink's straight to syslogd. While syslogd is stopped (SIGSTOP) and all
# on the way to it is full, the console service starts and takes sessions, and con-uplink goes
# on; when syslogd goes on, what con-uplink said comes, in order, and what logger could not pass on
# is counted. The image's C library must have our patch (patches/musl). In namespaces of its own.
#
#   test_log_path.sh con-consoled|con-consoled-c CON_CONSOLED CON_UPLINK
#
# BUSYBOX: the BusyBox to use, best an image's: "qemu-mipsel -L TARGET TARGET/bin/busybox".
set -eu
[ $# = 3 ] || { echo "usage: $0 con-consoled|con-consoled-c CON_CONSOLED CON_UPLINK" >&2; exit 2; }
if [ -z "${LOG_PATH_INSIDE:-}" ]; then
    unshare -rmn true 2> /dev/null || { echo "SKIP: no user, mount and network namespaces here"; exit 0; }
    LOG_PATH_INSIDE=1 exec unshare -rmn sh "$0" "$@"
fi
ip link set lo up
BB=${BUSYBOX:-busybox}
work=$(mktemp -d)
pids="" slow=""
trap '[ -z "$slow" ] || kill -CONT "$slow" 2> /dev/null; for p in $pids; do kill -9 "$p" 2> /dev/null || :; done; rm -rf "$work"' EXIT
fail() { echo "FAIL: $*"; tail -n 5 "$work/messages" 2> /dev/null; exit 1; }
# until SECONDS COMMAND...: whether it succeeds within that time.
until_() {
    n=$(($1 * 10)); shift
    until "$@" 2> /dev/null; do
        n=$((n - 1))
        [ $n -gt 0 ] || return 1
        sleep 0.1
    done
}
ended() { ! kill -0 "$1" || [ "$(cut -d ' ' -f 3 "/proc/$1/stat")" = Z ]; }

log=$(readlink -f /dev/log || echo /dev/log)
[ "${log%/*}" != /dev ] || { echo "SKIP: /dev/log is no link here"; exit 0; }
mount -t tmpfs tmpfs "${log%/*}"
$BB syslogd -n -O "$work/messages" -s 0 &
slow=$!
pids="$slow"
until_ 20 test -S "$log" || fail "no syslogd"
# (it asks for an answer: the socket is there before it reads)
$BB logger -t test "it goes" || fail "no logger"
until_ 20 grep -q "it goes" "$work/messages" || fail "syslogd writes nothing"

mkfifo "$work/pipe"
$BB logger -t consoled < "$work/pipe" &
pids="$pids $!"
exec 3> "$work/pipe"
kill -STOP "$slow"
# More lines than the pipe to the logger holds: it takes them all (its C library waits a second for
# syslogd, once). Then more for syslogd's queue until a new sender's first is refused.
python3 -I - "$log" << 'PY' || fail "the logger does not read on while syslogd is stopped: a service that ended would not be started again"
import os, signal, socket, sys
signal.alarm(20)
n = 3000
for i in range(n):
    os.write(3, b"filler %d %s\n" % (i, b"x" * 100))
signal.alarm(0)
cs, sent = [], 1
while sent:
    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    c.connect(sys.argv[1])
    c.setblocking(False)
    cs.append(c)
    sent = 0
    try:
        while True:
            c.send(b"<14>Jan  1 00:00:00 test: filler")
            sent += 1
    except BlockingIOError:
        pass
print("full after", n, "lines")
PY

mkdir -m 700 "$work/state" "$work/up"
case $1 in
con-consoled) set -- "$1" "$2" "$3" -sim -listen 127.0.0.1:0 ;;
*) set -- "$1" "$2" "$3" -ports "$work/tty%d" -first 1 ;;
esac
consoled=$2 uplink=$3
shift 3
"$consoled" -state "$work/state" -attach-socket "$work/attach.sock" -mothership-socket "$work/mothership.sock" "$@" \
    2>&3 > /dev/null < /dev/null 3>&- &
service=$!
pids="$pids $service"
taken() { python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])' "$work/attach.sock"; }
until_ 30 taken || fail "the console service takes no session while syslogd is stopped"

echo '{' > "$work/up/mothership.json" # it has something to say of this
"$uplink" -state "$work/up" -status "$work/status.json" -mothership-socket "$work/mothership.sock" -uplink-socket "$work/u.sock" \
    > /dev/null 2>&1 < /dev/null &
link=$!
pids="$pids $link"
sleep 1
echo '{"address":"192.0.2.1:1","name":"unit-1"}' > "$work/up/mothership.json" # and, at its next look, of this
sleep 12
! grep -q "enrolment cannot be read" "$work/messages" || fail "syslogd was not stopped"

goes=$(date +%T)
kill -CONT "$slow"
said() { grep "$1" "$work/messages" | grep -v filler; }
second() { [ "$(said ' uplink.*the enrolment cannot be read' | wc -l)" = 2 ]; }
until_ 20 second || fail "con-uplink's two lines did not come: $(said uplink)"
[ "$(said ' uplink.*cannot be read' | grep -n 'no address' | cut -d: -f1)" = 1 ] || fail "the order: $(said uplink)"
[ "$(said ' uplink.*cannot be read' | tail -n 1 | cut -c 8-15)" \< "$goes" ] || fail "con-uplink stood still until $goes: $(said uplink)"
# What the logger could not pass on is counted.
echo "and after" >&3
exec 3>&-
until_ 20 said ' consoled.*and after' > /dev/null || fail "nothing comes through the logger any more"
missing=$(said ' consoled.* missing here' | sed -n '1s/.*: \([0-9]*\) lines are missing here.*/\1/p')
took=$(grep -c ' filler [0-9]* x' "$work/messages")
[ "${missing:-0}" -ge $((3000 - took)) ] || fail "$took lines of 3000 came, and ${missing:-none} are said to be missing"
kill "$service" "$link"
until_ 20 ended "$service" || fail "the console service does not end"
until_ 20 ended "$link" || fail "con-uplink does not end"
# every line that the logger had taken is there, in order
[ "$(sed -n 's/.* filler \([0-9]*\) x.*/\1/p' "$work/messages" | awk '$1 != NR - 1 { bad = 1 } END { print bad + 0 }')" = 0 ] ||
    fail "the lines before are not whole, or not in order"
echo "ok: the log's way of an image, stopped and gone on ($(said consoled | wc -l) lines of the service, $(said ' uplink' | wc -l) of con-uplink)"
