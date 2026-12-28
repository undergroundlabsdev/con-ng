#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# What con-reset and con-power call while syslogd hangs and /dev/log is full: S70console stop, con-flash's
# lines, and con-power itself, by an image's own BusyBox and its libc (patches/musl: a program waits a
# second at most for the log). The scripts are the source tree's; everything they would start, stop or
# write to is a stand-in.
#
#   test_log_full.sh TARGET     an image's target directory
#
# As root (chroot), in namespaces of its own; needs binfmt's qemu and python3.
set -eu
[ $# = 1 ] || { echo "usage: $0 TARGET" >&2; exit 2; }
if [ -z "${LOG_FULL_INSIDE:-}" ]; then
    [ "$(id -u)" = 0 ] || { echo "SKIP: not root"; exit 0; }
    LOG_FULL_INSIDE=1 exec unshare -mnpf --kill-child --mount-proc sh "$0" "$@"
fi
target=$1
root=$(cd "$(dirname "$0")/.." && pwd)
if [ -e "$target/etc/init.d/S60lighttpd" ]; then make=opengear-im42xx; else make=con-ng; fi
O=$root/br-external/board/$make/rootfs-overlay
work=$(mktemp -d)
mount -t tmpfs -o mode=0755 tmpfs "$work"
trap 'cd /; umount -l "$work"; rmdir "$work"' EXIT
R=$work/r
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir "$R"
(cd "$target" && tar -c --exclude=./lib/firmware --exclude=./lib/modules --exclude=./dev --exclude=./usr/share .) | tar -x --no-same-owner -C "$R"
chroot "$R" /bin/true 2> /dev/null || { echo "SKIP: the image's programs do not run here (no qemu in binfmt)"; exit 0; }
mkdir -p "$R/dev" "$R/proc" "$R/run/con-ng" "$R/t" "$R/tmp" "$R/usr/sbin" "$R/state"
mount --bind /proc "$R/proc"
: > "$R/dev/null"; mount --bind /dev/null "$R/dev/null"
: > "$R/dev/console" # (a plain file)
rm -f "$R/etc/passwd" "$R/etc/group"
printf 'root:x:0:0:root:/:/bin/sh\n' > "$R/etc/passwd"
printf 'root:x:0:\n' > "$R/etc/group"
cp "$O/etc/init.d/S70console" "$root/br-external/package/con-ng-pam/src/power/con-power" "$R/t/"
mkdir -p "$R/usr/lib"; cp -r "$O/usr/lib/con-ng" "$R/usr/lib/"
printf '#!/bin/sh\necho "a stand-in says no" >&2\nexit 1\n' > "$R/t/no"
printf '#!/bin/sh\necho "%s $*" >> /t/calls\n' reboot > "$R/t/reboot"
chmod +x "$R/t/"*
cat > "$work/deaf" << 'PY'
import signal, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(sys.argv[1])
cs, sent = [], 1
while sent: # each sender has a limit of its own: until a new one can send nothing
    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); c.connect(sys.argv[1]); c.setblocking(False); cs.append(c); sent = 0
    try:
        while True: c.send(b"<14>x"); sent += 1
    except BlockingIOError: pass
open(sys.argv[2], "w").close()
signal.pause()
PY
python3 -I "$work/deaf" "$R/dev/log" "$work/full" &
n=0; until [ -e "$work/full" ]; do n=$((n + 1)); [ $n -lt 100 ] || { echo "FAIL: no full log"; exit 1; }; sleep 0.1; done

# The image's logger, counted: "again" programs that waited for the log.
mv "$R/usr/bin/logger" "$R/t/logger.image"; rm -f "$R/usr/bin/logger"
printf '#!/bin/sh\necho "$*" >> /t/logged\nexec /bin/busybox logger "$@"\n' > "$R/usr/bin/logger"; chmod +x "$R/usr/bin/logger"
clock() { cut -d ' ' -f 1 /proc/uptime; }
# timed NAME LINES COMMAND: LINES lines for the log, and not much more than a second for each
timed() {
    : > "$R/t/logged"
    from=$(clock)
    rc=0; timeout -k 1 60 chroot "$R" /bin/sh -c "$3" > "$work/out" 2>&1 < /dev/null || rc=$?
    took=$(echo "$from $(clock)" | awk '{ printf "%.1f", $2 - $1 }')
    n=$(wc -l < "$R/t/logged")
    echo "   $1: $n lines for the log, $took s"
    [ $rc = 0 ] && [ "$n" -ge "$2" ] || fail "$1: rc $rc, $n lines: $(tail -n 3 "$work/out")"
    echo "$took $n $4" | awk '{ exit !($1 >= $2 * 0.9 && $1 <= $2 * 1.5 + $3) }' || fail "$1: not about a second for each line"
}
echo "$make, /dev/log full:"
timed "one logger" 1 'logger -t test x' 1
timed "S70console stop" 1 'CON_NG_STATE_DIR=/state CON_NG_UPLINK_DIR=/state/up CON_NG_CONSOLE_SYNC=/bin/true CON_NG_RECOVERY_STORE=/none CON_NG_UPLINK_FILES=/t/no CON_NG_KILLALL=/bin/true /t/S70console stop' 6
[ $make = con-ng ] || {
    cp "$O/usr/sbin/con-flash" "$R/t/con-flash"
    timed "con-flash's lines" 3 'cd /t; export CON_NG_RUN=/run/con-ng CON_NG_CONSOLED=/bin/true CON_NG_FLASH_LOG=/t/flash.log; set -- --lib; . /t/con-flash; writing=yes; say one; err two; record three' 3
}
mkdir -p "$R/proc1/1" "$R/run/p"; echo "1000.0 1" > "$R/proc1/uptime"
timed "con-power restart" 1 'CON_NG_RUN=/run/p CON_NG_CONSOLED=/bin/true CON_NG_STATE_DIR=/state CON_NG_HOLD=/none CON_NG_REBOOT=/t/reboot CON_NG_KILL=/bin/true CON_NG_FORCE_RESTART=/none CON_NG_BOOT_COUNT=/none CON_NG_LOCK=/run/p/u.lock CON_NG_PROC=/proc1 CON_NG_SBIN=/none CON_NG_POWER_KEEP=0 /t/con-power restart -y' 5
grep -q '^reboot' "$R/t/calls" || fail "con-power restart: no restart"
[ $failures = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
