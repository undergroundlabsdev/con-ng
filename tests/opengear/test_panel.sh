#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear's Erase button and LEDs, the image's half (the program: console-c's
# test_erase, test_paneld, test_panelhw), on the workstation with stand-ins: S75panel's
# start, second start, restart of a program that ended, and stop; con-panel; con-reset from
# the button (CON_NG_RESET_FROM=panel: the log, the new activity record's first line); the
# kernel's LED names, which panelhw.h and patch 0016 must agree on, and the button's chip.
# Run from the repository root.
set -u
B=$PWD/br-external/board/opengear-im42xx
O=$B/rootfs-overlay
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
S75=$O/etc/init.d/S75panel
s75() { PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" \
    CON_NG_PANEL_AGAIN=0.2 sh "$S75" "$@"; }
trap 's75 stop > /dev/null 2>&1; find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "$T/bin" "$T/state"
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\ncat >> "%s/log"\n' "$T" "$T" > "$T/bin/logger"
chmod +x "$T/bin/logger"
for f in etc/init.d/S75panel usr/sbin/con-panel usr/sbin/con-reset; do
    [ -x "$O/$f" ] || fail "$f is not executable"
    sh -n "$O/$f" || fail "$f does not parse (sh)"
    if command -v dash > /dev/null 2>&1; then dash -n "$O/$f" || fail "$f does not parse (dash)"; fi
done

# ---- S75panel ----
# The program: says its arguments and stays (its command line is what stop looks for: exec -a
# is not in every sh, so python3 plays it under the program's own name).
cat > "$T/bin/consoled" << EOF
#!$(command -v python3) -I
import signal, sys, time
print("started " + " ".join(sys.argv[1:]), file=sys.stderr, flush=True)
signal.signal(signal.SIGTERM, lambda *a: (print("ended", file=sys.stderr, flush=True), sys.exit(0)))
time.sleep(60)
EOF
chmod +x "$T/bin/consoled"
starts() { grep -c "^started -state $T/state panel$" "$T/log" 2> /dev/null; }
until_starts() { i=0; while [ "$(starts)" != "$1" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done; [ "$(starts)" = "$1" ]; }
: > "$T/log"
s75 start; until_starts 1 || fail "S75panel start: $(cat "$T/log")"
grep -qx "logger -t panel" "$T/calls" || fail "S75panel: not logged with the tag panel: $(cat "$T/calls")"
[ -s "$T/run/panel.pid" ] || fail "S75panel: no pid file"
s75 start; sleep 0.5
[ "$(starts)" = 1 ] || fail "S75panel started twice: $(starts) programs"
prog=$(pgrep -f "$T/bin/[c]onsoled -state")
kill "$prog"
until_starts 2 || fail "S75panel: a program that ended was not started again"
# stop: through a /proc of the test's own, as the unit's (a binary's command line)
prog=$(pgrep -f "$T/bin/[c]onsoled -state"); loop=$(cat "$T/run/panel.pid")
mkdir -p "$T/proc/$prog" "$T/proc/$loop" "$T/proc/99999"
printf '%s\0' "$T/bin/consoled" -state "$T/state" panel > "$T/proc/$prog/cmdline"
tr '\0' '\n' < "/proc/$loop/cmdline" | tr '\n' '\0' > "$T/proc/$loop/cmdline"
printf '%s\0' "$T/bin/consoled" -state "$T/state" -attach-socket x > "$T/proc/99999/cmdline"
CON_NG_PROC="$T/proc" s75 stop; sleep 0.7
pgrep -f "$T/bin/[c]onsoled -state" > /dev/null && fail "S75panel stop: the program still runs"
kill -0 "$loop" 2> /dev/null && fail "S75panel stop: the loop still runs"
[ "$(starts)" = 2 ] || fail "S75panel stop: started again"
[ -e "$T/run/panel.pid" ] && fail "S75panel stop: the pid file is left"
# a pid file naming somebody else's process: neither believed nor killed
sleep 30 & other=$!
echo $other > "$T/run/panel.pid"
s75 stop
kill -0 $other 2> /dev/null || fail "S75panel stop killed a process that is not its own"
echo $other > "$T/run/panel.pid"
s75 start; until_starts 3 || fail "S75panel: another process's number in the pid file kept it from starting"
kill $other "$(cat "$T/run/panel.pid")" $(pgrep -f "$T/bin/[c]onsoled -state") 2> /dev/null
rm -f "$T/run/panel.pid"
s75 nonsense > /dev/null && fail "S75panel nonsense: accepted"
# after the service (whose state it reads), before the watchdog
[ "$(ls "$O/etc/init.d" | grep -n . | grep 'S70console\|S75panel\|S99watchdog' | cut -d: -f2 | tr '\n' ' ')" = "S70console S75panel S99watchdog " ] ||
    fail "S75panel's place in the start"

# ---- con-panel ----
printf '#!/bin/sh\necho "$*"\n' > "$T/bin/args"; chmod +x "$T/bin/args"
got=$(CON_NG_CONSOLED="$T/bin/args" CON_NG_STATE_DIR="$T/state" sh "$O/usr/sbin/con-panel" factory-reset off)
[ "$got" = "-state $T/state panel-settings factory-reset off" ] || fail "con-panel: $got"
CON_NG_CONSOLED="$T/bin/args" CON_NG_STATE_DIR="$T/none" sh "$O/usr/sbin/con-panel" > /dev/null 2>&1 && fail "con-panel with no state: went on"

# ---- con-reset from the button ----
for x in S70console reboot; do printf '#!/bin/sh\nexit 0\n' > "$T/bin/$x"; done
printf '#!/bin/sh\nwhile [ $# -gt 1 ]; do shift; done\necho new > "$1"\n' > "$T/bin/keygen"
chmod +x "$T/bin"/*
reset() {
    rm -rf "$T/r"; mkdir -p "$T/r/state" "$T/r/logs"; echo old > "$T/r/state/audit.log"; echo off > "$T/r/state/front-panel.json"
    : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_NET_GOOD="$T/r/good" CON_NG_RUN="$T/r/run" CON_NG_STATE_DIR="$T/r/state" \
        CON_NG_LOGS_DIR="$T/r/logs" CON_NG_SSH_KEYDIR="$T/r/ssh" CON_NG_ROOT_HASH="$T/r/root.hash" CON_NG_SEED_DIR="$T/r/seed" \
        CON_NG_S70="$T/bin/S70console" CON_NG_KEYGEN="$T/bin/keygen" CON_NG_REBOOT="$T/bin/reboot" \
        CON_NG_CONSOLE="$T/console" CON_NG_LETGO_WAIT="${wait:-3}" CON_NG_RESET_FROM="$1" CON_NG_AS_CONSOLED=1 \
        CON_NG_SETTINGS_DIR="$T/r" CON_NG_CON_USB="$T/none" CON_NG_SECOND="$T/none" CON_NG_CMDLINE=/dev/null sh "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1 < /dev/null || fail "con-reset from '$1': exit $?"
}
reset panel
grep -qx "logger -t console factory reset (con-reset, from the Erase button)" "$T/calls" || fail "con-reset from the button, the log: $(cat "$T/calls")"
grep -Eqx '[0-9-]{10} [0-9:]{8} - panel factory reset from the Erase button \(con-reset -y\): the record starts again' "$T/r/state/audit.log" ||
    fail "con-reset from the button, the new record: $(cat "$T/r/state/audit.log")"
[ "$(wc -l < "$T/r/state/audit.log")" = 1 ] || fail "con-reset from the button: more than its line in the record"
cmp -s "$T/r/state/audit.log" "$T/r/state/audit.log.keep" || fail "con-reset from the button: the record's second file has another line: $(cat "$T/r/state/audit.log.keep" 2>&1)"
[ "$(stat -c %a "$T/r/state/audit.log.keep" 2>&1)" = 600 ] || fail "the second file's mode"
[ "$(stat -c %a "$T/r/state/audit.log")" = 600 ] || fail "the new record's mode: $(stat -c %a "$T/r/state/audit.log")"
[ "$(LC_ALL=C ls -A "$T/r/state" | tr '\n' ' ')" = "audit.log audit.log.keep " ] || fail "con-reset from the button left: $(ls -A "$T/r/state")"
for from in '' 'x; rm' Panel; do
    reset "$from"
    grep -qx "logger -t console factory reset (con-reset)" "$T/calls" || fail "con-reset from '$from', the log: $(cat "$T/calls")"
    [ -z "$(ls -A "$T/r/state")" ] || fail "con-reset from '$from' left: $(ls -A "$T/r/state")"
done

# The button pressed when the restart comes (U-Boot would start its network recovery): waited
# for, and why said; for a bounded time.
printf '#!/bin/sh\n[ -e "%s/r/run/erase-pressed" ] && echo held >> "%s/calls"\necho reboot >> "%s/calls"\n' "$T" "$T" "$T" > "$T/bin/reboot"
pressed() { while [ ! -d "$T/r/state" ] || [ ! -s "$T/calls" ]; do sleep 0.05; done; }
: > "$T/console"; rm -rf "$T/r"; : > "$T/calls"
( pressed; mkdir -p "$T/r/run"; : > "$T/r/run/erase-pressed"; sleep 2.5; rm "$T/r/run/erase-pressed" ) & helper=$!
printf '#!/bin/sh\nsleep 0.5\nwhile [ $# -gt 1 ]; do shift; done\necho new > "$1"\n' > "$T/bin/keygen"
wait=20 reset panel
wait $helper
grep -qx held "$T/calls" && fail "con-reset restarted with the button pressed"
grep -qx reboot "$T/calls" || fail "con-reset did not restart once the button was let go"
grep -qF "panel: Let go of the Erase button: the restart waits for it (at most 20 s)." "$T/console" || fail "the wait is not said on the console: $(cat "$T/console")"
grep -q "logger -t console .*Let go of the Erase button" "$T/calls" || fail "the wait is not in the log: $(cat "$T/calls")"
: > "$T/console"; rm -rf "$T/r"; : > "$T/calls"
( pressed; mkdir -p "$T/r/run"; : > "$T/r/run/erase-pressed" ) & helper=$!
reset panel
wait $helper
grep -qx reboot "$T/calls" || fail "con-reset never restarted with a stuck button"
grep -qF "still reads pressed: restarting all the same" "$T/console" || fail "a stuck button at the restart is not said: $(cat "$T/console")"
: > "$T/console"
reset panel
[ -s "$T/console" ] && fail "con-reset said something of a button that is let go: $(cat "$T/console")"

# ---- a log that takes nothing ----
# The pipe behind stderr full with nobody reading, and /dev/log (here $T/log.sock) full with a syslogd
# that is stopped: con-reset goes to its end all the same, in a bounded time.
cat > "$T/deaf.py" << 'EOF'
import os, signal, socket, sys
d = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(d + "/log.sock")
def lines(): # from many programs: until a new one's first line finds no room
    while True:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); c.connect(d + "/log.sock"); c.setblocking(False)
        c.send(b"x")
        try:
            while True: c.send(b"x")
        except BlockingIOError: pass
os.mkfifo(d + "/pipe"); p = os.open(d + "/pipe", os.O_RDWR | os.O_NONBLOCK)
for fill in (lines, lambda: os.write(p, b"x" * 4096), lambda: os.write(p, b"x")):
    try:
        while True: fill()
    except BlockingIOError: pass
open(d + "/deaf", "w").close()
signal.pause()
EOF
python3 -I "$T/deaf.py" "$T" & deaf=$!
i=0; while [ ! -e "$T/deaf" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
deaf_reset() { # OUTPUT CONSOLE
    rm -rf "$T/r"; mkdir -p "$T/r/state" "$T/r/logs"; echo x > "$T/r/state/users.json"; : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_NET_GOOD="$T/r/good" CON_NG_RUN="$T/r/run" CON_NG_STATE_DIR="$T/r/state" \
        CON_NG_LOGS_DIR="$T/r/logs" CON_NG_SSH_KEYDIR="$T/r/ssh" CON_NG_ROOT_HASH="$T/r/root.hash" CON_NG_SEED_DIR="$T/r/seed" \
        CON_NG_S70="$T/bin/S70console" CON_NG_KEYGEN=false CON_NG_REBOOT="$T/bin/reboot" CON_NG_KEYCMD="$T/bin/badkey" \
        CON_NG_CONSOLE="$2" CON_NG_HOLD="$T/bin/hold" CON_NG_RESET_FROM=panel CON_NG_AS_CONSOLED=1 \
        CON_NG_SETTINGS_DIR="$T/r" CON_NG_CON_USB="$T/none" CON_NG_SECOND="$T/none" CON_NG_CMDLINE=/dev/null \
        timeout 40 sh "$O/usr/sbin/con-reset" -y > "$1" 2>&1 < /dev/null
    rc=$?
    [ $rc = 0 ] && grep -qx reboot "$T/calls" && [ ! -e "$T/r/state/users.json" ] || fail "con-reset, $3: exit $rc, $(cat "$T/calls"), left: $(ls -A "$T/r/state")"
}
printf '#!/bin/sh\necho "ALERT no key"; exit 1\n' > "$T/bin/badkey"; printf '#!/bin/sh\necho "$*" >> "%s/hold"\n' "$T" > "$T/bin/hold"; chmod +x "$T/bin/badkey" "$T/bin/hold" # (so that it has more to say)
: > "$T/log"
deaf_reset "$T/pipe" "$T/console" "the pipe to the log full"
grep -q "THE MASTER KEY WAS NOT RENEWED" "$T/log" && grep -q "^Done: the unit restarts now" "$T/log" || fail "what con-reset said did not reach the log at its end: $(cat "$T/log")"
grep -qx "logger -t panel" "$T/calls" || fail "con-reset's words: not with the tag panel: $(cat "$T/calls")"
[ "$(head -n 1 "$T/hold")" = "console" ] || fail "con-reset: a console that is held is not let go: $(cat "$T/hold")"
[ -z "$(ls "$T/r/run" | grep -e held -e told)" ] || fail "con-reset left in the run directory: $(ls "$T/r/run")"
deaf_reset /dev/null "$T/pipe" "the console held"
mv "$T/bin/logger" "$T/logger.plain"
cat > "$T/bin/logger" << EOF
#!$(command -v python3) -I
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.connect("$T/log.sock"); s.send(b"line")
EOF
chmod +x "$T/bin/logger"
timeout 1 "$T/bin/logger" x; [ $? = 124 ] || fail "the test's own premise: the log takes a line"
timeout 1 sh -c 'echo x > "$1"' x "$T/pipe"; [ $? = 124 ] || fail "the test's own premise: the pipe takes a line"
deaf_reset "$T/pipe" "$T/pipe" "syslogd stopped, the pipe and the console full"
mv "$T/logger.plain" "$T/bin/logger"
kill $deaf

# ---- the kernel's names and the program's ----
patch=$B/linux-patches/0016-arm-ks8695-im42xx-system-leds.patch
for led in con-ng:green:power con-ng:green:heartbeat; do
    grep -qF "\"$led\"" "$patch" || fail "$led is not in $patch"
    grep -qF "$led" console-c/src/panelhw.c console-c/src/panelhw.h || fail "$led is not in panelhw"
done
for o in LEDS_GPIO LEDS_TRIGGER_TIMER LEDS_TRIGGER_PANIC; do
    grep -qx "CONFIG_$o=y" "$B/linux.fragment" || fail "linux.fragment: CONFIG_$o"
done
if [ $failures -gt 0 ]; then echo "test_panel (opengear): $failures failure(s)"; exit 1; fi
echo "test_panel (opengear): all passed"
