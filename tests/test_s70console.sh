#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the console service's start script
# (br-external/board/con-ng/rootfs-overlay/etc/init.d/S70console): on the copy of the system
# in RAM it does nothing at all, and a state filesystem that is not there stops it before
# anything is started; with the state there, the service and inetd start whether or not
# there are users yet. What they do is shown on the unit by tools/check-console.sh.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/etc/init.d/S70console
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$script" || fail "the script does not parse"
mkdir -p "$T/bin"
# Every command the script could run records itself and does nothing.
for c in install mount mountpoint inetd logger killall consoled statefs sync logcard chown; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"
    chmod +x "$T/bin/$c"
done
# The accounts command reports something while succeeding (root's hash replaced, say).
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\ncase "$*" in *" accounts") echo "root note" ;; esac\nexit 0\n' "$T" > "$T/bin/consoled"
printf '#!/bin/sh\necho "statefs" >> "%s/calls"\necho "state: FAILED cannot reach the state region"\nexit 1\n' "$T" > "$T/bin/statefs-fail"
chmod +x "$T/bin/statefs-fail"
run() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" \
    CON_NG_STATEFS="$1" sh "$script" start > /dev/null 2>&1; }

echo ram:requested > "$T/mode"; run "$T/bin/statefs"
[ -s "$T/calls" ] && fail "in RAM: ran $(cat "$T/calls")"

echo card > "$T/mode"; run "$T/bin/statefs-fail"
grep -v '^statefs$\|^logger ' "$T/calls" | grep -q . && fail "without the state: went on: $(cat "$T/calls")"

CON_NG_CONSOLED=$T/none; echo card > "$T/mode"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/none" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" sh "$script" start > /dev/null 2>&1
[ -s "$T/calls" ] && fail "without the program: ran $(cat "$T/calls")"

# With the state and no users file at all, the service still starts (it makes the default
# administrator itself), and so does inetd.
mkdir -p "$T/state" "$T/run"
# Files an older system wrote, under its account's numbers (con-ng's first build numbered the
# service's account differently), and a link that must not be followed.
for f in users.json ports.json audit.log tls-key.pem tls-cert.pem; do echo x > "$T/state/$f"; done
ln -s /etc/passwd "$T/state/elsewhere"
echo "image list" > "$T/image-inetd.conf"
echo card > "$T/mode"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
    CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" sh "$script" start > /dev/null 2>&1
i=0
while [ $i -lt 30 ] && ! grep -q -- '^consoled -state .* -listen :443' "$T/calls"; do sleep 0.1; i=$((i + 1)); done
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
grep -q -- '^consoled -state .* -listen :443' "$T/calls" || fail "no users: the service was not started: $(cat "$T/calls")"
grep -q '^inetd ' "$T/calls" || fail "no users: inetd was not started"
grep -q '^sync' "$T/calls" || fail "root's half (console-sync) was not started"
grep -q '^sync boot' "$T/calls" || fail "the confirmed network settings were not applied at start (console-sync boot)"
grep -q '^logcard mount' "$T/calls" || fail "the log card was not mounted at start"
grep -q '^logger -t console root note' "$T/calls" || fail "what the accounts command reported at start was not logged"
own=$(grep "^chown -h consoled:console " "$T/calls")
for f in users.json ports.json audit.log tls-key.pem tls-cert.pem; do
    echo "$own" | grep -q " $T/state/$f\( \|$\)" ||
        fail "the state's $f was not given to the service's account (an older start's, or another numbering's): $own"
done
echo "$own" | grep -q "elsewhere" && fail "a link in the state was given to the service's account: $own"
grep -q -- "^consoled -state .* -logs $T/card/con-ng-logs" "$T/calls" || fail "the service was not given the log card: $(grep '^consoled -state' "$T/calls" | head -n 1)"
grep -q "^consoled -state $T/state -ports /dev/ttyM%d listeners $T/run/inetd.conf $T/run/ssh-ports" "$T/calls" ||
    fail "the SSH listeners were not made from the port settings before inetd"
# With no listener list made, the image's list is copied to where inetd always reads, so
# that later changes made by console-sync reach it with a reload.
grep -q "^inetd -R 60 $T/run/inetd.conf" "$T/calls" || fail "inetd does not read the listener list console-sync keeps: $(grep inetd "$T/calls")"
[ "$(cat "$T/run/inetd.conf" 2>/dev/null)" = "image list" ] || fail "with no listener list made, the image's was not copied: '$(cat "$T/run/inetd.conf" 2>/dev/null)'"
# With a listener list made, inetd runs on it.
echo made > "$T/run/inetd.conf"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
    CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" sh "$script" start > /dev/null 2>&1
sleep 0.3
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
grep -q "^inetd -R 60 $T/run/inetd.conf" "$T/calls" || fail "inetd did not run on the listener list made: $(grep inetd "$T/calls")"
[ -s "$T/run/console-sync.pid" ] || fail "console-sync's pid was not kept (stop could not end it)"

# A users file that cannot be used: the accounts command fails but still writes accounts
# (no users, root's password); they are laid over /etc/accounts all the same, never left
# as the image's own, where root has no password.
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\ncase "$*" in *" accounts") mkdir -p "%s/run/accounts"; echo "root:x::" > "%s/run/accounts/shadow"; echo "users.json: broken"; exit 1 ;; esac\nexit 0\n' "$T" "$T" "$T" > "$T/bin/consoled"
printf '#!/bin/sh\necho "mountpoint $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/mountpoint" # nothing mounted yet
: > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
    CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" sh "$script" start > /dev/null 2>&1
i=0
while [ $i -lt 30 ] && ! grep -q -- '^consoled -state .* -listen :443' "$T/calls"; do sleep 0.1; i=$((i + 1)); done
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
grep -q "^mount --bind $T/run/accounts /etc/accounts" "$T/calls" || fail "accounts written with an error: not laid over /etc/accounts"
grep -q '^logger -t console .*users.json: broken' "$T/calls" || fail "accounts written with an error: not logged"

# The front panel: started first (before the state, which it does not need), as root, once.
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\n[ "$1" = panel ] || [ "$3" = panel ] && exec sleep 30\nexit 0\n' "$T" > "$T/bin/consoled"
: > "$T/panel-dev"; rm -f "$T/run/panel.pid"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs-fail" \
    CON_NG_RUN="$T/run" CON_NG_PANEL_DEV="$T/panel-dev" sh "$script" start > /dev/null 2>&1
sleep 0.5
grep -q "^consoled -panel-dev $T/panel-dev panel$" "$T/calls" || fail "the panel was not started (even without the state): $(cat "$T/calls")"
p1=$(cat "$T/run/panel.pid" 2> /dev/null)
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs-fail" \
    CON_NG_RUN="$T/run" CON_NG_PANEL_DEV="$T/panel-dev" sh "$script" start > /dev/null 2>&1
sleep 0.5
[ "$(grep -c '^consoled .* panel$' "$T/calls")" = 1 ] || fail "a second start started a second panel"
# Stopping the service leaves the panel (a users reset from the panel stops the service),
# and stops the service's own processes, found by their command line.
cp "$T/bin/consoled" "$T/bin/con-consoled"
printf '#!/bin/sh\nsleep 30\n' > "$T/bin/con-consoled" # no exec: its command line stays
"$T/bin/con-consoled" -state "$T/state" -ports /dev/ttyM%d -listen :443 > /dev/null 2>&1 &
svc=$!
# A command of the same program (con-cert install, con-net) is not the service: it stays.
"$T/bin/con-consoled" -state "$T/state" cert install > /dev/null 2>&1 &
cmd=$!
sleep 0.3
PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" sh "$script" stop > /dev/null 2>&1
sleep 0.3
kill -0 "$svc" 2> /dev/null && { fail "stop left the service running"; kill "$svc"; }
kill -0 "$cmd" 2> /dev/null || fail "stop killed a command of the program (cert install), not only the service"
kill "$cmd" 2> /dev/null
# A service that takes a while to end (it closes the day's log files): stop waits for it.
printf '#!/bin/sh\ntrap "sleep 2; exit 0" TERM\nwhile :; do sleep 0.2; done\n' > "$T/bin/con-consoled"
"$T/bin/con-consoled" -state "$T/state" -ports /dev/ttyM%d -listen :443 > /dev/null 2>&1 &
svc=$!
sleep 0.3
PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" sh "$script" stop > /dev/null 2>&1
kill -0 "$svc" 2> /dev/null && { fail "stop returned before the service had ended"; kill -9 "$svc"; }
[ -n "$p1" ] && kill -0 "$p1" 2> /dev/null || fail "stop stopped the panel"
[ -n "$p1" ] && kill "$p1" 2> /dev/null
# A pid file left by a panel that died, its number now another process's: a panel starts.
sleep 30 &
other=$!
echo "$other" > "$T/run/panel.pid"; : > "$T/calls"
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\n[ "$3" = panel ] && exec sleep 30\nexit 0\n' "$T" > "$T/bin/consoled"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs-fail" \
    CON_NG_RUN="$T/run" CON_NG_PANEL_DEV="$T/panel-dev" sh "$script" start > /dev/null 2>&1
sleep 0.5
grep -q "^consoled -panel-dev $T/panel-dev panel$" "$T/calls" || fail "a stale pid file (another process) kept the panel from starting"
kill "$other" "$(cat "$T/run/panel.pid")" 2> /dev/null
pkill -f "$T/bin" 2> /dev/null

# con-uplink (the link to mothership): started with the service only when the unit is
# enrolled (mothership.json in the state), as the service's account, its output not piped
# to the log (it writes to syslog itself); `uplink` makes it match the state of the
# enrolment, starting it after a join and stopping it after a leave.
printf '#!/bin/sh\necho "uplink $*" >> "%s/calls"\nsleep 30\n' "$T" > "$T/bin/con-uplink"
chmod +x "$T/bin/con-uplink"
printf '#!/bin/sh\necho "setsid $*" >> "%s/calls"\nexec "$@"\n' "$T" > "$T/bin/setsid"
chmod +x "$T/bin/setsid"
rm -f "$T/state/mothership.json"
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/consoled"
uplink_env() {
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
        CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" \
        CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" CON_NG_UPLINK="$T/bin/con-uplink" sh "$script" "$@" > /dev/null 2>&1
}
uplink_running() { pgrep -f "con-uplink -state $T/state -status $T/run/console/uplink.json -user consoled" > /dev/null; }
echo card > "$T/mode"; : > "$T/calls"
uplink_env start
sleep 0.5
grep -q '^uplink' "$T/calls" && fail "not enrolled: con-uplink was started: $(grep '^uplink' "$T/calls")"
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
echo '{}' > "$T/state/mothership.json"; : > "$T/calls"
uplink_env start
sleep 0.5
grep -q "^uplink -state $T/state -status $T/run/console/uplink.json -user consoled\$" "$T/calls" || fail "enrolled: con-uplink was not started with -user consoled: $(grep '^uplink' "$T/calls")"
uplink_running || fail "enrolled: con-uplink is not running"
grep -q "install -d -o consoled -g console -m 0750 $T/run/console" "$T/calls" || fail "the directory of the status file is not made for the service's account"

[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
# Started again (a restart of the service): no second one.
: > "$T/calls"
uplink_env uplink
sleep 0.3
[ "$(grep -c '^uplink' "$T/calls")" = 0 ] || fail "uplink with it running started a second con-uplink"
# After a leave (the file is gone): stopped, and not started again by its loop.
rm -f "$T/state/mothership.json"
uplink_env uplink
sleep 0.5
uplink_running && { fail "after leave: uplink left con-uplink running"; pkill -f "con-uplink -state $T/state"; }
# join/leave succeeded: the action says why it did nothing (no card system, no state) but exits 0.
echo ram:requested > "$T/mode"
out=$(PATH="$T/bin:$PATH" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" sh "$script" uplink 2>&1); rc=$?
[ $rc = 0 ] || fail "uplink in RAM exited $rc"
[ -n "$out" ] || fail "uplink in RAM said nothing"
echo card > "$T/mode"
out=$(PATH="$T/bin:$PATH" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATE_DIR="$T/nostate" CON_NG_RUN="$T/run" sh "$script" uplink 2>&1); rc=$?
[ $rc = 0 ] || fail "uplink without the state exited $rc"
[ -n "$out" ] || fail "uplink without the state said nothing"
# After a join: started.
echo '{}' > "$T/state/mothership.json"; : > "$T/calls"
uplink_env uplink
sleep 0.5
grep -q "^uplink -state $T/state -status $T/run/console/uplink.json -user consoled\$" "$T/calls" || fail "after join: uplink did not start con-uplink: $(cat "$T/calls")"
# The status file is in the directory S70console makes for the service's account (the one
# con-uplink runs as writes it there), not in root's /run/con-ng.
# It is not tied to the starting shell's session: started by setsid.
grep -q '^setsid ' "$T/calls" || fail "the loop was not detached with setsid: $(cat "$T/calls")"
# A stop of the service stops it as well.
uplink_env stop
sleep 0.5
uplink_running && { fail "stop left con-uplink running"; pkill -f "con-uplink -state $T/state"; }
rm -f "$T/state/mothership.json"
# After a stop, uplink does not start con-uplink (a run that was waiting for the lock while
# the service stopped must not start it after the stop); the next start does.
echo '{}' > "$T/state/mothership.json"
uplink_env uplink; sleep 0.5
uplink_running && fail "after a stop: uplink started con-uplink"
uplink_env start; sleep 0.5
uplink_running || fail "a start after a stop: con-uplink not started"
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
uplink_env stop; sleep 0.5
uplink_running && { fail "stop left con-uplink running"; pkill -f "con-uplink -state $T/state"; }
rm -f "$T/run/console.stopped" # as a start does, for the runs below

# con-mothership (after a join or a leave) and console-sync (when the enrolment comes or
# goes) may ask at the same moment: one loop and one con-uplink, not two.
: > "$T/calls"
uplink_env uplink & a=$!
uplink_env uplink & b=$!
uplink_env uplink & c=$!
wait $a $b $c; sleep 0.5
n=$(pgrep -fc "con-uplink -state $T/state -status $T/run/console/uplink.json -user consoled")
[ "$n" = 1 ] || fail "three uplinks at once: $n con-uplinks running, want 1"
# The loop it started does not hold the lock: the next run does not wait for it.
t0=$(date +%s); uplink_env uplink; t1=$(date +%s)
[ $((t1 - t0)) -le 3 ] || fail "uplink waited $((t1 - t0)) s with only the loop running"
uplink_env stop; sleep 0.5
uplink_running && { fail "stop left con-uplink running"; pkill -f "con-uplink -state $T/state"; }
rm -f "$T/run/console.stopped"

# The lock (flock on run/uplink.lock): a run waits while another holds it, and goes on at
# once when its holder is gone, however it ended (killed: nothing is left behind).
hold() { # hold SECONDS: hold the lock in the background, as another run would
    (sh -c 'exec 9> "$1"; flock 9; exec sleep "$2"' x "$T/run/uplink.lock" "$1" & echo $! > "$T/held.pid")
    held=$(cat "$T/held.pid")
    i=0; while flock -n "$T/run/uplink.lock" true && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
hold 30
uplink_env uplink & a=$!
sleep 1.5
uplink_running && fail "uplink ran while another held the lock"
kill -KILL "$held" # killed: its lock goes with it
i=0; while kill -0 "$a" 2> /dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
kill -0 "$a" 2> /dev/null && fail "uplink still waiting after the holder was killed"
sleep 0.5
uplink_running || fail "after the holder was killed: con-uplink not started"
# A stop takes the lock too: an uplink that waited for it while the service stopped does
# not start con-uplink after the stop, whichever of the two gets the lock first.
uplink_env stop; sleep 0.5; rm -f "$T/run/console.stopped"
hold 2
uplink_env uplink & a=$!
uplink_env stop & b=$!
sleep 0.5
uplink_env uplink & c=$!
wait $a $b $c; sleep 0.5
uplink_running && { fail "an uplink waiting for the lock started con-uplink after a stop"; pkill -f "con-uplink -state $T/state"; }
rm -f "$T/state/mothership.json" "$T/run/console.stopped"
# A file named uplink.pid in the run directory (nothing writes one) does not make a stop
# kill the process it names.
sleep 30 &
other=$!
echo "$other" > "$T/run/uplink.pid"
uplink_env uplink
sleep 0.3
kill -0 "$other" 2> /dev/null || fail "uplink killed the process named in a stray uplink.pid"
kill "$other" 2> /dev/null
rm -f "$T/run/uplink.pid"
pkill -f "$T/bin" 2> /dev/null

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
