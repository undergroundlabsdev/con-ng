#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# No script of ours signals a process by a number that has become another program's: a pid file left behind, or
# a process that has ended while it was waited for. Process numbers are used again, on a busy
# machine within seconds. The functions themselves run here, taken out of the scripts; the numbers are
# really used again: in a pid namespace of the test's own the next one can be chosen.
if [ "${STRAY_KILLS_IN:-}" != yes ]; then
    unshare -Urpf --mount-proc true 2> /dev/null || { echo "SKIP: stray kills: no pid namespace here"; exit 0; }
    STRAY_KILLS_IN=yes exec unshare -Urpf --mount-proc timeout 300 "${TEST_SH:-sh}" "$0"
fi
cd "$(dirname "$0")/.." || exit 1
SLC=br-external/board/con-ng/rootfs-overlay OG=br-external/board/opengear-im42xx/rootfs-overlay
T=$(mktemp -d); [ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
RUN=$T/run PROC=/proc KILL=kill STATE=$T/state; mkdir -p "$RUN"
export RUN PROC KILL STATE
logger() { :; }; say() { :; }; tell() { :; }; let_go() { :; }; now() { date +%s; }
# take FILE FUNCTION...: the functions as the script has them ("name() {" to "}", or one line).
take() {
    f=$1; shift
    for n in "$@"; do
        sed -n "/^$n() {.*}\$/{p;q}; /^$n() {\$/,/^}/p" "$f" > "$T/fn"
        [ -s "$T/fn" ] || { [ "${n#maybe_}" != "$n" ] || fail "$f has no function $n"; continue; }
        . "$T/fn"
    done
}
has() { grep -q "^$2() {" "$1"; }
alive() { kill -0 "$1" 2> /dev/null && [ "$(sed 's/.*) //' "/proc/$1/stat" | cut -d' ' -f1)" != Z ]; }
# another NUMBER: a program that has nothing to do with the unit's service gets that number: 0 if it did.
another() {
    for i in 1 2 3 4 5; do
        echo $(($1 - 1)) > /proc/sys/kernel/ns_last_pid
        sleep 60 & got=$!
        [ $got != "$1" ] || return 0
        kill $got
    done
    return 1
}
# left SCRIPT WHAT COMMAND...: the pid file (F) names another program: COMMAND does nothing to it.
left() {
    w="$1, $2"; shift 2
    sleep 60 & o=$!
    echo $o > "$F"
    "$@" > /dev/null 2>&1
    sleep 0.2
    alive $o || fail "$w: a program that has the number of a pid file left behind is signalled"
    kill -9 $o 2> /dev/null; wait $o 2> /dev/null
    rm -f "$F"
}

# ---- pid files left behind ----
for f in $OG/etc/init.d/S50sshd br-external/package/openssh-lean/S50sshd; do
    ( take $f stop; HOSTKEYFILE=$T/key PIDFILE=$T/sshd.pid; F=$PIDFILE; left $f stop stop; exit $failures ) || failures=$((failures + 1))
done
for f in $SLC/usr/lib/con-ng/console-sync $OG/usr/lib/con-ng/console-sync $OG/usr/lib/con-ng/recovery-store; do
    (
        SSHD_PID=$T/sshd.pid F=$T/sshd.pid
        ! has $f sshd_hup || take $f sshd_hup
        # every way in which sshd is told to read its settings again
        if has $f port22; then mkdir -p "$RUN/accounts"; rm -f "$RUN/sshd-passwords.conf"; take $f port22; left $f port22 port22; fi
        for n in conf recovery_conf; do
            if has $f $n; then RCONF=$T/rconf; rm -f "$RCONF"; take $f $n; left $f $n $n text; fi
        done
        ! grep -n 'kill -HUP "\$\|"\$KILL" -HUP "\$' $f | grep -v 'sshd_hup' | grep -q . || [ "$(grep -c 'kill -HUP "\$\|"\$KILL" -HUP "\$' $f)" = 1 ] || fail "$f: sshd is told in more than one place"
        exit $failures
    ) || failures=$((failures + 1))
done
(
    f=$SLC/usr/lib/con-ng/console-sync NET=$T/net F=$RUN/ntpd.pid; mkdir -p "$NET"; : > "$NET/ntp"; echo 192.0.2.1 > "$RUN/ntp.servers"
    take $f ntp; left $f ntp ntp; exit $failures
) || failures=$((failures + 1))
(
    f=$OG/usr/sbin/con-usb BASE=$T/usb PIDFILE=$T/usb.pid F=$T/usb.pid; mkdir -p "$BASE"
    ! has $f service_pid || take $f service_pid
    take $f halt_service
    sleep() { command sleep 0.02; } # (60 rounds)
    o() { command sleep 60 & o=$!; echo $o > "$F"; }
    o; halt_service; command sleep 0.2; alive $o || fail "$f, stop: a program that has the number of a pid file left behind is ended"
    exit $failures
) || failures=$((failures + 1))
for d in $SLC $OG; do
    f=$d/etc/init.d/S70console
    ( ! has $f named || take $f named; PIDFILE=$RUN/console.pid SYNC=/usr/lib/con-ng/console-sync
      for F in "$PIDFILE" "$RUN/console-sync-loop.pid" "$RUN/console-sync.pid"; do
        # (the lines of stop that gather and tell them)
        first() { eval "$(sed -n '/^stop() {/,/^}/p' $f | sed -n '/^ *pids="\{0,1\}\$(\(cat\|named\).*PIDFILE/,/console.stopped" \] ||/p' | sed 's/ \$(uplink_pids)//')"
            [ -z "$pids" ] || kill $pids; }
        ( first ) 2> "$T/err"; ! grep -qi 'syntax\|not found' "$T/err" || fail "$f: $(cat "$T/err")"
        left $f "stop (${F##*/})" first
      done; exit $failures ) || failures=$((failures + 1))
done

# ---- it has ended, and its number is another program's by now ----
# reused SECONDS COMMAND...: a process (V) that ends after 0.6 s, whose number another program then gets, while
# COMMAND, which waits for it SECONDS at most and then kills it, is at work.
reused() {
    w=$1; shift
    ( sleep 60 & echo $! > "$T/v"; wait ) & keeper=$!
    until [ -s "$T/v" ]; do sleep 0.05; done; V=$(cat "$T/v"); rm "$T/v"
    ( sleep 0.6; kill -9 "$V"; while [ -d "/proc/$V" ]; do :; done; another "$V" && echo $got > "$T/other"; wait ) 2> /dev/null &
    "$@" > /dev/null 2>&1
    until [ -s "$T/other" ]; do sleep 0.1; n=$((${n:-0} + 1)); [ $n -lt 50 ] || { fail "$w: the test could not have the number used again"; return; }; done
    n=0; sleep 0.3
    alive "$V" || fail "$w: another program that got the number meanwhile is killed"
    kill -9 "$V" 2> /dev/null; rm -f "$T/other"
}
(
    f=$OG/etc/init.d/S60lighttpd; ! has $f start_of || take $f start_of; take $f ended
    go() { ended "$V" 3; }; reused "$f, ended" go; exit $failures
) || failures=$((failures + 1))
(
    f=$SLC/usr/lib/con-ng/console-sync; take $f tftp_stop
    # (tftp_pid: the pid file, and whether it is tftp-serve: here, whether it is still the first one)
    tftp_pid() { [ "$(cut -d' ' -f22 "/proc/$V/stat" 2> /dev/null)" = "$first" ] && echo "$V"; }
    go() { first=$(cut -d' ' -f22 "/proc/$V/stat"); : > "$RUN/tftp-serve.pid"; kill() { [ "$1" = "$V" ] || command kill "$@"; }; tftp_stop; unset -f kill; }
    reused "$f, tftp_stop" go; exit $failures
) || failures=$((failures + 1))
(
    f=$OG/etc/init.d/S70console; take $f running
    for n in start_of with_start; do ! has $f $n || take $f $n; done
    # the lines of stop from the service's list on, without the first signal
    eval "go() { service=\$V pids= sync_pid= asked= STOP_WAIT=3 PIDFILE=$T/x; $(sed -n '/^stop() {/,/^}/p' $f | sed -n '/^ *\[ -n "\$pids\$service" \] && kill/,/running \$service && say/p' | sed '1s/&& kill.*/\&\& :/')
        fi; }"
    reused "$f, stop" go; exit $failures
) || failures=$((failures + 1))
# boot-confirm's look at sshd: its timer ends with what it guards, also where TERM is ignored (on the way
# down con-power does not let go of its restart)
if grep -q '^greet() {' $SLC/usr/lib/con-ng/boot-confirm; then (
    trap '' TERM
    ! has $SLC/usr/lib/con-ng/boot-confirm start_of || take $SLC/usr/lib/con-ng/boot-confirm start_of
    take $SLC/usr/lib/con-ng/boot-confirm greet
    nc() { :; }; answer_wait=47; greet
    sleep 0.2; ! pgrep -f 'sleep 4[7]' > /dev/null || { for p in $(pgrep -f 'sleep 4[7]'); do up=$(cut -d' ' -f4 "/proc/$p/stat"); [ "$up" = 1 ] || { fail "boot-confirm: its timer goes on after the greeting"; kill -9 "$up"; }; kill -9 "$p"; done; }
    exit $failures
) || failures=$((failures + 1)); fi

# The tests too: a group ended by a number out of a file is one whose programs are the test's own.
! grep -nE 'kill +(-[A-Z0-9]+ +)?"?-\\?\$\(cat' tests/*.sh tests/*/*.sh || fail "a test ends a process group by a number out of a file"

if [ $failures = 0 ]; then echo "PASS: stray kills"; else echo "$failures failure(s)"; exit 1; fi
