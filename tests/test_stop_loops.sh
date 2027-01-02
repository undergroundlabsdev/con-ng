#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The scripts that run as a loop end when they are told to, soon and by themselves, whatever they
# are doing: console-sync (both boards) and the Opengear's S60lighttpd, in the middle of a round
# and while they sleep. (con-usb: test_usb.sh; recovery-store: test_recovery_store.sh.)
#
# Why: once a trap has caught a signal, "read" in BusyBox 1.38's ash never comes back, in that
# shell and in its subshells: the C variable bb_got_signal stays set, so read's poll says EINTR
# each time, and pending_sig is 0 again, so read tries again, for ever. Other shells do not do that:
# here the loops run under this machine's sh and BusyBox, and the check of the traps (below) keeps
# the fault out; test_trap_read.sh shows it, and the way round it, with an image's own BusyBox.
# From the repository root, as an ordinary user.
set -u
B=$PWD/br-external/board
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
ok() { echo "ok: $*"; }
wait_for() { n=0; until "$@"; do [ $n -lt 300 ] || return 1; sleep 0.1; n=$((n + 1)); done; }

# Every trap in the images' scripts has been looked at. Those that catch a signal and go on (they
# do not just ignore it, or tidy up and exit) must read nothing afterwards: a new one is judged
# here first.
judged='con-ng/rootfs-overlay/usr/sbin/con-logcard:check waits, then ignores the signals; told, it only prints and exits
con-ng/rootfs-overlay/usr/sbin/con-update:exits; cleanup reads nothing
con-ng/rootfs-overlay/usr/lib/con-ng/fpga-load:exits; tidy reads nothing
opengear-im42xx/rootfs-overlay/usr/sbin/con-flash:exits; services_back reads nothing
opengear-acm7000/rootfs-overlay/usr/sbin/con-update:exits; at its end key-form runs, a process of its own
opengear-im42xx/rootfs-overlay/usr/sbin/con-usb:prepare only: not_wiped reads nothing and exits'
caught=$(cd "$B" && grep -rE "^[^#]*\btrap +('[^']|\"[^\"]|[a-z_]).*\b(HUP|INT|QUIT|TERM|USR1|USR2|ALRM|CHLD)\b" ./*/rootfs-overlay | sed 's/^\.\///' | cut -d: -f1 | sort -u)
for f in $caught; do
    echo "$judged" | grep -q "^$f:" || fail "$f catches a signal in a trap: does anything read after it? (see the head of this test)"
done

mkdir -p "$T/bin"
stub() { { echo '#!/bin/sh'; cat; } > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
for c in logger mount mountpoint killall kill-stub chown chgrp install S70console sshd; do stub "$c" < /dev/null; done
# What a round or a try calls: it says that it is there, and takes a while.
stub consoled << X
echo "\$*" >> "$T/calls"
[ -e "$T/slow" ] || exit 0
: > "$T/inside"
sleep 1
X
stub openssl << X
[ -e "$T/slow" ] && { : > "$T/inside"; sleep 1; }
case "\$*" in *-fingerprint*) echo "sha256 Fingerprint=AB" ;; *) echo "PUB A" ;; esac
X
stub lighttpd << X
exit 1
X

env_() {
    env PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$R/state" CON_NG_RUN="$R/run" CON_NG_CARD_MNT="$R/card" \
        CON_NG_PROC="$PROC" CON_NG_KILL="$T/bin/kill-stub" CON_NG_KILLALL="$T/bin/killall" CON_NG_ACCOUNTS_MNT="$R/etc-accounts" \
        CON_NG_SSHD="$T/bin/sshd" CON_NG_SSHD_PID="$R/none" CON_NG_SYSLOGD_PID="$R/none" CON_NG_S70CONSOLE="$T/bin/S70console" \
        CON_NG_SSHD_KEY="$R/none" CON_NG_SSHD_IMAGEKEY="$R/none" CON_NG_SSHD_STATEKEY="$R/none" CON_NG_SSHD_RUNKEY="$R/none" \
        CON_NG_LIGHTTPD="$T/bin/lighttpd" CON_NG_LIGHTTPD_CONF=/none CON_NG_LIGHTTPD_PID="$R/web.pid" CON_NG_OPENSSL="$T/bin/openssl" \
        CON_NG_OOM_SCORE=0 CON_NG_WEB_AGAIN=1 CON_NG_WEB_AGAIN_MAX=30 "$@"
}
clean() {
    R=$(mktemp -d "$T/XXXXXX")
    mkdir -p "$R/state" "$R/run/accounts" "$R/card" "$R/noproc" "$R/run/tls"
    PROC=$R/noproc
    echo '{"users":[]}' > "$R/state/users.json"
    rm -f "$T/slow" "$T/inside" "$T/calls"
}
gone() { ! kill -0 "$1" 2> /dev/null; }
# ends WHAT PID: soon, by itself.
ends() {
    t0=$(date +%s)
    if wait_for gone "$2" && [ $(($(date +%s) - t0)) -lt 15 ]; then
        ok "$1: ended within $(($(date +%s) - t0 + 1)) s"
    else
        fail "$1: still there after $(($(date +%s) - t0)) s ($(ps -o stat=,time= -p "$2"))"
        pkill -9 -P "$2" 2> /dev/null
        kill -9 "$2" 2> /dev/null
    fi
}

loops() { # loops NAME BOARD...
    echo "-- $1"
    shift
    for board; do
        S=$B/$board/rootfs-overlay
        for when in "in a round" "asleep"; do
            clean
            [ "$when" = asleep ] || : > "$T/slow"
            # shellcheck disable=SC2086
            (env_ setsid $SH "$S/usr/lib/con-ng/console-sync" > "$R/out" 2>&1 < /dev/null & echo $! > "$R/pid")
            pid=$(cat "$R/pid")
            if [ "$when" = asleep ]; then sleep 4; else wait_for [ -e "$T/inside" ] || fail "$board console-sync: no round: $(cat "$R/out")"; fi
            gone "$pid" && fail "$board console-sync: ended before it was told: $(cat "$R/out")"
            : > "$R/run/console.stopped"
            ends "$board console-sync, $when" "$pid"
        done
        [ -e "$S/etc/init.d/S60lighttpd" ] || continue
        for when in "in a try" "asleep"; do
            clean
            PROC=/proc
            echo K > "$R/state/tls-key.pem"; echo C > "$R/state/tls-cert.pem"
            # shellcheck disable=SC2086
            env_ $SH "$S/etc/init.d/S60lighttpd" start > "$R/out" 2>&1 < /dev/null
            pid=$(cat "$R/run/lighttpd-loop.pid")
            [ "$when" = asleep ] || { : > "$T/slow"; wait_for [ -e "$T/inside" ] || fail "$board S60lighttpd: no try: $(cat "$R/out")"; }
            [ "$when" != asleep ] || sleep 3
            # shellcheck disable=SC2086
            (env_ $SH "$S/etc/init.d/S60lighttpd" stop > "$R/out" 2>&1 < /dev/null &)
            ends "$board S60lighttpd's loop, $when" "$pid"
        done
    done
}

SH=sh; loops "this machine's sh" con-ng opengear-im42xx
if command -v busybox > /dev/null 2>&1; then SH="busybox sh"; loops "this machine's BusyBox" con-ng opengear-im42xx; fi
[ "$failures" = 0 ] && echo PASS || { echo "FAIL ($failures)"; exit 1; }
