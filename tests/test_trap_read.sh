#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# "read" after a trapped signal, in an image's own BusyBox under qemu-user (the build VM, as an
# ordinary user):  sh tests/test_trap_read.sh OUT...
# 1. says whether that BusyBox has the fault (1.38.0 has; PATCHED=yes: it must not have it);
# 2. a loop built like con-usb's, recovery-store's and S60lighttpd's (told by a file, its sleep
#    ended) ends soon and reads to its end, with the fault or without: told in its sleep, and in a round.
# None of the images' scripts is run: a few lines of shell that have their form.
set -u
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -f "$T"/*; rmdir "$T"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
[ $# -gt 0 ] || { echo "usage: $0 OUT..."; exit 2; }

cat > "$T/fault" << 'EOS'
# $1: what the shell was doing at the signal; $2: read here, or in a subshell
trap 'got=yes' TERM
( sleep 1; kill -TERM $$ ) &
case $1 in
wait) sleep 3 & wait $! ;;
reaped) sleep 3 & n=$!; wait $n; kill $n; wait $n ;;
command) sleep 2 ;;
esac
[ "$got" = yes ] || echo "no signal"
if [ "$2" = here ]; then read -r l < "$0"; else l=$(echo one | while read -r a; do echo "$a"; done); fi
echo "came back: $l"
EOS
cat > "$T/loop" << 'EOS'
stopped() { [ -e "$F.stop" ]; }
nap() {
    sleep "$1" &
    echo $! > "$F.nap"
    if stopped; then kill $! 2> /dev/null; fi
    wait $! 2> /dev/null
    rm -f "$F.nap"
}
round() {
    : > "$F.inside"
    sleep "$1"
    echo a | while read -r l; do echo "round $l"; done
    read -r l < "$F.data"
}
echo $$ > "$F"
until stopped; do round "$1"; nap 30; done
echo b | while read -r l; do echo "last copy $l"; done
read -r l < "$F.data"
echo "end $l"
rm -f "$F"
EOS

for out; do
    t=$out/target
    case "$(od -An -tu1 -j18 -N1 "$t/bin/busybox" | tr -d ' ')" in
    40) q="qemu-arm -cpu ti925t" ;;
    8) q=qemu-mipsel ;;
    *) fail "$t/bin/busybox: which machine is it for?"; continue ;;
    esac
    SH="$q -L $t ${BUSYBOX:-$t/bin/busybox} ash"
    # shellcheck disable=SC2086
    echo "-- $($q -L "$t" ${BUSYBOX:-$t/bin/busybox} 2>&1 | head -n 1) ($q)"
    bad=0
    for at in wait reaped command; do
        for where in here subshell; do
            # (in a session of its own: what spins is ended with it)
            # shellcheck disable=SC2086
            setsid $SH "$T/fault" $at $where > "$T/said" 2> /dev/null < /dev/null &
            p=$!
            sleep 6
            if grep -q "^came back" "$T/said"; then w="comes back"; else w="does not come back"; bad=$((bad + 1)); fi
            kill -9 "-$p" 2> /dev/null
            wait "$p" 2> /dev/null
            echo "   read after a signal, $at, $where: $w"
        done
    done
    [ -z "${PATCHED:-}" ] || [ $bad = 0 ] || fail "read does not come back ($bad of 6)"
    for when in "asleep" "in a round"; do
        F=$T/pid; export F
        echo data > "$F.data"
        if [ "$when" = asleep ]; then r=0; look=$F.nap; else r=2; look=$F.inside; fi
        # shellcheck disable=SC2086
        setsid $SH "$T/loop" $r > "$T/said" 2> /dev/null < /dev/null &
        p=$!
        n=0; until [ -s "$look" ] || { [ "$r" = 2 ] && [ -e "$look" ]; } || [ $n -ge 100 ]; do sleep 0.1; n=$((n + 1)); done
        t0=$(date +%s%N)
        : > "$F.stop"
        kill "$(cat "$F.nap" 2> /dev/null)" 2> /dev/null
        n=0; while [ -e "$F" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
        ms=$((($(date +%s%N) - t0) / 1000000))
        if [ ! -e "$F" ] && grep -q "last copy b" "$T/said" && grep -q "end data" "$T/said"; then
            echo "ok: a loop told by a file, $when: at its end after $ms ms"
        else
            fail "a loop told by a file, $when: not at its end after $ms ms: $(cat "$T/said")"
        fi
        kill -9 "-$p" 2> /dev/null
        wait "$p" 2> /dev/null
        rm -f "$F" "$F".*
    done
done
[ "$failures" = 0 ] && echo PASS || { echo "FAIL ($failures)"; exit 1; }
