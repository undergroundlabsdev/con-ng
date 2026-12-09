#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The port test program (br-external/package/con-ng-porttest/src) built for the host and run
# against pseudo-terminals whose far end echoes like a loopback plug (tests/pty_link.c) and
# can drop, repeat or change one byte. Run from the repository root.
set -u

T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
# The links run in the background until the end; their pids are kept in a file, because
# they are started inside $( ).
trap 'for p in $(cat "$T/pids" 2>/dev/null); do kill "$p" 2>/dev/null; done; rm -rf "$T"' EXIT
failed=0
fail() { echo "FAIL: $1"; failed=1; }
src=br-external/package/con-ng-porttest/src

make -s -C "$src" O="$T" CC=cc CFLAGS="-g -fsanitize=address,undefined -fno-sanitize-recover=all" LDFLAGS= \
    > "$T/build.log" 2>&1 || { cat "$T/build.log"; echo "FAIL: build"; exit 1; }
cc -std=gnu11 -Wall -Wextra -Werror -o "$T/pty_link" tests/pty_link.c || { echo "FAIL: build of pty_link"; exit 1; }
pt="env -u LD_PRELOAD $T/slc-porttest"

# link MODE [N]: start a link, print its terminal's name
link() {
    f=$T/link.$(date +%s%N)
    "$T/pty_link" "$@" > "$f" 2> /dev/null < /dev/null &
    echo $! >> "$T/pids"
    i=0; while [ ! -s "$f" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    head -n 1 "$f"
}
run() { rc=0; out=$($pt "$@" 2>&1) || rc=$?; }
field() { echo "$out" | sed -n "s/.*[ :]$1=\([^ ]*\).*/\1/p" | head -n 1; }

a=$(link clean)
run -n 5000 "$a"
[ $rc = 0 ] || fail "clean link: exit $rc: $out"
[ "$(field sent)" = 5000 ] && [ "$(field received)" = 5000 ] && [ "$(field wrong)" = 0 ] && [ "$(field missing)" = 0 ] && [ "$(field extra)" = 0 ] ||
    fail "clean link: $out"
echo "$out" | grep -q "^$(basename "$a"): " || fail "clean link: the line does not start with the device's name: $out"
[ "$(echo "$out" | tail -n 1)" = PASS ] || fail "clean link: no PASS: $out"
[ "$(field lines)" = skipped ] || fail "clean link: a pseudo-terminal has no modem lines, want lines=skipped: $out"

run -t 2 -b 115200 -f 7E1 "$a"
[ $rc = 0 ] && [ "$(field wrong)" = 0 ] && [ "$(field missing)" = 0 ] || fail "two seconds at 115200 7E1: $out"
s=$(field sent); [ -n "$s" ] && [ "$s" -gt 1000 ] || fail "two seconds: only '$s' bytes sent"
sec=$(field seconds); [ "${sec%%.*}" -ge 1 ] && [ "${sec%%.*}" -le 6 ] || fail "two seconds: took '$sec'"

b=$(link drop 1234)
run -n 5000 "$b"
[ $rc = 1 ] || fail "dropped byte: exit $rc, want 1"
[ "$(field missing)" = 1 ] && [ "$(field wrong)" = 0 ] && [ "$(field received)" = 4999 ] || fail "dropped byte: $out"
[ "$(echo "$out" | tail -n 1)" = FAIL ] || fail "dropped byte: no FAIL"

c=$(link flip 777)
run -n 5000 "$c"
[ $rc = 1 ] && [ "$(field wrong)" = 1 ] && [ "$(field missing)" = 0 ] && [ "$(field extra)" = 0 ] || fail "changed byte: rc $rc: $out"

d=$(link dup 4000)
run -n 5000 "$d"
[ $rc = 1 ] && [ "$(field extra)" = 1 ] && [ "$(field wrong)" = 0 ] && [ "$(field missing)" = 0 ] || fail "repeated byte: rc $rc: $out"

# The very last byte coming twice is seen too (the test listens a moment longer than it has to).
d2=$(link dup 5000)
run -n 5000 "$d2"
[ $rc = 1 ] && [ "$(field extra)" = 1 ] && [ "$(field missing)" = 0 ] || fail "the last byte repeated: rc $rc: $out"
# ...and the very last byte never coming ends the run, with one byte missing.
d3=$(link drop 5000)
start=$(date +%s)
run -n 5000 "$d3"
[ $rc = 1 ] && [ "$(field missing)" = 1 ] && [ "$(field received)" = 4999 ] || fail "the last byte dropped: rc $rc: $out"
[ $(( $(date +%s) - start )) -le 8 ] || fail "the last byte dropped: took too long to give up"

# The port goes away under the test (taken offline, hung up): the run ends at once and says so.
g=$(link close 2000)
start=$(date +%s)
run -t 30 "$g"
took=$(( $(date +%s) - start ))
[ $rc = 1 ] || fail "port closed under the test: exit $rc, want 1"
echo "$out" | grep -q 'closed under the test' || fail "port closed under the test: does not say so: $out"
[ $took -le 6 ] || fail "port closed under the test: took $took s to end"

e=$(link dead)
start=$(date +%s)
run -t 30 "$e"
took=$(( $(date +%s) - start ))
[ $rc = 1 ] || fail "dead link: exit $rc, want 1"
echo "$out" | grep -q 'no data' || fail "dead link: does not say 'no data': $out"
[ "$(field received)" = 0 ] || fail "dead link: $out"
[ $took -le 8 ] || fail "dead link: took $took s to give up"

# Several at once: one line each, and one bad port fails the whole run.
a2=$(link clean); a3=$(link clean); b2=$(link drop 10)
run -n 3000 "$a" "$a2" "$a3"
[ $rc = 0 ] && [ "$(echo "$out" | grep -c ' sent=3000 received=3000 ')" = 3 ] || fail "three ports: rc $rc: $out"
run -n 3000 "$a" "$b2" "$a3"
[ $rc = 1 ] && [ "$(echo "$out" | grep -c ' missing=0 ')" = 2 ] && [ "$(echo "$out" | grep -c ' missing=1 ')" = 1 ] || fail "one bad port of three: rc $rc: $out"

# Internal loopback is asked for with a modem bit a pseudo-terminal does not have: said, not fatal.
run -n 100 -l internal "$a"
[ $rc = 0 ] || fail "-l internal on a pseudo-terminal: rc $rc: $out"

run -n 100 "$T/no-such-device"
[ $rc = 1 ] && echo "$out" | grep -q 'cannot open' || fail "missing device: rc $rc: $out"

for bad in "" "-b 12345 $a" "-f 9N1 $a" "-F xon $a" "-l both $a" "-n 0 $a" "-t 0 $a" "-n 10 -t 10 $a" "-x $a"; do
    # shellcheck disable=SC2086
    run $bad; [ $rc = 2 ] || fail "bad arguments '$bad': exit $rc, want 2"
done

[ $failed = 0 ] || exit 1
echo PASS
