#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of usr/sbin/con-mothership: each command goes to its program (policy to the
# console service's, the others to con-uplink as the service's account, a join or a leave
# then starting or stopping the link); without root every command says it needs doas and
# fails, before running anything. Run from the repository root.
set -u
tool=$PWD/br-external/board/con-ng/rootfs-overlay/usr/sbin/con-mothership
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$tool" || fail "the tool does not parse"
mkdir -p "$T/bin" "$T/state"
for p in consoled uplink S70; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$p" "$T" > "$T/bin/$p"
done
chmod +x "$T/bin/"*
mkdir -p "$T/proc/self"
uid() { printf 'Name:\tsh\nUid:\t%s\t%s\t%s\t%s\nGid:\t0\t0\t0\t0\n' "$1" "$2" "$2" "$2" > "$T/proc/self/status"; }
run() { : > "$T/calls"; CON_NG_STATE_DIR="$T/state" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_UPLINK="$T/bin/uplink" \
    CON_NG_S70="$T/bin/S70" CON_NG_PROC="$T/proc" sh "$tool" "$@" > "$T/out" 2>&1; rc=$?; }

uid 1000 0 # doas: the effective user id is root's
run policy
[ "$rc" = 0 ] && grep -qx "consoled -state $T/state policy" "$T/calls" || fail "policy: rc $rc: $(cat "$T/calls" "$T/out")"
run policy ports watch
grep -qx "consoled -state $T/state policy ports watch" "$T/calls" || fail "policy ports watch: $(cat "$T/calls")"
run status
grep -qx "uplink -state $T/state -user consoled status" "$T/calls" || fail "status: $(cat "$T/calls")"
grep -q S70 "$T/calls" && fail "status: the link started or stopped"
run leave
grep -qx "uplink -state $T/state -user consoled leave" "$T/calls" && grep -qx "S70 uplink" "$T/calls" ||
    fail "leave: $(cat "$T/calls")"
run join mship.example unit-1 - AB:CD
grep -qx "uplink -state $T/state -user consoled join mship.example unit-1 - AB:CD" "$T/calls" &&
    grep -qx "S70 uplink" "$T/calls" || fail "join: $(cat "$T/calls")"
run internet on
grep -qx "uplink -state $T/state -user consoled internet on" "$T/calls" || fail "internet on: $(cat "$T/calls")"
run address "[fd00::1]:7022"
grep -Fqx "uplink -state $T/state -user consoled address [fd00::1]:7022" "$T/calls" && ! grep -q S70 "$T/calls" || fail "address: $(cat "$T/calls")"
run bogus
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] || fail "an unknown command: rc $rc: $(cat "$T/calls")"

# An administrator without doas: told to use it, nothing run, a failure.
uid 1000 1000
for cmd in "policy" "policy ports watch" "status" "internet on" "address mship.example" "leave" "join mship.example unit-1 - AB:CD"; do
    # shellcheck disable=SC2086 # the words of the command
    run $cmd
    [ "$rc" = 1 ] || fail "$cmd without root: rc $rc"
    [ ! -s "$T/calls" ] || fail "$cmd without root ran: $(cat "$T/calls")"
    grep -q "needs root: run it with doas" "$T/out" || fail "$cmd without root said: $(cat "$T/out")"
    grep -q "damaged" "$T/out" && fail "$cmd without root: called damaged"
done

# No state: said so.
uid 0 0
rmdir "$T/state"
run status
[ "$rc" = 1 ] && grep -q "not mounted" "$T/out" && [ ! -s "$T/calls" ] || fail "no state: rc $rc: $(cat "$T/out")"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
