#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of usr/sbin/con-mothership: each command goes to its program (policy to the
# console service's, the others to con-uplink as its account, a join or a leave
# then starting or stopping the link); without root every command says it needs doas and
# fails, before running anything. Run from the repository root.
set -u
# CON_NG_BOARD: the other make's copy (opengear-im42xx)
tool=$PWD/br-external/board/${CON_NG_BOARD:-con-ng}/rootfs-overlay/usr/sbin/con-mothership
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$tool" || fail "the tool does not parse"
# con-uplink has an account and a directory of its own; it is run by uplink-files ask, which keeps
# the terminal from it (tests/test_uplink_terminal.sh) and asks for the code; the SLC's
# service keeps a copy of the enrolment.
acct=uplink udir=$T/uplink make=${CON_NG_BOARD:-con-ng}
as="files ask 16 24 $T/bin/" asp="files -prompt join code:  ask 16 24 $T/bin/"
[ "$make" = con-ng ] && as="files -most 2048 ask 64 64 $T/bin/" asp="files -most 2048 -prompt join code:  ask 64 64 $T/bin/" st=" -status $T/run/uplink/uplink.json"
mkdir -p "$T/bin" "$T/state"
sock=
[ "$make" = opengear-im42xx ] && sock=" -mothership-socket $T/run/mothership/mothership.sock"
for p in consoled uplink S70 install files; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$p" "$T" > "$T/bin/$p"
done
chmod +x "$T/bin/"*
mkdir -p "$T/proc/self"
uid() { printf 'Name:\tsh\nUid:\t%s\t%s\t%s\t%s\nGid:\t0\t0\t0\t0\n' "$1" "$2" "$2" "$2" > "$T/proc/self/status"; }
run() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_STATE_DIR="$T/state" CON_NG_UPLINK_DIR="$T/uplink" CON_NG_RUN="$T/run" CON_NG_UPLINK_FILES="$T/bin/files" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_UPLINK="$T/bin/uplink" \
    CON_NG_S70="$T/bin/S70" CON_NG_PROC="$T/proc" sh "$tool" "$@" > "$T/out" 2>&1; rc=$?; }

uid 1000 0 # doas: the effective user id is root's
run policy
[ "$rc" = 0 ] && grep -qx "consoled -state $T/state$sock policy" "$T/calls" || fail "policy: rc $rc: $(cat "$T/calls" "$T/out")"
run policy ports watch
grep -qx "consoled -state $T/state$sock policy ports watch" "$T/calls" || fail "policy ports watch: $(cat "$T/calls")"
run status
grep -qx "${as}uplink -state $udir${st:-} -user $acct status" "$T/calls" || fail "status: $(cat "$T/calls")"
grep -q S70 "$T/calls" && fail "status: the link started or stopped"
if [ "$make" = opengear-im42xx ]; then
    # The Opengear's: root does it, whatever has become of con-uplink's account. S70console
    # finds the mark and takes it away when it is done.
    printf '#!/bin/sh\necho "files $*" >> "%s/calls"\ncat "%s/look"\n' "$T" "$T" > "$T/bin/files"; echo "0 0" > "$T/look"
    run leave
    [ "$rc" = 1 ] && grep -q "has not joined a mothership" "$T/out" && ! grep -q S70 "$T/calls" || fail "leave, not joined: rc $rc: $(cat "$T/calls" "$T/out")"
    mkdir -p "$T/uplink" "$T/run/mothership"; echo joined > "$T/state/mothership-joined"; echo old > "$T/run/mothership/leaving.failed"
    printf '#!/bin/sh\necho "S70 $*" >> "%s/calls"\n[ ! -e "%s/run/mothership/leaving" ] || [ -e "%s/state/mothership-joined" ] || echo mark >> "%s/calls"\n[ -z "$BAD" ] || echo "x stays" > "%s/run/mothership/leaving.failed"\n[ -n "$KEEP" ] || rm -f "%s/run/mothership/leaving"\n' "$T" "$T" "$T" "$T" "$T" "$T" > "$T/bin/S70"
    KEEP='' BAD='' run leave
    [ "$rc" = 0 ] && [ "$(grep -v ^install "$T/calls" | tr '\n' ' ')" = "S70 uplink mark " ] && grep -q "^left mothership: " "$T/out" || fail "leave: rc $rc: $(cat "$T/calls" "$T/out")"
    echo "7 1" > "$T/look" # no record, but something is there: removed all the same
    export KEEP=yes; run leave; unset KEEP
    [ "$rc" = 1 ] && grep -q "no access any more" "$T/out" || fail "leave not finished: rc $rc: $(cat "$T/out")"
    export BAD=yes; run leave; unset BAD
    [ "$rc" = 1 ] && grep -q "not all was removed here (x stays)" "$T/out" || fail "leave, not all removed: rc $rc: $(cat "$T/out")"
    touch "$T/run/uplink.held"
else
    # The SLC's: the same, with the marks in root's own folder; the service's record is its copy.
    printf '#!/bin/sh\necho "files $*" >> "%s/calls"\n[ "$1" != look ] || cat "%s/look"\n[ -z "${BAD:-}" ]\n' "$T" "$T" > "$T/bin/files"; echo "0 0" > "$T/look"
    printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\n[ "$3" != joined ] || cat > /dev/null\n[ -z "${NOTKEPT:-}" ] || { echo "no room"; exit 1; }\n' "$T" > "$T/bin/consoled"
    run leave
    [ "$rc" = 1 ] && grep -q "has not joined a mothership" "$T/out" && ! grep -q S70 "$T/calls" || fail "leave, not joined: rc $rc: $(cat "$T/calls" "$T/out")"
    run internet on
    [ "$rc" = 1 ] && grep -q "has not joined a mothership" "$T/out" && ! grep -q "ask 64" "$T/calls" || fail "internet, not joined: rc $rc: $(cat "$T/calls" "$T/out")"
    mkdir -p "$T/uplink" "$T/run"; echo '{}' > "$T/state/mothership.json"
    printf '#!/bin/sh\necho "S70 $*" >> "%s/calls"\n[ ! -e "%s/run/uplink.leaving" ] || echo mark >> "%s/calls"\n[ -z "$LEFT" ] || echo "x stays" > "%s/run/uplink.failed"\n[ -n "${STAYS:-}" ] || [ ! -e "%s/run/uplink.leaving" ] || rm -f "%s/state/mothership.json"\n[ -n "$KEEP" ] || rm -f "%s/run/uplink.leaving"\n' "$T" "$T" "$T" "$T" "$T" "$T" "$T" > "$T/bin/S70"
    export STAYS=yes KEEP='' LEFT=yes; run leave; unset STAYS KEEP LEFT # the card refuses: it is not left for good, and that is said
    [ "$rc" = 1 ] && grep -q "after a restart of the unit the link comes back" "$T/out" && ! grep -q "tries that again" "$T/out" || fail "leave, the record stays: rc $rc: $(cat "$T/out")"
    rm -f "$T/run/uplink.failed"
    KEEP='' LEFT='' run leave
    [ "$rc" = 0 ] && [ "$(grep -v ^install "$T/calls" | tr '\n' ' ')" = "S70 uplink mark " ] && grep -q "^left mothership: " "$T/out" || fail "leave: rc $rc: $(cat "$T/calls" "$T/out")"
    rm -f "$T/state/mothership.json"; echo "7 1" > "$T/look" # no record, but something is there: removed all the same
    export KEEP=yes; run leave; unset KEEP
    [ "$rc" = 1 ] && grep -q "no access any more" "$T/out" || fail "leave not finished: rc $rc: $(cat "$T/out")"
    export LEFT=yes; run leave; unset LEFT
    [ "$rc" = 1 ] && grep -q "not all was removed here (x stays)" "$T/out" || fail "leave, not all removed: rc $rc: $(cat "$T/out")"
    rm -f "$T/run/uplink.failed" "$T/run/uplink.leaving"; echo '{}' > "$T/state/mothership.json"
    export BAD=yes; run join mship.example unit-1 - AB:CD; unset BAD
    [ "$rc" != 0 ] && ! grep -q "S70\|joined" "$T/calls" || fail "a join mothership refused: rc $rc: $(cat "$T/calls")"
    touch "$T/run/uplink.held"
    export NOTKEPT=yes; run join mship.example unit-1 - AB:CD; unset NOTKEPT
    [ "$rc" = 1 ] && ! grep -q S70 "$T/calls" && grep -q "could not be kept here (no room)" "$T/out" || fail "a join that was not kept: rc $rc: $(cat "$T/calls" "$T/out")"
fi
run join mship.example unit-1 - AB:CD
grep -qx "${asp}uplink -state $udir${st:-} -user $acct join mship.example unit-1 - AB:CD" "$T/calls" &&
    grep -qx "S70 uplink" "$T/calls" || fail "join: $(cat "$T/calls")"
[ ! -e "$T/run/uplink.held" ] || fail "join: the new link is still held"
[ "$make" != con-ng ] || grep -qx "consoled -state $T/state joined" "$T/calls" && grep -qx "files -most 2048 give $udir" "$T/calls" || [ "$make" != con-ng ] || fail "join: the service was not given its copy: $(cat "$T/calls")"
run join mship.example unit-1 s3cret AB:CD # the code given: nothing is asked for
grep -qx "${as}uplink -state $udir${st:-} -user $acct join mship.example unit-1 s3cret AB:CD" "$T/calls" || fail "join with the code: $(cat "$T/calls")"
# The question for the USB consoles: the service's, after the join; con-uplink hears nothing of it.
for how in "yes on" "no off"; do
    run join mship.example --usb "${how% *}" unit-1 - AB:CD --internet
    grep -qx "${asp}uplink -state $udir${st:-} -user $acct join mship.example unit-1 - AB:CD --internet" "$T/calls" &&
        [ "$(grep -n "joined$\|policy usb ${how#* }$\|^S70" "$T/calls" | wc -l)" = 3 ] && ! grep -q "not shown" "$T/out" || fail "join --usb $how: rc $rc: $(cat "$T/calls" "$T/out")"
done
run join mship.example unit-1 - AB:CD
grep -qx "consoled -state $T/state$sock policy usb off" "$T/calls" && grep -q "USB consoles are not shown on mothership" "$T/out" || fail "join, not asked: $(cat "$T/calls" "$T/out")"
for bad in "--usb" "--usb maybe" "--usb yes --usb no"; do
    # shellcheck disable=SC2086 # the words of the command
    run join mship.example unit-1 - AB:CD $bad
    [ "$rc" = 2 ] && ! grep -q "uplink\|consoled" "$T/calls" || fail "join $bad: rc $rc: $(cat "$T/calls")"
done
run internet on
grep -qx "${as}uplink -state $udir${st:-} -user $acct internet on" "$T/calls" || fail "internet on: $(cat "$T/calls")"
[ "$make" != con-ng ] || grep -qx "consoled -state $T/state joined same" "$T/calls" || fail "internet on: kept as a join, which turns the unit's switches off: $(cat "$T/calls")"
run address "[fd00::1]:7022"
grep -Fqx "${as}uplink -state $udir${st:-} -user $acct address [fd00::1]:7022" "$T/calls" && ! grep -q S70 "$T/calls" || fail "address: $(cat "$T/calls")"
run bogus
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] || fail "an unknown command: rc $rc: $(cat "$T/calls")"

# An administrator without doas: told to use it, nothing run, a failure.
uid 1000 1000
for cmd in "policy" "policy ports watch" "status" "internet on" "address mship.example" "leave" "join mship.example unit-1 - AB:CD"; do
    # shellcheck disable=SC2086 # the words of the command
    run $cmd
    [ "$rc" = 1 ] || fail "$cmd without root: rc $rc"
    [ ! -s "$T/calls" ] || fail "$cmd without root ran: $(cat "$T/calls")"
    grep -q "this needs root: " "$T/out" || fail "$cmd without root said: $(cat "$T/out")"
    grep -q "damaged" "$T/out" && fail "$cmd without root: called damaged"
done

# No state: said so.
uid 0 0
rm -f "${T:?}/state/mothership.json"; rmdir "$T/state"
run status
[ "$rc" = 1 ] && grep -q "not mounted" "$T/out" && [ ! -s "$T/calls" ] || fail "no state: rc $rc: $(cat "$T/out")"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
