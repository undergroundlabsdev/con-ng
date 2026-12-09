#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for the judging in tools/check-phase4.sh. Run from the repository root.
set -u
tool=$PWD/tools/check-phase4.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

good() {
    cat > "$T/facts" <<'EOT'
ttys=16
online=1
s2=PASS ports=16 bad=
s3=PASS ports=16 bad=
s4=PASS ports=16 bad=
s5=PASS runs=15 bad=
s6=PASS runs=3 bad=
s7=ttyM2: sent=200 received=0 wrong=0 missing=200 extra=0 lines=cts-stuck seconds=3.2 no data
irq_before=120
irq_after=48213
mode=interrupt
errors=0
online_after=1
clear=slc-fpga: the serial ports are online (run: slc-fpga offline)
EOT
}

good
out=$(sh "$tool" --judge "$T/facts"); rc=$?
[ $rc -eq 0 ] || fail "good list: exit status $rc: $out"
[ "$(echo "$out" | grep -c '^ok S')" = 9 ] || fail "good list: not nine ok lines: $out"

# change KEY VALUE CHECK: with that one fact changed (or removed, VALUE "-"), exactly that
# check must fail.
change() {
    good
    grep -v "^$1=" "$T/facts" > "$T/f2"
    [ "$2" = - ] || echo "$1=$2" >> "$T/f2"
    out=$(sh "$tool" --judge "$T/f2"); rc=$?
    [ $rc -ne 0 ] || fail "$1=$2: exit status 0"
    [ "$(echo "$out" | grep '^FAIL' | cut -d: -f1)" = "FAIL $3" ] || fail "$1=$2: want only $3 to fail: $out"
}
change ttys 15 S1
change ttys - S1
change online 0 S1
change s2 "FAIL ports=16 bad=ttyM3,ttyM9" S2
change s2 "PASS ports=15 bad=" S2
change s2 - S2
change s3 "FAIL ports=16 bad=ttyM0" S3
change s5 "FAIL runs=15 bad=ttyM15@115200/8N1" S5
change s5 "PASS runs=0 bad=" S5
change s6 "FAIL runs=3 bad=ttyM1" S6
change s7 "ttyM2: sent=200 received=200 wrong=0 missing=0 extra=0 lines=ok seconds=0.3" S7
change s7 - S7
change irq_after 120 S8
change errors 2 S8
change online_after 0 S8
change clear cleared S9
change clear - S9

# 230400 is recorded, not required: a failure there is "noted" and the check still passes.
good; sed -i 's/^s4=.*/s4=FAIL ports=16 bad=ttyM4/' "$T/facts"
out=$(sh "$tool" --judge "$T/facts"); rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q '^noted S4: .*ttyM4' || fail "a 230400 failure must be noted, not failed: rc $rc: $out"

# Timer mode: no interrupt count is expected, and it is said.
good; sed -i 's/^mode=.*/mode=timer/; s/^irq_after=.*/irq_after=120/' "$T/facts"
out=$(sh "$tool" --judge "$T/facts"); rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q '^ok S8 (timer mode)' || fail "timer mode: rc $rc: $out"

# The commands sent to the unit sit in one single-quoted string in the tool. An apostrophe
# in a comment there once ended the string early and the rest ran here, on the workstation.
# So: between its first and last line the string has no apostrophe except the two places
# where the options are spliced in, and what the unit gets is a script a shell accepts.
sed -n "/^    collect='\$/,/^'\$/p" "$tool" | sed '1d;$d' > "$T/remote.sh"
grep -q '^echo "ttys=' "$T/remote.sh" && grep -q 'echo "clear=' "$T/remote.sh" || fail "the remote script was not found whole in the tool"
[ "$(grep -c "'" "$T/remote.sh")" = 1 ] || fail "an apostrophe inside the remote script (only the line that splices in the options may have any): $(grep -n "'" "$T/remote.sh" | cut -c1-80)"
sed "s/'\$plugs'/0 1 15/; s/'\$secs'/60/" "$T/remote.sh" > "$T/remote2.sh"
sh -n "$T/remote2.sh" 2> "$T/syn" || fail "the remote script is not valid shell: $(cat "$T/syn")"

sh "$tool" > /dev/null 2>&1; [ $? -eq 2 ] || fail "no argument: want exit 2"
sh "$tool" --judge > /dev/null 2>&1; [ $? -eq 2 ] || fail "--judge without a file: want exit 2"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
