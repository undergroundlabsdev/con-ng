#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Go link's own tests (console/internal/mship/uplink) against the Opengear's con-uplink,
# written in C: usage: test_uplink_rig.sh RIG TESTS, where RIG is console-c's up_rig (make -C
# console-c BUILD=DIR DIR/up_rig, best with the sanitizers) and TESTS the package's tests,
# built (cd console && CGO_ENABLED=0 go test -c -o TESTS ./internal/mship/uplink, with the
# project's Go). It listens on loopback: run it on the build VM. Every test must pass but those
# named below, which are not for the C program; one of these that passes is said, too.
set -u
rig=${1:?the up_rig}
tests=${2:?the tests, built}
rig=$(realpath "$rig") tests=$(realpath "$tests")
cd "$(dirname "$0")/../../console/internal/mship/uplink" || exit 1 # where go test runs them: their files are named from there
log=$(mktemp)
trap 'rm -f "$log"' EXIT
# TestDBAtTheLimitsOnTheDBStream: a tag database of 845 KB; the C program keeps one of 116 KB
#   at most (console-c/src/tags.h; TestRigTagsOverTheUnitsLimit has its limit)
# TestRefusalsLoggedSparingly: moves the clock the refusals are counted by (the C program's
#   is the monotonic one; tests/uplink/test_up_words.c has the counting)
# TestPolicyAskedOfTheService: no link before the service has told the policy; the C program
#   links without an answer too, with everything off
# TestJoinAndRun: counts the looks for the enrolment by the tests' clock
not_for_c="TestDBAtTheLimitsOnTheDBStream TestRefusalsLoggedSparingly TestJoinAndRun TestPolicyAskedOfTheService"
CON_UPLINK_RIG=$rig "$tests" -test.timeout 900s -test.v > "$log" 2>&1
bad=0
for t in $(sed -n 's/^--- FAIL: \([^ ]*\) .*/\1/p' "$log"); do
    case " $(echo $not_for_c) " in *" $t "*) continue ;; esac
    echo "FAIL: $t"
    sed -n "/^=== RUN   $t\$/,/^--- FAIL: $t /p" "$log"
    bad=1
done
for t in $not_for_c; do grep -q "^--- PASS: $t " "$log" && echo "$t passes: it may be taken off the list"; done
grep -E '^panic|AddressSanitizer|LeakSanitizer|runtime error' "$log" && bad=1
n=$(grep -c '^--- PASS' "$log")
[ "$n" -ge 60 ] || { echo "FAIL: only $n tests passed"; tail -5 "$log"; bad=1; }
[ $bad = 0 ] && echo "test_uplink_rig: $n passed, $(grep -c '^--- SKIP' "$log") skipped (they drive the clock), $(echo $not_for_c | wc -w) not for the C program"
exit $bad
