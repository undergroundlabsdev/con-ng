#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run every test binary (test_*) in a directory; fail if any fails. Each binary runs all its
# tests even when one fails, and so does this script.
#
# Usage: run.sh DIR
#
#   T_RUNNER    a command to run each binary with, e.g. for the target under qemu-user:
#               T_RUNNER="qemu-arm -cpu ti925t -L TARGET -E LD_PRELOAD=.../qemu-no-vdso.so"
#               (split on spaces: no spaces inside its words)
#   T_SHARD     "I/N": only each Nth binary, from the Ith (1 to N), to run N of these at once
#   T_TIMEOUT   seconds each test may take (t.h; default 120)
set -u

dir=${1:?usage: run.sh DIR}
failed=
n=0
k=0
of=${T_SHARD:-1/1}
for t in "$dir"/test_*; do
    [ -f "$t" ] && [ -x "$t" ] || continue
    k=$((k + 1))
    [ $((k % ${of#*/})) -eq $((${of%/*} % ${of#*/})) ] || continue
    n=$((n + 1))
    echo "== ${t##*/}"
    # shellcheck disable=SC2086  # T_RUNNER is a command and its arguments
    if ! ${T_RUNNER:-} "$t"; then
        failed="$failed ${t##*/}"
    fi
done
if [ "$n" -eq 0 ]; then
    echo "FAIL: no test binary in $dir"
    exit 1
fi
if [ -n "$failed" ]; then
    echo "FAIL:$failed"
    exit 1
fi
echo "PASS: $n test binaries"
