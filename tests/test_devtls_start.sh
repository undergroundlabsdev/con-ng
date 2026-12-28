#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-devtls says why it did not start in the file that console-sync keeps for it (devtls.log), also
# when it had set its limits already. test_devtls_start.sh PROGRAM. Nothing is dialled.
# The account cannot be taken here: the test runs in a user namespace of its own, whose root may not
# leave its groups.
set -u
prog=$(readlink -f "${1:?con-devtls}")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 10 unshare -Ur "$prog" -socket "$T/s" -service-user daemon -user nobody 2> "$T/log" < /dev/null
rc=$?
if [ $rc = 1 ] && grep -q "the account nobody was not taken: Operation not permitted" "$T/log"; then
    echo "test_devtls_start: all passed"
else
    echo "FAIL: end $rc, the log: '$(cat "$T/log")'"
    exit 1
fi
