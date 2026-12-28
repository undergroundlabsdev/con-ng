#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# End-to-end check of the desktop -> build VM workflow. Run from the repository root,
# with a clean git tree. Deploys to the VM and runs short make targets there, in the tree
# CON_NG_VM_SRC names (tools/vm.sh; the SLC's tree only from main).
set -eu

# Note: `! command` does not abort a `set -e` script, so every expectation is an
# explicit `if ...; then fail`.
fail() { echo "FAIL: $1"; exit 1; }

tools/vm.sh sync || fail "sync failed"

tools/vm.sh run selftest
tools/vm.sh wait selftest || fail "selftest did not exit 0"
tools/vm.sh tail selftest 5 | grep -qx 'selftest ok' || fail "selftest output not in the log"
src=${CON_NG_VM_SRC:-/srv/slc16/src}
tools/vm.sh sh "test -f $src/Makefile && test ! -d $src/.git" ||
    fail "deployed tree is missing or contains .git"

# A failing target must be reported as a failure.
tools/vm.sh run no-such-target
if tools/vm.sh wait no-such-target; then fail "a failing target was reported as success"; fi

# A deploy must not replace the tree under a running build.
tools/vm.sh run selftest-slow
if tools/vm.sh sync 2>/dev/null; then fail "sync replaced the tree while a run was in progress"; fi
tools/vm.sh wait selftest-slow || fail "selftest-slow did not exit 0"
tools/vm.sh sync || fail "sync refused although nothing was running"

echo PASS
