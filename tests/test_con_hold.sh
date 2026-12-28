#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of con-hold, what runs once the unit is shut down (br-external/package/con-ng-pam/src/
# power/con-hold.c): tests/test_con_hold.c, built here with a folder of its own and with every
# system call that could unmount, restart or end anything replaced. Run from the repository root.
set -u
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
${CC:-cc} -std=gnu11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -DT="\"$T\"" -o "$T/test" tests/test_con_hold.c || exit 1
# (a preloaded library would come before the sanitizer, which it refuses)
env -u LD_PRELOAD ASAN_OPTIONS=detect_leaks=0 timeout 120 "$T/test"
