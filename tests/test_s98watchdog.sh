#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the watchdog's start script (br-external/board/con-ng/rootfs-overlay/etc/
# init.d/S98watchdog): with a watchdog device it starts BusyBox watchdog on it, restarting
# 120 s after the feeding stops and fed every 10 s, and says so; without one it says so and
# starts nothing; a feeder that fails to start is reported; stop kills the feeder (so that a
# shutdown that hangs restarts the unit). Run from the repository root.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/etc/init.d/S98watchdog
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$script" || fail "the script does not parse"
mkdir -p "$T/bin"
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"
printf '#!/bin/sh\necho "watchdog $*" >> "%s/calls"\n' "$T" > "$T/bin/watchdog"
printf '#!/bin/sh\necho "watchdog $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/watchdog-fails"
printf '#!/bin/sh\necho "killall $*" >> "%s/calls"\n' "$T" > "$T/bin/killall"
chmod +x "$T/bin/"*
run() { : > "$T/calls"; : > "$T/console"; PATH="$T/bin:$PATH" CON_NG_CONSOLE="$T/console" "$@" sh "$script" start; }

# A character device stands in for /dev/watchdog (no device node can be made without root).
run env CON_NG_WATCHDOG_DEV=/dev/null CON_NG_WATCHDOG="$T/bin/watchdog"
grep -qx 'watchdog -T 120 -t 10 /dev/null' "$T/calls" || fail "the feeder was not started as wanted: $(cat "$T/calls")"
grep -q '^watchdog: armed' "$T/console" || fail "no 'armed' line: $(cat "$T/console")"
grep -q '^logger -t watchdog watchdog: armed' "$T/calls" || fail "not logged: $(cat "$T/calls")"

run env CON_NG_WATCHDOG_DEV="$T/none" CON_NG_WATCHDOG="$T/bin/watchdog"
grep -q '^watchdog -' "$T/calls" && fail "a feeder was started with no device"
grep -q "^watchdog: none ($T/none missing)" "$T/console" || fail "no 'none' line: $(cat "$T/console")"

# A plain file is not a watchdog.
: > "$T/plain"
run env CON_NG_WATCHDOG_DEV="$T/plain" CON_NG_WATCHDOG="$T/bin/watchdog"
grep -q '^watchdog -' "$T/calls" && fail "a feeder was started on a plain file"

run env CON_NG_WATCHDOG_DEV=/dev/null CON_NG_WATCHDOG="$T/bin/watchdog-fails"
grep -q '^watchdog: FAILED' "$T/console" || fail "a failed feeder was not reported: $(cat "$T/console")"

: > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_KILLALL="$T/bin/killall" sh "$script" stop || fail "stop failed"
[ "$(cat "$T/calls")" = "killall watchdog" ] || fail "stop did not kill the feeder (only): $(cat "$T/calls")"
# A stop with no feeder running (killall fails) still succeeds.
CON_NG_KILLALL=false sh "$script" stop || fail "stop failed with no feeder"
sh "$script" bogus > /dev/null 2>&1 && fail "an unknown action was accepted"

if [ "$failures" -eq 0 ]; then echo PASS; else echo "$failures failure(s)"; exit 1; fi
