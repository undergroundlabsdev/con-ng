#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The command con-ups: what the service wrote is printed, or why there is nothing.
set -u
C=$(cd "$(dirname "$0")/.." && pwd)/br-external/package/con-ng-pam/src/power/con-ups
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
is() { # NAME RC TEXT, then the command
    n=$1 rc=$2 text=$3; shift 3
    out=$("$@" 2>&1); got=$?
    if [ "$got" = "$rc" ] && [ "$out" = "$text" ]; then echo "ok   $n"; else echo "FAIL $n: $got: $out"; fails=1; fi
}
export CON_NG_RUN="$T/run"
mkdir -p "$CON_NG_RUN/console"
is "none set" 3 "no UPS is set, or the console service does not run" sh "$C"
sh "$C" help | grep -q 'con-ups      each UPS' || { echo "FAIL help"; fails=1; }
is "a wrong call" 1 "usage: con-ups" sh "$C" status
printf 'UPS 1 (ups): on mains, 97 %%\nsafe shutdown: now\n' >"$CON_NG_RUN/console/ups.txt"
is "the readings" 0 "UPS 1 (ups): on mains, 97 %
safe shutdown: now" sh "$C"
if [ "$(id -u)" != 0 ]; then
    chmod 0 "$CON_NG_RUN/console"
    is "not for everybody" 1 "con-ups: this is not for everybody to read: doas con-ups" sh "$C"
    chmod 700 "$CON_NG_RUN/console"
fi
exit $fails
