#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# For both makes' post-build.sh: Buildroot's S01syslogd and S02klogd leave their pid file when
# they are told to stop a daemon that has died, and console-sync, which starts again what has
# died, would take it for one that is wanted. Their stop takes the file away then too.
set -eu
t=${1:?target directory}

for f in "$t/etc/init.d/S01syslogd" "$t/etc/init.d/S02klogd"; do
    if [ "$(grep -c '^[[:space:]]*rm -f "$PIDFILE"$' "$f")" = 2 ]; then continue; fi # (built before)
    sed -i '/^stop() {/,/^}/s/^\([[:space:]]*\)echo "FAIL"$/&\n\1rm -f "$PIDFILE"/' "$f"
    [ "$(grep -c '^[[:space:]]*rm -f "$PIDFILE"$' "$f")" = 2 ] ||
        { echo "logger-stop: $f is not the script of Buildroot this was made for" >&2; exit 1; }
done
