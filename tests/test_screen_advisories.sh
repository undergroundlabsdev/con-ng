#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# tools/check-screen-advisories.py: a made-up advisory against one of our packages fails the check,
# one against another version or a withdrawn one does not, nor does one that was looked at.
set -eu
top=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
trap 'exit 1' INT TERM HUP
bad=0
mkdir -p "$W/tools/ironrdp" "$W/console/internal/webterm/screen/src/vendor" "$W/list"
cp "$top/tools/check-screen-advisories.py" "$top/tools/build-novnc.sh" "$W/tools/"
cp "$top/tools/ironrdp/Cargo.lock" "$W/tools/ironrdp/"
cp "$top/console/internal/webterm/screen/src/vendor/README.md" "$W/console/internal/webterm/screen/src/vendor/"
: > "$W/tools/screen-advisories-known"

record() { # FILE ECOSYSTEM NAME EVENTS [MORE]
    printf '{"id":"%s","summary":"made up"%s,"affected":[{"package":{"ecosystem":"%s","name":"%s"},"ranges":[{"type":"SEMVER","events":[%s]}]}]}' \
        "$1" "${5:-}" "$2" "$3" "$4" > "$W/list/$1.json"
}
want() { # RC TEXT WHAT
    rc=0
    out=$(python3 "$W/tools/check-screen-advisories.py" --list "$W/list" 2>&1) || rc=$?
    if [ "$rc" = "$1" ] && printf '%s\n' "$out" | grep -q -- "$2"; then echo "ok   $3"; else echo "FAIL $3: rc $rc: $out"; bad=1; fi
    rm -f "$W"/list/*
}
want 1 "the list is empty" "an empty list is not a passed check"
record X-1 crates.io ironrdp-pdu '{"introduced":"0.0.0-0"},{"fixed":"0.12.1"}'
want 1 "FOUND X-1 ironrdp-pdu 0.12.0" "a crate of ours"
record X-2 npm @novnc/novnc '{"introduced":"0"},{"last_affected":"1.7.0"}'
want 1 "FOUND X-2 @novnc/novnc 1.7.0" "noVNC"
record X-3 npm pako '{"introduced":"0"}'
want 1 "FOUND X-3 pako" "pako in it"
record X-4 crates.io ironrdp-pdu '{"introduced":"0"},{"fixed":"0.12.0"},{"introduced":"0.12.1-rc.1"}'
record X-5 crates.io ironrdp-pdu '{"introduced":"0"}' ',"withdrawn":"2026-01-01T00:00:00Z"'
record X-6 npm ironrdp-pdu '{"introduced":"0"}'
want 0 "against 3 advisories: 0 not looked at" "repaired before, withdrawn, another's name"
record X-7 crates.io ironrdp-pdu '{"introduced":"0"}' ',"aliases":["CVE-0-1"]'
echo "CVE-0-1 ironrdp-pdu 0.12.0 that part is left out" > "$W/tools/screen-advisories-known"
want 0 "known X-7 .*(that part is left out)" "one that was looked at"
record X-8 crates.io ironrdp-pdu '{"introduced":"0"}' ',"aliases":["CVE-0-1"]'
echo "CVE-0-1 ironrdp-pdu 0.11.0 that part is left out" > "$W/tools/screen-advisories-known"
want 1 "FOUND X-8" "looked at with another version: again"
record X-9 crates.io ironrdp-pdu '{"introduced":"0"},{"fixed":"0.12.1"}'
sed -i s/SEMVER/ECOSYSTEM/ "$W/list/X-9.json"
want 1 "FOUND X-9 ironrdp-pdu" "a range of the other name"
record X-10 crates.io ironrdp-pdu '{"introduced":"0"}'
sed -i s/SEMVER/GIT/ "$W/list/X-10.json"
want 1 "FOUND X-10 .*names no versions" "one that names no versions is not passed over"
exit $bad
