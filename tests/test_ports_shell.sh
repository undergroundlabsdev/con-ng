#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the shell of every account but administrators'
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/ports-shell): it runs SSH's forced
# command, the port attach, and nothing else. Run from the repository root.
set -u
sh_=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/ports-shell
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$sh_" || fail "the shell does not parse"
printf '#!/bin/sh\necho "attach $*" > "%s/calls"\n' "$T" > "$T/attach"
chmod +x "$T/attach"
run() { rm -f "$T/calls"; CON_NG_ATTACH="$T/attach" sh "$sh_" "$@" > /dev/null 2>&1; }
attached() { [ "$(cat "$T/calls" 2> /dev/null)" = "attach -no-leave $1" ]; }

run -c "/usr/bin/con-attach 3"; attached 3 || fail "the forced command for port 3: $(cat "$T/calls" 2>&1)"
# Ctrl-] never leaves a session by SSH: what ssh-gate gives, and the older forms.
for n in 3 16 101 216 -ssh; do run -c "/usr/bin/con-attach -no-leave $n"; attached $n || fail "the gate's command for $n: $(cat "$T/calls" 2>&1)"; done
run -c "/usr/bin/con-attach 16"; attached 16 || fail "port 16"
for n in 101 109 110 116; do run -c "/usr/bin/con-attach $n"; attached $n || fail "the defined system at $n"; done
for n in 201 209 210 216; do run -c "/usr/bin/con-attach $n"; attached $n || fail "the USB console at $n"; done
run -c "/usr/bin/con-attach -ssh"; attached -ssh || fail "the default forced command"
for bad in "/bin/sh" "3" "-no-leave 3" "/usr/bin/con-attach -no-leave" "/usr/bin/con-attach -no-leave 3; sh" "/usr/bin/con-attach -no-leave -no-leave 3" "/usr/bin/con-attach -no-leave 3 4" "/usr/bin/con-attach -socket 3" "/usr/bin/con-attach 3; sh" "/usr/bin/con-attach 3 4" "/usr/bin/con-attach \$(id)" \
    "/usr/bin/con-attach" "/usr/bin/con-attach 0" "/usr/bin/con-attach 100" "id" \
    "/usr/bin/con-attach 117" "/usr/bin/con-attach 120" "/usr/bin/con-attach 200" "/usr/bin/con-attach 217" "/usr/bin/con-attach 220" "/usr/bin/con-attach USB-1" "/usr/bin/con-attach 2010" "/usr/bin/con-attach 1010" \
    "/usr/bin/con-attach 1016" "/usr/bin/con-attach NET-A" "/usr/bin/con-attach 101 2" "/usr/bin/con-attach 101;id" \
    "/usr/bin/con-attach 11 6"; do
    run -c "$bad"; [ -f "$T/calls" ] && fail "ran for: $bad"
done
run; [ -f "$T/calls" ] && fail "a login (no arguments) ran something"
run -c; [ -f "$T/calls" ] && fail "-c alone ran something"
run -i; [ -f "$T/calls" ] && fail "-i ran something"
run; [ $? -ne 0 ] || fail "a login was not refused"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
