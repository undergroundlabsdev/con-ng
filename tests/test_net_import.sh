#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# net-import: on the first start after the installer, the stock firmware's network settings
# it left (import/network.json on the state) become the unit's: checked by the service's own
# loader (con-consoled network-files), then root's confirmed copy and the service's file,
# applied at once with no trial. Never over settings the unit has; a file that does not
# load is set aside.
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
script=$here/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/net-import
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
sh -n "$script" || fail "the script does not parse"
mkdir -p "$T/bin" "$T/lib/con-ng/import" "$T/lib/con-ng/console"
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\n[ "$1" = -state ] && [ -n "$2" ] && [ "$3" = network-files ] || { echo usage >&2; exit 2; }\ngrep -q bad "$4" && { echo "not network settings" >&2; exit 1; }\nexit 0\n' "$T" > "$T/bin/consoled"
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"
chmod +x "$T/bin/"*
run() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/lib/con-ng/console" \
    CON_NG_NET_GOOD="$T/lib/con-ng/network.good.json" CON_NG_NET_IMPORT_OWNER="$(id -u):$(id -g)" sh "$script" > /dev/null 2>&1; }
imp=$T/lib/con-ng/import/network.json
run; [ -s "$T/calls" ] && fail "no import: something was done: $(cat "$T/calls")"
printf '{"hostname":"stock-unit","eth0":{"mode":"static","address":"192.0.2.10/24","gateway":"192.0.2.1"},"eth1":{"mode":"off"},"trial":"stock"}\n' > "$imp"
run
cmp -s "$T/lib/con-ng/network.good.json" "$T/lib/con-ng/console/network.json" || fail "the two copies differ"
grep -q stock-unit "$T/lib/con-ng/network.good.json" || fail "not taken: $(cat "$T/calls")"
[ "$(stat -c %a "$T/lib/con-ng/console/network.json")" = 600 ] || fail "the service's file is not private"
[ -e "$imp" ] && fail "the import was left to be taken again"
[ -f "$imp.done" ] || fail "no record of the import"
grep -q "^logger .*stock firmware" "$T/calls" || fail "not logged: $(cat "$T/calls")"
# Settings the unit has: never replaced.
echo '{"hostname":"other"}' > "$imp"; run
grep -q stock-unit "$T/lib/con-ng/console/network.json" || fail "replaced settings the unit had"
[ -f "$imp.ignored" ] || fail "an import over settings: not set aside"
# A file that does not load: set aside, nothing changed.
rm -f "$T/lib/con-ng/network.good.json" "$T/lib/con-ng/console/network.json"
echo '{"bad":1}' > "$imp"; run
[ -e "$T/lib/con-ng/console/network.json" ] && fail "a bad file was taken"
[ -f "$imp.refused" ] || fail "a bad file: not set aside"
# A link the service's account left where its file goes (dangling, so the guard lets the
# import in): replaced by the file, and what it pointed at is not touched.
rm -f "$T/lib/con-ng/network.good.json" "$imp.refused"
echo keep > "$T/roots"; chmod 644 "$T/roots"; rm "$T/roots"
ln -s "$T/roots" "$T/lib/con-ng/console/network.json"
printf '{"hostname":"stock-unit"}\n' > "$imp"; run
[ -L "$T/lib/con-ng/console/network.json" ] && fail "the link was left in place of the service's file"
grep -q stock-unit "$T/lib/con-ng/console/network.json" || fail "a link in the way: not taken: $(cat "$T/calls")"
[ -e "$T/roots" ] && fail "the file the link pointed at was made"
[ -e "$T/lib/con-ng/.network.json.new" ] && fail "the temporary copy was left"
echo PASS
