#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of udhcpc's hook (br-external/board/con-ng/rootfs-overlay/usr/share/udhcpc/
# default.script.d/con-ng-ntp): the time servers DHCP offers are kept for console-sync, per
# socket, and forgotten when the lease goes. Run from the repository root.
set -u
hook=$PWD/br-external/board/con-ng/rootfs-overlay/usr/share/udhcpc/default.script.d/con-ng-ntp
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$hook" || fail "the hook does not parse"
run() { CON_NG_RUN="$T" interface=eth0 ntpsrv="$2" sh "$hook" "$1"; }
run bound "192.0.2.5 192.0.2.6"
[ "$(cat "$T/ntp-dhcp.eth0" 2>/dev/null)" = "192.0.2.5
192.0.2.6" ] || fail "bound: '$(cat "$T/ntp-dhcp.eth0" 2>/dev/null)'"
run renew "192.0.2.7"
[ "$(cat "$T/ntp-dhcp.eth0")" = "192.0.2.7" ] || fail "renew: '$(cat "$T/ntp-dhcp.eth0")'"
run renew ""
[ -s "$T/ntp-dhcp.eth0" ] && fail "a lease with no time servers kept the old ones"
run bound "192.0.2.8"; run deconfig ""
[ -f "$T/ntp-dhcp.eth0" ] && fail "deconfig: the servers were kept"
run bound "1.2.3.4;reboot"
grep -q reboot "$T/ntp-dhcp.eth0" 2>/dev/null && fail "a server that is not an address or a name was kept"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
