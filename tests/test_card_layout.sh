#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of usr/lib/con-ng/card-layout: the card's layout from the kernel's partition
# table only. Run from the repository root.
set -u
tool=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/card-layout
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
table() { rm -rf "$T/sys"; echo "$1" | while read -r n s z; do [ -n "$n" ] || continue; mkdir -p "$T/sys/class/block/sda$n"; echo "$s" > "$T/sys/class/block/sda$n/start"; echo "$z" > "$T/sys/class/block/sda$n/size"; done; }
is() { got=$(CON_NG_SYSFS="$T/sys" sh "$tool"); [ "$got" = "$1" ] || fail "$2: '$got', want '$1'"; }
table "1 32 143328
2 143360 184320
3 327680 14336
5 342048 143328
6 485408 16352"; is old "the stock layout"
table "1 32 131040
2 131072 163840
3 294912 32768
5 327712 131040
6 458784 32768"; is new "the layout of 2026-12-04"
table "1 32 131040
2 131072 661504
3 792576 32768
5 825376 131040
6 956448 32768"; is new "the 512 MB card's (the installer's)"
table "1 2048 500000"; is other "another disk"
table ""; is other "no card"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
