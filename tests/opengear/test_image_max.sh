#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear's flash as several files know it: the kernel's partitions (patch 0014) are the measure,
# and the largest image in con-flash, con-second, fwhelper.h, the web page and imagebin_check.py is
# the image partition; con-flash, con-second and con-key have the partitions' places right; and what
# con-flash may write ends where the master key begins.
cd "$(dirname "$0")/../.." || exit 2
B=br-external/board/opengear-im42xx
P=$B/linux-patches/0014-arm-ks8695-im42xx-nor-flash-partitions.patch
CF=$B/rootfs-overlay/usr/sbin/con-flash
bad=0
fail() { echo "FAIL: $*"; bad=1; }
# part NAME: its offset and size in the patch's table.
part() {
    awk -v n="\"$1\"," '$0 ~ /og_im42xx_flash_parts\[\] = / { on = 1 } on && $NF == n { f = 1 } on && f && /\.offset/ { o = $NF } on && f && /\.size/ { print o, $NF; exit }' "$P" |
        tr -d , | sed 's/SZ_128K/0x20000/; s/SZ_256K/0x40000/; s/SZ_2M/0x200000/'
}
num() { case "$1" in "" | *[!0-9a-fA-Fx]*) echo none ;; *) echo $(($1)) ;; esac; }
is() { # is WHAT GOT WANT
    [ "$(num "$2")" = "$(num "$3")" ] && [ "$(num "$2")" != none ] || fail "$1 is '$2', not '$3'"
}
set -- $(part con-ng-image); image=$1 max=$2
set -- $(part con-ng-key); key=$1 klen=$2
set -- $(part con-ng-bootrec); rec=$1 rlen=$2
is "the image partition's end" "$(num $((image + max)))" "$key"
is "the key partition's end" "$(num $((key + klen)))" "$rec"
is "the boot record's end" "$(num $((rec + rlen)))" 0xfe0000
grep -q "{ \"con-ng-image\", $max }," "$P" || fail "the kernel's self-check has another size of con-ng-image"

is "con-flash's IMAGE_MAX" "$(sed -n 's/^IMAGE_MAX=\$((\(0x[0-9a-f]*\))).*/\1/p' "$CF")" "$max"
is "con-flash's WRITE_END" "$(sed -n 's/^WRITE_END=\$((\(0x[0-9a-f]*\))).*/\1/p' "$CF")" "$key"
is "con-flash's image partition" "$(sed -n 's/^    con-ng-image) echo \$((0x240000)) \$((\(0x[0-9a-f]*\))) ;;$/\1/p' "$CF")" "$max"
c=console-c/src/con-second.c
is "con-second's IMAGE_SIZE" "$(sed -n 's/^#define IMAGE_SIZE \(0x[0-9a-f]*\)L.*/\1/p' $c)" "$max"
is "con-second's image partition" "$(sed -n 's/^static.* image_part = {"con-ng-image", \(0x[0-9a-f]*\)L, IMAGE_SIZE};$/\1/p' $c)" "$image"
is "con-second's record" "$(sed -n 's/^static.* record_part = {"con-ng-bootrec", \(0x[0-9a-f]*\)L, BOOTREC_BLOCK};$/\1/p' $c)" "$rec"
is "fwhelper.h's FW_IMAGE_MAX" "$(sed -n 's/^#define FW_IMAGE_MAX \(0x[0-9a-f]*\)$/\1/p' console-c/src/fwhelper.h)" "$max"
is "the web page's largest image" "$(sed -n 's/^ *if (size > (copies ? [0-9]* : \([0-9]*\))) return "it is too big for this unit.s flash";$/\1/p' console/internal/webterm/term/logic.js)" "$max"
is "imagebin_check.py's FLASH_IMAGE_SIZE" "$(sed -n 's/^FLASH_IMAGE_SIZE = \(0x[0-9A-F]*\)$/\1/p' tests/opengear/imagebin_check.py)" "$max"
[ "$bad" = 0 ] && echo "PASS: the image partition's size, the same everywhere ($((max)) bytes)" || exit 1
