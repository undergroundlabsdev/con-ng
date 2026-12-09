#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of tools/card-image-write.sh: it writes a whole card image only to the SLC16's
# card (a removable USB disk of 501,760 sectors with one of its two layouts, nothing
# mounted), only an image of that size with the hash given, only when confirmed, and reads
# it back. The disk is a sparse file and sysfs a made-up tree. Run from the repository root.
set -u
tool=$PWD/tools/card-image-write.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$tool" || fail "the tool does not parse"

B=$T/sys/block/sdz
sysfs() { # sysfs [removable] [usb|ata] [sectors] [layout]
    rm -rf "$T/sys" "$T/devices"; mkdir -p "$B" "$T/devices/pci0/usb1/1-1/host6/target6:0:0/6:0:0:0" "$T/devices/pci0/ata1/host0/target0:0:0/0:0:0:0"
    echo "${1:-1}" > "$B/removable"; echo "${3:-501760}" > "$B/size"
    if [ "${2:-usb}" = usb ]; then ln -s "$T/devices/pci0/usb1/1-1/host6/target6:0:0/6:0:0:0" "$B/device"
    else ln -s "$T/devices/pci0/ata1/host0/target0:0:0/0:0:0:0" "$B/device"; fi
    echo "${4:-1 32 143328
2 143360 184320
3 327680 14336
5 342048 143328
6 485408 16352}" | while read -r n s z; do mkdir -p "$B/sdz$n"; echo "$s" > "$B/sdz$n/start"; echo "$z" > "$B/sdz$n/size"; done
}
mkdir -p "$T/dev"
truncate -s $((501760 * 512)) "$T/img"
printf 'CARDIMAGE' | dd of="$T/img" conv=notrunc status=none
sha=$(sha256sum < "$T/img" | cut -d' ' -f1)
run() { : > "$T/dev/sdz"; printf '%s\n' "${answer:-write}" | CON_NG_SYSFS="$T/sys" CON_NG_MOUNTS="$T/mounts" sh "$tool" "$@" > "$T/out" 2>&1; rc=$?; }
written() { [ "$(head -c 9 "$T/dev/sdz")" = CARDIMAGE ]; }
: > "$T/mounts"

sysfs; run "$T/img" "$T/dev/sdz" "$sha"
[ "$rc" = 0 ] && written && grep -q 'written and verified' "$T/out" || fail "the card: rc $rc: $(cat "$T/out")"
sysfs 1 usb 501760 "1 32 131040
2 131072 163840
3 294912 32768
5 327712 131040
6 458784 32768"; run "$T/img" "$T/dev/sdz" "$sha"
[ "$rc" = 0 ] && written || fail "the card, new layout already: rc $rc: $(cat "$T/out")"
check_refused() { [ "$rc" != 0 ] && ! written && grep -q "REFUSED" "$T/out" || fail "$1: rc $rc: $(cat "$T/out")"; }
sysfs 0; run "$T/img" "$T/dev/sdz" "$sha"; check_refused "not removable"
sysfs 1 ata; run "$T/img" "$T/dev/sdz" "$sha"; check_refused "not on USB"
sysfs 1 usb 1000000; run "$T/img" "$T/dev/sdz" "$sha"; check_refused "another size"
sysfs 1 usb 501760 "1 2048 500000"; run "$T/img" "$T/dev/sdz" "$sha"; check_refused "another partition table"
sysfs; echo "/dev/sdz1 /mnt ext2 rw 0 0" > "$T/mounts"; run "$T/img" "$T/dev/sdz" "$sha"; check_refused "a partition mounted"
: > "$T/mounts"
sysfs; run "$T/img" "$T/dev/sdz" 0000000000000000000000000000000000000000000000000000000000000000; check_refused "another hash"
sysfs; answer=no; run "$T/img" "$T/dev/sdz" "$sha"; answer=; check_refused "not confirmed"
sysfs; run "$T/img" "$T/dev/sda1" "$sha"; check_refused "a partition, not a disk"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
