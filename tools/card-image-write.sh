#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Write a whole card image (tools/make-card.sh) to the SLC16's internal CF card, in a USB
# card reader, as root on the machine the reader is attached to.
#
# Usage: card-image-write.sh [-y] IMAGE DISK SHA256
#
# It refuses, before writing anything, unless all of this holds:
#   - DISK is a whole disk (/dev/sdX), removable, on USB, of exactly 501,760 sectors;
#   - none of its partitions is mounted;
#   - its partition table now is one of the SLC16 card's two known layouts (the stock one or
#     the layout of 2026-12-04): it is that card, not another disk;
#   - IMAGE is 501,760 sectors and has the SHA-256 given.
# It asks for "write" to be typed unless -y. It writes the image, flushes, reads the whole
# card back and compares. Keep a copy of the card made before (dd) until the unit has started
# from the new one.
#
# For tests, CON_NG_SYSFS and CON_NG_MOUNTS replace /sys and /proc/mounts, and a plain file is
# accepted as DISK.
set -eu

yes=no
[ "${1:-}" = -y ] && { yes=yes; shift; }
[ $# -eq 3 ] || { echo "usage: card-image-write.sh [-y] IMAGE DISK SHA256" >&2; exit 2; }
img=$1 disk=$2 want=$3
SYS=${CON_NG_SYSFS:-/sys}
MOUNTS=${CON_NG_MOUNTS:-/proc/mounts}
SECTORS=501760
refuse() { echo "card-image-write: REFUSED: $*" >&2; echo "card-image-write: nothing was written" >&2; exit 1; }

name=${disk##*/}
check() {
    case "$name" in sd[a-z]) ;; *) refuse "$disk is not a whole disk (/dev/sdX)" ;; esac
    b=$SYS/block/$name
    [ -d "$b" ] || refuse "no such disk: $disk"
    if [ -z "${CON_NG_SYSFS:-}" ]; then
        [ "$disk" = "/dev/$name" ] || refuse "say the disk as /dev/$name"
        [ -b "$disk" ] || refuse "$disk is not a block device"
        got=$(ls -lL "$disk" | sed -n 's/^b[^,]* \([0-9][0-9]*\), *\([0-9][0-9]*\) .*/\1:\2/p')
        [ "$got" = "$(cat "$b/dev" 2> /dev/null)" ] || refuse "$disk is device $got, not the kernel's $name"
    fi
    [ "$(cat "$b/removable" 2> /dev/null)" = 1 ] || refuse "$disk is not removable"
    case "$(readlink -f "$b/device" 2> /dev/null)" in */usb*) ;; *) refuse "$disk is not on USB" ;; esac
    [ "$(cat "$b/size" 2> /dev/null)" = $SECTORS ] || refuse "$disk has $(cat "$b/size" 2> /dev/null) sectors, not the card's $SECTORS"
    if grep -q "^/dev/$name" "$MOUNTS" 2> /dev/null; then refuse "a partition of $disk is mounted"; fi
    if grep -q "^/dev/$name" /proc/swaps 2> /dev/null; then refuse "a partition of $disk is in use as swap"; fi
    table=$(for p in 1 2 3 5 6; do echo "$p $(cat "$b/$name$p/start" 2> /dev/null) $(cat "$b/$name$p/size" 2> /dev/null)"; done | tr '\n' ' ')
    case "$table" in
    "1 32 143328 2 143360 184320 3 327680 14336 5 342048 143328 6 485408 16352 ") was=stock ;;
    "1 32 131040 2 131072 163840 3 294912 32768 5 327712 131040 6 458784 32768 ") was=new ;;
    *) refuse "$disk's partition table is not one of the SLC16 card's layouts: $table" ;;
    esac
}
check
[ -f "$img" ] || refuse "no image $img"
[ "$(wc -c < "$img")" = $((SECTORS * 512)) ] || refuse "$img is not a whole card image ($((SECTORS * 512)) bytes)"
got=$(sha256sum < "$img" | cut -d' ' -f1)
[ "$got" = "$want" ] || refuse "$img has SHA-256 $got, not $want"
echo "Target: $disk, $SECTORS sectors, the SLC16 card ($was layout now). Everything on it is replaced."
if [ "$yes" != yes ]; then
    printf 'Type write to go on: '
    read -r answer
    [ "$answer" = write ] || refuse "not confirmed"
    check # again: the card in the reader may have been changed while the question waited
fi
dd if="$img" of="$disk" bs=1M conv=fsync,notrunc status=none || { echo "card-image-write: WRITE FAILED" >&2; exit 1; }
sync
[ -n "${CON_NG_SYSFS:-}" ] || blockdev --flushbufs "$disk" 2> /dev/null || true
[ -n "${CON_NG_SYSFS:-}" ] || echo 3 > /proc/sys/vm/drop_caches 2> /dev/null || true
back=$(head -c $((SECTORS * 512)) "$disk" | sha256sum | cut -d' ' -f1)
[ "$back" = "$want" ] || { echo "card-image-write: VERIFY FAILED: the card reads back as $back" >&2; exit 1; }
echo "written and verified: $disk is $img ($want)"
