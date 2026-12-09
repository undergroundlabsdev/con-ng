#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Write a kernel image to the SLC16's bank 2 kernel partition: partition 6 of the original
# 256 MB CompactFlash card, in the USB card reader. It writes nothing else.
#
# Usage: sudo tools/card-write.sh [--yes] IMAGE PARTITION_DEVICE
#
#   IMAGE             a uImage, such as out/uImage-uncompressed. A saved copy of partition 6
#                     (local/live/parts/p6.img) puts the stock bank 2 kernel back.
#   PARTITION_DEVICE  partition 6 of the card as the reader shows it, such as /dev/sdb6
#   --yes             do not ask before writing
#
# That card is the only one known to boot this SLC, and the reader shows every card as the
# same device name. So this refuses, before writing anything, unless all of this holds:
#   1. the target is partition 6 of a disk named sdX;
#   2. the disk has exactly the original card's size and partition layout;
#   3. nothing on the disk is mounted;
#   4. the image is a valid MIPS kernel uImage for load address 0x80100000 that fits;
#   5. you answer "y" (or gave --yes).
# After writing it reads the partition back and compares it with the image.
#
# For tests, CON_NG_SYSFS and CON_NG_MOUNTS replace /sys and /proc/mounts; when CON_NG_SYSFS
# is set, a plain file is accepted in place of the block device.
set -eu

SYS=${CON_NG_SYSFS:-/sys}
MOUNTS=${CON_NG_MOUNTS:-/proc/mounts}
here=$(cd "$(dirname "$0")" && pwd)

DISK_SECTORS=501760
MAX_IMAGE=8372224          # partition 6: 16352 sectors
LOAD_ADDRESS=0x80100000

refuse() {
    echo "card-write: REFUSED: $*" >&2
    echo "card-write: nothing was written" >&2
    exit 1
}

yes=no
if [ "${1:-}" = --yes ]; then yes=yes; shift; fi
if [ $# -ne 2 ]; then
    sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
fi
image=$1
part=$2

# 1. The target is partition 6 of a disk.
name=$(basename "$part")
case "$name" in
sd[a-z]6) disk=${name%6} ;;
*) refuse "$part is not partition 6 of a card in the reader (expected a name like /dev/sdb6)" ;;
esac
if [ -n "${CON_NG_SYSFS:-}" ]; then
    [ -f "$part" ] || refuse "$part does not exist"
else
    [ -b "$part" ] || refuse "$part is not a block device"
    # The device node must be the kernel's partition of that name, not a stray node.
    want=$(cat "$SYS/class/block/$name/dev" 2>/dev/null || echo missing)
    got=$(stat -c '%Hr:%Lr' "$part")
    [ "$got" = "$want" ] || refuse "$part is device $got, but the kernel's $name is $want"
fi

# 2. The disk is the original card: same size, same partition layout.
value() { cat "$SYS/class/block/$1/$2" 2>/dev/null || echo missing; }
got=$(value "$disk" size)
[ "$got" = "$DISK_SECTORS" ] ||
    refuse "$disk has $got sectors; the SLC16's card has $DISK_SECTORS (245 MB). Wrong card, or wrong disk?"
while read -r n start size; do
    gs=$(value "$disk$n" start)
    gz=$(value "$disk$n" size)
    if [ "$gs" != "$start" ] || [ "$gz" != "$size" ]; then
        refuse "partition $n starts at sector $gs with $gz sectors; the SLC16's card has $start and $size"
    fi
done <<EOF
1 32 143328
2 143360 184320
3 327680 14336
5 342048 143328
6 485408 16352
EOF

# 3. Nothing on the disk is mounted.
mounted=$(grep -E "^/dev/$disk[0-9]* " "$MOUNTS" | cut -d' ' -f1 | tr '\n' ' ' || true)
[ -z "$mounted" ] || refuse "${mounted}is mounted; unmount it first"

# 4. The image is a kernel this SLC can load, and it fits.
[ -f "$image" ] || refuse "$image is not a file"
isize=$(stat -c %s "$image")
[ "$isize" -le "$MAX_IMAGE" ] || refuse "$image is $isize bytes; partition 6 holds $MAX_IMAGE"
info=$(python3 -I "$here/uimage_info.py" "$image" 2>&1) || refuse "$image is not a valid uImage ($info)"
field() { echo "$info" | sed -n "s/^$1=//p"; }
[ "$(field arch)" = mips ] || refuse "$image is for architecture '$(field arch)', not mips"
[ "$(field type)" = kernel ] || refuse "$image is of type '$(field type)', not a kernel"
[ "$(field load)" = "$LOAD_ADDRESS" ] ||
    refuse "$image loads at $(field load); the SLC16 needs $LOAD_ADDRESS"

# 5. Say what is about to happen, and ask.
echo "Image:  $image"
echo "        \"$(field name)\", built $(field time_utc) UTC, $isize bytes, compression: $(field comp)"
echo "Target: $part (partition 6, the bank 2 kernel, of the $DISK_SECTORS-sector card)"
if [ "$yes" != yes ]; then
    printf 'Write the image to %s? [y/N] ' "$part"
    read -r answer || answer=
    case "$answer" in
    y | Y | yes) ;;
    *) refuse "not confirmed" ;;
    esac
fi

# 6. Write, flush to the card, read back from the card, compare.
if ! dd if="$image" of="$part" bs=64k conv=fsync,notrunc status=none; then
    echo "card-write: WRITE FAILED. Partition 6 may hold part of an image: do not boot bank 2" >&2
    echo "card-write: until a write succeeds." >&2
    exit 1
fi
sync
if [ -b "$part" ]; then blockdev --flushbufs "$part"; fi
if cmp -s -n "$isize" "$image" "$part"; then
    echo "written and verified: $isize bytes on $part"
else
    echo "card-write: VERIFY FAILED: $part does not read back as the image. Do not boot bank 2;" >&2
    echo "card-write: write again, and if it fails again the card or the reader has a problem." >&2
    exit 1
fi
