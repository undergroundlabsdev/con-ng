#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The card layout of 2026-12-04 in emulation (check A32): this system on both banks, the
# state on partition 2.
#
# Usage: emu_newcard_scenario.sh OUT_DIR EMU_KERNEL WORK_DIR
#
# Makes a card with tools/make-card.sh (this build's root filesystem with a console login,
# its kernel, a made-up FPGA design file, a host key made here, a new state) and boots it
# twice in QEMU, as U-Boot would start each bank (the emulation kernel is not the X15's, so
# x15.bank is given directly; on the unit the board code makes it from U-Boot's root=):
#   1. bank 2: the root is partition 5, the state partition 2, the FPGA design file is
#      found there, the host key is the one put in; bank 1's kernel and root filesystem are
#      written with con-update kernel1 and rootfs1, and the running bank is refused;
#   2. bank 1: the root is partition 1, the state partition 2, the same host key.
# Then, on the host: the partition table is the new layout and partition 3 starts with the
# kernel. Prints "scenario ok" or the first thing that went wrong.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 OUT_DIR EMU_KERNEL WORK_DIR" >&2; exit 2; }
out=$1 kernel=$2 work=$3
repo=$(cd "$(dirname "$0")/.." && pwd)
images=$out/images
die() { echo "scenario FAILED: $*"; exit 1; }
H=$out/host/sbin

mkdir -p "$work"
debugfs=$H/debugfs
sh "$repo/tools/emu-login-images.sh" "$images" "$work" "$debugfs" || die "could not make the copies with a console login"
rootfs=$work/emu-rootfs.ext2 cpio=$work/emu-rootfs.cpio uimage=$images/uImage-uncompressed
rsize=$(stat -c %s "$rootfs"); rsha=$(sha256sum < "$rootfs" | cut -d' ' -f1)
ksize=$(stat -c %s "$uimage"); ksha=$(sha256sum < "$uimage" | cut -d' ' -f1)

rm -f "$work/hostkey" "$work/hostkey.pub"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$work/hostkey"
want_key=$(ssh-keygen -lf "$work/hostkey.pub" | awk '{print $2}')
printf 'not the design\n' > "$work/fake.jam"
card=$work/newcard.img
DEBUGFS=$debugfs E2FSCK=$H/e2fsck RESIZE2FS=$H/resize2fs MKE2FS=$H/mke2fs SFDISK=${SFDISK:-/usr/sbin/sfdisk} \
    sh "$repo/tools/make-card.sh" "$card" --rootfs "$rootfs" --kernel "$uimage" --fpga "$work/fake.jam" \
    --hostkey "$work/hostkey" > /dev/null || die "could not make the card"
# Bank 1's kernel partition empty to begin with: con-update kernel1 writes it below.
dd if=/dev/zero of="$card" bs=512 seek=294912 count=32768 conv=notrunc status=none

# Expected texts are never part of the command typed before them (the console echoes it).
cat > "$work/bank2.script" <<EOS
!login
? init: root filesystem: card
> grep ' / ' /proc/mounts
< /dev/sda5 / ext2 ro
> grep -c '^/dev/sda2 /var/lib/con-ng ' /proc/mounts | sed 's/^/state mounts: /'
< state mounts: 1
> echo "fpga status: \$(cat /run/slc-fpga.status)"
< fpga status: fpga: FAILED not the known design file (SHA-256 differs)
> head -c $ksize /dev/sdb | con-update kernel1 $ksha 2>&1 | tail -1
< con-update: written and verified: kernel1, $ksize bytes
> head -c $rsize /dev/sdc | con-update rootfs1 $rsha 2>&1 | tail -1
< con-update: written and verified: rootfs1, $rsize bytes
> head -c $rsize /dev/sdc | con-update rootfs $rsha 2>&1 | head -1
< con-update: REFUSED: the system is running from partition 5
EOS
cat > "$work/bank1.script" <<EOS
!login
? init: root filesystem: card
> grep ' / ' /proc/mounts
< /dev/sda1 / ext2 ro
> grep -c '^/dev/sda2 /var/lib/con-ng ' /proc/mounts | sed 's/^/state mounts: /'
< state mounts: 1
> head -c $rsize /dev/sdc | con-update rootfs1 $rsha 2>&1 | head -1
< con-update: REFUSED: the system is running from partition 1
EOS

python3 -I "$repo/tools/emu-boot.py" "$kernel" "$cpio" "$work/bank2.log" 900 --user emu \
    --disk "$card" --source "$uimage" --source "$rootfs" --append x15.bank=2 --script "$work/bank2.script" ||
    die "bank 2 (log: $work/bank2.log)"
python3 -I "$repo/tools/emu-boot.py" "$kernel" "$cpio" "$work/bank1.log" 900 --user emu \
    --disk "$card" --source "$uimage" --source "$rootfs" --append x15.bank=1 --script "$work/bank1.script" ||
    die "bank 1 (log: $work/bank1.log)"

key_of() { grep -a 'sshd: host key ' "$1" | tail -1 | grep -o 'SHA256:[A-Za-z0-9+/]*'; }
[ "$(key_of "$work/bank2.log")" = "$want_key" ] || die "bank 2's host key is not the one put in"
[ "$(key_of "$work/bank1.log")" = "$want_key" ] || die "bank 1's host key is not the one put in"
got=$(dd if="$card" bs=512 skip=294912 count=32768 status=none | head -c "$ksize" | sha256sum | cut -d' ' -f1)
[ "$got" = "$ksha" ] || die "partition 3 does not start with the kernel image"
table=$(${SFDISK:-/usr/sbin/sfdisk} -d "$card" 2> /dev/null | sed -n 's/^[^ ]*\([0-9]\) : start= *\([0-9]*\), size= *\([0-9]*\).*/\1 \2 \3/p' | tr '\n' ' ')
[ "$table" = "1 32 131040 2 131072 163840 3 294912 32768 4 327680 174080 5 327712 131040 6 458784 32768 " ] ||
    die "the partition table changed: $table"
rm -f "$card"
echo "scenario ok"
