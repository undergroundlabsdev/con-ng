#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot runs this on the finished root filesystem tree ($1): the SLC's own script, then out
# with what is about the SLC's card, FPGA and boot loader. Nothing here may write to a disk by
# itself: on this board /dev/sda is whatever USB stick somebody has put in.
set -eu
target=${1:?target directory}
sh "$(dirname "$0")/../con-ng/post-build.sh" "$target"
rm -f "$target/etc/con-ng-root.old" "$target/etc/slc-ng-root" "$target/etc/slc16-root" \
    "$target/etc/init.d/S39ramnet" "$target/etc/init.d/S60fpga"
for f in card-layout choose-root fpga-load kexec-empty.dtb ram-once; do
    rm -f "$target/usr/lib/con-ng/$f"
done
rm -rf "$target/usr/share/con-ng/fpga"
for c in update net users cert crypto logcard reset settings consoled; do rm -f "$target/usr/sbin/slc-$c"; done
rm -f "$target/usr/bin/slc-attach"

# The date of the source (the commit's, as the build tree is unpacked from git), for a clock that was
# never set: /init reads it.
stat -c %Y "$0" > "$target/usr/lib/con-ng/source-date"

# con-ubi: the volumes on the flash, and the first program of a start from it (post-image.sh). Static: the installer
# takes it to a system that has none.
for cc in "$HOST_DIR"/bin/arm-buildroot-linux-*-gcc; do break; done
"$cc" -std=gnu11 -Os -Wall -Wextra -Werror -static -s -o "$target/usr/lib/con-ng/con-ubi" "$(dirname "$0")/con-ubi/con-ubi.c"
