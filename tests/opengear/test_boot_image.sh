#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The files of image.bin really started, in qemu, with the memory the unit has: from the flash,
# and from RAM (network recovery, a stick, the second image) with the booted image kept there.
# The kernel unpacks image.bin's own archive, and every file is compared with it; "/" is
# filled; and a start whose unpacking is cut off must give way at once (tests/opengear/boot_image.py).
# On the build VM, after make opengear-build.
#
#   sh tests/opengear/test_boot_image.sh OUT [IMAGE.BIN]
#
# QEMU, QEMU_ARGS: the emulator and arguments it needs, if qemu-system-arm is not installed.
# KERNEL: where the test's kernel is kept (default OUT/boot-kernel; about 1 GB, made if need be).
# BEFORE=yes: with the kernel's own rule for the size of "/", as it was: today's image must
# then fail the start from RAM.
set -eu
out=$(cd "${1:?usage: test_boot_image.sh OUT [IMAGE.BIN]}" && pwd)
image=${2:-$out/images/image.bin}
here=$(cd "$(dirname "$0")" && pwd)
command -v "${QEMU:-qemu-system-arm}" > /dev/null || { echo "FAIL: no ${QEMU:-qemu-system-arm} (set QEMU)"; exit 1; }
cross=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && cross=${c%gcc} && break; done
[ -n "$cross" ] || { echo "FAIL: no cross compiler in $out/host/bin"; exit 1; }
options=$(sed -n 's/^CONFIG_INITRAMFS_OPTIONS="\(.*\)"$/\1/p' "$out/build/linux-custom/.config")
[ -n "$options" ] || { echo "FAIL: the image's kernel has no CONFIG_INITRAMFS_OPTIONS"; exit 1; }
kernel=${KERNEL:-$out/boot-kernel}
sh "$here/boot_kernel.sh" "$out/dl/linux-5.3.18-con-ng-og.tar.xz" "$kernel" "$cross" "$options"
exec python3 -B "$here/boot_image.py" "$image" "$kernel/arch/arm/boot/zImage" "$kernel/arch/arm/boot/dts/versatile-pb.dtb" ${BEFORE:+--before}
