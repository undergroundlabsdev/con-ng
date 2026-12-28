#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The whole image in qemu with the unit's memory, every port log full, with and without an
# encrypted UPS (con-ups-tls) and the safe shutdown on: eight terminals (four on the web, four over
# SSH), nothing killed, the UPS read all the while, and a low battery seen with all of them open
# (tests/opengear/ups_memory.py). On the build VM, after make opengear-build; 15 to 40 minutes.
# Every listener is on 127.0.0.1.
#
#   sh tests/opengear/test_ups_memory.sh OUT
#
# QEMU, QEMU_ARGS: the emulator and arguments it needs, if qemu-system-arm is not installed.
# KERNEL: where the test's kernel is kept (default OUT/ups-kernel; about 1 GB, made if need be).
# GO: a Go for a test mothership, which the unit then joins; without one that is left out, and said.
# OVER: a folder of files laid over the image's, to try programs before there is an image of them.
set -eu
out=$(cd "${1:?usage: test_ups_memory.sh OUT}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
command -v "${QEMU:-qemu-system-arm}" > /dev/null || { echo "FAIL: no ${QEMU:-qemu-system-arm} (set QEMU)"; exit 1; }
for p in nc ssh setsid openssl cpio xz; do command -v $p > /dev/null || { echo "FAIL: no $p"; exit 1; }; done
[ -n "${OVER:-}" ] || [ -x "$out/target/usr/lib/con-ng/con-ups-tls" ] || { echo "FAIL: this image has no con-ups-tls"; exit 1; }
cross=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && cross=${c%gcc} && break; done
[ -n "$cross" ] || { echo "FAIL: no cross compiler in $out/host/bin"; exit 1; }
options=$(sed -n 's/^CONFIG_INITRAMFS_OPTIONS="\(.*\)"$/\1/p' "$out/build/linux-custom/.config")
[ -n "$options" ] || { echo "FAIL: the image's kernel has no CONFIG_INITRAMFS_OPTIONS"; exit 1; }
kernel=${KERNEL:-$out/ups-kernel}
MORE='CONFIG_PCI=y
CONFIG_PCI_VERSATILE=y
CONFIG_NETDEVICES=y
CONFIG_ETHERNET=y
CONFIG_GPIOLIB=y
CONFIG_NET_VENDOR_SMSC=y
CONFIG_SMC91X=y
CONFIG_DUMMY=y
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_PCI=y
CONFIG_SERIAL_8250_NR_UARTS=64
CONFIG_SERIAL_8250_RUNTIME_UARTS=64
CONFIG_PROC_PAGE_MONITOR=y' sh "$here/boot_kernel.sh" "$out/dl/linux-5.3.18-con-ng-og.tar.xz" "$kernel" "$cross" "$options"
exec python3 -B "$here/ups_memory.py" "$out/images/image.bin" "$kernel/arch/arm/boot/zImage" "$kernel/arch/arm/boot/dts/versatile-pb.dtb"
