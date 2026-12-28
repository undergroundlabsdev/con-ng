#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# A unit's kernel for one of QEMU's boards: the unit's own source and configuration, with that
# board's hardware in place of the unit's. For the tests that ask the real kernel what it does
# (net_join_qemu.py). Nothing of the unit's output tree is changed.
#
#   qemu-unit-kernel.sh og|slc TARBALL CONFIG CROSS DEST [scripts/config options...]
#
# TARBALL, CONFIG: the unit's kernel source and .config (OUT/build/linux-custom/.config). CROSS: the
# toolchain's prefix. The options are added last. Leaves
# DEST/vmlinux (slc) or DEST/arch/arm/boot/zImage and versatile-pb.dtb (og), and the modules in
# DEST/inst. DEST is made new.
set -eu
[ $# -ge 5 ] || { sed -n 's/^#   //p' "$0" >&2; exit 2; }
unit=$1 tarball=$2 config=$3 cross=$4 dest=$5
shift 5
overlay=$(cd "$(dirname "$0")/.." && pwd)/br-external/board/opengear-im42xx/linux-overlay
rm -rf "$dest"
mkdir -p "$dest"
tar -xf "$tarball" -C "$dest" --strip-components=1
cp "$config" "$dest/.config"
cd "$dest"
set_() { scripts/config "$@"; }
set_ --set-str INITRAMFS_SOURCE "" -d MODULE_SIG -m BONDING -e NETDEVICES -e ETHERNET -e PCI
case $unit in
slc) # Malta. PCI_QUIRKS: its interrupts are routed in one.
    arch=mips targets="vmlinux modules"
    set_ -d MIPS_ALCHEMY -d MIPS_X15 -e MIPS_MALTA -e CPU_MIPS32_R1 -d CPU_MIPS32_R2 -e CPU_LITTLE_ENDIAN -e PCI_QUIRKS \
        -e SERIAL_8250 -e SERIAL_8250_CONSOLE -e SERIAL_8250_PCI -e POWER_RESET -e POWER_RESET_PIIX4_POWEROFF \
        -e POWER_RESET_SYSCON -e NET_VENDOR_INTEL -e E1000 ;;
og) # Versatile PB
    arch=arm targets="zImage versatile-pb.dtb modules"
    [ ! -d "$overlay" ] || cp -a "$overlay/." .
    set_ -d ARCH_KS8695 -e ARCH_MULTIPLATFORM -e ARCH_MULTI_V5 -d ARCH_MULTI_V7 -e ARCH_VERSATILE -e AEABI -e ATAGS -e USE_OF \
        -e SERIAL_AMBA_PL011 -e SERIAL_AMBA_PL011_CONSOLE -e POWER_RESET -e POWER_RESET_VERSATILE -e MFD_SYSCON \
        -e PCI_VERSATILE -e NET_VENDOR_AMD -e PCNET32 -e MII -d DEBUG_LL -d EARLY_PRINTK --set-str CMDLINE "" ;;
*) echo "qemu-unit-kernel: og or slc" >&2; exit 2 ;;
esac
[ $# = 0 ] || set_ "$@"
m() { env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make -s ARCH=$arch CROSS_COMPILE="$cross" "$@"; }
m olddefconfig
# shellcheck disable=SC2086
m -j"$(nproc)" $targets
m INSTALL_MOD_PATH="$PWD/inst" INSTALL_MOD_STRIP=1 modules_install
echo "qemu-unit-kernel: $dest"
