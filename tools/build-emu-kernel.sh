#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build a second kernel, for QEMU's Malta board, from the pinned kernel sources.
#
# QEMU has no Au1500 machine, so the con-ng kernel itself cannot run in emulation. This
# kernel exists only so that check A15 can boot the build's root filesystem on an emulated
# MIPS32 release 1 CPU and log in on ttyS1 before the image goes on the card.
#
# Usage: build-emu-kernel.sh KERNEL_TARBALL DEST_DIR CROSS_PREFIX
#
# Leaves DEST_DIR/vmlinux. Does nothing if DEST_DIR already holds a kernel built by this
# version of the script from this tarball.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 KERNEL_TARBALL DEST_DIR CROSS_PREFIX" >&2; exit 2; }
tarball=$1 dest=$2 cross=$3

[ -f "$tarball" ] || { echo "build-emu-kernel: $tarball not found (run the main build first)" >&2; exit 1; }
[ -x "${cross}gcc" ] || { echo "build-emu-kernel: no compiler at ${cross}gcc (run the main build first)" >&2; exit 1; }

stamp=$dest/.built-from
want="$(sha256sum < "$tarball" | cut -d' ' -f1) $(sha256sum < "$0" | cut -d' ' -f1)"
if [ -f "$dest/vmlinux" ] && [ "$(cat "$stamp" 2>/dev/null)" = "$want" ]; then
    echo "emulation kernel is up to date: $dest/vmlinux"
    exit 0
fi

rm -rf "$dest"
mkdir -p "$dest"
tar -xf "$tarball" -C "$dest" --strip-components=1
cd "$dest"
m() { make ARCH=mips CROSS_COMPILE="$cross" "$@"; }

m malta_defconfig > /dev/null
# The Au1500's CPU class: MIPS32 release 1 (malta_defconfig is little-endian release 2).
# Its own release name, so a log can never be mistaken for the con-ng kernel's.
scripts/config -d CPU_MIPS32_R2 -e CPU_MIPS32_R1 --set-str LOCALVERSION -emu
m olddefconfig > /dev/null
# For the card scenario (check A17): a disk on the Malta board's IDE controller, ext2, QEMU's
# default network card, and seccomp filters (the SSH server's sandbox). malta_defconfig has
# them; they are named here so that a kernel update cannot drop one unnoticed.
scripts/config -e ATA_PIIX -e BLK_DEV_SD -e EXT2_FS -e PCNET32 -e SECCOMP -e SECCOMP_FILTER
m olddefconfig > /dev/null
for want_opt in CONFIG_CPU_MIPS32_R1=y CONFIG_CPU_LITTLE_ENDIAN=y CONFIG_BLK_DEV_INITRD=y \
        CONFIG_DEVTMPFS=y CONFIG_SERIAL_8250_CONSOLE=y CONFIG_ATA_PIIX=y CONFIG_BLK_DEV_SD=y \
        CONFIG_EXT2_FS=y CONFIG_PCNET32=y CONFIG_SECCOMP_FILTER=y; do
    grep -qx "$want_opt" .config || { echo "build-emu-kernel: configuration lacks $want_opt" >&2; exit 1; }
done
m -j"$(nproc)" vmlinux > build.log 2>&1 || { tail -30 build.log >&2; exit 1; }
echo "$want" > "$stamp"
echo "emulation kernel built: $dest/vmlinux ($(cat include/config/kernel.release))"
