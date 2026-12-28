#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build a second kernel, for QEMU's Malta board, from the pinned kernel sources.
#
# QEMU has no Au1500 machine, so the con-ng kernel itself cannot run in emulation. This
# kernel exists only so that the checks (A15, A17, A32) can boot the build's system on an
# emulated MIPS32 release 1 CPU and log in on ttyS1 before the image goes on the card.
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
# For the card scenarios (checks A17, A32): a disk on the Malta board's IDE controller, QEMU's
# default network card, seccomp filters (the SSH server's sandbox), and the card's
# filesystems as the con-ng kernel has them (linux.fragment): SquashFS with zstd for the
# system, ext4 for the settings and, in place of an ext2 driver, for the ext2 of before and
# the vendor's (EXT4_USE_FOR_EXT2, which needs EXT2_FS off), and the loop device the
# settings are reached through on the first card layout. All built in: /init mounts the
# system from the copy in RAM. malta_defconfig has some of them; all are named here so that
# a kernel update cannot drop one unnoticed.
scripts/config -e ATA_PIIX -e BLK_DEV_SD -e PCNET32 -e SECCOMP -e SECCOMP_FILTER \
    -d EXT2_FS -e EXT4_FS -e EXT4_USE_FOR_EXT2 -e SQUASHFS -e SQUASHFS_ZSTD -e BLK_DEV_LOOP
m olddefconfig > /dev/null
for want_opt in CONFIG_CPU_MIPS32_R1=y CONFIG_CPU_LITTLE_ENDIAN=y CONFIG_BLK_DEV_INITRD=y \
        CONFIG_DEVTMPFS=y CONFIG_SERIAL_8250_CONSOLE=y CONFIG_ATA_PIIX=y CONFIG_BLK_DEV_SD=y \
        CONFIG_EXT4_FS=y CONFIG_EXT4_USE_FOR_EXT2=y CONFIG_SQUASHFS=y CONFIG_SQUASHFS_ZSTD=y \
        CONFIG_BLK_DEV_LOOP=y CONFIG_PCNET32=y CONFIG_SECCOMP_FILTER=y; do
    grep -qx "$want_opt" .config || { echo "build-emu-kernel: configuration lacks $want_opt" >&2; exit 1; }
done
if grep -q '^CONFIG_EXT2_FS=' .config; then echo "build-emu-kernel: the configuration has an ext2 driver" >&2; exit 1; fi
m -j"$(nproc)" vmlinux > build.log 2>&1 || { tail -30 build.log >&2; exit 1; }
echo "$want" > "$stamp"
echo "emulation kernel built: $dest/vmlinux ($(cat include/config/kernel.release))"
