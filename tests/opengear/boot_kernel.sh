#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the kernel tests/opengear/test_boot_image.sh starts the image's files on: the
# Opengear's own 5.3.18 sources (the tarball the image's kernel is from), for qemu's ARM
# Versatile board, as there is no KS8695 in qemu.
#
# Usage: boot_kernel.sh TARBALL DEST CROSS_PREFIX OPTIONS
#   DEST     must not exist, or be one this script made; about 1 GB
#   OPTIONS  the image's kernel's CONFIG_INITRAMFS_OPTIONS
#   MORE     (environment) more lines of the configuration, for a test that needs more devices
set -eu
[ $# = 4 ] || { echo "usage: $0 TARBALL DEST CROSS_PREFIX OPTIONS" >&2; exit 2; }
tarball=$1 dest=$2 cross=$3 options=$4
stamp="$(sha256sum < "$tarball" | cut -d' ' -f1) $(sha256sum < "$0" | cut -d' ' -f1) $options$(echo "${MORE:-}" | tr '\n' ' ')"
[ "$(cat "$dest/.boot-kernel-done" 2> /dev/null)" != "$stamp" ] || { echo "kernel: $dest is up to date"; exit 0; }
if [ -e "$dest" ]; then
    [ -e "$dest/.boot-kernel" ] || { echo "$0: $dest is not this script's" >&2; exit 2; }
    rm -rf "$dest"
fi
mkdir "$dest"
: > "$dest/.boot-kernel"
tar -xf "$tarball" -C "$dest" --strip-components=1 --exclude='*/Documentation/[a-jl-z]*' --exclude='*/arch/[b-z]*/*/*.[cS]' \
    --exclude='*/tools/testing/*' --exclude='*/tools/perf/*'
cd "$dest"
m() { make ARCH=arm CROSS_COMPILE="$cross" "$@"; }
m allnoconfig > /dev/null
cat >> .config << C
CONFIG_MMU=y
CONFIG_ARCH_MULTIPLATFORM=y
CONFIG_ARCH_MULTI_V5=y
# CONFIG_ARCH_MULTI_V7 is not set
CONFIG_ARCH_VERSATILE=y
CONFIG_AEABI=y
CONFIG_ATAGS=y
CONFIG_USE_OF=y
CONFIG_KEXEC=y
CONFIG_POWER_RESET=y
CONFIG_POWER_RESET_VERSATILE=y
CONFIG_MFD_SYSCON=y
CONFIG_TTY=y
CONFIG_UNIX98_PTYS=y
CONFIG_SERIAL_AMBA_PL011=y
CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
CONFIG_PRINTK=y
CONFIG_PRINTK_TIME=y
CONFIG_BUG=y
CONFIG_KALLSYMS=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_INITRAMFS_OPTIONS="$options"
CONFIG_RD_XZ=y
CONFIG_KERNEL_XZ=y
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_SHMEM=y
CONFIG_TMPFS=y
CONFIG_DEVTMPFS=y
CONFIG_MULTIUSER=y
CONFIG_FUTEX=y
CONFIG_EPOLL=y
CONFIG_SIGNALFD=y
CONFIG_TIMERFD=y
CONFIG_EVENTFD=y
CONFIG_INOTIFY_USER=y
CONFIG_FILE_LOCKING=y
CONFIG_POSIX_TIMERS=y
CONFIG_HIGH_RES_TIMERS=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
CONFIG_NET=y
CONFIG_NETDEVICES=y
CONFIG_ETHERNET=y
CONFIG_NET_VENDOR_SMSC=y
CONFIG_GPIOLIB=y
CONFIG_SMC91X=y
CONFIG_UNIX=y
CONFIG_PACKET=y
CONFIG_INET=y
CONFIG_IPV6=y
CONFIG_BLOCK=y
CONFIG_SWAP=y
CONFIG_PANIC_ON_OOPS=y
${MORE:-}
C
m olddefconfig > olddefconfig.log 2>&1
for w in "CONFIG_INITRAMFS_OPTIONS=\"$options\"" CONFIG_KEXEC=y CONFIG_TMPFS=y CONFIG_RD_XZ=y CONFIG_SECCOMP_FILTER=y CONFIG_SMC91X=y CONFIG_POWER_RESET_VERSATILE=y CONFIG_SERIAL_AMBA_PL011_CONSOLE=y; do
    grep -qxF "$w" .config || { echo "$0: the configuration lacks $w" >&2; exit 1; }
done
for w in ${MORE:-}; do
    grep -qxF "$w" .config || { echo "$0: the configuration lacks $w" >&2; exit 1; }
done
m -j"${JOBS:-4}" zImage versatile-pb.dtb > build.log 2>&1 || { tail -30 build.log >&2; exit 1; }
echo "$stamp" > .boot-kernel-done
echo "kernel: built $dest"
