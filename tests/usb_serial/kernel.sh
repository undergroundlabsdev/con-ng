#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the kernel tests/usb_serial/run.sh boots in qemu, from a board's own kernel sources, with
# the board's own USB serial lines (its linux.fragment) and its rule that an oops panics.
#
# Usage: kernel.sh og|slc TARBALL DEST CROSS_PREFIX
#   og   the Opengear's 5.3.18 for qemu's ARM Versatile board
#   slc  the SLC's kernel for qemu's Malta board, MIPS32 release 1
# DEST (which must not exist, or be one this script made) gets the tree; about 1.5 GB.
# Neither board's USB host is in qemu: this has an OHCI and an EHCI on PCI, and dummy_hcd with a serial
# gadget, which is a CDC-ACM device plugged into the same kernel. kmemleak and slab poisoning are
# on. og gets sl811/ too: the board's SL811 driver on a chip made of software.
set -eu
[ $# = 4 ] || { echo "usage: $0 og|slc TARBALL DEST CROSS_PREFIX" >&2; exit 2; }
board=$1 tarball=$2 dest=$3 cross=$4
here=$(cd "$(dirname "$0")" && pwd)
case $board in
og) arch=arm; fragment=$here/../../br-external/board/opengear-im42xx/linux.fragment ;;
slc) arch=mips; fragment=$here/../../br-external/board/con-ng/linux.fragment ;;
*) echo "$0: og or slc" >&2; exit 2 ;;
esac
if [ ! -e "$dest/.usb-serial-kernel" ]; then
    mkdir "$dest"
    tar -xf "$tarball" -C "$dest" --strip-components=1
    # (og's tarball has the board's patches in it)
    [ $board = og ] || for p in "$here"/../../br-external/board/con-ng/patches/linux/*.patch; do patch -p1 -s -d "$dest" < "$p"; done
    : > "$dest/.usb-serial-kernel"
fi
cd "$dest"
# The gadget end only, not what is tested: in newer kernels a soft reconnect leaves the emulated
# controller's callbacks off, and the "device" never answers again.
udc=drivers/usb/gadget/udc/core.c
if grep -q '^static inline void usb_gadget_enable_async_callbacks' $udc && ! grep -q 'con-ng test' $udc; then
    sed -i '/^static ssize_t soft_connect_store/,/^}/s/^\t\tusb_gadget_connect_locked(udc->gadget);/\t\tusb_gadget_enable_async_callbacks(udc); \/* con-ng test *\/\n&/' $udc
    grep -q 'con-ng test' $udc
fi
m() { make ARCH=$arch CROSS_COMPILE="$cross" "$@"; }
if [ $board = og ]; then
    m allnoconfig > /dev/null
    cat >> .config << 'C'
CONFIG_MMU=y
CONFIG_BLOCK=y
CONFIG_SWAP=y
CONFIG_ARCH_MULTIPLATFORM=y
CONFIG_ARCH_MULTI_V5=y
# CONFIG_ARCH_MULTI_V7 is not set
CONFIG_ARCH_VERSATILE=y
CONFIG_AEABI=y
CONFIG_ATAGS=y
CONFIG_USE_OF=y
CONFIG_SERIAL_AMBA_PL011=y
CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
CONFIG_POWER_RESET=y
CONFIG_POWER_RESET_VERSATILE=y
CONFIG_MFD_SYSCON=y
CONFIG_PCI_VERSATILE=y
CONFIG_GPIOLIB=y
C
else
    m malta_defconfig > /dev/null
    sed -i 's/=m$/=n/' .config
    scripts/config -d CPU_MIPS32_R2 -e CPU_MIPS32_R1 -d DRM -d SOUND -d WLAN -d NETFILTER
fi
cat >> .config << 'C'
CONFIG_PCI=y
CONFIG_SCSI=y
CONFIG_BLK_DEV_SD=y
CONFIG_USB_STORAGE=m
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_XZ=y
CONFIG_PRINTK=y
CONFIG_BUG=y
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y
CONFIG_TTY=y
CONFIG_UNIX98_PTYS=y
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_TMPFS=y
CONFIG_DEVTMPFS=y
CONFIG_MULTIUSER=y
CONFIG_FUTEX=y
CONFIG_POSIX_TIMERS=y
CONFIG_HIGH_RES_TIMERS=y
CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
CONFIG_USB_SUPPORT=y
CONFIG_USB=m
CONFIG_USB_PCI=y
CONFIG_USB_OHCI_HCD=m
CONFIG_USB_OHCI_HCD_PCI=m
CONFIG_USB_EHCI_HCD=m
CONFIG_USB_GADGET=m
CONFIG_USB_DUMMY_HCD=m
CONFIG_USB_G_SERIAL=m
CONFIG_PANIC_ON_OOPS=y
CONFIG_DEBUG_KERNEL=y
CONFIG_DEBUG_FS=y
CONFIG_DEBUG_FS_ALLOW_ALL=y
CONFIG_SLUB=y
CONFIG_SLUB_DEBUG=y
CONFIG_SLUB_DEBUG_ON=y
CONFIG_DEBUG_KMEMLEAK=y
CONFIG_DEBUG_ATOMIC_SLEEP=y
CONFIG_DETECT_HUNG_TASK=y
CONFIG_DEFAULT_HUNG_TASK_TIMEOUT=60
C
grep -E '^(# )?CONFIG_USB_(ACM|SERIAL)' "$fragment" >> .config || echo "(this branch has no USB serial drivers: the stick on the SL811 only)"
m olddefconfig > olddefconfig.log 2>&1
want="CONFIG_USB_OHCI_HCD_PCI=m CONFIG_USB_DUMMY_HCD=m CONFIG_USB_G_SERIAL=m CONFIG_USB_STORAGE=m CONFIG_DEBUG_KMEMLEAK=y CONFIG_PANIC_ON_OOPS=y CONFIG_DEVTMPFS=y CONFIG_RD_XZ=y"
for w in $want $(grep -E '^CONFIG_USB_(ACM|SERIAL)' "$fragment"); do
    grep -qx "$w" .config || { echo "kernel.sh: the configuration lacks $w" >&2; exit 1; }
done
if [ $board = og ]; then m -j"$(nproc)" zImage modules versatile-pb.dtb; else m -j"$(nproc)" vmlinux modules; fi > build.log 2>&1 ||
    { tail -30 build.log >&2; exit 1; }
m INSTALL_MOD_PATH="$dest/inst" modules_install > install.log 2>&1
if [ $board = og ]; then
    # with the driver as it is in this tree, and others to compare it with (SL811_OTHERS:
    # "NAME=FOLDER ...", each folder with a sl811-hcd.c and its sl811.h)
    for v in now=$dest/drivers/usb/host ${SL811_OTHERS:-}; do
        s=${v#*=} v=${v%%=*}
        rm -rf "$dest/sl811-$v" && cp -r "$here/sl811" "$dest/sl811-$v"
        m M="$dest/sl811-$v" SL811="$s" modules > sl811-$v.log 2>&1 || { tail -30 sl811-$v.log >&2; exit 1; }
    done
fi
echo "built: $dest ($(cat include/config/kernel.release))"
