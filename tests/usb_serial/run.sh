#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# USB serial adapters on the boards' kernels in qemu: the module loads by itself (the image's
# own usb-serial script and BusyBox), a tty of the service's, data both ways, unplugging while
# open, 200 plugs with the services' calls going on, leaks. On the build VM only.
#
# Usage: run.sh og|slc KERNEL TARGET CROSS_PREFIX [DRIVER]
#   KERNEL  what kernel.sh built;  TARGET  an image's target tree (its BusyBox and C library)
#   DRIVER  which SL811 driver: now, or one of kernel.sh's SL811_OTHERS
# ONLY=ftdi, acm, sl811, stick (a USB stick on the SL811), hub (one that is a hub too), reset (one
# whose reset fails) or fast (one on qemu's EHCI; these five only with og) leaves out all but that; PLUGS is how many (200);
# ORDER is the one order of interrupts to pull the stick in (0, 1, 2; see the model).
# LIMIT is the seconds for all of it (9000).
# TRACES=1 logs which slab caches grew and by whom. QEMU (and QEMU_ARGS, for one that is not installed) names the emulator.
set -eu
[ $# -ge 4 ] || { echo "usage: $0 og|slc KERNEL TARGET CROSS_PREFIX [DRIVER]" >&2; exit 2; }
board=$1 kernel=$2 target=$3 cross=$4 sl811=${5:-now}
here=$(cd "$(dirname "$0")" && pwd)
repo=$here/../..
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
r=$work/root
mkdir -p "$r/proc" "$r/sys" "$r/dev" "$r/tmp" "$r/etc" "$r/usr/lib/con-ng"
for d in bin sbin lib usr/bin usr/sbin usr/lib; do
    [ -L "$target/$d" ] && { cp -a "$target/$d" "$r/$d"; continue; }
    mkdir -p "$r/$d"
    find "$target/$d" -maxdepth 1 \( -type l -o -name 'busybox' -o -name 'ld-musl*' -o -name 'libc.so*' -o -name 'libpam*' \) -exec cp -a {} "$r/$d/" \;
done
echo 'root:x:0:0::/:/bin/sh
consoled:x:990:990::/:/bin/false' > "$r/etc/passwd"
rm -rf "$r/lib/modules"; mkdir -p "$r/lib/modules"
cp -a "$kernel"/inst/lib/modules/. "$r/lib/modules/"
rm -f "$r"/lib/modules/*/build "$r"/lib/modules/*/source
if [ "$board" = og ]; then
    b=$repo/br-external/board/opengear-im42xx
    # compressed as in the image
    HOST_DIR=$(cd "$(dirname "$cross")/.." && pwd) sh "$b/post-build.d/25-modules.sh" "$r"
    cp "$kernel/sl811-$sl811/sl811-model.ko" "$r/sl811-$sl811.ko"
else
    b=$repo/br-external/board/con-ng
fi
[ ! -e "$b/rootfs-overlay/usr/lib/con-ng/usb-serial" ] || cp "$b/rootfs-overlay/usr/lib/con-ng/usb-serial" "$r/usr/lib/con-ng/"
"${cross}gcc" -Os -Wall -Wextra -static -pthread -D_GNU_SOURCE -o "$r/bin/port" "$here/port.c"
cp "$here/init" "$r/init"
chmod 0755 "$r/init"
(cd "$r" && find . | cpio -o -H newc --owner 0:0 2> /dev/null) | xz --check=crc32 -1 > "$work/root.cpio.xz"
common="-m 128 -display none -serial stdio -no-reboot -nic none -initrd $work/root.cpio.xz -device pci-ohci,id=usb
    -monitor unix:$work/mon,server=on,wait=off -chardev socket,id=c1,path=$work/ser,server=on,wait=off"
log=${LOG:-$work/log}
# shellcheck disable=SC2086 # arguments
if [ "$board" = og ]; then
    head -c 33554432 /dev/urandom > "$work/disk"
    common="$common -device usb-ehci,id=ehci -blockdev driver=file,filename=$work/disk,node-name=disk,read-only=on"
    set -- "${QEMU:-qemu-system-arm}" ${QEMU_ARGS:-} -M versatilepb -cpu arm926 $common -kernel "$kernel/arch/arm/boot/zImage" \
        -dtb "$kernel/arch/arm/boot/dts/versatile-pb.dtb" -append "console=ttyAMA0 oops=panic panic=5 sl811=$sl811 ${ONLY:+only=$ONLY} ${PLUGS:+plugs=$PLUGS} ${ORDER:+orders=$ORDER} ${TRACES:+traces}"
else
    set -- "${QEMU:-qemu-system-mipsel}" ${QEMU_ARGS:-} -M malta -cpu 4Kc $common -kernel "$kernel/vmlinux" -append "console=ttyS0 panic=5 ${ONLY:+only=$ONLY} ${PLUGS:+plugs=$PLUGS} ${ORDER:+orders=$ORDER} ${TRACES:+traces}"
fi
python3 "$here/run.py" "$log" "$work/mon" "$work/ser" "${LIMIT:-9000}" "$@"
