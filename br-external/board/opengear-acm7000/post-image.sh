#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot runs this after the images are built ($1, their directory):
#   acm7000-ram.img     the boot loader starts it from RAM (network recovery: Erase held at power-on);
#                       its console is port 1
#   acm7000-flash.img   for the flash: con-update, or the installer from the one in RAM
set -eu
images=${1:?images directory}
here=$(cd "$(dirname "$0")" && pwd)
rm -f "$images"/acm7000-ram.img* "$images"/acm7000-flash.img* "$images/deployed-commit"
xz --check=crc32 --lzma2=dict=8MiB --threads=1 -c "$images/rootfs.cpio" > "$images/rootfs.cpio.xz"
# The boot stub with the banner, as CRLF lines between blank ones, NUL at the end.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
{ printf '\r\n'; sed 's/$/\r/' "$here/../opengear-im42xx/boot-banner.txt"; printf '\r\ncon-ng: starting the kernel\r\n\000'; } > "$work/boot-banner.bin"
for cc in "$HOST_DIR"/bin/arm-buildroot-linux-*-gcc; do break; done
"$cc" -march=armv7-a -marm -nostdlib -Wa,-I"$work" -c "$here/boot-stub.S" -o "$work/boot-stub.o"
"${cc%gcc}objcopy" -O binary -j .text "$work/boot-stub.o" "$work/boot-stub.bin"
PATH=$HOST_DIR/bin:$PATH
export PATH
dtb=$images/armada-370-opengear-acm7000.dtb
python3 "$here/make-image.py" ram "$work/boot-stub.bin" "$images/zImage" "$dtb" "$images/rootfs.cpio.xz" "$images/acm7000-ram.img"
# The small file system of a start from the flash: con-ubi, and nothing else.
mkdir "$work/early"
cp "$TARGET_DIR/usr/lib/con-ng/con-ubi" "$work/early/init"
touch -d @1 "$work/early/init" "$work/early"
(cd "$work/early" && printf '.\ninit\n' | cpio --quiet -o -H newc --owner=0:0) | xz --check=crc32 > "$images/early.cpio.xz"
# An image that reads encrypted logins says so (usr/lib/con-ng/key-form.board): the system can, and the kernel has the key's driver.
marks=
if [ -f "$TARGET_DIR/usr/lib/con-ng/reads-sealed-1" ] && cat "${BUILD_DIR:-$images/../build}"/linux-*/System.map 2> /dev/null | grep -q ' acm_kf_erase$'; then marks=reads-sealed-1; fi
# One that can use the two network sockets as one says that too: con-update asks.
if [ -f "$TARGET_DIR/usr/lib/con-ng/joins-1" ]; then marks="${marks:+$marks }joins-1"; fi
python3 "$here/make-image.py" flash "$work/boot-stub.bin" "$images/zImage" "$dtb" "$images/rootfs.squashfs" "$images/early.cpio.xz" \
    "$(cat "$TARGET_DIR/etc/con-ng-root")" "$marks" "$images/acm7000-flash.img"
(cd "$images" && sha256sum acm7000-ram.img acm7000-flash.img > acm7000.sha256)
commit_file=$here/../../../.deployed-commit
if [ -f "$commit_file" ]; then cp "$commit_file" "$images/deployed-commit"; fi
