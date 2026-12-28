#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot's post-image script for the Opengear IM42xx: makes images/image.bin, the file
# the unit's U-Boot 1.1.1 fetches and boots in network recovery (Erase held at power-on:
# "bootp 0x400000; gofsk 0x400000", default file name image.bin). $1 is the images directory,
# with zImage (the kernel, XZ, no root filesystem built in) and rootfs.cpio.
#
# The same file is the flash image: con-flash writes it at NOR 0x240000, where the normal
# boot's "gofsk 0x03240000 0x00da0000" reads it (docs/superpowers/specs/
# 2026-12-23-opengear-flash-install-design.md), and a USB stick's image.bin is the same.
#
# image.bin, as gofsk reads it:
#   0        45 3d cd 28           the cramfs magic: gofsk skips a "file system" of
#   4        8 + payload length    this many bytes (little-endian) to find the kernel
#   8        payload               rootfs.cpio as XZ (the kernel's own initramfs options),
#                                  zero-padded to a multiple of 4
#   size     boot stub (ZOFF)      imagebin/boot-stub.S: prints boot-banner.txt on the UART,
#                                  finds its image (network, flash or USB), moves the
#                                  payload out of the kernel's way, adds the console,
#                                  con-ng.boot= and initrd= to the command line
#   size+ZOFF  zImage
# gofsk copies at most 2 MiB from "size" to 0x8000 and jumps there, so stub and zImage
# together must fit in 2 MiB. The stub as assembled has two blanks the image fills: the
# kernel part's length (stub + zImage, at +24), by which it knows its image, and the
# version ("con-ng COMMIT", at +84). tests/opengear/imagebin_check.py checks the result;
# images/imagebin-stub.bin is the stub before they are filled.
#
#   make-imagebin.sh --stub OUT.BIN   only assembles the boot stub (with the banner) into
#                                     OUT.BIN, for tests/opengear/test_imagebin.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
check=$here/../../../tests/opengear/imagebin_check.py
banner=$here/boot-banner.txt
stub_only=
if [ "${1:-}" = --stub ]; then
    stub_only=${2:?--stub OUT.BIN}
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
else
    images=${1:?images directory}
    work=$images/imagebin.work
    rm -rf "$work"
    mkdir -p "$work"
fi

# The cross tools, from Buildroot's host directory.
cc=
for c in "${HOST_DIR:?HOST_DIR (run from Buildroot)}"/bin/arm-buildroot-linux-*-gcc; do
    [ -x "$c" ] && cc=$c && break
done
[ -n "$cc" ] || { echo "make-imagebin: no cross compiler in $HOST_DIR/bin" >&2; exit 1; }
objcopy=${cc%gcc}objcopy

# The stub, with the banner (printable ASCII lines) as CRLF lines, a blank line before and
# after, and a NUL; padded to ZOFF by the assembler (.org): the zImage follows it.
make_stub() {
    if LC_ALL=C grep -q '[^ -~]' "$banner"; then
        echo "make-imagebin: $banner has bytes other than printable ASCII" >&2
        exit 1
    fi
    { printf '\r\n'; sed 's/$/\r/' "$banner"; printf '\r\n\000'; } > "$work/boot-banner.bin"
    "$cc" -march=armv4t -marm -nostdlib -Wa,-I"$work" -c "$here/imagebin/boot-stub.S" -o "$work/boot-stub.o"
    "$objcopy" -O binary -j .text "$work/boot-stub.o" "$1"
}
if [ -n "$stub_only" ]; then
    make_stub "$stub_only"
    exit 0
fi

# 1. The payload: the same XZ options as the kernel's own initramfs (usr/Makefile):
#    CRC32 (the kernel's XZ decoder checks no other), 1 MiB dictionary (it is allocated
#    at unpack time, on a 48 MB unit). One thread, so the output depends on the input only.
#    The files a failing start needs come first, the mark of the end last (order-cpio.py).
python3 "$here/imagebin/order-cpio.py" "$images/rootfs.cpio" "$work/ordered.cpio"
xz --check=crc32 --lzma2=dict=1MiB --threads=1 -c "$work/ordered.cpio" > "$work/payload"
len=$(wc -c < "$work/payload")
pad=$(( (4 - len % 4) % 4 ))
[ "$pad" = 0 ] || head -c "$pad" /dev/zero >> "$work/payload"
len=$(wc -c < "$work/payload")

# 2. The stub.
make_stub "$work/boot-stub.bin"

le32() {
    printf "$(printf '\\%03o\\%03o\\%03o\\%03o' $(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24 & 255)))"
}

# 3. The stub's blanks: the kernel part's length (stub + zImage: the stub compares that many
#    bytes at each place with its own copy, so the zImage's length must be a multiple of 4)
#    and the version, the commit the root filesystem was built from (post-build.sh's
#    /etc/con-ng-root).
zoff=$(od -An -tu4 -j16 -N4 "$work/boot-stub.bin" | tr -d ' ')
zlen=$(wc -c < "$images/zImage")
[ $((zlen % 4)) = 0 ] || { echo "make-imagebin: the zImage's length $zlen is not a multiple of 4" >&2; exit 1; }
kpart=$((zoff + zlen))
commit=unknown
[ -n "${TARGET_DIR:-}" ] && [ -s "$TARGET_DIR/etc/con-ng-root" ] && commit=$(head -n 1 "$TARGET_DIR/etc/con-ng-root")
version="con-ng $commit"
case "$version" in *[!A-Za-z0-9.\ _+-]*) echo "make-imagebin: odd version text '$version'" >&2; exit 1 ;; esac
[ ${#version} -le 59 ] || { echo "make-imagebin: version text longer than 59: $version" >&2; exit 1; }
cp "$work/boot-stub.bin" "$work/boot-stub-filled.bin"
le32 "$kpart" | dd of="$work/boot-stub-filled.bin" bs=1 seek=24 conv=notrunc 2> /dev/null
printf '%s' "$version" | dd of="$work/boot-stub-filled.bin" bs=1 seek=84 conv=notrunc 2> /dev/null
# The last four of the version's 64 bytes: 01 02 03 04 in an image that reads stored logins encrypted
# with the unit's master key (usr/lib/con-ng/key-form looks here; 0 in those from before it).
if [ -n "${TARGET_DIR:-}" ] && [ -f "$TARGET_DIR/usr/lib/con-ng/reads-sealed-1" ]; then
    printf '\001\002\003\004' | dd of="$work/boot-stub-filled.bin" bs=1 seek=144 conv=notrunc 2> /dev/null
fi
[ "$(wc -c < "$work/boot-stub-filled.bin")" = "$zoff" ] || { echo "make-imagebin: the stub's size changed" >&2; exit 1; }

# 4. The header and the image.
size=$((8 + len))
{
    printf '\105\075\315\050'
    le32 "$size"
    cat "$work/payload" "$work/boot-stub-filled.bin" "$images/zImage"
} > "$images/image.bin.tmp"
mv "$images/image.bin.tmp" "$images/image.bin"
cp "$work/boot-stub.bin" "$images/imagebin-stub.bin"
rm -rf "$work"

# 5. The checks. System.map gives the end of the running kernel, which must stay below
#    where the stub puts the initramfs.
map=
[ -n "${BUILD_DIR:-}" ] && [ -f "$BUILD_DIR/linux-custom/System.map" ] && map=$BUILD_DIR/linux-custom/System.map
python3 "$check" "$images/image.bin" --banner "$banner" --stub "$images/imagebin-stub.bin" \
    --fragment "$here/linux.fragment" ${map:+--system-map "$map"}
