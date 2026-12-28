#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear image.bin (network recovery, flash and USB image), on the build VM after make
# opengear-build:
#   1. the boot stub, assembled by make-imagebin.sh --stub, run under qemu-arm with
#      tests/opengear/imagebin_stub_harness.c (the banner on a fake UART, which of the three
#      places it takes, moved payload, zero fill, the stash, the command line);
#   2. images/image.bin checked by tests/opengear/imagebin_check.py (header, payload, kernel
#      part, the stub's places and blanks, the flash partition, memory), with the kernel's
#      System.map.
#
#   sh tests/opengear/test_imagebin.sh OUT     (OUT: /srv/slc16/out-opengear)
set -eu

out=${1:?output directory}
here=$(cd "$(dirname "$0")" && pwd)
board=$here/../../br-external/board/opengear-im42xx
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

cc=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && cc=$c && break; done
[ -n "$cc" ] || { echo "FAIL: no cross compiler in $out/host/bin"; exit 1; }
objcopy=${cc%gcc}objcopy

# 1. The stub, assembled as the build does it (with the banner).
HOST_DIR=$out/host sh "$board/make-imagebin.sh" --stub "$work/stub.bin"
echo "boot stub: $(wc -c < "$work/stub.bin") bytes with its padding"
"$cc" -march=armv4t -marm -static -O1 -Wall -o "$work/harness" "$here/imagebin_stub_harness.c"
if qemu-arm -cpu ti925t "$work/harness" "$work/stub.bin" "$board/boot-banner.txt"; then :
else failures=$((failures + 1)); fi

# 2. The image.
if [ -f "$out/images/image.bin" ]; then
    if python3 "$here/imagebin_check.py" "$out/images/image.bin" --banner "$board/boot-banner.txt" \
        --stub "$work/stub.bin" --fragment "$board/linux.fragment" --system-map "$out/build/linux-custom/System.map"; then :
    else failures=$((failures + 1)); fi
    if [ -f "$out/images/imagebin-stub.bin" ] && ! cmp -s "$out/images/imagebin-stub.bin" "$work/stub.bin"; then
        echo "FAIL: the image's stub differs from boot-stub.S as assembled here"
        failures=$((failures + 1))
    fi
else
    echo "FAIL: no $out/images/image.bin (make opengear-build)"
    failures=$((failures + 1))
fi

[ "$failures" = 0 ] && echo "PASS" || { echo "FAIL ($failures)"; exit 1; }
