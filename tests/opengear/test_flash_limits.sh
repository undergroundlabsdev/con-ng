#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# test_flash_limits.sh KERNEL-TREE: the flash driver's wait loop with a chip that is ready late
# (flash_limits.c), built from that tree's own cfi_cmdset_0001.c and board-og.c. Part of
# opengear-smoke, on the build VM.
set -u
[ $# = 1 ] || { echo "usage: $0 KERNEL-TREE"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d) || exit 2
trap 'rm -rf "${T:?}"' EXIT
# cut FILE START: the function whose first line matches START, to its closing brace.
cut_out() { awk -v s="$2" 'index($0, s) == 1 { t = $0; while ((getline l) > 0) { t = t "\n" l; if (l ~ /;$/ && t !~ /{/) { t = ""; break } if (l == "}") { print t; exit } } }' "$1"; }
cut_out "$1/drivers/mtd/chips/cfi_cmdset_0001.c" "static int inval_cache_and_wait_for_operation(" > "$T/wait.inc"
cut_out "$1/arch/arm/mach-ks8695/board-og.c" "static void __init og_im42xx_flash_times(" > "$T/times.inc"
grep '^#define OG_IM42XX_.*_MAX_US' "$1/arch/arm/mach-ks8695/board-og.c" > "$T/defs.inc"
for f in "static void og_im42xx_flash_settle(" "static map_word og_im42xx_flash_read("; do
    cut_out "$1/arch/arm/mach-ks8695/board-og.c" "$f"
done > "$T/access.inc"
[ -s "$T/access.inc" ] || { echo "FAIL: board-og.c has no flash access function of its own"; exit 1; }
[ -s "$T/wait.inc" ] || { echo "FAIL: the driver's wait loop was not found"; exit 1; }
[ -s "$T/times.inc" ] && [ -s "$T/defs.inc" ] || { echo "FAIL: board-og.c does not raise the flash driver's limits"; exit 1; }
cat "$T/times.inc" >> "$T/defs.inc" && mv "$T/defs.inc" "$T/times.inc"
cc -Wall -Werror -Wno-unused-variable -Wno-unused-function -I"$T" -o "$T/t" "$here/flash_limits.c" || { echo "FAIL: flash_limits.c does not build"; exit 1; }
"$T/t"
