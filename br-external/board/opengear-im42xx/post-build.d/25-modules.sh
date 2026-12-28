#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The kernel modules, xz-compressed (1,584 kB to 548): BusyBox's modprobe unpacks them
# (busybox.fragment, FEATURE_SEAMLESS_XZ). CRC32 is the check BusyBox knows; the dictionary is
# memory modprobe takes for the time it loads one, so no more than the largest module (512 KiB).
#
# Buildroot runs depmod before this script, and its depmod does not read compressed modules: a
# tree built once before is unpacked first and its modules.dep made again.
set -eu
t=${1:?target directory}

for d in "$t"/lib/modules/*/; do
    [ -d "$d/kernel" ] || continue
    d=${d%/}
    if find "$d/kernel" -name '*.ko.xz' | grep -q .; then
        find "$d/kernel" -name '*.ko.xz' -exec xz -d -f {} +
        "${HOST_DIR:?the host directory}/sbin/depmod" -a -b "$t" "${d##*/}"
    fi
    n=$(find "$d/kernel" -name '*.ko' | wc -l)
    [ "$n" = "$(grep -c '^kernel/.*\.ko:' "$d/modules.dep")" ] ||
        { echo "25-modules: modules.dep does not name the $n modules" >&2; exit 1; }
    find "$d/kernel" -name '*.ko' -exec xz -f --check=crc32 --lzma2=preset=9e,dict=512KiB {} +
    sed -i 's/\.ko\([: ]\|$\)/.ko.xz\1/g' "$d/modules.dep"
done
