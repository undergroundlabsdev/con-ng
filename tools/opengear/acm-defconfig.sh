#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make the ACM7000's linux.defconfig from its linux.fragment: allnoconfig with the fragment, as
# savedefconfig says it. Buildroot fills in the kernel's defaults for whatever a configuration does not
# name, so that file has to turn them off. Run it again when the fragment or the kernel changes.
#   acm-defconfig.sh KERNEL_TREE CROSS_PREFIX > linux.defconfig
# Fails, naming them, if the kernel does not take a line of the fragment.
set -eu
tree=${1:?kernel tree}
f=$(cd "$(dirname "$0")/../.." && pwd)/br-external/board/opengear-acm7000/linux.fragment
export ARCH=arm CROSS_COMPILE="${2:?cross prefix}"
KCONFIG_ALLCONFIG=$f make -s -C "$tree" allnoconfig >&2
if grep '^CONFIG' "$f" | grep -vxFf "$tree/.config" >&2; then echo "acm-defconfig: the kernel does not take these" >&2; exit 1; fi
make -s -C "$tree" savedefconfig >&2
cat "$tree/defconfig"
