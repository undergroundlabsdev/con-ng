#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build and run the host unit test of the FPGA loader's JTAG sequence
# (br-external/package/con-ng-fpga/src/jtag.c) against a model of the chip
# (tests/tap_model.c). Run from the repository root. Needs a host C compiler with the
# address sanitizer.
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
src=br-external/package/con-ng-fpga/src

cc -std=gnu11 -O1 -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -o "$tmp/t" tests/test_fpga_jtag.c tests/tap_model.c "$src/jtag.c" \
    br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-jtag-core.c
# See tests/test_x15_cmdline.sh for why LD_PRELOAD is removed.
env -u LD_PRELOAD "$tmp/t"
echo PASS
