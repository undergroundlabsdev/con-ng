#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build and run the host unit test of the master key's flash core
# (br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-keyflash-core.c), and check
# what the driver around it must not have. Run from the repository root.
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
d=br-external/board/con-ng/linux-overlay/arch/mips/alchemy

cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -o "$tmp/t" tests/test_x15_keyflash.c
# See tests/test_x15_cmdline.sh for why LD_PRELOAD is removed.
env -u LD_PRELOAD "$tmp/t"

fail() { echo "FAIL: $*"; exit 1; }
# No erase: its commands (0x80 and then 0x30 or 0x10) are not in the code.
! grep -nE '0x80\b|0x30\b' "$d/x15-keyflash-core.c" || fail "an erase command in the core"
# The driver maps the two windows and nothing below them.
[ "$(grep -c 'ioremap(' "$d/x15-keyflash.c")" = 1 ] || fail "not one ioremap in the driver"
grep -q '^#define X15_KF_PHYS_A	0x1FE00000$' "$d/x15-keyflash.c" && grep -q '^#define X15_KF_PHYS_B	0x1FF00000$' "$d/x15-keyflash.c" ||
    fail "the windows are not the chip's 0x200000 and 0x300000"
# Nothing asks the chip but the write and the ioctl.
[ "$(grep -c 'x15_kf_identify(&' "$d/x15-keyflash.c")" = 1 ] || fail "identify is called from more than one place"
grep -q 'x15_keyflash_quiet();' "$d/board-x15.c" || fail "x15_restart does not see to the chip"
echo PASS
