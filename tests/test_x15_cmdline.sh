#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build and run the host unit test of the X15 command-line rewrite
# (br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-cmdline.c).
# Run from the repository root. Needs a host C compiler with the address sanitizer.
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -o "$tmp/t" tests/test_x15_cmdline.c
# A desktop session may preload a library into every program (LD_PRELOAD). The address
# sanitizer refuses to start behind one, and this test program needs none.
env -u LD_PRELOAD "$tmp/t"
echo PASS
