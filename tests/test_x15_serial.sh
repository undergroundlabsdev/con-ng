#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build and run the host unit test of the serial driver's core
# (br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-serial-core.c) against a
# model of the FPGA's UART registers (tests/uart_model.c). Run from the repository root.
# Needs a host C compiler with the address sanitizer.
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -o "$tmp/t" tests/test_x15_serial.c tests/uart_model.c
# See tests/test_x15_cmdline.sh for why LD_PRELOAD is removed.
env -u LD_PRELOAD "$tmp/t"
echo PASS
