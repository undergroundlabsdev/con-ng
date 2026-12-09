#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build and run the host unit test of the FPGA loader's file reader
# (br-external/package/con-ng-fpga/src/jam.c, sha256.c). Run from the repository root.
# Needs a host C compiler with the address sanitizer. The stock design file is not in the
# repository: it is taken from inside-con-ng.img when that image is here, and the cases that
# need it are skipped otherwise.
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
src=br-external/package/con-ng-fpga/src

cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -o "$tmp/t" tests/test_fpga_jam.c "$src/jam.c" "$src/sha256.c"

jam=
debugfs=$(command -v debugfs || echo /sbin/debugfs)
if [ -f inside-con-ng.img ] && [ -x "$debugfs" ]; then
    "$debugfs" -R "dump /bin/multi1_rev1.jam $tmp/multi1_rev1.jam" "inside-con-ng.img?offset=16384" \
        > /dev/null 2>&1 || true
    [ -s "$tmp/multi1_rev1.jam" ] && jam=$tmp/multi1_rev1.jam
fi
# See tests/test_x15_cmdline.sh for why LD_PRELOAD is removed.
env -u LD_PRELOAD "$tmp/t" $jam
echo PASS
