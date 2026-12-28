#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# pushed-fuzz/fuzz.c: random and mutated blocks and lists of the users that mothership gives,
# against console-c's helper and reader, with AddressSanitizer and UBSan.
#
# Usage: test_pushed_fuzz.sh [SECONDS [JOBS [SEED]]]   (default 20 2 1; the seeds SEED, SEED+1, ...)
set -eu
secs=${1:-20} jobs=${2:-2} seed=${3:-1}
here=$(cd "$(dirname "$0")" && pwd)
c=$here/../../console-c
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=$(grep -LE '^(int )?main\(' "$c"/src/*.c)
# shellcheck disable=SC2086 # the list is of plain names
${CC:-gcc} -std=c11 -D_GNU_SOURCE -O1 -g -Wall -Wextra -Wno-format-truncation -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$c/src" -I"$c/uplink" -I"$c/third_party/cjson" -o "$work/fuzz" "$here/pushed-fuzz/fuzz.c" $src \
    "$c"/aaa/ber.c "$c"/aaa/ldapcfg.c "$c"/aaa/ldapfilter.c "$c"/uplink/pushbox.c "$c"/uplink/tlsx.c "$c"/uplink/lnk.c "$c"/uplink/jskim.c "$c/third_party/cjson/cJSON.c" -lssl -lcrypto -lcrypt -lz -lm
pids='' i=0
while [ "$i" -lt "$jobs" ]; do
    env -u LD_PRELOAD "$work/fuzz" "$secs" $((seed + i)) "$c/tests/fixtures/pushed" "$work/list$i" &
    pids="$pids $!"
    i=$((i + 1))
done
for p in $pids; do wait "$p" || { echo "FAIL: fuzz"; exit 1; }; done
echo "PASS: $jobs runs of $secs s"
