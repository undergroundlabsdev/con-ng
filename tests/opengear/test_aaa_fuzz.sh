#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# aaa-interop/fuzz.c: random and mutated answers, settings and certificates against the outside
# password check's parsers (console-c), with AddressSanitizer and UBSan.
#
# Usage: test_aaa_fuzz.sh [SECONDS [JOBS [SEED]]]   (default 20 4 1; the seeds SEED, SEED+1, ...)
set -eu
secs=${1:-20} jobs=${2:-4} seed=${3:-1}
here=$(cd "$(dirname "$0")" && pwd)
c=$here/../../console-c
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# the library: every source without a main of its own (the programs' are left out, a new one's
# too), and not aaa.c, which fuzz.c includes
src=$(grep -LE '^(int )?main\(' "$c"/src/*.c | grep -v '/aaa\.c$')
# shellcheck disable=SC2086 # the list is of plain names
${CC:-gcc} -std=c11 -D_GNU_SOURCE -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$c/src" -I"$c/aaa" -I"$c/third_party/cjson" -o "$work/fuzz" "$here/aaa-interop/fuzz.c" $src \
    "$c"/aaa/ber.c "$c"/aaa/ldapcfg.c "$c"/aaa/ldapfilter.c "$c"/aaa/ask.c "$c"/aaa/conn.c "$c"/aaa/md5.c "$c"/aaa/radius.c "$c"/aaa/tacacs.c "$c"/aaa/files.c "$c"/aaa/tls.c \
    "$c/third_party/cjson/cJSON.c" -lssl -lcrypto -lcrypt -lz -lm
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -subj "/O=a+OU=b/CN=x" \
    -addext "subjectAltName=DNS:a.test,IP:192.0.2.7,IP:2001:db8::1" -keyout "$work/k" -out "$work/c" 2> /dev/null
cat "$work/c" "$work/k" > "$work/seed.pem"
pids='' i=0
while [ "$i" -lt "$jobs" ]; do
    mkdir "$work/$i"
    cp "$work/seed.pem" "$work/$i/"
    env -u LD_PRELOAD "$work/fuzz" "$secs" $((seed + i)) "$work/$i" &
    pids="$pids $!"
    i=$((i + 1))
done
for p in $pids; do wait "$p" || { echo "FAIL: fuzz"; exit 1; }; done
echo "PASS: $jobs runs of $secs s"
