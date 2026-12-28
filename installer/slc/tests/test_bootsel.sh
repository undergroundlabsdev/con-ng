#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# slc-bootsel BANK [EEPROM-FILE]: the boot record's bank word (offset 56) and boot count
# (offset 60) as one 8-byte write, nothing else touched and nothing read. Tested on a file
# standing in for the sysfs EEPROM: every other byte stays as it was.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
cc -O2 -Wall -Wextra -Werror -o "$T/slc-bootsel" src/slc-bootsel.c || fail "does not build"
head -c 128 /dev/urandom > "$T/ee"; cp "$T/ee" "$T/before"
"$T/slc-bootsel" 2 "$T/ee" || fail "bank 2 refused"
[ "$(od -An -tx1 -j56 -N8 "$T/ee" | tr -d ' \n')" = 0200000000000000 ] || fail "bytes 56-63: $(od -An -tx1 -j56 -N8 "$T/ee")"
cmp -s -n 56 "$T/ee" "$T/before" || fail "bytes before 56 changed"
[ "$(tail -c 64 "$T/ee" | sha256sum)" = "$(tail -c 64 "$T/before" | sha256sum)" ] || fail "bytes after 63 changed"
[ "$(wc -c < "$T/ee")" = 128 ] || fail "the size changed"
"$T/slc-bootsel" 1 "$T/ee" || fail "bank 1 refused"
[ "$(od -An -tx1 -j56 -N8 "$T/ee" | tr -d ' \n')" = 0100000000000000 ] || fail "bank 1: $(od -An -tx1 -j56 -N8 "$T/ee")"
for bad in 0 3 x 12 ""; do "$T/slc-bootsel" "$bad" "$T/ee" 2> /dev/null && fail "bank '$bad' taken"; done
"$T/slc-bootsel" 2 "$T/none" 2> /dev/null && fail "a missing EEPROM taken"
: > "$T/short"; "$T/slc-bootsel" 2 "$T/short" 2> /dev/null && fail "a file too short for the record taken"
# A sysfs EEPROM file on an old kernel (stock 6.x, Linux 2.6.34) takes the write but has no
# fsync: EINVAL from fsync is not a failure. (A stand-in fsync that refuses so.)
cat > "$T/nofsync.c" << 'C'
#include <errno.h>
int fsync(int fd) { (void)fd; errno = EINVAL; return -1; }
C
if cc -shared -fPIC -o "$T/nofsync.so" "$T/nofsync.c" 2> /dev/null; then
    cp "$T/before" "$T/ee"
    LD_PRELOAD=$T/nofsync.so "$T/slc-bootsel" 2 "$T/ee" 2> "$T/err" || fail "a file without fsync refused: $(cat "$T/err")"
    [ "$(od -An -tx1 -j56 -N8 "$T/ee" | tr -d ' \n')" = 0200000000000000 ] || fail "no fsync: not written"
fi
echo PASS
