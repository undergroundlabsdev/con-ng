#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The MIPS slc-bootsel as built for the stock systems (on the build machine, after the
# build; skipped elsewhere). Stock 5.x runs Linux 2.6.11, where a program with a C library's
# start-up (thread pointer: rdhwr, set_thread_area) crashes before main (seen: exit 139).
# So: a static binary with no TLS segment, no rdhwr, no set_thread_area (o32 syscall 4283),
# and under qemu-mipsel it writes bytes 56-63 of a file as the host build does.
set -u
cd "$(dirname "$0")/.."
OUT=${SLCI_OUT:-/srv/slc16/installer/out}
B=$OUT/images/slc-bootsel
HB=$OUT/host/bin
[ -x "$B" ] && command -v qemu-mipsel > /dev/null && [ -x "$HB/mipsel-linux-objdump" ] || { echo "SKIP (no MIPS build or qemu-mipsel)"; exit 0; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
"$HB/mipsel-linux-readelf" -lW "$B" | grep -q "TLS" && fail "the binary has a TLS segment"
"$HB/mipsel-linux-readelf" -lW "$B" | grep -q "INTERP" && fail "the binary is not static"
"$HB/mipsel-linux-objdump" -d "$B" > "$T/dis"
grep -q "rdhwr" "$T/dis" && fail "the binary reads the thread pointer (rdhwr)"
grep -E -q "li[[:space:]]+v0,4283" "$T/dis" && fail "the binary calls set_thread_area"
head -c 128 /dev/urandom > "$T/ee"; cp "$T/ee" "$T/before"
qemu-mipsel "$B" 2 "$T/ee" || fail "bank 2 refused under qemu"
[ "$(od -An -tx1 -j56 -N8 "$T/ee" | tr -d ' \n')" = 0200000000000000 ] || fail "bytes 56-63: $(od -An -tx1 -j56 -N8 "$T/ee")"
cmp -s -n 56 "$T/ee" "$T/before" || fail "bytes before 56 changed"
[ "$(tail -c 64 "$T/ee" | sha256sum)" = "$(tail -c 64 "$T/before" | sha256sum)" ] || fail "bytes after 63 changed"
qemu-mipsel "$B" 3 "$T/ee" 2> "$T/err"; [ $? = 2 ] || fail "a bad bank: not usage"
grep -q "usage" "$T/err" || fail "no usage message: $(cat "$T/err")"
qemu-mipsel "$B" 2 "$T/none" 2> "$T/err" && fail "a missing file taken"
grep -q "slc-bootsel: .*none" "$T/err" || fail "no error message: $(cat "$T/err")"
echo PASS
