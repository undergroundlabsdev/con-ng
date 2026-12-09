#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the one-shot "start in RAM next time" mark
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/ram-once). Run from the repository
# root. The partition is a plain file.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/ram-once
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'rm -rf "$T"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
once() { rc=0; out=$(sh "$script" "$@" 2>&1) || rc=$?; }
body() { head -c $((1048576 - 4096)) "$1" | sha256sum; }

# A partition of 1 MiB whose filesystem (ext2, as the root filesystem image is) takes the
# first half, as the real one takes 16 MiB of 70.
mke2fs=$(command -v mke2fs || echo /sbin/mke2fs)
[ -x "$mke2fs" ] || { echo "SKIP: no mke2fs"; echo PASS; exit 0; }
head -c 1048576 /dev/urandom > "$T/part"
"$mke2fs" -q -F -t ext2 -b 1024 "$T/part" 512 > /dev/null 2>&1 || { echo "FAIL: mke2fs"; exit 1; }
before=$(body "$T/part")

once check "$T/part"; [ $rc = 1 ] || fail "a fresh partition: check gave $rc, want 1 (not set)"
once clear "$T/part"; [ $rc = 0 ] || fail "clear when not set: exit $rc"
[ "$(sha256sum < "$T/part")" != "" ] && [ "$(body "$T/part")" = "$before" ] || fail "clear when not set changed the partition's body"

once set "$T/part"; [ $rc = 0 ] || fail "set: exit $rc: $out"
once check "$T/part"; [ $rc = 0 ] || fail "after set: check gave $rc, want 0"
[ "$(body "$T/part")" = "$before" ] || fail "set changed something other than the last 4096 bytes"
[ "$(wc -c < "$T/part")" = 1048576 ] || fail "set changed the size"
once set "$T/part"; [ $rc = 0 ] || fail "set twice: exit $rc"

once clear "$T/part"; [ $rc = 0 ] || fail "clear: exit $rc: $out"
once check "$T/part"; [ $rc = 1 ] || fail "after clear: check gave $rc, want 1"
[ "$(body "$T/part")" = "$before" ] || fail "clear changed something other than the last 4096 bytes"
[ "$(tail -c 4096 "$T/part" | tr -d '\0' | wc -c)" = 0 ] || fail "after clear the last block is not zeros"

# Text that merely resembles the mark, or the mark not at the start of the block: not set.
printf 'SLC16-RAM-ONCE' | dd of="$T/part" bs=1 seek=$((1048576 - 4000)) conv=notrunc 2>/dev/null
once check "$T/part"; [ $rc = 1 ] || fail "the words elsewhere in the block count as set"

# The mark is never put inside a filesystem, and never on a partition without one: a
# filesystem that fills the partition (an image grown to the partition's size) is refused,
# and so is a partition that holds something else.
head -c 1048576 /dev/zero > "$T/full"
"$mke2fs" -q -F -t ext2 -b 1024 "$T/full" 1024 > /dev/null 2>&1
fullsum=$(sha256sum < "$T/full")
once set "$T/full"; [ $rc = 1 ] || fail "set on a partition its filesystem fills: exit $rc, want 1"
echo "$out" | grep -q 'filesystem' || fail "set on a full partition does not say why: $out"
[ "$(sha256sum < "$T/full")" = "$fullsum" ] || fail "set wrote into a filesystem that fills its partition"
# One block short of full is still too close; two blocks of room (8192 bytes) is enough.
"$mke2fs" -q -F -t ext2 -b 1024 "$T/full" 1021 > /dev/null 2>&1
once set "$T/full"; [ $rc = 1 ] || fail "set with 3 KiB between the filesystem and the end: exit $rc, want 1"
"$mke2fs" -q -F -t ext2 -b 1024 "$T/full" 1020 > /dev/null 2>&1
once set "$T/full"; [ $rc = 0 ] || fail "set with 4 KiB between the filesystem and the end: exit $rc: $out"
head -c 1048576 /dev/urandom > "$T/other"
othersum=$(sha256sum < "$T/other")
once set "$T/other"; [ $rc = 1 ] || fail "set on a partition with no filesystem of ours: exit $rc, want 1"
[ "$(sha256sum < "$T/other")" = "$othersum" ] || fail "set wrote to a partition with no filesystem"

# Too small to be a partition of ours, missing, and wrong usage.
head -c 6000 /dev/zero > "$T/small"
once set "$T/small"; [ $rc = 1 ] || fail "set on a 6000-byte file: exit $rc, want 1"
[ "$(tr -d '\0' < "$T/small" | wc -c)" = 0 ] || fail "set wrote to a file that is too small"
once check "$T/none"; [ $rc = 1 ] || fail "check on a missing device: exit $rc, want 1"
once set "$T/none"; [ $rc = 1 ] || fail "set on a missing device: exit $rc, want 1"
[ ! -e "$T/none" ] || fail "set created the device"
once; [ $rc = 2 ] || fail "no arguments: exit $rc, want 2"
once bogus "$T/part"; [ $rc = 2 ] || fail "unknown command: exit $rc, want 2"

# A partition that is read-only in the kernel (bank 1 always is, from /init; the system may
# run from it): made writable for the one-block write only, read-only again after.
mkdir -p "$T/sys/class/block/part" "$T/bin"; echo 1 > "$T/sys/class/block/part/ro"
printf '#!/bin/sh\ncase "$1" in --getsize64) exit 1 ;; esac\necho "blockdev $*" >> "%s/calls"\n' "$T" > "$T/bin/blockdev"; chmod +x "$T/bin/blockdev"
: > "$T/calls"; rc=0; out=$(PATH="$T/bin:$PATH" CON_NG_SYSFS="$T/sys" sh "$script" set "$T/part" 2>&1) || rc=$?
[ $rc = 0 ] || fail "set on a read-only partition: exit $rc: $out"
[ "$(cat "$T/calls" | tr '\n' ,)" = "blockdev --setrw $T/part,blockdev --setro $T/part," ] || fail "set on a read-only partition: $(cat "$T/calls")"
: > "$T/calls"; rc=0; out=$(PATH="$T/bin:$PATH" CON_NG_SYSFS="$T/sys" sh "$script" clear "$T/part" 2>&1) || rc=$?
[ $rc = 0 ] && [ "$(cat "$T/calls" | tr '\n' ,)" = "blockdev --setrw $T/part,blockdev --setro $T/part," ] || fail "clear on a read-only partition: rc $rc: $(cat "$T/calls")"
echo 0 > "$T/sys/class/block/part/ro"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_SYSFS="$T/sys" sh "$script" set "$T/part" > /dev/null 2>&1
[ -s "$T/calls" ] && fail "a writable partition: its read-only flag was touched: $(cat "$T/calls")"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
