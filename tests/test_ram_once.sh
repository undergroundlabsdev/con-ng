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

# A SquashFS system image (the system's since 2026-12-09): "hsqs" at byte 0, and its size
# (bytes_used) as 8 little-endian bytes at 40. The same rule: it must end before the
# partition's last block. Its superblock is written here byte by byte, so the case runs
# without mksquashfs; the rest of the partition is random bytes.
# sq FILE BYTES_USED [HIGH]: a 1 MiB partition with such a superblock; HIGH is the upper
# 32 bits of the size (0 if not given).
le32() { printf "$(printf '\\%03o\\%03o\\%03o\\%03o' $(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24 & 255)))"; }
sq() {
    head -c 1048576 /dev/urandom > "$1"
    printf 'hsqs' | dd of="$1" bs=1 conv=notrunc 2>/dev/null
    { le32 "$2"; le32 "${3:-0}"; } | dd of="$1" bs=1 seek=40 conv=notrunc 2>/dev/null
    printf '\0\0' | dd of="$1" bs=1 seek=1080 conv=notrunc 2>/dev/null   # no ext2 magic by chance
}
[ "$(le32 1044481 | hexdump -v -e '1/1 "%02x"')" = 01f00f00 ] || fail "the test's own little-endian bytes are wrong"
sq "$T/sq" 524288; sqsum=$(body "$T/sq")
once check "$T/sq"; [ $rc = 1 ] || fail "SquashFS, fresh: check gave $rc, want 1"
once set "$T/sq"; [ $rc = 0 ] || fail "set on a SquashFS image that takes half the partition: exit $rc: $out"
once check "$T/sq"; [ $rc = 0 ] || fail "SquashFS, after set: check gave $rc, want 0"
[ "$(body "$T/sq")" = "$sqsum" ] || fail "SquashFS: set changed something other than the last 4096 bytes"
once clear "$T/sq"; [ $rc = 0 ] || fail "SquashFS: clear: exit $rc: $out"
once check "$T/sq"; [ $rc = 1 ] || fail "SquashFS, after clear: check gave $rc, want 1"
# Up to the last block exactly is room enough (the last block starts at 1,044,480); a size
# that is not whole blocks counts as rounded up to 4096, as the image is padded.
sq "$T/sq" 1044480; once set "$T/sq"; [ $rc = 0 ] || fail "set on a SquashFS image that ends where the last block starts: exit $rc: $out"
sq "$T/sq" 1040385; once set "$T/sq"; [ $rc = 0 ] || fail "set on a SquashFS image that ends in the block before the last: exit $rc: $out"
# One byte into the last block, the whole partition, more than the partition: refused,
# nothing written, and said why.
for used in 1044481 1048576 2097152; do
    sq "$T/sq" "$used"; sqsum=$(sha256sum < "$T/sq")
    once set "$T/sq"; [ $rc = 1 ] || fail "set on a SquashFS image of $used bytes in a 1 MiB partition: exit $rc, want 1"
    echo "$out" | grep -q 'filesystem.*last block' || fail "SquashFS of $used bytes: does not say why: $out"
    [ "$(sha256sum < "$T/sq")" = "$sqsum" ] || fail "SquashFS of $used bytes: set wrote to the partition"
    once check "$T/sq"; [ $rc = 1 ] || fail "SquashFS of $used bytes: the mark is there after a refused set"
done
# A size beyond 32 bits is not read as its low half (which here would fit): refused.
sq "$T/sq" 524288 1; sqsum=$(sha256sum < "$T/sq")
once set "$T/sq"; [ $rc = 1 ] || fail "set on a SquashFS image of 4 GiB and more: exit $rc, want 1"
[ "$(sha256sum < "$T/sq")" = "$sqsum" ] || fail "SquashFS of 4 GiB and more: set wrote to the partition"
sq "$T/sq" 2147483648; sqsum=$(sha256sum < "$T/sq")
once set "$T/sq"; [ $rc = 1 ] || fail "set on a SquashFS image of 2 GiB: exit $rc, want 1"
[ "$(sha256sum < "$T/sq")" = "$sqsum" ] || fail "SquashFS of 2 GiB: set wrote to the partition"
# The largest size under that refusal, 2 GiB less one byte (review M2): refused as too large
# for the partition, and no number the shell works out on the way passes 31 bits (rounding
# it up to whole blocks first did: a shell with 32-bit arithmetic then saw a negative size,
# which "fits"). The shell's own trace shows every value it assigned and compared.
sq "$T/sq" 2147483647; sqsum=$(sha256sum < "$T/sq")
once set "$T/sq"; [ $rc = 1 ] || fail "set on a SquashFS image of 2 GiB less a byte: exit $rc, want 1"
echo "$out" | grep -q 'filesystem.*last block' || fail "SquashFS of 2 GiB less a byte: does not say why: $out"
[ "$(sha256sum < "$T/sq")" = "$sqsum" ] || fail "SquashFS of 2 GiB less a byte: set wrote to the partition"
big=$(sh -x "$script" set "$T/sq" 2>&1 | grep '^+' | grep -v "ram-once: the filesystem" | tr -c '0-9\n' ' ' | tr ' ' '\n' | awk 'length($0) >= 10 && $0 + 0 > 2147483647' | sort -u | tr '\n' ' ')
[ -z "$big" ] || fail "SquashFS of 2 GiB less a byte: the arithmetic passes 31 bits: $big"
# Just under it and whole blocks (2 GiB less 4096), in a partition far smaller: refused too.
sq "$T/sq" 2147479552; once set "$T/sq"; [ $rc = 1 ] || fail "set on a SquashFS image of 2 GiB less a block: exit $rc, want 1"
# A size of nothing is no filesystem.
sq "$T/sq" 0; once set "$T/sq"; [ $rc = 1 ] || fail "set on a SquashFS superblock of size 0: exit $rc, want 1"
# The magic elsewhere than at the start, or the other byte order's ("sqsh"): neither
# SquashFS nor ext2, refused as any other content is.
sq "$T/sq" 524288; printf 'xhsqs' | dd of="$T/sq" bs=1 conv=notrunc 2>/dev/null; sqsum=$(sha256sum < "$T/sq")
once set "$T/sq"; [ $rc = 1 ] || fail "set with hsqs one byte in: exit $rc, want 1"
[ "$(sha256sum < "$T/sq")" = "$sqsum" ] || fail "hsqs one byte in: set wrote to the partition"
sq "$T/sq" 524288; printf 'sqsh' | dd of="$T/sq" bs=1 conv=notrunc 2>/dev/null
once set "$T/sq"; [ $rc = 1 ] || fail "set on a big-endian SquashFS magic: exit $rc, want 1"
echo "$out" | grep -q 'neither a SquashFS nor an ext2 filesystem' || fail "neither: does not say so: $out"
# A real image, where the workstation can make one: it fits a partition with room after
# it, and is refused on one it fills.
if command -v mksquashfs > /dev/null 2>&1; then
    mkdir -p "$T/tree/etc"; : > "$T/tree/etc/con-ng-root"; head -c 65536 /dev/urandom > "$T/tree/blob"
    mksquashfs "$T/tree" "$T/real.sqfs" -noappend -all-root > /dev/null 2>&1 || fail "mksquashfs"
    realsize=$(wc -c < "$T/real.sqfs")
    cp "$T/real.sqfs" "$T/realfull"                              # the partition is the image, no more
    once set "$T/realfull"; [ $rc = 1 ] || fail "set on a real SquashFS image that fills its partition ($realsize bytes): exit $rc, want 1"
    { cat "$T/real.sqfs"; head -c 8192 /dev/zero; } > "$T/realroom"
    once set "$T/realroom"; [ $rc = 0 ] || fail "set on a real SquashFS image with 8 KiB after it: exit $rc: $out"
    [ "$(head -c "$realsize" "$T/realroom" | sha256sum)" = "$(sha256sum < "$T/real.sqfs")" ] || fail "set changed a real SquashFS image"
fi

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
