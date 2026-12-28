#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# tools/make-card.sh: the system is a SquashFS image written as it is, the unit's own files
# (SSH host key, FPGA design file) go onto the settings, a new settings filesystem has a
# journal and one carried over from an old card is kept as it is.
# Needs e2fsprogs and sfdisk on the host (skipped, with a message, without them).
set -u
cd "$(dirname "$0")/.." || exit 1
tool=$PWD/tools/make-card.sh
PATH=$PATH:/usr/sbin:/sbin
for t in debugfs mke2fs e2fsck resize2fs sfdisk ssh-keygen; do
    command -v "$t" > /dev/null 2>&1 || { echo "SKIP test_make_card: no $t on this host"; exit 0; }
done
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL test_make_card: $*"; exit 1; }

P1=32 P2=131072 P3=294912 P5=327712 P6=458784
part() { dd if="$1" bs=512 skip="$2" count="$3" status=none; }
# on IMG PARTITION-START COMMAND: a debugfs command on a filesystem inside the card image.
on() { debugfs -R "$3" "$1?offset=$(($2 * 512))" 2> /dev/null; }
mode_of() { on "$1" "$2" "stat $3" | sed -n 's/.*Type: \([a-z]*\) *Mode: *\([0-7]*\).*/\1 \2/p'; }
owner_of() { on "$1" "$2" "stat $3" | sed -n 's/^User: *\([0-9]*\) *Group: *\([0-9]*\).*/\1 \2/p'; }
features_of() { on "$1" "$2" stats | sed -n 's/^Filesystem features: *//p'; }

# A made-up system image: SquashFS by its first four bytes, a whole number of sectors.
{ printf hsqs; head -c 1048572 /dev/urandom; } > "$T/sys.squashfs"
head -c 300000 /dev/urandom > "$T/uImage"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$T/key"
printf 'a made-up design\n' > "$T/fake.jam"

# 1. A new card: the image as it is in partitions 1 and 5 (zeros after it), the kernel in 3
#    and 6, the key and the design file on the settings, which have a journal.
sh "$tool" "$T/card.img" --rootfs "$T/sys.squashfs" --kernel "$T/uImage" --fpga "$T/fake.jam" --hostkey "$T/key" > "$T/out" 2>&1 ||
    fail "a new card: $(cat "$T/out")"
[ "$(wc -c < "$T/card.img")" = $((501760 * 512)) ] || fail "the card is not 501760 sectors"
truncate -s $((131040 * 512)) "$T/want-system"
dd if="$T/sys.squashfs" of="$T/want-system" conv=notrunc status=none
for p in $P1 $P5; do
    part "$T/card.img" $p 131040 | cmp -s - "$T/want-system" || fail "the partition at sector $p is not the system image as given"
done
for p in $P3 $P6; do
    part "$T/card.img" $p 32768 | head -c 300000 | cmp -s - "$T/uImage" || fail "the partition at sector $p does not start with the kernel"
done
on "$T/card.img" $P2 stats | grep -q 'Filesystem volume name: *con-ng-state' || fail "the settings have no label con-ng-state"
[ "$(features_of "$T/card.img" $P2 | tr ' ' '\n' | sort | tr '\n' ' ')" = "dir_index ext_attr filetype has_journal large_file resize_inode sparse_super " ] ||
    fail "new settings: features '$(features_of "$T/card.img" $P2)', want ext2's and has_journal only"
[ "$(mode_of "$T/card.img" $P2 /ssh)" = "directory 0700" ] || fail "ssh/ is '$(mode_of "$T/card.img" $P2 /ssh)'"
[ "$(mode_of "$T/card.img" $P2 /ssh/ssh_host_ed25519_key)" = "regular 0600" ] || fail "the key's mode"
[ "$(mode_of "$T/card.img" $P2 /ssh/ssh_host_ed25519_key.pub)" = "regular 0644" ] || fail "the public key's mode"
[ "$(mode_of "$T/card.img" $P2 /fpga/multi1_rev1.jam)" = "regular 0644" ] || fail "the design file's mode"
for f in /ssh /ssh/ssh_host_ed25519_key /ssh/ssh_host_ed25519_key.pub /fpga /fpga/multi1_rev1.jam; do
    [ "$(owner_of "$T/card.img" $P2 $f)" = "0 0" ] || fail "$f is not root's"
done
on "$T/card.img" $P2 "cat /ssh/ssh_host_ed25519_key" | cmp -s - "$T/key" || fail "the key on the settings is not the one given"
on "$T/card.img" $P2 "cat /ssh/ssh_host_ed25519_key.pub" | cmp -s - "$T/key.pub" || fail "the public key on the settings is not the one given"
on "$T/card.img" $P2 "cat /fpga/multi1_rev1.jam" | cmp -s - "$T/fake.jam" || fail "the design file on the settings is not the one given"
grep -q 'with a journal' "$T/out" && grep -q 'host key on the settings' "$T/out" || fail "the summary: $(cat "$T/out")"

# 2. Without a key: none is made here (the system makes one at its first start).
sh "$tool" "$T/card2.img" --rootfs "$T/sys.squashfs" --kernel "$T/uImage" > "$T/out" 2>&1 || fail "a card without a key: $(cat "$T/out")"
[ -z "$(mode_of "$T/card2.img" $P2 /ssh)" ] || fail "without --hostkey the settings have an ssh/"
grep -q 'no host key' "$T/out" || fail "without --hostkey the summary does not say so"

# 3. Refused: an ext2 image as the system (those of before), an image that reaches the
#    partition's last 4 KiB, a kernel larger than its partition.
truncate -s 4M "$T/sys.ext2"; mke2fs -q -F -t ext2 "$T/sys.ext2" > /dev/null 2>&1
if sh "$tool" "$T/no.img" --rootfs "$T/sys.ext2" --kernel "$T/uImage" > "$T/out" 2>&1; then fail "an ext2 system image was accepted"; fi
grep -q 'not a SquashFS image' "$T/out" || fail "ext2 refused without saying why: $(cat "$T/out")"
[ ! -e "$T/no.img" ] || fail "a refused image left a card"
printf hsqs > "$T/big.squashfs"; truncate -s $((131040 * 512 - 4096)) "$T/big.squashfs"
sh "$tool" "$T/big.img" --rootfs "$T/big.squashfs" --kernel "$T/uImage" > "$T/out" 2>&1 || fail "the largest image that fits was refused: $(cat "$T/out")"
printf 'x' >> "$T/big.squashfs"
if sh "$tool" "$T/no.img" --rootfs "$T/big.squashfs" --kernel "$T/uImage" > "$T/out" 2>&1; then fail "an image into the last 4 KiB was accepted"; fi
truncate -s $((32768 * 512 + 1)) "$T/bigkernel"
if sh "$tool" "$T/no.img" --rootfs "$T/sys.squashfs" --kernel "$T/bigkernel" > "$T/out" 2>&1; then fail "a kernel larger than its partition was accepted"; fi
rm -f "$T/big.img" "$T/big.squashfs" "$T/bigkernel" "$T/card2.img"

# 4. From an old card (the first layout: the vendor's system in partition 1 with the design
#    file, an ext2 system of before in partition 5 with a host key, the settings after 40 MiB
#    of it, ext2 without a journal). The settings are kept as they are (no journal: the unit
#    adds it), grown to partition 2; the key comes from the old system image when the
#    settings have none, and the settings' own key wins when they have one.
OLD_P1=32 OLD_P5=342048
mkdir -p "$T/t1/bin" "$T/t5/etc/ssh" "$T/st/users"
printf 'the old design\n' > "$T/t1/bin/multi1_rev1.jam"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$T/t5/etc/ssh/ssh_host_ed25519_key"
echo kept > "$T/st/users/admin"
truncate -s 16M "$T/old-p1"; mke2fs -q -F -t ext2 -d "$T/t1" "$T/old-p1" > /dev/null 2>&1 || fail "could not make the old bank 1"
truncate -s 16M "$T/old-p5"; mke2fs -q -F -t ext2 -d "$T/t5" "$T/old-p5" > /dev/null 2>&1 || fail "could not make the old bank 2"
old_card() { # old_card OUT STATE-TREE
    truncate -s 30700K "$T/old-state"
    mke2fs -q -F -t ext2 -O ^has_journal -b 1024 -L con-ng-state -m 0 -d "$2" "$T/old-state" > /dev/null 2>&1 || fail "could not make the old settings"
    rm -f "$1"; truncate -s $((501760 * 512)) "$1"
    dd if="$T/old-p1" of="$1" bs=512 seek=$OLD_P1 conv=notrunc status=none
    dd if="$T/old-p5" of="$1" bs=512 seek=$OLD_P5 conv=notrunc status=none
    dd if="$T/old-state" of="$1" bs=512 seek=$((OLD_P5 + 41943040 / 512)) conv=notrunc status=none
    rm -f "$T/old-state"
}
old_card "$T/old.img" "$T/st"
sh "$tool" "$T/card4.img" --rootfs "$T/sys.squashfs" --kernel "$T/uImage" --from-card "$T/old.img" > "$T/out" 2>&1 ||
    fail "from an old card: $(cat "$T/out")"
case " $(features_of "$T/card4.img" $P2) " in *" has_journal "*) fail "settings carried over were given a journal here (the unit does that)" ;; esac
grep -q 'no journal yet' "$T/out" || fail "from an old card: the summary does not say the journal is still to come"
[ "$(on "$T/card4.img" $P2 "cat /users/admin")" = kept ] || fail "the old settings' files were not carried over"
on "$T/card4.img" $P2 stats | grep -q "Block count: *$((163840 / 2))\$" || fail "the settings were not grown to partition 2"
on "$T/card4.img" $P2 "cat /ssh/ssh_host_ed25519_key" | cmp -s - "$T/t5/etc/ssh/ssh_host_ed25519_key" ||
    fail "the old system image's host key did not go onto the settings"
[ "$(mode_of "$T/card4.img" $P2 /ssh/ssh_host_ed25519_key)" = "regular 0600" ] || fail "from an old card: the key's mode"
on "$T/card4.img" $P2 "cat /fpga/multi1_rev1.jam" | cmp -s - "$T/t1/bin/multi1_rev1.jam" || fail "the old card's design file did not go onto the settings"
part "$T/card4.img" $P5 131040 | cmp -s - "$T/want-system" || fail "from an old card: partition 5 is not the system image as given"

mkdir -p "$T/st/ssh"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$T/st/ssh/ssh_host_ed25519_key"
old_card "$T/old.img" "$T/st"
sh "$tool" "$T/card5.img" --rootfs "$T/sys.squashfs" --kernel "$T/uImage" --from-card "$T/old.img" > "$T/out" 2>&1 ||
    fail "from an old card with a key on its settings: $(cat "$T/out")"
on "$T/card5.img" $P2 "cat /ssh/ssh_host_ed25519_key" | cmp -s - "$T/st/ssh/ssh_host_ed25519_key" ||
    fail "the settings' own host key was replaced by the old system image's"
grep -q "settings' own host key kept" "$T/out" || fail "the summary does not say the settings' key was kept"

echo "ok test_make_card"
