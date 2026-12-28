#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The stock patch (patch/pre-update.sh, packaged by tools/make-patch.sh) against a stock
# system made of files: /www with both banks, /proc's cmdline, partitions and mounts, the
# kernel partitions as files, a slc-bootsel that records its call.
#   - running bank 1: the installer goes to hda6 exactly, slc-bootsel 2, the package removed;
#   - running bank 2: hda3 and slc-bootsel 1;
#   - refused, nothing written and no bank chosen: one bank only; another card; the target
#     mounted; a damaged package; a bank that cannot be told.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
mkdir -p "$T/img"
head -c 3000000 /dev/urandom > "$T/img/uImage"
printf '#!/bin/sh\necho "bootsel $*" >> "%s/calls"\n' "$T" > "$T/img/slc-bootsel"; chmod 755 "$T/img/slc-bootsel"
sh tools/make-patch.sh 0.0.1-t "$T/img" "$T/out" > /dev/null || fail "make-patch"
name=con-ng-slc-installer-0.0.1-t
[ "$(md5sum < "$T/out/$name.tgz" | cut -c1-32)" = "$(cat "$T/out/$name.md5")" ] || fail "the key is not the package's MD5"
[ "$(tar -tzf "$T/out/$name.tgz" | LC_ALL=C sort | tr "\n" " " | sed "s/ $//")" = "$name/ $name/MD5SUMS $name/installer.uImage $name/pre-update.sh $name/slc-bootsel" ] ||
    fail "package contents: $(tar -tzf "$T/out/$name.tgz" | tr '\n' ' ')"
# partitions DISK: /proc/partitions of a stock 256 MB dual-bank card (sda on 6.x, hda on 5.x)
# The stock layouts' partition sizes in KiB, as /proc/partitions shows them (LAYOUT: 256, 512,
# or 256on512: Lantronix's 256 MB image written to a 512 MB card).
L256="0 250880;1 71664;2 92160;3 7168;4 1;5 71664;6 8176"
L512="0 500976;1 141088;2 191520;3 13104;4 1;5 141088;6 13576"
L256on512="0 500976;1 71664;2 92160;3 7168;4 1;5 71664;6 8176"
LAYOUT=256
partitions() { printf 'major minor  #blocks  name\n\n'; eval "l=\$L$LAYOUT"; echo "$l" | tr ';' '\n' | while read -r p; do
    set -- $p; n=$1; [ "$n" = 0 ] && n=; printf '   8 %5s %10s %s%s\n' "$1" "$2" "$DISKN" "$n"; done; }
# kpsize N: the size in bytes of kernel partition N (3 or 6) in LAYOUT
kpsize() { eval "l=\$L$LAYOUT"; echo "$l" | tr ';' '\n' | awk -v n="$1" '$1 == n { print $2 * 1024 }'; }
setup() { # BANK DISK: the running bank (its root's fstab and /tmp/boot) and the disk's name
    DISKN=$2
    rm -rf "$T/sys"; mkdir -p "$T/sys/www/1" "$T/sys/www/2" "$T/sys/proc/sys/vm" "$T/sys/dev" "$T/sys/etc" "$T/sys/tmp"
    r=1; [ "$1" = 2 ] && r=5
    printf '#\n# fstab file\n#\n/dev/%s%s\t\t\t/\text2\tdefaults\t0 0\n/dev/%s2\t\t\t/www\text2\tdefaults\t1 2\n' "$2" $r "$2" > "$T/sys/etc/fstab"
    ln -s "$T/sys/www/$1" "$T/sys/tmp/boot"
    partitions > "$T/sys/proc/partitions"
    echo "/dev/root / ext2 ro 0 0" > "$T/sys/proc/mounts"
    head -c "$(kpsize 3)" /dev/zero > "$T/sys/dev/${2}3"; head -c "$(kpsize 6)" /dev/zero > "$T/sys/dev/${2}6"
    cp "$T/out/$name.tgz" "$T/sys/www/"; tar -C "$T/sys/www" -xzf "$T/out/$name.tgz"
    : > "$T/calls"
}
# As the stock update runs it: by its path, from another directory, with no PATH.
run() { (cd / && env -i SLCP_WWW="$T/sys/www" SLCP_PROC="$T/sys/proc" SLCP_DEV="$T/sys/dev" SLCP_FSTAB="$T/sys/etc/fstab" \
    SLCP_BOOTLINK="$T/sys/tmp/boot" ${BS:+SLCP_BOOTSEL="$BS"} "$T/sys/www/$name/pre-update.sh") > "$T/said" 2> /dev/null; }  # the stock update keeps only standard output
zero() { [ "$(tr -d '\0' < "$T/sys/dev/$1" | wc -c)" = 0 ] || fail "$2: /dev/$1 was written"; }
refused() { # WHAT
    run && fail "$1: not refused"
    grep -q "STOPPED" "$T/said" || fail "$1: $(cat "$T/said")"
    zero ${DISKN}3 "$1"; zero ${DISKN}6 "$1"; [ -s "$T/calls" ] && fail "$1: a bank was chosen"
    [ -e "$T/sys/www/$name.tgz" ] && fail "$1: the package was left"
    return 0
}
for d in sda hda; do
    setup 1 $d; run || fail "$d bank 1: $(cat "$T/said")"
    [ "$(head -c 3000000 "$T/sys/dev/${d}6" | md5sum)" = "$(md5sum < "$T/img/uImage")" ] || fail "$d bank 1: ${d}6 does not hold the installer"
    [ "$(wc -c < "$T/sys/dev/${d}6")" = $((8176 * 1024)) ] || fail "$d bank 1: ${d}6 changed size"
    zero ${d}3 "$d bank 1"
    [ "$(cat "$T/calls")" = "bootsel 2" ] || fail "$d bank 1: $(cat "$T/calls")"
    [ -e "$T/sys/www/$name.tgz" ] && fail "$d bank 1: the package was left"
    setup 2 $d; run || fail "$d bank 2: $(cat "$T/said")"
    [ "$(head -c 3000000 "$T/sys/dev/${d}3" | md5sum)" = "$(md5sum < "$T/img/uImage")" ] || fail "$d bank 2: ${d}3 does not hold the installer"
    zero ${d}6 "$d bank 2"; [ "$(cat "$T/calls")" = "bootsel 1" ] || fail "$d bank 2: $(cat "$T/calls")"
done
# The 512 MB card, and the 256 MB image on a 512 MB card: the same, on their partitions.
for LAYOUT in 512 256on512; do
    setup 1 sda; run || fail "$LAYOUT bank 1: $(cat "$T/said")"
    [ "$(head -c 3000000 "$T/sys/dev/sda6" | md5sum)" = "$(md5sum < "$T/img/uImage")" ] || fail "$LAYOUT: sda6 does not hold the installer"
    [ "$(wc -c < "$T/sys/dev/sda6")" = "$(kpsize 6)" ] || fail "$LAYOUT: sda6 changed size"
    [ "$(cat "$T/calls")" = "bootsel 2" ] || fail "$LAYOUT: $(cat "$T/calls")"
done
LAYOUT=256
setup 1 sda; rmdir "$T/sys/www/2"; refused "one bank"
setup 1 sda; sed -i 's/ 8176 sda6/ 13000 sda6/' "$T/sys/proc/partitions"; refused "another card"
setup 1 sda; echo "/dev/sda6 /mnt ext2 rw 0 0" >> "$T/sys/proc/mounts"; refused "mounted target"
setup 1 sda; printf x >> "$T/sys/www/$name/installer.uImage"; refused "damaged package"
setup 1 sda; sed -i 's/sda1/sda7/' "$T/sys/etc/fstab"; refused "unknown bank"
setup 1 sda; rm "$T/sys/tmp/boot"; ln -s "$T/sys/www/2" "$T/sys/tmp/boot"; refused "fstab and /tmp/boot disagree"
# slc-bootsel fails: the report says so with its own words; the installer stays written.
setup 1 sda; printf '#!/bin/sh\necho "slc-bootsel: writing EEPROM: Bad thing" >&2\nexit 1\n' > "$T/badsel"; chmod 755 "$T/badsel"
BS=$T/badsel run && fail "a failed bank switch: not reported as a failure"
grep -q "STOPPED: the boot loader's bank could not be set" "$T/said" && grep -q "slc-bootsel: writing EEPROM: Bad thing" "$T/said" ||
    fail "the bank switch's error is not in the report: $(cat "$T/said")"
echo PASS
