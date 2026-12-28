#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The con-ng installer patch: a stock firmware update package (5.x and 6.x). The stock
# update unpacks it into /www and runs this as root; what it prints goes to the client and
# to /www/fwupdate.txt. It changes nothing until every check has passed, then:
#   - puts the con-ng installer (a kernel with its system in RAM) in the kernel partition of
#     the bank that is not running (that bank's stock firmware is given up: it is replaced
#     by con-ng anyway);
#   - makes that bank the one the boot loader starts next (slc-bootsel: the boot record's
#     bank and count, EEPROM bytes 56 to 63, written and never read).
# At the next restart the installer checks the card, the network and the release, and only
# then installs con-ng on both banks. If it stops, the boot loader returns to this bank by
# itself after four starts.
# This test version takes stock dual-bank cards: 256 and 512 MB.
#
# The surroundings come from variables, for tests/test_patch.sh.
# The stock update's PATH and working directory are not known: both are set here. The
# stock system has no dirname.
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
WWW=${SLCP_WWW:-/www}
PROC=${SLCP_PROC:-/proc}
DEV=${SLCP_DEV:-/dev}
FSTAB=${SLCP_FSTAB:-/etc/fstab}
BOOTLINK=${SLCP_BOOTLINK:-/tmp/boot}
case "$0" in */*) here=${0%/*} ;; *) here=. ;; esac
here=$(cd "$here" && pwd)
name=${here##*/}
BOOTSEL=${SLCP_BOOTSEL:-$here/slc-bootsel}

say() { echo "con-ng: $*"; }
# Whatever happens the package is removed: the stock update then ends without a restart.
done_() { rm -f "$WWW/$name.tgz"; exit "$1"; }
stop() { say "STOPPED: $*"; say "nothing was changed"; done_ 1; }

say "installer patch $name"

# --- Checks, changing nothing ---
[ -d "$WWW/1" ] && [ -d "$WWW/2" ] || stop "this unit has one bank (a 128 MB card): not yet supported"
# The running bank as the stock start tells it: its root in this bank's /etc/fstab (sda on
# 6.x, hda on 5.x); /tmp/boot, the link the stock start made from it, must agree.
root=$(awk '$2 == "/" { print $1 }' "$FSTAB")
case "$root" in
/dev/[hs]da1) run=1 target=2 kn=6 ;;
/dev/[hs]da5) run=2 target=1 kn=3 ;;
*) stop "cannot tell which bank is running (the root is '$root')" ;;
esac
disk=${root#/dev/}; disk=${disk%[0-9]}
link=$(readlink "$BOOTLINK" 2> /dev/null)
[ -z "$link" ] || [ "${link##*/}" = "$run" ] || stop "cannot tell which bank is running (fstab: $run, /tmp/boot: $link)"
kpart=$disk$kn
# The stock dual-bank cards, by their partition sizes in KiB (1, 2, 3, 5, 6) and the
# least the disk can hold: 256 MB (5.x and 6.x), and 512 MB (Lantronix's 512 MB image).
# Lantronix's 256 MB image on a larger card is the 256 MB layout. The installer checks the
# exact table again before it changes anything.
parts=$(awk -v d="$disk" '$4 ~ ("^" d "[0-9]+$") && $4 != d "4" { print $4, $3 }' "$PROC/partitions" | sed "s/^$disk//" | tr '\n' ' ')
dsize=$(awk -v d="$disk" '$4 == d { print $3 }' "$PROC/partitions")
case "$parts" in
"1 71664 2 92160 3 7168 5 71664 6 8176 ") card="256 MB" need=250880 ;;
"1 141088 2 191520 3 13104 5 141088 6 13576 ") card="512 MB" need=500472 ;;
*) stop "the card is not a stock dual-bank card (256 or 512 MB)" ;;
esac
[ "${dsize:-0}" -ge "$need" ] || stop "the card is smaller than its partitions"
grep -q "^/dev/$kpart " "$PROC/mounts" && stop "/dev/$kpart is in use"
(cd "$here" && md5sum -c MD5SUMS > /dev/null 2>&1) || stop "the package is damaged (MD5SUMS)"
size=$(wc -c < "$here/installer.uImage")
[ "$size" -le $(($(awk -v p="$kpart" '$4 == p { print $3 }' "$PROC/partitions") * 1024)) ] || stop "the installer is too big for /dev/$kpart"
sum=$(awk '$2 == "installer.uImage" { print $1 }' "$here/MD5SUMS")
[ -x "$BOOTSEL" ] || stop "no slc-bootsel in the package"

# --- The installer into bank $target, then that bank chosen ---
say "stock $card dual-bank card; bank $run is running; the installer goes into bank $target (/dev/$kpart)"
dd if="$here/installer.uImage" of="$DEV/$kpart" bs=65536 conv=notrunc 2> /dev/null || stop "writing /dev/$kpart failed"
sync
echo 3 > "$PROC/sys/vm/drop_caches" 2> /dev/null
back=$(dd if="$DEV/$kpart" bs=512 count=$(((size + 511) / 512)) 2> /dev/null | head -c "$size" | md5sum | cut -d' ' -f1)
if [ "$back" != "$sum" ]; then
    say "STOPPED: /dev/$kpart does not read back as written; bank $target cannot start"
    say "the boot loader still starts bank $run: do not choose bank $target"
    done_ 1
fi
# Its own words go into the report: the stock update throws standard error away.
if ! why=$("$BOOTSEL" "$target" 2>&1); then
    say "STOPPED: the boot loader's bank could not be set; bank $run starts as before"
    say "($why)"
    say "bank $target now holds the installer (its stock firmware was replaced)"
    done_ 1
fi
say "done: the next start runs the con-ng installer (bank $target)"
say "restart the unit now (admin reboot); the front panel shows each step"
say "it checks everything before changing the card; if it stops, the unit returns to bank $run after four starts"
done_ 0
