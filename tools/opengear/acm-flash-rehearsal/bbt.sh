#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The chip's bad block tables, on nandsim with patch 0007 (nandk.sh): are the last 8 blocks kept from UBI, is nothing written there
# at a start, and is a block that goes bad later still known after a restart, for us and for a kernel like Opengear's?
# "rescan" looks at the flash as a restart does: 1 as con-ng, 2 as Opengear's kernel (and the boot loader).
cd /srv/slc16/acm-flash; k=$PWD/cases/bbt-kit; mkdir -p $k; cp src/opengear-acm7000/install/con-ng-flash kitR/con-ubi kitg/mkfactory kitg/markbad inst-nand/acm-mlc.ko $k/; cp inst-nand/acm-mlc.ko $k/mlc-nand.ko
run() { # NAME ARGUMENTS COMMANDS
    d=cases/bbt-$1; mkdir -p $d; truncate -s 1M $d/flash.raw
    FILES=$k K=nand MEM=1536 EXTRA="ubi.protect=0 nandsim.id_bytes=0x2c,0x44,0x44,0x4b nandsim.bch=40 nandsim.badblocks=90,91,511 nandsim.parts=2047 nandsim.access_delay=0 nandsim.do_delays=0 $2" UNTIL="== END" ./vm.sh bbt-$1 ram 900 "cd /root/f; P=/sys/module/nandsim/parameters
bad() { cat /sys/class/ubi/ubi0/bad_peb_count; }
last() { sleep 2; dmesg -c > /tmp/d; grep -c 'LAST BLOCKS' /tmp/d; }
dmesg | grep LOOK; $3"
    echo "=== $1: $2"; tr -d '\r' < $d/console.log | grep -a "LOOK\|LAST BLOCKS\|^T \|no good bad\|good PEBs\|acm-mlc:\|mark PEB\|DYING\|free blocks\|bad block\|Bad block table w" | sed 's/^\[[ 0-9.]*\] //' | uniq
}
# (what a kernel does that keeps only the tables' own two blocks: this must show writes in the last 8)
run old "nandsim.fbbt=0" 'dmesg -c > /dev/null; ./con-ubi bad 0 | sed "s/^/T bad, of the last, needed: /"; ./con-ubi attach 0; ./mkfactory; echo "T last 8 blocks touched: $(last) times; UBI counts $(bad)"' &
run module "nandsim.fbbt=0" 'insmod ./mlc-nand.ko; echo "T insmod $?"; dmesg -c > /dev/null; ./con-ubi bad 0 | sed "s/^/T bad, of the last, needed: /"; ./con-ubi attach 0; ./mkfactory; echo "T last 8 blocks touched: $(last) times; UBI counts $(bad)"
./con-ubi detach; ./markbad 300; echo "T marked 300: $?, touched $(last)"; grep "Bad block table w" /tmp/d; echo 1 > $P/rescan; echo 2 > $P/rescan; rmmod acm-mlc; echo "T rmmod $?"' &
run new "nandsim.fbbt=1" 'dmesg -c > /dev/null; ./con-ubi bad 0 | sed "s/^/T bad, of the last, needed: /"; ./con-ubi attach 0; ./mkfactory; echo "T last 8 blocks touched: $(last) times; UBI counts $(bad)"; ./con-ubi detach
echo 1 > $P/rescan; echo "T looked again, touched $(last)"
./markbad 300; echo "T marked 300: $?, touched $(last)"; echo 1 > $P/rescan; echo 2 > $P/rescan; echo "T both looked, touched $(last)"
for h in 1 2 3; do echo $h > $P/hurt; echo 1 > $P/rescan; echo "T hurt $h: looked, touched $(last)"; ./markbad 40$h; echo "T marked 40$h: $?"; sleep 1; dmesg | grep "LAST BLOCKS\|table written"; dmesg -c > /dev/null; echo 1 > $P/rescan; echo 2 > $P/rescan; echo "T both looked, touched $(last)"; done
echo 1 > $P/hurt; echo 2 > $P/rescan; echo "T like Opengear, one hurt: touched $(last)"; echo 1 > $P/hurt; echo 2 > $P/hurt; echo 1 > $P/rescan; echo "T both hurt, ours: touched $(last)"' &
run dying "nandsim.fbbt=1" 'dmesg -c > /dev/null; ./con-ubi attach 0; ./mkfactory; sleep 1; echo 3 > $P/dying; for l in 1 2 3 4 5 6; do head -c 2080768 /dev/urandom | ./con-ubi leb-put 3 $l; done; ./con-ubi clear 3; sleep 5; echo "T UBI counts $(bad), read-only $(cat /sys/class/ubi/ubi0/ro_mode)"; dmesg | grep "LAST BLOCKS" | grep -v "block 204[67]"; ./con-ubi detach; echo 1 > $P/rescan; echo 2 > $P/rescan; ./con-ubi attach 0; echo "T after a restart UBI counts $(bad)"; ./con-ubi detach; ./con-ng-flash check' &
wait
