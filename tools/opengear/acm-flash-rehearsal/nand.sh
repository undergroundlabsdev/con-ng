#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The installer on nandsim: 8 KB pages, 744 bytes beside each, blocks of 2 MB, 4 GB, BCH 40 bits per KB, bad blocks, and
# up to BITS bits flipped in one page of a hundred or so. All in memory: one run.
cd /srv/slc16/acm-flash; d=cases/nand${BITS:-0}; k=$PWD/$d/kit; mkdir -p $k; cp kitR/* kitg/mkfactory $k/; truncate -s 1M $d/flash.raw
FILES=$k K=nand MEM=1536 EXTRA="ubi.protect=0 nandsim.id_bytes=0x2c,0x44,0x44,0x4b nandsim.bch=40 nandsim.badblocks=90,91,511 nandsim.parts=2047 nandsim.bitflips=${BITS:-0} nandsim.access_delay=0 nandsim.do_delays=0" UNTIL="== END" ./vm.sh nand${BITS:-0} ram 3000 '
cd /root/f; dmesg | grep -iE "nand|bch"; cat /proc/mtd; ./con-ubi attach 0; sleep 1; ./mkfactory; ./con-ubi list; for v in 0 1 2; do ./con-ubi read $v 0 6242304 | sha256sum; done; ./con-ubi detach
time ./con-ng-flash check; time ./con-ng-flash install; echo "rc $?"
./con-ubi attach 0; sleep 1; for v in 0 1 2; do ./con-ubi read $v 0 6242304 | sha256sum; done; ./con-ubi list; cat /sys/class/mtd/mtd0/corrected_bits /sys/class/mtd/mtd0/ecc_failures; ./con-ubi detach
./con-ng-flash remove; echo "rc $?"; dmesg | grep "LAST BLOCKS" || echo "last 8 blocks: nothing written or erased"'
tr -d '\r' < $d/console.log | grep -av "con-ng-flash:\|ubi0: \|UBIFS" | sed -n '/web UI/,$p'
