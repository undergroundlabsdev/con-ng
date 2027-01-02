#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# base.raw is Opengear's flash; one.raw: con-ng just installed; installed.raw: and started once, confirmed.
cd /srv/slc16/acm-flash; rm -f base.raw; B=~/acm7004-factory-backup-2026-12-24; python3 fakeflash.py make base.raw $B/image_1.bin.gz $B/config_1-2026-12-31.bin.gz
mkdir -p cases/base; cp --sparse=always base.raw cases/base/flash.raw
UNTIL="== END" ./vm.sh base ram 400 'echo hello > /var/lib/con-ng/testmark; (while :; do echo OPS $(cat /sys/module/block2mtd/parameters/ops); sleep 0.3; done) & /root/f/con-ng-flash install; echo "rc $?"'
tr -d '\r' < cases/base/console.log | grep -a "^OPS\|^[0-9]\. \|^DONE\|^STOP\|^rc" | awk '/^OPS/{o=$0;next}{print o; print}'
cp --sparse=always cases/base/flash.raw one.raw
CMD='while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; echo CO ops $(cat $OPS); con-update status; /usr/lib/con-ng/con-ubi record; ip addr show eth0; ip route; con-power restart -y' UNTIL="Restarting system" ./vm.sh base flash 400
tr -d '\r' < cases/base/console.log | sed -n '/^CO/,$p'; cp --sparse=always cases/base/flash.raw installed.raw
tr -d '\r' < cases/base/console.log | sed -n 's/.*sshd: host key 256 \(SHA256:[^ ]*\).*/\1/p' > hostkey; cat hostkey
# real.raw: the real image, just installed
mkdir -p cases/real; cp --sparse=always base.raw cases/real/flash.raw
FILES=$PWD/kitR UNTIL="== END" ./vm.sh real ram 400 '/root/f/con-ng-flash install; echo "rc $?"'
tr -d '\r' < cases/real/console.log | grep -a "^STOP\|^DONE\|^rc\|^ops\|   volume .: comp"; cp --sparse=always cases/real/flash.raw real.raw
