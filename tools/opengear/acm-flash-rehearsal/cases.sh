#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# cases.sh install|update N [PAIR]: one power cut, in the Nth write or erase, and what the unit does after it. One line.
# The image installed, and the one updated to, is the real one (kitR); the update is done by a test image, which runs commands.
cd /srv/slc16/acm-flash; kind=$1 n=$2 pair=${3:-0}; c=$kind-$n-$pair; d=cases/$c; rm -rf $d; mkdir -p $d
base=$(python3 fakeflash.py sums base.raw)
end() { echo "$c: $*"; echo "$c: $*" > $d/result; case "$*" in ok*) rm -f $d/flash.raw;; esac; exit; }
# (the message of fakenand may not get out before the power is gone; a machine that ended by itself says it too)
cutof() { grep -aq "== END\|Restarting system" $1 && echo "no cut" || echo "cut at $n"; }
start() { python3 fakeflash.py boot $d/flash.raw $d/b 2>&1 | tail -1; }
safe() { [ "$(python3 fakeflash.py sums $d/flash.raw)" = "$base" ] || end "BAD: Opengear's volumes changed ($1)"; }
if [ $kind = install ]; then
    cp --sparse=always base.raw $d/flash.raw
    FILES=$PWD/kitR CUT=$n PAIR=$pair UNTIL="== END|POWER CUT" ./vm.sh $c ram 500 '/root/f/con-ng-flash install; echo "rc $?"'
    cut=$(cutof $d/console.log); last=$(grep -a "^[0-9]\.\|^DONE" $d/console.log | tail -1); cp $d/console.log $d/1.log
    safe cut; s=$(start)
    case "$s" in
    FACTORY*)
        FILES=$PWD/kitR UNTIL="== END" ./vm.sh $c ram 500 '/root/f/con-ng-flash install; echo "rc $?"'; cp $d/console.log $d/2.log
        grep -aq "^rc 0" $d/2.log || end "BAD: after [$last] $cut, install again: $(grep -a "^STOPPED" $d/2.log)"
        safe again; t=$(start); case "$t" in CONNG*) ;; *) end "BAD: after the second install: $t";; esac ;;
    CONNG*) ;;
    *) end "BAD: after [$last] $cut: $s" ;;
    esac
    UNTIL="boot-confirm: confirmed" ./vm.sh $c flash 400 > /dev/null
    grep -aq "boot-confirm: confirmed" $d/console.log && grep -aq "settings: mounted" $d/console.log || end "BAD: con-ng does not start well after [$last] $cut"
    end "ok: [$last] $cut -> ${s%% zImage*}; installed and confirmed"
fi
cp --sparse=always installed.raw $d/flash.raw
truncate -s 0 $d/i2; cp kitR/acm7000-flash.img $d/i2; size=$(stat -c %s $d/i2); sha=$(sha256sum < $d/i2 | cut -d' ' -f1)
export IMG2=$PWD/$d/i2
CUT=$n PAIR=$pair UNTIL="POWER CUT|Restarting system|Power down" CMD="while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done
for v in vda vdb vdc; do [ \$((\$(cat /sys/class/block/\$v/size) * 512)) = $size ] && break; done
echo T1 ops \$(cat \$OPS); echo changed > /var/lib/con-ng/testmark2
con-update image $sha < /dev/\$v; echo T2 rc \$? ops \$(cat \$OPS)
con-update boot; echo T3 rc \$? ops \$(cat \$OPS); con-power restart -y" ./vm.sh $c flash 700 > /dev/null
cp $d/console.log $d/1.log; cut=$(cutof $d/1.log); last=$(grep -a "^T[0-9]" $d/1.log | tail -1)
safe cut; s=$(start); case "$s" in CONNG*) ;; *) end "BAD: after [$last] $cut: $s";; esac
UNTIL="boot-confirm: confirmed" ./vm.sh $c flash 500 > /dev/null
grep -aq "boot-confirm: confirmed" $d/console.log && grep -aqF "host key 256 $(cat hostkey)" $d/console.log || end "BAD: after [$last] $cut: no good start, or the settings are gone"
safe start
end "ok: [$last] $cut -> ${s%% zImage*}; runs $(tr -d '\r' < $d/console.log | sed -n 's/.*con-ng start: \(volume [35]: .*\)/\1/p' | tail -1), settings kept$(grep -a -o 'ALERT: the settings.*' $d/console.log | head -1)"
