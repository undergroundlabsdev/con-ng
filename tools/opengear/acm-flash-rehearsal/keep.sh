#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# keep.sh ram | lost | half N...: the settings and the master key where a factory reset or a restore goes wrong, in
# the whole system. "BAD" is a fault.
#   ram     the system started from RAM ($RAM, its root): a factory reset there is refused, and the key in the SPI chip stays
#   lost    the settings do not mount and there is no copy: con-reset, as the Erase button runs it, makes them new
#   half    the settings are made anew from the copy, and the power goes in the Nth write of that start: the next one has them whole.
#           "late" is where the files themselves are copied (the next start says "cut short"): one of the Ns must be there
#   ops     how many writes a start makes that makes the settings anew: what the Ns of half go up to
cd /srv/slc16/acm-flash; n=$1; shift; c=z-$n$1; d=cases/$c; rm -rf $d; mkdir -p $d; f=$d/flash.raw; export KEY=1
RAM=${RAM:-/srv/slc16/out-acmf-acm/images/rootfs.cpio.xz}
p() { echo "keep $n: $*"; }
run() { rm -f $d/console.log; CMD="$1
echo T9" UNTIL="^T9|Restarting system|POWER CUT" ./vm.sh $c flash 700 > /dev/null; cp $d/console.log $d/$((++i)).log; tr -d '\r' < $d/console.log > $d/now; }
i=0 W='while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; sleep 3'
see() { if grep -aqE -- "$1" $d/now; then p "ok: $2"; else p "BAD: $2: no \"$1\""; fi; }
not() { if grep -aqE -- "$1" $d/now; then p "BAD: $2: \"$1\""; else p "ok: $2"; fi; }
damage() { # LEBS-OF-THE-COPY: the settings' volume does not mount; and so many blocks of the copy's are junk
    UNTIL="== END" ./vm.sh $c ram 500 "insmod /root/f/acm-mlc.ko; echo 1 > \$CON_NG_ALLOW; U=/root/f/con-ubi; \$U attach 0; sleep 1; for l in 0 1 2; do head -c 2080768 /dev/urandom | \$U leb-put 7 \$l; done; for l in $*; do head -c 2080768 /dev/urandom | \$U leb-put 6 \$l; done; \$U detach" > /dev/null; }
cp --sparse=always installed.raw $f
case $n in
ram)
    run "$W; echo yes | con-key create; con-key status"; see "^master key: ok" "a key"; cp $d/spi.raw $d/spi.key
    RAMROOT=$RAM K=new UNTIL="== END" ./vm.sh $c ram 500 'sleep 20; con-key status; con-reset -y; echo "RC $?"; CON_NG_RESET_FROM=erase con-reset -y; echo "RCB $?"; con-key reset; echo "KEY $?"; con-key status' > /dev/null
    cp $d/console.log $d/ram.log; tr -d '\r' < $d/console.log > $d/now
    see "^RC 1" "con-reset refused"; see "^RCB 1" "from the button too"; see "^KEY 1" "con-key reset too"; see "runs from RAM" "and why"
    cmp -s $d/spi.raw $d/spi.key && p "ok: the key in the chip is untouched" || p "BAD: the SPI chip changed"
    run "$W; con-key status; cat /var/lib/con-ng/testmark"; see "^master key: ok" "from the flash: the key is there"; see "^hello" "and the settings" ;;
lost)
    damage 0 1
    run 'sleep 25; mount | grep -c ubifs; con-key status; CON_NG_RESET_FROM=erase con-reset -y; echo "RC $?"; sleep 30'
    see "settings: FAILED" "the settings are lost"; see "Restarting system" "the reset restarts the unit"
    run "$W; con-update status; con-users list; cat /var/lib/con-ng/console/audit.log | sed 's/^/REC /'; ls -A /var/lib/con-ng | sed 's/^/LS /'"
    see "settings: mounted" "mounted after it"; see "this start: confirmed" "a good start"; see "admin" "admin is there"; see "^REC .*from the Erase button" "the record says it"; not "^LS console.reset" "the reset is done" ;;
half)
    damage; cp --sparse=always $f $d/damaged.raw
    for x; do
        cp --sparse=always $d/damaged.raw $f
        CUT=$x PAIR=$((x % 2)) run 'sleep 1'
        # (the kernel's own word on it does not always get out before the power goes)
        if grep -aq "^T9" $d/now; then cut="no cut at $x"; else cut="cut at $x"; fi
        run 'echo "MARK $(cat /var/lib/con-ng/testmark)"; ls -A /var/lib/con-ng | sed "s/^/LS /"; cat /var/lib/con-ng/console/users.json | grep -c . | sed "s/^/USERS /"'
        grep -a "settings:" $d/now | cut -c1-160 | sort -u | sed "s/^/keep $n $x:    /"
        if grep -aq "cut short: once more" $d/now; then cut="$cut, late"; fi
        see "^MARK hello" "$cut: the settings are whole"; see "^USERS [1-9]" "$cut: with the users"; not "^LS .half" "$cut: nothing half made"
    done ;;
ops)
    damage
    run 'echo "OPS $(cat /sys/module/block2mtd/parameters/ops)"'; see "made anew from the last copy" "made anew"; grep -a "^OPS" $d/now ;;
esac
grep -H "$c:" spi.bad 2> /dev/null; rm -f $f $d/damaged.raw
