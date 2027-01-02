#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# scen.sh NAME: what is not a power cut. Prints lines; "BAD" in one is a fault.
cd /srv/slc16/acm-flash; s=$1; export FILES=$PWD/kitR # (the real image, where no commands are run in it)
 d=cases/s-$s; rm -rf $d; mkdir -p $d; f=$d/flash.raw
is() { python3 fakeflash.py boot $f $d/b 2>&1 | tail -1 | sed 's/ early.*\[/ [/; s/ zImage.*\[/ [/'; }
p() { echo "$s: $*"; }
want() { case "$(is)" in "$1"*) p "ok: $2: $(is)";; *) p "BAD: $2: $(is), not $1";; esac; }
log() { grep -aE "$1" $d/console.log | cut -c1-230 | sed "s/^/$s:    /"; }
start() { ./vm.sh s-$s flash ${T:-500} > /dev/null; }
same() { [ "$(python3 fakeflash.py sums $f)" = "$(python3 fakeflash.py sums base.raw)" ] && p "ok: volumes 0 1 2 4 unchanged" || p "BAD: Opengear's volumes changed"; }
update() { # KIT: written, compared, chosen, restarted
    size=$(stat -c %s $1/acm7000-flash.img) sha=$(sha256sum < $1/acm7000-flash.img | cut -d' ' -f1)
    IMG2=$PWD/$1/acm7000-flash.img UNTIL="Restarting system" CMD="con-update image $sha < /dev/zero; echo EARLY \$?
while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done
for v in vda vdb vdc; do [ \$((\$(cat /sys/class/block/\$v/size) * 512)) = $size ] && break; done
head -c 5000000 /dev/\$v | con-update image $sha; echo SHORT \$?
con-update image $sha < /dev/\$v && con-update boot && con-update stay && con-update boot; echo UPD \$?; con-power restart -y" start; }
case $s in
twice) # the real image, installed and updated to itself twice over: volume 3, 5, 3
    cp --sparse=always installed.raw $f; update kitR; log "^UPD"; want "CONNG volume 5" "first update"
    UNTIL="boot-confirm: confirmed" start; log "con-ng start: vol|boot-confirm"
    UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash check; echo "rc $?"'; log "^con-ng is|^rc"; same ;;
starts) # con-ng never had a good start: three starts of each copy, then Opengear's system
    cp --sparse=always real.raw $f
    for i in 1 2 3; do want "CONNG volume 3" "before start $i"; UNTIL="console: web UI" start; log "con-ng start: vol.*start"; done
    start; log "con-ng start:"; want "CONNG volume 5" "after three of volume 3"
    for i in 1 2 3; do UNTIL="console: web UI" start; log "con-ng start: vol.*start"; done
    start; log "con-ng start:"; want "FACTORY volume 2" "after three of volume 5"; same
    UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash again'; want "CONNG volume 3" "chosen again from RAM" ;;
badsys) # an update whose system does not mount
    cp --sparse=always installed.raw $f; mkdir -p $d/k
    python3 - kit/acm7000-flash.img $d/k/acm7000-flash.img <<'P'
import sys,struct
d=bytearray(open(sys.argv[1],'rb').read()); d[4096+96:4096+18000000]=bytes(18000000-96); open(sys.argv[2],'wb').write(d)
P
    update $d/k; log "^con-update|^volume|^the next|^EARLY|^SHORT|^UPD"; want "CONNG volume 5" "the bad update chosen"
    start; log "con-ng start:"; want "CONNG volume 3" "after one start of it"
    UNTIL="con-ng in volume|ALERT the unit came" start; log "con-ng start:|ALERT"; same ;;
badservice) # an update whose web service is missing; nobody does anything
    cp --sparse=always installed.raw $f; update kitX; log "^UPD"; want "CONNG volume 5" "chosen"
    for i in 1 2 3 4 5 6; do T=1500 UNTIL="ALERT the unit came|boot-confirm: confirmed" AFTER=6 start; log "con-ng start: [v0-9]|boot-confirm|ALERT"; echo "$s: $(is)"; case "$(is)" in "CONNG volume 3"*) grep -aq "ALERT the unit came" $d/console.log && break;; esac; done
    want "CONNG volume 3" "in the end"; same ;;
settings) # the settings do not mount: from the copy; and with no copy either
    cp --sparse=always installed.raw $f
    UNTIL="== END" ./vm.sh s-$s ram 500 'insmod /root/f/acm-mlc.ko; echo 1 > $CON_NG_ALLOW; U=/root/f/con-ubi; $U attach 0; sleep 1; for l in 0 1 2; do head -c 2080768 /dev/urandom | $U leb-put 7 $l; done; $U detach'
    CMD='echo "MARK $(cat /var/lib/con-ng/testmark)"; ls -la /var/lib/con-ng; echo T9' UNTIL="^T9" start; log "settings:|^MARK|sshd: host"
    grep -aq "^MARK hello" $d/console.log && p "ok: the settings came back from the copy" || p "BAD: settings gone"
    UNTIL="== END" ./vm.sh s-$s ram 500 'insmod /root/f/acm-mlc.ko; echo 1 > $CON_NG_ALLOW; U=/root/f/con-ubi; $U attach 0; sleep 1; for l in 0 1 2; do head -c 2080768 /dev/urandom | $U leb-put 7 $l; done; for l in 0 1; do head -c 2080768 /dev/urandom | $U leb-put 6 $l; done; $U detach'
    CMD='sleep 20; mount | grep -c ubifs; con-update status; /usr/lib/con-ng/settings new; echo T9' UNTIL="^T9" start; log "settings:|con-ng start|sshd|console:|^runs|^[0-9]$|^starts"; want "CONNG volume 3" "without record and settings" ;;
reset) # con-reset: everything new, and the old settings not in the copy either
    cp --sparse=always installed.raw $f
    CMD='while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; sleep 5; echo "K1 $(cut -c30-60 /var/lib/con-ng/ssh/*.pub)"; con-reset -y' UNTIL="Restarting system" start; log "^K1|^Done"
    CMD='while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; sleep 9; echo "K2 $(cut -c30-60 /var/lib/con-ng/ssh/*.pub) [$(cat /var/lib/con-ng/testmark)]"; /usr/lib/con-ng/con-ubi leb-get 6 1 > /tmp/x; tail -c +513 /tmp/x | gunzip -c 2>/dev/null | tar -tf - | grep -c testmark; echo T9' UNTIL="^T9" start; log "^K2|^[0-9]$" ;;
full) # image_2 is not empty: refused, nothing written
    python3 fakeflash.py make $f ~/acm7004-factory-backup-2026-12-24/image_1.bin.gz - ~/acm7004-factory-backup-2026-12-24/config_1-2026-12-31.bin.gz; m=$(md5sum < $f)
    UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash check; /root/f/con-ng-flash install; echo "rc $?"'; log "^STOPPED|^rc|^ops"
    [ "$m" = "$(md5sum < $f)" ] && p "ok: not one byte of the flash changed" || p "BAD: written" ;;
remove) # back, again, remove, and a new installation
    cp --sparse=always real.raw $f
    UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash back; /root/f/con-ng-flash check; /root/f/con-ng-flash again; /root/f/con-ng-flash remove; echo "rc $?"; /root/f/con-ng-flash check'; log "^STOPPED|^rc|^DONE|^  vol|^  [0-9]|^Open"
    want "FACTORY volume 2" removed; same
    UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash install; echo "rc $?"'; log "^STOPPED|^rc"; want "CONNG volume 3" "installed again" ;;
table) # a cut left one copy of UBI's volume table damaged: a start from the flash, the way back, and an install
    for c in 1 2; do for h in garbage missing; do
        cp --sparse=always installed.raw $f; python3 fakeflash.py table $f $c $h; p "copy $c $h: $(python3 fakeflash.py tables $f)"
        UNTIL="boot-confirm: confirmed" start; log "volume table|settings: mounted|boot-confirm"
        grep -aq "boot-confirm: confirmed" $d/console.log && grep -aq "settings: mounted" $d/console.log && [ "$(python3 fakeflash.py tables $f)" = "both right" ] && p "ok: copy $c $h: started, confirmed, table repaired" || p "BAD: start with copy $c $h"
        same
        for cmd in back again remove; do
            cp --sparse=always installed.raw $f; python3 fakeflash.py table $f $c $h
            UNTIL="== END" ./vm.sh s-$s ram 500 "/root/f/con-ng-flash $cmd; echo \"rc \$?\""; log "^STOPPED|^DONE"
            case $cmd in again) w="CONNG volume 3";; *) w="FACTORY volume 2";; esac
            want "$w" "copy $c $h, $cmd"; [ "$(python3 fakeflash.py tables $f)" = "both right" ] || p "BAD: table not repaired"; same
        done
        cp --sparse=always base.raw $f; python3 fakeflash.py table $f $c $h
        UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash check; echo "rc $?"; /root/f/con-ng-flash install; echo "rc $?"'; log "^STOPPED|^DONE|^rc"
        want "CONNG volume 3" "copy $c $h, install"; same
    done; done ;;
nonet) # installed, but the network never works: nobody could reach con-ng, so it goes back to Opengear's system by itself
    cp --sparse=always real.raw $f
    for i in 1 2 3 4 5 6 7 8; do NONET=1 T=1500 start; log "con-ng start: [v0-9]|boot-confirm|ALERT"; echo "$s: $(is)"; case "$(is)" in FACTORY*) break;; esac; done
    want "FACTORY volume 2" "in the end"; same ;;
newram) # from a RAM system with this very kernel (it keeps the last 8 blocks itself, and needs no module)
    cp --sparse=always base.raw $f
    K=new RESERVE=1 RAMROOT=/srv/slc16/out-acmf-acm/images/rootfs.cpio.xz UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash dry-run; echo "rc $?"; /root/f/con-ng-flash install; echo "rc $?"; lsmod | grep -c acm_mlc'; log "^STOPPED|^DONE|^rc|^[0-9]$|free blocks|good PEB"
    want "CONNG volume 3" installed; same; UNTIL="boot-confirm: confirmed" start; log "boot-confirm|good PEB" ;;
noreserve) # a kernel that would let UBI have the last 8 blocks: refused before anything
    cp --sparse=always base.raw $f; m=$(md5sum < $f)
    for c in check dry-run install back remove; do
        K=new RESERVE=0 UNTIL="== END" ./vm.sh s-$s ram 500 "/root/f/con-ng-flash $c; echo \"rc \$?\""; log "^STOPPED|^rc|^ops"
        grep -aq "^STOPPED.*last 8 blocks" $d/console.log && [ "$m" = "$(md5sum < $f)" ] && p "ok: $c refused, not one byte changed" || p "BAD: $c"
    done ;;
rot) # the flash does not keep what is written: found out in the trial, before UBI's table is touched
    cp --sparse=always base.raw $f; python3 fakeflash.py tables $f
    EXTRA="block2mtd.rot=1" UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash install; echo "rc $?"'; log "^STOPPED|^rc|trial"
    grep -aq "^STOPPED.*does not take" $d/console.log && [ "$(python3 fakeflash.py tables $f)" = "both right" ] && p "ok: stopped at the trial" || p "BAD: not stopped"; want "FACTORY volume 2" "after it"; same
    UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash check; /root/f/con-ng-flash install; echo "rc $?"'; log "^STOPPED|^DONE|^rc|^Openg"; want "CONNG volume 3" "installed when the flash is well"; same ;;
account) # our volumes with the reserves that Opengear's kernel (80 blocks less the bad ones) and the boot loader (1 in 100) want
    for i in installed base; do for r in 40 10; do
        cp --sparse=always $i.raw $f
        K=new RESERVE=1 EXTRA="ubi.mtd=0,0,$r" UNTIL="== END" ./vm.sh s-$s ram 300 'dmesg | grep "ubi0"; cat /sys/class/ubi/ubi0/avail_eraseblocks /sys/class/ubi/ubi0/reserved_for_bad'; log "good PEB|available PEB|ubi0 (error|warning)"
        grep -aq "good PEBs: 2037, bad PEBs: 10" $d/console.log && ! grep -aqE "ubi0 (error|warning)" $d/console.log && p "ok: $i.raw attaches with a reserve of $r in 1024" || p "BAD: $i.raw, $r"
    done; done ;;
seq0) # the unit's image sequence number is 0
    SEQ=0 python3 fakeflash.py make $f ~/acm7004-factory-backup-2026-12-24/image_1.bin.gz ~/acm7004-factory-backup-2026-12-24/config_1-2026-12-31.bin.gz; same
    UNTIL="== END" ./vm.sh s-$s ram 500 '/root/f/con-ng-flash dry-run; /root/f/con-ng-flash install; echo "rc $?"; dmesg | grep "sequence num"'; log "^STOPPED|^DONE|^rc|sequence|ubi0 (error|warning)"; want "CONNG volume 3" installed; same
    UNTIL="boot-confirm: confirmed" start; log "boot-confirm|sequence|ubi0 (error|warning)"; same ;;
factory) # con-update factory from the running con-ng
    cp --sparse=always installed.raw $f
    CMD='con-update factory; con-update status; con-power restart -y' UNTIL="Restarting system" start; log "^the next|^next"; want "FACTORY volume 2" "chosen by con-update"; same ;;
esac
rm -f $f
