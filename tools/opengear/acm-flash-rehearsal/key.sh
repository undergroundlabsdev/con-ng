#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# key.sh life | old | stuck | crash c|b | cut N KIND | resetcut N KIND: the master key on the model of the SPI chip, in the whole system. "BAD" is a fault.
cd /srv/slc16/acm-flash; n=$1$2$3; c=k-$n; d=cases/$c; rm -rf $d; mkdir -p $d; f=$d/flash.raw; export KEY=1
p() { echo "$n: $*"; }
W='while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; sleep 2'
run() { CMD="$W
$1
echo T9" UNTIL="^T9|Restarting system|POWER CUT" ./vm.sh $c flash 700 > /dev/null; cp $d/console.log $d/$((++i)).log; tr -d '\r' < $d/console.log > $d/now; }
i=0
see() { if grep -aq -- "$1" $d/now; then p "ok: $2"; else p "BAD: $2: no \"$1\""; fi; }
not() { if grep -aq -- "$1" $d/now; then p "BAD: $2: \"$1\""; else p "ok: $2"; fi; }
places() { python3 - $d/spi.raw <<'P'
import sys
d = open(sys.argv[1], "rb").read()
for p in 0x1800000, 0x1b00000:
    b = d[p:p + 65536]
    print("zeros" if not any(b) else "erased" if b == b"\xff" * 65536 else "con-ng" if b[:6] == b"con-ng" else "other", end=" ")
P
}
is() { [ "$(places)" = "$1 $2 " ] && p "ok: places: $(places)($3)" || p "BAD: places: $(places), not $1 $2 ($3)"; }
LOGIN='echo "{\"mode\":\"radius\",\"servers\":[\"192.0.2.1:1812\"],\"secret\":\"geheim-4711\",\"timeout_s\":3}" > /var/lib/con-ng/console/aaa.json; chown consoled /var/lib/con-ng/console/aaa.json; chmod 600 /var/lib/con-ng/console/aaa.json; /usr/lib/con-ng/settings snapshot; sync'
SHOW='echo "AAA $(tr -d "\n " < /var/lib/con-ng/console/aaa.json)"; echo "COPY $(/usr/lib/con-ng/con-ubi leb-get 6 1 | tail -c +513 | gunzip -c 2>/dev/null | tar -xOf - ./console/aaa.json | tr -d "\n ")"'
upd() { # KIT: the other copy written from it, and chosen
    size=$(stat -c %s $1/acm7000-flash.img) sha=$(sha256sum < $1/acm7000-flash.img | cut -d' ' -f1)
    IMG2=$PWD/$1/acm7000-flash.img run "for v in vda vdb vdc; do [ \$((\$(cat /sys/class/block/\$v/size) * 512)) = $size ] && break; done
con-update image $sha < /dev/\$v; echo UPD \$?; con-key status; $SHOW; con-update boot; echo BOOT \$?; $SHOW; con-power restart -y"; }
cp --sparse=always installed.raw $f
case $1 in
life)
    run "$LOGIN; con-key status; con-key status --chip; echo no | con-key create; cat /sys/module/acm_keyflash_model/parameters/changes | sed 's/^/CH /'; $SHOW; ls -la /dev/acm-keyflash"
    see "master key: none (this unit has none yet" "status without a key"; see "^place 2: zeros, as the factory left it" "status --chip"; see "^chip: number 20ba19" chip
    see "nothing written" "no is no"; see "^CH 0" "nothing sent to change the chip"; is zeros zeros "after a start, a status and a no"
    see '^COPY.*geheim' "the login is in the copy in clear"
    IMG2= run "echo yes | con-key create; echo CREATE \$?; con-key status; con-key status --chip; con-key encrypt; $SHOW; echo yes | con-key create; cat /sys/module/acm_keyflash_model/parameters/changes | sed 's/^/CH /'; con-power restart -y"
    see "^CREATE 0" create; see "^master key: ok" "status after it"; see "^place 1: the unit's master key" "chip after it"; see "the unit has a master key" "a second create refused"
    is con-ng con-ng "after create"; grep -a "^CH\|encrypt\|^place" $d/now | sed "s/^/$n:    /"
    k=$(sed -n 's/^key number: //p' $d/now | head -1)
    run "con-key status; $SHOW"; see "^key number: $k" "the same key after a restart"; cp $d/spi.raw $d/spi.key
    see "AAA.*secret_sealed" "the login is encrypted"; not "geheim" "and nowhere in clear, the second copy included"
    upd kitB; see "^UPD 0" "update to another image that reads them"; see "^BOOT 0" chosen; not geheim "still encrypted"
    run "con-key status; $SHOW; con-update status"; see "^key number: $k" "the same key in the other copy"; see "AAA.*secret_sealed" "the login is encrypted there"
    cmp -s $d/spi.raw $d/spi.key && p "ok: an update and the starts changed nothing in the chip" || p "BAD: the chip changed"
    upd kitO; see "^UPD 0" "update to 0ad4820c"; see "kept in clear" "and it is said"; see "^BOOT 0" "chosen"; see "AAA.*geheim" "in clear before it starts"; see "^COPY.*geheim" "in the second copy too"
    run "head -1 /etc/con-ng-root; $SHOW; con-update status; /etc/init.d/S70console status; con-key status"; see "^test-O" "the old image runs"; see "^this start: confirmed" "its start was good"; see "AAA.*geheim" "and it reads the login"
    upd kitB; see "^UPD 0" "back to a new one, from the old one"; run "con-key status; $SHOW"; see "^key number: $k" "the key is still there"; see "could not read them" "in clear as long as the old one is beside it"
    upd kitB; run "con-key status; $SHOW"; see "AAA.*secret_sealed" "both new: encrypted again"; not geheim "and nothing in clear"
    run "con-reset -y"; run "con-key status; cat /run/con-ng/key/state"; see "(the unit's key 2)" "a factory reset makes a new one"; not "^key number: $k" "and not the old one"; is con-ng con-ng "after the reset" ;;
old) # encrypted, and the old image gets into the other copy by another way than con-update: what it does then
    run "$LOGIN; echo yes | con-key create; echo CREATE \$?"; see "^CREATE 0" create
    IMG2=$PWD/kitO/acm7000-flash.img run "for v in vda vdb vdc; do [ \$((\$(cat /sys/class/block/\$v/size) * 512)) = $(stat -c %s kitO/acm7000-flash.img) ] && break; done
U=/usr/lib/con-ng/con-ubi; \$U clear 5; $W; con-key encrypt; $SHOW; \$U write 5 $(stat -c %s kitO/acm7000-flash.img) < /dev/\$v; \$U use 5; echo USE \$?; sync; echo b > /proc/sysrq-trigger"
    see "^USE 0" "written past con-update"; see "AAA.*secret_sealed" "encrypted before"
    run "head -1 /etc/con-ng-root; con-update status; cat /proc/uptime; $SHOW; logread 2>/dev/null | tail -40; grep -rih 'sealed\|secret\|outside' /var/log /run/con-ng 2>/dev/null | tail; ss -ltn 2>/dev/null || netstat -ltn"
    see "^test-O" "it runs"; see "^this start: confirmed" "and its start is good"; see "AAA.*secret_sealed" "what it cannot read stays"; cp $d/now $d/old.txt ;;
stuck)
    EXTRA="acm_keyflash_model.hang=1" run "echo yes | con-key create; echo CREATE \$?; con-power restart -y; echo POWER \$?; con-key status"
    see "switch the unit off and on" "said"; see "^CREATE 1" "no key"; see "^POWER [1-9]" "no restart"; grep -a "ALERT\|does not answer" $d/now | head -5 | sed "s/^/$n:    /"
    run "echo yes | con-key create; echo CREATE \$?; con-key status"; see "^CREATE 0" "after a power-off: create goes on" ;;
crash) # a panic (c) or a restart without any order (b) while place 1 is being erased: the chip is waited for
    run "(echo yes | con-key create) & while [ \$(cat /sys/module/acm_keyflash_model/parameters/changes) = 0 ]; do :; done; echo HIT; echo 1 > /proc/sys/kernel/sysrq; echo $2 > /proc/sysrq-trigger; sleep 20"
    see "^.*HIT" "in the middle of an erase"; not "^T9" "the unit went down"; is erased zeros "the erase was finished first"
    run "con-key status --chip; echo yes | con-key create; echo CREATE \$?"; see "^CREATE 0" "create goes on"; is con-ng con-ng "in the end" ;;
cut | resetcut)
    if [ $1 = cut ]; then
        EXTRA="acm_keyflash_model.left=$2 acm_keyflash_model.kind=$3" run "$LOGIN; echo yes | con-key create; echo CREATE \$?"
    else
        run "$LOGIN; echo yes | con-key create; echo CREATE \$?"; see "^CREATE 0" create
        EXTRA="acm_keyflash_model.left=$2 acm_keyflash_model.kind=$3" run "con-reset -y"
    fi
    # (the model's word may not get out before the power is gone)
    grep -aq "^CREATE\|Restarting system\|^T9" $d/now && [ -z "$(grep -a "POWER CUT" $d/now)" ] && [ $1 = cut ] && p "no cut: $(grep -a ^CREATE $d/now)" || p "after it: $(places)"
    run "con-key status; con-key status --chip; con-key status | grep -q 'key: none' && { echo yes | con-key create; echo AGAIN \$?; }; con-key status | sed 's/^/NOW /'; ls /var/lib/con-ng/key-erase"
    grep -a "^master key\|^place\|^AGAIN" $d/now | sed "s/^/$n:    /"
    see "^NOW master key: ok" "a good key in the end"; is con-ng con-ng "in the end"; [ $1 = cut ] || not "^AGAIN" "there was a key all the time" ;;
esac
grep -H "$c:" spi.bad 2>/dev/null; rm -f $f
