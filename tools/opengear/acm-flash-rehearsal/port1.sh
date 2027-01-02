#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# port1.sh setting | folders: port 1 as the unit's own console (con-port1), in the whole system. "BAD" is a fault.
#   setting   off as it comes, and silent; on after a restart (the login, no root, no device port, no kernel text); on
#             after an update; off again; on, then off by a factory reset; on, and an older image (kit8: 8d21563f) leaves
#             it silent, and back in this one it is on
#   folders   every command that only shows something, called in /, /root and /tmp: the same answer
cd /srv/slc16/acm-flash; n=$1; c=p-$n; d=cases/$c; rm -rf $d; mkdir -p $d; f=$d/flash.raw; export KEY=1 PORT1=1
p() { echo "port1 $n: $*"; }
# (root has no ports of its own: attach is con-attach as the administrator bob)
W='while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; sleep 3
kmsg() { echo "<0>KMSG-MARK one" > /dev/kmsg; echo "<3>KMSG-MARK two" > /dev/kmsg; echo "CON-MARK" > /dev/console; sleep 1; }
people() { kmsg; echo READY; i=0; while [ ! -e /tmp/port1-done ] && [ $i -lt 200 ]; do sleep 1; i=$((i + 1)); done; kmsg; }
bob() { printf "geheim-Port1-x\ngeheim-Port1-x\n" | con-users passwd bob; con-users role bob admin; sleep 5; }
attach() { start-stop-daemon -S -c bob -x /usr/bin/con-attach -- "$@" < /dev/null; }'
run() { # COMMANDS
    rm -f $d/port1.log
    CMD="$W
$1
echo T9" UNTIL="^T9|Restarting system|POWER CUT" ./vm.sh $c flash 900 > /dev/null
    cp $d/console.log $d/$((++i)).log; cp $d/port1.log $d/$i.port1; tr -d '\r' < $d/console.log > $d/now; }
i=0
see() { if grep -aqE -- "$1" $d/now; then p "ok: $2"; else p "BAD: $2: no \"$1\""; fi; }
not() { if grep -aqE -- "$1" $d/now; then p "BAD: $2: \"$1\""; else p "ok: $2"; fi; }
silent() { see "KMSG-MARK" "$1: (the kernel did say something)"; [ ! -s $d/port1.log ] && p "ok: $1: port 1 silent" || p "BAD: $1: said on port 1: $(head -c 300 $d/port1.log)"; }
console() { # WHAT: somebody is there; port 1 has the login and nothing else
    grep -a "^ok\|^BAD" $d/person | while read -r l; do p "${l%%: *}: $1: ${l#*: }"; done
    grep -q "^ok: an administrator" $d/person || { p "BAD: $1: nobody got in"; tail -c 600 $d/person; }
    cp $d/person $d/$i.person
    grep -aqE "MARK|\[ +[0-9]+\.[0-9]+\]|Starting |Stopping |reboot:|going down" $d/port1.log && p "BAD: $1: more than the login on port 1: $(grep -aE "MARK|\[ +[0-9]+\.|Starting |Stopping |reboot:|going down" $d/port1.log | head -3)" || p "ok: $1: no text of the kernel or the start on port 1"
}
with() { # COMMANDS: run, with a person at port 1
    : > $d/console.log # (not the last start's READY)
    python3 port1.py $d/port1.sock $d/console.log bob geheim-Port1-x > $d/person 2>&1 & person=$!
    run "$1"; kill $person 2> /dev/null; wait $person 2> /dev/null; }
update() { # KIT: $UP is the commands that write it to the other copy and choose it, and IMG2 its disk, for the next run
    local size sha; size=$(stat -c %s $1/acm7000-flash.img) sha=$(sha256sum < $1/acm7000-flash.img | cut -d' ' -f1); export IMG2=$PWD/$1/acm7000-flash.img
    UP="for v in vda vdb vdc; do [ \$((\$(cat /sys/class/block/\$v/size) * 512)) = $size ] && break; done
con-update image $sha < /dev/\$v && con-update boot; echo UPD \$?"; }
GO='con-power restart -y'
cp --sparse=always installed.raw $f
case $n in
setting)
    run "con-port1; kmsg; bob; attach; echo no | con-port1 console; con-port1; con-port1 console -y; con-port1; ls -l /dev/ttyM0; $GO"
    see "^port 1 is a device port$" "as it comes: a device port"; silent "as it comes"; see "^  1 +on" "con-attach lists it as on"
    see "nothing changed" "asked, and no is no"; see "^port 1 is a device port now, and the unit's own console after the next restart" "set: from the next restart on"
    update kitB
    with "con-port1; people; attach 1; echo ATT \$?; attach; cat /proc/consoles | sed 's/^/KC /'; $UP; $GO"; unset IMG2
    see "^port 1 is the unit's own console$" "after the restart: the console"; console "on"; see "this port is the unit's own console, not a device port" "con-attach 1 refused"; see "^ATT [1-9]" "with an error"
    see "^  1 +the unit's own console" "and in its list"; see "^  2 +on" "port 2 is as it was"; not "^KC ttyS0" "the kernel writes to another port"; see "^UPD 0" "an update"
    with "cat /etc/con-ng-root; con-port1; people; con-port1 device; con-port1; $GO"
    see "^test-B" "the new image runs"; console "after an update"; see "^port 1 is the unit's own console now, and a device port after" "turned off"
    run "con-port1; kmsg; attach; con-port1 console -y; $GO"
    see "^port 1 is a device port$" "off after the restart"; silent "off"; see "^  1 +on" "and a device port again"
    with "con-port1; people; con-reset -y; sleep 120"
    console "on again"; see "Restarting system" "a factory reset"
    update kit8
    run "con-port1; kmsg; ls /var/lib/con-ng/console/port1.json; bob; con-port1 console -y; $UP; $GO"; unset IMG2
    see "^port 1 is a device port$" "after a factory reset: a device port"; silent "after a factory reset"; see "port1.json: No such file" "the setting is gone"; see "^UPD 0" "an older image written"
    run "cat /etc/con-ng-root; kmsg; con-port1; cat /var/lib/con-ng/console/port1.json; attach; con-update boot; $GO"
    see "^test-8" "the older image runs"; see "con-port1: not found" "it does not know the setting"; see '"console": true' "which is still there"; silent "an older image"; see "^  1 +on" "port 1 is a device port in it"
    with "cat /etc/con-ng-root; con-port1; people"
    see "^test-B" "back in the newer one"; console "back from the older image" ;;
folders)
    run 'bob; for c in "con-help" "con-update status" "con-key status" "con-key status --chip" "con-panel" "con-port1" "con-users list" "con-users password-policy" "con-net" "con-net show" "con-power check" "con-ups" "con-supply" "con-cert show" "con-crypto" "con-crypto show" "con-settings" "con-mothership status" "con-tftp status" "attach"; do
    for w in / /root /tmp; do (cd $w && $c < /dev/null 2>&1; echo "rc $?") > /run/o$(echo $w | tr / _); done
    a=same; cmp -s /run/o_ /run/o_root && cmp -s /run/o_ /run/o_tmp || { a=DIFFERS; diff /run/o_ /run/o_root; diff /run/o_ /run/o_tmp; }
    grep "^rc 12[67]" /run/o_ && a="NOT RUN"
    echo "FOLDER $c: $a, $(tail -1 /run/o_), $(head -1 /run/o_)"; done
cd /root; con-panel'
    grep -a "^FOLDER" $d/now | sed "s/^/port1 $n:    /"; not "^FOLDER.*(DIFFERS|NOT RUN)" "no answer depends on the folder"
    [ "$(grep -ac "^FOLDER.*: same, rc" $d/now)" = 20 ] && p "ok: all 20 were asked" || p "BAD: not all 20 were asked"
    see "the Erase button" "con-panel speaks of the Erase button"; not "front panel" "and nobody of a front panel" ;;
esac
grep -H "$c:" spi.bad 2> /dev/null; rm -f $f
