#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# button.sh presses | reset | port: the Erase button and the lights in the whole system, on the model of both
# (../acm-panel-rehearsal). "BAD" is a fault.
#   presses   a single press, one let go early, turned off, an update at work: nothing is ever reset; the lights; what it costs
#   reset     the whole of it, the button pressed again while the reset runs: the restart waits; then a start with it held
#   port      the light Serial, and port 1 silent through it all
cd /srv/slc16/acm-flash; n=$1; c=b-$n; d=cases/$c; rm -rf $d; mkdir -p $d; f=$d/flash.raw; export KEY=1
p() { echo "button $n: $*"; }
H='P=/sys/module/acm_panel_model/parameters/pressed L=/sys/class/leds/acm7000:green S=/run/con-ng/front-panel-status.json
pr() { echo 1 > $P; }; re() { echo 0 > $P; }
t() { sed "s/.*\[\(.*\)\].*/\1/" $L:$1/trigger; }
lights() { echo "LIGHTS $1: power $(t power) $(cat $L:power/brightness), heartbeat $(t heartbeat), service $(t service) $(cat $L:service/brightness)"; }
state() { echo "STATE $1: $(sed "s/.*\"state\":\"\([a-z]*\)\".*/\1/" $S 2>/dev/null || echo none)"; }
say() { cat /var/log/messages | grep "panel: con-consoled" | sed "s/.*con-consoled panel: /SAID /"; }
press() { pr; sleep 1; re; sleep 1; }
while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; sleep 3'
run() { CMD="$H
$1
echo T9" UNTIL="^T9|Restarting system|POWER CUT" ./vm.sh $c flash 700 > /dev/null; cp $d/console.log $d/$((++i)).log; tr -d '\r' < $d/console.log > $d/now
    [ ! -s $d/port1.log ] && p "ok: port 1 stayed silent" || p "BAD: said on port 1: $(head -c 300 $d/port1.log)"; }
i=0
see() { if grep -aqE -- "$1" $d/now; then p "ok: $2"; else p "BAD: $2: no \"$1\""; fi; }
not() { if grep -aqE -- "$1" $d/now; then p "BAD: $2: \"$1\""; else p "ok: $2"; fi; }
cp --sparse=always installed.raw $f
NORMAL="power none 1, heartbeat heartbeat, service none 0"
case $n in
presses)
    run 'lights start; U=$(cat /proc/sys/kernel/random/boot_id)
press; lights armed; state armed; con-power check; sleep 32; lights disarmed; state disarmed
press; pr; sleep 5; lights hold; state hold; re; sleep 1; lights cancelled; state cancelled
con-panel; con-panel factory-reset off; sleep 3; press; lights off; state off; con-panel factory-reset on; sleep 3
flock /run/con-update.lock sleep 7 & sleep 3; press; lights update; state update; sleep 6
pid=$(pidof con-consoled | tr " " "\n" | while read -r q; do tr "\0" " " < /proc/$q/cmdline | grep -q " panel $" && echo $q; done)
a=$(awk "{print \$14+\$15}" /proc/$pid/stat); sleep 60; b=$(awk "{print \$14+\$15}" /proc/$pid/stat); echo "CPU $((b - a)) ticks of 6000, $(grep VmRSS /proc/$pid/status)"
say; cat /var/lib/con-ng/console/audit.log | sed "s/^/REC /"; grep -c . /var/lib/con-ng/console/users.json | sed "s/^/USERS /"; cat /var/log/messages | grep "the lights\|cannot be read" | sed "s/^/TROUBLE /"'
    see "LIGHTS start: $NORMAL" "the lights in normal running"
    see "LIGHTS armed: power none 1, heartbeat timer" "the first press: heartbeat blinks fast"; see "STATE armed: armed" "the web page is told"
    see "The unit can be restarted" "and the unit goes on"; see "LIGHTS disarmed: $NORMAL" "30 s later as before"; see "STATE disarmed: none" "and the page too"
    see "LIGHTS hold: power none .*heartbeat none" "the hold"; see "STATE hold: holding" "told"; see "STATE cancelled: cancelled" "let go early: cancelled"; see "LIGHTS cancelled: $NORMAL" "the lights after it"
    see "factory-reset on \(the Erase button" con-panel; see "^SAID Factory reset is disabled by the administrator" "turned off: said"; see "LIGHTS off: $NORMAL" "turned off: nothing shown"
    see "LIGHTS update: power none 1, heartbeat none" "an update at work: both on"; see "^SAID The flash is being written" "and the button refused"
    see "^SAID Released: factory reset cancelled" log; see "REC .* - panel Erase button: Released" record; see "REC .* Erase button: factory reset not allowed" "the setting in the record"
    not "front panel" "nobody speaks of a front panel"; not "Factory reset: restarting|factory reset started" "no reset"; not "^TROUBLE" "no trouble"; see "^USERS [1-9]" "the users are there"
    grep -a "^CPU\|^SAID" $d/now | sed "s/^/button $n:    /" ;;
reset)
    run 'echo yes | con-key create; con-key status; echo mark > /var/lib/con-ng/console/notice.txt; rm -f /run/x
press; pr; sleep 12; lights held; state held; sleep 3; [ -e /var/lib/con-ng/console/notice.txt ] && echo "STILL THERE"; re; sleep 2; state running; lights running
pr; n=0; while [ $n -lt 45 ]; do sleep 1; n=$((n + 1)); cat /var/log/messages | grep -q "Let go of the Erase button: " && break; done; lights again; cat /var/log/messages | grep "Let go of\|factory reset" | sed "s/^/LOG /"; sleep 10; echo RELEASED; re; sleep 30'
    k=$(sed -n 's/^key number: //p' $d/now | head -1)
    see "STATE held: release" "held for 10 s: to be let go"; see "STILL THERE" "nothing done before that"; see "STATE running: running" "let go: it runs"; see "LIGHTS running: power none 1, heartbeat none" "both on"
    see "LOG .*Let go of the Erase button: the restart waits" "pressed again: the restart waits"; see "Restarting system" restarted
    [ "$(grep -an "RELEASED" $d/now | head -1 | cut -d: -f1)" -lt "$(grep -an "Restarting system" $d/now | head -1 | cut -d: -f1)" ] && p "ok: restarted only after the release" || p "BAD: restarted with the button pressed"
    EXTRA="acm_panel_model.pressed=1" run 'con-key status; cat /var/lib/con-ng/console/audit.log | sed "s/^/REC /"; ls -la /var/lib/con-ng/console | sed "s/^/LS /"; cat /var/lib/con-ng/console/notice.txt | sed "s/^/NOTICE /"; [ "$(cat /var/lib/con-ng/console/notice.txt)" = mark ] && echo OLD; lights held; sleep 15; lights held2; state held; re; sleep 2; press; lights armed; state armed; say; con-update status'
    see "REC .* - panel factory reset from the Erase button \(con-reset -y\): the record starts again" "the new record says it"; not "^OLD" "the old settings are gone"
    see "\(the unit's key 2\)" "a new master key"; not "^key number: $k" "and not the old one"
    see "^SAID Erase button reads pressed at start" "held across the start: said"; see "LIGHTS held: $NORMAL" "and ignored"; see "LIGHTS held2: $NORMAL" "for as long as it is"
    see "^SAID Erase button let go: it works again" "let go: works again"; see "STATE armed: armed" "a press arms"; not "Factory reset: restarting" "no second reset"; see "this start: confirmed" "a good start with the button held" ;;
port)
    run 't serial; echo "QUIET $(cat $L:serial/brightness)"; n=0 s=0; while [ $n -lt 60 ]; do echo x > /dev/ttyM1; [ "$(cat $L:serial/brightness)" = 0 ] || s=$((s + 1)); usleep 20000; n=$((n + 1)); done; echo "SEEN $s"; sleep 1; echo "AFTER $(cat $L:serial/brightness)"; press; sleep 1'
    see "^serial" "the light Serial has the kernel's trigger"; see "^QUIET 0" "off while nothing goes"; see "^SEEN [1-9]" "flashes for bytes on port 2"; see "^AFTER 0" "off again" ;;
esac
grep -H "$c:" spi.bad 2>/dev/null; rm -f $f
