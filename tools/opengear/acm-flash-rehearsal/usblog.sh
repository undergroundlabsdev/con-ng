#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# usblog.sh: a USB drive as the log drive (con-logcard), in the whole system. "BAD" is a fault.
# Somebody's drive is in U1, an empty one in U3. The one in U3 is made ready; port 1's log, a snapshot, a copy of the settings and
# the recovery store are kept on it; a restart leaves it clean; then it is pulled without a word, put in again, and ejected.
# Somebody's drive is the same to the last byte after all that.
# The kernel must have a USB host that QEMU has: mkk.sh builds it so since this case is here.
PATH=$PATH:/usr/sbin:/sbin # (mke2fs, dumpe2fs)
cd /srv/slc16/acm-flash; c=u-usblog; d=cases/$c; rm -rf $d; mkdir -p $d; f=$d/flash.raw; export KEY=1 PORT1=1
p() { echo "usblog: $*"; }
grep -q "^CONFIG_USB_XHCI_PCI=[ym]" knew/.config || { p "BAD: not run: the rehearsal's kernel (knew) has no USB host for QEMU: run mkk.sh again"; exit 1; }
truncate -s 4G $d/u1.raw; mke2fs -q -t ext4 -L HOLIDAY $d/u1.raw; truncate -s 5G $d/u3.raw
was=$(sha256sum < $d/u1.raw); export USB="1=u1.raw 3=u3.raw"
W='while [ ! -e /run/con-ng/boot-confirmed ]; do sleep 1; done; sleep 3
L=/mnt/con-ng-logs
wait_for() { n=0; until eval "$1"; do [ $n -lt ${2:-120} ] || { echo "WAITED for $1"; return 1; }; sleep 1; n=$((n + 1)); done; }
on() { grep -q " /mnt ext4 " /proc/mounts; }
service() { wait_for "pidof con-consoled > /dev/null && [ -S /run/con-ng/console/attach.sock ]" 60; sleep 5; }
send() { service; echo "HOST send $1"; wait_for "grep -rqs $1 $L/port-01" 60 && echo "LOGGED $1"; }'
run() { # COMMANDS
    : > $d/console.log # (not the last start's orders)
    python3 usblog.py $d > $d/hands 2>&1 & hands=$!
    CMD="$W
$1
echo T9; con-power restart -y; sleep 60; echo T8" UNTIL="^T8|Restarting system|POWER CUT" ./vm.sh $c flash 1200 > /dev/null
    kill $hands 2> /dev/null; wait $hands 2> /dev/null
    cp $d/console.log $d/$((++i)).log; cp $d/hands $d/$i.hands; tr -d '\r' < $d/console.log > $d/now
    see "Restarting system" "start $i: restarted at the end"; not "^WAITED" "start $i: nothing waited for in vain"
    dumpe2fs -h $d/u3.raw > $d/$i.fs 2>&1
    grep -q "^Filesystem state: *clean$" $d/$i.fs && ! grep -q needs_recovery $d/$i.fs && p "ok: start $i: the restart left the log drive clean" || p "BAD: start $i: the log drive was not unmounted: $(grep "state\|features" $d/$i.fs)"
    [ "$(sha256sum < $d/u1.raw)" = "$was" ] && p "ok: start $i: somebody's drive is as it was" || p "BAD: start $i: somebody's drive was written"; }
i=0
see() { if grep -aqE -- "$1" $d/now; then p "ok: $2"; else p "BAD: $2: no \"$1\""; fi; }
not() { if grep -aqE -- "$1" $d/now; then p "BAD: $2: \"$1\""; else p "ok: $2"; fi; }
cp --sparse=always installed.raw $f

run 'ls /sys/bus/usb/devices | tr "\n" " "; echo; lsmod | sed "s/^/MOD /"; con-logcard status; con-settings list; con-tftp status
echo no | con-logcard format U3; on && echo "MOUNTED TOO EARLY"
con-logcard format U1 < /dev/null; echo format | con-logcard format U2; echo format | con-logcard format U3; echo "FORMAT $?"
wait_for on && echo MOUNTED; grep " /mnt " /proc/mounts; con-logcard status
send LOGMARK-one
umask 077; echo "{\"ports\":[{\"n\":1,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"alerts\":[\"PANIC-MARK\"]}]}" > /var/lib/con-ng/console/ports.json
echo "{\"on\":true,\"lines\":20,\"seconds\":10,\"keep\":10}" > /var/lib/con-ng/console/snapshots.json; umask 022
/etc/init.d/S70console restart; wait_for on; send PANIC-MARK; wait_for "grep -rqs PANIC-MARK $L/snapshots" 90 && echo "SNAPSHOT KEPT"
con-settings backup; con-settings list | sed "s/^/COPY /"
con-tftp cap 64; con-tftp on; wait_for "[ -d /mnt/recovery/files ]" 180 && echo "STORE THERE"; echo image-one | con-tftp add boot.img; con-tftp list | sed "s/^/FILE /"
ls $L | sed "s/^/LS /"; cat /var/log/messages | grep "log drive\|recovery store" | sed "s/^/SAID /"'
see "2-1\.3( |$)" "the drive is at the unit's USB path, 2-1.3"; see "^MOD sd_mod" "the disks' driver is loaded"
see "^U1 socket: a drive \(/dev/sd.\), not ready for logs: con-logcard format U1" "U1: somebody's drive"; see "^U3 socket: a drive" "U3: the empty one"; see "^U2 socket: no USB drive" "U2: none"
see "^no log drive is mounted" "con-settings without one"; not "MOUNTED TOO EARLY" "no is no"; see "^no USB drive in U2" "format of an empty socket"
see "^FORMAT 0" "made ready"; see "^MOUNTED" "and taken by itself"; see "/mnt ext4 rw,nosuid,nodev,noexec,noatime" "mounted as on an SLC"; see "^U3 socket: the log drive \(/dev/sd.\), mounted on /mnt" "status says so"
see "^LOGGED LOGMARK-one" "port 1's log is on it"; see "^SNAPSHOT KEPT" "a snapshot"; see "^COPY .*settings-.*tar.gz" "a copy of the settings"; see "^STORE THERE" "the recovery store"; see "^FILE .*boot.img" "with a file"

run 'wait_for on && echo MOUNTED; grep -rqs LOGMARK-one $L/port-01 && echo "LOG STILL THERE"; grep -rqs PANIC-MARK $L/snapshots && echo "SNAPSHOT STILL THERE"
con-settings list | sed "s/^/COPY /"; wait_for "[ -d /mnt/recovery/files ]" 180; con-tftp list | sed "s/^/FILE /"
echo "HOST pull 3"; wait_for "! on" 120 && echo "LET GO"; service; con-logcard status; con-tftp status; df /var/lib/con-ng > /dev/null && echo "SETTINGS THERE"
echo "HOST put 3"; wait_for on 180 && echo "TAKEN AGAIN"; send LOGMARK-two; con-logcard status
con-logcard eject; echo "EJECT $?"; on && echo "STILL MOUNTED"; con-logcard status | sed "s/^/EJECTED /"; service; cat /var/log/messages | grep "log drive\|ready drive" | sed "s/^/SAID /"
echo "HOST pull 3"; sleep 5; echo "HOST put 3"; wait_for on 180 && echo "TAKEN AFTER THE EJECT"; send LOGMARK-three'
see "^MOUNTED" "mounted at the start"; see "^LOG STILL THERE" "the log is there after a restart"; see "^SNAPSHOT STILL THERE" "the snapshot too"; see "^COPY .*settings-.*tar.gz" "the copy of the settings too"; see "^FILE .*boot.img" "and the recovery store's file"
see "^LET GO" "pulled without a word: let go"; see "SAID .*the log drive .* was removed without eject; released" "and said"; see "no store: the log drive is not mounted" "the store went with it"; see "^SETTINGS THERE" "the unit goes on"
see "^TAKEN AGAIN" "put in again: taken"; see "^LOGGED LOGMARK-two" "and logged to"
see "^EJECT 0" "eject"; see "the log drive in the U3 socket may be pulled now" "says which"; not "^STILL MOUNTED" "unmounted"; see "^EJECTED U3 socket: no USB drive" "and out of the system"
see "^TAKEN AFTER THE EJECT" "put in after an eject: taken"; see "^LOGGED LOGMARK-three" "and logged to"
not "Oops|BUG:|Internal error" "no fault of the kernel"
grep -H "$c:" spi.bad 2> /dev/null; rm -f $f $d/u1.raw $d/u3.raw
