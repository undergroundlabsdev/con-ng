#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the log card helper (br-external/board/con-ng/rootfs-overlay/usr/sbin/
# con-logcard): mount finds the PC card, checks it and mounts it only if it carries the
# label con-ng-logs; format asks first and makes that filesystem on the whole card.
# Run from the repository root.
set -u
tool=$PWD/br-external/board/con-ng/rootfs-overlay/usr/sbin/con-logcard
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$tool" || fail "the tool does not parse"
# /sys/block/sdX are links into the device tree. The PC card's device (0.0) sits under the
# CardBus bridge, its driver pata_pcmcia (drivers/pcmcia/ds.c); the internal CF's is a
# pata_platform device.
mkdir -p "$T/bin" "$T/sys" "$T/mnt" "$T/sockets/pcmcia_socket0" "$T/drivers/pata_pcmcia" "$T/drivers/pata_platform" \
    "$T/devices/platform/pata_platform.0/host0/target0:0:0/0:0:0:0/block/sda" \
    "$T/devices/pci0000:00/0000:00:0c.0/0.0/ata2/host1/target1:0:0/1:0:0:0/block/sdb"
ln -s "$T/drivers/pata_platform" "$T/devices/platform/pata_platform.0/driver"
ln -s "$T/drivers/pata_pcmcia" "$T/devices/pci0000:00/0000:00:0c.0/0.0/driver"
ln -s "$T/devices/platform/pata_platform.0/host0/target0:0:0/0:0:0:0/block/sda" "$T/sys/sda"
ln -s "$T/devices/pci0000:00/0000:00:0c.0/0.0/ata2/host1/target1:0:0/1:0:0:0/block/sdb" "$T/sys/sdb"
for c in modprobe e2fsck mount umount mke2fs chown logger mkdir; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$c" "$T" > "$T/bin/$c"; done
printf '#!/bin/sh\necho "blkid $*" >> "%s/calls"\n{ [ -f "%s/labelled" ] || [ -f "%s/labelled-${1##*/}" ]; } && echo "LABEL=\\"con-ng-logs\\" TYPE=\\"ext2\\""\n[ -f "%s/oldlabel" ] && echo "LABEL=\\"slc16-logs\\" TYPE=\\"ext2\\""\n[ -f "%s/slcnglabel" ] && echo "LABEL=\\"slc-ng-logs\\" TYPE=\\"ext2\\""\nexit 0\n' "$T" "$T" "$T" "$T" "$T" > "$T/bin/blkid"
printf '#!/bin/sh\necho "e2label $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/e2label"
printf '#!/bin/sh\n[ -f "%s/mounted" ]\n' "$T" > "$T/bin/mountpoint"
# id -u: 0 unless a test says it is somebody else (the file uid).
printf '#!/bin/sh\n[ "${1:-}" = -u ] && { cat "%s/uid" 2> /dev/null || echo 0; exit 0; }\nexec /usr/bin/id "$@"\n' "$T" > "$T/bin/id"
printf '#!/bin/sh\necho "df $*"\necho "/dev/sdb 100M 1M 99M 1%% $T/mnt"\n' > "$T/bin/df"
chmod +x "$T/bin/"*
run() { : > "$T/calls"; printf '%s\n' "${2:-}" | PATH="$T/bin:$PATH" CON_NG_X15="$T/x15" CON_NG_USBDEVS="$T/usbdevs" CON_NG_SYSBLOCK="$T/sys" CON_NG_DEVDIR="/dev" CON_NG_CARD_MNT="$T/mnt" CON_NG_SOCKETS="$T/sockets" CON_NG_MOUNTS="$T/mounts" CON_NG_S70="$T/bin/s70" \
    CON_NG_CARD_WAIT=${CON_NG_CARD_WAIT:-0} sh "$tool" $1 > "$T/out" 2>&1; rc=$?; }

run mount
grep -q '^modprobe yenta_socket' "$T/calls" && grep -q '^modprobe pata_pcmcia' "$T/calls" || fail "mount: the drivers were not loaded"
[ "$rc" != 0 ] || fail "mount: a card without the label was mounted"
grep -q '^mount\|^mke2fs' "$T/calls" && fail "mount: a card without the label was mounted or made"
grep -q 'con-logcard format' "$T/out" || fail "mount: no word of how to make the card ready: $(cat "$T/out")"
touch "$T/labelled"; run mount
[ "$rc" = 0 ] || fail "mount: the labelled card: rc $rc: $(cat "$T/out")"
grep -q "^e2fsck -p /dev/sdb" "$T/calls" || fail "mount: not checked first: $(cat "$T/calls")"
grep -q "^mount -t ext2 -o noatime,nodev,nosuid,noexec /dev/sdb $T/mnt" "$T/calls" || fail "mount: $(grep mount "$T/calls")"
grep -q "^chown -h consoled:console $T/mnt/con-ng-logs" "$T/calls" || fail "mount: the log folder was not given to the service"
grep -q '/dev/sda' "$T/calls" && fail "the internal CF card was touched"
# A log card from before the rename (label and folder slc16-logs): relabelled before it is
# mounted, its folder renamed, the logs in it kept.
rm -f "$T/labelled"; touch "$T/oldlabel"; mkdir -p "$T/mnt/slc16-logs"; echo kept > "$T/mnt/slc16-logs/port1.log"; run mount
[ "$rc" = 0 ] || fail "old card: rc $rc: $(cat "$T/out")"
grep -q "^e2label /dev/sdb con-ng-logs" "$T/calls" || fail "old card: not relabelled: $(cat "$T/calls")"
[ "$(grep -n '^e2label\|^mount -t' "$T/calls" | head -1 | cut -d: -f2 | cut -c1-7)" = e2label ] || fail "old card: relabelled after mounting"
[ "$(cat "$T/mnt/con-ng-logs/port1.log" 2>/dev/null)" = kept ] && [ ! -e "$T/mnt/slc16-logs" ] || fail "old card: the folder was not renamed with its logs"
# The settings' copies (con-settings) in the folder of before the rename: moved too, and
# merged into the new folder if the unit has made copies there already.
mkdir -p "$T/mnt/slc16-settings" "$T/mnt/con-ng-settings"; echo old > "$T/mnt/slc16-settings/settings-1.tar.gz"
echo new > "$T/mnt/con-ng-settings/settings-2.tar.gz"; touch "$T/labelled"
# Each has its .copied record (the new one counts); a copy in both, alike, is dropped too.
echo old-record > "$T/mnt/slc16-settings/.copied"; echo new-record > "$T/mnt/con-ng-settings/.copied"
echo same > "$T/mnt/slc16-settings/settings-3.tar.gz"; echo same > "$T/mnt/con-ng-settings/settings-3.tar.gz"
run mount
[ "$(cat "$T/mnt/con-ng-settings/.copied")" = new-record ] || fail "old settings folder: the new record was replaced"
[ "$(cat "$T/mnt/con-ng-settings/settings-1.tar.gz" 2>/dev/null)" = old ] && [ "$(cat "$T/mnt/con-ng-settings/settings-2.tar.gz" 2>/dev/null)" = new ] &&
    [ ! -e "$T/mnt/slc16-settings" ] || fail "old settings folder: not merged into con-ng-settings: $(ls -R "$T/mnt")"
rm -rf "$T/labelled" "$T/mnt/con-ng-settings"
rm -rf "$T/oldlabel" "$T/mnt/con-ng-logs"
# A log card made as slc-ng (to 0.1.0-test10: label and folder slc-ng-logs, copies in
# slc-ng-settings): relabelled before it is mounted, folders renamed or merged likewise.
touch "$T/slcnglabel"; mkdir -p "$T/mnt/slc-ng-logs" "$T/mnt/slc-ng-settings" "$T/mnt/con-ng-settings"
echo kept > "$T/mnt/slc-ng-logs/port2.log"; echo older > "$T/mnt/slc-ng-settings/settings-4.tar.gz"
echo newer > "$T/mnt/con-ng-settings/settings-5.tar.gz"; run mount
[ "$rc" = 0 ] || fail "slc-ng card: rc $rc: $(cat "$T/out")"
grep -q "^e2label /dev/sdb con-ng-logs" "$T/calls" || fail "slc-ng card: not relabelled: $(cat "$T/calls")"
[ "$(cat "$T/mnt/con-ng-logs/port2.log" 2>/dev/null)" = kept ] && [ ! -e "$T/mnt/slc-ng-logs" ] || fail "slc-ng card: the folder was not renamed with its logs: $(ls -R "$T/mnt")"
[ "$(cat "$T/mnt/con-ng-settings/settings-4.tar.gz" 2>/dev/null)" = older ] && [ "$(cat "$T/mnt/con-ng-settings/settings-5.tar.gz" 2>/dev/null)" = newer ] &&
    [ ! -e "$T/mnt/slc-ng-settings" ] || fail "slc-ng card: settings not merged into con-ng-settings: $(ls -R "$T/mnt")"
rm -rf "$T/slcnglabel" "$T/mnt/con-ng-logs" "$T/mnt/con-ng-settings"
rm -f "$T/labelled"; run format no
grep -q '^mke2fs' "$T/calls" && fail "format: not confirmed, made all the same"
run format format
grep -q '^mke2fs -b 4096 -L con-ng-logs -m 0 /dev/sdb' "$T/calls" || fail "format: $(grep mke2fs "$T/calls")"
touch "$T/mounted"; run format format
grep -q '^mke2fs' "$T/calls" && fail "format: the card was made over while mounted"
# The log folder on the card is never a link (a card made elsewhere could carry one).
touch "$T/labelled"; ln -s /etc "$T/mnt/con-ng-logs"; run mount
grep -q '^chown' "$T/calls" && fail "a link on the card was given to the service"
rm -f "$T/mnt/con-ng-logs"
# Two slots: the bottom one (socket 0, its card's device 0.0) and the top one (socket 1,
# device 1.0). format takes the slot (bottom or 0, top or 1); with two cards it must be
# told which; status names each slot.
rm -f "$T/mounted" "$T/labelled"
top="$T/devices/pci0000:00/0000:00:0c.1/1.0"
mkdir -p "$top/ata3/host2/target2:0:0/2:0:0:0/block/sdc"
ln -s "$T/drivers/pata_pcmcia" "$top/driver"
ln -s "$top/ata3/host2/target2:0:0/2:0:0:0/block/sdc" "$T/sys/sdc"
run format format
grep -q '^mke2fs' "$T/calls" && fail "format with two cards and no slot: made one"
grep -q 'bottom\|top' "$T/out" || fail "format with two cards: no word of the slots: $(cat "$T/out")"
for w in top 1; do
    run "format $w" format
    grep -q '^mke2fs -b 4096 -L con-ng-logs -m 0 /dev/sdc$' "$T/calls" || fail "format $w: $(grep mke2fs "$T/calls")"
    grep -q 'top slot' "$T/out" || fail "format $w: the question does not name the slot: $(cat "$T/out")"
done
for w in bottom 0; do
    run "format $w" format
    grep -q '^mke2fs -b 4096 -L con-ng-logs -m 0 /dev/sdb$' "$T/calls" || fail "format $w: $(grep mke2fs "$T/calls")"
done
# The bottom card mounted as the log card: the top one may still be made, not the bottom.
touch "$T/mounted"; echo "/dev/sdb $T/mnt ext2 rw 0 0" > "$T/mounts"
run "format top" format
grep -q '^mke2fs -b 4096 -L con-ng-logs -m 0 /dev/sdc$' "$T/calls" || fail "format top, the bottom card mounted: $(cat "$T/out")"
run "format bottom" format
grep -q '^mke2fs' "$T/calls" && fail "format bottom: the mounted log card was made over"
rm -f "$T/mounted" "$T/mounts"
run "format middle" format
[ "$rc" = 2 ] || fail "format middle: rc $rc"
grep -q '^mke2fs' "$T/calls" && fail "format middle: made one"
run status
grep -q 'bottom slot.*sdb' "$T/out" && grep -q 'top slot.*sdc' "$T/out" || fail "status: $(cat "$T/out")"
touch "$T/labelled-sdc"; run mount
grep -q "^mount -t ext2 -o noatime,nodev,nosuid,noexec /dev/sdc $T/mnt" "$T/calls" || fail "mount, the top card ready: $(grep mount "$T/calls")"
rm -f "$T/labelled-sdc" "$T/sys/sdc"
run "format top" format
grep -q '^mke2fs' "$T/calls" && fail "format top with no card there: made one"
grep -q 'no card in the top slot' "$T/out" || fail "format top, empty: $(cat "$T/out")"
run format format
grep -q '^mke2fs -b 4096 -L con-ng-logs -m 0 /dev/sdb$' "$T/calls" || fail "format, one card: $(grep mke2fs "$T/calls")"

# eject: the mounted log card let go so it can be pulled: the service stopped (it holds the
# day's files open), the card flushed and unmounted, its slot powered down (the card does
# not come back by itself), the service started again without it. A slot named that holds
# a card not mounted: only powered down. Nothing to eject: says so.
mkdir -p "$T/sockets/pcmcia_socket0" "$T/sockets/pcmcia_socket1"
for c in sync s70; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
chmod +x "$T/bin/sync" "$T/bin/s70"
ln -s "$top/ata3/host2/target2:0:0/2:0:0:0/block/sdc" "$T/sys/sdc"
touch "$T/mounted"; echo "/dev/sdb $T/mnt ext2 rw 0 0" > "$T/mounts"
run eject
[ "$rc" = 0 ] || fail "eject: rc $rc: $(cat "$T/out")"
order=$(grep -o '^s70 stop\|^sync\|^umount '"$T/mnt"'\|^s70 start' "$T/calls" | tr '\n' ,)
[ "$order" = "s70 stop,sync,umount $T/mnt,s70 start," ] || fail "eject: the steps: $order ($(cat "$T/calls"))"
[ -s "$T/sockets/pcmcia_socket0/card_eject" ] || fail "eject: the bottom slot was not powered down"
[ -s "$T/sockets/pcmcia_socket1/card_eject" ] && fail "eject: the top slot was powered down too"
grep -q 'bottom slot' "$T/out" || fail "eject: does not say which card may be pulled: $(cat "$T/out")"
rm -f "$T/sockets/pcmcia_socket0/card_eject"
run "eject top"
grep -q '^s70\|^umount' "$T/calls" && fail "eject top, not mounted: the service was stopped or something unmounted: $(cat "$T/calls")"
[ -s "$T/sockets/pcmcia_socket1/card_eject" ] || fail "eject top: not powered down"
[ -s "$T/sockets/pcmcia_socket0/card_eject" ] && fail "eject top: the bottom slot (the mounted card) was powered down"
rm -f "$T/sockets/pcmcia_socket1/card_eject"
# The unmount fails: the service is started again all the same, the slot left powered.
printf '#!/bin/sh\necho "umount $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/umount"
run eject
[ "$rc" != 0 ] || fail "eject, umount failing: rc 0"
grep -q '^s70 start' "$T/calls" || fail "eject, umount failing: the service was not started again"
[ -s "$T/sockets/pcmcia_socket0/card_eject" ] && fail "eject, umount failing: a mounted card was powered down"
printf '#!/bin/sh\necho "umount $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/umount"
rm -f "$T/mounted" "$T/mounts" "$T/sys/sdc"
run eject
[ "$rc" != 0 ] && grep -q 'no log card is mounted' "$T/out" || fail "eject, nothing mounted: rc $rc: $(cat "$T/out")"
grep -q '^s70' "$T/calls" && fail "eject, nothing mounted: the service was stopped"
rm -rf "$T/sockets/pcmcia_socket1"

# Not root: blkid cannot read a card's label, so status must not call the log card "not
# ready" (and advise a format, which would lose its logs). A card mounted on the log card's
# place is the log card (/proc/mounts is readable by anyone); one whose label cannot be read
# is said to be unreadable, with the way to see (doas con-logcard status).
cp "$T/bin/blkid" "$T/blkid.real"
printf '#!/bin/sh\n[ "$(cat "%s/uid" 2> /dev/null || echo 0)" = 0 ] && exec sh "%s/blkid.real" "$@"\nexit 0\n' "$T" "$T" > "$T/bin/blkid"
chmod +x "$T/bin/blkid"
touch "$T/labelled"; echo 1000 > "$T/uid"; echo "/dev/sdb $T/mnt ext2 rw 0 0" > "$T/mounts"
run status
grep -q "bottom slot: the log card (/dev/sdb), mounted on $T/mnt" "$T/out" || fail "status as admin, log card mounted: $(cat "$T/out")"
grep -q 'not ready\|format' "$T/out" && fail "status as admin, log card mounted: wrong advice: $(cat "$T/out")"
[ "$rc" = 0 ] || fail "status as admin, log card mounted: rc $rc"
: > "$T/mounts"; run status
grep -q 'not ready\|format' "$T/out" && fail "status as admin, label unreadable: said not ready: $(cat "$T/out")"
grep -q 'doas con-logcard status' "$T/out" || fail "status as admin, label unreadable: no word of doas: $(cat "$T/out")"
grep -q 'bottom slot: a card (/dev/sdb)' "$T/out" || fail "status as admin, label unreadable: $(cat "$T/out")"
echo 0 > "$T/uid"; rm -f "$T/labelled"; run status
grep -q 'not ready for logs: con-logcard format bottom' "$T/out" || fail "status as root, no label: lost the advice: $(cat "$T/out")"
cp "$T/blkid.real" "$T/bin/blkid"; rm -f "$T/uid" "$T/mounts"

# ready: the device of a card ready for logs (a quick look for console-sync: no waiting, no
# drivers loaded, nothing mounted or written). Nothing printed, rc 1, for no card or one not ready.
mkdir -p "$T/sockets/pcmcia_socket0"
run ready
[ "$rc" != 0 ] && [ ! -s "$T/out" ] || fail "ready, card not ready: rc $rc: $(cat "$T/out")"
touch "$T/labelled"; run ready
[ "$rc" = 0 ] && [ "$(cat "$T/out")" = /dev/sdb ] || fail "ready, labelled card: rc $rc: $(cat "$T/out")"
grep -q '^modprobe\|^mount\|^e2label\|^e2fsck' "$T/calls" && fail "ready touched something: $(cat "$T/calls")"
rm -f "$T/labelled"; touch "$T/oldlabel"; run ready
[ "$rc" = 0 ] && [ "$(cat "$T/out")" = /dev/sdb ] || fail "ready, old label: rc $rc: $(cat "$T/out")"
rm -f "$T/oldlabel"; touch "$T/labelled"; rm -f "$T/sys/sdb"; run ready
[ "$rc" != 0 ] && [ ! -s "$T/out" ] || fail "ready, no card: rc $rc: $(cat "$T/out")"
ln -s "$T/devices/pci0000:00/0000:00:0c.0/0.0/ata2/host1/target1:0:0/1:0:0:0/block/sdb" "$T/sys/sdb"; rm -f "$T/labelled"

# No PC-card socket at all (the slot's drivers did not load): no waiting.
rm -rf "$T/sockets/pcmcia_socket0"; CON_NG_CARD_WAIT=30; start=$(date +%s); rm -f "$T/sys/sdb"; run mount; CON_NG_CARD_WAIT=0
[ $(( $(date +%s) - start )) -lt 5 ] || fail "with no socket, mount waited for a card"
rm -f "$T/mounted"; rm -rf "$T/sys/sdb"; run mount
[ "$rc" != 0 ] || fail "no card: rc 0"
grep -q '^mount' "$T/calls" && fail "no card: something was mounted"
# USB models (49-97, handoff 007): the Au1500's USB host and USB storage are loaded instead
# of the PC-card drivers; a stick on root-hub port N is the slot UN; ejected, it is taken out
# of the system (its SCSI device deleted) so that it may be pulled. Other models never take a
# USB disk.
rm -f "$T/labelled"* "$T/mounted"; : > "$T/mounts"
u=$T/devices/platform/ohci-platform.0/usb1/1-2/1-2:1.0/host3/target3:0:0/3:0:0:0
mkdir -p "$u/block/sdd" "$T/drivers/usb-storage" "$T/usbdevs/usb1" "$T/x15"
ln -s "$T/drivers/usb-storage" "$T/devices/platform/ohci-platform.0/usb1/1-2/1-2:1.0/driver"
ln -s "$u/block/sdd" "$T/sys/sdd"; ln -s "$u" "$u/block/sdd/device"; : > "$u/delete"
echo 1 > "$T/x15/model"; touch "$T/labelled-sdd"; run mount
grep -q "/dev/sdd" "$T/calls" && fail "model 1: a USB disk was taken: $(cat "$T/calls")"
grep -q '^modprobe ohci-platform' "$T/calls" && fail "model 1: the USB drivers were loaded"
echo 49 > "$T/x15/model"; run status
grep -q "U2 slot: the log card (/dev/sdd), ready" "$T/out" || fail "USB model, status: $(cat "$T/out")"
run mount
[ "$rc" = 0 ] || fail "USB model, mount: rc $rc: $(cat "$T/out")"
grep -q '^modprobe ohci-platform' "$T/calls" && grep -q '^modprobe usb-storage' "$T/calls" || fail "USB model: the USB drivers were not loaded: $(cat "$T/calls")"
grep -q '^modprobe yenta_socket\|^modprobe pata_pcmcia' "$T/calls" && fail "USB model: the PC-card drivers were loaded"
grep -q "^mount -t ext2 -o noatime,nodev,nosuid,noexec /dev/sdd $T/mnt" "$T/calls" || fail "USB model, mount: $(grep mount "$T/calls")"
touch "$T/mounted"; echo "/dev/sdd $T/mnt ext2 rw 0 0" > "$T/mounts"; run eject
[ "$(cat "$u/delete")" = 1 ] || fail "USB model, eject: the stick was not taken out of the system: $(cat "$T/out")"
grep -q "U2 slot may be pulled" "$T/out" || fail "USB model, eject: $(cat "$T/out")"
rm -f "$T/mounted"; : > "$T/mounts"; : > "$u/delete"; rm -f "$T/x15/model"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
