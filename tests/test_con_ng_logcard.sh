#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the log card helper (br-external/board/con-ng/rootfs-overlay/usr/sbin/
# con-logcard): mount finds the PC card, checks it and mounts it only if it carries the
# label con-ng-logs; format asks first and makes that filesystem on the whole card. The
# filesystem has a journal (2026-12-10): format makes it with one, and mount gives a card
# of before its journal, once, after the check and before it is mounted.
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
mkdir -p "$T/nodes" "$T/bin" "$T/run" "$T/sys" "$T/mnt" "$T/sockets/pcmcia_socket0" "$T/drivers/pata_pcmcia" "$T/drivers/pata_platform" \
    "$T/devices/platform/pata_platform.0/host0/target0:0:0/0:0:0:0/block/sda" \
    "$T/devices/pci0000:00/0000:00:0c.0/0.0/ata2/host1/target1:0:0/1:0:0:0/block/sdb"
ln -s "$T/drivers/pata_platform" "$T/devices/platform/pata_platform.0/driver"
ln -s "$T/drivers/pata_pcmcia" "$T/devices/pci0000:00/0000:00:0c.0/0.0/driver"
ln -s "$T/devices/platform/pata_platform.0/host0/target0:0:0/0:0:0:0/block/sda" "$T/sys/sda"
ln -s "$T/devices/pci0000:00/0000:00:0c.0/0.0/ata2/host1/target1:0:0/1:0:0:0/block/sdb" "$T/sys/sdb"
for c in modprobe e2fsck mount umount mke2fs chown chmod logger mkdir; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$c" "$T" > "$T/bin/$c"; done
printf '#!/bin/sh\necho "blkid $*" >> "%s/calls"\n{ [ -f "%s/labelled" ] || [ -f "%s/labelled-${1##*/}" ]; } && echo "LABEL=\\"con-ng-logs\\" TYPE=\\"ext2\\""\n[ -f "%s/oldlabel" ] && echo "LABEL=\\"slc16-logs\\" TYPE=\\"ext2\\""\n[ -f "%s/slcnglabel" ] && echo "LABEL=\\"slc-ng-logs\\" TYPE=\\"ext2\\""\nexit 0\n' "$T" "$T" "$T" "$T" "$T" > "$T/bin/blkid"
printf '#!/bin/sh\necho "e2label $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/e2label"
# tune2fs -l DEVICE: the features line, with a journal (the file journal is there) or
# without. tune2fs -O has_journal DEVICE: adds it, or fails (the file tune2fs-fail).
cat > "$T/bin/tune2fs" <<EOT
#!/bin/sh
echo "tune2fs \$*" >> "$T/calls"
case "\$1" in
-l) if [ -f "$T/journal" ]; then echo "Filesystem features:      has_journal ext_attr resize_inode dir_index filetype sparse_super"
    else echo "Filesystem features:      ext_attr resize_inode dir_index filetype sparse_super"; fi ;;
-O) [ -f "$T/tune2fs-fail" ] && { echo "tune2fs: cannot add a journal" >&2; exit 1; }
    touch "$T/journal" ;;
esac
exit 0
EOT
printf '#!/bin/sh\n[ -f "%s/mounted" ]\n' "$T" > "$T/bin/mountpoint"
# id -u: 0 unless a test says it is somebody else (the file uid).
printf '#!/bin/sh\n[ "${1:-}" = -u ] && { cat "%s/uid" 2> /dev/null || echo 0; exit 0; }\nexec /usr/bin/id "$@"\n' "$T" > "$T/bin/id"
printf '#!/bin/sh\necho "df $*"\necho "/dev/sdb 100M 1M 99M 1%% $T/mnt"\n' > "$T/bin/df"
chmod +x "$T/bin/"*
# The device nodes format holds open (never the workstation's own).
for d in a b c d e f g q; do : > "$T/nodes/sd$d"; done
run() { : > "$T/calls"; printf '%s\n' "${2:-}" | PATH="$T/bin:$PATH" CON_NG_X15="$T/x15" CON_NG_USBDEVS="$T/usbdevs" CON_NG_SYSBLOCK="$T/sys" CON_NG_DEVDIR="/dev" CON_NG_DEVNODES="$T/nodes" CON_NG_CARD_MNT="$T/mnt" CON_NG_SOCKETS="$T/sockets" CON_NG_MOUNTS="$T/mounts" CON_NG_S70="$T/bin/s70" CON_NG_CONSOLE_SYNC="$T/bin/console-sync" CON_NG_RUN="$T/run" \
    CON_NG_CARD_WAIT=${CON_NG_CARD_WAIT:-0} sh "$tool" $1 > "$T/out" 2>&1; rc=$?; }

run mount
grep -q '^modprobe yenta_socket' "$T/calls" && grep -q '^modprobe pata_pcmcia' "$T/calls" || fail "mount: the drivers were not loaded"
[ "$rc" != 0 ] || fail "mount: a card without the label was mounted"
grep -q '^mount\|^mke2fs' "$T/calls" && fail "mount: a card without the label was mounted or made"
grep -q 'con-logcard format' "$T/out" || fail "mount: no word of how to make the card ready: $(cat "$T/out")"
touch "$T/labelled"; run mount
[ "$rc" = 0 ] || fail "mount: the labelled card: rc $rc: $(cat "$T/out")"
grep -q "^e2fsck -p /dev/sdb" "$T/calls" || fail "mount: not checked first: $(cat "$T/calls")"
grep -q "^mount -t ext4 -o noatime,nodev,nosuid,noexec /dev/sdb $T/mnt" "$T/calls" || fail "mount: $(grep mount "$T/calls")"
grep -q "^chown -h consoled:console $T/mnt/con-ng-logs" "$T/calls" || fail "mount: the log folder was not given to the service"
grep -qx "chmod 0750 $T/mnt/con-ng-logs" "$T/calls" || fail "mount: the log folder is open to every account"
grep -q '/dev/sda' "$T/calls" && fail "the internal CF card was touched"
# The journal. A card of before (ext2, none) gets one, once: after the check, before it is
# mounted, and the log says so. One that has it is left alone. Where it cannot be added
# the card is mounted as it is.
[ "$(grep -c '^tune2fs -O has_journal /dev/sdb$' "$T/calls")" = 1 ] || fail "mount, no journal: not added exactly once: $(cat "$T/calls")"
order=$(grep -o '^e2fsck -p\|^tune2fs -O\|^mount -t' "$T/calls" | tr '\n' ,)
[ "$order" = "e2fsck -p,tune2fs -O,mount -t," ] || fail "mount, no journal: the steps: $order"
grep -q '^logger .*was given a journal' "$T/calls" || fail "mount, no journal: not logged: $(cat "$T/calls")"
grep -q '^tune2fs -O [^ ]* /dev/sda\|^tune2fs -l /dev/sda' "$T/calls" && fail "tune2fs on the internal CF card"
run mount
[ "$rc" = 0 ] || fail "mount, with a journal: rc $rc: $(cat "$T/out")"
grep -q '^tune2fs -O' "$T/calls" && fail "mount, with a journal: one was added again: $(cat "$T/calls")"
grep -q '^logger .*journal' "$T/calls" && fail "mount, with a journal: logged as added"
rm -f "$T/journal"; touch "$T/tune2fs-fail"; run mount
[ "$rc" = 0 ] || fail "mount, the journal cannot be added: rc $rc: $(cat "$T/out")"
grep -q "^mount -t ext4 -o noatime,nodev,nosuid,noexec /dev/sdb $T/mnt" "$T/calls" || fail "mount, the journal cannot be added: not mounted as it is"
grep -q '^logger .*was given a journal' "$T/calls" && fail "mount, the journal cannot be added: logged as added"
rm -f "$T/tune2fs-fail"; touch "$T/journal"
# A card that fails its check is not given a journal either.
printf '#!/bin/sh\necho "e2fsck $*" >> "%s/calls"\nexit 4\n' "$T" > "$T/bin/e2fsck"; rm -f "$T/journal"; run mount
[ "$rc" != 0 ] || fail "mount, the check failing: rc 0"
grep -q '^tune2fs -O\|^mount -t' "$T/calls" && fail "mount, the check failing: the card was changed or mounted: $(cat "$T/calls")"
printf '#!/bin/sh\necho "e2fsck $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/e2fsck"; touch "$T/journal"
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
grep -q '^mke2fs -j -b 4096 -L con-ng-logs -m 0 /dev/sdb' "$T/calls" || fail "format: $(grep mke2fs "$T/calls")"
# The question says that sessions are interrupted; console-sync, made to forget the card, then takes it
# and starts the service again: format itself does not.
grep -q 'web and port sessions are interrupted' "$T/out" && grep -q 'starts again within seconds and logs to it' "$T/out" || fail "format, no card in use: $(cat "$T/out")"
grep -q '^s70' "$T/calls" && fail "format: the service started again here too"
echo "tried /dev/sdb" > "$T/run/console-sync.card"; run format no; [ -e "$T/run/console-sync.card" ] || fail "format, not confirmed: the card's note is gone"
run format format; [ ! -e "$T/run/console-sync.card" ] || fail "format: console-sync still remembers the card as tried"
touch "$T/mounted"; run format format
grep -q '^mke2fs' "$T/calls" && fail "format: the card was made over while mounted"
# The log folder on the card is never a link (a card made elsewhere could carry one).
touch "$T/labelled"; ln -s /etc "$T/mnt/con-ng-logs"; run mount
grep -q "^chmod .*con-ng-logs" "$T/calls" && fail "mount: a link in the log folder's place was followed"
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
    grep -q '^mke2fs -j -b 4096 -L con-ng-logs -m 0 /dev/sdc$' "$T/calls" || fail "format $w: $(grep mke2fs "$T/calls")"
    grep -q 'top slot' "$T/out" || fail "format $w: the question does not name the slot: $(cat "$T/out")"
done
for w in bottom 0; do
    run "format $w" format
    grep -q '^mke2fs -j -b 4096 -L con-ng-logs -m 0 /dev/sdb$' "$T/calls" || fail "format $w: $(grep mke2fs "$T/calls")"
done
# The bottom card mounted as the log card: the top one may still be made, not the bottom.
touch "$T/mounted"; echo "/dev/sdb $T/mnt ext2 rw 0 0" > "$T/mounts"
run "format top" format
grep -q '^mke2fs -j -b 4096 -L con-ng-logs -m 0 /dev/sdc$' "$T/calls" || fail "format top, the bottom card mounted: $(cat "$T/out")"
grep -q 'interrupted' "$T/out" && fail "format, another log card in use: says that sessions are interrupted"
grep -q 'used once the log card in use now is out' "$T/out" || fail "format, another log card in use: $(cat "$T/out")"
run "format bottom" format
grep -q '^mke2fs' "$T/calls" && fail "format bottom: the mounted log card was made over"
rm -f "$T/mounted" "$T/mounts"
run "format middle" format
[ "$rc" = 2 ] || fail "format middle: rc $rc"
grep -q '^mke2fs' "$T/calls" && fail "format middle: made one"
run status
grep -q 'bottom slot.*sdb' "$T/out" && grep -q 'top slot.*sdc' "$T/out" || fail "status: $(cat "$T/out")"
touch "$T/labelled-sdc"; run mount
grep -q "^mount -t ext4 -o noatime,nodev,nosuid,noexec /dev/sdc $T/mnt" "$T/calls" || fail "mount, the top card ready: $(grep mount "$T/calls")"
rm -f "$T/labelled-sdc" "$T/sys/sdc"
run "format top" format
grep -q '^mke2fs' "$T/calls" && fail "format top with no card there: made one"
grep -q 'no card in the top slot' "$T/out" || fail "format top, empty: $(cat "$T/out")"
run format format
grep -q '^mke2fs -j -b 4096 -L con-ng-logs -m 0 /dev/sdb$' "$T/calls" || fail "format, one card: $(grep mke2fs "$T/calls")"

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
# recovery: eject unmounts the store first. The recovery store is an image on the card,
# loop-mounted under it ($MNT/recovery): console-sync recovery-stop lets it go (tftp-serve,
# the device's sessions, the loop mount) before the card is unmounted, or the card stays busy.
rm -f "$T/sockets/pcmcia_socket0/card_eject"
printf '#!/bin/sh\necho "console-sync $*" >> "%s/calls"\n' "$T" > "$T/bin/console-sync"; chmod +x "$T/bin/console-sync"
echo "/dev/loop0 $T/mnt/recovery ext4 rw,nosuid,nodev 0 0" >> "$T/mounts"
run eject
[ "$rc" = 0 ] || fail "eject with the store mounted: rc $rc: $(cat "$T/out")"
order=$(grep -o '^s70 stop\|^console-sync recovery-stop\|^umount '"$T/mnt"'$\|^s70 start' "$T/calls" | tr '\n' ,)
[ "$order" = "s70 stop,console-sync recovery-stop,umount $T/mnt,s70 start," ] || fail "eject with the store mounted: the steps: $order ($(cat "$T/calls"))"
echo "/dev/sdb $T/mnt ext2 rw 0 0" > "$T/mounts"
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
grep -q '^modprobe\|^mount\|^e2label\|^e2fsck\|^tune2fs' "$T/calls" && fail "ready touched something: $(cat "$T/calls")"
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
grep -q "^mount -t ext4 -o noatime,nodev,nosuid,noexec /dev/sdd $T/mnt" "$T/calls" || fail "USB model, mount: $(grep mount "$T/calls")"
touch "$T/mounted"; echo "/dev/sdd $T/mnt ext2 rw 0 0" > "$T/mounts"; run eject
[ "$(cat "$u/delete")" = 1 ] || fail "USB model, eject: the stick was not taken out of the system: $(cat "$T/out")"
grep -q "U2 slot may be pulled" "$T/out" || fail "USB model, eject: $(cat "$T/out")"
: > "$u/delete"
# Another drive behind the same hub, mounted by hand: the eject takes every disk of the port
# away, so it is refused, and the service is not even stopped; with nothing mounted there,
# both go.
u4=$T/devices/platform/ohci-platform.0/usb1/1-2/1-2.3/1-2.3:1.0/host5/target5:0:0/5:0:0:0
mkdir -p "$u4/block/sdg"; ln -s "$T/drivers/usb-storage" "$T/devices/platform/ohci-platform.0/usb1/1-2/1-2.3/1-2.3:1.0/driver"
ln -s "$u4/block/sdg" "$T/sys/sdg"; ln -s "$u4" "$u4/block/sdg/device"; : > "$u4/delete"; echo 2048 > "$u4/block/sdg/size"
echo "/dev/sdg1 /tmp/y vfat rw 0 0" >> "$T/mounts"
for w in eject "eject U2"; do
    run "$w"
    [ "$rc" != 0 ] && [ ! -s "$u/delete" ] && [ ! -s "$u4/delete" ] && ! grep -q '^s70\|^umount' "$T/calls" && grep -q '/tmp/y' "$T/out" ||
        fail "USB $w, another drive of the port mounted: rc $rc, $(cat "$T/out"), $(cat "$T/calls")"
done
echo "/dev/sdd $T/mnt ext2 rw 0 0" > "$T/mounts"; run eject
[ "$(cat "$u/delete")$(cat "$u4/delete")" = 11 ] || fail "USB eject, another drive of the port not mounted: $(cat "$T/out")"
rm -f "$T/sys/sdg"
rm -f "$T/mounted"; : > "$T/mounts"; : > "$u/delete"
# format on a USB model: what will be erased is named (the port, the maker's name and the size,
# and the partitions on it, which a drive bought in a shop has), in a USB drive's words; the
# filesystem is one that is made and checked in reasonable time over USB 1.1 (few inodes, a
# 32 MiB journal). The unit's own card (sda) is never offered.
rm -f "$T/labelled-sdd"; echo "Maker   " > "$u/vendor"; echo "Stick 3.0" > "$u/model"; echo 62537728 > "$u/block/sdd/size"; mkdir -p "$u/block/sdd/sdd1"
run format no
grep -q 'USB drive in U2 (/dev/sdd, Maker Stick 3.0, 30536 MiB, 1 partition)' "$T/out" || fail "USB format: what is erased is not named: $(cat "$T/out")"
grep -q '^mke2fs' "$T/calls" && fail "USB format, not confirmed: made"
run format format
grep -q '^mke2fs -j -J size=32 -N 65536 -b 4096 -L con-ng-logs -m 0 /dev/sdd$' "$T/calls" || fail "USB format: $(grep mke2fs "$T/calls") $(cat "$T/out")"
grep -q '/dev/sda' "$T/calls" "$T/out" && fail "USB model: the unit's own card was touched"
grep -q 'PC-card\|bottom\|top' "$T/out" && fail "USB format: PC-card words: $(cat "$T/out")"
# What is another board's (test_logcard_acm.sh) is not an SLC's: its sockets, its driver, its smallest drive.
grep -q '^modprobe sd_mod' "$T/calls" && fail "USB model: sd_mod is in the kernel here, and was asked for"
run "format U3" format
[ "$rc" = 2 ] && grep -q 'bottom, top, 0 or 1; on a USB model U1, U2' "$T/out" && ! grep -q '^mke2fs' "$T/calls" || fail "USB format U3 on an SLC: rc $rc, $(cat "$T/out")"
echo 2048000 > "$u/block/sdd/size"; run format format
grep -q '^mke2fs .* /dev/sdd$' "$T/calls" || fail "USB format, a drive of 1000 MiB on an SLC: $(cat "$T/out")"
echo 62537728 > "$u/block/sdd/size"
# The drive that was named is the one that is made over: one changed, mounted or taken into use
# while the question waits is not (the kernel gives the next drive the same name).
slowformat() { # slowformat COMMAND...: run while the question waits, before the answer
    : > "$T/calls"
    { i=0; while ! grep -q 'will be lost' "$T/out" && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done; "$@"; echo format; } |
        PATH="$T/bin:$PATH" CON_NG_X15="$T/x15" CON_NG_USBDEVS="$T/usbdevs" CON_NG_SYSBLOCK="$T/sys" CON_NG_DEVDIR="/dev" CON_NG_DEVNODES="$T/nodes" CON_NG_CARD_MNT="$T/mnt" CON_NG_SOCKETS="$T/sockets" CON_NG_MOUNTS="$T/mounts" CON_NG_S70="$T/bin/s70" CON_NG_CONSOLE_SYNC="$T/bin/console-sync" CON_NG_RUN="$T/run" CON_NG_CARD_WAIT=0 sh "$tool" format > "$T/out" 2>&1
    rc=$?
}
swap() { rm -f "$T/sys/sdd"; ln -s "$u4/block/sdd" "$T/sys/sdd"; }
mkdir -p "$u4/block/sdd"; cp "$u/vendor" "$u/model" "$u4/"; ln -s "$u4" "$u4/block/sdd/device"; echo 62537728 > "$u4/block/sdd/size"; mkdir -p "$u4/block/sdd/sdd1"
: > "$T/out"; slowformat true
grep -q '^mke2fs' "$T/calls" || fail "USB format, answered late: $(cat "$T/out")"
: > "$T/out"; slowformat swap
[ "$rc" != 0 ] && ! grep -q '^mke2fs' "$T/calls" && grep -q 'Nothing was changed' "$T/out" || fail "USB format, the drive swapped for one alike meanwhile: made over ($(cat "$T/out"))"
rm -f "$T/sys/sdd"; ln -s "$u/block/sdd" "$T/sys/sdd"
: > "$T/out"; slowformat rm -f "$T/sys/sdd"
[ "$rc" != 0 ] && ! grep -q '^mke2fs' "$T/calls" || fail "USB format, the drive pulled meanwhile: $(cat "$T/calls")"
ln -s "$u/block/sdd" "$T/sys/sdd"
# Held open from before the second look until mke2fs has ended: the kernel gives the name to no
# other drive meanwhile. One that cannot be opened any more is not made over.
cp "$T/bin/mke2fs" "$T/mke2fs.plain"
printf '#!/bin/sh\necho "mke2fs $* held $(readlink "/proc/$PPID/fd/7")" >> "%s/calls"\n' "$T" > "$T/bin/mke2fs"
: > "$T/out"; slowformat true
grep -q "^mke2fs .* /dev/sdd held $T/nodes/sdd\$" "$T/calls" || fail "USB format: the drive is not held open: $(cat "$T/calls")"
cp "$T/mke2fs.plain" "$T/bin/mke2fs"
: > "$T/out"; slowformat rm -f "$T/nodes/sdd"
[ "$rc" != 0 ] && ! grep -q '^mke2fs' "$T/calls" && grep -q 'Nothing was changed' "$T/out" || fail "USB format, the node gone meanwhile: $(cat "$T/out")"
: > "$T/nodes/sdd"
domount() { echo "/dev/sdd1 /tmp/x vfat rw 0 0" > "$T/mounts"; }
: > "$T/out"; slowformat domount
[ "$rc" != 0 ] && ! grep -q '^mke2fs' "$T/calls" || fail "USB format, mounted meanwhile: made over"
: > "$T/mounts"
run "format U1" format
grep -q 'no USB drive in U1' "$T/out" && ! grep -q '^mke2fs' "$T/calls" || fail "USB format U1, empty: $(cat "$T/out")"
# A partition of it mounted by hand: not made over, and not taken away under the mount.
echo "/dev/sdd1 /tmp/x vfat rw 0 0" > "$T/mounts"
run format format
grep -q '^mke2fs' "$T/calls" && fail "USB format with a partition mounted: made over"
run "eject U2"
[ "$rc" != 0 ] && [ ! -s "$u/delete" ] && grep -q '/tmp/x' "$T/out" || fail "USB eject with a partition mounted: rc $rc: $(cat "$T/out")"
: > "$T/mounts"
# A card reader shows a disk for each of its slots: an empty one (size 0) is no drive; with
# two that hold something, format does not choose, and eject takes both away.
u2=$T/devices/platform/ohci-platform.0/usb1/1-2/1-2:1.0/host3/target3:0:0/3:0:0:1
mkdir -p "$u2/block/sde"; ln -s "$u2/block/sde" "$T/sys/sde"; ln -s "$u2" "$u2/block/sde/device"; : > "$u2/delete"; echo 0 > "$u2/block/sde/size"
run format format
grep -q '^mke2fs .* /dev/sdd$' "$T/calls" || fail "USB format beside an empty reader slot: $(cat "$T/out")"
echo 2048 > "$u2/block/sde/size"
for w in format "format U2"; do
    run "$w" format
    grep -q '^mke2fs' "$T/calls" && fail "USB $w with two disks in U2: chose one"
    grep -q 'more than one disk' "$T/out" || fail "USB $w with two disks in U2: $(cat "$T/out")"
done
run "eject U2"
[ "$(cat "$u/delete")$(cat "$u2/delete")" = 11 ] || fail "USB eject with two disks: both not taken away: $(cat "$T/out")"
: > "$u/delete"; rm -f "$T/sys/sde"
# One in each of U1 and U2: format must be told which, in the USB model's words.
u3=$T/devices/platform/ohci-platform.0/usb1/1-1/1-1:1.0/host4/target4:0:0/4:0:0:0
mkdir -p "$u3/block/sdf"; ln -s "$T/drivers/usb-storage" "$T/devices/platform/ohci-platform.0/usb1/1-1/1-1:1.0/driver"; ln -s "$u3/block/sdf" "$T/sys/sdf"
run format format
grep -q '^mke2fs' "$T/calls" && fail "USB format with two drives: chose one"
grep -q 'con-logcard format U1 (or U2)' "$T/out" || fail "USB format with two drives: $(cat "$T/out")"
rm -f "$T/sys/sdf"
# The kernel's names change (the drive comes back as another sdX): its port says which it is.
rm -f "$T/sys/sdd"; ln -s "$u/block/sdd" "$T/sys/sdq"; run status
grep -q '^U2 slot: .*(/dev/sdq)' "$T/out" || fail "USB drive under another name: $(cat "$T/out")"
rm -f "$T/sys/sdq"; ln -s "$u/block/sdd" "$T/sys/sdd"; rm -f "$T/x15/model"

# A long check (e2fsck): the card being checked is known to the other commands (the file
# logcard.check: the pid and the device), and a TERM (S70console stop) ends e2fsck and
# mounts nothing.
rm -f "$T/sys/sdd" "$T/x15/model" "$T/labelled"*; mkdir -p "$T/sockets/pcmcia_socket0"; ln -sfn "$T/devices/pci0000:00/0000:00:0c.0/0.0/ata2/host1/target1:0:0/1:0:0:0/block/sdb" "$T/sys/sdb"
touch "$T/labelled-sdb"
printf '#!/bin/sh\necho "e2fsck $*" >> "%s/calls"\ntrap "echo e2fsck ended >> \\"%s/calls\\"; exit 32" TERM\nn=0\nwhile [ $n -lt 200 ]; do sleep 0.1; n=$((n + 1)); done\n' "$T" "$T" > "$T/bin/e2fsck"
bgmount() {
    : > "$T/calls"
    env PATH="$T/bin:$PATH" CON_NG_X15="$T/x15" CON_NG_USBDEVS="$T/usbdevs" CON_NG_SYSBLOCK="$T/sys" CON_NG_DEVDIR=/dev CON_NG_DEVNODES="$T/nodes" CON_NG_CARD_MNT="$T/mnt" CON_NG_SOCKETS="$T/sockets" \
        CON_NG_MOUNTS="$T/mounts" CON_NG_RUN="$T/run" CON_NG_CARD_WAIT=0 sh "$tool" mount > "$T/bgout" 2>&1 < /dev/null &
    bg=$!
    i=0; while [ ! -s "$T/run/logcard.check" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
mkdir -p "$T/run"; bgmount
[ "$(cat "$T/run/logcard.check" 2> /dev/null)" = "$bg /dev/sdb" ] || fail "during the check: logcard.check says '$(cat "$T/run/logcard.check" 2> /dev/null)', not '$bg /dev/sdb'"
cp "$T/calls" "$T/calls.bg"
run status
grep -q 'bottom slot: the log card (/dev/sdb), being checked' "$T/out" || fail "status during the check: $(cat "$T/out")"
run "format bottom" format
[ "$rc" != 0 ] && ! grep -q '^mke2fs' "$T/calls" || fail "format during the check: made over: $(cat "$T/calls")"
grep -q 'being checked' "$T/out" || fail "format during the check: $(cat "$T/out")"
kill -TERM "$bg"; wait "$bg"; rc=$?
[ "$rc" != 0 ] || fail "TERM during the check: rc 0"
grep -q '^e2fsck ended' "$T/calls" || fail "TERM during the check: e2fsck goes on"
grep -q '^mount\|^tune2fs -O' "$T/calls.bg" "$T/calls" && fail "TERM during the check: the card was changed or mounted"
grep -q 'was stopped' "$T/bgout" || fail "TERM during the check: $(cat "$T/bgout")"
[ ! -e "$T/run/logcard.check" ] || fail "after the check, logcard.check is still there"
# eject during the check: the service's stop ends the check, then the slot is powered down;
# there is nothing to unmount.
bgmount; rm -f "$T/sockets/pcmcia_socket0/card_eject"
printf '#!/bin/sh\necho "s70 $*" >> "%s/calls"\n[ "$1" = stop ] && { kill %s; sleep 0.5; }\nexit 0\n' "$T" "$bg" > "$T/bin/s70"
run eject
[ "$rc" = 0 ] && [ -s "$T/sockets/pcmcia_socket0/card_eject" ] || fail "eject during the check: rc $rc: $(cat "$T/out")"
grep -q '^umount' "$T/calls" && fail "eject during the check: unmounted something"
grep -q '^s70 start' "$T/calls" || fail "eject during the check: the service was not started again"
wait "$bg"
printf '#!/bin/sh\necho "e2fsck $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/e2fsck"
# Two mounts at once (a restart of the service while the first check still ends): one at a
# time, never two e2fsck on one card. The second waits, then finds the card mounted.
rm -f "$T/mounted" "$T/run/logcard.check"; : > "$T/calls"
printf '#!/bin/sh\necho "e2fsck begins" >> "%s/calls"\nsleep 1\necho "e2fsck ends" >> "%s/calls"\nexit 0\n' "$T" "$T" > "$T/bin/e2fsck"
printf '#!/bin/sh\necho "mount $*" >> "%s/calls"\ntouch "%s/mounted"\n' "$T" "$T" > "$T/bin/mount"
bg1() { env PATH="$T/bin:$PATH" CON_NG_X15="$T/x15" CON_NG_USBDEVS="$T/usbdevs" CON_NG_SYSBLOCK="$T/sys" CON_NG_DEVDIR=/dev CON_NG_DEVNODES="$T/nodes" CON_NG_CARD_MNT="$T/mnt" CON_NG_SOCKETS="$T/sockets" \
    CON_NG_MOUNTS="$T/mounts" CON_NG_RUN="$T/run" CON_NG_CARD_WAIT=0 sh "$tool" mount > /dev/null 2>&1 < /dev/null; }
for n in 1 2 3 4; do bg1 & done; wait
[ "$(grep -c '^e2fsck begins' "$T/calls")" = 1 ] && [ "$(grep -c '^mount' "$T/calls")" = 1 ] || fail "four mounts at once: $(cat "$T/calls")"
[ "$(cat "$T/run/logcard.tried" 2> /dev/null)" = /dev/sdb ] || fail "the card tried is not kept for console-sync: '$(cat "$T/run/logcard.tried" 2> /dev/null)'"
# logcard.check left by a con-logcard that was killed outright, its number another process's by
# now: nobody waits for that, and no command says the card is being checked.
sleep 60 & other=$!
rm -f "$T/mounted"; echo "$other /dev/sdb" > "$T/run/logcard.check"; : > "$T/calls"
run status
grep -q 'being checked' "$T/out" && fail "a left-over logcard.check: status says the card is being checked"
bg1 & m=$!
i=0; while kill -0 $m 2> /dev/null && [ $i -lt 80 ]; do sleep 0.1; i=$((i + 1)); done
kill -0 $m 2> /dev/null && { fail "a left-over logcard.check: mount waits for a process that is not con-logcard"; kill $m; }
kill $other
grep -q '^mount' "$T/calls" || fail "a left-over logcard.check: not mounted"
rm -f "$T/mounted" "$T/labelled"*; bg1
[ ! -e "$T/run/logcard.tried" ] || fail "no ready card: one is said to have been tried"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
