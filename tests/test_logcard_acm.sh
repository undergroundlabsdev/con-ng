#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The log drive of an ACM7004-2: con-logcard, the SLC's own file, with that board's con-ng-board. The four USB
# sockets are the ports of one hub (usbhub=2-1); the unit has no disk of its own, so every /dev/sdX is somebody's,
# and only one with the label con-ng-logs is ever mounted, only "format" ever writes to another. The rest of
# con-logcard is in test_con_ng_logcard.sh. Then the words and the limit in what goes with it: S70console,
# console-sync, con-settings, con-reset, con-help, con-power. Run from the repository root.
set -u
O=$PWD/br-external/board/con-ng/rootfs-overlay
B=$PWD/br-external/board/opengear-acm7000
board=$B/rootfs-overlay/etc/con-ng-board
tool=$O/usr/sbin/con-logcard
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

[ ! -e "$B/rootfs-overlay/usr/sbin/con-logcard" ] || fail "the board has a con-logcard of its own, in the SLC's place"
grep -qx usb=yes "$board" && grep -qx usbhub=2-1 "$board" || fail "con-ng-board does not say where the USB sockets are"
for o in SCSI BLK_DEV_SD USB_STORAGE EXT4_FS; do
    grep -qx "CONFIG_$o=[ym]" "$B/linux.defconfig" || fail "linux.defconfig: CONFIG_$o"
done

mkdir -p "$T/nodes" "$T/bin" "$T/run" "$T/sys" "$T/mnt" "$T/drivers/usb-storage" "$T/usbdevs/usb1"
for c in modprobe e2fsck mount umount mke2fs chown chmod logger sync s70 console-sync e2label tune2fs; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$c" "$T" > "$T/bin/$c"
done
# blkid DEVICE: its label is in the file label-sdX.
printf '#!/bin/sh\nl=$(cat "%s/label-${1##*/}" 2> /dev/null) && echo "$1: LABEL=\\"$l\\" TYPE=\\"ext4\\""\nexit 0\n' "$T" > "$T/bin/blkid"
printf '#!/bin/sh\n[ -s "%s/mounts" ]\n' "$T" > "$T/bin/mountpoint"
printf '#!/bin/sh\n[ "${1:-}" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n' > "$T/bin/id"
printf '#!/bin/sh\necho "a 1 2 3 4"\n' > "$T/bin/df"
chmod +x "$T/bin"/*
: > "$T/mounts"
# plug NAME PATH [SECTORS]: the disk NAME of a drive at the USB path PATH (2-1.3: socket 3; 2-1.3.2: behind a hub in it).
plug() {
    i=$T/devices/ehci/usb2/2-1/$2/$2:1.0
    d=$i/host0/target0:0:0/$1
    mkdir -p "$d/block/$1/${1}1"
    ln -sfn "$T/drivers/usb-storage" "$i/driver"
    ln -sfn "$d" "$d/block/$1/device"; : > "$d/delete"; echo Maker > "$d/vendor"; echo Stick > "$d/model"
    echo "${3:-62537728}" > "$d/block/$1/size"
    ln -sfn "$d/block/$1" "$T/sys/$1"; : > "$T/nodes/$1"
}
unplug() { rm -f "$T/sys/$1" "$T/nodes/$1" "$T/label-$1"; }
run() { : > "$T/calls"; printf '%s\n' "${2:-}" | PATH="$T/bin:$PATH" CON_NG_BOARD="$board" CON_NG_X15="$T/none" CON_NG_USBDEVS="$T/usbdevs" CON_NG_SYSBLOCK="$T/sys" \
    CON_NG_DEVDIR=/dev CON_NG_DEVNODES="$T/nodes" CON_NG_CARD_MNT="$T/mnt" CON_NG_SOCKETS="$T/none" CON_NG_MOUNTS="$T/mounts" CON_NG_S70="$T/bin/s70" \
    CON_NG_CONSOLE_SYNC="$T/bin/console-sync" CON_NG_RUN="$T/run" CON_NG_CARD_WAIT=0 sh "$tool" $1 > "$T/out" 2>&1; rc=$?; }
said() { grep -qF -- "$1" "$T/out"; }
did() { grep -q -- "$1" "$T/calls"; }
# Nothing that writes to a drive.
untouched() { ! did '^mount\|^mke2fs\|^e2fsck\|^tune2fs\|^e2label' || fail "$1: a drive was touched: $(cat "$T/calls")"; }

# The drivers, all of them modules here; not the SLC's.
run status
for m in sd_mod usb-storage; do did "^modprobe $m$" || fail "$m is not loaded: $(cat "$T/calls")"; done
did 'ohci-platform\|yenta\|pata' && fail "the SLC's drivers: $(cat "$T/calls")"
[ "$rc" != 0 ] && [ "$(wc -l < "$T/out")" = 4 ] || fail "status with no drive: rc $rc, $(cat "$T/out")"
for n in 1 2 3 4; do said "U$n socket: no USB drive" || fail "status, U$n empty: $(cat "$T/out")"; done

# Each socket is told by its port of the hub, whatever the disk is called, also behind another hub.
for n in 1 2 3 4; do
    plug sdb "2-1.$n"; run status
    said "U$n socket: a drive (/dev/sdb), not ready for logs: con-logcard format U$n makes it ready" || fail "a drive in U$n: $(cat "$T/out")"
    [ "$(grep -c 'no USB drive' "$T/out")" = 3 ] || fail "a drive in U$n is in others too: $(cat "$T/out")"
    unplug sdb
done
plug sda 2-1.2.4; run status
said "U2 socket: a drive (/dev/sda)" || fail "a drive behind a hub in U2: $(cat "$T/out")"
unplug sda
# One that is not at a socket of the unit is none of ours.
mkdir -p "$T/devices/other/1-1/1-1:1.0/block/sdz"; ln -s "$T/drivers/usb-storage" "$T/devices/other/1-1/1-1:1.0/driver"; ln -s "$T/devices/other/1-1/1-1:1.0/block/sdz" "$T/sys/sdz"
run status; said sdz && fail "a disk that is at none of the sockets: $(cat "$T/out")"
rm -f "$T/sys/sdz"

# Somebody's drive: never mounted, never written, by nothing but a confirmed format.
plug sda 2-1.3; echo HOLIDAY > "$T/label-sda"
for c in status ready mount; do run $c; untouched "$c, somebody's drive"; done
[ "$rc" != 0 ] && said 'no drive is ready for logs: con-logcard format makes one ready' || fail "mount, somebody's drive: rc $rc, $(cat "$T/out")"
run ready; [ "$rc" != 0 ] && [ ! -s "$T/out" ] || fail "ready, somebody's drive: $(cat "$T/out")"
for a in '' no yes; do run format "$a"; untouched "format, answered '$a'"; done
said 'Everything on the USB drive in U3 (/dev/sda, Maker Stick, 30536 MiB, 1 partition) will be lost.' || fail "format does not say what is lost: $(cat "$T/out")"
run format format
did '^mke2fs -j -J size=32 -N 65536 -b 4096 -L con-ng-logs -m 0 /dev/sda$' || fail "format: $(cat "$T/calls" "$T/out")"
grep -qi 'card\|slot' "$T/out" && fail "format speaks of a card: $(cat "$T/out")"
# The sockets' names: U1 to U4, and no number alone (1 is the SLC's second).
for w in 0 1 3 top bottom U5 U0; do run "format $w" format; [ "$rc" = 2 ] && untouched "format $w" || fail "format $w: rc $rc"; done
said 'U1 to U4' || fail "the usage: $(cat "$T/out")"
run "format u3" format; did '^mke2fs .* /dev/sda$' || fail "format u3: $(cat "$T/out")"
run "format U4" format; untouched "format U4, empty"; said 'no USB drive in U4' || fail "format U4, empty: $(cat "$T/out")"
# Two drives: which one is said by the administrator alone.
plug sdb 2-1.1; run format format
untouched "format with two drives"; said 'USB drives in U1 and U3: say which' || fail "format with two drives: $(cat "$T/out")"
unplug sdb
# Hardly any room beside the logs.
plug sdb 2-1.1 250000; run "format U1" format
untouched "format, too small"; said 'too small' || fail "format, a drive of 122 MiB: $(cat "$T/out")"
unplug sdb
plug sdb 2-1.1 1955711; run "format U1" format
did '^mke2fs .* /dev/sdb$' || fail "format, a drive sold as 1 GB: $(cat "$T/out")"
unplug sdb
# Two disks in one socket (a card reader, a hub).
plug sdb 2-1.3.1; run "format U3" format
untouched "format, two disks in U3"; said 'U3 shows more than one disk' || fail "format, two disks in U3: $(cat "$T/out")"
unplug sdb
# In use as something else.
echo "/dev/sda1 /tmp/x vfat rw 0 0" > "$T/mounts"; run format format; untouched "format, mounted by hand"
: > "$T/mounts"

# The log drive, beside somebody's in a socket before it.
echo con-ng-logs > "$T/label-sda"; plug sdb 2-1.1; echo HOLIDAY > "$T/label-sdb"
run ready; [ "$rc" = 0 ] && [ "$(cat "$T/out")" = /dev/sda ] || fail "ready: $(cat "$T/out")"
run mount
[ "$rc" = 0 ] && said "the log drive (/dev/sda) is mounted on $T/mnt" || fail "mount: rc $rc, $(cat "$T/out")"
did "^mount -t ext4 -o noatime,nodev,nosuid,noexec /dev/sda $T/mnt$" && did '^e2fsck -p /dev/sda$' || fail "mount: $(cat "$T/calls")"
did sdb && fail "mount: somebody's drive was touched: $(cat "$T/calls")"
echo "/dev/sda $T/mnt ext4 rw 0 0" > "$T/mounts"; run status
said "U3 socket: the log drive (/dev/sda), mounted on $T/mnt" || fail "status, mounted: $(cat "$T/out")"
run "format U3" format; untouched "format, the log drive in use"
# Pulled out after an eject: the service stopped, the store let go, all written, and the drive alone taken out.
run eject
[ "$rc" = 0 ] && said 'the log drive in the U3 socket may be pulled now; the port logs are off until a ready drive is put in' || fail "eject: $(cat "$T/out")"
order=$(grep -o "^s70 stop\|^console-sync recovery-stop\|^sync\|^umount $T/mnt\|^s70 start" "$T/calls" | tr '\n' ,)
[ "$order" = "s70 stop,console-sync recovery-stop,sync,umount $T/mnt,s70 start," ] || fail "eject: the steps: $order"
[ "$(cat "$T/sys/sda/device/delete")" = 1 ] && [ ! -s "$T/sys/sdb/device/delete" ] || fail "eject: not the log drive alone was taken out"
: > "$T/mounts"; run eject; [ "$rc" != 0 ] && said 'no log drive is mounted' || fail "eject, none: $(cat "$T/out")"
unplug sda; run mount; said 'no drive is ready for logs' || fail "mount, no log drive: $(cat "$T/out")"
unplug sdb; run mount; [ "$(cat "$T/out")" = "no log drive" ] || fail "mount, nothing in: $(cat "$T/out")"
sh "$tool" help | grep -q 'U1 to U4' || fail "the help does not name the sockets"
# (without the variables of a test: on a system with no con-ng-board nothing of this)
grep -q 'CON_NG_BOARD:-/etc/con-ng-board' "$tool" || fail "con-logcard does not read /etc/con-ng-board"

# ---- What goes with it ----
# limit BOARD: the port logs' limit as S70console works it out.
limit() { sed -n '/^LOGS_MAX=/p; /^BOARD=/p; /LOGS_MAX=3000/p' "$O/etc/init.d/S70console" > "$T/limit"; echo 'echo $LOGS_MAX' >> "$T/limit"; CON_NG_BOARD=$1 sh "$T/limit"; }
[ "$(limit "$board")" = 3000 ] || fail "S70console: the logs' limit here is $(limit "$board")"
[ "$(limit "$T/none")" = 512 ] || fail "S70console: the logs' limit on an SLC is $(limit "$T/none")"

mkdir -p "$T/state" "$T/srun" "$T/dev" "$T/sysblock" "$T/card"
cat > "$T/bin/s70why" << EOF
#!/bin/sh
echo "s70 \$* (\${CON_NG_START_REASON:-})" >> "$T/calls"
[ "\$1" != stop ] || : > "$T/mounts"
EOF
printf '#!/bin/sh\n[ "$1" = ready ] && cat "%s/ready" 2> /dev/null\n' "$T" > "$T/bin/con-logcard"
printf '#!/bin/sh\nexit 1\n' > "$T/bin/consoled"
chmod +x "$T/bin"/*
round() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_BOARD_FILE="$1" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/srun" CON_NG_CARD_MNT="$T/card" \
    CON_NG_S70CONSOLE="$T/bin/s70why" CON_NG_MOUNTS="$T/mounts" CON_NG_DEVDIR="$T/dev" CON_NG_SYSBLOCK="$T/sysblock" CON_NG_LOGCARD="$T/bin/con-logcard" CON_NG_SETTLE=999999 \
    CON_NG_USBDEVS="$T/none" CON_NG_X15="$T/none" CON_NG_SYNC_ONCE=1 sh "$O/usr/lib/con-ng/console-sync" > /dev/null 2>&1; }
# Pulled while mounted: let go once; then it comes back, and is taken.
echo "$T/dev/sda $T/card ext4 rw 0 0" > "$T/mounts"; round "$board"
did 'logger .*the log drive .*/sda was removed without eject; released' && did '^s70 start (the log drive was released)' || fail "pulled: $(cat "$T/calls")"
did "^umount -l $T/card" || fail "pulled: still mounted"
round "$board"; did '^s70' && fail "pulled: acted on again: $(cat "$T/calls")"
echo /dev/sdb > "$T/ready"; round "$board"
did 'logger .*a ready drive /dev/sdb is in' && did '^s70 start (a log drive was put in)' || fail "put in again: $(cat "$T/calls")"
round "$board"; did '^s70' && fail "put in: started again each round"
rm -f "$T/ready" "$T/srun/console-sync.card"; echo "$T/dev/sda $T/card ext4 rw 0 0" > "$T/mounts"; round "$T/none"
did '^s70 start (the log card was released)' || fail "an SLC's words: $(cat "$T/calls")"

words() { # words WHAT BOARD WANT COMMAND...
    what=$1 b=$2 want=$3; shift 3
    : > "$T/mounts"
    got=$(PATH="$T/bin:$PATH" CON_NG_BOARD="$b" CON_NG_CARD_MNT="$T/card" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/srun" CON_NG_ROOT="${ROOT:-}" CON_NG_FLASH_MARK="$board" "$@" 2>&1 < /dev/null)
    case "$got" in *"$want"*) ;; *) fail "$what: no \"$want\" in: $got" ;; esac
}
words con-settings "$board" "no log drive is mounted" sh "$O/usr/sbin/con-settings" list
words "con-settings, SLC" "$T/none" "no log card is mounted" sh "$O/usr/sbin/con-settings" list
words con-reset "$board" "The log drive is not wiped" sh "$O/usr/sbin/con-reset"
words "con-reset, SLC" "$T/none" "The log card is not wiped" sh "$O/usr/sbin/con-reset"
mkdir -p "$T/root/usr/sbin" "$T/root/etc"; : > "$T/root/usr/sbin/con-logcard"; chmod +x "$T/root/usr/sbin/con-logcard"
help=$PWD/br-external/package/con-ng-pam/src/power/con-help
ROOT=$T/root words "con-help, SLC" "$T/none" "the log card" sh "$help"
cp "$board" "$T/root/etc/"; ROOT=$T/root words con-help "$T/none" "the log drive" sh "$help"

if [ $failures -gt 0 ]; then echo "test_logcard_acm: $failures failure(s)"; exit 1; fi
echo "test_logcard_acm: all passed"
