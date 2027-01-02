#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Port 1 of an ACM7000 as the unit's own console, the start's half (the service's and the command's:
# console's internal/port1, port1cmd_test.go; a reset: test_con_ng_reset.sh; con-help: test_con_help.sh):
# usr/lib/con-ng/port1 and the lines of /init around it, for a setting that is on, off, not there, damaged or a
# link, and for a reset cut short; con-port1; no root at that login; and the RAM image's console as it was.
# Run from the repository root.
set -u
B=$PWD/br-external/board/opengear-acm7000
O=$B/rootfs-overlay
S=$PWD/br-external/board/con-ng/rootfs-overlay
P1=$O/usr/lib/con-ng/port1
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "${T:?}/bin"
# The programs that need root: what they were asked, and a plain file for a node.
printf '#!/bin/sh\n[ ! -e "%s/no-node" ] || [ "$6" != 68 ] || exit 1\necho "$*" > "$3"\n' "$T" > "$T/bin/mknod"
printf '#!/bin/sh\n[ "$1" = consoled ]\n' > "$T/bin/chown"
printf '#!/bin/sh\necho "$*" >> "%s/mounts"\n' "$T" > "$T/bin/mount"
chmod +x "$T/bin/mknod" "$T/bin/chown" "$T/bin/mount"
[ -x "$P1" ] || fail "port1 is not executable"
cp "$P1" "$T/port1"
sh -n "$P1" && sh -n "$O/init" || fail "does not parse"

# /init's part for a start from the flash, as it is there, with this folder's places.
sed -n '/^if \[ \$flash = yes \]; then$/,/^else$/p' "$O/init" | sed '1d; $d' > "$T/part.in"
[ "$(wc -l < "$T/part.in")" -ge 5 ] || fail "the test does not find /init's part"
sed "s|/usr/lib/con-ng/settings mount|:|; s|/usr/lib/con-ng/port1|sh $T/port1|; s|/etc/inittab|$T/inittab|g; s|/dev/con-ng|$T/dev/con-ng|g" "$T/part.in" > "$T/part"
grep -q '[ "]/dev/\|/usr/lib\|/etc/' "$T/part" && { echo "FAIL: /init's part still names the machine's own places"; exit 1; }
# The image's inittab, as Buildroot makes it.
{
    echo '::sysinit:/bin/mount -t proc proc /proc'
    echo '::sysinit:/bin/mount -o remount,rw /'
    echo '::sysinit:/etc/init.d/rcS'
    echo 'ttyS0::respawn:/sbin/getty -L -f /run/con-ng/issue ttyS0 115200 vt100 # GENERIC_SERIAL'
    echo '::shutdown:/etc/init.d/rcK'
} > "$T/inittab"
begin() {
    rm -rf "${T:?}/dev" "${T:?}/state" "${T:?}/mounts"
    mkdir -p "${T:?}/dev" "${T:?}/state/console"
    echo "-m 0600 $T/dev/ttyM0 c 4 64" > "$T/dev/ttyM0"
}
start() { PATH="$T/bin:$PATH" CON_NG_VOLUME=3 CON_NG_DEV="$T/dev" CON_NG_STATE_MNT="$T/state" CON_NG_INITTAB="$T/inittab" sh "$T/part" > "$T/out" 2>&1; }
minor() { sed 's/.* //' "$T/dev/ttyM0"; }
# device WHAT: port 1 is a device port: no login, no mark, its own UART.
device() {
    [ "$(minor)" = 64 ] && [ ! -e "$T/dev/con-ng-port1-console" ] || fail "$1: not a device port: $(ls "$T/dev"; cat "$T/out")"
    [ -s "$T/dev/con-ng-inittab" ] && ! grep -q ttyS0 "$T/dev/con-ng-inittab" || fail "$1: a login on port 1: $(cat "$T/dev/con-ng-inittab")"
    both "$1"
}
both() {
    [ "$(cat "$T/mounts")" = "--bind $T/dev/con-ng-inittab $T/inittab" ] || fail "$1: the inittab is not put in place"
    grep -q 'remount,rw' "$T/dev/con-ng-inittab" && fail "$1: the system is made writable"
    grep -q rcS "$T/dev/con-ng-inittab" && grep -q shutdown "$T/dev/con-ng-inittab" || fail "$1: the rest of the inittab"
}
set_to() { printf '%s\n' "$1" > "$T/state/console/port1.json"; }
begin; start; device "default"
begin; set_to '{"console": false}'; start; device "off"
for bad in '' nope '{"console":true}' '{"console": tru' '{"console": "true"}' '{"console": true} x' true; do begin; set_to "$bad"; start; device "damaged ($bad)"; done
begin; printf '{"console": true}\nmore\n' > "$T/state/console/port1.json"; start; device "more after it"
begin; set_to '{"console": true}'; mv "$T/state/console/port1.json" "$T/state/else"; ln -s ../else "$T/state/console/port1.json"; start; device "a link"
begin; mkdir "$T/state/console/port1.json"; start; device "a folder"
begin; rmdir "$T/state/console"; start; device "settings that did not mount"
begin; set_to '{"console": true}'; mkdir "$T/state/console.reset"; start; device "a factory reset cut short"
begin; set_to '{"console": true}'; : > "$T/no-node"; start; device "the silent port could not be made"; rm "$T/no-node"
begin; set_to '{"console": true}'; start
[ "$(minor)" = 68 ] && [ "$(cat "$T/dev/con-ng-port1-console" 2> /dev/null)" = ttyS0 ] || fail "on: $(ls "$T/dev"; cat "$T/out")"
[ "$(grep -c '^ttyS0::respawn:/sbin/getty .*ttyS0 115200' "$T/dev/con-ng-inittab")" = 1 ] || fail "on: no login on port 1: $(cat "$T/dev/con-ng-inittab")"
both "on"
# An image without a login on port 1 in its inittab: a device port.
cp "$T/inittab" "$T/was"; grep -v '^ttyS0' "$T/was" > "$T/inittab"; begin; set_to '{"console": true}'; start; device "no getty in the image"; cp "$T/was" "$T/inittab"

# ---- what does not change ----
D=$PWD/br-external/configs/con_ng_acm7000_defconfig
grep -qx 'BR2_TARGET_GENERIC_GETTY_PORT="ttyS0"' "$D" && grep -qx 'BR2_TARGET_GENERIC_GETTY_BAUDRATE_115200=y' "$D" || fail "the image's login: not ttyS0 at 115200"
grep -q 'bootargs = "console=ttyS4,115200 console=ttyS0,115200 ' "$B"/linux-overlay/arch/arm/boot/dts/marvell/*.dts || fail "the RAM image's console"
grep -q 'if not w.startswith("console=ttyS0")' "$B/make-image.py" || fail "the flash image's kernel writes to port 1"
sed '/^if \[ \$flash = yes \]; then$/,/^else$/d' "$O/init" | grep -v '^ *#' | grep -q port1 && fail "the setting does something at a start from RAM"
# Root has no login there: the SLC's rule, which this board has unchanged.
[ ! -e "$O/etc/securetty" ] && [ ! -e "$O/etc/pam.d" ] && [ "$(grep -v '^#' "$S/etc/securetty")" = no-terminal ] &&
    grep -q '^auth *required *pam_securetty.so' "$S/etc/pam.d/login" || fail "root may log in on the console"

# ---- con-port1 ----
C=$O/usr/sbin/con-port1
[ -x "$C" ] || fail "con-port1 is not executable"
printf '#!/bin/sh\necho "$*"\n' > "$T/bin/args"; chmod +x "$T/bin/args"
got=$(CON_NG_CONSOLED="$T/bin/args" CON_NG_STATE_DIR="$T/state" sh "$C" console -y)
[ "$got" = "-state $T/state port1 console -y" ] || fail "con-port1: $got"
CON_NG_CONSOLED="$T/bin/args" CON_NG_STATE_DIR="$T/nowhere" sh "$C" > /dev/null 2>&1 && fail "con-port1 with no state: went on"

if [ $failures -gt 0 ]; then echo "test_port1_acm: $failures failure(s)"; exit 1; fi
echo "test_port1_acm: all passed"
