#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of usr/lib/con-ng/usb-serial (USB serial adapters: their modules loaded, their ttys
# given to the console service), the same file on both boards, and of its place in both
# console-syncs. With a made-up /sys and /dev. The real kernels and drivers:
# tests/usb_serial/run.sh. Run from the repository root.
set -u
OG=$PWD/br-external/board/opengear-im42xx/rootfs-overlay/usr/lib/con-ng
SLC=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

cmp -s "$OG/usb-serial" "$SLC/usb-serial" || fail "the two boards' usb-serial differ"
for f in "$OG/console-sync" "$SLC/console-sync"; do
    sed -n '/^round() {/,/^}/p' "$f" | tail -n 2 | head -n 1 | grep -qx '    usb_serial' || fail "$f: usb_serial is not the last in its round"
done

mkdir -p "$T/bin" "$T/sys" "$T/dev"
printf '#!/bin/sh\necho "$*" >> "%s/calls"\nwhile [ -e "%s/hangs" ]; do sleep 0.05; done\n[ ! -e "%s/fails" ]\n' "$T" "$T" "$T" > "$T/bin/modprobe"
printf '#!/bin/sh\necho "chown $*" >> "%s/calls"\n' "$T" > "$T/bin/chown"
printf '#!/bin/sh\necho "chmod $*" >> "%s/calls"\n' "$T" > "$T/bin/chmod"
chmod +x "$T/bin"/*
# plug NAME DEVNUM MODALIAS: an interface; driver NAME: it is taken
plug() { mkdir -p "$T/sys/${1%%:*}" "$T/sys/$1"; echo "$2" > "$T/sys/${1%%:*}/devnum"; echo "$3" > "$T/sys/$1/modalias"; }
taken() { mkdir -p "$T/sys/$1/driver"; }
unplug() { find "$T/sys" -mindepth 1 -path "$T/sys/$1*" -delete; }
# rounds SHELL SCRIPT: (u: usb_serial, and a moment for the modprobe beside it) with the ttys that are new (no root and no devices here) in $T/new
rounds() {
    : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_USBDEVS="$T/sys" CON_NG_USBTTY="$T/dev" CON_NG_X15="$T/x15" T="$T" \
        $1 -c '. "$0"; usb_new_tty() { grep -qx "${1##*/}" "$T/new" 2> /dev/null && ! grep -q "chown consoled $1\$" "$T/calls"; }
            u() { usb_serial; sleep 0.2; }; '"$2" "$OG/usb-serial" 2> "$T/err"
    [ ! -s "$T/err" ] || fail "$1: says $(cat "$T/err")"
}
calls() { tr '\n' ',' < "$T/calls"; }
FT="usb:v0403p6001d0600dc00dsc00dp00icFFiscFFipFFin00"
shells=sh
command -v busybox > /dev/null 2>&1 && busybox sh -c true 2> /dev/null && shells="sh busybox_sh"
for s in $shells; do
    s=$(echo "$s" | tr _ ' ')
    find "$T/sys" "$T/dev" -mindepth 1 -delete; rm -rf "$T/x15" "$T/new" "$T/fails"
    rounds "$s" 'u; u'
    [ -z "$(calls)" ] || fail "$s: nothing plugged in: $(calls)"
    plug usb1 1 x; plug 1-0:1.0 1 usb:hub; taken 1-0:1.0
    plug 1-1:1.0 5 "$FT"
    rounds "$s" 'u; u; u'
    [ "$(calls)" = "-q $FT," ] || fail "$s: a new adapter: $(calls)"
    : > "$T/fails"; rounds "$s" 'u; u'; rm -f "$T/fails"
    [ "$(calls)" = "-q $FT," ] || fail "$s: no module for it: tried again: $(calls)"
    rounds "$s" 'u; echo 6 > "$T/sys/1-1/devnum"; u; u'
    [ "$(calls)" = "-q $FT,-q $FT," ] || fail "$s: plugged in anew: $(calls)"
    rounds "$s" 'u; mv "$T/sys/1-1/devnum" "$T/away"; u; mv "$T/away" "$T/sys/1-1/devnum"'
    [ "$(calls)" = "-q $FT," ] || fail "$s: pulled during the look: $(calls)"
    taken 1-1:1.0; rounds "$s" 'u'
    [ -z "$(calls)" ] || fail "$s: one with a driver: $(calls)"
    # a modprobe that hangs: the round goes on, no second one, and the next when it has ended
    unplug 1-1; plug 1-1:1.0 7 "$FT"; plug 1-2:1.0 8 other; : > "$T/dev/ttyUSB0"; echo ttyUSB0 > "$T/new"; : > "$T/hangs"
    rounds "$s" '(t0=$(date +%s%N); usb_serial; usb_serial; usb_serial; echo $((($(date +%s%N) - t0) / 1000000)) > "$T/ms"; sleep 0.2
        cp "$T/calls" "$T/during"; rm -f "$T/hangs"; sleep 0.3; u; u; u)'
    [ "$(cat "$T/ms")" -lt 1000 ] || fail "$s: a modprobe that hangs held up the rounds for $(cat "$T/ms") ms"
    [ "$(grep -c '^-q' "$T/during")" = 1 ] && grep -q '^chown' "$T/during" || fail "$s: while a modprobe hangs: $(cat "$T/during")"
    [ "$(grep '^-q' "$T/calls" | tr '\n' ',')" = "-q $FT,-q other," ] || fail "$s: after one that hung: $(calls)"
    # one that comes and goes, with a new number at each round, does not keep the others waiting
    unplug 1-1; unplug 1-2; plug 1-1:1.0 10 first; plug 1-2:1.0 8 other; plug 1-3:1.0 9 third
    rounds "$s" 'for k in 11 12 13 14 15 16; do u; echo $k > "$T/sys/1-1/devnum"; done'
    [ "$(grep '^-q' "$T/calls" | tr '\n' ',')" = "-q first,-q other,-q third,-q first,-q first,-q first," ] || fail "$s: one that comes and goes, and two others: $(calls)"
    unplug 1-3
    rm -f "$T/new" "$T/dev/ttyUSB0"; unplug 1-1; unplug 1-2; plug 1-1:1.0 6 "$FT"; taken 1-1:1.0
    : > "$T/dev/ttyUSB0"; : > "$T/dev/ttyACM10"; : > "$T/dev/ttyS1"; printf 'ttyUSB0\nttyACM10\nttyS1\n' > "$T/new"
    rounds "$s" 'u; u'
    [ "$(calls)" = "chmod 0600 $T/dev/ttyUSB0,chown consoled $T/dev/ttyUSB0,chmod 0600 $T/dev/ttyACM10,chown consoled $T/dev/ttyACM10," ] ||
        fail "$s: new ttys: $(calls)"
    rm -f "$T/new"
    # the SLCs: only the models with USB, and their host once
    unplug 1-1; plug 1-1:1.0 5 "$FT"; mkdir -p "$T/x15"
    for m in 16 48 98 "" x; do
        echo "$m" > "$T/x15/model"; rounds "$s" 'u; u'
        [ -z "$(calls)" ] || fail "$s: a PC-card SLC (model '$m'): $(calls)"
    done
    for m in 49 97; do
        echo "$m" > "$T/x15/model"; rounds "$s" 'u; u'
        [ "$(calls)" = "-q $FT," ] || fail "$s: a USB SLC (model $m): $(calls)"
        unplug usb1; rounds "$s" 'u; u'; plug usb1 1 x
        [ "$(calls)" = "ohci-platform,-q $FT," ] || fail "$s: a USB SLC whose host is not loaded: $(calls)"
    done
done
# as it is, a file or a link is no tty
ln -sf /dev/null "$T/dev/ttyUSB1"
sh -c '. "$0"; for f in "$1"/dev/ttyUSB0 "$1"/dev/ttyUSB1; do ! usb_new_tty "$f" || exit 1; done' "$OG/usb-serial" "$T" || fail "a file or a link is taken for a tty"
# a device that is root's is new, one that is not has been given away (here the other way round,
# as not root: a terminal of our own, and /dev/null)
python3 - "$OG/usb-serial" <<'E' || fail "usb_new_tty: whose the device is"
import os, pty, subprocess, sys
own = os.ttyname(pty.openpty()[1])
new = lambda d: subprocess.run(["sh", "-c", '. "$0"; usb_new_tty "$1"', sys.argv[1], d]).returncode == 0
if os.getuid() == 0:
    os.chown(own, 65534, -1)
    sys.exit(new(own) or not new("/dev/null"))
sys.exit(not new(own) or new("/dev/null"))
E
[ $failures = 0 ] && echo "test_usb_serial: all passed" || { echo "FAIL ($failures)"; exit 1; }
