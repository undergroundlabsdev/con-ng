#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Judge the phase 3 exit criterion on a running SLC16, over SSH: the FPGA takes the stock
# design from our loader, starting from a chip that was cleared first.
#
# Usage: check-phase3.sh [--no-clear] UNIT    UNIT is the unit's address
#        check-phase3.sh --judge FILE         judge a saved list of key=value lines instead
#
# Prints "ok F<n>", "skipped F<n>" or "FAIL F<n>: reason" for each of F1-F6 and exits
# non-zero if any failed. The unit is asked once, for a list of facts; the judging is done
# here. Without --no-clear the check CLEARS the FPGA and loads it again: the serial ports
# stop for that time. With --no-clear it only looks (F1, F2 and F3 are skipped).
set -eu

# What the start itself did is read first, before anything here changes the chip.
look='
echo "boot_status=$(cat /run/slc-fpga.status 2>/dev/null)"
'
# The JTAG port is closed while the serial ports are online, so they are taken offline for
# everything from here to the load, which brings them back.
change='
/usr/sbin/slc-fpga offline > /dev/null 2>&1
echo "idcode=$(/usr/sbin/slc-fpga idcode 2>&1 | sed -n "s/^idcode=//p" | head -n 1)"
echo "clear=$(/usr/sbin/slc-fpga clear 2>&1 | head -n 1)"
echo "cleared_board_id=$(/usr/sbin/slc-fpga id 2>/dev/null | sed -n "s/^board_id=//p" | head -n 1)"
echo "load=$(/usr/lib/con-ng/fpga-load 2>&1 | head -n 1)"
'
after='
if cat /sys/class/rtc/rtc0/since_epoch >/dev/null 2>&1; then echo rtc=ok; else echo rtc=missing; fi
echo "sda1_mounts=$(grep -c "^/dev/sda1 " /proc/mounts)"
echo "sda1_ro=$(cat /sys/class/block/sda1/ro 2>/dev/null)"
'

usage() { sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 1 ] || usage
facts=$(mktemp)
trap 'rm -f "$facts"' EXIT
if [ "$1" = --judge ]; then
    [ $# -eq 2 ] && [ -f "$2" ] || { echo "check-phase3: --judge needs a file" >&2; exit 2; }
    cat "$2" > "$facts"
else
    collect=$look$change$after
    if [ "$1" = --no-clear ]; then
        shift
        collect="$look
echo clear=skipped
$after"
    fi
    [ $# -eq 1 ] || usage
    here=$(cd "$(dirname "$0")/.." && pwd)
    mkdir -p "$here/logs"
    # shellcheck disable=SC2029 # the list of commands is meant to run on the unit
    ssh -i "$HOME/.ssh/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$here/logs/known_hosts_unit" \
        "root@$1" "$collect" > "$facts" || { echo "check-phase3: could not ask the unit at $1" >&2; exit 2; }
fi

get() { sed -n "s/^$1=//p" "$facts" | head -n 1; }
failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }
is_number() { case "$1" in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }
# field LINE NAME: the number after NAME= in a "fpga: loaded ..." line
field() { printf '%s\n' "$1" | sed -n "s/^fpga: loaded .*$2=\([0-9]*\).*/\1/p"; }
# loaded_ok LINE: board id 1 and a revision of 12 or more (below 12 is the stock driver's
# "old FPGA"). On the one unit seen, the revision reads 15 with and without a design, so it
# is the board id that tells a loaded chip from an empty one (docs/phase3-result.md).
loaded_ok() {
    b=$(field "$1" board_id); r=$(field "$1" fpga_rev)
    [ "$b" = 1 ] && is_number "$r" && [ "$r" -ge 12 ]
}

skipped=0
[ "$(get clear)" = skipped ] && skipped=1
load=$(get load)
if [ $skipped = 1 ]; then
    echo "skipped F1 (the JTAG port is closed while the serial ports are online)"
else
    v=$(get idcode)
    [ "$v" = 020830DD ] && ok F1 || fail F1 "the chip's IDCODE reads '$v', not 020830DD"
fi
if [ $skipped = 1 ]; then
    echo "skipped F2 (asked not to clear the chip)"
    echo "skipped F3 (asked not to clear the chip)"
else
    v=$(get cleared_board_id)
    if [ "$(get clear)" = cleared ] && is_number "$v" && [ "$v" != 1 ]; then ok F2
    else fail F2 "after a clear ('$(get clear)') the board id reads '$v'; want a number other than 1"; fi

    if loaded_ok "$load"; then ok F3
    else fail F3 "the load after the clear said '$load'; want board_id=1 and fpga_rev of 12 or more"; fi
fi

boot=$(get boot_status)
if loaded_ok "$boot"; then ok F4
else fail F4 "the load at this start said '$boot'; want board_id=1 and fpga_rev of 12 or more"; fi

if [ "$(get rtc)" = ok ] && [ "$(get sda1_mounts)" = 0 ] && [ "$(get sda1_ro)" = 1 ]; then ok F5
else fail F5 "afterwards: clock '$(get rtc)', mounts of sda1 '$(get sda1_mounts)', sda1 read-only '$(get sda1_ro)'; want ok, 0, 1"; fi

# The time of the load this check watched; without one, of the load at the start.
if [ $skipped = 1 ]; then timed=$boot; else timed=$load; fi
v=$(field "$timed" load_ms)
if is_number "$v" && [ "$v" -le 10000 ]; then ok F6
else
    # A load that failed is F3's or F4's to report, not a second failure here.
    case "$timed" in
    "fpga: loaded "*) fail F6 "the load took '$v' ms; want at most 10000" ;;
    *) echo "skipped F6 (no load to time)" ;;
    esac
fi

exit $failed
