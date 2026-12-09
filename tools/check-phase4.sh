#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Judge the phase 4 exit criterion on a running SLC16, over SSH: the 16 serial ports work.
#
# Usage: check-phase4.sh [--plugs "0 1 15"] [--long] UNIT   UNIT is the unit's address
#        check-phase4.sh --judge FILE                       judge a saved list of facts
#
# --plugs names the ports (ttyM numbers) that have a loopback plug in them; the first port
# not named must have nothing in it. --long runs the all-ports test for an hour instead of
# a minute. Prints "ok S<n>", "noted S<n>: ..." or "FAIL S<n>: reason" for S1-S9 and exits
# non-zero if any failed. All the work on the unit is done by slc-porttest.
set -eu

usage() { sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
plugs="0 1 15"; secs=60
facts=$(mktemp)
trap 'rm -f "$facts"' EXIT
[ $# -ge 1 ] || usage
if [ "$1" = --judge ]; then
    [ $# -eq 2 ] && [ -f "$2" ] || { echo "check-phase4: --judge needs a file" >&2; exit 2; }
    cat "$2" > "$facts"
else
    while [ $# -gt 1 ]; do
        case "$1" in
        --plugs) [ $# -ge 3 ] || usage; plugs=$2; shift 2 ;;
        --long) secs=3600; shift ;;
        *) usage ;;
        esac
    done
    [ $# -eq 1 ] || usage
    case "$plugs" in *[!0-9\ ]* | "") usage ;; esac
    # What runs on the unit. $plugs and $secs are put in here; everything else is the unit's.
    collect='
plugs="'$plugs'"; secs='$secs'
pt=/usr/sbin/slc-porttest
all=$(i=0; while [ $i -lt 16 ]; do printf "/dev/ttyM%d " $i; i=$((i + 1)); done)
irqs() { awk "/x15-serial/ {s = 0; for (i = 2; i <= NF; i++) if (\$i ~ /^[0-9]+$/) s += \$i; print s; f = 1} END {if (!f) print 0}" /proc/interrupts; }
bad() { grep -v "^PASS$\|^FAIL$" | grep -v " received=\([0-9]*\) wrong=0 missing=0 extra=0 lines=\(ok\|skipped\) " | cut -d: -f1 | tr "\n" "," | sed "s/,$//"; }
echo "ttys=$(ls /dev/ttyM* 2>/dev/null | wc -l)"
echo "online=$(cat /sys/devices/platform/x15-jtag/fpga_online 2>/dev/null)"
echo "irq_before=$(irqs)"
all_at() { o=$($pt -l internal -b $1 -t $2 $all 2>&1); echo "$(echo "$o" | tail -n 1) ports=$(echo "$o" | grep -c " sent=") bad=$(echo "$o" | bad)"; }
echo "s2=$(all_at 9600 $secs)"
echo "s3=$(all_at 115200 60)"
echo "s4=$(all_at 230400 60)"
runs=0; badlist=
for p in $plugs; do for cfg in "300 8N1 60" "9600 8N1 3000" "115200 8N1 30000" "9600 7E1 3000" "9600 8N2 3000"; do set -- $cfg
    runs=$((runs + 1))
    $pt -l external -b $1 -f $2 -n $3 /dev/ttyM$p 2>&1 | grep -q " sent=[1-9][0-9]* received=[1-9][0-9]* wrong=0 missing=0 extra=0 lines=ok " || badlist="$badlist,ttyM$p@$1/$2"
done; done
if [ -z "$badlist" ]; then echo "s5=PASS runs=$runs bad="; else echo "s5=FAIL runs=$runs bad=${badlist#,}"; fi
runs=0; badlist=
for p in $plugs; do runs=$((runs + 1))
    $pt -l external -b 115200 -F rtscts -n 50000 /dev/ttyM$p 2>&1 | grep -q " sent=[1-9][0-9]* received=[1-9][0-9]* wrong=0 missing=0 extra=0 lines=ok " || badlist="$badlist,ttyM$p"
done
if [ -z "$badlist" ]; then echo "s6=PASS runs=$runs bad="; else echo "s6=FAIL runs=$runs bad=${badlist#,}"; fi
free=; i=0; while [ $i -lt 16 ]; do case " $plugs " in *" $i "*) ;; *) free=$i; break ;; esac; i=$((i + 1)); done
echo "s7=$($pt -l external -n 200 /dev/ttyM$free 2>&1 | head -n 1)"
echo "irq_after=$(irqs)"
if dmesg | grep -q "x15-serial.*from a timer"; then echo mode=timer; else echo mode=interrupt; fi
# Complaints from the driver, and from the kernel about it or about anything it did wrong.
echo "errors=$(dmesg | grep -c "x15-serial.*\(kept asking\|rror\|no port asking\)\|nobody cared\|Disabling IRQ\|BUG:\|WARNING:\|Oops")"
echo "online_after=$(cat /sys/devices/platform/x15-jtag/fpga_online 2>/dev/null)"
# Only asked when the ports are online: with them offline it would really clear the chip.
if [ "$(cat /sys/devices/platform/x15-jtag/fpga_online 2>/dev/null)" = 1 ]; then
    echo "clear=$(/usr/sbin/slc-fpga clear 2>&1 | head -n 1)"
else
    echo "clear=not asked: the ports are offline"
fi
'
    here=$(cd "$(dirname "$0")/.." && pwd)
    mkdir -p "$here/logs"
    # shellcheck disable=SC2029 # the list of commands is meant to run on the unit
    ssh -i "$HOME/.ssh/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 \
        -o ServerAliveInterval=30 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$here/logs/known_hosts_unit" \
        "root@$1" "$collect" > "$facts" || { echo "check-phase4: could not ask the unit at $1" >&2; exit 2; }
    cp "$facts" "$here/logs/check-phase4-last.txt"
fi

get() { sed -n "s/^$1=//p" "$facts" | head -n 1; }
failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }
is_number() { case "$1" in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }
# all_ports KEY: "PASS ports=16 bad="
all_ports() { [ "$(get "$1")" = "PASS ports=16 bad=" ]; }
# runs_ok KEY: "PASS runs=N bad=" with N above 0
runs_ok() { v=$(get "$1"); n=$(printf '%s\n' "$v" | sed -n 's/^PASS runs=\([0-9]*\) bad=$/\1/p'); is_number "$n" && [ "$n" -gt 0 ]; }

if [ "$(get ttys)" = 16 ] && [ "$(get online)" = 1 ]; then ok S1
else fail S1 "there are '$(get ttys)' ttyM devices and fpga_online is '$(get online)'; want 16 and 1"; fi

all_ports s2 && ok S2 || fail S2 "all 16 ports at once, internal loopback, 9600: $(get s2)"
all_ports s3 && ok S3 || fail S3 "all 16 ports at once, internal loopback, 115200: $(get s3)"
# 230400 is written down, not required (the parent design: a shortfall at speed does not block).
all_ports s4 && ok S4 || echo "noted S4: all 16 ports at once, internal loopback, 230400: $(get s4)"

runs_ok s5 && ok S5 || fail S5 "through the plugs, one port at a time (speeds and formats, modem lines): $(get s5)"
runs_ok s6 && ok S6 || fail S6 "through the plugs at 115200 with RTS/CTS: $(get s6)"

# A port with nothing in it must fail, and say that nothing came back.
case "$(get s7)" in
*" received=0 "*"no data"*) ok S7 ;;
*) fail S7 "a port with no plug gave: '$(get s7)'; want received=0 and 'no data'" ;;
esac

b=$(get irq_before); a=$(get irq_after)
if [ "$(get errors)" != 0 ] || [ "$(get online_after)" != 1 ]; then
    fail S8 "afterwards: '$(get errors)' error lines from the driver, fpga_online '$(get online_after)'; want 0 and 1"
elif [ "$(get mode)" = timer ]; then echo "ok S8 (timer mode)"
elif is_number "$a" && is_number "$b" && [ "$a" -gt "$b" ]; then ok S8
else fail S8 "the interrupt count did not rise ($b before, $a after)"; fi

case "$(get clear)" in
*"the serial ports are online"*) ok S9 ;;
*) fail S9 "slc-fpga clear with the ports online said: '$(get clear)'; it must be refused" ;;
esac

exit $failed
