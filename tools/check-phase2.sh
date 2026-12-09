#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Judge the phase 2 exit criterion on a running SLC16, over SSH.
#
# Usage: check-phase2.sh UNIT            UNIT is the unit's address
#        check-phase2.sh --judge FILE    judge a saved list of key=value lines instead
#
# Prints "ok P<n>" or "FAIL P<n>: reason" for each of P1-P11 and exits non-zero if any
# failed. The unit is asked once, for a list of facts; the judging is done here.
set -eu

collect='
echo "sshd=$(/usr/sbin/sshd -V 2>&1 | head -1)"
echo "root_mode=$(cat /dev/con-ng-root-mode 2>/dev/null)"
set -- $(grep " / " /proc/mounts | tail -1)
echo "root_dev=${1:-}"
case ",${4:-}," in *,ro,*) echo root_ro=1 ;; *) echo root_ro=0 ;; esac
echo "sda1_ro=$(cat /sys/class/block/sda1/ro 2>/dev/null)"
echo "sda3_ro=$(cat /sys/class/block/sda3/ro 2>/dev/null)"
echo "release=$(uname -r)"
echo "bank=$(cat /sys/bus/i2c/devices/0-0057/bank 2>/dev/null)"
echo "boot_count=$(cat /sys/bus/i2c/devices/0-0057/boot_count 2>/dev/null)"
echo "temp_mc=$(cat /sys/class/hwmon/hwmon*/temp1_input 2>/dev/null | head -1)"
if cat /sys/class/rtc/rtc0/since_epoch >/dev/null 2>&1; then echo rtc=ok; else echo rtc=missing; fi
echo "mem_kb=$(sed -n "s/^MemTotal: *\([0-9]*\) kB/\1/p" /proc/meminfo)"
echo "eth1_mac=$(cat /sys/class/net/eth1/address 2>/dev/null)"
echo "eth1addr=$(tr " " "\n" < /proc/cmdline | sed -n "s/^eth1addr=//p" | head -1)"
if [ -e /dev/i2c-0 ]; then echo i2c_dev=present; else echo i2c_dev=absent; fi
if [ -e /proc/mtd ]; then echo mtd=present; else echo mtd=absent; fi
echo "ram_in_iomem=$(grep -c "System RAM" /proc/iomem)"
'

[ $# -ge 1 ] || { sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
facts=$(mktemp)
trap 'rm -f "$facts"' EXIT
if [ "$1" = --judge ]; then
    [ $# -eq 2 ] && [ -f "$2" ] || { echo "check-phase2: --judge needs a file" >&2; exit 2; }
    cat "$2" > "$facts"
else
    here=$(cd "$(dirname "$0")/.." && pwd)
    mkdir -p "$here/logs"
    # shellcheck disable=SC2029 # the list of commands is meant to run on the unit
    ssh -i "$HOME/.ssh/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$here/logs/known_hosts_unit" \
        "root@$1" "$collect" > "$facts" || { echo "check-phase2: could not ask the unit at $1" >&2; exit 2; }
fi

get() { sed -n "s/^$1=//p" "$facts" | head -1; }
failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }
is_number() { case "$1" in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }

v=$(get sshd)
case "$v" in OpenSSH_10.6p2*) ok P1 ;; *) fail P1 "the SSH server is '$v', not OpenSSH_10.6p2" ;; esac

if [ "$(get root_mode)" = card ] && [ "$(get root_dev)" = /dev/sda5 ] && [ "$(get root_ro)" = 1 ]; then ok P2
else fail P2 "root filesystem: mode '$(get root_mode)', device '$(get root_dev)', read-only '$(get root_ro)'; want card, /dev/sda5, 1"; fi

if [ "$(get sda1_ro)" = 1 ] && [ "$(get sda3_ro)" = 1 ]; then ok P3
else fail P3 "bank 1 is not read-only: sda1 '$(get sda1_ro)', sda3 '$(get sda3_ro)'"; fi

v=$(get release)
[ "$v" = 6.18.66-con-ng ] && ok P4 || fail P4 "kernel release is '$v', not 6.18.66-con-ng"

if [ "$(get bank)" = 2 ] && [ "$(get boot_count)" = 0 ]; then ok P5
else fail P5 "boot record: bank '$(get bank)', boot count '$(get boot_count)'; want 2 and 0"; fi

v=$(get temp_mc)
if is_number "$v" && [ "$v" -ge 5000 ] && [ "$v" -le 70000 ]; then ok P6
else fail P6 "temperature reads '$v' (thousandths of a degree); want 5000 to 70000"; fi

[ "$(get rtc)" = ok ] && ok P7 || fail P7 "the clock chip does not read (rtc0)"

v=$(get mem_kb)
if is_number "$v" && [ "$v" -ge 120000 ]; then ok P8; else fail P8 "memory is '$v' kB; want at least 120000"; fi

a=$(get eth1_mac | tr 'A-F' 'a-f'); b=$(get eth1addr | tr 'A-F' 'a-f')
if [ -n "$a" ] && [ "$a" = "$b" ]; then ok P9
else fail P9 "the second port's address is '$a'; the firmware passed eth1addr='$b'"; fi

if [ "$(get i2c_dev)" = absent ] && [ "$(get mtd)" = absent ]; then ok P10
else fail P10 "/dev/i2c-0 is '$(get i2c_dev)' and /proc/mtd is '$(get mtd)'; both must be absent"; fi

# kexec-tools takes the memory layout from /proc/iomem and loads nothing without it.
[ "$(get ram_in_iomem)" = 1 ] && ok P11 || fail P11 "/proc/iomem has '$(get ram_in_iomem)' System RAM entries; kexec needs exactly 1"

exit $failed
