#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for the judging in tools/check-phase2.sh. Run from the repository root.
set -u
tool=$PWD/tools/check-phase2.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

good() {
    cat > "$T/facts" <<'EOT'
sshd=OpenSSH_10.6p2, without OpenSSL
root_mode=card
root_dev=/dev/sda5
root_ro=1
sda1_ro=1
sda3_ro=1
release=6.18.66-con-ng
bank=2
boot_count=0
temp_mc=28250
rtc=ok
mem_kb=122924
eth1_mac=00:80:a3:00:00:02
eth1addr=00:80:A3:00:00:02
i2c_dev=absent
mtd=absent
ram_in_iomem=1
EOT
}

good
out=$(sh "$tool" --judge "$T/facts"); rc=$?
[ $rc -eq 0 ] || fail "good list: exit status $rc: $out"
[ "$(echo "$out" | grep -c '^ok P')" = 11 ] || fail "good list: not eleven ok lines: $out"

# change KEY VALUE CHECK: with that one fact changed, exactly that check must fail.
change() {
    good
    sed -i "s|^$1=.*|$1=$2|" "$T/facts"
    out=$(sh "$tool" --judge "$T/facts"); rc=$?
    [ $rc -ne 0 ] || fail "$1=$2: accepted"
    [ "$(echo "$out" | grep '^FAIL' | cut -d: -f1 | tr '\n' ' ')" = "FAIL $3 " ] ||
        fail "$1=$2: failed '$(echo "$out" | grep '^FAIL' | cut -d: -f1 | tr '\n' ' ')', want only $3"
}
change sshd "dropbear v2026.94" P1
change sshd "OpenSSH_9.9p2, OpenSSL 3.5" P1
change root_mode "ram:not-ours" P2
change root_dev /dev/sda1 P2
change root_ro 0 P2
change sda1_ro 0 P3
change sda3_ro "" P3
change release 6.18.66-emu P4
change bank 1 P5
change boot_count 3 P5
change boot_count "" P5
change temp_mc 4999 P6
change temp_mc 70001 P6
change temp_mc "" P6
change temp_mc "28.25" P6
change rtc missing P7
change mem_kb 65536 P8
change mem_kb "" P8
change eth1_mac 00:80:a3:00:00:03 P9
change eth1_mac "" P9
change eth1addr "" P9
change i2c_dev present P10
change mtd present P10
change ram_in_iomem 0 P11
change ram_in_iomem "" P11

# A list with nothing in it fails every check; a missing file is a usage error.
: > "$T/facts"
out=$(sh "$tool" --judge "$T/facts"); rc=$?
[ $rc -ne 0 ] && [ "$(echo "$out" | grep -c '^FAIL P')" = 11 ] || fail "empty list: $out"
sh "$tool" --judge "$T/nothing" > /dev/null 2>&1; [ $? -eq 2 ] || fail "missing file: not exit status 2"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
