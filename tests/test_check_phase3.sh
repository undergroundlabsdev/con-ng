#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for the judging in tools/check-phase3.sh. Run from the repository root.
set -u
tool=$PWD/tools/check-phase3.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

good() {
    cat > "$T/facts" <<'EOT'
boot_status=fpga: loaded board_id=1 fpga_rev=13 load_ms=4123 ports=online
idcode=020830DD
clear=cleared
cleared_board_id=65535
load=fpga: loaded board_id=1 fpga_rev=13 load_ms=4098 ports=online
rtc=ok
sda1_mounts=0
sda1_ro=1
EOT
}

good
out=$(sh "$tool" --judge "$T/facts"); rc=$?
[ $rc -eq 0 ] || fail "good list: exit status $rc: $out"
[ "$(echo "$out" | grep -c '^ok F')" = 6 ] || fail "good list: not six ok lines: $out"

# change KEY VALUE CHECK: with that one fact changed (or removed, VALUE "-"), exactly that
# check must fail.
change() {
    good
    grep -v "^$1=" "$T/facts" > "$T/f2"
    [ "$2" = - ] || echo "$1=$2" >> "$T/f2"
    out=$(sh "$tool" --judge "$T/f2"); rc=$?
    [ $rc -ne 0 ] || fail "$1=$2: exit status 0"
    [ "$(echo "$out" | grep '^FAIL' | cut -d: -f1)" = "FAIL $3" ] || fail "$1=$2: want only $3 to fail: $out"
}
change idcode 020840DD F1
change idcode 00000000 F1
change idcode - F1
change cleared_board_id 1 F2
change cleared_board_id - F2
change clear "slc-fpga: JTAG lines are in use" F2
change load "fpga: loaded board_id=1 fpga_rev=11 load_ms=4098" F3
change load "fpga: loaded board_id=2 fpga_rev=13 load_ms=4098" F3
change load "fpga: FAILED the chip did not accept the design (CONF_DONE stayed low)" F3
change load - F3
change boot_status "fpga: FAILED no /dev/sda1" F4
change boot_status "fpga: loaded board_id=1 fpga_rev=3 load_ms=4123" F4
change boot_status - F4
change rtc missing F5
change sda1_mounts 1 F5
change sda1_ro 0 F5
change sda1_ro - F5
change load "fpga: loaded board_id=1 fpga_rev=13 load_ms=10001" F6
change load "fpga: loaded board_id=1 fpga_rev=13 load_ms=" F6

# 10000 ms is still in time.
good; sed -i 's/load_ms=4098/load_ms=10000/' "$T/facts"
sh "$tool" --judge "$T/facts" > /dev/null || fail "load_ms=10000 must pass"

# A unit that was asked without clearing: its ports stay online, so the JTAG port is closed
# (the kernel refuses it while the ports are up) and the IDCODE cannot be read either. F1,
# F2 and F3 are skipped and say so; F6 is judged from the load at boot.
good; grep -v '^clear\|^load=\|^idcode=' "$T/facts" > "$T/f2"; echo "clear=skipped" >> "$T/f2"; echo "idcode=" >> "$T/f2"
out=$(sh "$tool" --judge "$T/f2"); rc=$?
[ $rc -eq 0 ] || fail "no-clear list: exit status $rc: $out"
[ "$(echo "$out" | grep -c '^ok F')" = 3 ] && [ "$(echo "$out" | grep -c '^skipped F[123]')" = 3 ] || fail "no-clear list: $out"
sed -i 's/load_ms=4123/load_ms=17000/' "$T/f2"
out=$(sh "$tool" --judge "$T/f2"); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q '^FAIL F6' || fail "no-clear list with a slow boot load: $out"

# Usage errors.
sh "$tool" > /dev/null 2>&1; [ $? -eq 2 ] || fail "no argument: want exit 2"
sh "$tool" --judge > /dev/null 2>&1; [ $? -eq 2 ] || fail "--judge without a file: want exit 2"
sh "$tool" --no-clear > /dev/null 2>&1; [ $? -eq 2 ] || fail "--no-clear without a unit: want exit 2"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
