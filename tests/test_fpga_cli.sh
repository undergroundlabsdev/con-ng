#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The slc-fpga program (br-external/package/con-ng-fpga/src) built for the host: its
# usage, its exit codes, and that a design file is judged before any pin is asked for.
# The host has no /dev/x15-jtag (the X15 kernel's JTAG driver), so every command that
# needs the pins must fail with that reason. Run from the repository root.
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
src=br-external/package/con-ng-fpga/src
failed=0
fail() { echo "FAIL: $1"; failed=1; }

make -s -C "$src" O="$tmp" CC=cc \
    CFLAGS="-g -fsanitize=address,undefined -fno-sanitize-recover=all" LDFLAGS= > "$tmp/build.log" 2>&1 ||
    { cat "$tmp/build.log"; echo "FAIL: build"; exit 1; }
fpga="env -u LD_PRELOAD $tmp/slc-fpga"

# run CMD...: sets $rc, $out (stdout) and $err (stderr)
run() {
    rc=0
    $fpga "$@" > "$tmp/out" 2> "$tmp/err" || rc=$?
    out=$(cat "$tmp/out"); err=$(cat "$tmp/err")
}

run;                 [ $rc = 2 ] || fail "no command: exit $rc, want 2"
echo "$err" | grep -q '^usage: slc-fpga' || fail "no command: no usage text"
run bogus;           [ $rc = 2 ] || fail "unknown command: exit $rc, want 2"
run load;            [ $rc = 2 ] || fail "load without a file: exit $rc, want 2"
run idcode extra;    [ $rc = 2 ] || fail "idcode with an argument: exit $rc, want 2"
run load a b;        [ $rc = 2 ] || fail "load with two files: exit $rc, want 2"

run load "$tmp/none"; [ $rc = 1 ] || fail "missing file: exit $rc, want 1"
echo "$err" | grep -q "^slc-fpga: cannot read $tmp/none" || fail "missing file: stderr was: $err"
[ -z "$out" ] || fail "missing file: printed '$out'"

echo 'BOOLEAN A42[2323096] = @000;' > "$tmp/other.jam"
run load "$tmp/other.jam"; [ $rc = 1 ] || fail "another file: exit $rc, want 1"
echo "$err" | grep -q '^slc-fpga: not the known design file' || fail "another file: stderr was: $err"

: > "$tmp/empty"
run load "$tmp/empty"; [ $rc = 1 ] || fail "empty file: exit $rc, want 1"

head -c 1100000 /dev/zero > "$tmp/big"
run load "$tmp/big"; [ $rc = 1 ] || fail "file over the size limit: exit $rc, want 1"
echo "$err" | grep -q 'too large' || fail "file over the size limit: stderr was: $err"

run load "$tmp";     [ $rc = 1 ] || fail "a directory: exit $rc, want 1"

for c in idcode clear; do
    run $c; [ $rc = 1 ] || fail "$c without the chip: exit $rc, want 1"
    echo "$err" | grep -q '^slc-fpga: no /dev/x15-jtag (this kernel has no X15 JTAG driver)' || fail "$c: stderr was: $err"
    [ "$(echo "$err" | wc -l)" = 1 ] || fail "$c: more than one line on stderr"
done

# The FPGA's state is the kernel's (sysfs files of its X15 JTAG driver). Here a directory
# of plain files stands in for it.
sys=$tmp/sys; mkdir "$sys"; echo 1 > "$sys/board_id"; echo 15 > "$sys/fpga_rev"; echo 0 > "$sys/fpga_online"
echo 1 > "$sys/fpga_boards"; echo 1 > "$sys/board_ids"
fpga="env -u LD_PRELOAD CON_NG_FPGA_SYSFS=$sys $tmp/slc-fpga"
run id; [ $rc = 0 ] || fail "id: exit $rc"
[ "$out" = "board_id=1
fpga_rev=15
boards=1
board_ids=1" ] || fail "id printed: $out"
# Two boards (SLC32), the second an 8-port one: listed as the kernel has them.
echo 2 > "$sys/fpga_boards"; echo "1 2" > "$sys/board_ids"
run id; echo "$out" | grep -qx 'boards=2' && echo "$out" | grep -qx 'board_ids=1,2' || fail "id with two boards printed: $out"
echo 1 > "$sys/fpga_boards"; echo 1 > "$sys/board_ids"
# A kernel without the board count (older): id still says what it can.
mv "$sys/fpga_boards" "$sys/fpga_boards.away"; mv "$sys/board_ids" "$sys/board_ids.away"
run id; [ $rc = 0 ] && [ "$out" = "board_id=1
fpga_rev=15" ] || fail "id without the board count: rc $rc, out $out"
mv "$sys/fpga_boards.away" "$sys/fpga_boards"; mv "$sys/board_ids.away" "$sys/board_ids"
run online; [ $rc = 0 ] && [ "$out" = online ] && [ "$(cat "$sys/fpga_online")" = 1 ] || fail "online: rc $rc, out '$out', file '$(cat "$sys/fpga_online")'"
run offline; [ $rc = 0 ] && [ "$out" = offline ] && [ "$(cat "$sys/fpga_online")" = 0 ] || fail "offline: rc $rc, out '$out', file '$(cat "$sys/fpga_online")'"
run online extra; [ $rc = 2 ] || fail "online with an argument: exit $rc, want 2"
echo junk > "$sys/board_id"
run id; [ $rc = 1 ] || fail "id with a board id that is not a number: exit $rc, want 1"
fpga="env -u LD_PRELOAD CON_NG_FPGA_SYSFS=$tmp/nowhere $tmp/slc-fpga"
for c in id online offline; do
    run $c; [ $rc = 1 ] || fail "$c without the kernel's files: exit $rc, want 1"
    echo "$err" | grep -q '^slc-fpga: no FPGA state in this kernel' || fail "$c without the kernel's files: stderr was: $err"
done
fpga="env -u LD_PRELOAD CON_NG_FPGA_SYSFS=$sys $tmp/slc-fpga"

debugfs=$(command -v debugfs || echo /sbin/debugfs)
if [ -f inside-con-ng.img ] && [ -x "$debugfs" ] &&
        "$debugfs" -R "dump /bin/multi1_rev1.jam $tmp/multi1_rev1.jam" "inside-con-ng.img?offset=16384" > /dev/null 2>&1 &&
        [ -s "$tmp/multi1_rev1.jam" ]; then
    # The real file is accepted, and only then are the pins asked for.
    run load "$tmp/multi1_rev1.jam"; [ $rc = 1 ] || fail "real file: exit $rc, want 1"
    echo "$err" | grep -q '^slc-fpga: no /dev/x15-jtag (this kernel has no X15 JTAG driver)' || fail "real file: stderr was: $err"
    head -c 200000 "$tmp/multi1_rev1.jam" > "$tmp/short.jam"
    run load "$tmp/short.jam"; [ $rc = 1 ] || fail "short file: exit $rc, want 1"
    echo "$err" | grep -q '^slc-fpga: not the known design file' || fail "short file: stderr was: $err"
else
    echo "SKIP real file (no inside-con-ng.img)"
fi

[ $failed = 0 ] || exit 1
echo PASS
