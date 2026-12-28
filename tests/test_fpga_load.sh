#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the FPGA load at boot
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/fpga-load). Run from the repository
# root. mount, umount and slc-fpga are stand-ins; the stand-ins for mount and umount
# take only what the script is meant to give them and refuse anything else.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/fpga-load
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

mkdir -p "$T/bin"
# mount -t ext4 -o ro,noload,noexec,nodev,nosuid DEV DIR, and nothing else (noload: the
# journal is not replayed; this runs before the settings are checked, and in rescue mode
# the device itself may be read-only). "Mounting" copies the
# stand-in partition's files into DIR and leaves a marker there.
cat > "$T/bin/mount" <<'EOS'
#!/bin/sh
echo "mount $*" >> "$CALLS"
[ $# -eq 6 ] && [ "$1" = -t ] && [ "$2" = ext4 ] && [ "$3" = -o ] &&
    [ "$4" = ro,noload,noexec,nodev,nosuid ] || { echo "mount: bad arguments: $*" >&2; exit 2; }
[ "$MOUNT_MODE" = fail ] && { echo "mount: mounting $5 on $6 failed" >&2; exit 1; }
[ -d "$6" ] || { echo "mount: no mount point $6" >&2; exit 1; }
[ ! -e "$6/.mounted" ] || { echo "mount: $5 already mounted on $6" >&2; exit 1; }
cp -R "$PART"/. "$6"/ && : > "$6/.mounted"
EOS
cat > "$T/bin/umount" <<'EOS'
#!/bin/sh
echo "umount $*" >> "$CALLS"
[ $# -eq 1 ] || { echo "umount: bad arguments: $*" >&2; exit 2; }
[ -e "$1/.mounted" ] || { echo "umount: $1 is not mounted" >&2; exit 1; }
find "$1" -mindepth 1 -delete
EOS
cat > "$T/bin/slc-fpga" <<'EOS'
#!/bin/sh
echo "slc-fpga $*" >> "$CALLS"
case "$*" in
offline) [ "$OFFLINE_MODE" = fail ] && { echo "slc-fpga: no FPGA state in this kernel" >&2; exit 1; }; echo offline; exit 0 ;;
online)
    [ ! -e "$MNT/.mounted" ] || { echo "slc-fpga: online was asked for while partition 1 is still mounted" >&2; exit 1; }
    [ "$ONLINE_MODE" = fail ] && { echo "slc-fpga: the board id is not 1" >&2; exit 1; }
    echo online; exit 0 ;;
esac
[ $# -eq 2 ] && [ "$1" = load ] || { echo "usage: slc-fpga idcode | load FILE | clear | id | online | offline" >&2; exit 2; }
[ -f "$2" ] || { echo "slc-fpga: cannot read $2" >&2; exit 1; }
case "$FPGA_MODE" in
ok) printf 'idcode=020830DD\nload_ms=41234\nboard_id=1\nfpga_rev=13\n' ;;
idcode) echo "slc-fpga: the chip's IDCODE is not that of the EP1C12 (020830DD)" >&2; exit 1 ;;
confdone) echo 'idcode=020830DD'; echo "slc-fpga: the chip did not accept the design (CONF_DONE stayed low)" >&2; exit 1 ;;
boardid) printf 'idcode=020830DD\nload_ms=41000\nboard_id=65535\nfpga_rev=65535\n'
    echo "slc-fpga: the design is loaded but the board id is not 1 (16-port RS232 board)" >&2; exit 1 ;;
silent) exit 1 ;;
slow) sleep 2; printf 'idcode=020830DD\nload_ms=41234\nboard_id=1\nfpga_rev=13\n' ;;
killed) kill -9 $$ ;;
esac
EOS
printf '#!/bin/sh\necho "${LAYOUT:-new}"\n' > "$T/bin/layout"
chmod +x "$T/bin/mount" "$T/bin/umount" "$T/bin/slc-fpga" "$T/bin/layout"

fresh() {
    find "$T" -mindepth 1 -maxdepth 1 ! -name bin -exec rm -rf {} +
    mkdir -p "$T/part/fpga" "$T/run"
    echo design > "$T/part/fpga/multi1_rev1.jam"
    : > "$T/dev-sda2"; : > "$T/calls"; : > "$T/mounts"
    : > "$T/ttyM0"; : > "$T/ttyM15"; chmod 600 "$T/ttyM0" "$T/ttyM15"
    mount_mode=ok fpga_mode=ok online_mode=ok offline_mode=ok keepdir=$T/keep/fpga
}
run() {
    rc=0
    out=$(PATH="$T/bin:$PATH" CALLS="$T/calls" PART="$T/part" MOUNT_MODE=$mount_mode FPGA_MODE=$fpga_mode \
        ONLINE_MODE=$online_mode OFFLINE_MODE=$offline_mode MNT="$T/run/stock" \
        CON_NG_FPGA_BIN="$T/bin/slc-fpga" CON_NG_FPGA_MNT="$T/run/stock" CON_NG_CARD_LAYOUT="$T/bin/layout" \
        CON_NG_FPGA_STATE="$T/dev-sda2" CON_NG_FPGA_LOCAL="$T/local/multi1_rev1.jam" \
        CON_NG_CARD_LAYOUT="$T/bin/layout" LAYOUT="${layout:-new}" \
        CON_NG_FPGA_EEPROM="$T/eeprom" CON_NG_FPGA_MOUNTS="$T/mounts" CON_NG_FPGA_TMP="$T" CON_NG_FPGA_KEEP="$keepdir" CON_NG_FPGA_WAIT=0 CON_NG_FPGA_TTYS="$T/ttyM*" CON_NG_FPGA_TTYGROUP="$mygroup" \
        sh "$script" 2>&1) || rc=$?
}
mygroup=$(id -gn)
# The console service opens the ports as its own account, through their group.
ttys_open() { for f in "$T/ttyM0" "$T/ttyM15"; do [ "$(stat -c '%a %G' "$f")" = "660 $mygroup" ] || return 1; done; }
# After every run: one line, exit 0, nothing left mounted, the mount point gone.
tidy() {
    [ "$rc" = 0 ] || fail "$1: exit $rc"
    [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] || fail "$1: not one line: $out"
    [ ! -e "$T/run/stock" ] || fail "$1: $T/run/stock is still there"
    m=$(grep -c '^mount ' "$T/calls"); u=$(grep -c '^umount ' "$T/calls")
    # (An unmount too many is the script making sure of a mount point it found in place.)
    [ "$u" -ge "$m" ] || [ "$mount_mode" = fail ] || fail "$1: $m mount(s), $u umount(s)"
    [ ! -e "$T/run/stock/.mounted" ] || fail "$1: still mounted"
    [ -z "$(ls "$T" | grep '^fpga-load\.')" ] || fail "$1: a temporary file was left behind"
}

# The state mounted already (S50sshd mounts it for the unit's SSH key): the file is read
# from there, nothing mounted again (a second, read-only mount of it is refused).
fresh; mkdir -p "$T/statefs/fpga"; echo design > "$T/statefs/fpga/multi1_rev1.jam"
echo "$T/dev-sda2 $T/statefs ext4 rw,sync 0 0" > "$T/mounts"; run; tidy "state mounted"
case "$out" in "fpga: loaded "*) ;; *) fail "state mounted: $out" ;; esac
grep -q '^mount ' "$T/calls" && fail "state mounted: mounted again: $(cat "$T/calls")"
grep -qx "slc-fpga load $T/statefs/fpga/multi1_rev1.jam" "$T/calls" || fail "state mounted: not loaded from it: $(cat "$T/calls")"
[ "$(cat "$T/statefs/fpga/multi1_rev1.jam" 2>/dev/null)" = design ] || fail "state mounted: the state was touched"
fresh; run; tidy success
[ "$out" = "fpga: loaded board_id=1 fpga_rev=13 load_ms=41234 ports=online" ] || fail "success: $out"
grep -qx "mount -t ext4 -o ro,noload,noexec,nodev,nosuid $T/dev-sda2 $T/run/stock" "$T/calls" || fail "success: mount call: $(cat "$T/calls")"
grep -qx "slc-fpga load $T/run/stock/fpga/multi1_rev1.jam" "$T/calls" || fail "success: loader call"
# The ports are taken offline before the chip is touched and brought online after the
# partition is unmounted again.
o=$(grep -n -x 'slc-fpga offline' "$T/calls" | cut -d: -f1); l=$(grep -n '^slc-fpga load ' "$T/calls" | cut -d: -f1)
[ -n "$o" ] && [ -n "$l" ] && [ "$o" -lt "$l" ] || fail "success: offline does not come before the load: $(cat "$T/calls")"
[ "$(sed -n '$p' "$T/calls")" = "slc-fpga online" ] || fail "success: the last call is not online"
[ "$(grep -c '^slc-fpga' "$T/calls")" = 3 ] || fail "success: not three loader calls"
ttys_open || fail "success: the ports are not group $mygroup, mode 660: $(stat -c '%n %a %G' "$T"/ttyM*)"

fresh; online_mode=fail; run; tidy "online fails"
[ "$out" = "fpga: FAILED loaded, but the ports did not come online: the board id is not 1" ] || fail "online fails: $out"
ttys_open && fail "online fails: the ports' permissions were changed"

# A kernel without the FPGA state (offline fails): the load is still tried.
fresh; offline_mode=fail; run; tidy "offline fails"
[ "$out" = "fpga: loaded board_id=1 fpga_rev=13 load_ms=41234 ports=online" ] || fail "offline fails: $out"

# After a failed load nothing is brought online.
fresh; fpga_mode=confdone; run
grep -qx 'slc-fpga online' "$T/calls" && fail "online was asked for after a failed load"

fresh; rm "$T/dev-sda2"; run; tidy "no device"
[ "$out" = "fpga: FAILED no $T/dev-sda2" ] || fail "no device: $out"
grep -q '^mount\|load\|online' "$T/calls" && fail "no device: something was called: $(cat "$T/calls")"

fresh; mount_mode=fail; run; tidy "mount fails"
[ "$out" = "fpga: FAILED cannot mount $T/dev-sda2" ] || fail "mount fails: $out"
grep -q '^slc-fpga\|^umount' "$T/calls" && fail "mount fails: went on: $(cat "$T/calls")"

fresh; rm "$T/part/fpga/multi1_rev1.jam"; run; tidy "no design file"
[ "$out" = "fpga: FAILED no design file in the system or on $T/dev-sda2" ] || fail "no design file: $out"
grep -q '^slc-fpga' "$T/calls" && fail "no design file: the loader was called"

fresh; fpga_mode=idcode; run; tidy "wrong idcode"
[ "$out" = "fpga: FAILED the chip's IDCODE is not that of the EP1C12 (020830DD)" ] || fail "wrong idcode: $out"

fresh; fpga_mode=confdone; run; tidy "conf_done"
[ "$out" = "fpga: FAILED the chip did not accept the design (CONF_DONE stayed low)" ] || fail "conf_done: $out"

fresh; fpga_mode=boardid; run; tidy "board id"
[ "$out" = "fpga: FAILED the design is loaded but the board id is not 1 (16-port RS232 board)" ] || fail "board id: $out"

fresh; fpga_mode=silent; run; tidy "loader says nothing"
[ "$out" = "fpga: FAILED slc-fpga exited 1" ] || fail "loader says nothing: $out"

fresh; fpga_mode=killed; run; tidy "loader killed"
case "$out" in "fpga: FAILED slc-fpga exited 137") ;; *) fail "loader killed: $out" ;; esac

# The mount point exists already (a start that was cut short): still works, still removed.
fresh; mkdir -p "$T/run/stock"; run; tidy "mount point exists"
[ "$out" = "fpga: loaded board_id=1 fpga_rev=13 load_ms=41234 ports=online" ] || fail "mount point exists: $out"

# A run that was killed earlier left partition 1 mounted there: it is unmounted first, and
# the load goes on.
fresh; mkdir -p "$T/run/stock"; cp -R "$T/part/." "$T/run/stock/"; : > "$T/run/stock/.mounted"; run; tidy "left mounted"
[ "$out" = "fpga: loaded board_id=1 fpga_rev=13 load_ms=41234 ports=online" ] || fail "left mounted: $out"

# The script itself is told to stop during a load: partition 1 is not left mounted, no
# file is left in the temporary directory, and it still says one line and exits 0.
# (Only TERM is tried. A script cannot take back a signal that was ignored when it was
# started, and INT and HUP often are: a shell starts its background jobs with INT ignored,
# and this suite runs under nohup on the build VM.)
for sig in TERM; do
    fresh; fpga_mode=slow; mkdir "$T/tmp"
    PATH="$T/bin:$PATH" CALLS="$T/calls" PART="$T/part" MOUNT_MODE=ok FPGA_MODE=slow TMPDIR="$T/tmp" \
        ONLINE_MODE=ok OFFLINE_MODE=ok MNT="$T/run/stock" \
        CON_NG_FPGA_BIN="$T/bin/slc-fpga" CON_NG_FPGA_MNT="$T/run/stock" CON_NG_CARD_LAYOUT="$T/bin/layout" \
        CON_NG_FPGA_STATE="$T/dev-sda2" CON_NG_FPGA_LOCAL="$T/local/multi1_rev1.jam" LAYOUT="${layout:-new}" \
        CON_NG_FPGA_EEPROM="$T/eeprom" CON_NG_FPGA_MOUNTS="$T/mounts" \
        CON_NG_FPGA_TTYS="$T/ttyM*" CON_NG_FPGA_TTYGROUP="$mygroup" \
        CON_NG_FPGA_TMP="$T/tmp" CON_NG_FPGA_KEEP="$keepdir" CON_NG_FPGA_WAIT=0 sh "$script" > "$T/out" 2>&1 &
    pid=$!
    i=0; while [ ! -e "$T/run/stock/.mounted" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    kill -$sig $pid; rc=0; wait $pid || rc=$?
    out=$(cat "$T/out"); tidy "script gets $sig"
    [ "$out" = "fpga: FAILED interrupted" ] || fail "script gets $sig: $out"
    [ -z "$(ls -A "$T/tmp")" ] || fail "script gets $sig: left $(ls -A "$T/tmp") behind"
    [ -z "$(ls -A "$keepdir" 2>/dev/null)" ] || fail "script gets $sig: a design file was kept though nothing was loaded: $(ls -A "$keepdir")"
done

# The script never asks for a writable mount, whatever happens.
grep -rn 'rw' "$script" | grep -v '^[0-9]*:#' | grep -q 'mount' && fail "the script mentions a read-write mount"

# The design file in the running system itself (/usr/share/con-ng/fpga, in the image): used
# first, with nothing mounted.
# The design revision (handoff 008): byte 9 of the first I/O board's EEPROM (I2C 0x54), as
# the stock loader reads it: ASCII '1' rev1, anything else rev0; no EEPROM to read: rev1.
eeprom() { python3 -c "import sys; b=bytearray(b'\xff'*128); b[9:12]=sys.argv[2].encode('latin-1'); open(sys.argv[1],'wb').write(b)" "$T/eeprom" "$1"; }
fresh; eeprom "101"; echo rev0 > "$T/part/fpga/multi1_rev0.jam"; run; tidy "EEPROM rev1"
grep -qx "slc-fpga load $T/run/stock/fpga/multi1_rev1.jam" "$T/calls" || fail "EEPROM rev1: $(grep load "$T/calls")"
[ "$out" = "fpga: loaded board_id=1 fpga_rev=13 load_ms=41234 ports=online" ] || fail "EEPROM rev1: $out"
for b in "001" "x01" "$(printf '\001')01"; do
    fresh; eeprom "$b"; echo rev0 > "$T/part/fpga/multi1_rev0.jam"; run; tidy "EEPROM rev0 ($b)"
    grep -qx "slc-fpga load $T/run/stock/fpga/multi1_rev0.jam" "$T/calls" || fail "EEPROM rev0 ($b): $(grep load "$T/calls")"
    case "$out" in "fpga: loaded "*" design=rev0 "*) ;; *) fail "EEPROM rev0 ($b): $out" ;; esac
done
fresh; eeprom "001"; run; tidy "rev0 wanted, none on the card"
grep -q '^slc-fpga load' "$T/calls" && fail "rev0 wanted, none: the rev1 design was loaded"
case "$out" in "fpga: FAILED "*rev0*) ;; *) fail "rev0 wanted, none: $out" ;; esac
fresh; mkdir -p "$T/local"; echo rev0 > "$T/local/multi1_rev0.jam"; eeprom "001"; run; tidy "rev0 in the system"
grep -qx "slc-fpga load $T/local/multi1_rev0.jam" "$T/calls" || fail "rev0 in the system: $(grep load "$T/calls")"
fresh; mkdir -p "$T/local"; echo design > "$T/local/multi1_rev1.jam"; run; tidy "in the system"
case "$out" in "fpga: loaded "*" ports=online") ;; *) fail "in the system: $out" ;; esac
grep -qx "slc-fpga load $T/local/multi1_rev1.jam" "$T/calls" || fail "in the system: not loaded from it: $(cat "$T/calls")"
grep -q '^mount' "$T/calls" && fail "in the system: something was mounted"

# The old layout (partition 2 the stock /www): the copy in RAM has no file and mounts
# nothing (never another bank's partition).
fresh; layout=old; run; tidy "old layout, nothing in the system"
[ "$out" = "fpga: FAILED no design file in the system (and none kept on this card's layout)" ] || fail "old layout: $out"
grep -q '^mount' "$T/calls" && fail "old layout: something was mounted: $(cat "$T/calls")"
layout=

# The design file is kept in RAM after a load that worked (review C1, 2026-12-09): the only
# copy on the card is on the settings, and con-reset, which makes unmountable settings
# again, puts it back from here. Whichever place the file came from; private to root;
# written under another name and renamed; rev0 with it where there is one.
kept() {
    [ "$(stat -c %a "$T/keep/fpga" 2>/dev/null)" = 700 ] || fail "$1: the kept copy's directory is not there, mode 700"
    [ "$(cat "$T/keep/fpga/multi1_rev1.jam" 2>/dev/null)" = design ] || fail "$1: the design file was not kept"
    [ "$(stat -c %a "$T/keep/fpga/multi1_rev1.jam" 2>/dev/null)" = 600 ] || fail "$1: the kept copy is not mode 600"
    [ "$(ls -A "$T/keep/fpga" | grep -cv '^multi1_rev[01]\.jam$')" = 0 ] || fail "$1: something else was left beside the kept copy: $(ls -A "$T/keep/fpga")"
}
fresh; echo rev0 > "$T/part/fpga/multi1_rev0.jam"; run; tidy "kept, from the settings (mounted here)"
[ "$out" = "fpga: loaded board_id=1 fpga_rev=13 load_ms=41234 ports=online" ] || fail "kept, from the settings: $out"
kept "kept, from the settings (mounted here)"
[ "$(cat "$T/keep/fpga/multi1_rev0.jam" 2>/dev/null)" = rev0 ] || fail "kept, from the settings: rev0 was not kept with it"
fresh; mkdir -p "$T/statefs/fpga"; echo design > "$T/statefs/fpga/multi1_rev1.jam"
echo "$T/dev-sda2 $T/statefs ext4 rw,sync 0 0" > "$T/mounts"; run; tidy "kept, settings mounted already"
kept "kept, settings mounted already"
[ ! -e "$T/keep/fpga/multi1_rev0.jam" ] || fail "kept, settings mounted already: a rev0 file from nowhere"
fresh; mkdir -p "$T/local"; echo design > "$T/local/multi1_rev1.jam"; run; tidy "kept, from the system"
kept "kept, from the system"
# An older kept copy is replaced whole.
fresh; mkdir -p "$T/keep/fpga"; echo old > "$T/keep/fpga/multi1_rev1.jam"; chmod 644 "$T/keep/fpga/multi1_rev1.jam"; chmod 755 "$T/keep/fpga"; run; tidy "kept, an older copy there"
kept "kept, an older copy there"
# A rev0 unit with only its own file: that one is kept.
fresh; eeprom "001"; rm "$T/part/fpga/multi1_rev1.jam"; echo rev0 > "$T/part/fpga/multi1_rev0.jam"; run; tidy "kept, rev0 only"
[ "$(cat "$T/keep/fpga/multi1_rev0.jam" 2>/dev/null)" = rev0 ] || fail "kept, rev0 only: not kept"
# Nothing is kept from a load that failed, or when there was no file.
fresh; fpga_mode=confdone; run; tidy "not kept after a failed load"
[ -z "$(ls -A "$T/keep/fpga" 2>/dev/null)" ] || fail "a design file was kept after a failed load"
# The copy cannot be kept: the load is still a load, the ports come online, and the line says so.
fresh; : > "$T/keep"; run; tidy "cannot keep"
case "$out" in "fpga: loaded board_id=1 fpga_rev=13 load_ms=41234 ports=online"*"not kept"*) ;; *) fail "cannot keep: $out" ;; esac
grep -qx 'slc-fpga online' "$T/calls" || fail "cannot keep: the ports were not brought online"
ttys_open || fail "cannot keep: the ports were not given to the group"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
