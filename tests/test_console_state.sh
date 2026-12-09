#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the state filesystem's start
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-state). Run from the
# repository root. losetup, mke2fs and mount are stand-ins that take only the arguments the
# script is meant to give them; the "loop device" is a file holding the region's first bytes.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-state
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

mkdir -p "$T/bin"
cat > "$T/bin/losetup" <<'EOS'
#!/bin/sh
echo "losetup $*" >> "$CALLS"
case "$*" in
"-o 41943040 $LOOP $PART") [ "$LOSETUP_MODE" = fail ] && { echo "losetup: $LOOP: busy" >&2; exit 1; }; exit 0 ;;
"-d $LOOP") exit 0 ;;
esac
echo "losetup: bad arguments: $*" >&2; exit 2
EOS
# mke2fs writes what the script reads back: the ext2 magic and the label.
cat > "$T/bin/mke2fs" <<'EOS'
#!/bin/sh
echo "mke2fs $*" >> "$CALLS"
[ "$*" = "-b 1024 -L con-ng-state -m 0 $LOOP 30700" ] || { echo "mke2fs: bad arguments: $*" >&2; exit 2; }
[ "$MKE2FS_MODE" = fail ] && exit 1
python3 -c "import sys
f=open(sys.argv[1],'r+b'); f.seek(1080); f.write(b'\x53\xef'); f.seek(1144); f.write(b'con-ng-state'.ljust(16, b'\0'))" "$LOOP"
EOS
cat > "$T/bin/mount" <<'EOS'
#!/bin/sh
echo "mount $*" >> "$CALLS"
case "$*" in
"-t ext2 -o sync,dirsync,noatime,nodev,nosuid,noexec $LOOP $MNT") dev=$LOOP ;;
"-t ext2 -o sync,dirsync,noatime,nodev,nosuid,noexec $P2 $MNT") dev=$P2 ;;
*) echo "mount: bad arguments: $*" >&2; exit 2 ;;
esac
[ "$MOUNT_MODE" = fail ] && { echo "mount: mounting $dev on $MNT failed: Invalid argument" >&2; exit 1; }
echo "$dev $MNT ext2 rw 0 0" >> "$MOUNTS"
EOS
# dd: the real one, except that reading the loop device fails when told to (a bad sector).
realdd=$(command -v dd)
cat > "$T/bin/dd" <<EOS
#!/bin/sh
case " \$* " in *" if=\$LOOP "* | *" if=\$P2 "*) [ "\$DD_MODE" = fail ] && { echo "dd: Input/output error" >&2; exit 1; } ;; esac
exec $realdd "\$@"
EOS
# e2fsck: records itself; its exit status is told (0 clean, 1 repaired, 4 not repaired).
cat > "$T/bin/e2fsck" <<'EOS'
#!/bin/sh
echo "e2fsck $*" >> "$CALLS"
exit "${E2FSCK_RC:-0}"
EOS
# e2label DEVICE LABEL: writes the label where the script reads it.
cat > "$T/bin/e2label" <<'EOS'
#!/bin/sh
echo "e2label $*" >> "$CALLS"
python3 -c "import sys
f=open(sys.argv[1],'r+b'); f.seek(1144); f.write(sys.argv[2].encode().ljust(16, b'\0'))" "$1" "$2"
EOS
chmod +x "$T/bin/e2label"
printf '#!/bin/sh\necho "${LAYOUT:-old}"\n' > "$T/bin/layout"
chmod +x "$T/bin/losetup" "$T/bin/mke2fs" "$T/bin/mount" "$T/bin/dd" "$T/bin/e2fsck" "$T/bin/layout"

# region MAGIC LABEL: the loop device's first 2 KiB, with or without an ext2 superblock.
region() { region_in "$T/loop0" "$1" "$2"; }
region_in() {
    python3 -c "import sys
b=bytearray(2048)
if sys.argv[2]: b[1080:1082]=bytes.fromhex(sys.argv[2])
if sys.argv[3]: b[1144:1144+len(sys.argv[3])]=sys.argv[3].encode()
open(sys.argv[1],'wb').write(b)" "$1" "$2" "$3"
}
fresh() {
    : > "$T/calls"; : > "$T/mounts"; : > "$T/part"; rm -f "$T/p2"; mkdir -p "$T/mnt"
    losetup_mode=ok mke2fs_mode=ok mount_mode=ok dd_mode=ok e2fsck_rc=0
}
run() {
    rc=0
    out=$(PATH="$T/bin:$PATH" CALLS="$T/calls" MOUNTS="$T/mounts" LOOP="$T/loop0" PART="$T/part" MNT="$T/mnt" P2="$T/p2" CON_NG_STATE_P2="$T/p2" CON_NG_CARD_LAYOUT="$T/bin/layout" LAYOUT="${LAYOUT:-}" \
        LOSETUP_MODE=$losetup_mode MKE2FS_MODE=$mke2fs_mode MOUNT_MODE=$mount_mode DD_MODE=$dd_mode E2FSCK_RC=$e2fsck_rc \
        CON_NG_STATE_PART="$T/part" CON_NG_STATE_LOOP="$T/loop0" CON_NG_STATE_MNT="$T/mnt" \
        CON_NG_STATE_MOUNTS="$T/mounts" sh "$script" 2>&1) || rc=$?
}
made() { grep -q '^mke2fs' "$T/calls"; }

# Nothing there yet (the first start): made, then mounted.
fresh; region "" ""; run
[ "$rc" = 0 ] && [ "$out" = "state: made and mounted" ] || fail "empty region: rc $rc: $out"
made || fail "empty region: not made"
grep -qx "mount -t ext2 -o sync,dirsync,noatime,nodev,nosuid,noexec $T/loop0 $T/mnt" "$T/calls" || fail "empty region: not mounted"

# Ours: mounted as it is.
fresh; region 53ef con-ng-state; run
[ "$rc" = 0 ] && [ "$out" = "state: mounted" ] || fail "ours: rc $rc: $out"
made && fail "ours: made over the state"

# Ours: checked before it is mounted (a power cut can leave ext2 needing repair).
fresh; region 53ef con-ng-state; run
[ "$(head -n 2 "$T/calls" | tail -n 1)" = "e2fsck -p $T/loop0" ] || fail "ours: not checked before mounting: $(cat "$T/calls")"
fresh; region 53ef con-ng-state; e2fsck_rc=1; run
[ "$rc" = 0 ] && [ "$out" = "state: repaired and mounted" ] || fail "repaired: rc $rc: $out"
fresh; region 53ef con-ng-state; e2fsck_rc=4; run
[ "$rc" = 1 ] || fail "not repairable: rc $rc: $out"
case "$out" in "state: FAILED"*"e2fsck"*"left as it is"*) ;; *) fail "not repairable: $out" ;; esac
grep -q '^mount\|^mke2fs' "$T/calls" && fail "not repairable: mounted or made over"
# Made new: nothing to check.
fresh; region "" ""; run
grep -q '^e2fsck' "$T/calls" && fail "a new state filesystem was checked"

# Ours, but it does not mount: left for a person, never made over.
fresh; region 53ef con-ng-state; mount_mode=fail; run
[ "$rc" = 1 ] || fail "ours, not mounting: rc $rc"
case "$out" in "state: FAILED"*"left as it is"*) ;; *) fail "ours, not mounting: $out" ;; esac
made && fail "ours, not mounting: made over the state"
grep -qx "losetup -d $T/loop0" "$T/calls" || fail "ours, not mounting: the loop device was not released"

# Another ext2 filesystem at that place (an older root image's backup superblock falls at
# exactly 40 MiB + 1 KiB): not ours, made.
fresh; region 53ef rootfs; run
[ "$rc" = 0 ] && [ "$out" = "state: made and mounted" ] || fail "another filesystem: rc $rc: $out"
made || fail "another filesystem: not made"
# ...and our label without the magic is not ours either.
fresh; region "" con-ng-state; run
made || fail "label without magic: not made"

# The region cannot be read (a bad sector on an old card): never made over, whatever it
# holds; the loop device is released.
fresh; region 53ef con-ng-state; dd_mode=fail; run
[ "$rc" = 1 ] || fail "unreadable: rc $rc: $out"
case "$out" in "state: FAILED"*"left as it is"*) ;; *) fail "unreadable: $out" ;; esac
made && fail "unreadable: made over the state"
grep -q '^mount' "$T/calls" && fail "unreadable: mounted"
grep -qx "losetup -d $T/loop0" "$T/calls" || fail "unreadable: the loop device was not released"
# A short read is a failed read.
fresh; region 53ef con-ng-state; head -c 1000 "$T/loop0" > "$T/short"; mv "$T/short" "$T/loop0"; run
[ "$rc" = 1 ] || fail "short read: rc $rc: $out"
made && fail "short read: made over the state"

# The loop device cannot be set up: nothing else is tried.
fresh; region "" ""; losetup_mode=fail; run
[ "$rc" = 1 ] || fail "losetup fails: rc $rc"
case "$out" in "state: FAILED"*) ;; *) fail "losetup fails: $out" ;; esac
grep -q '^mke2fs\|^mount' "$T/calls" && fail "losetup fails: went on: $(cat "$T/calls")"

# Making it fails: not mounted, loop released.
fresh; region "" ""; mke2fs_mode=fail; run
[ "$rc" = 1 ] || fail "mke2fs fails: rc $rc"
grep -q '^mount' "$T/calls" && fail "mke2fs fails: mounted all the same"
grep -qx "losetup -d $T/loop0" "$T/calls" || fail "mke2fs fails: the loop device was not released"

# Already mounted (the script run again): nothing touched.
fresh; region 53ef con-ng-state; echo "$T/loop0 $T/mnt ext2 rw 0 0" > "$T/mounts"; run
[ "$rc" = 0 ] && [ "$out" = "state: already mounted" ] || fail "already mounted: rc $rc: $out"
[ -s "$T/calls" ] && fail "already mounted: called $(cat "$T/calls")"

# The offset and size are the layout of partition 5: the state region from 40 MiB to the
# last 4 KiB, which is the RAM mark's.
[ $((41943040 + 30700 * 1024)) = $((73383936 - 4096)) ] || fail "the region does not end where the RAM mark begins"

# The layout is the partition table's (card-layout), never a partition's own contents. The
# new layout (2026-12-04): partition 2 only, mounted directly, checked first; if it is not
# the state (damaged, unreadable), nothing else is used and nothing is made (partition 5
# is bank 2's system there): a factory reset makes it again. The old layout: the region in
# partition 5 as before; partition 2 (the stock /www) is not even read.
fresh; LAYOUT=new; region_in "$T/p2" 53ef con-ng-state; run
[ "$rc" = 0 ] && [ "$out" = "state: mounted" ] || fail "new layout: rc $rc: $out"
grep -qx "mount -t ext2 -o sync,dirsync,noatime,nodev,nosuid,noexec $T/p2 $T/mnt" "$T/calls" || fail "new layout: not mounted: $(cat "$T/calls")"
grep -q "^e2fsck -p $T/p2" "$T/calls" || fail "new layout: not checked first"
grep -q '^losetup\|^mke2fs' "$T/calls" && fail "new layout: the old region was used too"
# A card installed before the rename (label slc16-state): relabelled, then mounted.
fresh; LAYOUT=new; region_in "$T/p2" 53ef slc16-state; run
[ "$rc" = 0 ] || fail "old label: rc $rc: $out"
grep -qx "e2label $T/p2 con-ng-state" "$T/calls" || fail "old label: not relabelled: $(cat "$T/calls")"
[ "$(dd if="$T/p2" bs=1 skip=1144 count=16 2>/dev/null | tr -d '\000')" = con-ng-state ] || fail "old label: the label is not con-ng-state"
grep -qx "mount -t ext2 -o sync,dirsync,noatime,nodev,nosuid,noexec $T/p2 $T/mnt" "$T/calls" || fail "old label: not mounted"
# One installed as slc-ng (label slc-ng-state, to 0.1.0-test10): relabelled, then mounted.
fresh; LAYOUT=new; region_in "$T/p2" 53ef slc-ng-state; run
[ "$rc" = 0 ] || fail "slc-ng label: rc $rc: $out"
grep -qx "e2label $T/p2 con-ng-state" "$T/calls" || fail "slc-ng label: not relabelled: $(cat "$T/calls")"
[ "$(dd if="$T/p2" bs=1 skip=1144 count=16 2>/dev/null | tr -d '\000')" = con-ng-state ] || fail "slc-ng label: the label is not con-ng-state"
grep -qx "mount -t ext2 -o sync,dirsync,noatime,nodev,nosuid,noexec $T/p2 $T/mnt" "$T/calls" || fail "slc-ng label: not mounted"
fresh; LAYOUT=new; region_in "$T/p2" 53ef con-ng-state; e2fsck_rc=4; run
[ "$rc" = 1 ] || fail "new layout, not repairable: rc $rc"
grep -q '^losetup\|^mke2fs\|^mount' "$T/calls" && fail "new layout, not repairable: something else was used: $(cat "$T/calls")"
fresh; LAYOUT=new; region_in "$T/p2" 53ef damaged; region "" ""; run
[ "$rc" = 1 ] || fail "new layout, partition 2 not the state: rc $rc: $out"
grep -q '^losetup\|^mke2fs\|^mount' "$T/calls" && fail "new layout, partition 2 not the state: bank 2's partition or another was used: $(cat "$T/calls")"
fresh; LAYOUT=new; region_in "$T/p2" 53ef con-ng-state; dd_mode=fail; run
[ "$rc" = 1 ] || fail "new layout, partition 2 unreadable: rc $rc"
grep -q '^losetup\|^mke2fs\|^mount' "$T/calls" && fail "new layout, partition 2 unreadable: something was used: $(cat "$T/calls")"
fresh; LAYOUT=other; run
[ "$rc" = 1 ] && ! grep -q '^losetup\|^mke2fs\|^mount' "$T/calls" || fail "an unknown layout: rc $rc: $(cat "$T/calls")"
fresh; LAYOUT=old; region_in "$T/p2" 53ef con-ng-state; region 53ef con-ng-state; run
[ "$rc" = 0 ] && grep -q "^losetup -o 41943040" "$T/calls" || fail "old layout: the old region not used: $(cat "$T/calls")"
grep -q "$T/p2" "$T/calls" && fail "old layout: partition 2 was used"
LAYOUT=

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
