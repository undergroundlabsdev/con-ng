#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for the updater that runs on the unit
# (br-external/board/con-ng/rootfs-overlay/usr/sbin/con-update). Run from the repository root.
# Nothing real is written: a fake /sys tree, plain files standing in for the card's
# partitions, and stand-ins on PATH for mount, umount, blockdev, hdparm and ssh-keygen.
#
# A fake "filesystem" is a file whose bytes 2048.. name a fixture tree ("TREE=name"); the
# mount stand-in copies that tree to the mount point and umount copies it to $U.
set -u
tool=$PWD/br-external/board/con-ng/rootfs-overlay/usr/sbin/con-update
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

W=$T/work                       # everything a case creates lives under here
sys=$W/sys dev=$W/dev bin=$T/bin U=$W/unmounted/tree
mkdir -p "$bin" "$W" "$T/trees/ours/etc" "$T/trees/ours-key/etc/ssh" "$T/trees/vendor/etc"
echo commit > "$T/trees/ours/etc/con-ng-root"
echo commit > "$T/trees/ours-key/etc/con-ng-root"; echo OLDKEY > "$T/trees/ours-key/etc/ssh/ssh_host_ed25519_key"
echo OLDPUB > "$T/trees/ours-key/etc/ssh/ssh_host_ed25519_key.pub"
echo fstab > "$T/trees/vendor/etc/fstab"
# A system built before the rename: its marker is /etc/slc16-root.
mkdir -p "$T/trees/ours-old/etc"; echo commit > "$T/trees/ours-old/etc/slc16-root"
# A system built before the second rename (slc-ng, to 0.1.0-test10): /etc/slc-ng-root.
mkdir -p "$T/trees/ours-slcng/etc"; echo commit > "$T/trees/ours-slcng/etc/slc-ng-root"

cat > "$bin/mount" <<'EOS'
#!/bin/sh
echo "mount $*" >> "$CALLS"
for a in "$@"; do devarg=${dirarg:-}; dirarg=$a; done     # the last two arguments
name=$(dd if="$devarg" bs=1 skip=2048 count=32 2>/dev/null | tr -d '\0' | sed -n 's/^TREE=\([a-z-]*\).*/\1/p')
[ -n "$name" ] && [ -d "$TREES/$name" ] || exit 32
mkdir -p "$dirarg" && cp -a "$TREES/$name/." "$dirarg/"
EOS
cat > "$bin/umount" <<'EOS'
#!/bin/sh
echo "umount $*" >> "$CALLS"
mkdir -p "${UNMOUNTED:?}"
find "${UNMOUNTED:?}" -mindepth 1 -delete
cp -a "${1:?}/." "$UNMOUNTED/" 2>/dev/null
find "${1:?}" -mindepth 1 -delete 2>/dev/null
exit 0
EOS
for t in blockdev hdparm; do printf '#!/bin/sh\necho "%s $*" >> "$CALLS"\n' $t > "$bin/$t"; done
cat > "$bin/ssh-keygen" <<'EOS'
#!/bin/sh
echo "ssh-keygen $*" >> "$CALLS"
while [ $# -gt 1 ]; do [ "$1" = -f ] && f=$2; shift; done
echo NEWKEY > "$f"; echo NEWPUB > "$f.pub"
EOS
chmod +x "$bin"/*

OLD_LAYOUT="1 32 143328
2 143360 184320
3 327680 14336
5 342048 143328
6 485408 16352"
# The layout of 2026-12-04: this system on both banks, the state on partition 2.
NEW_LAYOUT="1 32 131040
2 131072 163840
3 294912 32768
5 327712 131040
6 458784 32768"
make_sys() {
    mkdir -p "$sys/class/block/sda"
    echo "${1:-501760}" > "$sys/class/block/sda/size"
    echo "${LAYOUT:-$OLD_LAYOUT}" | while read -r n start size; do
        mkdir -p "$sys/class/block/sda$n"
        echo "$start" > "$sys/class/block/sda$n/start"; echo "$size" > "$sys/class/block/sda$n/size"
    done
}
# Partitions as small files of distinct random bytes (a write lands at the start of the target).
reset() {
    find "${W:?}" -mindepth 1 -delete 2>/dev/null
    mkdir -p "$dev" "$W/tmp"
    make_sys; : > "$W/mounts"; : > "$W/calls"; echo "ram:not-ours" > "$W/mode"; echo "console=ttyS1,9600" > "$W/cmdline"
    for p in sda sda1 sda2 sda3 sda5 sda6; do head -c 300000 /dev/urandom > "$dev/$p"; done
    PATH_FOR_RUN=$bin:$PATH
}
sums() { for p in sda sda1 sda2 sda3 sda5 sda6; do sha256sum < "$dev/$p"; done; }

# kernel_image FILE TOTAL [LOAD_HEX [MAGIC_HEX]]
kernel_image() {
    python3 - "$1" "$2" "${3:-80100000}" "${4:-27051956}" <<'PY'
import struct, sys
path, total, load, magic = sys.argv[1], int(sys.argv[2]), int(sys.argv[3], 16), int(sys.argv[4], 16)
hdr = struct.pack(">IIIIIIIBBBB32s", magic, 0, 1796000000, total - 64, load, load, 0, 5, 5, 2, 0, b"con-ng")
open(path, "wb").write(hdr + bytes(i % 251 for i in range(total - 64)))
PY
}
# rootfs_image FILE TOTAL TREE: ext2 magic at 1080, the tree's name at 2048.
rootfs_image() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, total, tree = sys.argv[1], int(sys.argv[2]), sys.argv[3]
b = bytearray(i % 249 for i in range(total))
b[1080:1082] = b"\x53\xef"
b[2048:2080] = (b"TREE=" + tree.encode()).ljust(32, b"\0")
open(path, "wb").write(b)
PY
}
sha() { sha256sum < "$1" | cut -d' ' -f1; }
run() {   # run KIND SHA IMAGE
    CALLS=$W/calls TREES=$T/trees UNMOUNTED=$U PATH=$PATH_FOR_RUN CON_NG_SYSFS=$sys CON_NG_MOUNTS=$W/mounts \
        CON_NG_DEVDIR=$dev CON_NG_ROOT_MODE=$W/mode CON_NG_TMP=$W/tmp CON_NG_MNT=$W/mnt CON_NG_LOCK=$W/lock CON_NG_CMDLINE=$W/cmdline CON_NG_ETC=$W/etc sh "$tool" "$1" "$2" < "$3" > "$W/out" 2>&1
}
always() {   # checks that hold after every run
    grep -q "sda1" "$W/calls" && grep -q "sda3" "$W/calls" || fail "$1: bank 1 was not set read-only again"
    [ -z "$(ls -A "$W/tmp")" ] || fail "$1: a temporary file was left: $(ls "$W/tmp")"
}
refused() {  # refused NAME KIND SHA IMAGE [TEXT [changed]]
    name=$1; before=$(sums)
    if run "$2" "$3" "$4"; then fail "$name: was accepted"; fi
    grep -q "^con-update: ${5:-REFUSED}" "$W/out" || fail "$name: no '${5:-REFUSED}' line: $(tail -1 "$W/out")"
    [ "${5:-REFUSED}" != REFUSED ] || grep -q '^con-update: nothing was written' "$W/out" || fail "$name: no 'nothing was written'"
    [ "$(sums)" = "$before" ] || [ -n "${6:-}" ] || fail "$name: something on the card changed"
    always "$name"
}
accepted() { # accepted NAME KIND SHA IMAGE TARGET
    name=$1 img=$4 target=$5
    others_before=$(for p in sda sda1 sda2 sda3 sda5 sda6; do [ $p = "$target" ] || sha256sum < "$dev/$p"; done)
    run "$2" "$3" "$img" || fail "$name: refused: $(tail -2 "$W/out" | tr '\n' ' ')"
    size=$(stat -c %s "$img")
    tail -1 "$W/out" | grep -q "^con-update: written and verified: $2, $size bytes" || fail "$name: last line is '$(tail -1 "$W/out")'"
    [ "$(head -c "$size" "$dev/$target" | sha256sum)" = "$(sha256sum < "$img")" ] || fail "$name: $target does not start with the image"
    others=$(for p in sda sda1 sda2 sda3 sda5 sda6; do [ $p = "$target" ] || sha256sum < "$dev/$p"; done)
    [ "$others" = "$others_before" ] || fail "$name: another partition changed"
    always "$name"
}

# After a failed write the target must be unusable on purpose: its first 4096 bytes are
# zeros, so the boot loader rejects a kernel there and a root filesystem does not mount.
head_zeroed() { [ "$(head -c 4096 "$dev/$1" | tr -d '\0' | wc -c)" -eq 0 ]; }
choose_says() {   # what the system would decide at its next start
    CALLS=$W/calls TREES=$T/trees UNMOUNTED=$U PATH=$PATH_FOR_RUN CON_NG_CMDLINE=/dev/null CON_NG_CARD=$dev/sda5 \
        CON_NG_MNT=$W/mnt2 CON_NG_WAIT=0 CON_NG_PROBE=true CON_NG_ETC=$W/etc2 \
        sh "$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/choose-root"
}

k=$T/kernel.img r=$T/rootfs.img
kernel_image "$k" 200000; rootfs_image "$r" 204800 ours

reset; accepted "good kernel" kernel "$(sha "$k")" "$k" sda6
# Two at once: the second is refused before it touches anything (one holds the lock).
reset; flock "$W/lock" sleep 3 & holder=$!; sleep 0.3
refused "a second update at once" kernel "$(sha "$k")" "$k" "REFUSED: another con-update is running"
wait "$holder"
# A lock that cannot be made: refused, said so (not a bare exit of the shell).
reset; mkdir -p "$W/nolock"; chmod 500 "$W/nolock"
CALLS=$W/calls TREES=$T/trees UNMOUNTED=$U PATH=$PATH_FOR_RUN CON_NG_SYSFS=$sys CON_NG_MOUNTS=$W/mounts CON_NG_DEVDIR=$dev \
    CON_NG_ROOT_MODE=$W/mode CON_NG_TMP=$W/tmp CON_NG_MNT=$W/mnt CON_NG_LOCK=$W/nolock/lock sh "$tool" kernel "$(sha "$k")" < "$k" > "$W/out" 2>&1
grep -q '^con-update: REFUSED: cannot open the lock' "$W/out" || fail "no lock: $(tail -2 "$W/out" | tr '\n' ' ')"
chmod 700 "$W/nolock"; rm -rf "$W/nolock"
reset; accepted "after the other one ended" kernel "$(sha "$k")" "$k" sda6
reset; refused "wrong hash" kernel "$(sha "$r")" "$k"
reset; refused "hash that is not a hash" kernel 0000 "$k"
reset; make_sys 501761; refused "disk one sector larger" kernel "$(sha "$k")" "$k"
reset; echo 342049 > "$sys/class/block/sda5/start"; refused "partition 5 moved" kernel "$(sha "$k")" "$k"
reset; echo 16353 > "$sys/class/block/sda6/size"; refused "partition 6 larger" kernel "$(sha "$k")" "$k"
reset; find "$sys/class/block/sda3" -delete; refused "partition 3 missing" kernel "$(sha "$k")" "$k"
reset; echo "/dev/sda6 /mnt ext2 rw 0 0" > "$W/mounts"; refused "target mounted" kernel "$(sha "$k")" "$k"
reset; echo "/dev/sda5 /mnt ext2 ro 0 0" > "$W/mounts"; refused "rootfs target mounted" rootfs "$(sha "$r")" "$r"
reset; rm -f "$dev/sda6"; if run kernel "$(sha "$k")" "$k"; then fail "no target device: accepted"; fi
kernel_image "$T/big.img" 8372225; reset; refused "kernel one byte too big" kernel "$(sha "$T/big.img")" "$T/big.img"
kernel_image "$T/load.img" 200000 80200000; reset; refused "wrong load address" kernel "$(sha "$T/load.img")" "$T/load.img"
kernel_image "$T/magic.img" 200000 80100000 27051957; reset; refused "no uImage magic" kernel "$(sha "$T/magic.img")" "$T/magic.img"
reset; refused "kernel given a root filesystem" kernel "$(sha "$r")" "$r"
reset; refused "rootfs given a kernel" rootfs "$(sha "$k")" "$k"
reset; echo card > "$W/mode"; refused "rootfs while running from the card" rootfs "$(sha "$r")" "$r"
# ...and when the partition is also listed as mounted, as it is then, the reason given is the helpful one.
reset; echo card > "$W/mode"; echo "/dev/sda5 / ext2 ro 0 0" > "$W/mounts"; refused "rootfs from the card, mounted" rootfs "$(sha "$r")" "$r"
grep -q 'REFUSED: the system is running from partition 5' "$W/out" || fail "running from the card: the refusal does not say so: $(head -1 "$W/out")"
reset; rm -f "$W/mode"; refused "rootfs with no mode file" rootfs "$(sha "$r")" "$r"
# A root filesystem image is written as it arrives (it does not fit in RAM), so what can
# only be known at the end is a failed write, not a refusal.
rootfs_image "$T/odd.img" 204801 ours; reset; refused "rootfs not a multiple of 512" rootfs "$(sha "$T/odd.img")" "$T/odd.img" "WRITE FAILED" changed
reset; refused "rootfs with the wrong hash" rootfs "$(sha "$k")" "$r" "WRITE FAILED" changed
head_zeroed sda5 || fail "wrong hash: partition 5 was left looking usable"
[ "$(choose_says)" = ram:unreadable ] || fail "wrong hash: the next start would say '$(choose_says)', not ram:unreadable"
# Cut off after the part that holds the filesystem's directory: the marker file is already
# there, and the system must still not start from it.
head -c 100000 "$r" > "$T/cut.img"; reset; refused "rootfs cut off on the way" rootfs "$(sha "$r")" "$T/cut.img" "WRITE FAILED" changed
head_zeroed sda5 || fail "cut off: partition 5 was left looking usable"
[ "$(choose_says)" = ram:unreadable ] || fail "cut off: the next start would say '$(choose_says)', not ram:unreadable"
# ...also when what was there before was this system, with a key.
reset; rootfs_image "$dev/sda5" 300000 ours-key; refused "rootfs cut off over an installed system" rootfs "$(sha "$r")" "$T/cut.img" "WRITE FAILED" changed
[ "$(choose_says)" = ram:unreadable ] || fail "cut off over ours: the next start would say '$(choose_says)'"
head -c 2000 "$r" > "$T/short.img"; reset; refused "rootfs of less than one block" rootfs "$(sha "$T/short.img")" "$T/short.img"
reset; if run bogus "$(sha "$k")" "$k"; then fail "unknown kind: accepted"; fi

reset; accepted "good rootfs, nothing ours there before" rootfs "$(sha "$r")" "$r" sda5
grep -q '^ssh-keygen ' "$W/calls" || fail "new rootfs: ssh-keygen was not called"
[ "$(cat "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = NEWKEY ] || fail "new rootfs: no new host key in the tree"
[ "$(stat -c %a "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = 600 ] || fail "new rootfs: host key mode is not 600"

reset; rootfs_image "$dev/sda5" 300000 ours-key
accepted "good rootfs over one with a key" rootfs "$(sha "$r")" "$r" sda5
grep -q '^ssh-keygen ' "$W/calls" && fail "kept key: ssh-keygen was called"
[ "$(cat "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = OLDKEY ] || fail "kept key: the old key is not in the new tree"
[ "$(cat "$U/etc/ssh/ssh_host_ed25519_key.pub" 2>/dev/null)" = OLDPUB ] || fail "kept key: the old public key is not in the new tree"
[ "$(stat -c %a "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = 600 ] || fail "kept key: its mode is not 600"

reset; rootfs_image "$dev/sda5" 300000 vendor
accepted "good rootfs over the vendor's system" rootfs "$(sha "$r")" "$r" sda5
grep -q '^ssh-keygen ' "$W/calls" || fail "over vendor: no new key was made"

rootfs_image "$T/notours.img" 204800 vendor
reset; refused "image without the marker" rootfs "$(sha "$T/notours.img")" "$T/notours.img" "NOT OURS" changed
rootfs_image "$T/oldname.img" 204800 ours-old
reset; accepted "image with the marker of before the rename" rootfs "$(sha "$T/oldname.img")" "$T/oldname.img" sda5
rootfs_image "$T/slcng.img" 204800 ours-slcng
reset; accepted "image with the slc-ng marker" rootfs "$(sha "$T/slcng.img")" "$T/slcng.img" sda5

# A size limit that cannot be reached with a small file: sparse. The image has the first
# 40 MiB of partition 5: after it come the console service's state filesystem and, in the
# last 4096 bytes, the one-shot "start in RAM" mark (/usr/lib/con-ng/ram-once).
python3 -c "
import sys
f=open(sys.argv[1],'wb'); f.seek(1080); f.write(b'\x53\xef'); f.seek(41943040); f.write(b'\0'); f.close()" "$T/huge.img"
reset; refused "rootfs one byte into the state region" rootfs "$(sha "$T/huge.img")" "$T/huge.img" "WRITE FAILED" changed
[ "$(stat -c %s "$dev/sda5")" -le 41943040 ] || fail "too-big rootfs: the state region was written"
# The whole image must never be held under the temporary directory: watch it while a
# 20 MB image goes through slowly.
rootfs_image "$T/large.img" 20971520 ours; reset
( while [ ! -e "$W/done" ]; do du -sk "$W/tmp" 2>/dev/null | cut -f1; sleep 0.05; done > "$W/tmp-sizes" ) &
watcher=$!
run rootfs "$(sha "$T/large.img")" "$T/large.img" || fail "large rootfs: refused: $(tail -2 "$W/out" | tr '\n' ' ')"
: > "$W/done"; wait "$watcher"
peak=$(sort -n "$W/tmp-sizes" | tail -1)
[ "${peak:-0}" -le 1024 ] || fail "large rootfs: up to $peak KB were held under the temporary directory"

# dd fails; dd writes other bytes.
mkdir -p "$T/failbin" "$T/badbin" "$T/nobd"
cp "$bin"/* "$T/failbin/"; printf '#!/bin/sh\nexit 1\n' > "$T/failbin/dd"; chmod +x "$T/failbin/dd"
reset; PATH_FOR_RUN=$T/failbin:$PATH; refused "dd fails" kernel "$(sha "$k")" "$k" "WRITE FAILED" changed
cp "$bin"/* "$T/badbin/"
cat > "$T/badbin/dd" <<'EOS'
#!/bin/sh
for a in "$@"; do case "$a" in of=*) of=${a#of=} ;; esac; done
[ -n "${of:-}" ] && printf 'garbage' | /bin/dd of="$of" conv=notrunc 2>/dev/null
exit 0
EOS
chmod +x "$T/badbin/dd"
reset; PATH_FOR_RUN=$T/badbin:$PATH; refused "dd writes other bytes" kernel "$(sha "$k")" "$k" "VERIFY FAILED" changed
# A kernel write that stops part of the way (power, card): the first block is written last,
# so what is left has no uImage header and the boot loader goes to the other bank by itself.
mkdir -p "$T/halfbin"; cp "$bin"/* "$T/halfbin/"
cat > "$T/halfbin/dd" <<'EOS'
#!/bin/sh
# The real dd, except that the call that would write the image's first block fails.
n=$(($(cat "$DDCOUNT" 2>/dev/null || echo 0) + 1)); echo "$n" > "$DDCOUNT"
case " $* " in *" of="*) ;; *) exec /bin/dd "$@" ;; esac
case " $* " in *" if=/dev/zero "*) exec /bin/dd "$@" ;; esac
case " $* " in *" seek=1 "*) exec /bin/dd "$@" ;; esac
exit 1
EOS
chmod +x "$T/halfbin/dd"
reset; PATH_FOR_RUN=$T/halfbin:$PATH; DDCOUNT=$W/ddcount; export DDCOUNT
refused "kernel write stops before its first block" kernel "$(sha "$k")" "$k" "WRITE FAILED" changed
head_zeroed sda6 || fail "half-written kernel: partition 6 still starts with something"
[ "$(head -c 200000 "$dev/sda6" | tail -c +4097 | sha256sum)" = "$(tail -c +4097 "$k" | sha256sum)" ] || fail "half-written kernel: the rest of the image was not written first"
reset; PATH_FOR_RUN=$T/halfbin:$PATH
refused "rootfs write stops before its first block" rootfs "$(sha "$r")" "$r" "WRITE FAILED" changed
head_zeroed sda5 || fail "half-written rootfs: partition 5 looks usable"

# The card stores something other than what was sent, past the first block: the read-back
# catches it, and the first block is taken away again.
mkdir -p "$T/rotbin"; cp "$bin"/* "$T/rotbin/"
cat > "$T/rotbin/dd" <<'EOS'
#!/bin/sh
# The real dd; after the write of everything-but-the-first-block, one byte is flipped.
/bin/dd "$@" || exit 1
case " $* " in *" seek=1 "*) ;; *) exit 0 ;; esac
for a in "$@"; do case "$a" in of=*) of=${a#of=} ;; esac; done
printf 'X' | /bin/dd of="$of" bs=1 seek=9000 conv=notrunc 2>/dev/null
EOS
chmod +x "$T/rotbin/dd"
reset; PATH_FOR_RUN=$T/rotbin:$PATH; refused "kernel stored wrongly by the card" kernel "$(sha "$k")" "$k" "VERIFY FAILED" changed
head_zeroed sda6 || fail "wrongly stored kernel: its first block was left in place"
reset; PATH_FOR_RUN=$T/rotbin:$PATH; refused "rootfs stored wrongly by the card" rootfs "$(sha "$r")" "$r" "VERIFY FAILED" changed
head_zeroed sda5 || fail "wrongly stored rootfs: its first block was left in place"

# The connection that carries the tool's messages goes away (the operator's SSH session
# ends): the work must still be finished properly, not abandoned at the next message.
reset; rootfs_image "$dev/sda5" 300000 ours-key
( CALLS=$W/calls TREES=$T/trees UNMOUNTED=$U PATH=$PATH_FOR_RUN CON_NG_SYSFS=$sys CON_NG_MOUNTS=$W/mounts CON_NG_DEVDIR=$dev \
    CON_NG_ROOT_MODE=$W/mode CON_NG_TMP=$W/tmp CON_NG_MNT=$W/mnt CON_NG_LOCK=$W/lock sh "$tool" rootfs "$(sha "$r")" < "$r"; echo $? > "$W/rc" ) 2>/dev/null | true
[ "$(cat "$W/rc" 2>/dev/null)" = 0 ] || fail "closed output: exit status '$(cat "$W/rc" 2>/dev/null)'"
[ "$(head -c 204800 "$dev/sda5" | sha256sum)" = "$(sha256sum < "$r")" ] || fail "closed output: the image is not on partition 5"
[ "$(cat "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = OLDKEY ] || fail "closed output: the host key is not in the new tree"
[ "$(stat -c %a "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = 600 ] || fail "closed output: host key mode is '$(stat -c %a "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)', not 600"
[ "$(grep -c '^mount ' "$W/calls")" = "$(grep -c '^umount ' "$W/calls")" ] || fail "closed output: something was left mounted"
always "closed output"

# Without blockdev (the phase 1 image): hdparm -r1 does the protecting.
cp "$bin"/* "$T/nobd/"; rm "$T/nobd/blockdev"
reset; PATH_FOR_RUN=$T/nobd:$(echo "$PATH" | tr ':' '\n' | while read -r d; do [ -x "$d/blockdev" ] || printf '%s:' "$d"; done)
accepted "no blockdev" kernel "$(sha "$k")" "$k" sda6
grep -q '^hdparm -r1 .*sda1' "$W/calls" && grep -q '^hdparm -r1 .*sda3' "$W/calls" || fail "no blockdev: hdparm -r1 was not used for sda1 and sda3"

# The new layout (2026-12-04). The limits come from it: a kernel larger than the old 8 MB
# partition fits partition 6; bank 1 (kernel1, rootfs1) may be written, made writable for
# the write and read-only again after; never the partition the system runs from.
big=$T/big-kernel; kernel_image "$big" 9000000
reset; refused "old layout: no 9 MB kernel" kernel "$(sha "$big")" "$big" "REFUSED: the image is 9000000 bytes"
reset; refused "old layout: bank 1 is the stock firmware" kernel1 "$(sha "$k")" "$k" "REFUSED: bank 1"
LAYOUT=$NEW_LAYOUT
reset; accepted "new layout: 9 MB kernel" kernel "$(sha "$big")" "$big" sda6
reset; accepted "new layout: kernel to bank 1" kernel1 "$(sha "$k")" "$k" sda3
grep -n '' "$W/calls" | grep -q 'blockdev --setrw .*sda3' || fail "bank 1: not made writable for the write"
[ "$(grep -n 'blockdev --setrw .*sda3' "$W/calls" | cut -d: -f1)" -lt "$(grep -n 'blockdev --setro .*sda3' "$W/calls" | tail -1 | cut -d: -f1)" ] ||
    fail "bank 1: not read-only again after the write"
reset; accepted "new layout: rootfs to bank 1" rootfs1 "$(sha "$r")" "$r" sda1
# The installer's cards: the 256 MB layout on a larger card (Lantronix's 256 MB image on a
# 512 MB card), and the 512 MB layout (the same banks, a larger state); never a disk smaller
# than its partitions.
reset; make_sys 1001952; accepted "new layout on a 512 MB card" kernel "$(sha "$k")" "$k" sda6
LAYOUT="1 32 131040
2 131072 661504
3 792576 32768
5 825376 131040
6 956448 32768"
reset; make_sys 1001952; accepted "512 MB layout: kernel" kernel "$(sha "$big")" "$big" sda6
reset; make_sys 1001952; accepted "512 MB layout: rootfs to bank 1" rootfs1 "$(sha "$r")" "$r" sda1
reset; make_sys 900000; refused "512 MB layout on a smaller disk" kernel "$(sha "$k")" "$k"
LAYOUT=$NEW_LAYOUT
# Nothing of ours on bank 1 yet: it gets the running system's host key (one identity in
# either bank), not a new one.
reset; mkdir -p "$W/etc/ssh"; echo RUNKEY > "$W/etc/ssh/ssh_host_ed25519_key"; echo RUNPUB > "$W/etc/ssh/ssh_host_ed25519_key.pub"
accepted "new layout: rootfs to bank 1, the running key" rootfs1 "$(sha "$r")" "$r" sda1
[ "$(cat "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = RUNKEY ] || fail "bank 1: not the running system's host key: $(cat "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)"
grep -q '^ssh-keygen' "$W/calls" && fail "bank 1: a new key was made"
reset; echo card > "$W/mode"; echo "console=ttyS1,9600 x15.bank=1" > "$W/cmdline"
refused "new layout: rootfs1 while running from bank 1" rootfs1 "$(sha "$r")" "$r" "REFUSED: the system is running from partition 1"
reset; echo card > "$W/mode"; echo "console=ttyS1,9600 x15.bank=1" > "$W/cmdline"
accepted "new layout: rootfs (bank 2) while running from bank 1" rootfs "$(sha "$r")" "$r" sda5
reset; echo 480000 > "$sys/class/block/sda/size"; refused "new layout, a card smaller than its partitions" kernel "$(sha "$k")" "$k"
LAYOUT=

# con-update boot N: the boot loader starts bank N next. The kernel's x15-bootrec driver
# does the write (its "select" file), and "bank" says which bank the boot loader's record
# names. Here "select" is a plain file holding the record's bank and "bank" a link to it,
# so that a write to select shows in bank, as with the driver.
rec=$sys/bus/i2c/devices/0-0057
bootrec() {   # bootrec CURRENT_BANK: the driver's files, nothing selected yet
    mkdir -p "$rec"; echo "$1" > "$rec/select"; ln -s select "$rec/bank"
}
plain_bank() { rm -f "$rec/bank"; echo "$1" > "$rec/bank"; }   # bank no longer follows select
put_kernel() { cat "$k" > "$dev/$1"; }   # a good kernel at the start of the partition
selected() { cat "$rec/select" 2>/dev/null; }
boot_ok() {   # boot_ok NAME N: accepted, N written to select, the card untouched
    before=$(sums)
    run boot "$2" /dev/null || fail "$1: refused: $(tail -3 "$W/out" | tr '\n' ' ')"
    [ "$(selected)" = "$2" ] || fail "$1: select holds '$(selected)', not $2"
    [ "$(sums)" = "$before" ] || fail "$1: something on the card changed"
    grep -q "^con-update: the next start runs bank $2" "$W/out" || fail "$1: does not say bank $2 starts next: $(head -1 "$W/out")"
    grep -q 'not restarted' "$W/out" || fail "$1: does not say the unit is not restarted"
    grep -q "con-update boot $((3 - $2))" "$W/out" && grep -q "bootsel $((3 - $2))" "$W/out" ||
        fail "$1: does not say how to undo it"
    grep -q 'REFUSED\|FAILED' "$W/out" && fail "$1: says REFUSED or FAILED"
    always "$1"
}
boot_refused() {   # boot_refused NAME N [TEXT]: refused, nothing written anywhere
    sel_before=$(selected)
    refused "$1" boot "$2" /dev/null "${3:-REFUSED}"
    [ "$(selected)" = "$sel_before" ] || fail "$1: select was written: $(selected)"
}

LAYOUT=$NEW_LAYOUT
reset; bootrec 1; put_kernel sda6; boot_ok "boot 2" 2
grep -q 'it was bank 1' "$W/out" || fail "boot 2: does not say which bank it was: $(cat "$W/out")"
grep -q 'four' "$W/out" || fail "boot 2: does not mention the boot loader's fallback"
grep -q stock "$W/out" && fail "boot 2: mentions the stock firmware on the new layout"
reset; bootrec 2; put_kernel sda3; boot_ok "boot 1" 1
reset; bootrec 1; put_kernel sda6; make_sys 1001952; boot_ok "boot 2 on a 512 MB card" 2
# The bank already selected: written again (the count goes to 0, which is harmless), and said so.
reset; bootrec 2; put_kernel sda6; boot_ok "boot 2 when bank 2 is selected" 2
grep -q 'already' "$W/out" && grep -q 'count' "$W/out" || fail "already selected: not said so: $(cat "$W/out")"
# The bank is read back after the write: written, but the record does not name bank N
# (or its bank cannot be read) is a failure, said so with what it holds.
reset; bootrec 1; plain_bank 1; put_kernel sda6
if run boot 2 /dev/null; then fail "bank reads back unchanged: accepted"; fi
grep -q '^con-update: FAILED' "$W/out" || fail "bank reads back unchanged: no FAILED line: $(cat "$W/out")"
grep -q 'bank 1' "$W/out" || fail "bank reads back unchanged: does not say what it holds: $(cat "$W/out")"
grep -q 'next start runs bank 2' "$W/out" && fail "bank reads back unchanged: still says bank 2 starts next"
always "bank reads back unchanged"
reset; bootrec 1; rm -f "$rec/bank"; put_kernel sda6
if run boot 2 /dev/null; then fail "bank unreadable: accepted"; fi
grep -q '^con-update: FAILED' "$W/out" && grep -q 'cannot be read' "$W/out" || fail "bank unreadable: $(cat "$W/out")"
# No kernel the boot loader would start: refused (it would only fall back to the other bank).
reset; bootrec 2; boot_refused "boot 1, partition 3 holds no uImage" 1
grep -q 'sda3' "$W/out" || fail "no uImage: the refusal does not name the partition: $(head -1 "$W/out")"
reset; bootrec 1; put_kernel sda6; dd if=/dev/zero of="$dev/sda6" bs=4096 count=1 conv=notrunc 2>/dev/null
boot_refused "boot 2, first block zeroed by a failed write" 2
kernel_image "$T/load.img" 200000 80200000; reset; bootrec 1; cat "$T/load.img" > "$dev/sda6"
boot_refused "boot 2, kernel for another load address" 2
reset; bootrec 1; put_kernel sda6; printf '\003' | dd of="$dev/sda6" bs=1 seek=29 conv=notrunc 2>/dev/null
boot_refused "boot 2, not a MIPS image" 2
reset; bootrec 1; head -c 40 "$k" > "$dev/sda6"; boot_refused "boot 2, partition of 40 bytes" 2
reset; bootrec 1; rm -f "$dev/sda6"
if run boot 2 /dev/null; then fail "boot 2, no partition 6: accepted"; fi
grep -q '^con-update: REFUSED: .*sda6 does not exist' "$W/out" || fail "no partition 6: $(head -1 "$W/out")"
[ "$(selected)" = 1 ] || fail "no partition 6: select was written"
# The card's layout is checked as for a write.
reset; bootrec 1; put_kernel sda6; echo 327713 > "$sys/class/block/sda5/start"; boot_refused "boot 2, layout unknown" 2
reset; bootrec 1; put_kernel sda6; echo 480000 > "$sys/class/block/sda/size"; boot_refused "boot 2, card too small" 2
# A kernel without the driver's select file: refused.
reset; bootrec 1; plain_bank 1; rm -f "$rec/select"; put_kernel sda6; boot_refused "boot 2, no select file" 2
[ ! -e "$rec/select" ] || fail "no select file: one was created"
# The driver refuses the write (record not recognised, transfer failed): said so, not success.
reset; bootrec 1; plain_bank 1; rm -f "$rec/select"; mkdir "$rec/select"; put_kernel sda6
if run boot 2 /dev/null; then fail "select fails: accepted"; fi
grep -q '^con-update: FAILED' "$W/out" || fail "select fails: no FAILED line: $(cat "$W/out")"
grep -q 'bank 1' "$W/out" || fail "select fails: does not say what the record names now"
always "select fails"
# ...and a write that the file takes but that fails (as the driver's EIO): /dev/full.
reset; bootrec 1; plain_bank 1; rm -f "$rec/select"; ln -s /dev/full "$rec/select"; put_kernel sda6
if run boot 2 /dev/null; then fail "select write error: accepted"; fi
grep -q '^con-update: FAILED' "$W/out" || fail "select write error: no FAILED line: $(cat "$W/out")"
grep -q 'bank 1' "$W/out" || fail "select write error: does not say what the record names now"
grep -q 'next start runs bank 2' "$W/out" && fail "select write error: still says bank 2 starts next"
always "select write error"
# One at a time with the writes.
reset; bootrec 1; put_kernel sda6; flock "$W/lock" sleep 3 & holder=$!; sleep 0.3
boot_refused "boot while another con-update runs" 2 "REFUSED: another con-update is running"
wait "$holder"
LAYOUT=

# The old layout: bank 2 is this system; bank 1 the stock firmware, allowed with a note.
reset; bootrec 1; put_kernel sda6; boot_ok "old layout: boot 2" 2
grep -q stock "$W/out" && fail "old layout boot 2: mentions the stock firmware"
reset; bootrec 2; put_kernel sda3; boot_ok "old layout: boot 1 (stock)" 1
grep -q 'stock' "$W/out" || fail "old layout boot 1: no note that bank 1 is the stock firmware: $(cat "$W/out")"
reset; bootrec 2; make_sys 501761; put_kernel sda3; boot_refused "old layout: boot 1, disk one sector larger" 1

# Wrong arguments: the usage, exit 2, nothing written.
for args in "boot 3" "boot 0" "boot x" "boot" "boot 1 2" "boot 01"; do
    reset; bootrec 1; put_kernel sda3; put_kernel sda6
    # shellcheck disable=SC2086
    CON_NG_SYSFS=$sys CON_NG_DEVDIR=$dev CON_NG_LOCK=$W/lock CON_NG_TMP=$W/tmp PATH=$PATH_FOR_RUN sh "$tool" $args > "$W/out" 2>&1 < /dev/null
    rc=$?
    [ "$rc" = 2 ] || fail "'$args': exit status $rc, not 2"
    grep -q 'con-update boot 1|2' "$W/out" || fail "'$args': no usage: $(head -2 "$W/out" | tr '\n' ' ')"
    [ "$(selected)" = 1 ] || fail "'$args': select was written"
done
# The usage shows all three forms and nothing past them.
sh "$tool" > "$W/out" 2>&1
grep -q '^Usage: con-update kernel|kernel1 SHA256' "$W/out" && grep -q 'con-update rootfs|rootfs1 SHA256' "$W/out" &&
    grep -q 'con-update boot 1|2' "$W/out" || fail "usage incomplete: $(cat "$W/out")"
[ "$(tail -1 "$W/out" | sed 's/^ *//')" = "con-update boot 1|2" ] || fail "usage does not end with the boot line: $(tail -1 "$W/out")"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
