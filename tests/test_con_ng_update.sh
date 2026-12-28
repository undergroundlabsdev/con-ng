#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for the updater that runs on the unit
# (br-external/board/con-ng/rootfs-overlay/usr/sbin/con-update). Run from the repository root.
# Nothing real is written: a fake /sys tree, plain files standing in for the card's
# partitions, and stand-ins on PATH for mount, umount, blockdev, hdparm and ssh-keygen.
#
# A fake "filesystem" is a file whose bytes 2048.. name a fixture tree ("TREE=name"); the
# mount stand-in copies that tree to the mount point and umount copies it to $U. It is ext2
# (53ef at 1080) or SquashFS ("hsqs" at 0): mount takes it only as what it is, and a
# SquashFS one only read-only.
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
# Systems with modules, for one kernel each.
mkdir -p "$T/trees/ours-kone/etc" "$T/trees/ours-kone/lib/modules/6.18.66-con-ng" "$T/trees/ours-ktwo/etc" "$T/trees/ours-ktwo/lib/modules/6.18.67-con-ng"
echo commit > "$T/trees/ours-kone/etc/con-ng-root"; echo commit > "$T/trees/ours-ktwo/etc/con-ng-root"

cat > "$bin/mount" <<'EOS'
#!/bin/sh
echo "mount $*" >> "$CALLS"
for a in "$@"; do devarg=${dirarg:-}; dirarg=$a; done     # the last two arguments
name=$(dd if="$devarg" bs=1 skip=2048 count=32 2>/dev/null | tr -d '\0' | sed -n 's/^TREE=\([a-z-]*\).*/\1/p')
[ -n "$name" ] && [ -d "$TREES/$name" ] || exit 32
if [ "$(dd if="$devarg" bs=1 count=4 2>/dev/null)" = hsqs ]; then fs=squashfs
elif [ "$(dd if="$devarg" bs=1 skip=1080 count=2 2>/dev/null | od -An -tx1 | tr -d ' ')" = 53ef ]; then fs=ext2
else exit 32; fi
type= opts=
while [ $# -gt 2 ]; do
    case "$1" in -t) type=$2; shift ;; -o) opts=$2; shift ;; esac
    shift
done
[ -z "$type" ] || [ "$type" = "$fs" ] || exit 32
if [ "$fs" = squashfs ]; then
    case ",$opts," in *,ro,*) ;; *) echo "mount: a SquashFS image cannot be mounted for writing" >&2; exit 32 ;; esac
fi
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
allow() { echo $(($(cut -d. -f1 /proc/uptime) + 3000)) > "$W/run/no-way-back"; }
# Partitions as small files of distinct random bytes (a write lands at the start of the target).
reset() {
    find "${W:?}" -mindepth 1 -delete 2>/dev/null
    mkdir -p "$dev" "$W/tmp"
    make_sys; : > "$W/mounts"; : > "$W/calls"; echo "ram:not-ours" > "$W/mode"; echo "console=ttyS1,9600" > "$W/cmdline"
    # (most cases here are about the write itself: an administrator has allowed it; the way back: below)
    mkdir -p "$W/run"; allow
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
# squashfs_image FILE TOTAL TREE: "hsqs" at 0 (and no ext2 magic), the tree's name at 2048;
# no TREE: one that does not mount.
squashfs_image() {
    python3 - "$1" "$2" "${3:-}" <<'PY'
import sys
path, total, tree = sys.argv[1], int(sys.argv[2]), sys.argv[3]
b = bytearray(i % 247 for i in range(total))
b[0:4] = b"hsqs"
b[1080:1082] = b"\0\0"
b[2048:2080] = (b"TREE=" + tree.encode() if tree else b"").ljust(32, b"\0")
open(path, "wb").write(b)
PY
}
sha() { sha256sum < "$1" | cut -d' ' -f1; }
# The running kernel's filesystems (/proc/filesystems): with SquashFS, as this system's
# kernel has it; and without, as a system of before 2026-12-09 has it.
printf 'nodev\tsysfs\nnodev\ttmpfs\n\text2\n\tsquashfs\n\text4\n' > "$T/filesystems"
printf 'nodev\tsysfs\nnodev\ttmpfs\n\text2\n' > "$T/filesystems-before"
FSLIST=$T/filesystems
printf '#!/bin/sh\necho "$*" >> "$NOTED"\n' > "$T/bootnote"; chmod +x "$T/bootnote"
run() {   # run KIND SHA IMAGE
    rm -f "$W/noted"
    NOTED=$W/noted CON_NG_BOOTNOTE=$T/bootnote \
    CALLS=$W/calls TREES=$T/trees UNMOUNTED=$U PATH=$PATH_FOR_RUN CON_NG_SYSFS=$sys CON_NG_MOUNTS=$W/mounts CON_NG_FILESYSTEMS=$FSLIST \
        CON_NG_DEVDIR=$dev CON_NG_ROOT_MODE=$W/mode CON_NG_TMP=$W/tmp CON_NG_MNT=$W/mnt CON_NG_LOCK=$W/lock CON_NG_CMDLINE=$W/cmdline CON_NG_ETC=$W/etc CON_NG_MARKS=$W/marks CON_NG_RUN=$W/run CON_NG_BOOT_CONFIRM=$T/confirm CON_NG_CONSOLED=$T/consoled CON_NG_KEEP_MARKS=${KEEP:-} CON_NG_NET_GOOD=$W/good.json sh "$tool" "$1" "$2" ${ONE:-} < "$3" > "$W/out" 2>&1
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
    case "$target" in sda1 | sda3) void="void 1" ;; *) void="void 2" ;; esac
    others_before=$(for p in sda sda1 sda2 sda3 sda5 sda6; do [ $p = "$target" ] || sha256sum < "$dev/$p"; done)
    run "$2" "$3" "$img" || fail "$name: refused: $(tail -2 "$W/out" | tr '\n' ' ')"
    size=$(stat -c %s "$img")
    tail -1 "$W/out" | grep -q "^con-update: written and verified: $2, $size bytes" || fail "$name: last line is '$(tail -1 "$W/out")'"
    [ "$(head -c "$size" "$dev/$target" | sha256sum)" = "$(sha256sum < "$img")" ] || fail "$name: $target does not start with the image"
    others=$(for p in sda sda1 sda2 sda3 sda5 sda6; do [ $p = "$target" ] || sha256sum < "$dev/$p"; done)
    [ "$others" = "$others_before" ] || fail "$name: another partition changed"
    [ "$(cat "$W/noted" 2> /dev/null)" = "$void" ] || fail "$name: the start's note of the bank written is not made void: $(cat "$W/noted" 2>&1)"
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

echo "# makes boot-confirmed" > "$T/confirm"
printf '#!/bin/sh\necho "$*" >> "%s/audit"\n' "$W" > "$T/consoled"; chmod +x "$T/consoled"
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

# SquashFS images (the system's since 2026-12-09: "hsqs" at the start). Written and read
# back as an ext2 one is; then mounted once, read-only, as squashfs, only to see the marker.
# Such an image carries no SSH host key and takes none: nothing is mounted for writing, what
# was on the partition is not looked at for a key, none is made, and it is said that the
# unit's key stays on the settings.
q=$T/squashfs.img; squashfs_image "$q" 204800 ours
squashfs_image "$T/sq-notours-early.img" 204800 vendor
# squashfs_clean NAME TARGET: the only mount is the read-only one of the written image.
squashfs_clean() {
    [ "$(grep '^mount ' "$W/calls")" = "mount -t squashfs -o ro $dev/$2 $W/mnt" ] || fail "$1: the mount calls were: $(grep '^mount ' "$W/calls" | tr '\n' ';')"
    [ "$(grep -c '^umount ' "$W/calls")" = 1 ] || fail "$1: not unmounted once"
    grep -q '^ssh-keygen' "$W/calls" && fail "$1: ssh-keygen was called"
    [ -f "$U/etc/con-ng-root" ] || [ -f "$U/etc/slc16-root" ] || fail "$1: the marker was not looked for in the written image"
    [ ! -e "$U/etc/ssh" ] || fail "$1: something was written into the image: $(ls -A "$U/etc/ssh")"
    grep -qx "con-update: the unit's SSH host key stays on the settings: the image carries none" "$W/out" || fail "$1: not said where the host key stays: $(cat "$W/out")"
    grep -q 'kept the SSH host key\|made a new SSH host key\|WARNING.*key' "$W/out" && fail "$1: a key in the image is spoken of: $(cat "$W/out")"
}
reset; accepted "SquashFS rootfs, nothing ours there before" rootfs "$(sha "$q")" "$q" sda5
squashfs_clean "SquashFS rootfs" sda5
[ "$(choose_says)" = card ] || fail "SquashFS rootfs: the next start would say '$(choose_says)', not card"
# Over a system of before with a key, and a key on the running system: neither is carried.
reset; rootfs_image "$dev/sda5" 300000 ours-key
mkdir -p "$W/etc/ssh"; echo RUNKEY > "$W/etc/ssh/ssh_host_ed25519_key"; echo RUNPUB > "$W/etc/ssh/ssh_host_ed25519_key.pub"
accepted "SquashFS rootfs over an ext2 one with a key" rootfs "$(sha "$q")" "$q" sda5
squashfs_clean "SquashFS over ext2 with a key" sda5
[ -z "$(ls -A "$W/mnt" 2>/dev/null)" ] || fail "SquashFS over ext2 with a key: something was left on the mount point"
reset; squashfs_image "$dev/sda5" 300000 ours
accepted "SquashFS rootfs over a SquashFS one" rootfs "$(sha "$q")" "$q" sda5
squashfs_clean "SquashFS over SquashFS" sda5
squashfs_image "$T/sq-oldname.img" 204800 ours-old
reset; accepted "SquashFS image with the marker of before the rename" rootfs "$(sha "$T/sq-oldname.img")" "$T/sq-oldname.img" sda5
squashfs_clean "SquashFS, old marker" sda5
# The output closed (the SSH session ended): finished all the same.
reset
( CALLS=$W/calls TREES=$T/trees UNMOUNTED=$U PATH=$PATH_FOR_RUN CON_NG_SYSFS=$sys CON_NG_MOUNTS=$W/mounts CON_NG_DEVDIR=$dev \
    CON_NG_FILESYSTEMS=$FSLIST CON_NG_ROOT_MODE=$W/mode CON_NG_TMP=$W/tmp CON_NG_MNT=$W/mnt CON_NG_LOCK=$W/lock sh "$tool" rootfs "$(sha "$q")" < "$q"; echo $? > "$W/rc" ) 2>/dev/null | true
[ "$(cat "$W/rc" 2>/dev/null)" = 0 ] || fail "SquashFS, closed output: exit status '$(cat "$W/rc" 2>/dev/null)'"
[ "$(head -c 204800 "$dev/sda5" | sha256sum)" = "$(sha256sum < "$q")" ] || fail "SquashFS, closed output: the image is not on partition 5"
[ "$(grep -c '^mount ' "$W/calls")" = "$(grep -c '^umount ' "$W/calls")" ] || fail "SquashFS, closed output: something was left mounted"
always "SquashFS, closed output"
# The running kernel has no SquashFS (a system of before 2026-12-09, running this script to
# get to a SquashFS one): the image is written, read back whole and compared as ever, but
# it cannot be mounted to see the marker. Nothing is mounted at all, that is said in one
# line, and the write ends as written and verified.
FSLIST=$T/filesystems-before
reset; accepted "SquashFS rootfs, a kernel without SquashFS" rootfs "$(sha "$q")" "$q" sda5
grep -q '^mount \|^umount ' "$W/calls" && fail "SquashFS, kernel without it: mount was called: $(grep 'mount ' "$W/calls" | tr '\n' ';')"
[ "$(grep -c "cannot read SquashFS: the image's marker was not looked at" "$W/out")" = 1 ] || fail "SquashFS, kernel without it: not said in one line: $(cat "$W/out")"
grep -q '^ssh-keygen' "$W/calls" && fail "SquashFS, kernel without it: ssh-keygen was called"
grep -q 'NOT OURS\|VERIFY FAILED\|kept the SSH host key\|made a new SSH host key' "$W/out" && fail "SquashFS, kernel without it: $(cat "$W/out")"
[ "$(choose_says)" = card ] || fail "SquashFS, kernel without it: the next start would say '$(choose_says)', not card"
# The marker cannot be seen, so an image without it is written too (the comparison is all).
reset; accepted "SquashFS image without the marker, a kernel without SquashFS" rootfs "$(sha "$T/sq-notours-early.img")" "$T/sq-notours-early.img" sda5
grep -q '^mount ' "$W/calls" && fail "SquashFS without the marker, kernel without it: mount was called"
# The list cannot be read: taken as a kernel without it (nothing fails for that).
FSLIST=$T/no-such-list
reset; accepted "SquashFS rootfs, the kernel's list unreadable" rootfs "$(sha "$q")" "$q" sda5
grep -q '^mount ' "$W/calls" && fail "SquashFS, list unreadable: mount was called"
# A name that only contains the word is not it.
printf 'nodev\tsquashfsx\n\text2\n' > "$T/filesystems-like"; FSLIST=$T/filesystems-like
reset; accepted "SquashFS rootfs, a kernel with a filesystem of a similar name" rootfs "$(sha "$q")" "$q" sda5
grep -q '^mount ' "$W/calls" && fail "SquashFS, similar name: mount was called"
# Its wrong hash is still a failure there, and an ext2 image is handled as ever.
FSLIST=$T/filesystems-before
reset; refused "SquashFS rootfs with the wrong hash, a kernel without SquashFS" rootfs "$(sha "$k")" "$q" "WRITE FAILED" changed
head_zeroed sda5 || fail "SquashFS, wrong hash, kernel without it: partition 5 was left looking usable"
reset; accepted "ext2 rootfs, a kernel without SquashFS" rootfs "$(sha "$r")" "$r" sda5
grep -q "^mount -t ext2 $dev/sda5 " "$W/calls" || fail "ext2, kernel without SquashFS: the written image was not mounted"
grep -q 'cannot read SquashFS' "$W/out" && fail "ext2, kernel without SquashFS: SquashFS spoken of"
FSLIST=$T/filesystems
# Without the marker: NOT OURS; looked at read-only, unmounted again, no key made.
squashfs_image "$T/sq-notours.img" 204800 vendor
reset; refused "SquashFS image without the marker" rootfs "$(sha "$T/sq-notours.img")" "$T/sq-notours.img" "NOT OURS" changed
[ "$(grep '^mount ' "$W/calls")" = "mount -t squashfs -o ro $dev/sda5 $W/mnt" ] || fail "SquashFS, not ours: the mount calls were: $(grep '^mount ' "$W/calls" | tr '\n' ';')"
[ "$(grep -c '^umount ' "$W/calls")" = 1 ] || fail "SquashFS, not ours: not unmounted once"
grep -q '^ssh-keygen' "$W/calls" && fail "SquashFS, not ours: ssh-keygen was called"
grep -q 'stays on the settings\|written and verified' "$W/out" && fail "SquashFS, not ours: reported as done: $(cat "$W/out")"
[ "$(choose_says)" = ram:not-ours ] || fail "SquashFS, not ours: the next start would say '$(choose_says)', not ram:not-ours"
# One that reads back right but does not mount: its first block is taken away again.
squashfs_image "$T/sq-nomount.img" 204800
reset; refused "SquashFS image that does not mount" rootfs "$(sha "$T/sq-nomount.img")" "$T/sq-nomount.img" "VERIFY FAILED: the new filesystem" changed
head_zeroed sda5 || fail "SquashFS, not mounting: partition 5 was left looking usable"
grep -q "^mount -t squashfs -o ro $dev/sda5 " "$W/calls" || fail "SquashFS, not mounting: not tried as squashfs, read-only"
# What can go wrong on the way is as for an ext2 image: the first block stays zeros.
reset; refused "SquashFS rootfs with the wrong hash" rootfs "$(sha "$k")" "$q" "WRITE FAILED" changed
head_zeroed sda5 || fail "SquashFS, wrong hash: partition 5 was left looking usable"
grep -q '^mount ' "$W/calls" && fail "SquashFS, wrong hash: something was mounted"
[ "$(choose_says)" = ram:unreadable ] || fail "SquashFS, wrong hash: the next start would say '$(choose_says)', not ram:unreadable"
head -c 100000 "$q" > "$T/sq-cut.img"; reset; refused "SquashFS rootfs cut off on the way" rootfs "$(sha "$q")" "$T/sq-cut.img" "WRITE FAILED" changed
head_zeroed sda5 || fail "SquashFS, cut off: partition 5 was left looking usable"
squashfs_image "$T/sq-odd.img" 204801 ours; reset; refused "SquashFS rootfs not a multiple of 512" rootfs "$(sha "$T/sq-odd.img")" "$T/sq-odd.img" "WRITE FAILED" changed
reset; PATH_FOR_RUN=$T/rotbin:$PATH; refused "SquashFS rootfs stored wrongly by the card" rootfs "$(sha "$q")" "$q" "VERIFY FAILED" changed
head_zeroed sda5 || fail "SquashFS, wrongly stored: its first block was left in place"
grep -q '^mount ' "$W/calls" && fail "SquashFS, wrongly stored: mounted all the same"
reset; echo card > "$W/mode"; refused "SquashFS rootfs while running from the card" rootfs "$(sha "$q")" "$q" "REFUSED: the system is running from partition 5"
# Neither SquashFS nor ext2: refused before anything is written, and said so.
NEITHER="REFUSED: the data does not start like a system image (SquashFS, or ext2)"
head -c 204800 /dev/zero > "$T/zeros.img"; reset; refused "rootfs of zeros" rootfs "$(sha "$T/zeros.img")" "$T/zeros.img" "$NEITHER"
grep -q '^mount ' "$W/calls" && fail "rootfs of zeros: something was mounted"
reset; refused "rootfs given a kernel: the reason" rootfs "$(sha "$k")" "$k" "$NEITHER"
# "hsqs" elsewhere than at the start, or only part of it there, is not a SquashFS image.
python3 -c "
import sys
b=bytearray(204800); b[1:5]=b'hsqs'; b[1024:1028]=b'hsqs'; open(sys.argv[1],'wb').write(b)
b=bytearray(204800); b[0:3]=b'hsq'; open(sys.argv[2],'wb').write(b)" "$T/sq-moved.img" "$T/sq-part.img"
reset; refused "hsqs not at the start" rootfs "$(sha "$T/sq-moved.img")" "$T/sq-moved.img" "$NEITHER"
reset; refused "hsq only" rootfs "$(sha "$T/sq-part.img")" "$T/sq-part.img" "$NEITHER"
# Less than one block is not looked at, whatever it starts with.
head -c 2000 "$q" > "$T/sq-short.img"; reset; refused "SquashFS image of less than one block" rootfs "$(sha "$T/sq-short.img")" "$T/sq-short.img" "$NEITHER"
# The old layout's limit holds for it too: the first 40 MiB of partition 5, the state after.
python3 -c "
import sys
f=open(sys.argv[1],'wb'); f.write(b'hsqs'); f.seek(41943040); f.write(b'\0'); f.close()" "$T/sq-huge.img"
reset; refused "SquashFS rootfs one byte into the state region" rootfs "$(sha "$T/sq-huge.img")" "$T/sq-huge.img" "WRITE FAILED: the image is larger" changed
[ "$(stat -c %s "$dev/sda5")" -le 41943040 ] || fail "too-big SquashFS rootfs: the state region was written"
head_zeroed sda5 || fail "too-big SquashFS rootfs: partition 5 was left looking usable"
grep -q '^mount ' "$W/calls" && fail "too-big SquashFS rootfs: something was mounted"
# Going back: an ext2 image over a SquashFS system (which held no key) takes the running
# system's key, or a new one, as over anything else that has none.
reset; squashfs_image "$dev/sda5" 300000 ours
mkdir -p "$W/etc/ssh"; echo RUNKEY > "$W/etc/ssh/ssh_host_ed25519_key"; echo RUNPUB > "$W/etc/ssh/ssh_host_ed25519_key.pub"
accepted "ext2 rootfs over a SquashFS one, the running key" rootfs "$(sha "$r")" "$r" sda5
[ "$(cat "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = RUNKEY ] || fail "ext2 over SquashFS: not the running system's key"
reset; squashfs_image "$dev/sda5" 300000 ours
accepted "ext2 rootfs over a SquashFS one, no key anywhere" rootfs "$(sha "$r")" "$r" sda5
[ "$(cat "$U/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = NEWKEY ] || fail "ext2 over SquashFS, no key: no new key in the tree"
# The new layout: either bank; bank 1 made writable for the write and read-only again.
LAYOUT=$NEW_LAYOUT
reset; accepted "new layout: SquashFS rootfs to bank 1" rootfs1 "$(sha "$q")" "$q" sda1
squashfs_clean "new layout: SquashFS to bank 1" sda1
grep -q 'blockdev --setrw .*sda1' "$W/calls" || fail "SquashFS to bank 1: not made writable for the write"
[ "$(grep -n 'blockdev --setrw .*sda1' "$W/calls" | cut -d: -f1)" -lt "$(grep -n 'blockdev --setro .*sda1' "$W/calls" | tail -1 | cut -d: -f1)" ] ||
    fail "SquashFS to bank 1: not read-only again after the write"
reset; echo card > "$W/mode"; echo "console=ttyS1,9600 x15.bank=1" > "$W/cmdline"
accepted "new layout: SquashFS rootfs (bank 2) while running from bank 1" rootfs "$(sha "$q")" "$q" sda5
squashfs_clean "new layout: SquashFS to bank 2" sda5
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
# put_sys PARTITION squashfs|ext2|none: the start of a bank's system partition (1 or 5 on
# both layouts): "hsqs" at 0, or ext2's magic number at 1080, or a first block of zeros.
put_sys() {
    case "$2" in
    squashfs) printf '\0\0' | dd of="$dev/$1" bs=1 seek=1080 conv=notrunc 2>/dev/null; printf 'hsqs' | dd of="$dev/$1" bs=1 conv=notrunc 2>/dev/null ;;
    ext2) printf 'XXXX' | dd of="$dev/$1" bs=1 conv=notrunc 2>/dev/null; printf '\123\357' | dd of="$dev/$1" bs=1 seek=1080 conv=notrunc 2>/dev/null ;;
    none) dd if=/dev/zero of="$dev/$1" bs=4096 count=1 conv=notrunc 2>/dev/null ;;
    esac
}
# put_kernel PARTITION: a good kernel at the start of the bank's kernel partition (3 or 6),
# and, since boot also asks for a system on the bank (review I1), a system's start on its
# system partition (1 or 5); the cases about the system itself put their own after it.
put_kernel() { cat "$k" > "$dev/$1"; case "$1" in sda3) put_sys sda1 squashfs ;; sda6) put_sys sda5 squashfs ;; esac; }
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

# startable NAME N yes|no: boot-confirm's question. The same answer as "boot N" gives, and nothing is
# written: no partition, no record, no note.
startable() {
    before=$(sums) sel_before=$(selected)
    if run startable "$2" /dev/null; then got=yes; else got=no; fi
    [ "$got" = "$3" ] || fail "startable, $1: $got, not $3: $(cat "$W/out")"
    [ "$3" = yes ] || grep -q "bank $2" "$W/out" || fail "startable, $1: no reason: $(cat "$W/out")"
    [ "$(sums)" = "$before" ] && [ "$(selected)" = "$sel_before" ] && [ ! -e "$W/noted" ] || fail "startable, $1: something was written"
    if run boot "$2" /dev/null; then got=yes; else got=no; fi
    [ "$got" = "$3" ] || fail "startable, $1: boot $2 says $got"
}

LAYOUT=$NEW_LAYOUT
reset; bootrec 1; put_kernel sda6; startable "bank 2 whole" 2 yes
reset; bootrec 2; put_kernel sda3; startable "bank 1 whole" 1 yes
reset; bootrec 1; put_kernel sda6; make_sys 1001952; startable "a 512 MB card" 2 yes
reset; bootrec 1; startable "no kernel" 2 no
reset; bootrec 1; put_kernel sda6; head -c 4096 /dev/zero | dd of="$dev/sda5" conv=notrunc 2> /dev/null; startable "no system" 2 no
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

# The bank's system (review I1, 2026-12-09): a bank with a kernel and no system would start
# the rescue copy in RAM (the way from 0.1.0-preview1 ends so when the system's write failed
# and boot is run all the same). boot looks at the start of the bank's system partition, 1
# or 5 on both layouts: SquashFS or ext2 (a system of before; the stock firmware's on the
# old layout) is a system; anything else is refused, the partition named, nothing changed.
for l in new old; do
    if [ "$l" = new ]; then LAYOUT=$NEW_LAYOUT; else LAYOUT=; fi
    for kind in squashfs ext2; do
        reset; bootrec 1; put_kernel sda6; put_sys sda5 "$kind"; boot_ok "$l layout: boot 2, $kind system" 2
        reset; bootrec 2; put_kernel sda3; put_sys sda1 "$kind"; boot_ok "$l layout: boot 1, $kind system" 1
    done
    reset; bootrec 1; put_kernel sda6; put_sys sda5 none; put_sys sda1 squashfs
    boot_refused "$l layout: boot 2, the system's first block zeroed" 2
    grep -q '/dev/sda5' "$W/out" || fail "$l layout: boot 2, no system: the partition is not named: $(cat "$W/out")"
    grep -q 'no system' "$W/out" && grep -q 'rescue copy in RAM' "$W/out" || fail "$l layout: boot 2, no system: does not say what would happen: $(cat "$W/out")"
    grep -qi 'nothing was changed' "$W/out" || fail "$l layout: boot 2, no system: does not say that nothing was changed: $(cat "$W/out")"
    reset; bootrec 2; put_kernel sda3; put_sys sda1 none; put_sys sda5 squashfs
    boot_refused "$l layout: boot 1, the system's first block zeroed" 1
    grep -q '/dev/sda1' "$W/out" || fail "$l layout: boot 1, no system: the partition is not named: $(cat "$W/out")"
    # Random bytes (as reset leaves them), and no partition at all.
    reset; bootrec 1; cat "$k" > "$dev/sda6"; boot_refused "$l layout: boot 2, the system partition holds something else" 2
    reset; bootrec 1; put_kernel sda6; rm -f "$dev/sda5"
    if run boot 2 /dev/null; then fail "$l layout: boot 2, no partition 5: accepted"; fi
    [ "$(selected)" = 1 ] || fail "$l layout: boot 2, no partition 5: select was written"
    # The magic elsewhere than where a system has it is no system.
    reset; bootrec 1; put_kernel sda6; put_sys sda5 none; printf 'xhsqs' | dd of="$dev/sda5" bs=1 conv=notrunc 2>/dev/null
    boot_refused "$l layout: boot 2, hsqs one byte in" 2
done
LAYOUT=

# The bank's kernel and system belong together: a system with modules, but none for the
# bank's kernel, is refused (its card and USB drivers would not load, yet the start would be
# confirmed). The kernel's version is in its image, as Linux's own banner.
# versioned FILE none|gzip VERSION: a kernel image holding that banner.
versioned() {
    python3 - "$1" "$2" "$3" <<'PY'
import gzip, struct, sys
path, comp, ver = sys.argv[1:]
data = bytes(i % 251 for i in range(50000)) + b"\0Linux version " + ver.encode() + b" (builder) #1\n\0" + bytes(50000)
if comp == "gzip": data = gzip.compress(data)
hdr = struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 1796000000, len(data), 0x80100000, 0x80100000, 0, 5, 5, 2, comp == "gzip", b"con-ng")
open(path, "wb").write(hdr + data)
PY
}
LAYOUT=$NEW_LAYOUT
put_pair() {   # put_pair KERNEL_PARTITION SYSTEM_PARTITION none|gzip VERSION TREE [squashfs|ext2]
    versioned "$T/ver.img" "$3" "$4"; dd if="$T/ver.img" of="$dev/$1" conv=notrunc 2>/dev/null
    if [ "${6:-squashfs}" = ext2 ]; then rootfs_image "$dev/$2" 300000 "$5"; else squashfs_image "$dev/$2" 300000 "$5"; fi
}
for comp in none gzip; do
    for fs in squashfs ext2; do
        reset; bootrec 1; put_pair sda6 sda5 $comp 6.18.66-con-ng ours-kone $fs; boot_ok "boot 2, a $comp kernel and its $fs system" 2
        grep -q 'not compared' "$W/out" && fail "boot 2, $comp, $fs: says they were not compared"
        reset; bootrec 1; put_pair sda6 sda5 $comp 6.18.66-con-ng ours-ktwo $fs; boot_refused "boot 2, a $comp kernel and another's $fs system" 2
        grep -q '6.18.66-con-ng' "$W/out" && grep -q '6.18.67-con-ng' "$W/out" || fail "boot 2, $comp, $fs: the versions are not named: $(cat "$W/out")"
        [ -z "$(ls -A "$W/mnt" 2>/dev/null)" ] || fail "boot 2, $comp, $fs: the system is still mounted"
    done
done
reset; bootrec 2; put_pair sda3 sda1 none 6.18.66-con-ng ours-ktwo; boot_refused "boot 1, another kernel's system" 1
# Not known to be wrong: taken, and said. A kernel without a banner, a system without modules
# (all built in, as the first ones), one that does not mount here.
reset; bootrec 1; put_kernel sda6; squashfs_image "$dev/sda5" 300000 ours-kone; boot_ok "boot 2, no version in the kernel" 2
grep -q 'not compared' "$W/out" || fail "no version in the kernel: not said"
reset; bootrec 1; put_pair sda6 sda5 none 6.18.66-con-ng ours; boot_ok "boot 2, a system without modules" 2
grep -q 'not compared' "$W/out" || fail "a system without modules: not said"
reset; bootrec 1; put_pair sda6 sda5 none 6.18.66-con-ng ""; boot_ok "boot 2, a system that does not mount" 2
grep -q 'not compared' "$W/out" || fail "a system that does not mount: not said"
# The bank the unit runs from can always be chosen again: it is the way back.
reset; bootrec 1; echo card > "$W/mode"; put_pair sda6 sda5 none 6.18.66-con-ng ours-ktwo; boot_ok "boot 2, the running bank" 2
# The stock firmware of the old layout has its own.
LAYOUT=
reset; bootrec 2; put_pair sda3 sda1 none 2.6.10 vendor ext2; boot_ok "old layout: boot 1 (stock), a kernel version of its own" 1

# The web UI's notes of what it wrote (root's update helper makes them) are gone once a write
# by command changes a bank; the helper, which keeps them right itself, says so.
marks() { mkdir -p "$W/marks"; echo x > "$W/marks/kernel.json"; echo x > "$W/marks/rootfs.json"; }
reset; marks; accepted "a kernel by command, after the web UI's" kernel "$(sha "$k")" "$k" sda6
[ -z "$(ls -A "$W/marks")" ] || fail "a kernel by command: the web UI's notes are still there"
reset; marks; refused "a refused kernel, after the web UI's" kernel "$(sha "$r")" "$k"
[ "$(ls "$W/marks" | wc -l)" -eq 2 ] || fail "a refused kernel: the web UI's notes are gone"
reset; marks; KEEP=1; accepted "a kernel by the helper" kernel "$(sha "$k")" "$k" sda6; KEEP=
[ "$(ls "$W/marks" | wc -l)" -eq 2 ] || fail "a kernel by the helper: its notes are gone"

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
reset; CON_NG_SYSFS=$sys sh "$tool" help > "$W/out" 2>&1 || fail "help: status $?"
grep -q '^Usage: con-update status ' "$W/out" && grep -q 'con-update kernel2|kernel1 SHA256' "$W/out" && grep -q 'con-update rootfs2|rootfs1 SHA256' "$W/out" &&
    grep -q 'con-update boot 1|2' "$W/out" || fail "usage incomplete: $(cat "$W/out")"
[ "$(tail -1 "$W/out" | sed 's/^ *//')" = 'con-update startable 1|2      (whether "boot" would take that bank; nothing is changed)' ] || fail "usage does not end with the last line: $(tail -1 "$W/out")"
grep -q 'con-update rootfs2|rootfs1 SHA256 < rootfs.squashfs' "$W/out" || fail "usage does not name the SquashFS image: $(cat "$W/out")"
grep -q 'rootfs.ext2' "$W/out" || fail "usage does not say that an ext2 image is taken too: $(cat "$W/out")"
grep -q '^Usage:' "$W/out" && [ "$(sed -n '/^Usage:/,$p' "$W/out" | wc -l)" -le 6 ] || fail "usage runs on past its block: $(cat "$W/out")"
grep -q '^SPDX\|^#\|^!' "$W/out" && fail "usage shows lines that are not its own: $(cat "$W/out")"

# status: what runs, the next start, the other bank, and the words to use now. Nothing is written.
status() { # status [WORD...]
    rc=0
    CALLS=$W/calls TREES=$T/trees UNMOUNTED=$U PATH=$PATH_FOR_RUN CON_NG_SYSFS=$sys CON_NG_MOUNTS=$W/mounts CON_NG_FILESYSTEMS=$FSLIST \
        CON_NG_DEVDIR=$dev CON_NG_ROOT_MODE=$W/mode CON_NG_TMP=$W/tmp CON_NG_MNT=$W/mnt CON_NG_LOCK=$W/lock CON_NG_CMDLINE=$W/cmdline CON_NG_ETC=$W/etc \
        CON_NG_RUN=$W/run CON_NG_BOOT_CONFIRM=$T/confirm CON_NG_CONSOLED=$T/consoled CON_NG_NET_GOOD=$W/good.json sh "$tool" "$@" > "$W/out" 2> "$W/err" < /dev/null || rc=$?
}
says() { grep -qF -- "$2" "$W/out" || fail "status, $1: no '$2': $(cat "$W/out" "$W/err")"; }
LAYOUT=$NEW_LAYOUT
reset; rm -f "$W/run/no-way-back"; : > "$W/run/boot-confirmed"; bootrec 2; mkdir -p "$W/etc"; echo 0.1.0-test > "$W/etc/con-ng-root"
echo card > "$W/mode"; echo "console=ttyS1,9600 x15.bank=2" > "$W/cmdline"; put_pair sda3 sda1 none 6.18.66-con-ng ours-kone
before=$(sums); status status
[ "$rc" = 0 ] && [ ! -s "$W/err" ] || fail "status: exit $rc, $(cat "$W/err")"
says "from the card" "running: bank 2, con-ng 0.1.0-test"
says "from the card" "this start: confirmed"
says "from the card" "next start: bank 2"
says "from the card" "the other bank, 1: can be started"
says "from the card" "to update: con-update kernel1 and rootfs1, then con-update boot 1"
[ "$(sums)" = "$before" ] && ! grep -q 'blockdev\|hdparm' "$W/calls" && [ "$(selected)" = 2 ] && [ ! -e "$W/run/updating" ] || fail "status: something was changed: $(cat "$W/calls")"
echo "console=ttyS1,9600 x15.bank=1" > "$W/cmdline"; status status
says "from bank 1" "running: bank 1"
says "from bank 1" "the other bank, 2: cannot be started: bank 2's kernel partition"
says "from bank 1" "to update: con-update kernel2 and rootfs2, then con-update boot 2"
rm -f "$W/run/boot-confirmed"; status status
says "not confirmed" "this start: not confirmed"
says "not confirmed" "to update: not now: this start is not confirmed"
echo ram:no-system > "$W/mode"; status status
says "the rescue copy" "running: the rescue copy in RAM (bank 1's system did not start)"
says "the rescue copy" "to repair bank 1: con-update rootfs1, then restart"
( flock 9; status status; says "an update at work" "not looked at, con-update is at work" ) 9>> "$W/lock"
status; [ "$rc" = 2 ] && grep -q '^running: ' "$W/out" && grep -q '^Usage: ' "$W/err" || fail "con-update alone: exit $rc, $(cat "$W/out" "$W/err")"
status status now; [ "$rc" = 2 ] && [ ! -s "$W/out" ] || fail "status with a word too many: exit $rc"
# kernel2 and rootfs2 are the names of kernel and rootfs, and those stay.
LAYOUT=
reset; run kernel2 "$(sha "$k")" "$k" || fail "kernel2: refused: $(cat "$W/out")"
grep -q 'written and verified: kernel, ' "$W/out" || fail "kernel2: $(cat "$W/out")"
allow; status no-way-back --off; [ "$rc" = 0 ] && [ ! -e "$W/run/no-way-back" ] || fail "no-way-back --off: exit $rc, $(cat "$W/out")"

# ---- the way back: a bank is written only while the unit runs a system that is known to work ----
squashfs_image "$T/sq.img" 204800 ours
guarded() { # guarded MODE BANK: as reset, with nobody's word; the start confirmed
    reset; rm -f "$W/run/no-way-back"; : > "$W/run/boot-confirmed"
    echo "$1" > "$W/mode"; echo "console=ttyS1,9600 x15.bank=$2" > "$W/cmdline"
}
no() { # no NAME WORDS KIND IMAGE: refused, for that reason, with the way out
    refused "$1" "$3" "$(sha "$4")" "$4"
    grep -q "$2" "$W/out" && grep -q "con-update no-way-back" "$W/out" || fail "$1: what is said: $(head -2 "$W/out")"
    [ ! -e "$W/audit" ] || fail "$1: recorded as done: $(cat "$W/audit")"
}
for L in "$NEW_LAYOUT" "1 32 131040
2 131072 661504
3 792576 32768
5 825376 131040
6 956448 32768"; do
    LAYOUT=$L
    for b in 1 2; do
        if [ $b = 1 ]; then ok=kernel okp=sda6 oks=rootfs oksp=sda5 own=kernel1 ownr=rootfs1 ownrp=sda1; else ok=kernel1 okp=sda3 oks=rootfs1 oksp=sda1 own=kernel ownr=rootfs ownrp=sda5; fi
        sz() { [ "$L" = "$NEW_LAYOUT" ] || echo 1000944 > "$sys/class/block/sda/size"; }
        put_other() { put_pair $okp $oksp none 6.18.66-con-ng ours-kone; }
        for bad in nothing kernel system pair; do
            guarded ram:requested $b; sz; put_other
            case $bad in
            nothing) head -c 8192 /dev/zero | tee "$dev/$okp" > "$dev/$oksp" ;;
            kernel) head -c 4096 /dev/zero | dd of="$dev/$okp" conv=notrunc 2> /dev/null ;;
            system) head -c 4096 /dev/zero | dd of="$dev/$oksp" conv=notrunc 2> /dev/null ;;
            pair) put_pair $okp $oksp none 6.18.66-con-ng ours-ktwo ;;
            esac
            no "bank $b's rescue copy, asked for, the other bank not whole ($bad)" "asked for.*no other to go back to" $ownr "$T/sq.img"
            grep -q "Restart: bank $b's own system runs again; write the other bank from there" "$W/out" && ! grep -q "then choose" "$W/out" || fail "asked for, $bad: the step to take: $(cat "$W/out")"
            [ -z "$(ls -A "$W/mnt" 2> /dev/null)" ] || fail "asked for, $bad: the other bank's system is still mounted"
            allow; accepted "bank $b's rescue copy, asked for, allowed ($bad)" $ownr "$(sha "$T/sq.img")" "$T/sq.img" $ownrp
            grep -q "audit .*written with no way back.*asked for" "$W/audit" || fail "asked for, allowed ($bad): not recorded"
        done
        guarded card $b; sz; accepted "bank $b runs, confirmed: the other's kernel" $ok "$(sha "$k")" "$k" $okp
        guarded card $b; sz; accepted "bank $b runs, confirmed: the other's system" $oks "$(sha "$T/sq.img")" "$T/sq.img" $oksp
        guarded card $b; sz; no "bank $b runs: its own kernel" "the unit runs from bank $b" $own "$k"
        guarded card $b; sz; rm "$W/run/boot-confirmed"
        no "bank $b, not confirmed: the kernel" "this start is not confirmed" $ok "$k"
        no "bank $b, not confirmed: the system" "this start is not confirmed" $oks "$T/sq.img"
        # the count alone proves nothing: "boot N" sets it to 0 as well
        mkdir -p "$sys/bus/i2c/devices/0-0057"; echo 0 > "$sys/bus/i2c/devices/0-0057/boot_count"
        no "bank $b, not confirmed, the count 0" "this start is not confirmed" $ok "$k"
        grep -q "con-power restart looks once more" "$W/out" || fail "not confirmed: what to do is not said: $(cat "$W/out")"
        for m in ram:unreadable ram:unusable ram:not-ours ram:requested; do
            guarded $m $b; sz
            no "bank $b's rescue copy ($m): the other's kernel" "rescue copy" $ok "$k"
            no "bank $b's rescue copy ($m): the other's system" "rescue copy" $oks "$T/sq.img"
            if [ $m = ram:requested ]; then grep -q "Restart: bank $b's own system runs again" "$W/out" && ! grep -q "own system first" "$W/out"
            else grep -q "own system first, of the same release as its kernel" "$W/out"; fi || fail "$m: the plain way is not said: $(cat "$W/out")"
            no "bank $b's rescue copy ($m): its own kernel" "the unit runs from bank $b" $own "$k"
            # (one that was asked for: the bank's system may be good, so another must be there)
            [ $m != ram:requested ] || put_other
            accepted "bank $b's rescue copy ($m): its own system" $ownr "$(sha "$T/sq.img")" "$T/sq.img" $ownrp
            said="bank $b's own system is replaced, and it may be a good one. Bank $((3 - b)) holds a kernel and a system that look complete; whether they work is not known"
            if [ $m = ram:requested ]; then grep -q "WARNING: $said" "$W/out" && grep -q "audit .*$said" "$W/audit"
            else ! grep -q "WARNING" "$W/out"; fi || fail "$m: what is lost: $(cat "$W/out"; cat "$W/audit" 2> /dev/null)"
        done
    done
done
LAYOUT=
# the old layout: bank 1 is the stock firmware, never written, and the way back
guarded card 2; accepted "old layout, confirmed" kernel "$(sha "$k")" "$k" sda6
guarded ram:requested 2; no "old layout, asked for, no stock firmware on bank 1" "asked for" rootfs "$r"
guarded ram:requested 2; put_pair sda3 sda1 none 2.6.10 vendor ext2; accepted "old layout, the rescue copy asked for: the system" rootfs "$(sha "$r")" "$r" sda5
grep -q "WARNING: bank 2's own system is replaced.*stock firmware" "$W/out" || fail "old layout, asked for: what is lost: $(cat "$W/out")"
guarded ram:requested 2; LAYOUT=$NEW_LAYOUT; guarded ram:requested 2; put_kernel sda3; printf hsqs | dd of="$dev/sda1" conv=notrunc 2> /dev/null
accepted "asked for, the other bank not compared" rootfs "$(sha "$T/sq.img")" "$T/sq.img" sda5
grep -q "were not compared" "$W/out" || fail "asked for, not compared: not said: $(cat "$W/out")"; LAYOUT=
guarded ram:requested 2; accepted "old layout, the rescue copy asked for: the kernel" kernel "$(sha "$k")" "$k" sda6
guarded card 2; rm "$W/run/boot-confirmed"; no "old layout, not confirmed" "this start is not confirmed" kernel "$k"
# a system of before the mark: its boot-confirm does not make it, and the count is all there is
LAYOUT=$NEW_LAYOUT
cp "$T/confirm" "$T/confirm.new"; echo "# only the count" > "$T/confirm"
guarded card 2; rm "$W/run/boot-confirmed"; mkdir -p "$sys/bus/i2c/devices/0-0057"; echo 0 > "$sys/bus/i2c/devices/0-0057/boot_count"
accepted "an older system, the count 0" kernel1 "$(sha "$k")" "$k" sda3
echo 1 > "$sys/bus/i2c/devices/0-0057/boot_count"; no "an older system, the count 1" "this start is not confirmed" kernel1 "$k"
rm "$sys/bus/i2c/devices/0-0057/boot_count"; no "an older system, no boot record" "this start is not confirmed" kernel1 "$k"
cp "$T/confirm.new" "$T/confirm"
# an administrator's word: the unit's name, for an hour, taken back; what is written then is recorded
word() { printf '%s\n' "$2" > "$W/typed"; run "$1" "${3:-}" "$W/typed"; }
name=$(hostname 2> /dev/null); name=${name:-con-ng}; unit=$name
guarded card 2; rm "$W/run/boot-confirmed"
for w in "" yes "x$name"; do word no-way-back "$w" && fail "no-way-back, '$w' typed: allowed"; done
word no-way-back "$name" -y; [ $? = 2 ] || fail "no-way-back -y: taken"
[ ! -e "$W/run/no-way-back" ] && [ ! -e "$W/audit" ] || fail "no-way-back: allowed without the name"
word no-way-back "$name" || fail "no-way-back: $(cat "$W/out")"
grep -q "Now: this start is not confirmed" "$W/out" && grep -q "audit .* con-update: writing with no way back is allowed" "$W/audit" || fail "no-way-back: $(cat "$W/out" "$W/audit")"
[ "$(stat -c %a "$W/run/no-way-back")" = 644 ] || fail "no-way-back: its mode (the web page's service reads it)"
accepted "not confirmed, allowed" kernel1 "$(sha "$k")" "$k" sda3
grep -q "audit .* con-update: bank 1's kernel is written with no way back" "$W/audit" || fail "not confirmed, allowed: not recorded: $(cat "$W/audit")"
grep -q "WARNING: this start is not confirmed" "$W/out" || fail "not confirmed, allowed: no warning: $(cat "$W/out")"
grep -q "^[0-9]" "$W/run/no-way-back" || fail "allowed: over after the kernel alone"
accepted "not confirmed, allowed: the system too" rootfs1 "$(sha "$T/sq.img")" "$T/sq.img" sda1
[ ! -e "$W/run/no-way-back" ] || fail "allowed: not over after a kernel and a system"
rm -f "$W/audit"; no "allowed for one update only" "this start is not confirmed" kernel1 "$k"
word no-way-back "$unit" || fail "no-way-back again: $(cat "$W/out")"; refused "a bad kernel, allowed" kernel1 "$(sha "$r")" "$k"; [ -e "$W/run/no-way-back" ] || fail "allowed: over after a write that was refused"
word no-way-back "" off || fail "no-way-back off: $(cat "$W/out")"; rm -f "$W/audit"
no "no longer allowed" "this start is not confirmed" kernel1 "$k"
for g in 0 $(($(cut -d. -f1 /proc/uptime) - 1)) $(($(cut -d. -f1 /proc/uptime) + 4000)) x "" "1 2"; do
    echo "$g" > "$W/run/no-way-back"; no "allowed until '$g'" "this start is not confirmed" kernel1 "$k"
done
LAYOUT=

# eth0 and eth1 joined in the settings that a start takes: "boot N" to a system that does not know that (no
# usr/lib/con-ng/joins-1) asks for a second yes, with exit code 3; a write of one only says so.
LAYOUT=$NEW_LAYOUT FSLIST=$T/filesystems
mkdir -p "$T/trees/ours-joins/etc" "$T/trees/ours-joins/usr/lib/con-ng"; echo commit > "$T/trees/ours-joins/etc/con-ng-root"; : > "$T/trees/ours-joins/usr/lib/con-ng/joins-1"
joined_case() { # joined_case MODE TREE: bank 2 holds TREE, bank 1 is chosen
    reset; bootrec 1; put_kernel sda6
    [ -z "$1" ] || printf '{\n  "hostname": "x",\n  "joined": "%s"\n}\n' "$1" > "$W/good.json"
    { printf 'TREE=%s' "$2"; head -c 32 /dev/zero; } | head -c 32 | dd of="$dev/sda5" bs=1 seek=2048 conv=notrunc 2>/dev/null; }
for mode in failover lacp; do
    joined_case $mode ours; before=$(sums)
    run boot 2 /dev/null; rc=$?
    [ "$rc" = 3 ] && [ "$(selected)" = 1 ] && [ "$(sums)" = "$before" ] || fail "joined ($mode), a system that does not know it: exit $rc, select $(selected): $(cat "$W/out")"
    grep -q '^con-update: REFUSED: eth0 and eth1 are bonded, with .* it runs eth0 alone.*con-update boot 2 one-socket$' "$W/out" || fail "joined ($mode): the words: $(cat "$W/out")"
    if [ $mode = lacp ]; then grep -q 'may block' "$W/out"; else ! grep -q LACP "$W/out"; fi || fail "joined ($mode): the switch: $(cat "$W/out")"
    ONE=one-socket; boot_ok "joined ($mode), the second yes" 2; ONE=
    grep -q '^con-update: WARNING: eth0 and eth1 are bonded' "$W/out" || fail "joined ($mode), the second yes: nothing said"
done
joined_case lacp ours-joins; boot_ok "joined, a system that knows it" 2; grep -q 'eth1' "$W/out" && fail "joined, a system that knows it: $(cat "$W/out")"
joined_case "" ours; boot_ok "not joined" 2
joined_case lacp none; run boot 2 /dev/null; [ $? = 3 ] || fail "joined, a system that cannot be looked at: $(cat "$W/out")"
joined_case lacp ours; ONE=two-sockets; if run boot 2 /dev/null; then fail "another word than one-socket: accepted"; fi; ONE=
[ "$(selected)" = 1 ] || fail "another word than one-socket: written"
# (the bank that runs is not asked about: the update's helper sets the next start back to it)
joined_case lacp ours; echo card > "$W/mode"; boot_ok "joined, the running bank" 2
squashfs_image "$T/plain.img" 200704 ours
for i in joins sealed; do
    { cat "$T/plain.img"; { printf '\ncon-ng system image\nreads-sealed-1\n'; [ $i = sealed ] || echo joins-1; head -c 4096 /dev/zero; } | head -c 4096; } > "$T/$i.img"
    reset; echo '{ "joined": "lacp" }' > "$W/good.json"
    accepted "joined, $i.img written" rootfs "$(sha "$T/$i.img")" "$T/$i.img" sda5
    if [ $i = joins ]; then ! grep -q 'are bonded' "$W/out"; else grep -q '^con-update: WARNING: eth0 and eth1 are bonded, with LACP (LAG), and the system written' "$W/out"; fi || fail "joined, $i.img written: $(cat "$W/out")"
done

# post-image.sh ends the system image with a line for each of the two that the system has, once.
sed -n '/^marks=/,/^fi$/p' br-external/board/con-ng/post-image.sh > "$T/marks.sh"
for has in "" reads-sealed-1 "reads-sealed-1 joins-1"; do
    rm -rf "$T/tree"; mkdir -p "$T/tree/usr/lib/con-ng" "$T/images"; for f in $has; do : > "$T/tree/usr/lib/con-ng/$f"; done
    cp "$T/plain.img" "$T/images/rootfs.squashfs"
    for i in 1 2; do ( TARGET_DIR=$T/tree images=$T/images; . "$T/marks.sh" ); done
    [ "$(stat -c %s "$T/images/rootfs.squashfs")" = 204800 ] && [ "$(tail -c 4096 "$T/images/rootfs.squashfs" | tr -d '\0' | tr '\n' ' ' | sed 's/ *$//')" = " con-ng system image${has:+ $has}" ] ||
        fail "post-image, '$has': $(tail -c 4096 "$T/images/rootfs.squashfs" | tr -d '\0')"
done

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
