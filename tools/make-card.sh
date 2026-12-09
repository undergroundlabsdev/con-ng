#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make a whole card image for the SLC16's internal CF card (245 MB, 501,760 sectors) with
# the layout of 2026-12-04: this system on both banks, the state on a partition of its own.
#
#   partition 1   bank 1 root filesystem   sector 32,      131,040 sectors (64 MiB less 16 KiB)
#   partition 2   state (con-ng-state)      sector 131072,  163,840 sectors (80 MiB)
#   partition 3   bank 1 kernel            sector 294912,  32,768 sectors (16 MiB)
#   partition 4   extended, to the end     sector 327680
#   partition 5   bank 2 root filesystem   sector 327712,  131,040 sectors
#   partition 6   bank 2 kernel            sector 458784,  32,768 sectors
#
# The stock boot loader starts a bank by partition number (kernel 3 or 6, root 1 or 5), not
# by place or size, so it starts either bank of this layout unchanged. The spacing is the
# stock table's: partition 1 at sector 32, each logical partition 32 sectors into its part.
#
# Usage: make-card.sh OUT.img --rootfs ROOTFS.ext2 --kernel uImage
#            [--from-card OLD.img] [--state STATE.ext2] [--fpga FILE] [--hostkey KEY]
#
#   --from-card   a card image with the old layout (stock bank 1, the state in partition 5
#                 after 40 MiB): the state, the SSH host key and the FPGA design file are
#                 taken from it, unless given on their own
#   --state       an ext2 state filesystem (label con-ng-state), grown to fill partition 2;
#                 none: a new, empty one
#   --fpga        the FPGA design file, put on the state as fpga/multi1_rev1.jam (the stock
#                 firmware's file: it is not in this project, it comes from the unit's card)
#   --hostkey     the SSH host key (KEY and KEY.pub) put into both root filesystems; none:
#                 the system makes one at its first start
#
# Both root filesystems are the same image, with the same host key. Nothing here needs root:
# the filesystems are changed with debugfs, and the files put in are made root's.
# DEBUGFS, E2FSCK, RESIZE2FS, MKE2FS and SFDISK name the tools (the build's host tools).
set -eu
umask 077 # the image holds the host's private key and the users' password hashes

die() { echo "make-card: $*" >&2; exit 1; }
[ $# -ge 1 ] || die "usage: make-card.sh OUT.img --rootfs ROOTFS.ext2 --kernel uImage [--from-card OLD.img] [--state STATE.ext2] [--fpga FILE] [--hostkey KEY]"
out=$1; shift
rootfs= kernel= oldcard= state= fpga= hostkey=
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$1 needs a value"
    case "$1" in
    --rootfs) rootfs=$2 ;; --kernel) kernel=$2 ;; --from-card) oldcard=$2 ;;
    --state) state=$2 ;; --fpga) fpga=$2 ;; --hostkey) hostkey=$2 ;;
    *) die "unknown option $1" ;;
    esac
    shift 2
done
[ -f "$rootfs" ] || die "no root filesystem image ($rootfs)"
[ -f "$kernel" ] || die "no kernel image ($kernel)"
DEBUGFS=${DEBUGFS:-debugfs} E2FSCK=${E2FSCK:-e2fsck} RESIZE2FS=${RESIZE2FS:-resize2fs}
MKE2FS=${MKE2FS:-mke2fs} SFDISK=${SFDISK:-sfdisk}

DISK=501760
P1=32 S1=131040 P2=131072 S2=163840 P3=294912 S3=32768 P4=327680 S4=174080
P5=327712 S5=131040 P6=458784 S6=32768
# The old layout's places, for --from-card.
OLD_P1=32 OLD_S1=143328 OLD_P5=342048 OLD_S5=143328
OLD_STATE_OFFSET=41943040 OLD_STATE_KB=30700

rsize=$(wc -c < "$rootfs"); ksize=$(wc -c < "$kernel")
[ "$rsize" -le $((S1 * 512 - 4096)) ] || die "the root filesystem ($rsize bytes) does not fit partitions 1 and 5"
[ "$ksize" -le $((S3 * 512)) ] || die "the kernel ($ksize bytes) does not fit partitions 3 and 6"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# From the old card: the state filesystem, the host key, the FPGA design file.
if [ -n "$oldcard" ]; then
    [ -f "$oldcard" ] || die "no old card image ($oldcard)"
    [ "$(wc -c < "$oldcard")" = $((DISK * 512)) ] || die "$oldcard is not a whole 245 MB card image"
    dd if="$oldcard" of="$work/old-p1.img" bs=512 skip=$OLD_P1 count=$OLD_S1 status=none
    dd if="$oldcard" of="$work/old-p5.img" bs=512 skip=$OLD_P5 count=$OLD_S5 status=none
    if [ -z "$state" ]; then
        dd if="$work/old-p5.img" of="$work/old-state.img" bs=1024 skip=$((OLD_STATE_OFFSET / 1024)) count=$OLD_STATE_KB status=none
        "$DEBUGFS" -R "stats" "$work/old-state.img" 2> /dev/null | grep -q 'Filesystem volume name: *con-ng-state' ||
            die "the old card has no state filesystem at partition 5 + 40 MiB"
        state=$work/old-state.img
    fi
    if [ -z "$fpga" ]; then
        "$DEBUGFS" -R "dump /bin/multi1_rev1.jam $work/multi1_rev1.jam" "$work/old-p1.img" > /dev/null 2>&1
        [ -s "$work/multi1_rev1.jam" ] || die "the old card's bank 1 has no /bin/multi1_rev1.jam"
        fpga=$work/multi1_rev1.jam
    fi
    if [ -z "$hostkey" ]; then
        "$DEBUGFS" -R "dump /etc/ssh/ssh_host_ed25519_key $work/hostkey" "$work/old-p5.img" > /dev/null 2>&1
        "$DEBUGFS" -R "dump /etc/ssh/ssh_host_ed25519_key.pub $work/hostkey.pub" "$work/old-p5.img" > /dev/null 2>&1
        [ -s "$work/hostkey" ] && [ -s "$work/hostkey.pub" ] || die "the old card's bank 2 has no SSH host key"
        hostkey=$work/hostkey
    fi
fi

# debugfs: one command, its errors are failures (debugfs itself exits 0).
dbg() {
    img=$1; shift
    err=$("$DEBUGFS" -w -R "$*" "$img" 2>&1 > /dev/null | grep -v '^debugfs [0-9]') || true
    [ -z "$err" ] || die "debugfs '$*' on $img: $err"
}
# put IMG LOCAL PATH MODE: a file, root's, with that mode (in octal, with its type).
put() {
    "$DEBUGFS" -w -R "rm $3" "$1" > /dev/null 2>&1 || true
    dbg "$1" "write $2 $3"
    dbg "$1" "sif $3 mode $4"
    dbg "$1" "sif $3 uid 0"
    dbg "$1" "sif $3 gid 0"
}

# The root filesystem, with the host key.
cp "$rootfs" "$work/rootfs.ext2"
if [ -n "$hostkey" ]; then
    [ -s "$hostkey" ] && [ -s "$hostkey.pub" ] || die "the host key needs $hostkey and $hostkey.pub"
    put "$work/rootfs.ext2" "$hostkey" /etc/ssh/ssh_host_ed25519_key 0100600
    put "$work/rootfs.ext2" "$hostkey.pub" /etc/ssh/ssh_host_ed25519_key.pub 0100644
fi
"$E2FSCK" -fn "$work/rootfs.ext2" > /dev/null 2>&1 || die "the root filesystem does not check clean after the key went in"

# The state: grown to partition 2, the FPGA design file put on it.
if [ -n "$state" ]; then
    cp "$state" "$work/state.img"
    "$DEBUGFS" -R "stats" "$work/state.img" 2> /dev/null | grep -q 'Filesystem volume name: *con-ng-state' ||
        die "$state is not a state filesystem (label con-ng-state)"
    "$E2FSCK" -fy "$work/state.img" > /dev/null 2>&1 || [ $? -le 1 ] || die "the state filesystem does not check clean"
    truncate -s $((S2 * 512)) "$work/state.img"
    "$RESIZE2FS" "$work/state.img" > /dev/null 2>&1 || die "the state filesystem could not be grown"
else
    truncate -s $((S2 * 512)) "$work/state.img"
    "$MKE2FS" -q -F -b 1024 -L con-ng-state -m 0 "$work/state.img" > /dev/null 2>&1 || die "could not make a state filesystem"
fi
if [ -n "$fpga" ]; then
    [ -s "$fpga" ] || die "no FPGA design file ($fpga)"
    "$DEBUGFS" -R "stat /fpga" "$work/state.img" 2> /dev/null | grep -q 'Type: directory' || dbg "$work/state.img" "mkdir /fpga"
    dbg "$work/state.img" "sif /fpga mode 040755"
    dbg "$work/state.img" "sif /fpga uid 0"
    dbg "$work/state.img" "sif /fpga gid 0"
    put "$work/state.img" "$fpga" /fpga/multi1_rev1.jam 0100644
fi
"$E2FSCK" -fn "$work/state.img" > /dev/null 2>&1 || die "the state filesystem does not check clean"

# The card: the partition table, then each partition.
rm -f "$out"
truncate -s $((DISK * 512)) "$out"
"$SFDISK" --quiet --no-reread --no-tell-kernel "$out" > /dev/null 2>&1 << TABLE || die "sfdisk could not write the partition table"
label: dos
unit: sectors
1 : start=$P1, size=$S1, type=83
2 : start=$P2, size=$S2, type=83
3 : start=$P3, size=$S3, type=83
4 : start=$P4, size=$S4, type=5
5 : start=$P5, size=$S5, type=83
6 : start=$P6, size=$S6, type=83
TABLE
got=$("$SFDISK" -d "$out" 2> /dev/null | sed -n 's/^[^ ]*\([0-9]\) : start= *\([0-9]*\), size= *\([0-9]*\).*/\1 \2 \3/p')
want="1 $P1 $S1
2 $P2 $S2
3 $P3 $S3
4 $P4 $S4
5 $P5 $S5
6 $P6 $S6"
[ "$got" = "$want" ] || die "the partition table came out as: $(echo $got)"
w() { dd if="$1" of="$out" bs=512 seek="$2" conv=notrunc status=none; }
w "$work/rootfs.ext2" $P1
w "$work/state.img" $P2
w "$kernel" $P3
w "$work/rootfs.ext2" $P5
w "$kernel" $P6
echo "made $out: rootfs $rsize bytes in partitions 1 and 5, kernel $ksize bytes in 3 and 6, state $((S2 / 2048)) MiB in 2$( [ -n "$fpga" ] && echo ", FPGA design file on it")$( [ -n "$hostkey" ] && echo ", host key in both banks")"
