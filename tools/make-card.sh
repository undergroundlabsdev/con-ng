#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make a whole card image for the SLC16's internal CF card (245 MB, 501,760 sectors) with
# the layout of 2026-12-04: this system on both banks, the state on a partition of its own.
#
#   partition 1   bank 1 system            sector 32,      131,040 sectors (64 MiB less 16 KiB)
#   partition 2   settings (con-ng-state)  sector 131072,  163,840 sectors (80 MiB)
#   partition 3   bank 1 kernel            sector 294912,  32,768 sectors (16 MiB)
#   partition 4   extended, to the end     sector 327680
#   partition 5   bank 2 system            sector 327712,  131,040 sectors
#   partition 6   bank 2 kernel            sector 458784,  32,768 sectors
#
# The stock boot loader starts a bank by partition number (kernel 3 or 6, root 1 or 5), not
# by place or size, so it starts either bank of this layout unchanged. The spacing is the
# stock table's: partition 1 at sector 32, each logical partition 32 sectors into its part.
#
# Usage: make-card.sh OUT.img --rootfs ROOTFS.squashfs --kernel uImage
#            [--from-card OLD.img] [--state STATE.img] [--fpga FILE] [--hostkey KEY]
#
#   --rootfs      the system: the build's SquashFS image (images/rootfs.squashfs), written
#                 to partitions 1 and 5 as it is
#   --from-card   a card image with the old layout (stock bank 1, the settings in partition
#                 5 after 40 MiB): the settings, the SSH host key and the FPGA design file
#                 are taken from it, unless given on their own
#   --state       a settings filesystem (label con-ng-state; ext2, or ext4 with a journal),
#                 grown to fill partition 2; none: a new, empty one
#   --fpga        the FPGA design file, put on the settings as fpga/multi1_rev1.jam (the
#                 stock firmware's file: it is not in this project, it comes from the
#                 unit's card)
#   --hostkey     the SSH host key (KEY and KEY.pub), put on the settings as
#                 ssh/ssh_host_ed25519_key and .pub, where the unit keeps it; none: the
#                 key the settings carry already, else the system makes one at its first
#                 start
#
# Both systems are the same image, and nothing is written into it: a SquashFS image cannot
# be changed, and the unit keeps nothing of its own there. The host key and the FPGA design
# file are on the settings only. A new settings filesystem is made with a journal (ext2's
# features and has_journal, nothing else: a system of before 2026-12-09 still mounts it); one
# given or carried over from an old card is kept as it is, and the unit adds the journal at
# its first start. Nothing here needs root: the settings filesystem is changed with debugfs,
# and the files put in are made root's.
# DEBUGFS, E2FSCK, RESIZE2FS, MKE2FS and SFDISK name the tools (the build's host tools).
set -eu
umask 077 # the image holds the unit's private key and the users' password hashes

die() { echo "make-card: $*" >&2; exit 1; }
[ $# -ge 1 ] || die "usage: make-card.sh OUT.img --rootfs ROOTFS.squashfs --kernel uImage [--from-card OLD.img] [--state STATE.img] [--fpga FILE] [--hostkey KEY]"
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
[ -f "$rootfs" ] || die "no system image ($rootfs)"
[ "$(head -c 4 "$rootfs" | tr -d '\000')" = hsqs ] || die "$rootfs is not a SquashFS image (the system is images/rootfs.squashfs)"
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
[ "$rsize" -le $((S1 * 512 - 4096)) ] || die "the system image ($rsize bytes) does not fit partitions 1 and 5 (their last 4 KiB are kept free)"
[ "$ksize" -le $((S3 * 512)) ] || die "the kernel ($ksize bytes) does not fit partitions 3 and 6"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# From the old card: the settings filesystem, the host key, the FPGA design file.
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
    # The host key: the unit's is on its settings (ssh/), and stays there with them. Only
    # where the settings carry none (or other settings were given) is the copy in the old
    # card's bank 2 taken: an ext2 system image of before 2026-12-09 carries one.
    if [ -z "$hostkey" ] && ! "$DEBUGFS" -R "stat /ssh/ssh_host_ed25519_key" "$state" 2> /dev/null | grep -q 'Type: regular'; then
        "$DEBUGFS" -R "dump /etc/ssh/ssh_host_ed25519_key $work/hostkey" "$work/old-p5.img" > /dev/null 2>&1
        "$DEBUGFS" -R "dump /etc/ssh/ssh_host_ed25519_key.pub $work/hostkey.pub" "$work/old-p5.img" > /dev/null 2>&1
        [ -s "$work/hostkey" ] && [ -s "$work/hostkey.pub" ] || die "the old card has no SSH host key, on its settings or in bank 2"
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

# putdir IMG PATH MODE: a directory (made if it is not there), root's, with that mode.
putdir() {
    "$DEBUGFS" -R "stat $2" "$1" 2> /dev/null | grep -q 'Type: directory' || dbg "$1" "mkdir $2"
    dbg "$1" "sif $2 mode $3"
    dbg "$1" "sif $2 uid 0"
    dbg "$1" "sif $2 gid 0"
}
features() { "$DEBUGFS" -R "stats" "$1" 2> /dev/null | sed -n 's/^Filesystem features: *//p'; }

# The settings: one given is grown to partition 2 and otherwise kept as it is; a new one is
# made with a journal.
if [ -n "$state" ]; then
    cp "$state" "$work/state.img"
    "$DEBUGFS" -R "stats" "$work/state.img" 2> /dev/null | grep -q 'Filesystem volume name: *con-ng-state' ||
        die "$state is not a settings filesystem (label con-ng-state)"
    "$E2FSCK" -fy "$work/state.img" > /dev/null 2>&1 || [ $? -le 1 ] || die "the settings filesystem does not check clean"
    truncate -s $((S2 * 512)) "$work/state.img"
    "$RESIZE2FS" "$work/state.img" > /dev/null 2>&1 || die "the settings filesystem could not be grown"
    journal=
    case " $(features "$work/state.img") " in *" has_journal "*) ;; *) journal=", no journal yet (the unit adds it at its first start)" ;; esac
else
    truncate -s $((S2 * 512)) "$work/state.img"
    "$MKE2FS" -q -F -j -b 1024 -L con-ng-state -m 0 "$work/state.img" > /dev/null 2>&1 || die "could not make a settings filesystem"
    # ext2's features and the journal, nothing else: a mke2fs whose settings add more (or
    # that takes -j and makes no journal) must not pass.
    got=$(features "$work/state.img")
    case " $got " in *" has_journal "*) ;; *) die "the new settings filesystem has no journal (features: $got)" ;; esac
    for f in $got; do
        case "$f" in
        has_journal | ext_attr | resize_inode | dir_index | filetype | sparse_super | large_file) ;;
        *) die "the new settings filesystem has the feature $f: a system of before could not mount it (features: $got)" ;;
        esac
    done
    journal=", with a journal"
fi
if [ -n "$fpga" ]; then
    [ -s "$fpga" ] || die "no FPGA design file ($fpga)"
    putdir "$work/state.img" /fpga 040755
    put "$work/state.img" "$fpga" /fpga/multi1_rev1.jam 0100644
fi
# The host key, where the unit keeps it (sshd's start script: ssh/ on the settings, the
# directory root's alone).
if [ -n "$hostkey" ]; then
    [ -s "$hostkey" ] && [ -s "$hostkey.pub" ] || die "the host key needs $hostkey and $hostkey.pub"
    putdir "$work/state.img" /ssh 040700
    put "$work/state.img" "$hostkey" /ssh/ssh_host_ed25519_key 0100600
    put "$work/state.img" "$hostkey.pub" /ssh/ssh_host_ed25519_key.pub 0100644
    keynote=", host key on the settings"
elif "$DEBUGFS" -R "stat /ssh/ssh_host_ed25519_key" "$work/state.img" 2> /dev/null | grep -q 'Type: regular'; then
    keynote=", the settings' own host key kept"
else
    keynote=", no host key (the system makes one at its first start)"
fi
"$E2FSCK" -fn "$work/state.img" > /dev/null 2>&1 || die "the settings filesystem does not check clean"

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
# (Runs of zeros are not written: the card image is new, and stays a sparse file.)
w() { dd if="$1" of="$out" bs=512 seek="$2" conv=notrunc,sparse status=none; }
w "$rootfs" $P1
w "$work/state.img" $P2
w "$kernel" $P3
w "$rootfs" $P5
w "$kernel" $P6
echo "made $out: system $rsize bytes in partitions 1 and 5, kernel $ksize bytes in 3 and 6, settings $((S2 / 2048)) MiB in 2$journal$( [ -n "$fpga" ] && echo ", FPGA design file on it")$keynote"
