#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The whole userland on an emulated card (check A17).
#
# Usage: emu_card_scenario.sh OUT_DIR EMU_KERNEL WORK_DIR
#
# Boots this build's system three times in QEMU with a disk that has the SLC16 card's first
# partition layout (tools/make-test-card.sh: the vendor's systems are ext2, mounted by the
# ext4 driver), and prints "scenario ok" or the first thing that went wrong:
# (Since phase 4 boot 2 goes on: from the card, the one-shot mark of ram-once is set, the
# next start stays in RAM and clears it, and the start after that is from the card again.)
#   1. the card holds a vendor-like system: stay in RAM, bank 1 read-only. Then two ways a
#      system on the card can be bad, each followed by a restart that must end in RAM: a
#      SquashFS image that is whole and carries the marker but whose BusyBox is not a
#      program (ram:unusable), and a transfer that is cut off half-way, which leaves the
#      partition without its first block (ram:unreadable). Then install the system (the
#      SquashFS image) and the kernel with con-update and log in over SSH;
#   2. after a restart the system runs from partition 5, a SquashFS image, read-only, and
#      refuses to overwrite itself;
#   3. with x15.rescue on the command line it stays in RAM, with the unit's SSH host key:
#      the one on the settings (on this layout: in partition 5, after the system's 40 MiB),
#      which the system on the card answers with too. The image carries none.
# The FPGA design file: in these copies of the image the card's has none and the RAM
# system's is a made-up one (tools/emu-login-images.sh). In RAM the loader takes its own
# copy and finds it is not the known design; from the card it finds none and, on this old
# layout, mounts nothing: partition 1 (another bank) is never mounted.
# Afterwards, on the host: partitions 1, 2 and 3 are byte for byte as before, partition 6
# is untouched (this system's kernel no longer fits the old layout), partition 5 starts
# with the system image, byte for byte (nothing was written into it), and the settings
# after it were made with a journal and hold the host key.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 OUT_DIR EMU_KERNEL WORK_DIR" >&2; exit 2; }
out=$1 kernel=$2 work=$3
repo=$(cd "$(dirname "$0")/.." && pwd)
images=$out/images
die() { echo "scenario FAILED: $*"; exit 1; }

mkdir -p "$work"
card=$work/card.img
MKE2FS=${MKE2FS:-$out/host/sbin/mke2fs} sh "$repo/tools/make-test-card.sh" "$card" > /dev/null || die "could not make the test card"

range_hash() { dd if="$card" bs=512 skip="$1" count="$2" status=none | sha256sum | cut -d' ' -f1; }
bank1_and_p2() { echo "$(range_hash 32 143328) $(range_hash 143360 184320) $(range_hash 327680 14336)"; }
before=$(bank1_and_p2)

debugfs=${DEBUGFS:-$out/host/sbin/debugfs}
e2fsck=${E2FSCK:-$out/host/sbin/e2fsck}
# The images let root in nowhere at the console: the scenario logs in as emu, an account
# only copies of them have (tools/emu-login-images.sh). With them comes the same image
# with its BusyBox (init, shell and tools in one) replaced by a text file.
sh "$repo/tools/emu-login-images.sh" "$images" "$work" "$out/host/bin" --broken || die "could not make the copies with a console login"
rootfs=$work/emu-rootfs.squashfs cpio=$work/emu-rootfs.cpio uimage=$images/uImage-uncompressed
rsize=$(stat -c %s "$rootfs"); rsha=$(sha256sum < "$rootfs" | cut -d' ' -f1)
broken=$work/emu-broken.squashfs
bsize=$(stat -c %s "$broken"); bsha=$(sha256sum < "$broken" | cut -d' ' -f1)
# A transfer cut off half-way (whole 4 KiB blocks of the image).
cut=$((rsize / 8192 * 4096))
ksize=$(stat -c %s "$uimage"); ksha=$(sha256sum < "$uimage" | cut -d' ' -f1)

rm -f "$work/key" "$work/key.pub"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$work/key"
pub=$(cut -d' ' -f1,2 "$work/key.pub")
port=$((20000 + $$ % 20000))
ssh_opts="-p $port -i $work/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30"

# This system's kernel fits the old layout's 8 MB kernel partition or not (the card's
# layout of 2026-12-04 has 16 MB): con-update writes it, or refuses it.
if [ "$ksize" -le 8372224 ]; then kfits=yes kline="tail -1" kwant="con-update: written and verified: kernel, $ksize bytes"
else kfits=no kline="grep REFUSED" kwant="con-update: REFUSED: the image is $ksize bytes; partition 6 holds 8372224"; fi

# Expected texts are never part of the command typed before them: the console echoes what
# is typed, and a "<" step would match the echo.
cat > "$work/boot12.script" <<EOS
!login
? init: bank 1 is read-only
? init: root filesystem: ram:not-ours
> echo "ro flags: \$(cat /sys/class/block/sda1/ro)\$(cat /sys/class/block/sda3/ro)"
< ro flags: 11
> r=wrote; dd if=/dev/zero of=/dev/sda1 bs=512 count=1 2>/dev/null || r=refused; echo "bank 1 write: \$r"
< bank 1 write: refused
> echo "fpga status: \$(cat /run/slc-fpga.status)"
< fpga status: fpga: FAILED not the known design file (SHA-256 differs)
> echo "sda1 mounts: \$(grep -c '^/dev/sda1 ' /proc/mounts), mount point: \$(ls -d /run/stock 2>/dev/null | wc -l)"
< sda1 mounts: 0, mount point: 0
> head -c $bsize /dev/sdd | con-update rootfs $bsha 2>&1 | tail -1
< con-update: written and verified: rootfs, $bsize bytes
!reboot
? init: root filesystem: ram:unusable
> head -c $cut /dev/sdb | con-update rootfs $rsha 2>&1 | tail -2
< WRITE FAILED
!reboot
? init: root filesystem: ram:unreadable
> head -c $rsize /dev/sdb | con-update rootfs $rsha 2>&1 | tail -1
< con-update: written and verified: rootfs, $rsize bytes
> mkdir -p /run/con-ng; echo \$((\$(cut -d. -f1 /proc/uptime) + 3000)) > /run/con-ng/no-way-back
> head -c $ksize /dev/sdc | con-update kernel $ksha 2>&1 | $kline
< $kwant
> mkdir -p /root/.ssh; echo '$pub' > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
> i=0; while [ \$i -lt 40 ] && ! ip -4 addr show eth0 | grep -q inet; do sleep 1; i=\$((i+1)); done; echo "addresses: \$(ip -4 addr show eth0 | grep -c inet)"
< addresses: 1
!host ssh -v $ssh_opts root@127.0.0.1 'echo ssh-login-\$((40+2))' > $work/ssh.txt 2>&1 && grep -q 'ssh-login-42' $work/ssh.txt && grep -q 'remote software version OpenSSH_10.6' $work/ssh.txt && grep -q 'cipher: aes256-ctr MAC: hmac-sha2-256-etm@openssh.com' $work/ssh.txt
!reboot
? init: root filesystem: card
> echo "mode: \$(cat /dev/con-ng-root-mode)"
< mode: card
> grep ' / ' /proc/mounts
< /dev/sda5 / squashfs ro
> echo "fpga status: \$(cat /run/slc-fpga.status)"
< fpga status: fpga: FAILED no design file in the system (and none kept on this card's layout)
> echo "sda1 mounts: \$(grep -c '^/dev/sda1 ' /proc/mounts), mount point: \$(ls -d /run/stock 2>/dev/null | wc -l)"
< sda1 mounts: 0, mount point: 0
> head -c $rsize /dev/sdb | con-update rootfs $rsha 2>&1 | grep REFUSED
< con-update: REFUSED: the system is running from partition 5
> echo "marker: \$(wc -c < /etc/con-ng-root) bytes"
> /usr/lib/con-ng/ram-once check /dev/sda5; echo "mark before: \$?"
< mark before: 1
> /usr/lib/con-ng/ram-once set /dev/sda5; echo "mark set: \$?"
< mark set: 0
!reboot
? init: root filesystem: ram:requested
> /usr/lib/con-ng/ram-once check /dev/sda5; echo "mark after the start: \$?"
< mark after the start: 1
> echo "mode: \$(cat /dev/con-ng-root-mode)"
< mode: ram:requested
> sleep 100 # (a start is good once all has answered for a minute; only then boot-confirm speaks)
? boot-confirm: not confirmed: no boot record
!reboot
? init: root filesystem: card
EOS
cat > "$work/boot3.script" <<EOS
!login
? init: root filesystem: ram:requested
> echo "mode: \$(cat /dev/con-ng-root-mode)"
< mode: ram:requested
> echo "fpga status: \$(cat /run/slc-fpga.status)"
< fpga status: fpga: FAILED not the known design file (SHA-256 differs)
> echo "sda1 mounts: \$(grep -c '^/dev/sda1 ' /proc/mounts), mount point: \$(ls -d /run/stock 2>/dev/null | wc -l)"
< sda1 mounts: 0, mount point: 0
EOS

python3 -I "$repo/tools/emu-boot.py" "$kernel" "$cpio" "$work/boot12.log" 1800 --user emu \
    --disk "$card" --source "$rootfs" --source "$uimage" --source "$broken" --ssh-port "$port" --script "$work/boot12.script" ||
    die "boots 1 and 2 (log: $work/boot12.log)"
python3 -I "$repo/tools/emu-boot.py" "$kernel" "$cpio" "$work/boot3.log" 400 --user emu \
    --disk "$card" --append x15.rescue --script "$work/boot3.script" ||
    die "boot 3 with x15.rescue (log: $work/boot3.log)"

# The host key: boot 2 runs from the card with the unit's key, which is on the settings (the
# image has none, and con-update puts none in); boot 3, in RAM, must answer with the same.
key_of() { grep -a 'sshd: host key ' "$1" | tail -1 | grep -o 'SHA256:[A-Za-z0-9+/]*'; }
k2=$(key_of "$work/boot12.log") || die "no host key line in boot 2"
k3=$(key_of "$work/boot3.log") || die "no host key line in boot 3"
[ "$k2" = "$k3" ] || die "host key in RAM ($k3) is not the one the system on the card answered with ($k2)"
[ "$(grep -ac 'sshd: host key ' "$work/boot12.log")" -ge 2 ] || die "expected a host key line for each of boots 1 and 2"

[ "$(bank1_and_p2)" = "$before" ] || die "partition 1, 2 or 3 of the card changed"
# This system's kernel no longer fits the old layout's 8 MB kernel partition (the card's
# layout of 2026-12-04 has 16 MB): con-update refused it above, and partition 6 is as made.
if [ "$kfits" = yes ]; then
    got=$(dd if="$card" bs=512 skip=485408 count=16352 status=none | head -c "$ksize" | sha256sum | cut -d' ' -f1)
    [ "$got" = "$ksha" ] || die "partition 6 does not start with the kernel image"
else
    [ "$(dd if="$card" bs=512 skip=485408 count=16352 status=none | tr -d '\0' | wc -c)" = 0 ] ||
        die "partition 6 was written although the kernel does not fit it"
fi
# Partition 5: the system image as it was sent (it carries the marker), and after its 40 MiB
# the settings, made by the unit with a journal (ext2's features and has_journal), holding
# the host key the unit answered with. (A copy is checked first: that replays its journal.)
[ "$(dd if="$card" bs=512 skip=342048 count=143328 status=none | head -c "$rsize" | sha256sum | cut -d' ' -f1)" = "$rsha" ] ||
    die "partition 5 does not start with the system image as it was sent"
"$out/host/bin/unsquashfs" -cat "$rootfs" etc/con-ng-root 2> /dev/null | grep -q . || die "the system image has no /etc/con-ng-root"
dd if="$card" of="$work/settings.img" bs=1024 skip=$((342048 / 2 + 40960)) count=30700 status=none
"$e2fsck" -fy "$work/settings.img" > /dev/null 2>&1 || [ $? -le 1 ] || die "the settings in partition 5 do not check clean"
stats=$("$debugfs" -R stats "$work/settings.img" 2> /dev/null)
echo "$stats" | grep -q 'Filesystem volume name: *con-ng-state' || die "no settings filesystem after the system in partition 5"
feat=$(echo "$stats" | sed -n 's/^Filesystem features: *//p')
case " $feat " in *" has_journal "*) ;; *) die "the settings the unit made have no journal (features: $feat)" ;; esac
for f in $feat; do
    case "$f" in
    has_journal | ext_attr | resize_inode | dir_index | filetype | sparse_super | large_file) ;;
    *) die "the settings the unit made have the feature $f (features: $feat)" ;;
    esac
done
"$debugfs" -R "dump /ssh/ssh_host_ed25519_key.pub $work/settings-key.pub" "$work/settings.img" > /dev/null 2>&1
[ "$(ssh-keygen -lf "$work/settings-key.pub" 2> /dev/null | awk '{print $2}')" = "$k3" ] ||
    die "the host key on the settings is not the one the unit answered with ($k3)"
rm -f "$work/settings.img" "$work/settings-key.pub" "$broken"
echo "scenario ok"
