#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Take an image from the build VM and put it on the SLC16, from the workstation.
#
# Usage: slc-push.sh kernel UNIT            uImage-uncompressed -> partition 6 (con-update)
#        slc-push.sh rootfs UNIT            rootfs.squashfs -> partition 5 (con-update); the
#                                           unit must not be running from it (RAM, or bank 1)
#        slc-push.sh kernel1|rootfs1 UNIT   the same to bank 1 (partitions 3 and 1), on a card
#                                           with this system on both banks: the deliberate
#                                           "last known good" copy
#        slc-push.sh ram UNIT               restart the unit through the boot loader into
#                                           its copy in RAM, once (no image is sent)
#        slc-push.sh kexec [--rescue] UNIT  vmlinux -> RAM, and start it with kexec;
#                                           --rescue adds x15.rescue (stay in RAM)
#
# To install a build: kernel1 and rootfs1 on a unit running bank 2 (or kernel and rootfs on one
# running bank 1), then "con-update boot 1" (or 2) and "con-power restart" on the unit. con-update
# refuses while the unit's start is not confirmed, and refuses the bank it runs from: with one
# bank only, ram, then rootfs, then "con-update no-way-back" on the unit, then kernel. kexec tries a
# kernel without writing the card, but on 2026-12-02 two kexec starts in nine failed and one
# left the unit hung until it was switched off and on: do not use it with nobody at the unit. A kernel tried
# that way is not the bank's own: boot-confirm takes the start for the boot loader's mixed one and restarts the unit
# after about a minute, unless someone is on its serial console or an administrator's SSH shell is open.
#
# kexec-tools wants a device tree for the next kernel and this kernel has none to copy, so
# it is given the empty one that is in the image (/usr/lib/con-ng/kexec-empty.dtb).
#
# UNIT is the unit's address. The images are the build VM's /srv/slc16/out/images, and they
# must be the ones built from this tree's HEAD. The data goes VM -> here -> unit; its hash
# is taken on the VM and checked on the unit.
#
# CON_NG_VM names the VM (user@host), as for tools/vm.sh (also from local/site.env). For tests, CON_NG_VM_CMD and
# CON_NG_UNIT_CMD replace the two ssh commands; each gets the remote command as one argument.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$here/local/site.env" ] && . "$here/local/site.env"
VM=${CON_NG_VM:-}
IMAGES=/srv/slc16/out/images

usage() { sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
refuse() { echo "slc-push: REFUSED: $*" >&2; exit 1; }

kind=${1:-}
[ -n "$kind" ] || usage
shift
extra=
if [ "$kind" = kexec ] && [ "${1:-}" = --rescue ]; then extra=" x15.rescue"; shift; fi
[ $# -eq 1 ] || usage
UNIT=$1
case "$kind" in
kernel | kernel1) file=uImage-uncompressed ;;
rootfs | rootfs1) file=rootfs.squashfs ;;
kexec) file=vmlinux ;;
ram) file= ;;
*) usage ;;
esac

vm() {
    if [ -n "${CON_NG_VM_CMD:-}" ]; then "$CON_NG_VM_CMD" "$1"
    elif [ -n "$VM" ]; then ssh -o BatchMode=yes "$VM" "$1"
    else refuse "set CON_NG_VM to the build VM (user@host), or put it in local/site.env"; fi
}
unit() {
    if [ -n "${CON_NG_UNIT_CMD:-}" ]; then
        "$CON_NG_UNIT_CMD" "$1"
    else
        mkdir -p "$here/logs"
        ssh -i "$HOME/.ssh/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 \
            -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$here/logs/known_hosts_unit" \
            "root@$UNIT" "$1"
    fi
}

if [ "$kind" = ram ]; then
    # Mark the running bank's partition (beyond the filesystem: nothing of it is touched)
    # and restart. The start script honours the mark once and clears it.
    unit 'p=/dev/sda5; grep -qw x15.bank=1 /proc/cmdline && p=/dev/sda1; /usr/lib/con-ng/ram-once set $p && echo marked' | grep -qx marked ||
        refuse "the unit could not set the mark (does its system have /usr/lib/con-ng/ram-once?)"
    # Detached, so that this connection ends before the unit does.
    unit "(sleep 2; reboot) > /dev/null 2>&1 < /dev/null &"
    echo "slc-push: the unit is restarting into its copy in RAM"
    exit 0
fi

# The images are from this tree.
# (A tree deployed to the VM by tools/vm.sh is not a git checkout; it names its commit in
# .deployed-commit.)
want=$(git -C "$here" rev-parse HEAD 2> /dev/null || cat "$here/.deployed-commit" 2> /dev/null) ||
    refuse "cannot tell which commit this tree is"
got=$(vm "cat $IMAGES/deployed-commit") || refuse "cannot read $IMAGES/deployed-commit on the build VM"
[ "$got" = "$want" ] || refuse "the VM's images are from commit $got; this tree is at $want (build first)"

case "$kind" in
kernel | kernel1)
    vm "python3 -I /srv/slc16/src/tools/uimage_info.py $IMAGES/$file" > /dev/null ||
        refuse "$file on the VM is not a valid uImage"
    ;;
rootfs | rootfs1)
    # Not the root filesystem the unit runs from: its bank's (x15.bank=1: partition 1).
    mode=$(unit "cat /dev/con-ng-root-mode") || refuse "cannot ask the unit how it is running"
    if [ "$mode" = card ]; then
        bank=2
        [ "$(unit "grep -qw x15.bank=1 /proc/cmdline && echo bank1" || true)" = bank1 ] && bank=1
        [ "$kind/$bank" != rootfs/2 ] && [ "$kind/$bank" != rootfs1/1 ] ||
            refuse "the unit is running from that root filesystem (bank $bank); start its copy in RAM first: $0 ram $UNIT"
    fi
    ;;
esac

sha=$(vm "sha256sum $IMAGES/$file" | cut -d' ' -f1)
[ "${#sha}" -eq 64 ] || refuse "no SHA-256 of $file from the VM"
echo "slc-push: $file, sha256 $sha"

if [ "$kind" = kexec ]; then
    vm "cat $IMAGES/$file" |
        unit "cat > /tmp/vmlinux && [ \"\$(sha256sum < /tmp/vmlinux | cut -d' ' -f1)\" = $sha ] && kexec -l /tmp/vmlinux --dtb=/usr/lib/con-ng/kexec-empty.dtb --command-line=\"console=ttyS1,9600 \$(grep -o 'x15.bank=[12]' /proc/cmdline)$extra\" && echo loaded" |
        grep -qx loaded || refuse "the unit did not load the kernel (transfer, hash or kexec -l failed)"
    # Detached, so that this connection ends before the unit does.
    # The network ports go down first. Their driver does not stop its receiver when the kernel
    # hands over, and a frame arriving then is written into memory the next kernel is using
    # (one start in six died in its first 50 ms on 2026-12-02 before this was added; the cause
    # was not proven, this is the precaution for the likeliest one).
    unit "(sleep 2; ip link set eth0 down; ip link set eth1 down; kexec -e) > /dev/null 2>&1 < /dev/null &"
    echo "slc-push: the unit is starting the new kernel"
else
    # con-update, or con-ng-update on a unit that still runs a system from before the
    # commands were renamed (2026-12-03): the copy in RAM is the system the unit ran.
    vm "cat $IMAGES/$file" | unit "u=con-update; command -v \$u > /dev/null || u=con-ng-update; \$u $kind $sha"
fi
