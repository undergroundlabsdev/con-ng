#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The installer's system holds only what the install uses: of util-linux's tools sfdisk, of
# e2fsprogs mke2fs, e2fsck and debugfs; BusyBox gives the rest.
set -eu
t=$1
for d in bin sbin usr/bin usr/sbin; do
    for f in blkdiscard blkid blockdev chcpu choom col colcrt colrm column ctrlaltdel dmesg fdisk \
        fincore findfs findmnt flock fsfreeze fstrim getopt hexdump ipcmk isosize ldattach look lsblk \
        lscpu lsipc lslocks lsns mcookie mkfs mkswap namei prlimit readprofile renice rev rtcwake script \
        scriptlive scriptreplay setarch setsid swaplabel swapoff swapon uuidgen uuidparse whereis wipefs \
        linux32 linux64 uname26 mips mips32 mips64 \
        badblocks chattr compile_et dumpe2fs e2freefrag e2label e2mmpstatus e2scrub e2scrub_all e2undo \
        e4crypt e4defrag filefrag fsck fsck.ext2 fsck.ext3 fsck.ext4 logsave lsattr mk_cmds mke2fs.ext3 \
        mkfs.ext2 mkfs.ext3 mkfs.ext4 mklost+found resize2fs tune2fs uuidd; do
        # BusyBox's own applets are links to it: only util-linux's and e2fsprogs' files go
        [ -f "$t/$d/$f" ] && [ ! -L "$t/$d/$f" ] && rm -f "$t/$d/$f"
    done
done
rm -rf "$t/usr/share/locale" "$t/usr/share/man" "$t/usr/share/bash-completion"
exit 0
