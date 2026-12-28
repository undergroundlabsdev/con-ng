#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# e2fsprogs: mke2fs, e2fsck, tune2fs, resize2fs and dumpe2fs stay (with the names that are links
# to them); the programs nobody runs go (228 kB).
set -eu
t=${1:?target directory}
[ -x "$t/sbin/mke2fs" ] || exit 0

for p in mke2fs e2fsck tune2fs resize2fs dumpe2fs; do
    [ -x "$t/sbin/$p" ] || { echo "40-e2fsprogs: no /sbin/$p" >&2; exit 1; }
done
for p in badblocks e2freefrag e2undo e4crypt e4defrag filefrag logsave mklost+found e2image debugfs; do
    rm -f "$t/sbin/$p" "$t/usr/sbin/$p"
done
rm -f "$t/bin/chattr" "$t/bin/lsattr" "$t"/usr/lib/libss.so* "$t/usr/bin/compile_et" "$t/usr/bin/mk_cmds"
rm -rf "$t/usr/share/et" "$t/usr/share/ss"
