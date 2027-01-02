#!/bin/sh
# S97test, in the rehearsal's own images only: runs what vm.sh's CMD says, in /root as at an SSH login. (The disk of 64 KB.)
[ "$1" = start ] || exit 0
for d in vda vdb vdc; do
    [ "$(cat /sys/class/block/$d/size 2>/dev/null)" = 128 ] || continue
    tr -d '\0' < /dev/$d > /tmp/hook
    (export OPS=/sys/module/block2mtd/parameters/ops; cd /root || echo "BAD: no /root"; sh /tmp/hook > /dev/ttyAMA0 2>&1) &
    break
done
exit 0
