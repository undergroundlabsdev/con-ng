#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The unit's own con-neighbours (mipsel, soft float) on a MIPS32 release 1 kernel in emulation:
# two network cards on one wire inside qemu (none reaches the host), LLDP sent on eth0 and CDP on eth1,
# each heard on the other; its rights and its memory; and with 64 MB it stays off.
#   emu_neighbours.sh PROGRAM VMLINUX TARGET   (TARGET: an SLC image's target tree, for BusyBox)
# On the build VM; about a minute. Prints PASS at the end.
set -u
prog=$1 kernel=$2 target=$3
W=$(mktemp -d)
trap 'rm -rf "${W:?}"' EXIT
r=$W/root
mkdir -p "$r/bin" "$r/lib" "$r/proc" "$r/sys" "$r/dev" "$r/etc" "$r/run"
cp "$target/bin/busybox" "$r/bin/"
cp "$prog" "$r/bin/con-neighbours"
for d in lib usr/lib; do cp -P "$target/$d"/ld-musl* "$target/$d"/libc.so* "$target/$d"/libpam.so* "$target/$d"/libpam_misc.so* "$r/lib/" 2> /dev/null; done
echo 'con-neigh:x:105:105::/:/bin/false' > "$r/etc/passwd"
cat > "$r/init" <<'INIT'
#!/bin/busybox sh
b=/bin/busybox
$b mount -t proc proc /proc; $b mount -t sysfs sysfs /sys; $b mount -t devtmpfs dev /dev
exec > /dev/ttyS0 2>&1 < /dev/null
$b hostname unit-7
$b grep MemTotal /proc/meminfo
$b mkdir /run/n; $b mount -t tmpfs -o size=256k,mode=0750 tmpfs /run/n; $b chown 105:105 /run/n
$b ip link set eth0 up; $b ip link set eth1 up; $b ip addr add 192.0.2.10/24 dev eth0
/bin/con-neighbours -user con-neigh -dir /run/n -listen eth0,eth1 -lldp eth0 -cdp eth1 -model "Lantronix SLC16" &
p=$!
$b sleep 12
echo "FILE $($b cat /run/n/neighbours.json)"
$b grep -E '^(Uid|Groups|CapPrm|CapEff|NoNewPrivs|VmRSS|RssAnon|RssFile|Threads|VmData):' /proc/$p/status
echo "CPU $($b cut -d' ' -f14,15 /proc/$p/stat)"
echo "ROOT $($b readlink /proc/$p/root)"
$b kill $p; wait $p; echo "ENDED $? $($b ls -A /run/n | $b wc -l)"
$b poweroff -f
INIT
chmod 755 "$r/init"
(cd "$r" && find . | cpio -o -H newc --quiet --owner 0:0) > "$W/initramfs"
boot() {
    timeout 180 qemu-system-mipsel -M malta -cpu 4Kc -m "$1" -kernel "$kernel" -initrd "$W/initramfs" \
        -append "console=ttyS0 rdinit=/init quiet panic=1" -display none -no-reboot -monitor none -serial stdio \
        -netdev hubport,id=a,hubid=0 -device pcnet,netdev=a,mac=52:54:00:00:00:10 \
        -netdev hubport,id=b,hubid=0 -device pcnet,netdev=b,mac=52:54:00:00:00:11 < /dev/null | tr -d '\r' > "$W/out"
}
rc=0
want() { if grep -Eq "$1" "$W/out"; then echo "ok: $2"; else echo "FAIL: $2"; rc=1; fi; }
boot 128
cat "$W/out"
want '"port":"eth1","more":0,"neighbours":\[\{"proto":"LLDP","mac":"52:54:00:00:00:10","name":"unit-7","port":"eth0"' "LLDP sent on eth0 is heard on eth1"
want '"port":"eth0","more":0,"neighbours":\[\{"proto":"CDP","mac":"52:54:00:00:00:11","name":"unit-7","port":"eth1"' "CDP sent on eth1 is heard on eth0"
want '^Uid:.105.105.105.105' "it runs as its account"
want '^CapPrm:.0+$' "with no rights"
want '^NoNewPrivs:.1' "and no way to more"
want '^ROOT /run/n$' "in its folder"
want '^ENDED 0 0$' "it ends well and leaves nothing"
boot 64
want 'too little memory' "with 64 MB it stays off"
grep MemTotal "$W/out"
[ $rc = 0 ] && echo PASS
exit $rc
