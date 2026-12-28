#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The unit's own con-devtls (mipsel, soft float) on a MIPS32 release 1 kernel in emulation, with the memory
# of an SLC16: started as root as console-sync starts it, with four screens open at a VNC device with a
# certificate (x509-none): its account and rights, what it does without, its end, and its memory.
#   [KIND=rdp] emu_screens.sh PROGRAM GOTEST VMLINUX TARGET
# KIND=rdp: at an RDP server, three screens with NLA and the fourth without; vnc if not given.
# GOTEST: internal/screens' tests for the unit (GOOS=linux GOARCH=mipsle GOMIPS=softfloat go test -c);
# TARGET: an SLC image's target tree, for BusyBox and the libraries. On the build VM; some minutes. The
# device is a program that qemu runs for each connection: nothing listens. Prints PASS at the end.
set -u
prog=$1 gotest=$2 kernel=$3 target=$4 kind=${KIND:-vnc}
here=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'rm -rf "${W:?}"' EXIT
r=$W/root
mkdir -p "$r/bin" "$r/lib" "$r/proc" "$r/sys" "$r/dev" "$r/etc" "$r/run" "$r/tmp"
cp "$target/bin/busybox" "$r/bin/"
cp "$prog" "$r/bin/con-devtls"
cp "$gotest" "$r/bin/screens.test"
for d in lib usr/lib; do cp -P "$target/$d"/ld-musl* "$target/$d"/libc.so* "$target/$d"/libpam.so* "$target/$d"/libpam_misc.so* "$target/$d"/libssl.so* "$target/$d"/libcrypto.so* "$target/$d"/libatomic.so* "$r/lib/" 2> /dev/null; done
printf 'root:x:0:0::/:/bin/false\nconsoled:x:101:102::/:/bin/false\ncondev:x:107:107::/:/bin/false\n' > "$r/etc/passwd"
printf 'root:x:0:\nconsole:x:102:\ncondev:x:107:\n' > "$r/etc/group"
key='ec -pkeyopt ec_paramgen_curve:P-384'
[ $kind = rdp ] && key=rsa:2048 # as Windows makes it
openssl req -x509 -newkey $key -nodes -keyout "$W/key" -out "$W/cert" -days 30 -subj /CN=desk 2> /dev/null
cat > "$r/init" <<'INIT'
#!/bin/busybox sh
b=/bin/busybox
$b mount -t proc proc /proc; $b mount -t sysfs sysfs /sys; $b mount -t devtmpfs dev /dev
exec > /dev/ttyS0 2>&1 < /dev/null
$b date -s "$($b sed 's/.*now=\([0-9]*\).*/@\1/' /proc/cmdline)" > /dev/null
$b ip link set lo up; $b ip link set eth0 up; $b ip addr add 10.0.2.15/24 dev eth0
$b mkdir -p /run/devtls /run/t; $b chgrp 102 /run/devtls; $b chmod 0750 /run/devtls; $b chmod 1777 /tmp /run/t
memory() {
    $b sleep 3; echo 3 > /proc/sys/vm/drop_caches
    echo "MEMORY $1 $($b grep -E 'MemFree|MemAvailable' /proc/meminfo | $b tr -s ' \n' ' ') service $($b grep RssAnon /proc/$t/status)"
    for p in $($b pidof con-devtls); do echo "PROCESS $1 $($b tr '\0' ' ' < /proc/$p/cmdline | $b cut -c1-20) $($b grep -E '^(Uid|VmRSS|RssAnon|RssFile|VmData):' /proc/$p/status | $b tr -s '\t \n' ' ')"; done
}
CON_NG_SCREENS_TEST="/run/devtls/dev.sock 10.0.2.100 5900 KIND" $b start-stop-daemon --start --chuid consoled:console --exec /bin/screens.test -- -test.run TestWithTheProgram -test.v -test.timeout 20m > /run/out 2>&1 &
t=$!
$b sleep 5
memory before
/bin/con-devtls -socket /run/devtls/dev.sock -service-user consoled -user condev < /dev/null &
d=$!
n=0
while [ $n -le 4 ]; do
    until $b grep -q "^STEP $n" /run/out; do $b kill -0 $t 2> /dev/null || break 2; $b sleep 1; done
    memory $n
    if [ $n = 1 ]; then
        for p in $($b pidof con-devtls); do echo "RIGHTS $($b grep -E '^(Uid|Gid|Groups|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$p/status | $b tr -s '\t \n' ' ') core=$($b awk '/core/{print $5}' /proc/$p/limits) data=$($b awk '/data size/{print $4}' /proc/$p/limits) oom=$($b cat /proc/$p/oom_score_adj)"; done
        echo "SOCKET $($b ls -ln /run/devtls/dev.sock)"
    fi
    if [ $n = 4 ]; then $b kill $d; $b sleep 2; echo "LEFT $($b pidof con-devtls | $b wc -w)"; fi
    : > /run/t/$n; $b chown consoled /run/t/$n
    n=$((n + 1))
done
wait $t; echo "TEST $?"
$b cat /run/out
$b poweroff -f
INIT
sed -i "s/5900 KIND/5900 $kind/" "$r/init"
chmod 755 "$r/init"
(cd "$r" && find . | cpio -o -H newc --quiet --owner 0:0) > "$W/initramfs"
timeout 1200 qemu-system-mipsel -M malta -cpu 4Kc -m 128 -kernel "$kernel" -initrd "$W/initramfs" \
    -append "console=ttyS0 rdinit=/init quiet panic=1 now=$(date +%s)" -display none -no-reboot -monitor none -serial stdio \
    -netdev "user,id=n,restrict=on,guestfwd=tcp:10.0.2.100:5900-cmd:python3 -I $here/emu_screens_device.py $W/cert $W/key $kind" \
    -device pcnet,netdev=n < /dev/null | tr -d '\r' > "$W/out"
cat "$W/out"
rc=0
want() { if grep -Eq "$1" "$W/out"; then echo "ok: $2"; else echo "FAIL: $2"; rc=1; fi; }
want '^RIGHTS Uid: 107 107 107 107 Gid: 107 107 107 107 Groups: CapPrm: 0+ CapEff: 0+ .*NoNewPrivs: 1 .*core=0 data=8388608 oom=600' "it runs as its account, with its limits"
[ "$(grep -c '^RIGHTS' "$W/out")" = 2 ] && ! grep '^RIGHTS' "$W/out" | grep -vq 'Uid: 107 107 107 107' && echo "ok: its child too" || { echo "FAIL: its child too"; rc=1; }
want '^SOCKET s.* 0 +0 ' "its socket was made by root"
want '^LOOPBACK .*[a-z]' "an address of the unit is refused"
[ "$(grep -c '^OPENED' "$W/out")" = 4 ] && echo "ok: four screens" || { echo "FAIL: four screens"; rc=1; }
[ "$(grep '^PROCESS 4 ' "$W/out" | grep -c 'con-devtls screen')" = 4 ] && echo "ok: a process for each" || { echo "FAIL: a process for each"; rc=1; }
want '^LEFT 0$' "its end is its children's"
want '^TEST 0$' "the service's side is content"
[ $rc = 0 ] && echo PASS
exit $rc
