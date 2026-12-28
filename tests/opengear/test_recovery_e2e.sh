#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear's recovery file server end to end, on the build VM (make opengear-recovery-e2e;
# as root by sudo -n): the image's own programs and start scripts (S50sshd, S60lighttpd,
# S70console, with con-consoled, lighttpd, sshd and con-recovery) under qemu-user, in a chroot
# of a copy of the target tree, with network, mount, process and host name namespaces of its
# own; the internal USB drive is a loop device of a sparse 16 GiB file, partitioned and mounted
# as con-usb does; a second network namespace holds the devices and browsers (on the factory settings' networks: eth0
# 192.168.0.1/24, eth1 192.168.250.1/24). Only the partition's making is a native program (qemu-user
# does not pass on that ioctl). Checked: the web UI's setting, files by the web (a large upload
# streamed, memory measured), TFTP with an old client (512-byte blocks, no options) and with
# clients that ask for options (curl, the image's BusyBox), scp (both protocols) and sftp with
# a password and a key, what each may not do, the chosen socket only, the full store, the drive
# let go, and a stop.
#
# Usage: test_recovery_e2e.sh [OUT]   (default /srv/slc16/out-opengear)
set -u
if [ "${1:-}" != --inside ]; then
    out=${1:-/srv/slc16/out-opengear}
    [ -f "$out/target/usr/libexec/con-ng/con-recovery" ] || { echo "FAIL: no con-recovery in $out/target"; exit 1; }
    grep -q '^flags:.*F' /proc/sys/fs/binfmt_misc/qemu-arm 2> /dev/null || { echo "FAIL: needs the VM's binfmt_misc entry for qemu-arm, flag F"; exit 1; }
    here=$(cd "$(dirname "$0")" && pwd)
    [ "$(id -u)" = 0 ] || exec sudo -n sh "$here/test_recovery_e2e.sh" "$out"
    W=$(mktemp -d /var/tmp/recovery-e2e.XXXXXX) || exit 1
    PATH=$PATH:/usr/sbin:/sbin
    loop=
    trap '[ -z "$loop" ] || losetup -d "$loop"; find "${W:?}" -xdev -delete 2> /dev/null; [ ! -e "$W" ] || echo "left: $W"' EXIT
    truncate -s 16G "$W/drive"
    loop=$(losetup -P --show -f "$W/drive") || exit 1
    blockdev --setrw "$loop" # (the last user's flag stays on the loop device)
    E2E_LOOP=$loop unshare --net --mount --uts --pid --fork --kill-child --propagation private sh "$0" --inside "$out" "$W" "$here"
    exit $?
fi
out=$2 W=$3 here=$4
repo=$(cd "$here/../.." && pwd)
T=$W/t
failures=0
ok() { echo "ok: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
check() { w=$1; shift; if "$@"; then ok "$w"; else fail "$w"; fi; }
no() { ! "$@"; }
has() { grep -qF -- "$2" "$1"; }
wait_for() { n=0; until "$@"; do [ $n -lt 600 ] || return 1; sleep 0.1; n=$((n + 1)); done; }
fact() { echo "fact $*"; }

echo "== the unit's tree, network and drive"
mount -t proc proc /proc # this process namespace's own
cp -a "$out/target" "$T"
chown 0:0 "$T"; chmod 755 "$T"; chown -R 0:0 "$T/etc" "$T/usr" "$T/var" "$T/root" 2> /dev/null
# the packages' accounts, which Buildroot adds as it makes the image, then its last step
rm -f "$T/etc/passwd" "$T/etc/group" "$T/etc/shadow"
printf '%s\n' root:x:0:0:root:/root:/bin/sh 'sshd:x:100:101:SSH privilege separation:/var/empty:/bin/false' \
    'consoled:x:101:102:con-ng console service:/:/bin/false' 'lighttpd:x:103:103:con-ng web server:/:/bin/false' \
    'uplink:x:104:104:con-ng link to mothership:/:/bin/false' > "$T/etc/passwd"
printf '%s\n' root:x:0: wheel:x:10:root dialout:x:18:consoled sshd:x:101: console:x:102: lighttpd:x:103: uplink:x:104: > "$T/etc/group"
printf '%s:*:::::::\n' root sshd consoled lighttpd uplink > "$T/etc/shadow"
sh "$repo/br-external/board/opengear-im42xx/post-fakeroot.sh" "$T" || exit 1
mkdir -p "$T/var/empty"; chown 0:0 "$T/var/empty"; chmod 755 "$T/var/empty"
cc=$(ls "$out"/host/bin/arm-buildroot-linux-*-gcc | head -n 1)
"$cc" -shared -fPIC -o "$T/usr/lib/qemu-sshd.so" "$here/qemu-sshd.c" || exit 1
make -s -C "$repo/console-c" BUILD="$W/native" RECOVERY_LDFLAGS=-static "$W/native/con-recovery" > "$W/make.log" 2>&1 || { cat "$W/make.log"; exit 1; }
hostname con-ng
for d in proc sys dev run tmp var/lib/con-ng; do mkdir -p "$T/$d"; done
mount -t proc proc "$T/proc"
for d in dev run tmp var/lib/con-ng; do mount -t tmpfs -o mode=0755 none "$T/$d"; done
chmod 1777 "$T/tmp"
for n in "null 1 3" "zero 1 5" "random 1 8" "urandom 1 9" "tty 5 0"; do set -- $n; mknod -m 666 "$T/dev/$1" c "$2" "$3"; done
: > "$T/dev/console"
mkdir -p "$T/dev/pts" "$T/dev/shm"
unshare --net sleep 100000 & lan=$!
wait_for eval '[ "$(readlink /proc/$lan/ns/net)" != "$(readlink /proc/$$/ns/net)" ]'
ip link add eth0 type veth peer name dev0 netns $lan && ip link add eth1 type veth peer name dev1 netns $lan || exit 1
ip link set lo up # eth0 and eth1: S70console gives them the factory settings
in_lan() { nsenter -t $lan -n "$@"; }
in_lan ip link set lo up; in_lan ip addr add 192.168.0.77/24 dev dev0; in_lan ip addr add 192.168.0.78/24 dev dev0; in_lan ip addr add 192.168.250.77/24 dev dev1
in_lan ip link set dev0 up; in_lan ip link set dev1 up
# the drive: con-usb prepare's table, its partitions, and its folders
python3 -I - "$E2E_LOOP" << 'X'
import struct, sys
e = lambda s, n: b"\0\xfe\xff\xff\x83\xfe\xff\xff" + struct.pack("<II", s, n)
with open(sys.argv[1], "r+b") as f:
    f.write(bytes(446) + e(8192, 1048576) + e(1056768, 8388608) + bytes(32) + b"\x55\xaa")
X
blockdev --rereadpt "$E2E_LOOP"
L=${E2E_LOOP##*/}
mkdir -p "$T/fakesys/sda"
node() { # node DEVICE NAME
    set -- "$1" "$2" $(tr ':' ' ' < "/sys/class/block/$1/dev")
    mknod -m 600 "$T/dev/$2" b "$3" "$4"
}
node "$L" sda
for p in 1 2; do
    wait_for [ -e "/sys/class/block/${L}p$p/dev" ]
    node "${L}p$p" sda$p
    mke2fs -q -F -t ext4 -L "$([ $p = 1 ] && echo con-ng-system || echo con-ng-logs)" "$T/dev/sda$p"
    ln -s "/sys-real/${L}p$p" "$T/fakesys/sda/sda$p"
done
# part: made by the native program; its node and folder in the unit's /sys/block after it
cat > "$W/part.sh" << X
while :; do
    if [ -e "$T/tmp/part.ask" ]; then
        mv "$T/tmp/part.ask" "$T/tmp/part.was"
        if "$W/native/con-recovery" part "$E2E_LOOP" > "$T/tmp/part.out" 2>&1; then
            [ -e "$T/dev/sda3" ] || mknod -m 600 "$T/dev/sda3" b \$(tr ':' ' ' < /sys/class/block/${L}p3/dev)
            mkdir -p "$T/fakesys/sda/sda3"; cat /sys/class/block/${L}p3/start > "$T/fakesys/sda/sda3/start"
        fi
        mv "$T/tmp/part.out" "$T/tmp/part.done"
    fi
    sleep 0.1
done
X
sh "$W/part.sh" & 
sed -i 's|"\$PROG" part "\$DEV/\$dr"|part_by_the_test|' "$T/usr/lib/con-ng/recovery-store"
sed -i '2a part_by_the_test() { : > /tmp/part.ask; until [ -e /tmp/part.done ]; do sleep 0.1; done; cat /tmp/part.done; [ ! -s /tmp/part.done ]; r=$?; mv /tmp/part.done /tmp/part.old; return $r; }' "$T/usr/lib/con-ng/recovery-store"
grep -q 'if ! why=$(part_by_the_test' "$T/usr/lib/con-ng/recovery-store" || { echo "FAIL: recovery-store's part line changed"; exit 1; }
# (by a file: a start script's loop keeps its output open, and a pipe would never end)
unit() {
    o=$(mktemp "$W/unit.XXXXXX")
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LD_PRELOAD="${PRELOAD:-}" CON_NG_SYS_BLOCK=/fakesys chroot "$T" "$@" > "$o" 2>&1
    grep -v 'ld.so: object' "$o"
}
usb_on() {
    mkdir -p "$T/run/con-ng/usb/system" "$T/run/con-ng/usb/logs"
    unit mount -t ext4 /dev/sda1 /run/con-ng/usb/system; unit mount -t ext4 /dev/sda2 /run/con-ng/usb/logs
    : > "$T/run/con-ng/usb/up"
}
usb_off() { mv "$T/run/con-ng/usb/up" "$T/tmp/up"; unit umount /run/con-ng/usb/logs; unit umount /run/con-ng/usb/system; }
mkdir -p "$T/var/log" "$T/run/con-ng"
unit syslogd -O /tmp/messages
LOG=$T/tmp/messages
STATE=$T/var/lib/con-ng/console
STORE=$T/run/con-ng/usb/recovery
mounted() { grep -q " $STORE " /proc/mounts; }
usb_on

echo "== the unit's start"
PRELOAD=/usr/lib/qemu-sshd.so unit /etc/init.d/S50sshd start
unit /etc/init.d/S60lighttpd start
unit /etc/init.d/S70console start > "$W/s70.log"
check "the service's web socket is there" wait_for [ -S "$T/run/con-ng/web/web.sock" ]
export E2E_HTTPS=192.168.0.1:443 E2E_CERT="$STATE/tls-cert.pem"
# S70console starts lighttpd again once the socket is there; then it answers
up() { [ "$(in_lan curl -sk -o /dev/null -w '%{http_code}' https://192.168.0.1/login)" = 200 ]; }
wait_for up; sleep 5; check "the web UI answers" wait_for up
web() { in_lan python3 -I -B "$here/recovery_client.py" web "$W/cookie" "$@"; }
tftp() { in_lan python3 -I -B "$here/recovery_client.py" "$@"; }
r=$(web login); [ "$r" = 303 ] && [ -s "$W/cookie" ] && ok "the administrator logs in, password changed" || { fail "no login: $r"; exit 1; }
r=$(web GET /api/recovery); echo "   $r"
case "$r" in "200 "*'"enabled":false'*'"mounted":false'*) ok "off by default, no store" ;; *) fail "off by default: $r" ;; esac
check "off: no TFTP server, nothing mounted" no mounted
rss() { awk '/^RssAnon|^RssFile/ { printf "%s %s kB  ", $1, $2 }' "/proc/$1/status" 2> /dev/null; }
pid_of() { for p in /proc/[0-9]*; do case "$({ tr '\0' ' ' < "$p/cmdline"; } 2> /dev/null)" in *$1*) echo "${p##*/}" ;; esac; done; }

echo "== turned on in the web UI"
r=$(web PUT /api/recovery '{"enabled": true, "listen": ["eth0"], "size_cap_mib": 64, "tftp_upload": false, "sftp_enabled": true}')
case "$r" in "200 "*) ok "the setting is taken" ;; *) fail "the setting: $r" ;; esac
r=$(web PUT /api/recovery/sftp-password '{"password": "dev1ce-pass-word"}'); case "$r" in 20*) ok "the device password is set" ;; *) fail "password: $r" ;; esac
ssh-keygen -q -t ed25519 -N '' -f "$W/key"
r=$(web PUT /api/recovery/sftp-keys "{\"keys\": [\"$(cut -d' ' -f1,2 "$W/key.pub")\"]}"); case "$r" in 20*) ok "the device key is set" ;; *) fail "keys: $r" ;; esac
check "the store is made and mounted" wait_for mounted
wait_for grep -q LocalAddress "$T/run/con-ng/sshd-recovery.conf"
check "sshd's block is open for eth0's address" has "$T/run/con-ng/sshd-recovery.conf" "LocalAddress 192.168.0.1"
grep "recovery" "$LOG" | sed 's/^/   log: /'
check "the store is 64 MiB, a partition of its own" [ "$(df -m "$STORE" | awk 'NR == 2 { print ($2 > 40 && $2 <= 64) }')" = 1 ]
fact "$(df -k "$STORE" | tail -n 1)"

echo "== files by the web UI"
v=$(pid_of "-attach-socket" | head -n 1)
l=$(pid_of "lighttpd -f" | head -n 1)
fact "before: con-consoled $(rss "$v"), lighttpd $(rss "$l")"
r=$(web upload big.bin 30000000 "$v,$l"); case "$r" in 20*) ok "a 30 MB upload (more than the 64 KiB cap elsewhere): $r" ;; *) fail "upload: $r" ;; esac
fact "after: con-consoled ($v) $(rss "$v"), lighttpd ($l) $(rss "$l")"
python3 -I -c 'import sys; d=bytes(range(256))*256; n=30000000; o=open(sys.argv[1],"wb"); o.write((d*(n//65536+1))[:n])' "$W/big.bin"
check "it arrived whole" cmp -s "$W/big.bin" "$STORE/files/big.bin"
r=$(web GET /api/recovery/files/big.bin - "$W/back.bin"); check "... and is downloaded whole ($r)" cmp -s "$W/big.bin" "$W/back.bin"
r=$(web upload huge.bin 60000000 -); case "$r" in 2* | "0 "*) fail "more than the room: $r" ;; *) ok "more than the store's room: refused ($r)" ;; esac
check "... nothing of it is left" [ "$(ls -A "$STORE/files")" = big.bin ]
r=$(web upload ../../x 10 -); case "$r" in 2*) [ ! -e "$STORE/x" ] && ok "a path in the name goes no further: $r" || fail "escaped" ;; *) ok "a path in the name: refused ($r)" ;; esac
r=$(in_lan curl -sk -o /dev/null -w '%{http_code}' -H "$(sed -n 1p "$W/cookie" | tr -d '\r')" -H "$(sed -n 2p "$W/cookie")" -H "Origin: https://192.168.0.1" --data-binary "@$W/big.bin" https://192.168.0.1/api/recovery)
check "a large body on another path: 413 ($r)" [ "$r" = 413 ]
r=$(web GET /api/recovery/files); echo "   $r"

echo "== TFTP"
wait_for eval '[ -n "$(pid_of "con-recovery tftp")" ]'
head -c 1048576 /dev/urandom > "$STORE/files/boot.img"; head -c 1024 /dev/urandom > "$STORE/files/even"
r=$(tftp tftp-get 192.168.0.1 boot.img "$W/o1"); check "the old client (512, no options, a lost packet): $r bytes" cmp -s "$STORE/files/boot.img" "$W/o1"
r=$(tftp tftp-get 192.168.0.1 even "$W/o2"); check "a file of whole blocks ends with an empty one: $r" cmp -s "$STORE/files/even" "$W/o2"
in_lan curl -s --tftp-blksize 1400 -o "$W/o3" tftp://192.168.0.1/boot.img; check "curl, which asks for options" cmp -s "$STORE/files/boot.img" "$W/o3"
nsenter -t $lan -n chroot "$T" /usr/bin/tftp -g -r boot.img -l /tmp/o4 -b 1024 192.168.0.1; check "the image's BusyBox client, with a block size asked for" cmp -s "$STORE/files/boot.img" "$T/tmp/o4"
r=$(tftp tftp-get 192.168.0.1 nothing "$W/o5"); check "no such file: $r" [ "${r%% *}" = ERROR ]
for n in ../etc/passwd /etc/passwd .hidden; do r=$(tftp tftp-get 192.168.0.1 $n "$W/o5"); check "$n: $r" [ "${r%% *}" = ERROR ]; done
r=$(tftp tftp-put 192.168.0.1 up.bin "$W/o2"); check "an upload while uploads are off: $r" [ "${r%% *}" = ERROR ]
r=$(timeout 6 nsenter -t $lan -n python3 -I -B "$here/recovery_client.py" tftp-get 192.168.250.1 boot.img "$W/o5" 2>&1); check "eth1, not chosen: no answer" [ ! -s "$W/o5" ]
# eth0's address asked for by eth1's network (Linux takes a packet for any of its addresses everywhere)
for d in all eth0 eth1; do echo 0 > /proc/sys/net/ipv4/conf/$d/rp_filter; done
other() { in_lan ip route $1 192.168.0.1 via 192.168.250.1 src 192.168.250.77; }
other add
check "eth0's address is reached from eth1's network (the test's own condition)" in_lan curl -sk -o /dev/null https://192.168.0.1/login
r=$(timeout 6 nsenter -t $lan -n python3 -I -B "$here/recovery_client.py" tftp-get 192.168.0.1 boot.img "$W/o6" 2>&1); check "TFTP: eth0's address asked for from there: no answer" [ ! -s "$W/o6" ]
other del
r=$(tftp tftp-other-way 192.168.0.1 boot.img - 2>&1 | tail -n 1); check "a transfer's packets come by its own network only: $r" [ "$r" = refused ]
ps -eo uid,gid,rss,args | grep '[c]on-recovery tftp' | sed 's/^/   /'
check "one process as uid 1991, none as root" [ "$(ps -eo uid,args | grep '[c]on-recovery tftp' | awk '{ print $1 }' | sort -n | tr '\n' ' ')" = "101 1991 " ]

echo "== scp and sftp"
so="-F /dev/null -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR -o ConnectTimeout=60 -o IdentitiesOnly=yes"
printf '#!/bin/sh\necho "$PW"\n' > "$W/ask"; chmod 755 "$W/ask"
k() { c=$1; shift; timeout 120 nsenter -t $lan -n "$c" $so -i "$W/key" "$@" 2>&1 < /dev/null; }
pw() { c=$1; shift; SSH_ASKPASS="$W/ask" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 timeout 120 setsid nsenter -t $lan -n "$c" $so -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 "$@" 2>&1 < /dev/null; }
r=$(k scp -O recovery@192.168.0.1:boot.img "$W/s1"); check "scp -O with the key: get $r" cmp -s "$STORE/files/boot.img" "$W/s1"
r=$(k scp -O "$W/s1" recovery@192.168.0.1:put1.bin); check "scp -O: put $r" cmp -s "$W/s1" "$STORE/files/put1.bin"
r=$(k scp recovery@192.168.0.1:boot.img "$W/s2"); check "scp by sftp: get $r" cmp -s "$STORE/files/boot.img" "$W/s2"
export PW=dev1ce-pass-word
r=$(pw scp "$W/s1" recovery@192.168.0.1:put2.bin); check "scp by sftp with the password: put $r" cmp -s "$W/s1" "$STORE/files/put2.bin"
# (from another address: sshd holds a source off for a while after a failed login)
PW=wrong-pass-word; r=$(pw scp -o BindAddress=192.168.0.78 "$W/s1" recovery@192.168.0.1:put3.bin); check "a wrong password: refused ($r)" [ ! -e "$STORE/files/put3.bin" ]
printf 'pwd\nls -la /\nget /etc/passwd %s/s3\nmkdir d\nln -s /etc/passwd l\nrename put1.bin q\nput %s /bin/x\n' "$W" "$W/key.pub" > "$W/batch"
sed 's/^\([a-z]\)/-\1/' "$W/batch" > "$W/batch2"; timeout 120 nsenter -t $lan -n sftp $so -i "$W/key" -b "$W/batch2" recovery@192.168.0.1 > "$W/sftp.out" 2>&1; sed 's/^/   /' "$W/sftp.out"
check "sftp sees the store alone, makes no folder, link or other name" eval '[ ! -e "$STORE/files/d" ] && [ ! -L "$STORE/files/l" ] && [ -e "$STORE/files/put1.bin" ] && [ ! -e "$STORE/bin/x" ]'
check "/etc/passwd there is the store's one line" [ "$(grep -c . "$W/s3")" = 1 ]
r=$(k ssh recovery@192.168.0.1 id); case "$r" in *"only takes scp"*) ok "a command: refused ($r)" ;; *) fail "a command: $r" ;; esac
r=$(timeout 20 nsenter -t $lan -n ssh $so -i "$W/key" -N -L 15999:127.0.0.1:443 recovery@192.168.0.1 2>&1 & sleep 4; in_lan curl -sk -m 5 -o /dev/null -w '%{http_code}' https://127.0.0.1:15999/login); check "a forwarding: refused ($r)" [ "${r##*000}" = "" ]
r=$(k scp -O recovery@192.168.250.1:boot.img "$W/s4"); check "eth1, not chosen: no login ($r)" [ ! -e "$W/s4" ]
other add; r=$(k scp -O recovery@192.168.0.1:boot.img "$W/s5"); check "eth0's address asked for from eth1's network: no login" [ ! -e "$W/s5" ]; other del
check "... why is in the log" has "$LOG" "it came in by eth1, which is not chosen"
hold() { (sleep 40) | nsenter -t $lan -n sftp $so -o BindAddress=$2 -i "$W/key" recovery@192.168.0.1 > "$W/hold.$1" 2>&1 & wait_for grep -q . "$W/hold.$1"; }
for i in 1 2; do hold $i 192.168.0.77; done
wait_for eval '[ "$(ps -eo uid,args | grep -c "^ *1990 .*[s]shd")" -ge 2 ]'; sleep 3
r=$(k scp -O recovery@192.168.0.1:boot.img "$W/s6"); check "two logins open from one address: a third refused" [ ! -e "$W/s6" ]
r=$(k scp -O -o BindAddress=192.168.0.78 recovery@192.168.0.1:boot.img "$W/s7"); check "... from another address: taken ($r)" cmp -s "$STORE/files/boot.img" "$W/s7"
ps -eo pid,ppid,uid,args | grep '[s]shd' | sed 's/^/   /'
for p in $(ps -eo pid,args | awk '/[s]shd-session: recovery|sshd-session.*-R/ { print $1 }'); do fact "a login's process: $(rss "$p")"; done
pkill -f 'BindAddress=192.168.0.77' ; sleep 2
wait_for has "$STATE/audit.log" "new file put2.bin"; check "uploads are in the activity record" has "$STATE/audit.log" "device or TFTP: new file put2.bin (1048576 bytes)"
check "... and logins" grep -q "recovery .*192.168.0.77" "$STATE/audit.log"

echo "== TFTP upload on, a full store"
r=$(web PUT /api/recovery '{"tftp_upload": true}')
wait_for eval 'case "$(pid_of "tftp -dir*-upload")" in "") false ;; esac'; sleep 2
r=$(tftp tftp-put 192.168.0.1 up.bin "$W/s1"); check "an upload: $r" cmp -s "$W/s1" "$STORE/files/up.bin"
r=$(tftp tftp-put 192.168.0.1 big2.bin "$W/big.bin" 2>&1 | tail -n 1); check "more than the room: $r" [ "${r%% *}" = ERROR ]
check "... nothing of it is left" [ -z "$(find "$STORE/files" -name 'big2*' -o -name '.tmp-*')" ]
check "the port logs' and the system partitions have their room" [ "$(df -k "$T/run/con-ng/usb/logs" "$T/run/con-ng/usb/system" | awk 'NR > 1 && $5 + 0 > 3 { n++ } END { print n + 0 }')" = 0 ]
grep con-tftp "$LOG" | tail -n 5 | sed 's/^/   log: /'

echo "== con-tftp, the drive let go, off, stop"
unit con-tftp status | sed 's/^/   /'
usb_off
check "the drive let go: unmounted, TFTP ended" wait_for eval '! mounted && [ -z "$(pid_of "con-recovery tftp")" ]'
check "... sshd's block closed" no has "$T/run/con-ng/sshd-recovery.conf" LocalAddress
r=$(web GET /api/recovery); case "$r" in *'"mounted":false'*) ok "... and the page says so" ;; *) fail "page: $r" ;; esac
r=$(web GET /api/recovery/files); echo "   $r"
usb_on; check "taken in use again: mounted, the files there" wait_for eval 'mounted && [ -s "$STORE/files/boot.img" ]'
unit con-tftp off > "$W/off.out"; check "con-tftp off: let go" wait_for no mounted
unit con-tftp on > "$W/on.out"; check "con-tftp on: back" wait_for mounted
for p in $(pid_of "recovery-store run"); do fact "recovery-store $(rss "$p")"; done
for p in $(pid_of "con-recovery tftp"); do fact "con-recovery tftp $(rss "$p")"; done
unit /etc/init.d/S70console stop
check "S70console stop: unmounted" no mounted
check "... and nothing of it runs" [ -z "$(pid_of "con-recovery tftp")$(pid_of "recovery-store run")" ]

echo "== a factory reset with the drive away"
id=$(tune2fs -l "$T/dev/sda3" | awk '/^Filesystem UUID/ { print $3 }')
mv "$T/fakesys/sda" "$W/sda.away"
r=$(unit sh -c '/usr/lib/con-ng/recovery-store wipe; echo "rc $?"' | tr '\n' ' '); case "$r" in *"is not there"*"rc 1 "*) ok "said: $r" ;; *) fail "wipe: $r" ;; esac
mv "$W/sda.away" "$T/fakesys/sda"
unit /etc/init.d/S70console start > /dev/null
check "the drive back: mounted" wait_for mounted
check "... another file system, no file of before" eval '[ "$(tune2fs -l "$T/dev/sda3" | awk "/^Filesystem UUID/ { print \$3 }")" != "$id" ] && wait_for [ -d "$STORE/files" ] && [ -z "$(ls -A "$STORE/files")" ]'
unit /etc/init.d/S70console stop
r=$(unit sh -c '/usr/lib/con-ng/recovery-store wipe; echo "rc $?"' | tr '\n' ' '); check "a reset with the drive there: erased at once ($r)" [ "$r" = "rc 0 " ]
check "... the partition's start is blank" [ "$(head -c 1048576 "$T/dev/sda3" | tr -d '\000' | wc -c)" = 0 ]
echo "   the settings' file: $(tr -d '\n' < "$STATE/recovery.json" | sed 's/"[^"]*\$[^"]*"/(hash)/g' | cut -c 1-300)"
check "the device password is nowhere in the log or record" no grep -rq "dev1ce-pass" "$LOG" "$STATE/audit.log" "$STATE/recovery.json"
[ $failures = 0 ] && echo PASS && exit 0
echo "$failures failed"
tail -n 30 "$LOG"
exit 1
