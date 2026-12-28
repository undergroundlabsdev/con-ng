#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# pam_slc's check of the recovery store's device account (con-ng-pam's src/recovery.c), on the
# build VM: the module and the VM's own sshd, natively, as root by sudo -n, in network, mount
# and process namespaces of their own. A second network namespace holds a host on each of two
# networks. Checked: a login comes in by a chosen network socket only, whatever address of the
# unit it asks for (IPv4 and IPv6); logins at once, in all and from one source (an IPv6 /64 is
# one); a place is free again when a connection ends, however it ends; too little memory; no
# list, no login; other accounts are not asked.
#
# Usage: test_pam_recovery.sh [OUT]   (a Buildroot output tree, for libpam's headers)
set -u
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || exec sudo -n sh "$0" "$@"
    W=$(mktemp -d /var/tmp/pam-recovery.XXXXXX) || exit 1
    trap 'find "${W:?}" -xdev -delete 2> /dev/null; [ ! -e "$W" ] || echo "left: $W"' EXIT
    chmod 755 "$W"
    src=$(cd "$(dirname "$0")/../br-external/package/con-ng-pam/src" && pwd) || exit 1
    # libpam's headers: a build's own (the VM has only the library)
    inc=$(ls -d "${1:-/srv/slc16/out}"/host/*/sysroot/usr/include/security /usr/include/security 2> /dev/null | head -n 1)
    mkdir "$W/inc" && ln -s "$inc" "$W/inc/security"
    gcc -Wall -Wextra -Werror -O2 -fPIC -shared -I"$W/inc" -o "$W/pam_slc.so" "$src"/*.c -l:libpam.so.0 -l:libcrypt.so.1 || exit 1
    unshare --net --mount --pid --fork --kill-child --propagation private sh "$0" --inside "$W"
    exit $?
fi
W=$2
failures=0
check() { w=$1; shift; if "$@"; then echo "ok: $w"; else echo "FAIL: $w ($(tail -n 3 "$W/sshd.log" | cut -c 1-300))"; failures=$((failures + 1)); fi; }
no() { ! "$@"; }
wait_for() { n=0; until "$@"; do [ $n -lt 100 ] || return 1; sleep 0.1; n=$((n + 1)); done; }
mount -t proc proc /proc
mkdir -p "$W/store/files" "$W/run" /run/sshd
unshare --net sleep 100000 & lan=$!
wait_for eval '[ "$(readlink /proc/$lan/ns/net)" != "$(readlink /proc/$$/ns/net)" ]'
in_lan() { nsenter -t $lan -n "$@"; }
ip link add eth0 type veth peer name dev0 netns $lan && ip link add eth1 type veth peer name dev1 netns $lan || exit 1
for d in all default eth0 eth1; do echo 0 > /proc/sys/net/ipv6/conf/$d/accept_dad 2> /dev/null; done
ip link set lo up
ip addr add 192.168.0.1/24 dev eth0; ip addr add 192.168.250.1/24 dev eth1
ip -6 addr add 2001:db8:0::1/64 dev eth0 nodad; ip -6 addr add 2001:db8:1::1/64 dev eth1 nodad
ip link set eth0 up; ip link set eth1 up
for a in 192.168.0.77/24 192.168.0.78/24 192.168.0.79/24; do in_lan ip addr add $a dev dev0; done
in_lan ip addr add 192.168.250.77/24 dev dev1
for a in 2001:db8:0::77/64 2001:db8:0::78/64; do in_lan ip -6 addr add $a dev dev0 nodad; done
in_lan ip -6 addr add 2001:db8:1::77/64 dev dev1 nodad
in_lan ip link set lo up; in_lan ip link set dev0 up; in_lan ip link set dev1 up

grep -v '^recovery:' /etc/passwd > "$W/passwd"; echo "recovery:x:1990:1990::$W/store:/bin/sh" >> "$W/passwd"; echo "other:x:1991:1990::$W/store:/bin/sh" >> "$W/passwd"
grep -v '^recovery:' /etc/group > "$W/group"; echo "recovery:x:1990:" >> "$W/group"
cp /etc/shadow "$W/shadow"; chmod 600 "$W/shadow"; echo 'recovery:*:::::::' >> "$W/shadow"; echo 'other:*:::::::' >> "$W/shadow"
printf 'auth required %s/pam_slc.so\naccount required %s/pam_slc.so recovery=%s/run/ssh-gate\nsession required %s/pam_slc.so\n' "$W" "$W" "$W" "$W" > "$W/pam"
for f in passwd group shadow; do mount --bind "$W/$f" /etc/$f; done
mount --bind "$W/pam" /etc/pam.d/sshd
ssh-keygen -q -t ed25519 -N '' -f "$W/hk"; ssh-keygen -q -t ed25519 -N '' -f "$W/key"; cp "$W/key.pub" "$W/keys"
chown -R 0:0 "$W/store"; chmod 644 "$W/keys"
cat > "$W/conf" << X
HostKey $W/hk
PidFile $W/sshd.pid
UsePAM yes
KbdInteractiveAuthentication no
AuthorizedKeysFile $W/keys
Subsystem sftp internal-sftp
PerSourcePenalties no
StrictModes no
MaxStartups 50
X
/usr/sbin/sshd -D -e -f "$W/conf" > "$W/sshd.log" 2>&1 &
wait_for eval 'grep -q "listening on 0" "$W/sshd.log"' || { cat "$W/sshd.log"; exit 1; }
gate() { printf '%s\n' "$@" > "$W/run/ssh-gate"; }
so="-F /dev/null -i $W/key -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR -o ConnectTimeout=5 -o IdentitiesOnly=yes -o BatchMode=yes"
in_as() { u=$1 from=$2 to=$3; shift 3; in_lan timeout 20 ssh $so -b "$from" "$u@$to" true > /dev/null 2>&1; }
hold() { in_lan ssh $so -b "$1" "recovery@$2" 'echo in; exec sleep 1000' > "$W/held.$3" 2>&1 < /dev/null & eval "h$3=\$!"; wait_for [ -s "$W/held.$3" ]; }

check "no list: closed" no in_as recovery 192.168.0.77 192.168.0.1
check "... another account is not asked" in_as other 192.168.0.77 192.168.0.1
gate "ifaces eth0"
check "by the chosen socket" in_as recovery 192.168.0.77 192.168.0.1
check "... IPv6" in_as recovery 2001:db8:0::77 2001:db8:0::1
check "by the other one, its own address" no in_as recovery 192.168.250.77 192.168.250.1
in_lan ip route del 192.168.0.0/24 dev dev0; in_lan ip addr flush dev dev0; in_lan ip route add 192.168.0.1 via 192.168.250.1; in_lan ip -6 route add 2001:db8:0::1 via 2001:db8:1::1
check "the other network asks for the chosen one's address: it is reached (the test's own condition)" in_as other 192.168.250.77 192.168.0.1
check "... and the device account refused" no in_as recovery 192.168.250.77 192.168.0.1
check "... IPv6: reached" in_as other 2001:db8:1::77 2001:db8:0::1
check "... IPv6: refused" no in_as recovery 2001:db8:1::77 2001:db8:0::1
gate "ifaces eth0 eth1"
check "... both chosen: taken" in_as recovery 192.168.250.77 192.168.0.1
in_lan ip route del 192.168.0.1; in_lan ip -6 route del 2001:db8:0::1
for a in 192.168.0.77/24 192.168.0.78/24 192.168.0.79/24; do in_lan ip addr add $a dev dev0; done
for a in 2001:db8:0::77/64 2001:db8:0::78/64; do in_lan ip -6 addr add $a dev dev0 nodad; done
score() { in_lan timeout 20 ssh $so -b 192.168.0.77 "$1@192.168.0.1" cat /proc/self/oom_score_adj 2> /dev/null < /dev/null; }
usual=$(score other)
check "no score given: the usual one" [ -n "$usual" -a "$(score recovery)" = "$usual" ]
gate "ifaces eth0" "oom 500"
check "a transfer ends before a session when memory runs out" [ "$(score recovery)" = 500 ]
check "... another account's stays" [ "$(score other)" = "$usual" ]
gate "ifaces eth0" "oom -900"
check "... it is never kept from its end" [ "$(score recovery)" = "$usual" ]
gate "ifaces eth0" "most 3" "each 2"
hold 192.168.0.77 192.168.0.1 1; hold 192.168.0.77 192.168.0.1 2
check "two held from one address" eval '[ "$(cat "$W/held.1" "$W/held.2")" = "in
in" ]'
check "a third from there: refused" no in_as recovery 192.168.0.77 192.168.0.1
check "... another address: taken" in_as recovery 192.168.0.78 192.168.0.1
hold 192.168.0.78 192.168.0.1 3
check "three in all: a fourth refused" no in_as recovery 192.168.0.79 192.168.0.1
check "... other accounts are not counted" in_as other 192.168.0.79 192.168.0.1
pkill -P $h1; check "one ended: its place is free" wait_for in_as recovery 192.168.0.79 192.168.0.1
p=$(pgrep -f 'recovery \[priv\]' | head -n 1); kill -9 "$p" 2> /dev/null; check "sshd's process killed: its place too" eval '[ -n "$p" ] && wait_for in_as recovery 192.168.0.79 192.168.0.1'
pkill -9 -f 'sshd-session: recovery'; sleep 0.5
hold 2001:db8:0::77 2001:db8:0::1 4; hold 2001:db8:0::78 2001:db8:0::1 5
check "an IPv6 /64 is one source" no in_as recovery 2001:db8:0::77 2001:db8:0::1
pkill -9 -f 'sshd-session: recovery'; sleep 0.5
gate "ifaces eth0" "most 4" "each 1"
for i in 1 2 3 4 5 6; do in_lan ssh $so -b 192.168.0.77 recovery@192.168.0.1 'echo in; exec sleep 5' > "$W/race.$i" 2> /dev/null < /dev/null & done; sleep 4
check "six at the same moment: one" [ "$(cat "$W"/race.* | grep -c in)" = 1 ]
sleep 3
gate "ifaces eth0" "most 4" "each 1" "free 999999999"
check "too little memory: refused" no in_as recovery 192.168.0.77 192.168.0.1
gate "ifaces eth0" "most 4" "each 1" "free 1000"
check "... enough: taken" in_as recovery 192.168.0.77 192.168.0.1
[ $failures = 0 ] && echo PASS && exit 0
echo "$failures failed"; exit 1
