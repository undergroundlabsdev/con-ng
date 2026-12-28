#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The recovery TFTP server (con-consoled tftp-serve) answers by the chosen network socket only,
# on the build VM as root by sudo -n, in network, mount and process namespaces of their own: a
# host on eth1's network that asks for eth0's address gets nothing when eth0 alone is chosen.
# (scp and sftp: tests/test_pam_recovery.sh.)
#
# Usage: test_recovery_bind.sh [OUT]   (a Buildroot output tree, for its Go)
set -u
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" != 0 ] || { echo "run it as a user with sudo -n"; exit 1; }
    out=${1:-/srv/slc16/out}
    here=$(cd "$(dirname "$0")" && pwd)
    W=$(mktemp -d /var/tmp/recovery-bind.XXXXXX) || exit 1
    trap 'sudo -n find "${W:?}" -xdev -delete 2> /dev/null; [ ! -e "$W" ] || echo "left: $W"' EXIT
    chmod 755 "$W"
    (cd "$here/../console" && PATH=$out/host/lib/go/bin:$PATH CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOFIPS140=v1.0.0 \
        go build -o "$W/con-consoled" ./cmd/con-consoled) || exit 1
    sudo -n unshare --net --mount --pid --fork --kill-child --propagation private sh "$0" --inside "$W" "$here"
    exit $?
fi
W=$2 here=$3
failures=0
check() { w=$1; shift; if "$@"; then echo "ok: $w"; else echo "FAIL: $w ($(tail -n 3 "$W/log" | cut -c 1-300))"; failures=$((failures + 1)); fi; }
wait_for() { n=0; until "$@"; do [ $n -lt 100 ] || return 1; sleep 0.1; n=$((n + 1)); done; }
mount -t proc proc /proc
unshare --net sleep 100000 & lan=$!
wait_for eval '[ "$(readlink /proc/$lan/ns/net)" != "$(readlink /proc/$$/ns/net)" ]'
in_lan() { nsenter -t $lan -n "$@"; }
ip link add eth0 type veth peer name dev0 netns $lan && ip link add eth1 type veth peer name dev1 netns $lan || exit 1
ip link set lo up
ip addr add 192.168.0.1/24 dev eth0; ip addr add 192.168.250.1/24 dev eth1
ip -6 addr add 2001:db8:0::1/64 dev eth0 nodad
ip -6 addr add 2001:db8:1::1/64 dev eth1 nodad
ip link set eth0 up; ip link set eth1 up
in_lan ip addr add 192.168.0.77/24 dev dev0; in_lan ip addr add 192.168.250.77/24 dev dev1
in_lan ip -6 addr add 2001:db8:0::77/64 dev dev0 nodad; in_lan ip -6 addr add 2001:db8:1::77/64 dev dev1 nodad
in_lan ip link set lo up; in_lan ip link set dev0 up; in_lan ip link set dev1 up
mkdir -m 755 "$W/files"; head -c 3000 /dev/urandom > "$W/files/f"; chmod 644 "$W/files/f"
serve() {
    "$W/con-consoled" -state '' -user nobody tftp-serve -dir "$W/files" -iface "$1" > "$W/log" 2>&1 &
    srv=$!
    wait_for grep -q "serving" "$W/log"
}
# get HOST: the file by TFTP, whole
get() {
    in_lan python3 -I - "$1" "$W/files/f" << 'X'
import socket, struct, sys
host, want = sys.argv[1], open(sys.argv[2], "rb").read()
s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(4)
got, to = b"", (host, 69)
s.sendto(b"\0\1f\0octet\0", to)
try:
    while True:
        p, to = s.recvfrom(2000)
        assert p[:2] == b"\0\3", p[:40]
        got += p[4:]
        s.sendto(b"\0\4" + p[2:4], to)
        if len(p) < 516:
            break
except OSError:
    sys.exit(1)
sys.exit(got != want)
X
}
other() { in_lan ip route $1 192.168.0.1 via 192.168.250.1; in_lan ip -6 route $1 2001:db8:0::1 via 2001:db8:1::1; }
no() { ! "$@"; }
wait_for in_lan ping -c 1 -W 1 192.168.0.1 > /dev/null
serve eth0
check "eth0's network" get 192.168.0.1
check "... IPv6" get 2001:db8:0::1
check "eth1's network, eth1's address" no get 192.168.250.1
other add
check "eth1's network reaches eth0's address (the test's own condition)" in_lan ping -q -c 1 -W 2 192.168.0.1
check "... IPv6" in_lan ping -q -c 1 -W 2 2001:db8:0::1
check "eth1's network, eth0's address: no answer" no get 192.168.0.1
check "... IPv6" no get 2001:db8:0::1
kill $srv; wait $srv
serve eth0,eth1
other del
check "both chosen: eth0" get 192.168.0.1
check "... eth1" get 192.168.250.1
kill $srv
[ $failures = 0 ] && echo PASS && exit 0
echo "$failures failed"; exit 1
