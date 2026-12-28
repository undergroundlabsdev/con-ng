#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The DHCP server's leases when the unit's clock jumps: BusyBox's udhcpd, from the package's source with
# a make's patches (which must apply as they are), built for this machine, and udhcpc as the clients. In
# namespaces of its own (user, mount, network, process); only the server's clock is moved
# (opengear/clock-jump.c), forward and back by a day.
#
# Usage: test_udhcpd_clock.sh BUSYBOX_TARBALL [MAKE]   (con-ng or opengear-im42xx, else both; about a
# minute each). On the build VM: it opens sockets.
set -u
here=$(cd "$(dirname "$0")" && pwd)
tarball=$1
if [ -z "${IN_NAMESPACE:-}" ]; then
    W=$(mktemp -d) || exit 1
    trap 'rm -rf "${W:?}"' EXIT
    rc=0
    for make in ${2:-con-ng opengear-im42xx}; do
        rm -rf "$W/src" && mkdir "$W/src" && tar xjf "$tarball" -C "$W/src" --strip-components=1 || exit 1
        for p in "$here/../br-external/board/$make/patches/busybox"/*.patch; do
            patch -s -d "$W/src" -p1 -F0 < "$p" || { echo "FAIL: $make: $p does not apply"; exit 1; }
        done
        (cd "$W/src" && make -s allnoconfig && sed -i -e 's/^# CONFIG_\(MONOTONIC_SYSCALL\|UDHCPD\|UDHCPC\|DUMPLEASES\|LONG_OPTS\|FEATURE_UDHCP_PORT\) is not set/CONFIG_\1=y/' .config &&
            { yes '' | make -s oldconfig; } && make -s -j"$(nproc)" busybox) > "$W/log" 2>&1 || { tail "$W/log"; echo "FAIL: $make: not built"; exit 1; }
        cp "$W/src/busybox" "$W/busybox"
        ${CC:-gcc} -shared -fPIC -O1 -o "$W/jump.so" "$here/opengear/clock-jump.c" || exit 1
        if IN_NAMESPACE=1 W=$W timeout -k 5 200 unshare -Urmnp -f --mount-proc --kill-child sh "$0" "$tarball"; then echo "PASS: $make"
        else echo "FAIL: $make"; rc=1; fi
    done
    exit $rc
fi
failures=0
ok() { echo "ok: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
bb=$W/busybox
ip link set lo up
ip link add srv type veth peer name cl && ip link set srv up && ip link set cl up && ip addr add 192.0.2.1/24 dev srv || exit 1
: > "$W/leases"
conf() { printf 'interface srv\nstart 192.0.2.10\nend 192.0.2.10\nlease_file %s\npidfile %s\nauto_time 1\nmin_lease 1\nopt lease %s\n' "$W/leases" "$W/pid" "$1" > "$W/conf"; }
serve() {
    echo 0 > "$W/now"
    : > "$W/leases"
    conf "$1"
    LD_PRELOAD=$W/jump.so CLOCK_JUMP=$W/now "$bb" udhcpd -f "$W/conf" > "$W/server.log" 2>&1 &
    server=$!
    sleep 1
}
end() { kill "$server"; wait "$server" 2> /dev/null; }
# asks NUMBER: that client (its hardware address and name for itself) gets the only address there is
asks() { ip link set cl down && ip link set cl address "02:00:00:00:00:0$1" && ip link set cl up; sleep 0.3
    "$bb" udhcpc -i cl -n -q -f -t 3 -T 1 -s /bin/true > "$W/client.log" 2>&1; }

serve 60
asks 1 && ok "the first client gets the address" || { fail "no lease at all: $(cat "$W/client.log" "$W/server.log")"; }
asks 2 && fail "a second client got the address of a lease that runs" || ok "a second one does not"
echo 86400 > "$W/now"; sleep 1.5
asks 2 && fail "the clock a day forward: the lease was over, a second client got its address" || ok "... nor with the clock a day forward"
echo -86400 > "$W/now"; sleep 1.5
asks 2 && fail "the clock a day back: a second client got its address" || ok "... nor with it a day back"
left=$("$bb" dumpleases -f "$W/leases" 2>&1 | tail -n 1)
case "$left" in *192.0.2.10*00:00:[0-5]*) ok "dumpleases shows what is left: $left" ;; *) fail "dumpleases: $left" ;; esac
end
serve 4
asks 1 || fail "no lease: $(cat "$W/client.log")"
echo -86400 > "$W/now"; sleep 6
asks 2 && ok "a lease is over in time with the clock a day back" || fail "the clock a day back: the lease does not end: $(cat "$W/server.log")"
end
[ $failures = 0 ]
