#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Test of usr/lib/con-ng/net-routes on a real kernel: a network namespace of the test's own with
# two joined sockets, and BusyBox's ip (or $BUSYBOX). Skipped where neither can be had. Run
# from the repository root.
set -u
B=$PWD/br-external/board
script=$B/con-ng/rootfs-overlay/usr/lib/con-ng/net-routes
cmp -s "$script" "$B/opengear-im42xx/rootfs-overlay/usr/lib/con-ng/net-routes" || { echo "FAIL: net-routes is not the same on both makes"; exit 1; }
if [ "${1:-}" != inside ]; then
    BUSYBOX=${BUSYBOX:-$(command -v busybox)} || { echo "SKIP: no busybox"; exit 0; }
    export BUSYBOX
    unshare -Urn ip link add x type veth peer name y 2> /dev/null || { echo "SKIP: no network namespace"; exit 0; }
    exec unshare -Urn sh "$0" inside
fi
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "$T/bin" "$T/run"
printf '#!/bin/sh\nexec $BUSYBOX ip "$@"\n' > "$T/bin/ip"
printf '#!/bin/sh\necho "$*" >> "%s/log"\n' "$T" > "$T/bin/logger"
chmod +x "$T/bin/"*
: > "$T/log"
# The programs a run starts are counted in $T/procs (sh's own are not programs).
for c in awk ip grep mv rm cp cat flock mkdir; do
    [ "$c" != flock ] || $BUSYBOX --list | grep -qx flock || continue # (not in Debian's: the host's)
    [ -e "$T/bin/$c" ] || printf '#!/bin/sh\necho %s >> "%s/procs"\nexec "$BUSYBOX" %s "$@"\n' "$c" "$T" "$c" > "$T/bin/$c"
done
# ip: $T/ip-add is run after each "route add", $T/ip-show in place of "route show", while there.
cat > "$T/bin/ip" << EOF2
#!/bin/sh
echo ip >> "$T/procs"
[ "\$3" = show ] && [ -e "$T/ip-show" ] && exec sh "$T/ip-show"
\$BUSYBOX ip "\$@"; rc=\$?
[ "\$3" = add ] && [ -e "$T/ip-add" ] && sh "$T/ip-add"
exit \$rc
EOF2
# Nothing is logged under the lock: a hanging syslogd would hold up the DHCP client's run.
cat > "$T/bin/logger" << EOF2
#!/bin/sh
flock -n "$T/run/net-routes.lock" true || touch "$T/under-the-lock"
echo "\$*" >> "$T/log"
EOF2
chmod +x "$T/bin/"*
: > "$T/procs"
routes() { : > "$T/procs"; PATH="$T/bin:$PATH" CON_NG_IP="$T/bin/ip" CON_NG_LOGGER="$T/bin/logger" CON_NG_RUN="$T/run" $BUSYBOX sh "$script" "$@"; }
now() { { ip -4 route show; ip -6 route show; } | sed 's/ proto.*//; s/ metric.*//; s/ *$//' | grep " via "; }

ip link set lo up
ip link add eth0 type veth peer name eth1
ip link set eth0 up; ip link set eth1 up
ip addr add 192.0.2.10/24 dev eth0
ip -6 addr add 2001:db8::10/64 dev eth0 nodad
ip route add default via 192.0.2.1 dev eth0
ip route add 203.0.113.0/24 via 192.0.2.7 dev eth0 # someone else's

routes "$T/none"
[ -e "$T/run/net-routes.added" ] && fail "no routes: something was kept"
printf 'eth0 198.51.100.0/24 192.0.2.254\neth0 198.51.101.7/32 192.0.2.254\neth0 2001:db8:1::/48 fe80::1\neth0 2001:db8:2::5/128 2001:db8::1\n' > "$T/routes"
routes "$T/routes"
want="default via 192.0.2.1 dev eth0
198.51.100.0/24 via 192.0.2.254 dev eth0
198.51.101.7 via 192.0.2.254 dev eth0
203.0.113.0/24 via 192.0.2.7 dev eth0
2001:db8:1::/48 via fe80::1 dev eth0
2001:db8:2::5 via 2001:db8::1 dev eth0"
[ "$(now)" = "$want" ] || fail "added: $(now)"
routes "$T/routes"; routes "$T/routes"
[ "$(now)" = "$want" ] || fail "again: $(now)"
[ -s "$T/log" ] && fail "all there, and logged: $(cat "$T/log")"
# A socket taken down loses them; the next run brings them back, but not the others'.
ip link set eth0 down; ip link set eth0 up; ip -6 addr add 2001:db8::10/64 dev eth0 nodad 2> /dev/null
routes "$T/routes"
[ "$(now)" = "$(echo "$want" | grep -v '^default\|^203')" ] || fail "after the socket was down: $(now)"
# One changed, one gone; another's route to the same place is not ours to take.
ip route add 203.0.113.0/24 via 192.0.2.7 dev eth0
printf 'eth0 198.51.100.0/24 192.0.2.253\neth0 2001:db8:1::/48 fe80::1\n' > "$T/routes"
routes "$T/routes"
[ "$(now)" = "198.51.100.0/24 via 192.0.2.253 dev eth0
203.0.113.0/24 via 192.0.2.7 dev eth0
2001:db8:1::/48 via fe80::1 dev eth0" ] || fail "changed: $(now)"
# One that cannot be set (no lease yet): the others are; logged the second time, once.
printf 'eth1 198.51.102.0/24 10.9.8.7\neth0 198.51.100.0/24 192.0.2.253\n' > "$T/routes"
routes "$T/routes"
[ -s "$T/log" ] && fail "logged the first time: $(cat "$T/log")"
routes "$T/routes"; routes "$T/routes"; routes "$T/routes"
[ "$(grep -c '^-t network the route to 198.51.102.0/24 via 10.9.8.7 on eth1 could not be set (tried again when the network changes, and every minute): ip: RTNETLINK' "$T/log")" = 1 ] &&
    [ "$(wc -l < "$T/log")" = 1 ] || fail "the log: $(cat "$T/log")"
ip addr add 10.9.8.1/24 dev eth1 # the lease
routes "$T/routes"
now | grep -qx "198.51.102.0/24 via 10.9.8.7 dev eth1" || fail "after the lease: $(now)"
[ -e "$T/run/net-routes.told" ] && fail "set, and still told"
# Nothing has changed: no program is started, whether all are set or a logged one waits.
nothing() { [ -s "$T/procs" ] && fail "$1, nothing changed: $(sort "$T/procs" | uniq -c | tr -s ' \n' ' ')"; }
routes "$T/routes"; routes "$T/routes"; nothing "all set"
printf 'eth1 198.51.102.0/24 10.9.8.7\neth0 198.51.100.0/24 192.0.2.253\neth1 2001:db8:3::/48 2001:db8:9::1\n' > "$T/routes"
routes "$T/routes"; routes "$T/routes"; routes "$T/routes"; nothing "one fails, logged"
n=0; while [ $n -lt 6 ]; do routes "$T/routes"; [ -s "$T/procs" ] && break; n=$((n + 1)); done
[ $n -lt 6 ] || fail "one fails, logged: not tried again within a minute"
# One that works again and fails again is logged again, though another fails all the while.
printf 'eth1 198.51.102.0/24 10.9.8.7\neth1 198.51.103.0/24 10.9.9.7\n' > "$T/routes"
ip addr del 10.9.8.1/24 dev eth1
: > "$T/log"; routes "$T/routes"; routes "$T/routes"
ip addr add 10.9.8.1/24 dev eth1; routes "$T/routes"
ip addr del 10.9.8.1/24 dev eth1; routes "$T/routes"; routes "$T/routes"; routes "$T/routes"
[ "$(grep -c '198.51.102.0/24' "$T/log")" = 2 ] && [ "$(grep -c '198.51.103.0/24' "$T/log")" = 1 ] || fail "fails again: $(cat "$T/log")"
# None wanted any more.
rm "$T/routes"; routes "$T/routes"
[ "$(now)" = "203.0.113.0/24 via 192.0.2.7 dev eth0" ] || fail "none: $(now)"
[ -e "$T/run/net-routes.added" ] && fail "none, and still kept"

# A route that was there already is somebody else's (the DHCP client's): it stays.
echo 'eth0 203.0.113.0/24 192.0.2.7' > "$T/routes"
routes "$T/routes"; rm "$T/routes"; routes "$T/routes"
[ "$(now)" = "203.0.113.0/24 via 192.0.2.7 dev eth0" ] || fail "another's identical route: $(now)"
# The unit's own networks, however late their address comes (a lease): no route to one or into
# one; one set before goes. Logged once. Wider ones and others' are left.
goes() { [ "$(ip route get "$1" | sed -n '1s/ src.*//; 1s/ from :://; 1s/ proto.*//; 1s/ metric.*//; 1s/ *$//p')" = "$2" ]; }
ip addr add 192.168.250.1/24 dev eth1
printf 'eth1 10.1.2.0/24 192.168.250.9\neth1 10.1.2.128/25 192.168.250.9\neth1 10.1.0.0/16 192.168.250.9\neth1 2001:db8:5:1::/64 fe80::9\neth1 2001:db8::/40 fe80::9\neth1 10.1.3.0/24 192.168.250.9\n' > "$T/routes"
: > "$T/log"
routes "$T/routes"
goes 10.1.2.77 "10.1.2.77 via 192.168.250.9 dev eth1" || fail "before the lease: $(now)"
ip addr add 10.1.2.3/24 dev eth0; ip -6 addr add 2001:db8:5:1::3/48 dev eth0 nodad
routes "$T/routes"; routes "$T/routes"
goes 10.1.2.77 "10.1.2.77 dev eth0" && goes 10.1.2.200 "10.1.2.200 dev eth0" || fail "the lease's network by the route: $(now)"
goes 2001:db8:5:1::7 "2001:db8:5:1::7 dev eth0" || fail "IPv6, own network by the route: $(ip route get 2001:db8:5:1::7)"
[ "$(now | grep -v ^203)" = "10.1.0.0/16 via 192.168.250.9 dev eth1
10.1.3.0/24 via 192.168.250.9 dev eth1
2001:db8::/40 via fe80::9 dev eth1" ] || fail "with the lease: $(now)"
[ "$(grep -c "is not set: the unit is on that network itself (10.1.2.0/24 on eth0)" "$T/log")" = 2 ] && [ "$(wc -l < "$T/log")" = 3 ] || fail "own networks, the log: $(cat "$T/log")"
routes "$T/routes"; nothing "own networks"
# The lease goes and comes: the route is in force between, and gone again after.
ip addr del 10.1.2.3/24 dev eth0; routes "$T/routes"
goes 10.1.2.77 "10.1.2.77 via 192.168.250.9 dev eth1" || fail "the lease gone: $(now)"
ip addr add 10.1.2.3/24 dev eth0; routes "$T/routes"
goes 10.1.2.77 "10.1.2.77 dev eth0" || fail "the lease back: $(now)"
# Somebody else's route into an own network is not taken away.
ip route add 10.1.2.64/26 via 10.1.2.9 dev eth0
printf 'eth0 10.1.2.64/26 10.1.2.9\n' > "$T/routes"; routes "$T/routes"
[ "$(now | grep -v ^203)" = "10.1.2.64/26 via 10.1.2.9 dev eth0" ] || fail "another's inside an own network: $(now)"
ip route del 10.1.2.64/26; rm "$T/routes"; routes "$T/routes"
ls "$T/run" | grep -v lock | grep -q . && fail "none, and still kept: $(ls "$T/run")"
ip addr del 10.1.2.3/24 dev eth0; ip -6 addr del 2001:db8:5:1::3/48 dev eth0; ip addr del 192.168.250.1/24 dev eth1

# A lease that arrives while the routes are being added is seen at the next look.
ip addr add 192.168.250.1/24 dev eth1
printf 'eth1 10.1.2.0/24 192.168.250.9\neth1 10.1.3.0/24 192.168.250.9\n' > "$T/routes"
echo "rm $T/ip-add; ip addr add 10.1.2.3/24 dev eth0" > "$T/ip-add"
routes "$T/routes"
[ ! -e "$T/ip-add" ] && goes 10.1.2.77 "10.1.2.77 via 192.168.250.9 dev eth1" || fail "a lease meanwhile: the test"
routes "$T/routes"
goes 10.1.2.77 "10.1.2.77 dev eth0" || fail "a lease that came while it ran is missed: $(now)"
routes "$T/routes"; routes "$T/routes"; nothing "after the lease"
ip addr del 10.1.2.3/24 dev eth0; rm "$T/routes"; routes "$T/routes"
ours() { now | grep -v ^203; }
[ -z "$(ours)" ] || fail "after the lease, none wanted: $(ours)"
# Killed while it adds: what it added is known as its own.
printf 'eth1 10.1.4.0/24 192.168.250.9\neth1 10.1.5.0/24 192.168.250.9\n' > "$T/routes"
printf '%s\n' "rm $T/ip-add; kill -9 \$(cat $T/pid)" > "$T/ip-add"
CON_NG_IP="$T/bin/ip" CON_NG_LOGGER="$T/bin/logger" CON_NG_RUN="$T/run" PATH="$T/bin:$PATH" \
    sh -c 'echo $$ > "$1/pid"; exec $BUSYBOX sh "$2" "$1/routes"' - "$T" "$script" 2> /dev/null
[ "$(ours)" = "10.1.4.0/24 via 192.168.250.9 dev eth1" ] || fail "killed: the test: $(ours)"
rm "$T/routes"; routes "$T/routes"
[ -z "$(ours)" ] || fail "killed, and its route stays for good: $(ours)"
# No room in /run for the record, or no rename: nothing is added.
printf 'eth1 10.1.4.0/24 192.168.250.9\n' > "$T/routes"
rm -f "$T/run/net-routes.added.new"; ln -s /dev/full "$T/run/net-routes.added.new"
routes "$T/routes" 2> /dev/null
[ -z "$(ours)" ] || fail "no room for the record, and added: $(ours)"
rm -f "$T/run/net-routes.added.new"
mv "$T/bin/mv" "$T/mv"; printf '#!/bin/sh\nexit 1\n' > "$T/bin/mv"; chmod +x "$T/bin/mv"
routes "$T/routes" 2> /dev/null
[ -z "$(ours)" ] || fail "no rename of the record, and added: $(ours)"
mv "$T/mv" "$T/bin/mv"
routes "$T/routes"
[ "$(ours)" = "10.1.4.0/24 via 192.168.250.9 dev eth1" ] || fail "room again: $(ours)"
# The kernel's routes cannot be read, or not sorted (no memory for awk): nothing is done, and
# what was added stays known.
echo 'eth1 10.1.5.0/24 192.168.250.9' >> "$T/routes"
echo 'exit 1' > "$T/ip-show"; routes "$T/routes"; rm "$T/ip-show"
[ "$(ours)" = "10.1.4.0/24 via 192.168.250.9 dev eth1" ] || fail "routes not read, and changed: $(ours)"
mv "$T/bin/awk" "$T/awk"; printf '#!/bin/sh\nexit 1\n' > "$T/bin/awk"; chmod +x "$T/bin/awk"
routes "$T/routes"; mv "$T/awk" "$T/bin/awk"
[ "$(ours)" = "10.1.4.0/24 via 192.168.250.9 dev eth1" ] || fail "no awk, and changed: $(ours)"
rm "$T/routes"; routes "$T/routes"
[ -z "$(ours)" ] || fail "no awk, and its route stays for good: $(ours)"
ip addr del 192.168.250.1/24 dev eth1
[ -e "$T/under-the-lock" ] && fail "logged while the lock is held"

# flush-ra: only what a real router advertisement gave.
ip -6 route add default via fe80::9 dev eth0
ip -6 route add 2001:db8:7::/48 via 2001:db8::1 dev eth0
before=$(ip -6 route show dev eth0 | sort)
for i in eth0; do echo 1 > /proc/sys/net/ipv6/conf/$i/accept_ra; echo 1 > /proc/sys/net/ipv6/conf/$i/autoconf; done
if command -v python3 > /dev/null; then
    n=0
    while [ $n -lt 30 ] && ip -6 addr show dev eth1 | grep -q tentative; do sleep 0.2; n=$((n + 1)); done
    python3 - << 'PY'
import socket, struct
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
i = socket.if_nametoindex("eth1")
prefix = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 3600, 1800, 0) + socket.inet_pton(socket.AF_INET6, "2001:db8:abcd::")
s.sendto(struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + prefix, ("ff02::1", 0, 0, i))
PY
    n=0
    while [ $n -lt 30 ] && ! ip -6 route show dev eth0 | grep -q "^2001:db8:abcd::/64"; do sleep 0.2; n=$((n + 1)); done
    ip -6 route show dev eth0 | grep -q "^default .*proto ra" || fail "the test's advertisement gave no route: $(ip -6 route show dev eth0)"
    routes flush-ra eth0
    [ "$(ip -6 route show dev eth0 | sort)" = "$before" ] || fail "flush-ra: $(ip -6 route show dev eth0) (before: $before)"
fi
# Joined sockets: the routes are bond0's; where they could not be joined, eth0's, which has its settings.
# (/sys of the test shows the host's devices: a directory instead)
export CON_NG_SYSNET="$T/sys"
routes "$T/none"; ip addr flush dev eth0; ip link set eth0 up; ip addr add 192.0.2.10/24 dev eth0
echo "bond0 198.51.100.0/24 192.0.2.254" > "$T/joined"
routes "$T/joined"; now | grep -qx "198.51.100.0/24 via 192.0.2.254 dev eth0" || fail "not joined: $(now); $(cat "$T/log")"
routes "$T/none"; ip addr flush dev eth0; ip link add bond0 type veth peer name y; ip link set bond0 up; ip link set y up; ip addr add 192.0.2.10/24 dev bond0; mkdir -p "$T/sys/bond0"
routes "$T/joined"; now | grep -qx "198.51.100.0/24 via 192.0.2.254 dev bond0" || fail "joined: $(now); $(cat "$T/log")"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
