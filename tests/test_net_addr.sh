#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Test of usr/lib/con-ng/net-addr, with ifup, ifdown and the kernel stood in for: what it brings
# up and takes down, by which file, and what it does after one that was ended half way. With the
# image's own programs in a kernel: tests/net_join_qemu.py. Run from the repository root.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/net-addr
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "$T/bin" "$T/run/net" "$T/pids"
for d in eth0 eth1 bond0; do mkdir -p "$T/conf/$d"; for k in disable_ipv6 autoconf accept_ra; do echo x > "$T/conf/$d/$k"; done; done
# ifup and ifdown say the device and the address lines they were given.
for c in ifup ifdown; do
    printf '#!/bin/sh\necho "%s $4 $(sed -n "s/^	address //p" "$3" | tr "\\n" " ")$(grep -o manual "$3")" >> "%s/calls"\n[ ! -e "%s/hang-%s" ] || exec sleep 30\n' $c "$T" "$T" $c > "$T/bin/$c"
done
for c in ip net-routes kill; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' $c "$T" > "$T/bin/$c"; done
chmod +x "$T/bin/"*
export PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" CON_NG_IP=ip CON_NG_NET_ROUTES=net-routes CON_NG_IPV6_CONF="$T/conf" \
    CON_NG_DHCP_PIDS="$T/pids" CON_NG_KILL="$T/bin/kill" CON_NG_RESOLV="$T/resolv.conf"
na() { : > "$T/calls"; sh "$script" "$@"; }
calls() { grep "^if\|^kill" "$T/calls" | sed 's/ *$//' | tr '\n' ,; }
v6() { cat "$T/conf/$1/disable_ipv6" "$T/conf/$1/autoconf" "$T/conf/$1/accept_ra" | tr -d '\n'; }
apart() { rm -f "$T/run/net/joined"; printf 'auto eth0\niface eth0 inet static\n\taddress 192.0.2.10\n\nauto eth1\niface eth1 inet static\n\taddress 192.168.250.1\n' > "$T/run/net/interfaces"; printf 'eth0 auto\neth1 local\n' > "$T/run/net/ipv6"; }
joined() { echo failover > "$T/run/net/joined"; printf 'auto bond0\niface bond0 inet static\n\taddress %s\n' "$1" > "$T/run/net/interfaces"; printf 'bond0 static ra\neth0 off\neth1 off\n' > "$T/run/net/ipv6"; }

apart; na up eth0; [ "$(calls)" = "ifup eth0 192.0.2.10," ] && [ "$(v6 eth0)" = 011 ] || fail "up: $(calls) $(v6 eth0)"
na up eth0; [ -z "$(calls)" ] || fail "up again: $(calls)"
na up eth1; [ "$(calls)" = "ifup eth1 192.168.250.1," ] || fail "eth1: $(calls)"
# Joined: each goes down by what it was brought up with; bond0 takes the settings.
joined 192.0.2.10
na down eth0; [ "$(calls)" = "ifdown eth0 192.0.2.10," ] || fail "down eth0: $(calls)"
na down eth1; na down eth1; [ "$(calls)" = "ifdown eth1 manual," ] || fail "down, not up: $(calls)"
na up bond0; [ "$(calls)" = "ifup bond0 192.0.2.10," ] && [ "$(v6 bond0)" = 001 ] || fail "up bond0: $(calls) $(v6 bond0)"
[ "$(grep -c '^iface' "$T/run/net.up")" = 1 ] && grep -q '^iface bond0' "$T/run/net.up" || fail "net.up: $(cat "$T/run/net.up")"
sh "$script" dynamic bond0 || fail "routes by advertisements are not dynamic"
# Joining failed: eth0 alone with bond0's settings and mode, eth1 without any.
na down bond0; na up eth0; na up eth1
[ "$(grep -c '^iface' "$T/run/net.up")" = 1 ] && grep -q '^iface eth0' "$T/run/net.up" && [ "$(v6 eth0)" = 001 ] || fail "alone: $(cat "$T/run/net.up") $(v6 eth0)"
mv "$T/conf/bond0" "$T/conf/x"; echo x > "$T/conf/eth0/disable_ipv6"; na ipv6 "$T/run/net/ipv6"; mv "$T/conf/x" "$T/conf/bond0"
[ "$(v6 eth0)" = 001 ] && [ "$(cat "$T/conf/eth1/disable_ipv6")" = 1 ] || fail "alone, ipv6: $(v6 eth0) $(v6 eth1)"
# Other settings: down as it was, up as set. The lease's client and name servers go; others' stay.
joined 192.0.2.11; sleep 60 & p=$!; echo $p > "$T/pids/udhcpc.eth0.pid"
printf 'nameserver 192.0.2.53 # eth0\nnameserver 192.0.2.54 # eth01\n' > "$T/resolv.conf"
na up eth0; [ "$(calls)" = "ifdown eth0 192.0.2.10,ifup eth0 192.0.2.11," ] || fail "other settings: $(calls) (a pid that is not udhcpc's is not signalled)"
[ "$(cat "$T/resolv.conf")" = "nameserver 192.0.2.54 # eth01" ] || fail "name servers: $(cat "$T/resolv.conf")"
kill "$p"; rm -f "$T/pids/"*
# Ended half way, and left at work: ended, and brought up anew, down first.
na down eth0; : > "$T/hang-ifup"; sh "$script" up eth0 & p=$!
i=0; while ! grep -qs "^$p " "$T/run/net-addr.half.eth0" && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
rm "$T/hang-ifup"; na up eth0
[ "$(calls)" = "ifdown eth0 manual,ifup eth0 192.0.2.11," ] || fail "after one left at work: $(calls)"
kill -0 "$p" 2> /dev/null && [ "$(cut -d' ' -f3 "/proc/$p/stat" 2> /dev/null)" != Z ] && fail "the one left at work is still there"
wait "$p" 2> /dev/null
# Ended while it was taken down, and another device handled before it: still not taken for up.
: > "$T/hang-ifdown"; sh "$script" down eth0 & p=$!
i=0; while ! grep -qs "^$p " "$T/run/net-addr.half.eth0" && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
rm "$T/hang-ifdown"; na down bond0; na down eth1; na up eth0; wait "$p" 2> /dev/null
[ "$(calls)" = "ifdown eth0 192.0.2.11,ifup eth0 192.0.2.11," ] || fail "half down, another device between: $(calls)"
ls "$T/run/" | grep -q half && fail "a mark left: $(ls "$T/run")"
# The same number, but another process: never ended.
sleep 60 & p=$!; echo "$p 1" > "$T/run/net-addr.half.eth0"; na up eth0
kill -0 "$p" || fail "a stranger with the number was ended"
kill "$p"
sh "$script" up eth2 2> /dev/null; [ $? = 2 ] || fail "eth2 taken"
# Back on eth0: a lease that came by it stays; one by eth1, or kept like that, is asked for anew.
cp "$(command -v sleep)" "$T/bin/udhcpc" 2> /dev/null; "$T/bin/udhcpc" 60 & p=$!; echo $p > "$T/pids/udhcpc.bond0.pid"
if [ "$(cat "/proc/$p/comm")" = udhcpc ]; then
    printf '#!/bin/sh\necho "ip $*" >> "%s/calls"\ncase "$*" in *" show "*) echo "    inet 192.0.2.10/24" ;; esac\n' "$T" > "$T/bin/ip"
    echo "eth0 900" > "$T/run/net-lease.bond0"; na renew bond0; [ -z "$(calls)" ] || fail "eth0's own lease let go: $(calls)"
    for by in "eth1 900" "- 900"; do
        echo "$by" > "$T/run/net-lease.bond0"; na renew bond0; [ "$(calls)" = "kill -USR2 $p,kill -USR1 $p," ] || fail "a lease by '$by': $(calls)"
    done
    echo "eth0 900" > "$T/run/net-lease.bond0"; : > "$T/run/net-lease.again"
    na renew bond0; [ "$(calls)" = "kill -USR2 $p,kill -USR1 $p," ] || fail "a lease that came in as eth0 was taken again: $(calls)"
    na renew bond0; [ -z "$(calls)" ] || fail "asked for twice: $(calls)"
else
    fail "no stand-in for udhcpc"
fi
kill "$p"

# net-lease, the DHCP client's script for bond0.
lease=${script%/net-addr}/net-lease; L=$T/run/net-lease.bond0
mkdir -p "$T/sys/bond0/bonding"
printf '#!/bin/sh\necho "script $* $router" >> "%s/calls"\n' "$T" > "$T/bin/default.script"
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"; chmod +x "$T/bin/"*
export CON_NG_SYSNET="$T/sys" CON_NG_JOIN_KNOWN="$T/known" CON_NG_UDHCPC_SCRIPT="$T/bin/default.script" CON_NG_UPTIME="$T/uptime"
nl() { # nl SOCKET UPTIME EVENT [ROUTER]: what it called, then its note
    : > "$T/calls"; echo "$1" > "$T/sys/bond0/bonding/active_slave"; echo "$2.55 1.0" > "$T/uptime"
    lease=600 serverid=192.0.2.53 router=${4:-} staticroutes='' sh "$lease" "$3"; got="$(tr '\n' , < "$T/calls")$(cat "$L" 2> /dev/null)"; }
known="192.0.2.1 02:00:00:00:00:fe"
rm -f "$L" "$T/known"
nl eth1 100 bound 198.51.100.1; [ "$got" = "script bound 198.51.100.1,eth1 700" ] || fail "lease, nothing known: $got"
echo "$known" > "$T/known"
nl eth0 100 bound 198.51.100.1; [ "$got" = "script bound 198.51.100.1,eth0 700" ] || fail "lease by eth0, another gateway: $got"
nl eth0 200 renew 192.0.2.1; [ "$got" = "script renew 192.0.2.1,eth0 800" ] || fail "lease by eth0: $got"
nl eth1 300 renew 192.0.2.1; [ "$got" = "script renew 192.0.2.1,eth1 900" ] || fail "the same server by eth1: $got"
nl eth0 300 renew 192.0.2.1
nl eth1 310 bound 2.0.2.1; [ "${got##*,}" = "- 900" ] && case "$got" in "logger "*"is not taken,- 900") ;; *) false ;; esac || fail "another server by eth1: $got"
nl eth1 320 bound 2.0.2.1; [ "$got" = "- 900" ] || fail "another server by eth1, again: $got"
nl eth0 330 deconfig; [ "$got" = "- 900" ] || fail "asked anew by eth0, the lease still valid: $got"
nl eth0 340 leasefail; [ "$got" = "- 900" ] || fail "nobody answers by eth0 yet: $got"
nl eth0 350 bound 192.0.2.1; [ "$got" = "script bound 192.0.2.1,eth0 950" ] || fail "eth0's server answers: $got"
nl eth1 360 deconfig; [ "$got" = "- 950" ] || fail "refused by eth1's server: $got"
nl eth1 951 leasefail; [ "$got" = "script deconfig ,script leasefail ," ] || fail "run out: $got"
nl eth0 960 bound 192.0.2.1; nl eth0 970 deconfig; [ "$got" = "script deconfig ," ] || fail "let go by eth0: $got"
# The one kept runs out while another server goes on answering by eth1: no address then.
nl eth0 960 bound 192.0.2.1; nl eth1 970 bound 2.0.2.1; [ "${got##*,}" = "- 1560" ] || fail "kept: $got"
nl eth1 1560 renew 2.0.2.1; [ "$got" = "script deconfig 2.0.2.1," ] || fail "the kept one has run out, another server answers: $got"
echo "198.51.100.9 02:00:00:00:00:01" > "$T/run/net-join.trust"
nl eth1 980 bound 198.51.100.9; [ "$got" = "script bound 198.51.100.9,eth1 1580" ] || fail "a gateway known since the joining: $got"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
