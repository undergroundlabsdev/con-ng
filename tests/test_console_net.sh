#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the network half of console-sync
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-sync): a changed network.json
# with a trial id is applied and put on trial; confirmed, what was applied (root's own copy)
# becomes the good settings, in root's file; not confirmed in time, the good ones are applied
# again; settings that cannot be applied are not; at start ("boot"), the good settings are
# applied and an unconfirmed change dropped. Root never writes in the service's directory.
# Run from the repository root.
set -u
sync=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-sync
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

mkdir -p "$T/bin" "$T/state" "$T/run" "$T/good"
for i in eth0 eth1; do mkdir -p "$T/proc/$i"; for k in disable_ipv6 autoconf accept_ra; do echo x > "$T/proc/$i/$k"; done; done
printf 'auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$T/image-interfaces"
# The service's program: network-files makes the files from the settings given. Here the
# "settings" are already interfaces text (after a first line with the trial id), copied as
# they are; it fails when told to.
cat > "$T/bin/consoled" <<EOS
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
case "\$3" in
network-files)
    [ -f "$T/fail" ] && { echo "both sockets off" >&2; exit 1; }
    if [ -f "\$4" ]; then grep -v 'trial\|^ipv6 ' "\$4" > "\$5/interfaces"; cp "\$4" "\$5/settings.json"
        grep '^ipv6 ' "\$4" | sed 's/^ipv6 //' > "\$5/ipv6"
        grep '^syslog ' "\$4" | sed 's/^syslog //' > "\$5/syslog"
    else cp "$T/image-interfaces" "\$5/interfaces"; echo defaults > "\$5/settings.json"; fi
    echo h > "\$5/hostname"; : > "\$5/resolv.conf" ;;
esac
exit 0
EOS
# ifup records what the kernel's IPv6 switch was when it ran: an address can only be added
# once IPv6 is on.
printf '#!/bin/sh\necho "ifup $* (disable_ipv6 $(cat %s/proc/$3/disable_ipv6 2>/dev/null))" >> "%s/calls"\n' "$T" "$T" > "$T/bin/ifup"
for c in logger ifdown hostname chown killall mount start-stop-daemon; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
printf '#!/bin/sh\nexit 0\n' > "$T/bin/mountpoint"
printf '#!/bin/sh\necho "kill $*" >> "%s/calls"\n' "$T" > "$T/bin/killrec"
chmod +x "$T/bin/"*
at() { # at NOW [ARG]: one round of console-sync at that time
    : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_SYNC_ONCE=1 \
        RESOLV_MADE="${RESOLV_MADE:-}" CON_NG_NOW="$1" CON_NG_NET_IMAGE="$T/image-interfaces" CON_NG_RESOLV="$T/resolv.conf" CON_NG_NET_GOOD="$T/good/network.good.json" CON_NG_IPV6_CONF="$T/proc" \
        CON_NG_SYSNET="$T/sys" CON_NG_DHCP_PIDS="$T/varrun" CON_NG_PROC="$T/pproc" CON_NG_KILL="$T/bin/killrec" \
        sh "$sync" ${2:-} > /dev/null 2>&1
}
w=$T/state/network.json g=$T/good/network.good.json
made() { grep -q "^consoled -state $T/state network-files $1 " "$T/calls" && grep -q "^hostname -F $T/run/net/hostname" "$T/calls"; }
up() { grep -q "^ifup -i $T/run/net/interfaces $1 " "$T/calls"; }
down() { grep -q "^ifdown -i $2 $1\$" "$T/calls"; }
touched() { grep -q '^ifup\|^ifdown' "$T/calls"; }
# settings TRIAL ETH1: eth0 by DHCP as in the image; eth1 "static" or "off".
settings() {
    printf '"trial": "%s"\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' "$1"
    [ "$2" = static ] && printf '\nauto eth1\niface eth1 inet static\n\taddress 192.0.2.1\n\tnetmask 255.255.255.0\n'
    return 0
}

at 1000; touched && fail "no settings: the network was touched"
settings t1 static > "$w"; at 1000
made "$w" || fail "a change on trial: not made: $(cat "$T/calls")"
up eth1 || fail "eth1 given an address: not brought up: $(cat "$T/calls")"
grep -q 'ifdown.* eth0\|ifup.* eth0' "$T/calls" && fail "eth0 unchanged, but taken down or up"
grep -q 'ifdown.* -a\|ifup.* -a' "$T/calls" && fail "every socket was restarted"
[ "$(cat "$T/run/net-trial" 2>/dev/null)" = "t1 1120" ] || fail "the trial: '$(cat "$T/run/net-trial" 2>/dev/null)'"
at 1050; touched && fail "during the trial, nothing confirmed: the network was touched"
echo t1 > "$T/state/network.confirm"; at 1060
cmp -s "$w" "$g" || fail "confirmed: what was applied is not the good settings"
[ -f "$T/run/net-trial" ] && fail "confirmed: still on trial"
touched && fail "confirmed: the network was touched"
# The files the good settings run on are kept beside them (net-good/), root's: the copy of
# the system in RAM, which has no console service to make them, starts the network from them.
cmp -s "$T/run/net/interfaces" "$T/good/net-good/interfaces" || fail "confirmed: the interfaces of the good settings not kept: $(ls "$T/good" 2>&1)"
grep -q 'iface eth1 inet static' "$T/good/net-good/interfaces" 2>/dev/null || fail "confirmed: the kept interfaces are not the confirmed ones"
[ -f "$T/good/net-good/hostname" ] || fail "confirmed: the host name not kept"
# A second change (eth1 off), not confirmed: undone at the deadline. The wanted settings are
# the service's; root does not write them back.
settings t2 off > "$w"; cp "$w" "$T/t2"; at 2000
grep -q 'iface eth1 inet static' "$T/good/net-good/interfaces" 2>/dev/null || fail "a change on trial replaced the kept interfaces"
made "$w" || fail "the second change: not made"
grep -q "^ifdown -i .* eth1$" "$T/calls" || fail "eth1 off: not taken down: $(cat "$T/calls")"
up eth1 && fail "eth1 off: brought up"
echo t1 > "$T/state/network.confirm"; at 2050
[ -f "$T/run/net-trial" ] || fail "a confirm with an old trial's id was taken"
at 2121
made "$g" || fail "past the deadline: the good settings were not made again: $(cat "$T/calls")"
up eth1 || fail "past the deadline: eth1 not brought back"
cmp -s "$w" "$T/t2" || fail "past the deadline: root wrote in the service's directory"
[ -f "$T/run/net-trial" ] && fail "past the deadline: still on trial"
grep -q '^logger -t console .*undone' "$T/calls" || fail "the undoing was not logged"
grep -q 'iface eth1 inet static' "$T/good/net-good/interfaces" 2>/dev/null || fail "undone: the kept interfaces are not the good ones"
at 2200; touched && fail "after undoing: touched again"
# A confirmation, then a new change before the next round: what is kept is what was applied
# and confirmed (t3), never the new change (t4), which goes on trial of its own.
settings t3 static > "$w"; at 2300
echo t3 > "$T/state/network.confirm"; settings t4 off > "$w"; at 2310
grep -q '"trial": "t3"' "$g" || fail "the confirmed change was not the one kept: $(head -n 1 "$g")"
at 2320; made "$w" || fail "the change after the confirmation was not applied"
[ "$(cut -d' ' -f1 "$T/run/net-trial" 2>/dev/null)" = t4 ] || fail "the change after the confirmation is not on trial"
echo t4 > "$T/state/network.confirm"; at 2330
# Only the host name changes: no socket is touched.
sed 's/t4/t9/' "$g" > "$w"; at 2400
made "$w" || fail "a host name change: not made"
touched && fail "a host name change: a socket was restarted: $(cat "$T/calls")"
echo t9 > "$T/state/network.confirm"; at 2410
# Settings that cannot be applied: nothing taken down, no trial.
touch "$T/fail"; settings t5 off > "$w"; at 3000
touched && fail "unusable settings: the network was touched"
[ -f "$T/run/net-trial" ] && fail "unusable settings: put on trial"
grep -q '^logger -t console .*not applied' "$T/calls" || fail "unusable settings: not logged"
rm -f "$T/fail"
# IPv6 per socket: the kernel's settings follow the list network-files made.
v6() { cat "$T/proc/$1/disable_ipv6" "$T/proc/$1/autoconf" "$T/proc/$1/accept_ra" | tr '\n' ' '; }
printf '"trial": "t20"\nipv6 eth0 auto\nipv6 eth1 off\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2500
[ "$(v6 eth0)" = "0 1 1 " ] || fail "eth0 IPv6 auto: $(v6 eth0)"
[ "$(cat "$T/proc/eth1/disable_ipv6")" = 1 ] || fail "eth1 IPv6 off: $(v6 eth1)"
printf '"trial": "t21"\nipv6 eth0 static ra\nipv6 eth1 off\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2510
[ "$(v6 eth0)" = "0 0 1 " ] || fail "eth0 IPv6 fixed, no gateway: $(v6 eth0)"
printf '"trial": "t22"\nipv6 eth0 static\nipv6 eth1 off\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2520
[ "$(v6 eth0)" = "0 0 0 " ] || fail "eth0 IPv6 fixed with a gateway: $(v6 eth0)"
echo t22 > "$T/state/network.confirm"; at 2530

# A socket that was off, given a fixed IPv6 address: IPv6 is on before it is brought up.
echo 1 > "$T/proc/eth1/disable_ipv6"
printf '"trial": "t23"\nipv6 eth0 auto\nipv6 eth1 static\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n\nauto eth1\niface eth1 inet6 static\n\taddress 2001:db8:1::2\n\tnetmask 64\n' > "$w"; at 2540
grep -q "^ifup -i $T/run/net/interfaces eth1 (disable_ipv6 0)" "$T/calls" || fail "eth1 brought up with IPv6 still off: $(grep ifup "$T/calls")"
echo t23 > "$T/state/network.confirm"; at 2550

# The syslog server: syslogd started again, sending there too; unchanged, left alone; none,
# started again without it.
printf '"trial": "t30"\nsyslog 203.0.113.31:514\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2600
grep -q '^start-stop-daemon --stop --pidfile /var/run/syslogd.pid' "$T/calls" || fail "syslogd was not stopped"
grep -q '^start-stop-daemon --start --background --make-pidfile --pidfile /var/run/syslogd.pid --exec /sbin/syslogd -- -n -L -R 203.0.113.31:514' "$T/calls" ||
    fail "syslogd not started with the server: $(grep start-stop "$T/calls")"
sed 's/t30/t31/' "$w" > "$w.x"; mv "$w.x" "$w"; at 2610
grep -q '^start-stop-daemon' "$T/calls" && fail "an unchanged syslog server: syslogd started again"
printf '"trial": "t32"\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2620
grep -q -- '--exec /sbin/syslogd -- -n$' "$T/calls" || fail "no syslog server: syslogd not started plainly: $(grep start-stop "$T/calls")"
echo t32 > "$T/state/network.confirm"; at 2630

# DNS: settings that make a resolv.conf replace the old one, even with no servers in it;
# settings with DHCP leave it to the DHCP client.
echo "nameserver 192.0.2.53" > "$T/resolv.conf"
printf '"trial": "t40"\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; RESOLV_MADE=empty at 2700
[ -f "$T/resolv.conf" ] && [ ! -s "$T/resolv.conf" ] || fail "fixed settings with no DNS: the old servers were kept: '$(cat "$T/resolv.conf")'"
echo t40 > "$T/state/network.confirm"; at 2710

# A pipe planted for the confirmation, or for the settings, never stops root's loop.
printf '"trial": "t50"\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2800
mkfifo "$T/state/network.confirm"
( at 2810 ) & p=$!; sleep 3
if kill -0 $p 2> /dev/null; then fail "a pipe for the confirmation stopped root's loop"; kill $p; fi
rm -f "$T/state/network.confirm"; at 3000
[ -f "$T/run/net-trial" ] && fail "after the pipe, the trial was not undone at its deadline"
rm -f "$w"; mkfifo "$w"
( at 3010 ) & p=$!; sleep 3
if kill -0 $p 2> /dev/null; then fail "a pipe for the settings stopped root's loop"; kill $p; fi
rm -f "$w"

# A link planted for the good settings in the service's directory is never used.
ln -sf /etc/hostname "$T/state/network.good.json"
# At start: the good settings, and an unconfirmed change dropped.
rm -rf "$T/run/net"
settings t6 off > "$w"; echo "t6 9999" > "$T/run/net-trial"; at 4000 boot
made "$g" || fail "boot: the good settings were not made"
[ -f "$T/run/net-trial" ] && fail "boot: still on trial"
at 4010; made "$w" && fail "boot: the unconfirmed change was applied after all"
# A restart during the first trial ever (no good settings): back to the defaults.
rm -f "$g"; settings t7 static > "$w"; at 5000
up eth1 || fail "the first trial: not applied"
at 5100 boot
grep -q "^consoled -state $T/state network-files $g " "$T/calls" || fail "a restart during the first trial: the defaults were not applied"
# After a real restart (nothing running from us) with nothing confirmed: the image's network is left alone.
rm -rf "$T/run/net"; at 5200 boot
touched && fail "boot with nothing confirmed: the image's network was touched"

# A start with no good settings (after a factory reset): kept files of earlier ones go, or
# the copy in RAM would take the old address.
rm -f "$g"; rm -rf "$T/run/net"; mkdir -p "$T/good/net-good"; echo old > "$T/good/net-good/interfaces"; at 9000 boot
[ -e "$T/good/net-good" ] && fail "no good settings at start: the kept files of old ones stayed"

# The rollback time: a change is on trial for the time in the confirmed (good) settings, the
# image's 2 minutes when there are none; the time a change sets applies from the next one.
net6='auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n'
printf '"trial": "t60"\n"rollback_minutes": 6\n'"$net6" > "$w"; at 9100
[ "$(cat "$T/run/net-trial" 2>/dev/null)" = "t60 9220" ] || fail "no good settings: not the 2-minute trial: '$(cat "$T/run/net-trial" 2>/dev/null)'"
echo t60 > "$T/state/network.confirm"; at 9110
grep -q '"rollback_minutes": 6' "$g" || fail "the confirmed settings lack the rollback time"
printf '"trial": "t61"\n"rollback_minutes": 10\n'"$net6"'\nauto eth1\niface eth1 inet static\n\taddress 192.0.2.7\n' > "$w"; at 9200
[ "$(cat "$T/run/net-trial" 2>/dev/null)" = "t61 9560" ] || fail "good settings of 6 minutes: the trial is '$(cat "$T/run/net-trial" 2>/dev/null)', want t61 9560"
grep -q 'on trial for 6 minutes' "$T/calls" || fail "the log does not say 6 minutes: $(grep logger "$T/calls")"
at 9559; [ -f "$T/run/net-trial" ] || fail "undone before the 6 minutes were over"
at 9560; [ -f "$T/run/net-trial" ] && fail "not undone after 6 minutes"
grep -q 'not confirmed in 6 minutes' "$T/calls" || fail "the undoing does not say 6 minutes: $(grep logger "$T/calls")"
rm -f "$g"; rm -rf "$T/run/net"

# The link: when a socket that takes DHCP gets its link back after it was down (the cable moved
# to another network, say), its DHCP client lets the lease go and asks again at once
# (SIGUSR2, then SIGUSR1), so the address follows the network in seconds. A socket with a fixed
# address is not touched; nor is a pid file naming anything but udhcpc; a link that cannot be
# read (socket down) counts neither way.
rm -rf "$T/run/net"; mkdir -p "$T/run/net" "$T/sys/eth0" "$T/sys/eth1" "$T/varrun" "$T/pproc/4242" "$T/pproc/4343"
printf 'auto eth0\niface eth0 inet dhcp\n\nauto eth1\niface eth1 inet static\n\taddress 192.0.2.1\n' > "$T/run/net/interfaces"
echo 4242 > "$T/varrun/udhcpc.eth0.pid"; echo udhcpc > "$T/pproc/4242/comm"
echo 4343 > "$T/varrun/udhcpc.eth1.pid"; echo udhcpc > "$T/pproc/4343/comm"
link() { echo "$2" > "$T/sys/$1/carrier"; }
asked() { grep -q "^kill -USR2 $1\$" "$T/calls" && grep -q "^kill -USR1 $1\$" "$T/calls" \
    && [ "$(grep -n "^kill -USR2 $1\$" "$T/calls" | cut -d: -f1)" -lt "$(grep -n "^kill -USR1 $1\$" "$T/calls" | cut -d: -f1)" ]; }
killed() { grep -q '^kill ' "$T/calls"; }
link eth0 1; link eth1 1; at 10000
killed && fail "the first look at the links: a DHCP client was signalled"
link eth0 0; at 10002
killed && fail "a link going down: a DHCP client was signalled"
link eth0 1; at 10004
asked 4242 || fail "eth0's link back: its DHCP client was not asked again (release, then renew): $(cat "$T/calls")"
grep -q '^logger -t console .*eth0.*DHCP' "$T/calls" || fail "eth0's link back: not logged"
at 10006; killed && fail "a link that stayed up: asked again"
link eth1 0; at 10008; link eth1 1; at 10010
killed && fail "eth1 (fixed address) link back: a DHCP client was signalled"
echo sshd > "$T/pproc/4242/comm"; link eth0 0; at 10012; link eth0 1; at 10014
killed && fail "a pid file naming another program: it was signalled"
echo udhcpc > "$T/pproc/4242/comm"; rm -f "$T/varrun/udhcpc.eth0.pid"; link eth0 0; at 10016; link eth0 1; at 10018
killed && fail "no pid file: something was signalled"
echo 4242 > "$T/varrun/udhcpc.eth0.pid"; rm -f "$T/sys/eth0/carrier"; at 10020; link eth0 1; at 10022
killed && fail "a link that could not be read, then up: counted as down"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
