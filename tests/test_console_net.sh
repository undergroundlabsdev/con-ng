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
        sed -i '/^dhcpd /d' "\$5/interfaces"
        sed -i '/^route /d' "\$5/interfaces"
        if grep -q '^route ' "\$4"; then grep '^route ' "\$4" | sed 's/^route //' > "\$5/routes"; fi
        sed -i '/^neigh /d' "\$5/interfaces"
        if grep -q '^neigh ' "\$4"; then grep '^neigh ' "\$4" | sed 's/^neigh //' > "\$5/neighbours"; fi
        sed -i '/"joined": /d' "\$5/interfaces"; rm -f "\$5/joined"
        if grep -q '"joined": ' "\$4"; then sed -n 's/.*"joined": "\(.*\)".*/\1/p' "\$4" > "\$5/joined"; fi
        if grep -q '^dhcpd ' "\$4"; then grep '^dhcpd ' "\$4" > "\$5/udhcpd-eth1.conf"; fi
    else cp "$T/image-interfaces" "\$5/interfaces"; echo defaults > "\$5/settings.json"; fi
    echo h > "\$5/hostname"; : > "\$5/resolv.conf" ;;
esac
exit 0
EOS
# ifup records what the kernel's IPv6 switch was when it ran: an address can only be added
# once IPv6 is on.
printf '#!/bin/sh\necho "ifup $* (disable_ipv6 $(cat %s/proc/$3/disable_ipv6 2>/dev/null))" >> "%s/calls"\n' "$T" "$T" > "$T/bin/ifup"
for c in net-routes logger ifdown ip hostname chown killall mount start-stop-daemon; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
printf '#!/bin/sh\nexit 0\n' > "$T/bin/mountpoint"
printf '#!/bin/sh\necho "kill $*" >> "%s/calls"\necho "$1 $(date +%%s%%N)" >> "%s/kill-times"\n' "$T" "$T" > "$T/bin/killrec"
# udhcpd (eth1's DHCP server): recorded, its pid a running udhcpd's by the test's /proc.
printf '#!/bin/sh\necho "udhcpd $*" >> "%s/calls"\nmkdir -p "%s/pproc/$$"\necho udhcpd > "%s/pproc/$$/comm"\n' "$T" "$T" "$T" > "$T/bin/udhcpd"
# con-neighbours likewise; "memory" answers as $T/memory says (0 enough, 3 too little).
printf '#!/bin/sh\n[ "$1" = memory ] && { echo asked >> "%s/asked"; echo "too little memory" >&2; exit "$(cat "%s/memory")"; }\necho "neighbours $*" >> "%s/calls"\nmkdir -p "%s/pproc/$$"\necho con-neighbours > "%s/pproc/$$/comm"\necho "last words" >&2\n' "$T" "$T" "$T" "$T" "$T" > "$T/bin/con-neighbours"
echo 0 > "$T/memory"
# con-announce
printf '#!/bin/sh\necho "announce $*" >> "%s/calls"\n' "$T" > "$T/bin/con-announce"
mkdir -p "$T/x15"
printf '#!/bin/sh\necho "install $*" >> "%s/calls"\nfor d; do :; done\nmkdir -p "$d"\n' "$T" > "$T/bin/install"
chmod +x "$T/bin/"*
NEIGHBOURS=$T/none DEVTLS=$T/none # (their own cases set them)
printf '#!/bin/sh\necho "devtls $*" >> "%s/calls"\nmkdir -p "%s/pproc/$$"\necho con-devtls > "%s/pproc/$$/comm"\necho "its last words" >&2\n' "$T" "$T" "$T" > "$T/bin/con-devtls"
chmod +x "$T/bin/con-devtls"
at() { # at NOW [ARG]: one round of console-sync at that time
    : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_SYNC_ONCE=1 \
        RESOLV_MADE="${RESOLV_MADE:-}" CON_NG_NOW="$1" CON_NG_NET_IMAGE="$T/image-interfaces" CON_NG_RESOLV="$T/resolv.conf" CON_NG_NET_GOOD="$T/good/network.good.json" CON_NG_IPV6_CONF="$T/proc" \
        CON_NG_SYSNET="$T/sys" CON_NG_DHCP_PIDS="$T/varrun" CON_NG_PROC="$T/pproc" CON_NG_KILL="$T/bin/killrec" \
        CON_NG_NET_ROUTES="$T/bin/net-routes" CON_NG_NET_JOIN="$T/bin/net-join" CON_NG_ANNOUNCE="$T/bin/con-announce" CON_NG_NEIGHBOURS="$NEIGHBOURS" CON_NG_DEVTLS="$DEVTLS" CON_NG_X15="$T/x15" CON_NG_ROOT_MARK="$T/mark" \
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
taken() { cat "$T/run/net-taken" 2> /dev/null; } # the change root has dealt with (con-net confirm looks there)
[ "$(taken)" = t1 ] || fail "on trial: not said to be taken up: '$(taken)'"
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
# A rollback that was cut short (the trial is still there, the good settings are in force), confirmed since: not kept.
echo "t2 2120" > "$T/run/net-trial"; echo t2 > "$T/state/network.confirm"; at 2210
grep -q '"trial": "t1"' "$g" || fail "a change that was rolled back is kept: $(head -n 1 "$g")"
grep -q '^logger -t console .*undone' "$T/calls" || fail "a rollback cut short, then confirmed: not said: $(cat "$T/calls")"
[ -f "$T/run/net-trial" ] && fail "a rollback cut short, then confirmed: still on trial"
rm -f "$T/state/network.confirm"
# A confirmation, then a new change before the next round: what is kept is what was applied
# and confirmed (t3), never the new change (t4), which goes on trial of its own.
settings t3 static > "$w"; at 2300
echo t3 > "$T/state/network.confirm"; settings t4 off > "$w"; at 2310
[ "$(taken)" = t3 ] || fail "a change that waits for the next round is said to be taken up: '$(taken)'"
grep -q '"trial": "t3"' "$g" || fail "the confirmed change was not the one kept: $(head -n 1 "$g")"
at 2320; made "$w" || fail "the change after the confirmation was not applied"
[ "$(cut -d' ' -f1 "$T/run/net-trial" 2>/dev/null)" = t4 ] || fail "the change after the confirmation is not on trial"
echo t4 > "$T/state/network.confirm"; at 2330
# Only the host name changes: no socket is touched.
sed 's/t4/t9/' "$g" > "$w"; at 2400
made "$w" || fail "a host name change: not made"
touched && fail "a host name change: a socket was restarted: $(cat "$T/calls")"
echo t9 > "$T/state/network.confirm"; at 2410
# A change that is confirmed before it is applied (con-net hostname and the like): kept in the same
# round, never on trial. Another change's confirmation does not do it.
sed 's/t9/ta/' "$g" > "$w"; echo ta > "$T/state/network.confirm"; at 2420
made "$w" || fail "kept at once: not made"
grep -q '"trial": "ta"' "$g" && [ "$(taken)" = ta ] || fail "kept at once: not the good settings: $(head -n 1 "$g"), taken '$(taken)'"
[ -f "$T/run/net-trial" ] && fail "kept at once: on trial"
grep -q '^logger -t console the network change ta is applied and kept' "$T/calls" || fail "kept at once: not logged"
cmp -s "$T/run/net/interfaces" "$T/good/net-good/interfaces" || fail "kept at once: its files are not kept"
# The next change to keep comes as soon as the good settings are this one's, while root still copies their
# files: its confirmation stays, and it is kept too (it was removed with the one before: on trial, though
# the page had said "kept"). For a change that is confirmed on trial as well.
c0=$(command -v cp)
printf '#!/bin/sh\n"%s" "$@"; r=$?\ncase "$*" in *net-good*) [ ! -f "%s/hook" ] || { mv "%s/hook" "%s/hook.now"; sh "%s/hook.now"; } ;; esac\nexit $r\n' "$c0" "$T" "$T" "$T" "$T" > "$T/bin/cp"; chmod +x "$T/bin/cp"
next() { printf 'echo %s > "%s/state/network.confirm"; sed "s/%s/%s/" "%s" > "%s"\n' "$2" "$T" "$1" "$2" "$g" "$w" > "$T/hook"; }
next tk tl; sed 's/ta/tk/' "$g" > "$w"; echo tk > "$T/state/network.confirm"; at 2421
[ ! -f "$T/hook" ] && grep -q '"trial": "tk"' "$g" || fail "two to keep: the first is not kept, or the second did not come meanwhile"
at 2422; grep -q '"trial": "tl"' "$g" && [ ! -f "$T/run/net-trial" ] || fail "two to keep, the second while root was at the first: on trial"
sed 's/tl/tm/' "$g" > "$w"; at 2423; [ -f "$T/run/net-trial" ] || fail "tm is not on trial"
next tm tn; echo tm > "$T/state/network.confirm"; at 2424; at 2425
grep -q '"trial": "tn"' "$g" && [ ! -f "$T/run/net-trial" ] || fail "one to keep while root was at a confirmed one: on trial"
rm -f "$T/bin/cp" "$T/hook" "$T/hook.now"; sed 's/tn/ta/' "$g" > "$w"; echo ta > "$T/state/network.confirm"; at 2426
sed 's/ta/tb/' "$g" > "$w"; echo ta > "$T/state/network.confirm"; at 2430
[ "$(cut -d' ' -f1 "$T/run/net-trial" 2> /dev/null)" = tb ] && grep -q '"trial": "ta"' "$g" || fail "another change's confirmation kept this one"
echo tb > "$T/state/network.confirm"; at 2440
# ... and one that cannot be applied is not kept.
touch "$T/fail"; settings tc off > "$w"; echo tc > "$T/state/network.confirm"; at 2450; rm -f "$T/fail" "$T/state/network.confirm"
grep -q '"trial": "tb"' "$g" || fail "confirmed before, and could not be applied: kept"
# Settings that cannot be applied: nothing taken down, no trial.
touch "$T/fail"; settings t5 off > "$w"; at 3000
touched && fail "unusable settings: the network was touched"
[ -f "$T/run/net-trial" ] && fail "unusable settings: put on trial"
[ "$(taken)" = t5 ] || fail "unusable settings: not said to be dealt with: '$(taken)'"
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
# No router advertisements: link-local only. What they had given (addresses, routes) goes at
# once: the socket's lines need not change, so it may not be taken down.
printf '"trial": "t22b"\nipv6 eth0 local\nipv6 eth1 off\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2525
[ "$(v6 eth0)" = "0 0 0 " ] || fail "eth0 IPv6 link-local only: $(v6 eth0)"
grep -qx "ip -6 addr flush dev eth0 scope global" "$T/calls" || fail "link-local only: the global addresses stay: $(cat "$T/calls")"
grep -qx "net-routes flush-ra eth0" "$T/calls" || fail "link-local only: the advertised routes stay: $(cat "$T/calls")"
# A fixed address that takes no advertisements: the advertised routes go, the address stays.
printf '"trial": "t22c"\nipv6 eth0 static\nipv6 eth1 off\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2527
grep -qx "net-routes flush-ra eth0" "$T/calls" || fail "fixed, no advertisements: the advertised routes stay"
grep -q "route flush" "$T/calls" && fail "a socket's own routes flushed with the advertised ones"
grep -q "addr flush" "$T/calls" && fail "fixed: its address was flushed"
echo t22 > "$T/state/network.confirm"; at 2530

# Static routes: their file is given to net-routes after every change, the undoing too, and
# in the rounds, every fifth, while there are any; no socket is touched for them.
nr() { grep -c "^net-routes $T/run/net/routes\$" "$T/calls"; }
at 2531; [ "$(nr)" = 0 ] || fail "no routes, and net-routes run in a round"
printf '"trial": "t60"\nroute eth0 198.51.100.0/24 192.0.2.254\nauto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n' > "$w"; at 2532
[ "$(nr)" -ge 1 ] || fail "a static route: not set: $(cat "$T/calls")"
[ "$(cat "$T/run/net/routes")" = "eth0 198.51.100.0/24 192.0.2.254" ] || fail "the test's routes"
touched && fail "a static route: a socket was restarted"
at 2533; [ "$(nr)" = 1 ] || fail "routes: net-routes not run in a round"
at 2653; made "$g" && [ "$(nr)" -ge 1 ] || fail "the undoing: net-routes not run: $(cat "$T/calls")"
[ -e "$T/run/net/routes" ] && fail "undone, the routes' file is there"
echo x > "$T/run/net-routes.added"; at 2654; [ "$(nr)" = 1 ] || fail "routes still to be taken away: net-routes not run"
rm "$T/run/net-routes.added"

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
rm -f "$T/state/network.confirm"; mkfifo "$T/state/network.confirm"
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
[ "$(taken)" = t6 ] || fail "boot: the dropped change is not said to be dealt with: '$(taken)'"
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
rm -f "$T/kill-times"; link eth0 1; at 10004
asked 4242 || fail "eth0's link back: its DHCP client was not asked again (release, then renew): $(cat "$T/calls")"
grep -q '^logger -t console .*eth0.*DHCP' "$T/calls" || fail "eth0's link back: not logged"
# Not both at once: the second one's handler may run first, and udhcpc would ask, let go and wait for ever.
awk '$1 == "-USR2" { a = $2 } $1 == "-USR1" { b = $2 } END { exit !(a && b - a >= 900000000) }' "$T/kill-times" || fail "eth0's link back: let go and asked at once: $(cat "$T/kill-times")"
at 10006; killed && fail "a link that stayed up: asked again"
# No address ten seconds later: asked once more, and only once; with one, not.
printf '#!/bin/sh\n[ "$*" != "-4 addr show dev eth0" ] || cat "%s/addr" 2> /dev/null\n' "$T" > "$T/bin/ip"; chmod +x "$T/bin/ip"
once_more() { [ "$(grep '^kill ' "$T/calls" | tr '\n' ,)" = "kill -USR1 4242," ]; }
at 10012; killed && fail "eight seconds after: asked again: $(cat "$T/calls")"
at 10014; once_more || fail "ten seconds, no address: not asked once more: $(cat "$T/calls")"
at 10016; at 10030; killed && fail "asked a third time"
link eth0 0; at 10032; link eth0 1; at 10034; echo "    inet 192.0.2.10/24" > "$T/addr"
at 10044; killed && fail "an address is there: asked once more: $(cat "$T/calls")"
echo "- 99999" > "$T/run/net-lease.eth0"; echo 10040 > "$T/run/lease-asked.eth0"; at 10050; once_more || fail "only a kept lease: not asked once more: $(cat "$T/calls")"
rm "$T/run/net-lease.eth0" "$T/addr"; echo 10040 > "$T/run/lease-asked.eth0"; link eth0 0; at 10060; killed && fail "the cable is out again: asked"
# Ended between the two signals: done again by the next service.
printf '#!/bin/sh\necho "kill $*" >> "%s/calls"\n[ "$1" != -USR2 ] || kill -9 $PPID\n' "$T" > "$T/bin/killmid"; chmod +x "$T/bin/killmid"
mv "$T/bin/killrec" "$T/bin/killrec.x"; mv "$T/bin/killmid" "$T/bin/killrec"; link eth0 1; at 10062; mv "$T/bin/killrec.x" "$T/bin/killrec"
at 10064; asked 4242 || fail "ended between the signals: not done again: $(cat "$T/calls")"
rm -f "$T/bin/ip" "$T/run/lease-asked.eth0"
link eth1 0; at 10008; link eth1 1; at 10010
killed && fail "eth1 (fixed address) link back: a DHCP client was signalled"
echo sshd > "$T/pproc/4242/comm"; link eth0 0; at 10012; link eth0 1; at 10014
killed && fail "a pid file naming another program: it was signalled"
echo udhcpc > "$T/pproc/4242/comm"; rm -f "$T/varrun/udhcpc.eth0.pid"; link eth0 0; at 10016; link eth0 1; at 10018
killed && fail "no pid file: something was signalled"
echo 4242 > "$T/varrun/udhcpc.eth0.pid"; rm -f "$T/sys/eth0/carrier"; at 10020; link eth0 1; at 10022
killed && fail "a link that could not be read, then up: counted as down"

# eth1's DHCP server (udhcpd-eth1.conf, which network-files makes only while one is set):
# udhcpd started once the socket is up, stopped before it goes down or when the server is
# taken away, started again when its range changes or it died; part of the trial like the
# rest; never touched by a change to something else.
srv() { settings "$1" static; echo "dhcpd $2"; }
started() { grep -q "^udhcpd -f -S $T/run/net/udhcpd-eth1.conf\$" "$T/calls"; }
nth() { grep -n "$1" "$T/calls" | head -n 1 | cut -d: -f1; }
rm -rf "$T/run/net" "$T/run/net-trial" "$T/run/console-sync.net" "$T/state/network.confirm" "$T/pproc" "$T/fail"
settings d0 static > "$g"; at 20000 boot
grep -q '^udhcpd' "$T/calls" && fail "no DHCP server set: one was started"
srv d1 100-199 > "$w"; at 20010; sleep 0.2
started || fail "a DHCP server set: not started: $(cat "$T/calls")"
touched && fail "a DHCP server set: a socket was restarted: $(cat "$T/calls")"
p1=$(cat "$T/run/udhcpd-eth1.pid" 2> /dev/null); [ -n "$p1" ] || fail "no pid kept"
at 20020; grep -q '^udhcpd\|^kill' "$T/calls" && fail "it runs: started or stopped again: $(cat "$T/calls")"
at 20131; grep -q "^kill $p1\$" "$T/calls" || fail "the trial undone: the DHCP server was not stopped: $(cat "$T/calls")"
started && fail "the trial undone: started again"
rm -rf "$T/pproc/$p1"
srv d2 100-199 > "$w"; at 20200; echo d2 > "$T/state/network.confirm"; at 20210; sleep 0.2
[ -f "$T/good/net-good/udhcpd-eth1.conf" ] || fail "confirmed: the server's file is not kept with the good settings'"
p2=$(cat "$T/run/udhcpd-eth1.pid"); at 20215 boot
grep -q '^udhcpd\|^kill' "$T/calls" && fail "the service started again: the DHCP server was touched: $(cat "$T/calls")"
srv d3 50-60 > "$w"; at 20300; sleep 0.2
grep -q "^kill $p2\$" "$T/calls" && started || fail "another range: not started again: $(cat "$T/calls")"
echo d3 > "$T/state/network.confirm"; at 20310
# It died: started again, at most every 30 s.
rm -rf "$T/pproc"; at 20320; started && fail "died just after its start: started again at once"
at 20340; sleep 0.2; started || fail "it died: not started again"
grep -q '^logger .*DHCP server had ended' "$T/calls" || fail "it died: not logged: $(cat "$T/calls")"
# eth1 goes off: stopped before the socket is taken down.
p3=$(cat "$T/run/udhcpd-eth1.pid"); settings d4 off > "$w"; at 20400
[ -n "$(nth "^kill $p3\$")" ] && [ "$(nth "^kill $p3\$")" -lt "$(nth '^ifdown.* eth1$')" ] || fail "eth1 off: not stopped first: $(cat "$T/calls")"
# A pid file naming another program is never believed.
echo d4 > "$T/state/network.confirm"; at 20410
mkdir -p "$T/pproc/4242"; echo sshd > "$T/pproc/4242/comm"; echo 4242 > "$T/run/udhcpd-eth1.pid"; at 20420
grep -q '^kill 4242' "$T/calls" && fail "another program was killed for the DHCP server"
# The time of its last start, damaged (a full /run leaves an empty file): the round goes on, and
# the server is started; the arithmetic of ash ends the whole script on what is no number.
settings d5 static > "$w"; echo "dhcpd interface eth1" >> "$w"; at 20600; echo d5 > "$T/state/network.confirm"; at 20602
for bad in "" junk "1 2" 089 "1+(" 99999999999999999999999; do
    rm -rf "$T/pproc"; printf '%s\n' "$bad" > "$T/run/udhcpd.started"; rm -f "$T/run/link.seen"
    at 20700 || fail "udhcpd.started is '$bad': the round ended: $?"
    started || fail "udhcpd.started is '$bad': the server is not started: $(cat "$T/calls")"
    [ "$(cat "$T/run/udhcpd.started")" = 20700 ] || fail "udhcpd.started was '$bad' and is '$(cat "$T/run/udhcpd.started")'"
done
# /run is full: no server whose pid could not be kept, and no line in the log every round.
rm -rf "$T/pproc"; rm -f "$T/run/udhcpd.started" "$T/run/udhcpd-eth1.pid"; ln -s /dev/full "$T/run/udhcpd.started"
at 20710; started && fail "/run is full: the DHCP server is started"
grep -q '^logger .*DHCP server had ended' "$T/calls" && fail "/run is full: the DHCP server's end logged every round"
rm -f "$T/run/udhcpd.started"
# A deadline that is no number: the change on trial is undone, not kept for ever.
for bad in "" "d6" "d6 junk" "d6 1 2"; do
    settings d6 off > "$w"; rm -f "$T/run/console-sync.net"; at 20800; [ -f "$T/run/net-trial" ] || fail "no trial to damage"
    echo "$bad" > "$T/run/net-trial"; at 20802 || fail "net-trial is '$bad': the round ended"
    made "$g" && [ ! -e "$T/run/net-trial" ] || fail "net-trial is '$bad': the change is not undone: $(cat "$T/calls")"
done

# con-devtls (the systems' screens): only where the image has it, and only while the service says that there
# is a system with a screen; ended with the last one and at a stop; one that ended is started again after 30 s.
rm -rf "$T/pproc" "$T/run/net-trial"
settings n0 off > "$g"; cp "$g" "$w"; mkdir -p "$T/run/console"
dt() { sleep 0.2; grep -c '^devtls' "$T/calls"; }
: > "$T/run/console/screens"
at 20000; [ "$(dt)" = 0 ] && [ ! -e "$T/run/devtls.pid" ] || fail "con-devtls: started though the image has none"
DEVTLS=$T/bin/con-devtls
rm -f "$T/run/console/screens"
at 20002; [ "$(dt)" = 0 ] || fail "con-devtls: started without a system with a screen"
: > "$T/run/console/screens"
at 20004; [ "$(dt)" = 1 ] || fail "con-devtls: not started: $(cat "$T/calls")"
grep -q "^devtls -socket $T/run/devtls/dev.sock -service-user consoled -user condev\$" "$T/calls" || fail "con-devtls: its options: $(grep '^devtls' "$T/calls")"
grep -q "^install -d -o root -g console -m 0750 $T/run/devtls\$" "$T/calls" || fail "con-devtls: its folder: $(cat "$T/calls")"
d1=$(cat "$T/run/devtls.pid")
at 20006; [ "$(dt)" = 0 ] || fail "con-devtls: a second one"
rm -rf "$T/pproc"; at 20020; [ "$(dt)" = 0 ] || fail "con-devtls: started again within 30 s"
at 20035; [ "$(dt)" = 1 ] || fail "con-devtls: ended, and not started again"
grep -q "^logger -t console con-devtls .*its last words" "$T/calls" || fail "con-devtls: why it ended is not logged: $(cat "$T/calls")"
[ "$(cat "$T/run/devtls.pid")" != "$d1" ] || fail "con-devtls: the old number stays"
d2=$(cat "$T/run/devtls.pid")
at 20036 screens-stop; grep -q "^kill $d2\$" "$T/calls" && [ ! -e "$T/run/devtls.pid" ] || fail "con-devtls: a stop: $(cat "$T/calls")"
at 20040; d3=$(cat "$T/run/devtls.pid" 2> /dev/null); [ -n "$d3" ] || fail "con-devtls: not started after a stop"
sleep 0.2; rm -f "$T/run/console/screens"
at 20042; grep -q "^kill $d3\$" "$T/calls" || fail "con-devtls: the last system with a screen is gone, and it stays: $(cat "$T/calls")"
at 20044; grep -q "^kill" "$T/calls" && fail "con-devtls: ended twice"
# A number that is another program's by now is left alone.
echo "$$" > "$T/run/devtls.pid"; mkdir -p "$T/pproc/$$"; echo sh > "$T/pproc/$$/comm"
at 20046; grep -q "^kill" "$T/calls" && fail "con-devtls: another program was ended"
DEVTLS=$T/none; rm -rf "$T/pproc"

# con-neighbours (LLDP and CDP): without settings it listens on both ports; started again when
# its options change, not for another change; its model and, asked for, the version; one that
# ended at most every 30 s, with its last words; off where there is too little memory.
rm -rf "$T/run/net" "$T/run/net-trial" "$T/run/console-sync.net" "$T/state/network.confirm" "$T/pproc" "$T/calls"
NEIGHBOURS=$T/bin/con-neighbours
ran() { sleep 0.2; grep -q "^neighbours -user con-neigh -dir $T/run/neighbours $1\$" "$T/calls" || fail "$2: $(grep '^neigh\|^kill' "$T/calls")"; }
gone() { rm -rf "$T/pproc${1:+/$1}"; } # it, or every one, has ended
still() { sleep 0.2; grep -q '^neighbours' "$T/calls" && fail "$1: started: $(grep '^neigh' "$T/calls")"; }
settings n0 off > "$g"; cp "$g" "$w"; echo 16 > "$T/x15/nports"; echo 1 > "$T/x15/model"; printf 'abc123\nmore\n' > "$T/mark"
at 30000; ran "-listen eth0,eth1 -model Lantronix SLC16" "no settings"
grep -q "^install -d -o con-neigh -g console -m 0750 $T/run/neighbours\$" "$T/calls" || fail "its folder: $(cat "$T/calls")"
at 30002; still "it runs"; grep -q '^kill' "$T/calls" && fail "it runs: killed"
n1=$(cat "$T/run/neighbours.pid")
{ settings n1 off; echo "neigh -listen eth0 -lldp eth0"; echo "neigh version"; } > "$w"
at 30004; grep -q "^kill $n1\$" "$T/calls" || fail "other options: not stopped: $(cat "$T/calls")"
still "other options, the old one still there"; gone "$n1"
at 30006; ran "-listen eth0 -lldp eth0 -model Lantronix SLC16 -version abc123" "other options, at once"
touched && fail "the neighbours' options touched a socket"
grep -q '^logger -t neighbours' "$T/calls" && fail "stopped by us, and logged as ended: $(cat "$T/calls")"
n2=$(cat "$T/run/neighbours.pid"); at 30200; grep -q "^kill $n2\$" "$T/calls" || fail "undone: goes on: $(cat "$T/calls")"
# One that does not end when told: never a second one beside it; killed a round later, by its pid,
# which is kept until it is gone; and never another program that has the pid by then.
at 30202; still "the old one does not end"
grep -q "^kill -KILL $n2\$" "$T/calls" || fail "it does not end: not killed: $(cat "$T/calls")"
grep -q '^logger -t neighbours .*killed' "$T/calls" || fail "killed: not logged: $(cat "$T/calls")"
[ "$(cat "$T/run/neighbours.pid" 2> /dev/null)" = "$n2" ] || fail "its pid is forgotten while it runs"
at 30204; still "killed, and still there"; grep -q '^logger -t neighbours' "$T/calls" && fail "killed: logged again"
echo sshd > "$T/pproc/$n2/comm"
echo 95 > "$T/x15/model"; at 30206; ran "-listen eth0,eth1 -model Lantronix SLB" "undone, an SLB"
grep -q "^kill" "$T/calls" && fail "another program with its old pid was killed"
# Changed and changed back while it ends: it was told to end, so another one is started.
n3=$(cat "$T/run/neighbours.pid"); cp "$T/run/net/neighbours" "$T/was" 2> /dev/null
echo "-listen eth1" > "$T/run/net/neighbours"; at 30208; grep -q "^kill $n3\$" "$T/calls" || fail "other options: goes on"
rm -f "$T/run/net/neighbours"; [ ! -f "$T/was" ] || mv "$T/was" "$T/run/net/neighbours"; gone "$n3"
at 30210; ran "-listen eth0,eth1 -model Lantronix SLB" "changed back while it ended"
# One that ended by itself: 30 s; its last words are logged when they are others than before.
ended() { grep -c '^logger -t neighbours it had ended' "$T/calls"; }
gone; at 30220; still "it ended just after its start"
at 30241; ran "-listen eth0,eth1 -model Lantronix SLB" "it ended"
grep -q '^logger -t neighbours it had ended.*last words' "$T/calls" || fail "it ended: not logged: $(cat "$T/calls")"
gone; at 30272; ran "-listen eth0,eth1 -model Lantronix SLB" "it ended again"; [ "$(ended)" = 0 ] || fail "it ended for the same reason: logged again"
gone; echo "other words" > "$T/run/neighbours.log"; at 30303; sleep 0.2; [ "$(ended)" = 1 ] || fail "it ended for another reason: not logged"
gone; at 30334; sleep 0.2; [ "$(ended)" = 1 ] || fail "back to the first reason: not logged"
at 30336; at 30400 # it runs, for more than a minute
gone; at 30402; sleep 0.2; [ "$(ended)" = 1 ] || fail "it had run well, then ended for the reason of before: not logged"
# The time of its last start, damaged.
for bad in "" junk "1 2" 089 "1+(" 99999999999999999999999; do
    gone; printf '%s\n' "$bad" > "$T/run/neighbours.started"
    at 30500 || fail "neighbours.started is '$bad': the round ended: $?"
    ran "-listen eth0,eth1 -model Lantronix SLB" "neighbours.started is '$bad'"
done
# What it could not be told is asked again, not taken for too little.
: > "$T/run/neighbours.memory"; at 30502; [ "$(cat "$T/run/neighbours.memory")" = enough ] || fail "an empty answer about the memory stays"
# /run is full: it does not run without a pid that is kept, or it could not be stopped any more.
gone; rm -f "$T/run/neighbours.pid" "$T/run/neighbours.started"; ln -s /dev/full "$T/run/neighbours.started"
rm -f "$T/run/neighbours.why"
for t in 30510 30512; do
    at $t; still "/run is full"
    grep -q '^logger -t neighbours' "$T/calls" && fail "/run is full: logged in every round: $(grep '^logger' "$T/calls")"
done
rm -f "$T/run/neighbours.started"
ln -s /dev/full "$T/run/neighbours.pid"; at 30512; sleep 0.2
grep -q "^kill [0-9]" "$T/calls" || fail "its pid cannot be kept: goes on: $(cat "$T/calls")"
rm -f "$T/run/neighbours."[ps]*; gone; at 30514; ran "-listen eth0,eth1 -model Lantronix SLB" "/run has room again"
# A port that was not there at its start, or was made again: started again, with the new one.
net() { mkdir -p "$T/sys/$1"; echo "$2" > "$T/sys/$1/ifindex"; echo "$3" > "$T/sys/$1/address"; }
again() { # again WHAT: told to end, and then started again
    n=$(cat "$T/run/neighbours.pid"); NOW=$((NOW + 2)); at $NOW; grep -q "^kill $n\$" "$T/calls" || fail "$1: not started again: $(cat "$T/calls")"
    gone; NOW=$((NOW + 2)); at $NOW; ran "-listen eth0,eth1 -model Lantronix SLB" "$1"; }
NOW=30600
net eth0 2 00:80:a3:00:00:01; again "eth0 is there"
net eth1 3 00:80:a3:00:00:02; again "eth1 is there too"
NOW=$((NOW + 2)); at $NOW; grep -q '^kill' "$T/calls" && fail "the same ports: killed"
net eth1 7 00:80:a3:00:00:02; again "eth1 was made again"
net eth1 7 00:80:a3:00:00:09; again "eth1 has another MAC address"
rm -r "$T/sys/eth1"; again "eth1 is gone"
rm -r "$T/sys/eth0"; again "eth0 is gone"
n3=$(cat "$T/run/neighbours.pid"); { settings n2 off; echo "neigh "; } > "$w"
at 31300; grep -q "^kill $n3\$" "$T/calls" || fail "all off: goes on"
at 31302; grep -q "^kill -KILL $n3\$" "$T/calls" || fail "all off: does not end, not killed"; gone
at 31340; still "all off"; at 31400; still "all off"; [ ! -e "$T/run/neighbours.pid" ] || fail "all off and gone: its pid stays"
# (once: when its answer was lost, con-neighbours ran, and that was the answer)
[ "$(wc -l < "$T/asked")" = 1 ] || fail "asked for the memory $(wc -l < "$T/asked") times"
rm -rf "$T/run/net" "$T/run/net-trial" "$T/run/"neighbours* "$T/pproc"; echo 3 > "$T/memory"
at 30400; still "too little memory"; grep -q '^logger -t neighbours too little memory' "$T/calls" || fail "too little memory: not logged"
at 30402; still "too little memory"; grep -q '^logger' "$T/calls" && fail "too little memory: logged again"

# There, what is to be sent is con-announce's: told on its way out at a stop (bye), and con-neighbours
# is never started, whatever is set of listening. (Every 60 s: tests/opengear/test_announce.sh.)
A="-user con-neigh -dir $T/run/announce -model Lantronix SLC16"
echo 16 > "$T/x15/nports"; echo 5 > "$T/x15/model"; echo abc123 > "$T/mark"
sent() { sleep 0.2; [ "$(grep '^announce' "$T/calls")" = "$1" ] || fail "$2: $(cat "$T/calls")"; still "$2"; }
mkdir -p "$T/run/net"
for l in "-listen eth0,eth1" "-listen eth0" ""; do
    echo "$l" > "$T/run/net/neighbours"; at 30410; sent "" "too little memory, nothing to send ($l)"
done
printf -- '-listen eth0,eth1 -lldp eth0 -cdp eth1\nversion\n' > "$T/run/net/neighbours"
at 30412; sent "announce $A -lldp eth0 -cdp eth1 -version abc123" "too little memory: sent"
printf -- '-listen eth1 -lldp eth0 -cdp eth1\nversion\n' > "$T/run/net/neighbours"
at 30414 bye; sent "announce bye $A -lldp eth0 -cdp eth1 -version abc123" "too little memory: a stop"
at 30416 bye; sent "" "a second stop"
at 30420; sent "announce $A -lldp eth0 -cdp eth1 -version abc123" "started again"
echo "-lldp eth0" > "$T/run/net/neighbours"; at 30422; sent "announce bye $A -lldp eth0 -cdp eth1 -version abc123" "other settings"
at 30424; sent "announce $A -lldp eth0" "other settings, sent"
# eth1 switched off while it is sent on: the farewell before its link goes, then the rest again.
order() { awk -v a="$1" -v b="$2" 'index($0, a) == 1 && !x {x = NR} index($0, b) == 1 && !y {y = NR} END {exit !(x && y && x < y)}' "$T/calls"; }
{ settings n3 static; echo "neigh -listen eth0,eth1 -lldp eth0,eth1"; } > "$w"; at 30425; at 30426
{ settings n4 off; echo "neigh -listen eth0,eth1 -lldp eth0,eth1"; } > "$w"; at 30427
order "announce bye $A -lldp eth0,eth1" "ifdown -i $T/run/net.old.interfaces eth1" || fail "eth1 off: no farewell before its link goes: $(cat "$T/calls")"
at 30428; sent "announce $A -lldp eth0,eth1" "eth1 off: the rest is not sent again at once"
{ settings n5 off; echo "neigh -listen eth0,eth1 -lldp eth0"; } > "$w"; at 30429; at 30430
{ settings n6 static; echo "neigh -listen eth0,eth1 -lldp eth0"; } > "$w"; at 30431; at 30432
{ settings n7 off; echo "neigh -listen eth0,eth1 -lldp eth0"; } > "$w"; at 30433; sleep 0.2; grep -q '^announce bye' "$T/calls" && fail "eth1 off, on which nothing is sent: a farewell"
rm -f "$w" "$T/run/net-trial" "$T/run/console-sync.net"; echo "-lldp eth0" > "$T/run/net/neighbours"
# Enough memory: con-neighbours, and never con-announce.
rm -rf "$T/run/"neighbours* "$T/run/"announce*; echo 0 > "$T/memory"
at 30430; ran "-lldp eth0 -model Lantronix SLC16" "enough memory"; grep -q '^announce' "$T/calls" && fail "enough memory: con-announce too"
at 30500; at 30502 bye; grep -q '^announce' "$T/calls" && fail "enough memory: con-announce at a stop"
# there, con-neighbours is told to end before the link goes, and started again
{ settings n8 static; echo "neigh -listen eth0,eth1 -cdp eth1"; } > "$w"; at 30510; gone; at 30545; gone; at 30580; n4=$(cat "$T/run/neighbours.pid")
{ settings n9 off; echo "neigh -listen eth0,eth1 -cdp eth1"; } > "$w"; at 30590
order "kill $n4" "ifdown -i $T/run/net.old.interfaces eth1" || fail "eth1 off: con-neighbours is not told before its link goes: $(cat "$T/calls")"
# No clear answer about the memory (it was killed, say): said once, asked again at a slow pace, and
# meanwhile con-announce sends. A clear "enough" later: con-announce says farewell and is gone before con-neighbours
# starts. The loop itself, its clock in $T/clock; con-announce takes its time, and notes one beside it.
rm -rf "$T/run/"neighbours* "$T/run/"announce* "$T/run/net-trial" "$T/pproc" "$w"; echo 137 > "$T/memory"; : > "$T/asked"; : > "$T/calls"
echo "-listen eth0 -lldp eth0" > "$T/run/net/neighbours"
mkdir "$T/slow"; echo 30600 > "$T/clock"
printf '#!/bin/sh\necho "announce $*" >> "%s/calls"\n: > "%s/runs"\nsleep 1\nrm "%s/runs"\necho "announced" >> "%s/calls"\n' "$T" "$T" "$T" "$T" > "$T/slow/con-announce"
{ echo '#!/bin/sh'; echo "[ \"\$1\" = memory ] || [ ! -e \"$T/runs\" ] || echo BOTH >> \"$T/calls\""; echo "exec \"$T/bin/con-neighbours\" \"\$@\""; } > "$T/slow/con-neighbours"
sed 's|^now() {.*|now() { cat "'"$T"'/clock"; }|' "$sync" > "$T/slow/console-sync"
sed 's|^    NOW=.*|    NOW=$(cat "'"$T"'/clock")|; /NOW%%/d' "${sync%/*}/announce" > "$T/slow/announce"
chmod +x "$T/slow/"*
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_NET_IMAGE="$T/image-interfaces" CON_NG_ANNOUNCE_LIB="$T/slow/announce" \
    CON_NG_RESOLV="$T/resolv.conf" CON_NG_NET_GOOD="$T/good/network.good.json" CON_NG_IPV6_CONF="$T/proc" CON_NG_SYSNET="$T/sys" CON_NG_DHCP_PIDS="$T/varrun" \
    CON_NG_PROC="$T/pproc" CON_NG_KILL="$T/bin/killrec" CON_NG_ANNOUNCE="$T/slow/con-announce" CON_NG_NEIGHBOURS="$T/slow/con-neighbours" CON_NG_X15="$T/x15" CON_NG_ROOT_MARK="$T/mark" \
    timeout 100 sh "$T/slow/console-sync" > /dev/null 2>&1 &
sleep 6
[ "$(grep -c '^announce -user.* -lldp eth0$' "$T/calls")" = 1 ] && ! grep -q '^neighbours' "$T/calls" || fail "no answer about the memory: con-announce does not send: $(cat "$T/calls")"
[ "$(wc -l < "$T/asked")" = 1 ] || fail "no answer about the memory: asked $(wc -l < "$T/asked") times in three rounds"
[ "$(grep -c '^logger -t neighbours' "$T/calls")" = 1 ] || fail "no answer about the memory: logged: $(grep '^logger' "$T/calls")"
echo 30901 > "$T/clock"; sleep 4
[ "$(wc -l < "$T/asked")" = 2 ] && [ "$(grep -c '^logger -t neighbours' "$T/calls")" = 1 ] || fail "still no answer: asked $(wc -l < "$T/asked") times: $(grep '^logger' "$T/calls")"
echo 0 > "$T/memory"; echo 31202 > "$T/clock"; sleep 6; : > "$T/run/console.stopped"; wait; rm -f "$T/run/console.stopped"
[ "$(grep '^announce\|^neighbours\|^BOTH' "$T/calls" | sed 's/ -user.*//' | tail -n 3 | tr '\n' ,)" = "announce bye,announced,neighbours," ] || fail "enough memory after all: $(grep '^announce\|^neighbours\|^BOTH' "$T/calls")"
[ "$(wc -l < "$T/asked")" = 3 ] && [ ! -e "$T/run/announce.sent" ] && [ ! -e "$T/run/announce.pid" ] || fail "enough memory after all: what is left: $(ls "$T/run")"
rm -rf "$T/run/"neighbours* "$T/pproc"
# The answer cannot be kept (/run is full; a folder in its place): it counts all the same.
mkdir "$T/run/neighbours.memory"; echo "-lldp eth0" > "$T/run/net/neighbours"
echo 0 > "$T/memory"; at 30700; ran "-lldp eth0 -model Lantronix SLC16" "enough memory, not kept"; grep -q '^announce' "$T/calls" && fail "enough memory, not kept: con-announce"
echo 137 > "$T/memory"; at 30702; still "it runs, not kept, no answer"; grep -q '^announce' "$T/calls" && fail "con-neighbours runs, and no answer is kept: con-announce beside it"
gone; rm -f "$T/run/"neighbours.[ps]*; echo 3 > "$T/memory"; at 30800; sent "announce $A -lldp eth0" "too little memory, not kept"
rmdir "$T/run/neighbours.memory"
# Joined sockets. net-join is a stand-in that makes and takes away bond0; "$T/hold" keeps it at work.
cat > "$T/bin/net-join" << EOS
#!/bin/sh
echo "net-join \$*" >> "$T/calls"
case "\$1" in
check) [ ! -e "$T/hold" ]; exit ;;
up) while [ -e "$T/hold" ]; do sleep 0.1; done; [ -e "$T/refuse" ] || mkdir -p "$T/sys/bond0" ;;
down) while [ -e "$T/hold" ]; do sleep 0.1; done; rm -rf "$T/sys/bond0" ;;
stop) rm -rf "$T/sys/bond0" ;;
esac
EOS
chmod +x "$T/bin/net-join"
rm -rf "$T/run" "$T/sys" "$T/pproc"; mkdir -p "$T/run" "$T/sys"; : > "$T/bin/none"
joins() { # joins TRIAL MODE [extra line]: eth0's settings on bond0, eth1 not there
    printf '{ "trial": "%s"\n "joined": "%s"\nauto lo\niface lo inet loopback\n\nauto bond0\niface bond0 inet static\n\taddress 192.0.2.10\nipv6 bond0 local\nipv6 eth0 off\nipv6 eth1 off\n%s\n' "$1" "$2" "${3:-}"; }
over() { i=0; while grep -qs . "$T/run/join.job" && kill -0 "$(cut -d' ' -f1 "$T/run/join.job")" 2> /dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done; }
nj() { grep '^net-join' "$T/calls" | grep -v ' check$' | tr '\n' ,; }
settings j0 static > "$g"; rm -f "$w" "$T/state/network.confirm"; at 40000 boot; at 40002
joins j1 failover > "$w"; : > "$T/hold"; at 40010; sleep 0.3
[ "$(nj)" = "net-join up failover," ] || fail "joining: $(cat "$T/calls")"
grep -q '^ifup\|^ifdown' "$T/calls" && fail "joining: console-sync touched the sockets itself"
[ "$(cat "$T/run/net-trial")" = "j1 $((40010 + 4 * 60 + 240))" ] || fail "joining: the trial: $(cat "$T/run/net-trial")"
[ "$(cat "$T/run/net.up")" = "$(cat "$T/run/net.old.interfaces")" ] && grep -q 'iface eth0 inet dhcp' "$T/run/net.up" || fail "joining: what runs is not kept for net-addr"
# While it is at work the round leaves the network alone: no confirmation is taken, no other change.
echo j1 > "$T/state/network.confirm"; joins j2 lacp > "$w"; at 40012
[ -e "$T/run/net-trial" ] && [ -e "$T/state/network.confirm" ] && ! grep -q 'network-files\|^ifup\|^net-routes' "$T/calls" || fail "while joining: $(cat "$T/calls")"
rm -f "$T/state/network.confirm"; joins j1 failover > "$w"; rm "$T/hold"; over; : > "$T/proc-x"
mkdir -p "$T/proc/bond0"; for k in disable_ipv6 autoconf accept_ra; do echo x > "$T/proc/bond0/$k"; done
at 40050; sleep 0.3
[ "$(cat "$T/run/net-trial")" = "j1 $((40050 + 4 * 60))" ] || fail "joined: the time to confirm does not begin now: $(cat "$T/run/net-trial")"
grep -qx "net-join test" "$T/calls" || fail "joined: the sockets are not tried: $(cat "$T/calls")"
[ ! -e "$T/run/net.up" ] && [ "$(cat "$T/proc/bond0/disable_ipv6")" = 0 ] && [ "$(cat "$T/proc/eth1/disable_ipv6")" = 1 ] || fail "joined: IPv6, or net.up"
over; at 40060; grep -q '^logger -t console the network change' "$T/calls" && fail "joined: applied again"
sleep 0.2; grep -qx "net-join watch" "$T/calls" || fail "joined: the gateway is not watched: $(cat "$T/calls")"
echo j1 > "$T/state/network.confirm"; at 40062; sleep 0.3; nj | grep -q "net-join known" || fail "confirmed: the gateway is not kept: $(cat "$T/calls")"
[ "$(cat "$T/good/net-good/joined")" = failover ] || fail "confirmed: the copy in RAM does not learn that they are joined"
# A person's word that the device shown is the router: given to net-join once, cleaned; only while joined.
echo '192.0.2.1 02:00:00:00:00:bb eth1$(x);*' > "$T/state/network.router"; at 40064; sleep 0.2
grep -qx "net-join learn 192.0.2.1 02:00:00:00:00:bb eth1x" "$T/calls" && [ ! -e "$T/state/network.router" ] || fail "the router's word: $(cat "$T/calls")"
at 40066; sleep 0.2; grep -q "net-join learn" "$T/calls" && fail "the router's word taken twice"
ln -s /etc/hostname "$T/state/network.router"; at 40068; sleep 0.2; grep -q "net-join learn" "$T/calls" || [ -L "$T/state/network.router" ] && fail "a link taken for the router's word"
# Another address while joined: bond0 alone, down as it was and up as set; not joined anew.
joins j3 failover | sed 's/192.0.2.10/192.0.2.11/' > "$w"; at 40100
[ "$(grep '^if' "$T/calls" | sed 's/ -i [^ ]*//; s/ (.*//' | tr '\n' ,)" = "ifdown bond0,ifup bond0," ] && ! nj | grep -q 'up\|down' || fail "joined, another address: $(cat "$T/calls")"
[ "$(cat "$T/run/net-trial")" = "j3 $((40100 + 120))" ] || fail "joined, another address: the trial: $(cat "$T/run/net-trial")"
echo j3 > "$T/state/network.confirm"; at 40102
# LACP, not confirmed: 6 minutes, then back by net-join.
joins j4 lacp > "$w"; : > "$T/hold"; at 40200; rm "$T/hold"; over; at 40210; over; at 40212
[ "$(cat "$T/run/net-trial")" = "j4 $((40210 + 360))" ] || fail "LACP: the trial: $(cat "$T/run/net-trial")"
: > "$T/hold"; at 40571; sleep 0.2; [ "$(nj)" = "net-join up failover," ] && grep -q 'not confirmed in 6 minutes' "$T/calls" || fail "LACP undone: $(cat "$T/calls")"
rm "$T/hold"; over; at 40580; over; at 40582
# net-join took them apart by itself (LACP without a switch that answers): the rest follows, once.
rm -rf "$T/sys/bond0"; : > "$T/run/net-join.undone"; printf 'auto eth0\niface eth0 inet static\n' > "$T/run/net.up"; at 40590; sleep 0.2
[ ! -e "$T/run/net-join.undone" ] && [ -e "$T/run/net.up" ] && grep -q '^net-routes ' "$T/calls" && [ -z "$(nj)" ] || fail "taken apart by net-join: $(cat "$T/calls")"
at 40592; [ -z "$(nj)" ] && ! grep -q '^if' "$T/calls" || fail "taken apart by net-join, later: $(cat "$T/calls")"
mkdir "$T/sys/bond0"; rm "$T/run/net.up"
# Taken apart, and what ran is put down for net-addr.
settings j5 static > "$w"; : > "$T/hold"; at 40600; sleep 0.2
[ "$(nj)" = "net-join down," ] && grep -q '^iface bond0' "$T/run/net.up" || fail "taken apart: $(cat "$T/calls")"
rm "$T/hold"; over; at 40610; [ "$(cat "$T/run/net-trial")" = "j5 $((40610 + 240))" ] && ! grep -q 'net-join test' "$T/calls" || fail "taken apart: $(cat "$T/run/net-trial") $(cat "$T/calls")"
echo j5 > "$T/state/network.confirm"; at 40612; [ -e "$T/good/network.gateway" ] && fail "apart: the known gateway stays"
# Joining fails: eth0 alone; not tried again by a restart of the service, but by the next change.
: > "$T/refuse"; joins j6 failover > "$w"; at 40700; over; at 40710
[ -e "$T/run/net.up" ] && ! grep -q 'net-join test' "$T/calls" || fail "refused: $(cat "$T/calls")"
echo j6 > "$T/state/network.confirm"; at 40712; at 40714 boot; nj | grep -q ' up' && fail "refused, the service restarted: tried again"
grep -q '^ifup\|^ifdown' "$T/calls" && fail "refused, the service restarted: the sockets touched"
joins j7 failover "syslog x:1" > "$w"; at 40720; sleep 0.2; nj | grep -q 'net-join up failover' || fail "refused, another change: not tried again"
over; at 40722; rm -f "$T/refuse"
# A start of the unit: joined at once, and waited for; no test. The service stopped while net-join is at work: ended first.
rm -rf "$T/run"; mkdir "$T/run"; rm -f "$w"; at 100 boot; [ "$(nj)" = "net-join up failover start," ] && [ ! -e "$T/run/join.job" ] || fail "a start: $(cat "$T/calls")"
joins j8 lacp > "$w"; : > "$T/hold"; at 110; sleep 0.2; ( sleep 0.5; rm "$T/hold" ) & at 112 boot; wait
[ "$(nj)" = "net-join stop,net-join up failover start," ] || nj | grep -q 'net-join stop,.*net-join up failover start,' || fail "the service restarted while joining: $(cat "$T/calls")"
# The recovery store: eth0 is bond0, and there is no second socket.
rm -rf "$T/sys/bond0"

awk '/^stop\(\) \{/ {f=1} f && /rm -f "\$RUN\/console-sync.pid"$/ {a=NR} f && /"\$SYNC" bye/ {b=NR} f && /^}/ {exit} END {exit !(a && b > a)}' \
    "${sync%/usr/lib/*}/etc/init.d/S70console" || fail "S70console stop: no bye once console-sync has ended"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
