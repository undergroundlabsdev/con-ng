#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of root's half of the Opengear's network (br-external/board/opengear-im42xx):
# console-sync's network() and boot, net-apply and the DHCP script, with stand-ins for ip,
# udhcpc, udhcpd, ntpd, syslogd's start-stop-daemon, hostname, kill and con-consoled (whose
# network-files copies the files a test prepared for each trial id), a fake uptime and a fake
# /proc. Each case is named as in the plan (Task 3): trial-applied, confirm-makes-good,
# trial-undone, reboot-drops-trial, refused-changes-nothing, udhcpd-conf, both-keeps-fixed,
# reset-defaults, root-never-writes-state (checked around every run of console-sync), fixed-taken
# and renew-secondary, and the emergency port's IPv6 (rulings D-14, D-15),
# links-refused; and the crypto settings (Task 4): ssh-crypto-refused-kept,
# tls-crypto-refused-kept, tls-crypto-restarts-lighttpd, with stand-ins for sshd -t,
# lighttpd -tt and S60lighttpd; and a restored TLS pair (Task 5):
# restore-tls-given-to-lighttpd. The scripts run under BusyBox's sh where the workstation has
# it (the unit's shell), else sh (CON_NG_TEST_SH chooses). Run from the repository root.
set -u
O=$PWD/br-external/board/opengear-im42xx/rootfs-overlay
SYNC=$O/usr/lib/con-ng/console-sync
APPLY=$O/usr/lib/con-ng/net-apply
DHCP=$O/usr/lib/con-ng/dhcp-script
RESET=$O/usr/sbin/con-reset
# CON_NG_TEST_SH chooses the shell ("sh", "busybox sh").
SH=${CON_NG_TEST_SH:-sh}
[ -z "${CON_NG_TEST_SH:-}" ] && command -v busybox > /dev/null 2>&1 && busybox sh -c true 2> /dev/null && SH="busybox sh"
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
calls() { cat "$T/calls" 2> /dev/null; }
called() { grep -qxF "$1" "$T/calls"; }

for f in "$SYNC" "$APPLY" "$DHCP" "$RESET"; do
    [ -x "$f" ] || fail "${f#"$O"/} is not executable"
    sh -n "$f" || fail "${f#"$O"/} does not parse (sh)"
done

mkdir -p "$T/bin" "$T/state" "$T/run" "$T/good" "$T/proc" "$T/v6/eth0" "$T/v6/eth1" "$T/fx"
chmod 700 "$T/state"
# rec NAME: a stand-in that records its arguments.
rec() { printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$1" "$T" > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
for c in logger hostname start-stop-daemon udhcpc udhcpd ntpd mount mountpoint killall S70console reboot; do rec "$c"; done
sed -i '$d' "$T/bin/start-stop-daemon" # (its exit)
# start-stop-daemon makes the pid file, and here a running syslogd in /proc
printf 'case "$*" in --start*syslogd.pid*) cd "%s" && echo 7779 > syslogd.pid && mkdir -p proc/7779 && echo syslogd > proc/7779/comm ;; esac\n' "$T" >> "$T/bin/start-stop-daemon"
rec S50sshd; rec S02klogd; rec inetd; rec net-routes
# udhcpc, udhcpd: in the fake /proc too, as they are in the real one at once.
for c in udhcpc udhcpd; do
    printf '#!/bin/sh\nmkdir -p "%s/proc/$$"; echo %s > "%s/proc/$$/comm"\necho "%s $*" >> "%s/calls"\nexit 0\n' "$T" "$c" "$T" "$c" "$T" > "$T/bin/$c"
done
# pidof: finds nothing while T/fx/none-running is there.
printf '#!/bin/sh\n[ ! -e "%s/fx/none-running" ]\n' "$T" > "$T/bin/pidof"; chmod +x "$T/bin/pidof"
# kill: recorded; the process it names is gone from the fake /proc.
cat > "$T/bin/kill" << EOF
#!/bin/sh
echo "kill \$*" >> "$T/calls"
case "\$1" in
-HUP) exit 0 ;; # (sshd reads its configuration again and stays)
-USR?) echo "\$1 \$(date +%s%N)" >> "$T/kill-times"; exit 0 ;; # (udhcpc too)
esac
for a; do case "\$a" in -*) ;; *) rm -rf "$T/proc/\$a" ;; esac; done
exit 0
EOF
# ip: recorded, and the sockets' addresses (T/addrs, "IFACE ADDR") and links (T/link.IFACE)
# kept as the kernel would: an address added twice is refused.
cat > "$T/bin/ip" << EOF
#!/bin/sh
echo "ip \$*" >> "$T/calls"
A="$T/addrs"
touch "\$A"
fam=any
case "\$1" in -4) fam=4; shift ;; -6) fam=6; shift ;; esac
case "\$1 \$2" in
"addr add") grep -qxF "\$5 \$3" "\$A" && { echo "RTNETLINK answers: File exists" >&2; exit 2; }; echo "\$5 \$3" >> "\$A" ;;
"addr replace") grep -qxF "\$5 \$3" "\$A" || echo "\$5 \$3" >> "\$A" ;;
"addr del")
    grep -qxF "\$5 \$3" "\$A" || exit 2
    # promote_secondaries 0 (the kernel's default): deleting the socket's primary IPv4 address
    # (its first) deletes the later ones in its subnet too (the tests' are all /24).
    if [ "\$(grep -m 1 "^\$5 [0-9.]*/" "\$A")" = "\$5 \$3" ]; then
        net=\${3%.*}
        grep -v "^\$5 \$net\.[0-9]*/" "\$A" > "\$A.new"
    else
        grep -vxF "\$5 \$3" "\$A" > "\$A.new"
    fi
    mv "\$A.new" "\$A" ;;
"route add")
    # an IPv4 gateway must be on a subnet of the socket and not one of the unit's addresses
    case "\$5" in
    *[!0-9.]*) ;;
    *)
        grep -q " \$5/" "\$A" && { echo "Error: Nexthop has invalid gateway." >&2; exit 2; }
        grep -q "^\$7 \${5%.*}\.[0-9]*/" "\$A" || { echo "Error: Nexthop has invalid gateway." >&2; exit 2; }
        echo "\$5" > "$T/route.\$7" ;;
    esac ;;
"route del") rm -f "$T/route.\$5" ;;
"addr flush")
    case \$fam in
    4) grep -v "^\$4 [0-9.]*/" "\$A" > "\$A.new" ;;
    6) grep -v "^\$4 .*:" "\$A" > "\$A.new" ;;
    *) grep -v "^\$4 " "\$A" > "\$A.new" ;;
    esac
    mv "\$A.new" "\$A" ;;
"link set") echo "\$4" > "$T/link.\$3" ;;
"addr show") grep "^\$4 [0-9.]*/" "\$A" | while read -r i a; do echo "    inet \$a scope global \$i"; done ;;
esac
exit 0
EOF
# con-consoled: network-files copies T/fx/ID/ (ID the trial id in the source, "default" for a
# source that is not there, which con-consoled reads as the Opengear's defaults) and the
# source itself as settings.json; T/fx/ID.refuse makes it refuse the settings.
cat > "$T/bin/consoled" << EOF
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
# crypto-sshd, crypto-lighttpd: T/fx/sshd-lines, T/fx/tls-frag written whole when there;
# T/fx/crypto.damaged says what con-consoled says of damaged settings; T/fx/crypto.fail fails;
# T/fx/tt.fail: lighttpd -tt fails
case "\$3" in
crypto-sshd | crypto-lighttpd)
    [ -f "$T/fx/crypto.fail" ] && { echo "open \$4: permission denied" >&2; exit 1; }
    [ -f "$T/fx/crypto.damaged" ] && echo "the crypto settings are damaged (x): they get the defaults" >&2
    f=sshd-lines; [ "\$3" = crypto-lighttpd ] && f=tls-frag
    [ -f "$T/fx/\$f" ] && { cp "$T/fx/\$f" "\$4.tmp"; mv "\$4.tmp" "\$4"; }
    exit 0 ;;
esac
[ "\$3" = notice-copy ] && { cat "$T/state/notice.txt" > "\$4" 2> /dev/null || : > "\$4"; exit 0; }
case "\$*" in *" accounts") [ ! -f "$T/fx/ldap.unread" ] || echo "SSH keys from LDAP: none could be read: no memory" >&2 ;; esac
[ "\$3" = network-files ] || exit 0
# the trial still there while settings are made: recorded (an undo must end it first)
[ -f "$T/run/net-trial" ] && echo "trial-present \$(cat "$T/run/net-trial")" >> "$T/calls"
if [ -f "\$4" ]; then
    id=\$(sed -n 's/.*"trial": *"\([0-9A-Za-z]*\)".*/\1/p' "\$4")
else
    id=default
fi
[ -f "$T/fx/\$id.refuse" ] && { echo "eth0: the address \"10.0.0.300/24\" is not an address with its prefix, such as 192.0.2.10/24" >&2; exit 1; }
[ -d "$T/fx/\$id" ] || { echo "no fixture \$id" >&2; exit 1; }
rm -f "\$5/udhcpd-eth0.conf" "\$5/udhcpd-eth1.conf" "\$5/resolv.conf"
cp "$T/fx/\$id"/* "\$5"/
if [ -f "\$4" ]; then cat "\$4" > "\$5/settings.json"; else echo '{"hostname": "con-ng"}' > "\$5/settings.json"; fi
exit 0
EOF
# sshd -t: refuses lines holding "bad"; lighttpd -tt: refuses a fragment holding "nosuch";
# S60lighttpd: recorded.
cat > "$T/bin/sshd" << EOF
#!/bin/sh
echo "sshd \$*" >> "$T/calls"
grep -q bad "$T/run/sshd-crypto.conf" 2> /dev/null && { echo "Bad SSH2 cipher spec 'bad'" >&2; exit 255; }
exit 0
EOF
cat > "$T/bin/lighttpd" << EOF
#!/bin/sh
echo "lighttpd \$*" >> "$T/calls"
[ -f "$T/fx/tt.fail" ] && { echo "out of memory" >&2; exit 255; }
grep -q nosuch "$T/run/tls/crypto.conf" 2> /dev/null && { echo "SSL: ssl.openssl.ssl-conf-cmd Groups nosuch failed" >&2; exit 255; }
exit 0
EOF
rec S60lighttpd
chmod +x "$T/bin/kill" "$T/bin/ip" "$T/bin/consoled" "$T/bin/sshd" "$T/bin/lighttpd"

# fixture ID ETH0 ETH1 [HOSTNAME [NTP [SYSLOG [DNS]]]]: network-files' output for trial ID
# (netcfg.h's format; "\n" in ETH0 and ETH1 separates the lines). A socket with dhcp_from
# gets its udhcpd conf; resolv.conf only when DNS is given (even empty: no socket takes DHCP).
fixture() {
    d=$T/fx/$1
    mkdir -p "$d"
    printf "$2\n" > "$d/eth0"
    printf "$3\n" > "$d/eth1"
    echo "${4:-con-ng}" > "$d/hostname"
    printf '%s' "${5:-}" | tr ' ' '\n' > "$d/ntp"
    printf '%s' "${6:-}" > "$d/syslog"
    [ $# -lt 7 ] || printf '%s' "$7" | sed 's/^/nameserver /' > "$d/resolv.conf"
    for i in eth0 eth1; do
        from=$(sed -n 's/^dhcp_from=//p' "$d/$i")
        [ -n "$from" ] || continue
        printf '# Made by con-consoled network-files from the network settings: %s'"'"'s DHCP server.\ninterface %s\nstart %s\nend %s\n' \
            "$i" "$i" "$from" "$(sed -n 's/^dhcp_to=//p' "$d/$i")" > "$d/udhcpd-$i.conf"
    done
}
E1_DEFAULT='mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=no'
# eth1 with its DHCP server, as an admin turns it on (off by default).
E1_SERVER='mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=no\ndhcp_from=192.168.250.100\ndhcp_to=192.168.250.199'
fixture default 'mode=both\naddress=192.168.0.1/24\nv6=auto\naccept_ra=yes' "$E1_DEFAULT"
fixture srv 'mode=both\naddress=192.168.0.1/24\nv6=auto\naccept_ra=yes' "$E1_SERVER"
fixture t1 'mode=static\naddress=10.0.0.5/24\ngateway=10.0.0.1\nv6=off\naccept_ra=yes' "$E1_SERVER" con-ng-a 192.0.2.123 192.0.2.50:514 10.0.0.53
fixture t2 'mode=static\naddress=10.0.0.5/24\ngateway=10.0.0.1\nv6=off\naccept_ra=yes' 'mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=no' con-ng-a 192.0.2.123 192.0.2.50:514 10.0.0.53
fixture t3 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1_SERVER" con-ng-b
fixture t4 'mode=static\naddress=10.9.9.9/24\nv6=static\nv6_address=2001:db8::9/64\nv6_gateway=fe80::1\naccept_ra=yes' 'mode=off\nv6=off\naccept_ra=no' con-ng-c "" "" ""
touch "$T/fx/bad.refuse"

# netjson ID [MINUTES]: the service's network.json for a change with trial ID (as netcfg_save
# writes it: indented, the trial last).
netjson() {
    printf '{\n  "hostname": "con-ng-x",\n  "eth0": {\n    "mode": "static"\n  },\n%s  "trial": "%s"\n}\n' \
        "${2:+  \"rollback_minutes\": $2,
}" "$1" > "$T/state/network.json.tmp"
    mv "$T/state/network.json.tmp" "$T/state/network.json"
}

# snapshot: everything about the service's directory that root could change.
snapshot() { (cd "$T/state" && find . -exec stat -c '%n %i %h %s %Y %a %u' {} + | LC_ALL=C sort; find . -type f -exec md5sum {} + | LC_ALL=C sort); }
# settle: the stand-ins started in the background have ended (their lines are in calls); each
# process a pid file names is "running" in the fake /proc until it is killed.
settle() {
    for f in "$T/run"/udhcpc.*.pid "$T/run"/udhcpd-*.pid "$T/run/ntpd.pid"; do
        [ -f "$f" ] || continue
        p=$(cat "$f")
        i=0
        while kill -0 "$p" 2> /dev/null && [ $i -lt 40 ]; do sleep 0.05; i=$((i + 1)); done
        n=${f##*/}
        n=${n%%[.-]*}
        [ -d "$T/proc/$p" ] || { mkdir -p "$T/proc/$p"; echo "$n" > "$T/proc/$p/comm"; }
    done
}
ENV="PATH=$T/bin:$PATH CON_NG_CONSOLED=$T/bin/consoled CON_NG_STATE_DIR=$T/state CON_NG_UPLINK_DIR=$T/uplink CON_NG_RUN=$T/run
CON_NG_NET_GOOD=$T/good/network.good.json CON_NG_NET_APPLY=$APPLY CON_NG_NET_ROUTES=$T/bin/net-routes CON_NG_DHCP_SCRIPT=$DHCP CON_NG_PROC=$T/proc
CON_NG_SYSNET=$T/sys CON_NG_KILL=$T/bin/kill CON_NG_KILLALL=$T/bin/killall CON_NG_IPV6_CONF=$T/v6 CON_NG_RESOLV=$T/resolv.conf
CON_NG_LOGGER=$T/bin/logger CON_NG_SSHD_PID=$T/sshd.pid CON_NG_ACCOUNTS_MNT=$T/etc-accounts
CON_NG_UPLINK_FILES=$T/bin/uplink-files CON_NG_SSHD=$T/bin/sshd CON_NG_LIGHTTPD=$T/bin/lighttpd CON_NG_S60LIGHTTPD=$T/bin/S60lighttpd CON_NG_S70=$T/bin/S70console
CON_NG_S50SSHD=$T/bin/S50sshd CON_NG_SYSLOGD_PID=$T/syslogd.pid CON_NG_KLOGD_PID=$T/klogd.pid CON_NG_S02KLOGD=$T/bin/S02klogd CON_NG_INETD=$T/bin/inetd CON_NG_PIDOF=$T/bin/pidof"
NOW=1000
# cs [boot]: one round of console-sync (or its boot) at uptime NOW; root must not change
# the service's directory (root-never-writes-state).
cs() {
    snapshot > "$T/before"
    : > "$T/calls"
    # shellcheck disable=SC2086 # ENV is a list of assignments without blanks in them
    env $ENV CON_NG_NOW=$NOW CON_NG_SYNC_ONCE=1 $SH "$SYNC" "$@" > "$T/sync.out" 2>&1
    settle
    snapshot > "$T/after"
    cmp -s "$T/before" "$T/after" || fail "root-never-writes-state ($*, at $NOW): $(diff "$T/before" "$T/after" | head -5)"
}
has() { grep -qxF "$1 $2" "$T/addrs"; }
trial() { cat "$T/run/net-trial" 2> /dev/null; }
good_trial() { sed -n 's/.*"trial": *"\([0-9A-Za-z]*\)".*/\1/p' "$T/good/network.good.json" 2> /dev/null; }
logged() { grep -qF "logger $1" "$T/calls"; }
ipcalls() { grep "^ip .*$1" "$T/calls"; }

# ---- boot with nothing: the Opengear's defaults (no DHCP server) ----
cs boot
called "consoled -state $T/state network-files $T/good/network.good.json $T/run/net.new" || fail "boot: network-files on the good settings: $(calls)"
has eth0 192.168.0.1/24 || fail "boot: eth0's fixed address: $(cat "$T/addrs")"
has eth1 192.168.250.1/24 || fail "boot: eth1's address: $(cat "$T/addrs")"
[ "$(cat "$T/link.eth0" "$T/link.eth1" 2> /dev/null | tr '\n' ' ')" = "up up " ] || fail "boot: the links are not up"
called "udhcpc -f -i eth0 -s $DHCP" || fail "boot: no DHCP client on eth0: $(calls)"
grep -q '^udhcpc .*-i eth1' "$T/calls" && fail "boot: a DHCP client on eth1 (it has a fixed address)"
grep -q '^udhcpd' "$T/calls" && fail "boot: a DHCP server started by default: $(calls)"
[ ! -e "$T/run/net/udhcpd-eth1.conf" ] && [ ! -e "$T/run/udhcpd-eth1.pid" ] || fail "boot: a DHCP server's files by default"
[ -s "$T/run/udhcpc.eth0.pid" ] || fail "boot: the DHCP client's pid file: $(ls "$T/run")"
# No time server set and none from DHCP: ntpd on the built-in defaults, with
# net-apply for its events (the RTC set from the clock once synchronised).
called "ntpd -n -S $APPLY -p 0.pool.ntp.org -p 1.pool.ntp.org -p 2.pool.ntp.org" || fail "boot: ntpd not on the default time servers: $(calls)"
[ "$(cat "$T/run/ntp.servers" 2> /dev/null)" = "0.pool.ntp.org 1.pool.ntp.org 2.pool.ntp.org" ] || fail "boot: ntp.servers: $(cat "$T/run/ntp.servers" 2>&1)"
called "hostname -F $T/run/net/hostname" || fail "boot: the host name: $(calls)"
[ -e "$T/resolv.conf" ] && fail "boot: resolv.conf written though eth0 takes DHCP"
[ "$(cat "$T/v6/eth0/autoconf" "$T/v6/eth0/accept_ra" "$T/v6/eth0/disable_ipv6" 2> /dev/null | tr '\n' ' ')" = "1 1 0 " ] ||
    fail "boot: eth0's IPv6 (auto)"
# eth1 takes no router advertisements by default, with no DHCP server there either: IPv6 on,
# link-local only.
[ "$(cat "$T/v6/eth1/autoconf" "$T/v6/eth1/accept_ra" "$T/v6/eth1/disable_ipv6" 2> /dev/null | tr '\n' ' ')" = "0 0 0 " ] ||
    fail "boot: eth1 (accept_ra no) takes router advertisements: $(cat "$T/v6/eth1/autoconf" "$T/v6/eth1/accept_ra" 2> /dev/null | tr '\n' ' ')"
# The admin's settings turn eth1's DHCP server on (udhcpd-conf).
printf '{\n  "trial": "srv"\n}\n' > "$T/good/network.good.json"
cs boot
called "udhcpd -f -S $T/run/net/udhcpd-eth1.conf" || fail "udhcpd-conf: udhcpd not started on eth1's conf: $(calls)"
grep -qx "start 192.168.250.100" "$T/run/net/udhcpd-eth1.conf" || fail "udhcpd-conf: not network-files' conf"
[ -s "$T/run/udhcpd-eth1.pid" ] || fail "udhcpd-conf: no pid file: $(ls "$T/run")"
[ "$(grep -c '^udhcpd' "$T/calls")" = 1 ] || fail "udhcpd-conf: udhcpd started $(grep -c '^udhcpd' "$T/calls") times"
grep -q '^start-stop-daemon' "$T/calls" && fail "boot: syslogd started again with no server: $(calls)"
grep -q '^ntpd' "$T/calls" && fail "boot: ntpd on the default started again: $(calls)"
[ -z "$(trial)" ] || fail "boot: a trial: $(trial)"
[ -e "$T/run/net.new" ] && fail "boot: net.new left"
# Again: nothing changes (net-apply is idempotent).
cs boot
[ -z "$(grep -E '^(ip (-[46] )?addr|udhcpc|udhcpd|kill)' "$T/calls")" ] || fail "boot again: something was done: $(calls)"
cs
[ -z "$(grep -E '^(ip|udhcpc|udhcpd|kill|consoled .*network)' "$T/calls")" ] || fail "a round with no network.json: $(calls)"

# ---- trial-applied ----
eth0_dhcp=$(cat "$T/run/udhcpc.eth0.pid")
eth1_dhcpd=$(cat "$T/run/udhcpd-eth1.pid")
pool_ntpd=$(cat "$T/run/ntpd.pid" 2> /dev/null)
netjson t1
NOW=1000; cs
called "consoled -state $T/state network-files $T/state/network.json $T/run/net.new" || fail "trial-applied: network-files: $(calls)"
[ "$(trial)" = "t1 1120" ] || fail "trial-applied: net-trial is '$(trial)', not 't1 1120' (2 minutes, none good)"
[ "$(cat "$T/run/net-taken" 2> /dev/null)" = t1 ] || fail "trial-applied: not said to be taken up (con-net confirm looks there)"
logged "-t console the network change t1 is applied, on trial for 2 minutes" || fail "trial-applied: not logged: $(calls)"
has eth0 10.0.0.5/24 && ! has eth0 192.168.0.1/24 || fail "trial-applied: eth0's addresses: $(cat "$T/addrs")"
called "ip route add default via 10.0.0.1 dev eth0" || fail "trial-applied: the gateway: $(calls)"
called "kill $eth0_dhcp" || fail "trial-applied: eth0's DHCP client not stopped: $(calls)"
[ -e "$T/run/udhcpc.eth0.pid" ] && fail "trial-applied: eth0's DHCP client's pid file left"
grep -q '^udhcpc' "$T/calls" && fail "trial-applied: a DHCP client started for a static socket"
[ -z "$(ipcalls eth1)" ] || fail "trial-applied: eth1 (unchanged) was touched: $(ipcalls eth1)"
grep -q "^kill $eth1_dhcpd\$\|^udhcpd" "$T/calls" && fail "trial-applied: eth1's DHCP server restarted"
[ "$(cat "$T/resolv.conf" 2> /dev/null)" = "nameserver 10.0.0.53" ] || fail "trial-applied: resolv.conf: $(cat "$T/resolv.conf" 2>&1)"
[ "$(cat "$T/v6/eth0/disable_ipv6")" = 1 ] || fail "trial-applied: eth0's IPv6 not off"
called "ntpd -n -S $APPLY -p 192.0.2.123" || fail "trial-applied: ntpd: $(calls)"
[ -n "$pool_ntpd" ] && called "kill $pool_ntpd" || fail "trial-applied: ntpd on the default ('$pool_ntpd') not stopped: $(calls)"
called "start-stop-daemon --start --background --make-pidfile --pidfile $T/syslogd.pid --exec /sbin/syslogd -- -n -L -R 192.0.2.50:514" ||
    fail "trial-applied: syslogd: $(calls)"
called "hostname -F $T/run/net/hostname" && [ "$(cat "$T/run/net/hostname")" = con-ng-a ] || fail "trial-applied: the host name"
NOW=1050; cs
[ -z "$(grep -E '^(ip|udhcpc|udhcpd|kill|ntpd|start-stop-daemon|consoled .*network)' "$T/calls")" ] || fail "trial-applied: the next round did something: $(calls)"
[ "$(trial)" = "t1 1120" ] || fail "trial-applied: the trial changed: $(trial)"

# ---- confirm-makes-good ----
echo t0 > "$T/state/network.confirm"; NOW=1060; cs
[ "$(trial)" = "t1 1120" ] || fail "confirm-makes-good: another id confirmed the trial"
echo t1 > "$T/state/network.confirm"; NOW=1070; cs
[ -z "$(trial)" ] || fail "confirm-makes-good: the trial is still there: $(trial)"
cmp -s "$T/good/network.good.json" "$T/run/net/settings.json" || fail "confirm-makes-good: the good settings are not the applied copy"
[ "$(good_trial)" = t1 ] || fail "confirm-makes-good: the good settings' trial: $(good_trial)"
logged "-t console the network change t1 was confirmed" || fail "confirm-makes-good: not logged: $(calls)"
[ -f "$T/state/network.confirm" ] || fail "confirm-makes-good: root removed the service's confirm file"
NOW=5000; cs
[ -z "$(grep -E '^(ip|udhcpc|udhcpd|kill|consoled .*network)' "$T/calls")" ] || fail "confirm-makes-good: undone after all: $(calls)"
has eth0 10.0.0.5/24 || fail "confirm-makes-good: not kept"

# ---- trial-undone: the minutes are the good settings', never the change's ----
sed 's/"hostname"/"rollback_minutes": 4,\n  "hostname"/' "$T/good/network.good.json" > "$T/good/x" && mv "$T/good/x" "$T/good/network.good.json"
eth1_dhcpd=$(cat "$T/run/udhcpd-eth1.pid")
netjson t2 10
NOW=2000; cs
[ "$(trial)" = "t2 2240" ] || fail "trial-undone: net-trial is '$(trial)', not 't2 2240' (the good settings' 4 minutes)"
called "kill $eth1_dhcpd" || fail "udhcpd-conf: a DHCP server taken away is not stopped: $(calls)"
[ -e "$T/run/udhcpd-eth1.pid" ] && fail "udhcpd-conf: its pid file is left"
grep -q '^udhcpd' "$T/calls" && fail "udhcpd-conf: started with no DHCP server set"
has eth1 192.168.250.1/24 || fail "trial-undone: eth1's address (still static) lost"
[ -z "$(ipcalls eth0)" ] || fail "trial-undone: eth0 (unchanged) was touched: $(ipcalls eth0)"
NOW=2239; cs
[ "$(trial)" = "t2 2240" ] || fail "trial-undone: undone before the deadline"
NOW=2240; cs
[ -z "$(trial)" ] || fail "trial-undone: the trial is left: $(trial)"
called "consoled -state $T/state network-files $T/good/network.good.json $T/run/net.new" || fail "trial-undone: the good settings not applied: $(calls)"
called "udhcpd -f -S $T/run/net/udhcpd-eth1.conf" || fail "trial-undone: eth1's DHCP server not back: $(calls)"
called "logger -t console -p user.warning ALERT the network change t2 was not confirmed in 4 minutes: undone" || fail "trial-undone: the ALERT: $(calls)"
[ "$(good_trial)" = t1 ] || fail "trial-undone: the good settings changed"
NOW=2300; cs
[ -z "$(grep -E '^(ip|udhcpd|kill|consoled .*network)' "$T/calls")" ] || fail "trial-undone: the undone change applied again: $(calls)"
# A confirmation that comes after the deadline confirms nothing.
echo t2 > "$T/state/network.confirm"; NOW=2310; cs
[ "$(good_trial)" = t1 ] || fail "trial-undone: a late confirmation was taken"

# ---- reboot-drops-trial ----
netjson t3
NOW=3000; cs
[ "$(trial)" = "t3 3240" ] || fail "reboot-drops-trial: not on trial: $(trial)"
called "udhcpc -f -i eth0 -s $DHCP" || fail "reboot-drops-trial: t3's DHCP client: $(calls)"
NOW=10; cs boot
[ -z "$(trial)" ] || fail "reboot-drops-trial: the trial survived boot: $(trial)"
[ "$(cat "$T/run/net-taken" 2> /dev/null)" = t3 ] || fail "reboot-drops-trial: the dropped change is not said to be dealt with"
has eth0 10.0.0.5/24 || fail "reboot-drops-trial: the good settings not applied at boot: $(cat "$T/addrs")"
NOW=12; cs
[ -z "$(grep -E '^(ip|udhcpc|kill|consoled .*network)' "$T/calls")" ] || fail "reboot-drops-trial: the dropped change applied again: $(calls)"
echo t3 > "$T/state/network.confirm"; NOW=14; cs
[ "$(good_trial)" = t1 ] || fail "reboot-drops-trial: the dropped change was confirmed"

# ---- refused-changes-nothing ----
cp -r "$T/run/net" "$T/net.before"; cp "$T/addrs" "$T/addrs.before"
netjson bad
NOW=20; cs
[ -z "$(trial)" ] || fail "refused-changes-nothing: on trial: $(trial)"
[ "$(cat "$T/run/net-taken" 2> /dev/null)" = bad ] || fail "refused-changes-nothing: not said to be dealt with"
grep -q '^ip\|^udhcp\|^kill' "$T/calls" && fail "refused-changes-nothing: the network was touched: $(calls)"
diff -r "$T/net.before" "$T/run/net" > /dev/null || fail "refused-changes-nothing: the files in force changed"
cmp -s "$T/addrs.before" "$T/addrs" || fail "refused-changes-nothing: the addresses changed"
logged "-t console the network settings were not applied: eth0: the address \"10.0.0.300/24\"" || fail "refused-changes-nothing: not logged: $(calls)"
[ -e "$T/run/net.new" ] && fail "refused-changes-nothing: net.new left"
NOW=22; cs
grep -q 'network-files' "$T/calls" && fail "refused-changes-nothing: tried again every round"

# ---- links-refused ----
mkdir -p "$T/elsewhere"
printf '{\n  "trial": "t4"\n}\n' > "$T/elsewhere/n.json"
ln -sf "$T/elsewhere/n.json" "$T/state/network.json"
NOW=30; cs
grep -q 'network-files' "$T/calls" && fail "links-refused: network.json a link was applied: $(calls)"
rm "$T/state/network.json"; ln "$T/elsewhere/n.json" "$T/state/network.json"
NOW=32; cs
grep -q 'network-files' "$T/calls" && fail "links-refused: network.json with two names was applied: $(calls)"
rm "$T/state/network.json"
ntp_pid=$(cat "$T/run/ntpd.pid" 2> /dev/null)
netjson t4
# eth1, which it switches off, was sent on (LLDP): the farewell goes out while its link is still up.
printf '#!/bin/sh\necho "announce $1 $(cat "%s/link.eth1")" >> "%s/farewell"\n' "$T" "$T" > "$T/bin/con-announce"
chmod +x "$T/bin/con-announce"
printf -- '-lldp eth1\n\n' > "$T/run/announce.sent"
ENV="$ENV CON_NG_ANNOUNCE=$T/bin/con-announce"
NOW=34; cs
[ "$(cat "$T/farewell" 2> /dev/null)" = "announce bye up" ] || fail "eth1 off: no farewell before its link goes: $(cat "$T/farewell" 2>&1)"
[ "$(trial)" = "t4 274" ] || fail "links-refused: a plain network.json not applied: $(trial)"
has eth0 10.9.9.9/24 && has eth0 2001:db8::9/64 || fail "links-refused: t4's addresses: $(cat "$T/addrs")"
called "ip -6 route add default via fe80::1 dev eth0" || fail "t4: the IPv6 gateway: $(calls)"
[ "$(cat "$T/v6/eth0/autoconf" "$T/v6/eth0/accept_ra" "$T/v6/eth0/disable_ipv6" | tr '\n' ' ')" = "0 0 0 " ] || fail "t4: eth0's IPv6 (static with a gateway)"
[ "$(cat "$T/link.eth1")" = down ] || fail "t4: eth1 (off) is not down"
called "ntpd -n -S $APPLY -p 0.pool.ntp.org -p 1.pool.ntp.org -p 2.pool.ntp.org" || fail "t4: ntpd not back on the default when the servers went: $(calls)"
[ -n "$ntp_pid" ] && called "kill $ntp_pid" || fail "t4: ntpd ('$ntp_pid') not stopped when the servers went: $(calls)"
[ "$(cat "$T/resolv.conf")" = "" ] || fail "t4: resolv.conf with no DNS servers is not empty"
echo t4 > "$T/elsewhere/c"; ln -s "$T/elsewhere/c" "$T/state/network.confirm.l"; rm -f "$T/state/network.confirm"
mv "$T/state/network.confirm.l" "$T/state/network.confirm"
NOW=40; cs
[ "$(trial)" = "t4 274" ] || fail "links-refused: a network.confirm link confirmed the trial"
rm "$T/state/network.confirm"; ln "$T/elsewhere/c" "$T/state/network.confirm"
NOW=42; cs
[ "$(trial)" = "t4 274" ] || fail "links-refused: a network.confirm with two names confirmed the trial"
rm "$T/state/network.confirm"; echo t4 > "$T/state/network.confirm"
NOW=44; cs
[ -z "$(trial)" ] && [ "$(good_trial)" = t4 ] || fail "links-refused: a plain network.confirm did not confirm"

# ---- both-keeps-fixed ----
netjson t5
fixture t5 'mode=both\naddress=192.168.0.1/24\nv6=auto\naccept_ra=yes' 'mode=off\nv6=off\naccept_ra=no'
NOW=50; cs
has eth0 192.168.0.1/24 || fail "both-keeps-fixed: the fixed address: $(cat "$T/addrs")"
called "udhcpc -f -i eth0 -s $DHCP" || fail "both-keeps-fixed: no DHCP client: $(calls)"
lease() { : > "$T/calls"; env $ENV interface=eth0 "$@" $SH "$DHCP" "$EV" > /dev/null 2>&1; settle; }
EV=bound lease ip=10.1.2.3 mask=24 router=10.1.2.1 dns=10.1.2.53 ntpsrv=192.0.2.7
has eth0 10.1.2.3/24 && has eth0 192.168.0.1/24 || fail "both-keeps-fixed: bound: $(cat "$T/addrs")"
[ "$(cat "$T/run/ntp-dhcp.eth0" 2> /dev/null)" = 192.0.2.7 ] || fail "dhcp: DHCP's time server not recorded"
called "ntpd -n -S $APPLY -p 192.0.2.7" || fail "dhcp: ntpd not started on DHCP's time server (none set): $(calls)"
# ntpd watched: one that died is started again by the next round.
pid=$(cat "$T/run/ntpd.pid" 2> /dev/null)
rm -rf "$T/proc/${pid:-none}"
NOW=60; cs
called "ntpd -n -S $APPLY -p 192.0.2.7" || fail "an ntpd that died was not started again: $(calls)"
NOW=62; cs
grep -q '^ntpd' "$T/calls" && fail "a running ntpd was started again"
# The others watched: the DHCP client, sshd, syslogd, inetd: one that ended is started again,
# one that runs, or was stopped (no pid file; inetd: not noted as started), is not.
echo 7771 > "$T/sshd.pid"; echo 7772 > "$T/syslogd.pid"; echo 7773 > "$T/klogd.pid"
mkdir -p "$T/proc/7773"; echo klogd > "$T/proc/7773/comm"
mkdir -p "$T/proc/7771" "$T/proc/7772"; echo sshd > "$T/proc/7771/comm"; echo syslogd > "$T/proc/7772/comm"
: > "$T/run/inetd.started"
again() { grep -E '^(udhcpc|S50sshd|S02klogd|inetd|start-stop-daemon --start) ?' "$T/calls"; }
cs
[ -z "$(again)" ] || fail "alive: a running one was started again: $(calls)"
rm -rf "$T/proc/7771" "$T/proc/7772" "$T/proc/7773" "$T/proc/$(cat "$T/run/udhcpc.eth0.pid")"
touch "$T/fx/none-running"
cs
called "udhcpc -f -i eth0 -s $DHCP" || fail "alive: a DHCP client that ended was not started again: $(calls)"
[ "$(grep -c '^udhcpc' "$T/calls")" = 1 ] || fail "alive: the DHCP client started more than once: $(calls)"
called "S50sshd again" || fail "alive: sshd: $(calls)"
called "S02klogd start" || fail "alive: klogd: $(calls)"
called "inetd -R 600 $T/run/inetd.conf" || fail "alive: inetd: $(calls)"
grep -q '^start-stop-daemon --start .*syslogd' "$T/calls" || fail "alive: syslogd: $(calls)"
has eth0 192.168.0.1/24 && has eth0 10.1.2.3/24 || fail "alive: the addresses: $(cat "$T/addrs")"
# They end again at once: each is started once in 30 s, and one line logged.
all="syslogd klogd udhcpc sshd inetd"
none_of() { rm -rf "$T/proc/$(cat "$T/run/udhcpc.eth0.pid")"; [ ! -s "$T/syslogd.pid" ] || rm -rf "$T/proc/$(cat "$T/syslogd.pid")"; }
came() { again | sed 's/^start-stop-daemon.*/syslogd/; s/^S50\(sshd\).*/\1/; s/^S02\(klogd\).*/\1/; s/ .*//' | sort | tr '\n' ' '; }
at=$NOW
none_of; NOW=$((at + 29)); cs
[ -z "$(came)" ] || fail "alive: started again within 30 s: $(came)"
grep -q 'had ended' "$T/calls" && fail "alive: logged within 30 s: $(calls)"
none_of; NOW=$((at + 30)); cs
[ "$(came)" = "$(echo "$all" | tr ' ' '\n' | sort | tr '\n' ' ')" ] || fail "alive: after 30 s: '$(came)'"
[ "$(grep -c '^logger -t console .*had ended: started again' "$T/calls")" = 5 ] || fail "alive: not logged once each: $(calls)"
rm "$T/sshd.pid" "$T/syslogd.pid" "$T/klogd.pid" "$T/run/inetd.started"
cs
[ -z "$(again)" ] || fail "alive: one stopped on purpose was started again: $(calls)"
rm "$T/fx/none-running"
# A klogd that ends again and again: started once in 30 s, whatever the rounds (this is the loop itself).
echo 7773 > "$T/klogd.pid"; : > "$T/calls"; NOW=$((NOW + 31))
# shellcheck disable=SC2086
env $ENV CON_NG_NOW=$NOW $SH "$SYNC" > /dev/null 2>&1 &
p=$!; i=0
while ! grep -q '^S02klogd' "$T/calls" && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
sleep 5; : > "$T/run/console.stopped"; wait $p; settle
rm "$T/run/console.stopped" "$T/klogd.pid"
[ "$(grep -c '^S02klogd start' "$T/calls")" = 1 ] || fail "alive: klogd started $(grep -c '^S02klogd start' "$T/calls") times within 30 s"
EV=renew lease ip=10.1.2.4 mask=24 router=10.1.2.1 dns=10.1.2.53 ntpsrv=192.0.2.7
has eth0 10.1.2.4/24 && ! has eth0 10.1.2.3/24 && has eth0 192.168.0.1/24 || fail "both-keeps-fixed: renew: $(cat "$T/addrs")"
grep -q '^ntpd' "$T/calls" && fail "dhcp: the same time server restarted ntpd"
# A lease of the fixed address itself: it stays the fixed one, never the lease's to take away.
EV=renew lease ip=192.168.0.1 mask=24 dns=10.1.2.53
has eth0 192.168.0.1/24 && ! has eth0 10.1.2.4/24 || fail "both-keeps-fixed: a lease of the fixed address: $(cat "$T/addrs")"
# That lease offers no time server: DHCP's goes, and ntpd is back on the default.
called "ntpd -n -S $APPLY -p 0.pool.ntp.org -p 1.pool.ntp.org -p 2.pool.ntp.org" || fail "dhcp: ntpd not back on the default when DHCP's time server went: $(calls)"
EV=deconfig lease
has eth0 192.168.0.1/24 || fail "both-keeps-fixed: deconfig took the fixed address: $(calls)"
grep -q 'flush\|del 192.168.0.1' "$T/calls" && fail "both-keeps-fixed: deconfig: $(calls)"
[ -e "$T/run/ntp-dhcp.eth0" ] && fail "dhcp: DHCP's time server kept after deconfig"
EV=bound lease ip=10.1.2.5 mask=24
EV=nak lease
has eth0 192.168.0.1/24 && ! has eth0 10.1.2.5/24 || fail "both-keeps-fixed: nak: $(cat "$T/addrs")"

# ---- link-back: eth0's cable out and in again (on another network, say): its DHCP client lets the
# lease go and asks again at once (SIGUSR2, a pause, SIGUSR1); once more if no lease has come ten
# seconds later, the fixed address beside it being none. eth1 (off here) and a DHCP server: never. ----
mkdir -p "$T/sys/eth0" "$T/sys/eth1"
link() { echo "$2" > "$T/sys/$1/carrier"; }
after() { NOW=$((NOW + $1)); cs; }
signals() { grep '^kill' "$T/calls" | tr '\n' ,; }
client=$(cat "$T/run/udhcpc.eth0.pid")
was=$NOW; mv "$T/run/net-trial" "$T/trial.aside" # (its time does not run out here)
link eth0 1; link eth1 1; after 2
[ -z "$(signals)" ] || fail "link-back: at the first look: $(signals)"
link eth0 0; link eth1 0; after 2
[ -z "$(signals)" ] || fail "link-back: a link going down: $(signals)"
rm -f "$T/kill-times"; link eth0 1; link eth1 1; after 2
[ "$(signals)" = "kill -USR2 $client,kill -USR1 $client," ] || fail "link-back: not let go and asked again: '$(signals)'"
logged "-t console eth0 link up: its DHCP lease let go and asked for again" || fail "link-back: not logged: $(calls)"
awk '$1 == "-USR2" { a = $2 } $1 == "-USR1" { b = $2 } END { exit !(a && b - a >= 900000000) }' "$T/kill-times" 2> /dev/null || fail "link-back: both signals at once"
after 2; [ -z "$(signals)" ] || fail "link-back: a link that stayed up: $(signals)"
after 8; [ "$(signals)" = "kill -USR1 $client," ] || fail "link-back: no lease after ten seconds: '$(signals)'"
after 20; [ -z "$(signals)" ] || fail "link-back: asked a third time: $(signals)"
link eth0 0; after 2; link eth0 1; after 2
EV=bound lease ip=10.9.9.3 mask=24
after 12; [ -z "$(signals)" ] || fail "link-back: a lease is there, and it was asked once more: $(signals)"
EV=nak lease
link eth0 0; after 2; link eth0 1; after 2; link eth0 0; after 12
[ -z "$(signals)" ] || fail "link-back: the cable is out again, and it was asked: $(signals)"
rm "$T/sys/eth0/carrier"; after 2; link eth0 1; after 2
[ "$(signals)" = "kill -USR2 $client,kill -USR1 $client," ] || fail "link-back: a link that could not be read in between: '$(signals)'"
[ "$(cat "$T/run/udhcpc.eth0.pid")" = "$client" ] && ! grep -q '^udhcp' "$T/calls" && [ ! -e "$T/run/udhcpd-eth1.pid" ] || fail "link-back: a client or server was started: $(calls)"
has eth0 192.168.0.1/24 || fail "link-back: the fixed address: $(cat "$T/addrs")"
rm -rf "$T/sys/eth0" "$T/sys/eth1" "$T/run/link.eth0" "$T/run/link.eth1" "$T/run/lease-asked.eth0"
NOW=$was; mv "$T/trial.aside" "$T/run/net-trial"
EV=bound lease ip=10.1.2.3 mask=24 'ntpsrv=192.0.2.7 -x'
grep -q 'logger -t dhcp eth0: a lease with a bad time server was refused' "$T/calls" || fail "dhcp: a bad time server not refused: $(calls)"

# ---- fixed-taken: the network's router or DHCP server has the fixed address (D-14, D-15) ----
# The fixed address is taken off before the lease's own is added, once, logged once; it comes
# back with the next apply of eth0 or a restart (here: restart_fixed, which puts it first, the
# primary, as net-apply adds it before any lease). The stub ip deletes a primary's secondaries.
FT="eth0: the network's router or DHCP server has this socket's fixed address 192.168.0.1: the fixed address is taken off until the next change or restart"
restart_fixed() { { echo "eth0 192.168.0.1/24"; grep -vxF "eth0 192.168.0.1/24" "$T/addrs"; } > "$T/addrs.new"; mv "$T/addrs.new" "$T/addrs"; }
route() { cat "$T/route.eth0" 2> /dev/null; }
EV=bound lease ip=192.168.0.50 mask=24 router=192.168.0.1 serverid=192.168.0.2
d=$(grep -n -m 1 -xF "ip addr del 192.168.0.1/24 dev eth0" "$T/calls" | cut -d: -f1)
a=$(grep -n -m 1 "^ip addr [a-z]* 192.168.0.50/24 dev eth0\$" "$T/calls" | cut -d: -f1)
[ -n "$d" ] && [ -n "$a" ] && [ "$d" -lt "$a" ] || fail "fixed-taken: the fixed address not taken off before the lease's is added: $(calls)"
has eth0 192.168.0.50/24 && ! has eth0 192.168.0.1/24 || fail "fixed-taken: bound: $(cat "$T/addrs")"
[ "$(route)" = 192.168.0.1 ] || fail "fixed-taken: the lease's route: $(calls)"
[ "$(grep -cxF "logger -t dhcp $FT" "$T/calls")" = 1 ] || fail "fixed-taken: not logged once: $(calls)"
EV=renew lease ip=192.168.0.50 mask=24 router=192.168.0.1 serverid=192.168.0.2
grep -q '^ip addr del' "$T/calls" && fail "fixed-taken: renew: a second del: $(calls)"
grep -q '^logger' "$T/calls" && fail "fixed-taken: renew: logged again: $(calls)"
has eth0 192.168.0.50/24 && [ "$(route)" = 192.168.0.1 ] || fail "fixed-taken: renew: the lease or its route: $(calls)"
restart_fixed
EV=bound lease ip=192.168.0.51 mask=24 router=192.168.0.254 serverid=192.168.0.254
grep -qxF "ip addr del 192.168.0.1/24 dev eth0" "$T/calls" && fail "fixed-taken: another router: the fixed address taken off: $(calls)"
has eth0 192.168.0.1/24 && has eth0 192.168.0.51/24 || fail "fixed-taken: another router: $(cat "$T/addrs")"
grep -q '^logger' "$T/calls" && fail "fixed-taken: another router: logged: $(calls)"
# renew-secondary: the lease (a secondary beside the fixed primary) renewed from a server at
# the fixed address: the fixed address goes, the kernel takes the lease with it, the script
# puts the lease back and sets the route.
EV=renew lease ip=192.168.0.51 mask=24 router=192.168.0.254 serverid=192.168.0.1
called "ip addr del 192.168.0.1/24 dev eth0" && ! has eth0 192.168.0.1/24 || fail "renew-secondary: the fixed address: $(calls)"
has eth0 192.168.0.51/24 && [ "$(grep -c '^eth0 192.168.0.51/24$' "$T/addrs")" = 1 ] || fail "renew-secondary: the lease's address: $(cat "$T/addrs")"
[ "$(route)" = 192.168.0.254 ] || fail "renew-secondary: the default route: $(calls)"
[ "$(grep -cxF "logger -t dhcp $FT" "$T/calls")" = 1 ] || fail "renew-secondary: not logged once: $(calls)"
EV=renew lease ip=192.168.0.51 mask=24 router=192.168.0.254 serverid=192.168.0.1
grep -q '^ip addr del\|^logger' "$T/calls" && fail "renew-secondary: the next renew: $(calls)"
restart_fixed
EV=renew lease ip=192.168.0.51 mask=24 'router=192.168.0.254 192.168.0.1' serverid=192.168.0.254
called "ip addr del 192.168.0.1/24 dev eth0" && ! has eth0 192.168.0.1/24 && has eth0 192.168.0.51/24 ||
    fail "fixed-taken: the second router: $(calls) / $(cat "$T/addrs")"
[ "$(route)" = 192.168.0.254 ] || fail "fixed-taken: the second router: the route: $(calls)"
restart_fixed
EV=renew lease ip=192.168.0.51 mask=24 router=192.168.0.254 serverid=192.168.0.1x
grep -q 'logger -t dhcp eth0: a lease with a bad server id was refused' "$T/calls" && has eth0 192.168.0.1/24 ||
    fail "fixed-taken: a bad server id not refused: $(calls)"
# A lease in another subnet replaced by one whose router has the fixed address: the old one
# still goes (the kernel took only the fixed address's subnet).
restart_fixed
EV=renew lease ip=10.1.2.3 mask=24 router=10.1.2.1
EV=renew lease ip=192.168.0.52 mask=24 router=192.168.0.1
! has eth0 10.1.2.3/24 && has eth0 192.168.0.52/24 && ! has eth0 192.168.0.1/24 || fail "fixed-taken: the old lease in another subnet: $(cat "$T/addrs")"
[ "$(route)" = 192.168.0.1 ] || fail "fixed-taken: the old lease in another subnet: the route: $(calls)"
restart_fixed
# The lease of the fixed address itself, from a server at that address: as before (kept).
EV=renew lease ip=192.168.0.1 mask=24 serverid=192.168.0.1
has eth0 192.168.0.1/24 || fail "fixed-taken: a lease of the fixed address took it off: $(calls)"

# ---- reset-defaults ----
echo "t1 9999" > "$T/run/net-trial"
CON_NG_RUN=$T/run CON_NG_NET_GOOD=$T/good/network.good.json PATH="$T/bin:$PATH" CON_NG_STATE_DIR="$T/r/state" \
    CON_NG_LOGS_DIR="$T/r/logs" CON_NG_SSH_KEYDIR="$T/r/ssh" CON_NG_ROOT_HASH="$T/r/root.hash" CON_NG_S70="$T/bin/S70console" \
    CON_NG_KEYGEN=true CON_NG_REBOOT="$T/bin/reboot" $SH "$RESET" -y > /dev/null 2>&1 || fail "reset-defaults: con-reset: exit $?"
[ -e "$T/good/network.good.json" ] && fail "reset-defaults: the good settings are left"
[ -e "$T/run/net-trial" ] && fail "reset-defaults: the trial is left"
rm -f "$T/state/network.json" "$T/state/network.confirm" # con-reset empties the state (its own test)
NOW=5; cs boot
called "consoled -state $T/state network-files $T/good/network.good.json $T/run/net.new" || fail "reset-defaults: $(calls)"
has eth0 192.168.0.1/24 && has eth1 192.168.250.1/24 || fail "reset-defaults: not the defaults: $(cat "$T/addrs")"
# eth0's pair was in force already (t5): left running; eth1 (off) gets its address, no server.
[ "$(cat "$T/proc/$(cat "$T/run/udhcpc.eth0.pid" 2> /dev/null)/comm" 2> /dev/null)" = udhcpc ] || fail "reset-defaults: no DHCP client on eth0"
grep -q '^udhcpd' "$T/calls" && fail "reset-defaults: a DHCP server started: $(calls)"
[ -e "$T/run/net/udhcpd-eth1.conf" ] && fail "reset-defaults: a DHCP server's conf"
[ "$(cat "$T/run/net/hostname")" = con-ng ] || fail "reset-defaults: the host name"

# ---- accept-ra: the socket's setting decides, a DHCP server or not ----
ra() { cat "$T/v6/$1/autoconf" "$T/v6/$1/accept_ra" "$T/v6/$1/disable_ipv6" 2> /dev/null | tr '\n' ' '; }
apply_ra() { # apply_ra ETH0 ETH1: those files put in force
    rm -rf "$T/fx/ra" "$T/ra"
    fixture ra "$1" "$2"
    cp -r "$T/fx/ra" "$T/ra"
    : > "$T/calls"
    env $ENV $SH "$APPLY" "$T/ra" > "$T/ra.out" 2>&1 || fail "accept-ra: net-apply: $(cat "$T/ra.out")"
    settle
}
SRV='dhcp_from=192.168.250.100\ndhcp_to=192.168.250.199'
S6='v6=static\nv6_address=2001:db8::1/64'
E1S='mode=static\naddress=192.168.250.1/24'
apply_ra 'mode=dhcp\nv6=auto\naccept_ra=no' "$E1S\nv6=auto\naccept_ra=yes\n$SRV"
[ "$(ra eth0)" = "0 0 0 " ] || fail "accept-ra: eth0 off (link-local only): $(ra eth0)"
[ "$(ra eth1)" = "1 1 0 " ] || fail "accept-ra: eth1 on, beside its DHCP server: $(ra eth1)"
apply_ra 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1S\n$S6\naccept_ra=no"
[ "$(ra eth0)" = "1 1 0 " ] || fail "accept-ra: eth0 on again (only its setting changed): $(ra eth0)"
[ "$(ra eth1)" = "0 0 0 " ] || fail "accept-ra: a fixed IPv6 address, advertisements off, no gateway: $(ra eth1)"
apply_ra 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1S\n$S6\naccept_ra=yes"
[ "$(ra eth1)" = "0 1 0 " ] || fail "accept-ra: a fixed IPv6 address, advertisements on, no gateway: $(ra eth1)"
apply_ra 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1S\n$S6\nv6_gateway=fe80::1\naccept_ra=yes"
[ "$(ra eth1)" = "0 0 0 " ] || fail "accept-ra: a fixed IPv6 address and gateway: $(ra eth1)"
apply_ra 'mode=dhcp\nv6=off\naccept_ra=yes' "$E1S\nv6=off\naccept_ra=no"
[ "$(cat "$T/v6/eth0/disable_ipv6" "$T/v6/eth1/disable_ipv6" | tr '\n' ' ')" = "1 1 " ] || fail "accept-ra: IPv6 off"

# Advertisements turned off: what they had already given (an address, routes) is flushed once
# accept_ra is 0, so that nothing taken between the take-down and the sysctl stays.
cat > "$T/bin/ipsee" << EOF
#!/bin/sh
case "\$*" in
"-6 addr flush dev eth1 scope global") echo "at accept_ra=\$(cat "$T/v6/eth1/accept_ra"): ip \$*" >> "$T/seen" ;;
esac
exec "$T/bin/ip" "\$@"
EOF
printf '#!/bin/sh\n[ "$1" = flush-ra ] && echo "at accept_ra=$(cat "%s/v6/$2/accept_ra"): net-routes $*" >> "%s/seen"\n' "$T" "$T" > "$T/bin/nrsee"
chmod +x "$T/bin/ipsee" "$T/bin/nrsee"
apply_ra 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1S\nv6=auto\naccept_ra=yes"
: > "$T/seen"
ENV_WAS=$ENV
ENV="$ENV CON_NG_IP=$T/bin/ipsee CON_NG_NET_ROUTES=$T/bin/nrsee"
apply_ra 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1S\n$S6\naccept_ra=no"
ENV=$ENV_WAS
grep -q "route flush" "$T/seen" && fail "accept-ra: every IPv6 route of the socket flushed: $(cat "$T/seen")"
grep -qx "at accept_ra=0: net-routes flush-ra eth1" "$T/seen" ||
    fail "accept-ra: the advertisements' routes not flushed after accept_ra 0: $(cat "$T/seen")"
grep -qx "at accept_ra=0: ip -6 addr flush dev eth1 scope global" "$T/seen" ||
    fail "accept-ra: the advertisements' addresses not flushed after accept_ra 0: $(cat "$T/seen")"
grep -n . "$T/calls" | awk -F: '/ip -6 addr flush dev eth1 scope global/ { f = $1 } /ip -6 addr add 2001:db8::1\/64 dev eth1/ { a = $1 } END { exit !(a && f < a) }' ||
    fail "accept-ra: the fixed address added before the flush: $(calls)"
apply_ra 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1S\nv6=auto\naccept_ra=yes"
grep -q "flush-ra" "$T/calls" && fail "accept-ra: advertisements' routes flushed with advertisements on: $(calls)"

# ---- static routes: given to net-routes at every apply; no socket touched for them alone ----
fixture ra 'mode=dhcp\nv6=auto\naccept_ra=yes' "$E1S\nv6=auto\naccept_ra=yes"
cp -r "$T/fx/ra" "$T/ra"
echo "eth0 198.51.100.0/24 192.0.2.254" > "$T/ra/routes"
: > "$T/calls"
env $ENV $SH "$APPLY" "$T/ra" > "$T/ra.out" 2>&1; settle
called "net-routes $T/run/net/routes" || fail "routes: net-routes not run: $(calls)"
grep -q '^ip\|^udhcp' "$T/calls" && fail "routes: a socket was touched: $(calls)"
[ "$(cat "$T/run/net/routes")" = "eth0 198.51.100.0/24 192.0.2.254" ] || fail "routes: not in force"
NOW=9000; cs
called "net-routes $T/run/net/routes" || fail "routes: not looked at in a round: $(calls)"
rm "$T/run/net/routes"; NOW=9002; cs
grep -q '^net-routes' "$T/calls" && fail "routes: none, and net-routes run in a round"
echo x > "$T/run/net-routes.added"; NOW=9004; cs
called "net-routes $T/run/net/routes" || fail "routes: some to take away, and net-routes not run"
rm "$T/run/net-routes.added"

# ---- net-apply factory: the defaults, as network-files writes them ----
mkdir -p "$T/fac"
env $ENV $SH "$APPLY" factory "$T/fac" > /dev/null 2>&1 || fail "net-apply factory: exit $?"
[ "$(cat "$T/fac/eth0")" = "$(printf 'mode=both\naddress=192.168.0.1/24\nv6=auto\naccept_ra=yes')" ] || fail "net-apply factory: eth0: $(cat "$T/fac/eth0")"
[ "$(cat "$T/fac/eth1")" = "$(printf 'mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=no')" ] &&
    [ ! -e "$T/fac/udhcpd-eth1.conf" ] && ! grep -q dhcp_server "$T/fac/settings.json" && [ ! -e "$T/fac/resolv.conf" ] ||
    fail "net-apply factory: a DHCP server, or files missing: $(ls "$T/fac"); $(cat "$T/fac/eth1")"
env $ENV $SH "$APPLY" factory > /dev/null 2>&1; [ $? = 2 ] || fail "net-apply factory with no directory: not a usage error"

# ---- undo with refused good settings: the factory settings, said so; the trial ended first ----
touch "$T/fx/gbad.refuse"
printf '{\n  "rollback_minutes": 6,\n  "trial": "gbad"\n}\n' > "$T/good/network.good.json"
netjson t1
NOW=100; cs
[ "$(trial)" = "t1 460" ] || fail "undo-refused: not on trial: $(trial)"
has eth0 10.0.0.5/24 || fail "undo-refused: t1 not applied"
NOW=460; cs
[ -z "$(trial)" ] || fail "undo-refused: the trial is left: $(trial)"
grep -q '^trial-present' "$T/calls" && fail "confirm-race: the trial was still there while the good settings were made: $(calls)"
called "logger -t console -p user.warning ALERT the network change t1 was not confirmed in 6 minutes: the good settings were refused (eth0: the address \"10.0.0.300/24\" is not an address with its prefix, such as 192.0.2.10/24), the factory settings are applied" ||
    fail "undo-refused: the log: $(calls)"
grep -q 'undone' "$T/calls" && fail "undo-refused: says undone"
has eth0 192.168.0.1/24 && ! has eth0 10.0.0.5/24 && has eth1 192.168.250.1/24 || fail "undo-refused: not the factory addresses: $(cat "$T/addrs")"
cmp -s "$T/fac/settings.json" "$T/run/net/settings.json" || fail "undo-refused: the files in force are not the factory settings"
[ ! -e "$T/run/udhcpd-eth1.pid" ] && [ ! -e "$T/run/net/udhcpd-eth1.conf" ] && ! grep -q '^udhcpd' "$T/calls" ||
    fail "undo-refused: a DHCP server on eth1 in the factory settings: $(calls)"
# boot with refused good settings: the factory settings.
netjson t3
NOW=470; cs
grep -qx 'mode=dhcp' "$T/run/net/eth0" && ! has eth0 192.168.0.1/24 || fail "t3: not applied"
NOW=8; cs boot
grep -qx 'mode=both' "$T/run/net/eth0" && has eth0 192.168.0.1/24 || fail "boot-refused: not the factory settings: $(cat "$T/run/net/eth0")"
called "logger -t console -p user.warning ALERT at start: the good settings were refused (eth0: the address \"10.0.0.300/24\" is not an address with its prefix, such as 192.0.2.10/24), the factory settings are applied" ||
    fail "boot-refused: the log: $(calls)"

# ---- a confirmation of a change that is not the one in force: logged and undone ----
rm -f "$T/good/network.good.json"
netjson t2
NOW=500; cs
[ "$(trial)" = "t2 620" ] || fail "mismatch: not on trial: $(trial)"
sed 's/"trial": "t2"/"trial": "t9"/' "$T/run/net/settings.json" > "$T/x" && cat "$T/x" > "$T/run/net/settings.json"
echo t2 > "$T/state/network.confirm"
NOW=510; cs
[ -z "$(trial)" ] || fail "mismatch: the trial is left: $(trial)"
grep -q '^trial-present' "$T/calls" && fail "mismatch: the trial was still there while the good settings were made"
[ -e "$T/good/network.good.json" ] && fail "mismatch: kept as the good settings"
called "logger -t console -p user.warning ALERT the network change t2 was confirmed, but the settings in force are not that change's: undone" ||
    fail "mismatch: the log: $(calls)"
called "consoled -state $T/state network-files $T/good/network.good.json $T/run/net.new" && grep -qx "address=192.168.250.1/24" "$T/run/net/eth1" && ! grep -q "^dhcp_" "$T/run/net/eth1" ||
    fail "mismatch: not undone to the good settings (the defaults): $(calls)"

# ---- the crypto settings: the SSH servers' lines (ssh-crypto-refused-kept) ----
echo 4242 > "$T/sshd.pid"; mkdir -p "$T/proc/4242"; echo sshd > "$T/proc/4242/comm"
crypto() { printf '{"tls_groups":["%s"]}\n' "$1" > "$T/state/crypto.json.tmp"; mv "$T/state/crypto.json.tmp" "$T/state/crypto.json"; }
printf 'KexAlgorithms curve25519-sha256\nCiphers aes256-ctr\nMACs hmac-sha2-256-etm@openssh.com\n' > "$T/fx/sshd-lines"
crypto P-384
cs
called "consoled -state $T/state crypto-sshd $T/run/sshd-crypto.conf" || fail "ssh-crypto: crypto-sshd not run: $(calls)"
cmp -s "$T/fx/sshd-lines" "$T/run/sshd-crypto.conf" || fail "ssh-crypto: the lines are not crypto-sshd's"
called "sshd -t -f /etc/ssh/sshd_config" && called "sshd -t -f /etc/ssh/sshd_config_ports" || fail "ssh-crypto: both configurations not checked: $(calls)"
called "kill -HUP 4242" || fail "ssh-crypto: port 22's sshd not told: $(calls)"
cs
grep -q '^consoled .*crypto-sshd\|^sshd\|^kill' "$T/calls" && fail "ssh-crypto: unchanged settings done again: $(calls)"
# the same lines from changed settings: no check, no HUP
crypto P-256
cs
called "consoled -state $T/state crypto-sshd $T/run/sshd-crypto.conf" || fail "ssh-crypto: a change not looked at: $(calls)"
grep -q '^sshd\|^kill' "$T/calls" && fail "ssh-crypto: the same lines checked and HUPped: $(calls)"
# lines sshd refuses: the ones before kept, logged, no HUP, not tried again every round
good_lines=$(cat "$T/run/sshd-crypto.conf")
printf 'KexAlgorithms curve25519-sha256\nCiphers bad\nMACs hmac-sha2-256-etm@openssh.com\n' > "$T/fx/sshd-lines"
crypto P-521
cs
[ "$(cat "$T/run/sshd-crypto.conf")" = "$good_lines" ] || fail "ssh-crypto-refused-kept: the lines are not the ones before: $(cat "$T/run/sshd-crypto.conf")"
logged "-t console sshd refused the crypto settings' SSH lines: the ones before are kept" || fail "ssh-crypto-refused-kept: not logged: $(calls)"
called "kill -HUP 4242" && fail "ssh-crypto-refused-kept: sshd HUPped"
cs
grep -q '^consoled .*crypto-sshd' "$T/calls" && fail "ssh-crypto-refused-kept: tried again with nothing changed"
# damaged settings: con-consoled's words logged, its defaults taken
printf 'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-ctr\nMACs hmac-sha2-256-etm@openssh.com\n' > "$T/fx/sshd-lines"
touch "$T/fx/crypto.damaged"
crypto x
cs
logged "-t console the crypto settings are damaged (x): they get the defaults" || fail "ssh-crypto: damaged settings not logged: $(calls)"
cmp -s "$T/fx/sshd-lines" "$T/run/sshd-crypto.conf" || fail "ssh-crypto: the defaults not taken"
rm -f "$T/fx/crypto.damaged"
# crypto.json a link or with two names: not read, said once
echo '{}' > "$T/elsewhere.json"
rm "$T/state/crypto.json"; ln -s "$T/elsewhere.json" "$T/state/crypto.json"
cs
grep -q '^consoled .*crypto-' "$T/calls" && fail "crypto: a link read: $(calls)"
[ "$(grep -c 'not a plain file with one name' "$T/calls")" = 1 ] || fail "crypto: a link not said once: $(calls)"
cs
grep -q 'not a plain file with one name' "$T/calls" && fail "crypto: a link said again"
rm "$T/state/crypto.json"; ln "$T/elsewhere.json" "$T/state/crypto.json"
cs
grep -q '^consoled .*crypto-' "$T/calls" && fail "crypto: a file with two names read: $(calls)"
rm "$T/state/crypto.json" "$T/elsewhere.json"

# ---- lighttpd's TLS (tls-crypto-restarts-lighttpd, tls-crypto-refused-kept) ----
frag() { printf 'ssl.openssl.ssl-conf-cmd := (\n    "MinProtocol" => "TLSv1.3",\n    "Groups" => "%s",\n)\n' "$1" > "$T/fx/tls-frag"; }
frag secp384r1
crypto P-384
cs
called "consoled -state $T/state crypto-lighttpd $T/run/tls/crypto.conf.new" || fail "tls-crypto: crypto-lighttpd not run: $(calls)"
cmp -s "$T/fx/tls-frag" "$T/run/tls/crypto.conf" || fail "tls-crypto: the fragment is not crypto-lighttpd's"
[ "$(stat -c %a "$T/run/tls")" = 700 ] || fail "tls-crypto: RUN/tls is not 0700"
called "lighttpd -tt -f /etc/lighttpd/lighttpd.conf" || fail "tls-crypto: lighttpd -tt not run: $(calls)"
called "S60lighttpd restart" || fail "tls-crypto-restarts-lighttpd: lighttpd not started again: $(calls)"
[ -e "$T/run/tls/crypto.conf.new" ] || [ -e "$T/run/tls/crypto.conf.old" ] && fail "tls-crypto: files left: $(ls "$T/run/tls")"
grep 'lighttpd -tt\|S60lighttpd' "$T/calls" | head -n 1 | grep -q 'lighttpd -tt' || fail "tls-crypto: started again before the check: $(calls)"
cs
grep -q '^consoled .*crypto-lighttpd\|^lighttpd\|^S60lighttpd' "$T/calls" && fail "tls-crypto: unchanged settings done again: $(calls)"
# the same fragment from changed settings: not checked, lighttpd left alone
crypto P-256
cs
called "consoled -state $T/state crypto-lighttpd $T/run/tls/crypto.conf.new" || fail "tls-crypto: a change not looked at"
grep -q '^lighttpd\|^S60lighttpd' "$T/calls" && fail "tls-crypto: the same fragment restarted lighttpd: $(calls)"
# refused by lighttpd: the one before kept, logged, lighttpd left alone
cp "$T/run/tls/crypto.conf" "$T/frag.before"
frag nosuchgroup
crypto P-521
cs
cmp -s "$T/run/tls/crypto.conf" "$T/frag.before" || fail "tls-crypto-refused-kept: the fragment is not the one before: $(cat "$T/run/tls/crypto.conf")"
logged "-t web lighttpd refused the crypto settings: the ones before are kept" || fail "tls-crypto-refused-kept: not logged: $(calls)"
called "S60lighttpd restart" && fail "tls-crypto-refused-kept: lighttpd started again"
[ -e "$T/run/tls/crypto.conf.old" ] && fail "tls-crypto-refused-kept: the old one left beside"
# the first one refused: none left (lighttpd.conf's own settings)
rm "$T/run/tls/crypto.conf"
crypto X25519MLKEM768
cs
[ -e "$T/run/tls/crypto.conf" ] && fail "tls-crypto-refused-kept: a refused first fragment left in place"
# not made: logged, nothing changed
touch "$T/fx/crypto.fail"
frag secp521r1
crypto P-384
cs
logged "-t web lighttpd's crypto settings were not made: open $T/run/tls/crypto.conf.new: permission denied" || fail "tls-crypto: a failure to make it not logged: $(calls)"
grep -q '^lighttpd\|^S60lighttpd' "$T/calls" && fail "tls-crypto: lighttpd touched though nothing was made"
[ -s "$T/run/tls-crypto.failed" ] || fail "tls-crypto: nothing says that the choice is not in force"
# tried again after a pause, not in the rounds before; said once; done, all is taken back
cs; NOW=$((NOW + 5)); cs
grep -q '^consoled .*crypto-lighttpd' "$T/calls" && fail "tls-crypto-again: tried again at once: $(calls)"
NOW=$((NOW + 6)); cs
called "consoled -state $T/state crypto-lighttpd $T/run/tls/crypto.conf.new" || fail "tls-crypto-again: a failed step not tried again: $(calls)"
logged "-t web lighttpd's crypto settings were not made" && fail "tls-crypto-again: the same failure said again"
NOW=$((NOW + 11)); cs
grep -q '^consoled .*crypto-lighttpd' "$T/calls" && fail "tls-crypto-again: the pause does not grow: $(calls)"
rm "$T/fx/crypto.fail"
NOW=$((NOW + 10)); cs
cmp -s "$T/fx/tls-frag" "$T/run/tls/crypto.conf" && called "S60lighttpd restart" || fail "tls-crypto-again: not made once it works: $(calls)"
logged "-t web lighttpd's crypto settings are in force now" || fail "tls-crypto-again: the end of the failure not logged: $(calls)"
[ -e "$T/run/tls-crypto.failed" ] && fail "tls-crypto-again: still said not to be in force"
cs
grep -q '^consoled .*crypto-lighttpd' "$T/calls" && fail "tls-crypto-again: done again: $(calls)"
# lighttpd -tt fails once, for a passing reason: likewise
frag secp256r1; crypto P-256
touch "$T/fx/tt.fail"; cs
logged "-t web lighttpd refused the crypto settings: the ones before are kept" || fail "tls-crypto-again: a failed check not logged: $(calls)"
rm "$T/fx/tt.fail"; NOW=$((NOW + 10)); cs
cmp -s "$T/fx/tls-frag" "$T/run/tls/crypto.conf" && called "S60lighttpd restart" || fail "tls-crypto-again: a check that failed once not tried again: $(calls)"
# a failure, then another choice: that one at once; and the file gone (the defaults): at once
touch "$T/fx/crypto.fail"; crypto P-384; cs; rm "$T/fx/crypto.fail"
frag secp384r1; crypto P-521; cs
cmp -s "$T/fx/tls-frag" "$T/run/tls/crypto.conf" || fail "tls-crypto-again: a new choice waits for the pause of the one before"
rm "$T/state/crypto.json"; frag DEFAULTS; cs
cmp -s "$T/fx/tls-frag" "$T/run/tls/crypto.conf" || fail "tls-crypto: no file any more: the defaults not taken"
# the SSH servers' lines likewise
printf 'Ciphers aes256-ctr\n' > "$T/fx/sshd-lines"
touch "$T/fx/crypto.fail"; crypto P-384; cs; rm "$T/fx/crypto.fail"
cmp -s "$T/fx/sshd-lines" "$T/run/sshd-crypto.conf" && fail "ssh-crypto-again: the stand-in made the lines"
NOW=$((NOW + 10)); cs
cmp -s "$T/fx/sshd-lines" "$T/run/sshd-crypto.conf" || fail "ssh-crypto-again: a failed step not tried again: $(calls)"
rm "$T/fx/sshd-lines"
# console-sync killed after the lines were placed, before lighttpd was told: told by the next
frag secp521r1; crypto P-521; cp "$T/fx/tls-frag" "$T/run/tls/crypto.conf"; : > "$T/run/tls-crypto.owed"
cs
called "S60lighttpd restart" || fail "tls-crypto: lighttpd not told of lines placed before an end of console-sync"
# damaged settings: the defaults in force, and that is said (the page shows the choice before)
touch "$T/fx/crypto.damaged"; crypto x; cs
grep -q 'damaged.*save the choice again' "$T/run/tls-crypto.failed" || fail "tls-crypto: damaged settings not said for the page"
rm "$T/fx/crypto.damaged"; crypto P-384; cs
[ -e "$T/run/tls-crypto.failed" ] && fail "tls-crypto: mended settings still said to be damaged"
# boot: made and checked, lighttpd not started again (S70console does it)
crypto SecP384r1MLKEM1024
frag SecP384r1MLKEM1024
cs boot
cmp -s "$T/fx/tls-frag" "$T/run/tls/crypto.conf" || fail "tls-crypto boot: not made"
called "lighttpd -tt -f /etc/lighttpd/lighttpd.conf" || fail "tls-crypto boot: not checked"
called "S60lighttpd restart" && fail "tls-crypto boot: lighttpd started again by console-sync"
cs
grep -q '^consoled .*crypto-lighttpd' "$T/calls" && fail "tls-crypto: done again after boot"
# con-crypto default ("crypto"): left to the console-sync that runs, and waited for; done here
# when none does
crypto P-521
frag secp521r1
printf 'KexAlgorithms curve25519-sha256\n' > "$T/fx/sshd-lines"
mkdir -p "$T/proc/777"; echo console-sync > "$T/proc/777/comm"; echo 777 > "$T/run/console-sync.pid"
WAIT=1
cs_rc() { : > "$T/calls"; rc=0; env $ENV CON_NG_CRYPTO_WAIT=$WAIT CON_NG_NOW=$NOW CON_NG_SYNC_ONCE=1 $SH "$SYNC" "$@" > "$T/sync.out" 2>&1 || rc=$?; }
cs_rc crypto
grep -q '^consoled\|^S60lighttpd' "$T/calls" && fail "crypto: done beside a running console-sync: $(calls)"
[ $rc != 0 ] && grep -q 'not taken' "$T/sync.out" || fail "crypto: a change nobody took is not said ($rc): $(cat "$T/sync.out")"
# the running one ends (S70console stop) without having taken it: done here
(sleep 1; echo gone > "$T/proc/777/comm") &
WAIT=20; cs_rc crypto; wait $!
[ $rc = 0 ] && called "S60lighttpd restart" || fail "crypto: left undone by a console-sync that ended ($rc): $(calls)"
# taken by the running one: well; failed there: said
echo console-sync > "$T/proc/777/comm"
cs_rc crypto; [ $rc = 0 ] && [ ! -s "$T/sync.out" ] || fail "crypto: taken, but ($rc): $(cat "$T/sync.out")"
touch "$T/fx/crypto.fail"; crypto P-384; cs; rm "$T/fx/crypto.fail"
cs_rc crypto; [ $rc != 0 ] && grep -q 'permission denied' "$T/sync.out" || fail "crypto: a failure not said ($rc): $(cat "$T/sync.out")"
crypto P-521
frag secp384r1:secp521r1
printf 'KexAlgorithms sntrup761x25519-sha512@openssh.com\n' > "$T/fx/sshd-lines"
for left in "a pid of something else" "no pid file"; do
    echo other > "$T/proc/777/comm"
    cs crypto
    cmp -s "$T/fx/tls-frag" "$T/run/tls/crypto.conf" || fail "crypto, $left: lighttpd's lines not made"
    cmp -s "$T/fx/sshd-lines" "$T/run/sshd-crypto.conf" || fail "crypto, $left: the SSH servers' lines not made"
    called "S60lighttpd restart" && called "kill -HUP 4242" || fail "crypto, $left: lighttpd or sshd not told: $(calls)"
    grep -q "^consoled .*accounts\|^consoled .*network-files\|^ip " "$T/calls" && fail "crypto, $left: more than the crypto settings done: $(calls)"
    rm -f "$T/run/console-sync.pid"
    crypto P-256
    frag prime256v1
    printf 'KexAlgorithms mlkem768x25519-sha256\n' > "$T/fx/sshd-lines"
done
rm -r "$T/proc/777"
rm -f "$T/fx/sshd-lines" "$T/fx/tls-frag" "$T/state/crypto.json" "$T/sshd.pid" "$T/frag.before"

# ---- a restored TLS pair (Task 5, ruling R5: restore-tls-given-to-lighttpd) ----
# A pair changed in the state (a restore moves them in, the key first): once it has stood
# still for a round, lighttpd is given it (S60lighttpd reload copies it, plain files with one
# name only); a pair that is a link or has two names is not taken, and lighttpd is
# left alone. The pair as it is at boot is not news.
pair() { printf 'K%s\n' "$1" > "$T/state/tls-key.pem.tmp"; mv "$T/state/tls-key.pem.tmp" "$T/state/tls-key.pem"
         printf 'C%s\n' "$1" > "$T/state/tls-cert.pem.tmp"; mv "$T/state/tls-cert.pem.tmp" "$T/state/tls-cert.pem"; }
pair 1
cs boot
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: boot restarted lighttpd"
cs
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: the pair at boot taken as news: $(calls)"
pair 2
cs
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: given before the pair stood still for a round"
cs
called "S60lighttpd reload" || fail "restore-tls-given-to-lighttpd: lighttpd not given it: $(calls)"
cs
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: given again with nothing changed"
# the key alone changed (a restore caught between its two moves), then the certificate
printf 'K3\n' > "$T/state/tls-key.pem.tmp"; mv "$T/state/tls-key.pem.tmp" "$T/state/tls-key.pem"
cs
printf 'C3\n' > "$T/state/tls-cert.pem.tmp"; mv "$T/state/tls-cert.pem.tmp" "$T/state/tls-cert.pem"
cs
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: given a pair still changing"
cs
called "S60lighttpd reload" || fail "tls-pair: the pair once still not taken: $(calls)"
# a link: not taken, said once, lighttpd left alone
echo K4 > "$T/elsewhere.pem"
rm "$T/state/tls-key.pem"; ln -s "$T/elsewhere.pem" "$T/state/tls-key.pem"
cs
cs
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: a link taken"
logged "-t web the TLS pair is not plain files with one name each: lighttpd keeps the pair it has" || fail "tls-pair: a link not logged: $(calls)"
cs
grep -q 'not plain files with one name' "$T/calls" && fail "tls-pair: a link said again"
rm "$T/state/tls-key.pem"; ln "$T/elsewhere.pem" "$T/state/tls-key.pem"
cs
cs
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: a key with two names taken"
rm -f "$T/state/tls-key.pem" "$T/state/tls-cert.pem" "$T/elsewhere.pem"
cs
cs
grep -q "^S60lighttpd" "$T/calls" && fail "tls-pair: a pair removed taken (S60lighttpd would make a new one only at start)"
# a restore of both the pair and the crypto settings in one round: one restart
pair 5
cs
frag secp384r1
crypto P-384
cs
[ "$(grep -c '^S60lighttpd restart' "$T/calls")" = 1 ] || fail "tls-pair and crypto together: not one restart: $(calls)"
called "S60lighttpd reload" && fail "tls-pair and crypto together: given the pair as well"
rm -f "$T/fx/tls-frag" "$T/state/crypto.json" "$T/state/tls-key.pem" "$T/state/tls-cert.pem"
cs

# ---- net-apply stop ----
: > "$T/calls"
env $ENV $SH "$APPLY" stop > /dev/null 2>&1
[ -z "$(grep '^eth' "$T/addrs")" ] || fail "net-apply stop: addresses left: $(cat "$T/addrs")"
[ "$(cat "$T/link.eth0" "$T/link.eth1" | tr '\n' ' ')" = "down down " ] || fail "net-apply stop: links not down"
[ -e "$T/run/net" ] || [ -e "$T/run/udhcpc.eth0.pid" ] || [ -e "$T/run/udhcpd-eth1.pid" ] && fail "net-apply stop: files left: $(ls "$T/run")"
env $ENV $SH "$APPLY" > /dev/null 2>&1; [ $? = 2 ] || fail "net-apply with no argument: not a usage error"
env $ENV $SH "$APPLY" relative/dir > /dev/null 2>&1; [ $? = 2 ] || fail "net-apply with a relative directory: not a usage error"

# ---- ntpd's events: the RTC set from the clock once ntpd has synchronised ----
# ntpd -S runs net-apply with the event (step, stratum, periodic, unsync) and stratum in its
# environment. The RTC is written (hwclock -w -u) on step, stratum and periodic, only at a
# stratum below 16 and only when there is an RTC; a failure is logged once until it works.
rec hwclock
touch "$T/rtc0"
ev() { : > "$T/calls"; env $ENV CON_NG_RTC="$T/rtc0" CON_NG_HWCLOCK="$T/bin/hwclock" "$@" > /dev/null 2>&1; }
ev stratum=2 $SH "$APPLY" step
called "hwclock -w -u -f $T/rtc0" || fail "ntp-event step: the RTC not set: $(calls)"
ev stratum=3 $SH "$APPLY" periodic
called "hwclock -w -u -f $T/rtc0" || fail "ntp-event periodic: the RTC not set: $(calls)"
ev stratum=2 $SH "$APPLY" stratum
called "hwclock -w -u -f $T/rtc0" || fail "ntp-event stratum: the RTC not set: $(calls)"
ev stratum=16 $SH "$APPLY" periodic
grep -q '^hwclock' "$T/calls" && fail "ntp-event: the RTC set at stratum 16 (not synchronised): $(calls)"
ev $SH "$APPLY" periodic
grep -q '^hwclock' "$T/calls" && fail "ntp-event: the RTC set with no stratum: $(calls)"
ev stratum=2 $SH "$APPLY" unsync
grep -q '^hwclock' "$T/calls" && fail "ntp-event unsync: the RTC set: $(calls)"
rm "$T/rtc0"
ev stratum=2 $SH "$APPLY" step
[ -s "$T/calls" ] && fail "ntp-event with no RTC: did something: $(calls)"
touch "$T/rtc0"
printf '#!/bin/sh\necho "hwclock $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/hwclock"
ev stratum=2 $SH "$APPLY" periodic
called "logger -t ntp the RTC could not be set from the clock (hwclock -w failed)" || fail "ntp-event: a failed write not logged: $(calls)"
ev stratum=2 $SH "$APPLY" periodic
grep -q '^logger' "$T/calls" && fail "ntp-event: a failed write logged again: $(calls)"
rec hwclock
ev stratum=2 $SH "$APPLY" periodic
printf '#!/bin/sh\necho "hwclock $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/hwclock"
ev stratum=2 $SH "$APPLY" periodic
called "logger -t ntp the RTC could not be set from the clock (hwclock -w failed)" || fail "ntp-event: a failure after a success not logged: $(calls)"
rec hwclock
ev stratum=2 $SH "$APPLY" nonsense
grep -q '^hwclock\|^logger' "$T/calls" && fail "ntp-event: an unknown event did something: $(calls)"

# ---- the link to mothership ----
# S70console uplink when the enrolment comes or goes, once each.
mkdir -p "$T/uplink"; rm -f "$T/state/mothership-joined" "$T/run/console-sync.uplink"
cs; called "S70console uplink" || fail "uplink: the first round did not ask S70console: $(calls)"
[ "$(cat "$T/run/console-sync.uplink")" = not ] || fail "uplink: not enrolled, not noted"
cs; called "S70console uplink" && fail "uplink: asked again though nothing changed: $(calls)"
echo joined > "$T/state/mothership-joined"
cs; called "S70console uplink" || fail "uplink: enrolled, S70console not asked: $(calls)"
[ "$(cat "$T/run/console-sync.uplink")" = enrolled ] || fail "uplink: enrolled, not noted"
rm -f "$T/state/mothership-joined"
cs; called "S70console uplink" || fail "uplink: left, S70console not asked: $(calls)"
# An administrator has the unit leave (the mark): asked every round until it is gone.
mkdir -p "$T/run/mothership"; touch "$T/run/mothership/leaving"
cs; called "S70console uplink" || fail "uplink: leaving, S70console not asked: $(calls)"
cs; called "S70console uplink" || fail "uplink: leaving, S70console not asked again: $(calls)"
rm "$T/run/mothership/leaving"
cs
CALLS="$T/calls"; export CALLS
cat > "$T/bin/uplink-files" << 'EOF'
#!/bin/sh
# the stand-in: does what is asked the simple way ("end" needs root: test_uplink_account.sh)
echo "files $*" >> "$CALLS"
while [ "${1#-}" != "$1" ]; do shift 2; done
case "$1" in
look) [ -z "${LOOK_FAILS:-}" ] || exit "$LOOK_FAILS"; echo "$(du -sk --apparent-size "$2" | cut -f1) $(($(find "$2" | wc -l) - 1))" ;;
tidy) find "$2" -mindepth 1 -maxdepth 1 ! -name mothership.json ! -name 'mothership-*' -exec rm -rf {} + ;;
empty) [ -z "${EMPTY_FAILS:-}" ] || { echo "uplink-files: $2: x stays" >&2; exit 1; }; [ ! -d "$2" ] || find "$2" -mindepth 1 -delete ;;
put) cat > "$2/$3" ;;
esac
EOF
chmod +x "$T/bin/uplink-files"
# con-uplink's directory: what con-uplink itself keeps there is left alone; more is not.
rm -rf "$T/uplink"; mkdir -p "$T/uplink"
for f in mothership-key.pem mothership-cert.pem mothership-ca.pem mothership-db.json .mothership-db.json-Ab12Cd; do head -c 66000 /dev/urandom > "$T/uplink/$f"; done
cs; called "S70console uplink-clean" && fail "uplink room: con-uplink's own files are too many: $(calls)"
for i in 1 2 3; do head -c 100000 /dev/urandom > "$T/uplink/x$i"; done
cs; grep -q "^S70console uplink-clean [0-9]* KiB in it$" "$T/calls" || fail "uplink room: 600 KiB: $(calls)"
rm "$T/uplink"/*; i=0; while [ $i -lt 45 ]; do : > "$T/uplink/e$i"; i=$((i + 1)); done
cs; called "S70console uplink-clean more than 40 files in it" || fail "uplink room: many empty files: $(calls)"
rm "$T/uplink"/e*; d=$T/uplink; i=0; while [ $i -lt 45 ]; do d=$d/d; i=$((i + 1)); done; mkdir -p "$d"
cs; called "S70console uplink-clean more than 40 files in it" || fail "uplink room: directories in directories: $(calls)"
rm -rf "$T/uplink/d"
# The flash nearly full, and nothing seen in the directory: S70console looks for deleted files.
printf '#!/bin/sh\nprintf "Filesystem 1K-blocks Used Available Use%%%% Mounted on\\nmtd:con-ng-settings\\n  2048 1900 %%s 93%%%% /x\\n" "$(cat "%s/free")"\n' "$T" > "$T/bin/df"; chmod +x "$T/bin/df"
echo 148 > "$T/free"
cs; called "S70console uplink-clean" || fail "uplink room: the flash is nearly full: $(calls)"
echo 900 > "$T/free"
cs; called "S70console uplink-clean" && fail "uplink room: enough room, yet: $(calls)"
rm "$T/bin/df"
grep -qx "files -limit 3 look $T/uplink" "$T/calls" || fail "uplink room: root looks itself: $(calls)"
# A look that fails says nothing about what is in there: a busy flash, no memory. Three in a row
# are no accident; one that could not even be begun is not the account's doing and never counts.
look() { export LOOK_FAILS="$1"; cs; unset LOOK_FAILS; }
for n in 1 2; do look 3; grep -q "uplink-clean" "$T/calls" && fail "uplink room: the link held after $n failed looks: $(calls)"; done
cs; for n in 1 2; do look 3; grep -q "uplink-clean" "$T/calls" && fail "uplink room: failed looks counted that are not in a row: $(calls)"; done
look 4; look 4; grep -q "uplink-clean" "$T/calls" && fail "uplink room: the link held for want of memory: $(calls)"
look 3; called "S70console uplink-clean it could not be looked at, 3 times in a row" || fail "uplink room: whoever ends the look is not found out: $(calls)"
[ ! -e "$T/run/uplink.looks" ] || fail "uplink room: the count goes on"
# A count that is no number (a full /run leaves an empty file) does not end the script.
for bad in "" "1 2" 08 "1+("; do
    printf '%s\n' "$bad" > "$T/run/uplink.looks"; look 3
    [ "$(cat "$T/run/uplink.looks")" = 1 ] || fail "uplink.looks was '$bad' and is '$(cat "$T/run/uplink.looks")'"
done
rm -f "$T/run/uplink.looks"
# What was free when the full flash was found not to be con-uplink's doing is forgotten only well
# above the limit: near it the link would be stopped again and again.
printf '#!/bin/sh\necho "Filesystem 1K-blocks Used Available Use%%%% Mounted on"; echo "x 2048 1 $FREE 9%%%% /x"\n' > "$T/bin/df"; chmod +x "$T/bin/df"
echo 250 > "$T/run/uplink.room"
FREE=300; export FREE; cs; [ -e "$T/run/uplink.room" ] || fail "uplink room: forgotten just above the limit"
FREE=320; cs; [ ! -e "$T/run/uplink.room" ] || fail "uplink room: not forgotten"
unset FREE; rm "$T/bin/df"
# The link is held down for it already: not again.
touch "$T/run/uplink.held"; i=0; while [ $i -lt 45 ]; do : > "$T/uplink/e$i"; i=$((i + 1)); done
cs; grep -q "uplink-clean\|^files" "$T/calls" && fail "uplink room: again while the link is held: $(calls)"
rm "$T/run/uplink.held" "$T/uplink"/e*

# ---- the image's settings ----
grep -qx "net.ipv4.ip_forward = 0" "$O/etc/sysctl.d/10-con-ng.conf" || fail "sysctl.d: forwarding not pinned off"
grep -qx "net.ipv6.conf.all.forwarding = 0" "$O/etc/sysctl.d/10-con-ng.conf" || fail "sysctl.d: IPv6 forwarding not pinned off"
grep -qx "net.ipv4.tcp_syncookies = 1" "$O/etc/sysctl.d/10-con-ng.conf" || fail "sysctl.d: SYN cookies not on"
bf=$PWD/br-external/board/opengear-im42xx/busybox.fragment
for l in CONFIG_SETUIDGID=y CONFIG_UDHCPD=y CONFIG_NTPD=y "# CONFIG_FEATURE_NTPD_SERVER is not set" "# CONFIG_FEATURE_NTPD_CONF is not set"; do
    grep -qxF "$l" "$bf" || fail "busybox.fragment lacks '$l'"
done

# ---- the list of logins refused for now (con-usb): the accounts are written out again when it
# comes, changes or goes ----
accounts="consoled -state $T/state -accounts-out $T/run/accounts accounts"
echo '{"users": []}' > "$T/state/users.json"
cs; cs
called "$accounts" && fail "refused logins: the accounts written with nothing changed"
echo amy > "$T/run/logins-refused"; cs
called "$accounts" || fail "refused logins: the accounts not written when the list came: $(calls)"
cs; called "$accounts" && fail "refused logins: the accounts written every round"
rm -f "$T/run/logins-refused"; cs
called "$accounts" || fail "refused logins: the accounts not written when the list went"

# ---- the SSH keys from an LDAP directory (ldap-keys.json, left in memory by the service): each new
# file, and a changed setting (aaa.json), writes the accounts again; keys that could not be read are
# tried three rounds more, then every 5 minutes, and said once.
newkeys() { mkdir -p "$T/run/console"; echo '{"people":[]}' > "$T/run/console/new"; mv "$T/run/console/new" "$T/run/console/ldap-keys.json"; }
newkeys; cs; called "$accounts" || fail "LDAP keys: accounts not written: $(calls)"
cs; called "$accounts" && fail "LDAP keys: written every round"
echo '{"mode":"off"}' > "$T/state/aaa.json"; cs; called "$accounts" || fail "aaa.json changed: accounts not written"
rm "$T/state/aaa.json"; cs; called "$accounts" || fail "aaa.json gone: accounts not written"
: > "$T/fx/ldap.unread"; newkeys
said=0
for n in 1 2 3 4; do
    cs; called "$accounts" || fail "LDAP keys that cannot be read: not tried ($n)"
    grep -q 'SSH keys from LDAP: none could be read' "$T/calls" && said=$((said + 1))
done
[ $said = 1 ] || fail "LDAP keys that cannot be read: said $said times"
cs; called "$accounts" && fail "LDAP keys that cannot be read: tried for ever"
NOW=$((NOW + 299)); cs; called "$accounts" && fail "LDAP keys that cannot be read: tried before 5 minutes"
NOW=$((NOW + 1)); rm "$T/fx/ldap.unread"; cs; called "$accounts" || fail "LDAP keys that cannot be read: not tried after 5 minutes"
NOW=$((NOW + 600)); cs; called "$accounts" && fail "LDAP keys read again: tried once more"
rm "$T/run/console/ldap-keys.json"; cs; called "$accounts" || fail "LDAP keys gone: accounts not written"

# ---- the login notice: root's copy, and getty's ----
# The console port's getty shows the notice before its login prompt (-f RUN/issue), and
# BusyBox getty reads "\" and "%" in that file as its own codes (libbb/login.c,
# print_login_issue: either takes the next character, which some letters replace and any
# other stands for itself). getty_shows FILE: what getty makes of FILE, after that code.
getty_shows() {
    awk '{ out = ""; n = length($0)
        for (i = 1; i <= n; i++) {
            c = substr($0, i, 1)
            if (c == "\\" || c == "%") {
                if (++i > n) c = "<line end eaten>"
                else { c = substr($0, i, 1); if (index("SsnhrvmDoOdtl", c)) c = "<replaced>" }
            }
            out = out c
        }
        print out }' "$1"
}
cat > "$T/odd" << 'EOF'
100% sure: \n \l %h %% \\ %
+--------------------+
|  C:\site\t  50%d   |\
+--------------------+	tab, and one at the end \
EOF
cp "$T/odd" "$T/state/notice.txt"; cs
cmp -s "$T/odd" "$T/run/notice" || fail "issue: the copy SSH sends was changed: '$(cat "$T/run/notice")'"
[ "$(getty_shows "$T/run/issue")" = "$(cat "$T/odd")" ] || fail "issue: getty would not show the notice as written: '$(getty_shows "$T/run/issue" 2> /dev/null)'"
[ -e "$T/run/issue.new" ] && fail "issue: the new file is left behind"
ino=$(ls -i "$T/run/issue"); cs
[ "$(ls -i "$T/run/issue")" = "$ino" ] || fail "issue: made again with nothing changed"
rm -f "$T/run/issue"; cs
[ -s "$T/run/issue" ] || fail "issue: missing, not made again"
printf 'Changed 1%%.\n' > "$T/state/notice.txt"; cs
[ "$(getty_shows "$T/run/issue")" = 'Changed 1%.' ] || fail "issue: a changed notice: '$(cat "$T/run/issue")'"
: > "$T/state/notice.txt"; cs
[ -f "$T/run/issue" ] && [ ! -s "$T/run/issue" ] || fail "issue: an empty notice: '$(cat "$T/run/issue" 2> /dev/null)'"
rm -f "$T/state/notice.txt"

# ---- the web page's firmware update: one helper for each request, the request taken ----
cs; called "consoled update-helper" && fail "update: a helper nobody asked for: $(calls)"
mkdir -p "$T/run/console"
: > "$T/run/console/update.request"
cs
i=0
while ! called "consoled update-helper" && [ $i -lt 40 ]; do sleep 0.05; i=$((i + 1)); done
called "consoled update-helper" || fail "update: no helper for the request: $(calls)"
[ -e "$T/run/console/update.request" ] && fail "update: the request is still there"
cs; called "consoled update-helper" && fail "update: a second helper for one request: $(calls)"

# power: the web page's restart or shutdown: con-power looks at it, once, out of the service's folder.
printf '#!/bin/sh\necho "power $* $(cat "%s/run/power.asked")" >> "%s/calls"\n' "$T" "$T" > "$T/bin/power"; chmod +x "$T/bin/power"
export CON_NG_POWER="$T/bin/power"
echo "ID restart" > "$T/run/console/power.request"; cs; sleep 0.3
[ "$(grep '^power' "$T/calls")" = "power asked ID restart" ] || fail "power: con-power not started once: $(grep power "$T/calls")"
[ -e "$T/run/console/power.request" ] && fail "power: the request is still there"
ln -s /etc/passwd "$T/run/console/power.request"; cs; sleep 0.3
grep -q '^power' "$T/calls" && fail "power: a link taken for a request"
rm -f "$T/run/console/power.request"

# An S50sshd that starts none: tried again after 30 s, and not said to have been started.
printf '#!/bin/sh\necho "S50sshd $*" >> "%s/calls"\n[ ! -e "%s/s50-fails" ]\n' "$T" "$T" > "$T/bin/S50sshd"
: > "$T/s50-fails"
rm -f "$T/run/sshd.again"; echo 7771 > "$T/sshd.pid"; NOW=$((NOW + 60)); cs
called "S50sshd again" || fail "alive: S50sshd again fails: not tried: $(calls)"
grep -q 'sshd had ended: started again' "$T/calls" && fail "alive: said that sshd was started, and it was not"
NOW=$((NOW + 29)); cs
called "S50sshd again" && fail "alive: S50sshd again fails: tried within 30 s"
rm "$T/s50-fails"
# sshd gone without a pid file while it is wanted (S50sshd's note): it took the file away to read its
# settings again and failed. Started again after 5 s, once in 30 s; one that was stopped (no note) is not.
lost() { # the loop for 20 s, by the real clock (so at the end: the network's times are far behind it)
    rm -f "$T/run/sshd.again" "$T/sshd.pid"; : > "$T/calls"
    # shellcheck disable=SC2086
    env $ENV $SH "$SYNC" > /dev/null 2>&1 &
    p=$!; sleep 20; : > "$T/run/console.stopped"; wait $p; settle; rm "$T/run/console.stopped"
    LOST=$(grep -c '^S50sshd again$' "$T/calls")
}
: > "$T/run/sshd.started"; lost; [ "$LOST" = 1 ] || fail "alive: sshd lost at a HUP: started $LOST times"
rm "$T/run/sshd.started"; lost; [ "$LOST" = 0 ] || fail "alive: a sshd stopped on purpose was started again"

if [ "$failures" -gt 0 ]; then
    echo "test_console_sync (opengear): $failures failure(s)"
    exit 1
fi
echo "test_console_sync (opengear): all passed"
