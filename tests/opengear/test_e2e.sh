#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear image's console service end to end, on the build VM, as root (it runs itself
# again with `sudo -n` if it is not): the image's con-consoled, con-attach and lighttpd run
# under qemu-user as an ARM922T (`qemu-arm -cpu ti925t -L T`, with qemu-no-vdso.so preloaded),
# where T is a copy of the image's target tree made here, with the test's own etc/passwd and
# etc/group (qemu looks paths up under T first): root (0), consoled (101, group console 102,
# and dialout), lighttpd (103), og-alice (2001) and og-bob (2002). The 48 device ports are
# pseudo-terminals (e2e_helper.py ptys), group dialout, mode 0660, as the unit's serial
# ports; the people are con-attach and raw clients of the attach socket, run as those uids
# (setpriv --reuid), and browsers (e2e_helper.py web) through lighttpd on loopback (HTTPS on
# 8443, HTTP on 80's stand-in 8080, the overlay's lighttpd.conf with only paths, addresses
# and ports rewritten, as test_lighttpd.sh does) to the service's web socket. con-consoled
# and lighttpd run with transparent huge pages off (as on the unit, for the memory figures);
# con-consoled also with qemu-break-log.so, which writes down each break it sends.
# The service and root's half of the network run in namespaces of the unit's own (network,
# host name, mount: see "the unit's network" below), with eth0 and eth1 as veth pairs.
#
#   - the unit's network at boot (the image's S40network, net-apply, the DHCP script, udhcpc and
#     udhcpd, as root in the unit's namespaces): eth0 has 192.168.0.1/24 and a lease from the
#     LAN's DHCP server beside it (R1), eth1 192.168.250.1/24 with no DHCP server, no
#     forwarding (the image's sysctl.d); emergency-port: with the DHCP server turned on (R2), a laptop's DHCP client on eth1 gets an
#     address in 192.168.250.100-199 with no router and no name server, reaches the unit, and
#     does not reach eth0's network through it;
#   - the service starts as consoled with port logs and the web UI, makes the default
#     administrator root/default (must_change), and writes the activity line of its start;
#   - the attach socket is 0660, the PAM socket 0600, the web socket 0666 in a folder only
#     lighttpd and the service may enter (consoled:lighttpd 0750);
#   - con-attach 1 as og-alice (may use port 1) gets the scrollback and what follows, and
#     what it types reaches the device; a raw client sees "OK port-01" first;
#   - og-bob (may only watch port 1) gets the watch line, and what og-bob types does not reach
#     the device;
#   - 9 clients of one port: the ninth is refused with the Go text;
#   - the service's own PAM socket, asked by the image's pam_slc.so through libpam
#     (pam_slc_check ask, as root, as sshd asks): root's right password is refused while
#     must_change, og-alice's is accepted, each with its activity line; after passwd root,
#     root's new password is accepted;
#   - the web UI, each check an "ok: NAME: ..." line (e2e_helper.py web NAME):
#     web-login-root-default (root/default lands on /password; /api/ports 403 text),
#     web-forced-change (the change; / serves the console page; PAM takes the new password,
#     as SSH asks it), ssh-port-22 (the image's sshd: root logs in with the new password and
#     runs a command, the old one is refused), web-ports-list (48 ports for root), web-static-headers (W §2.6's
#     headers once each; no-store but on /static/, no-cache there without the files' version),
#     web-80-redirect, web-alerts (a text the device sends
#     raises one alert, in /api/ports, the activity log and the service's log; acknowledged),
#     web-find-speed (the device's speed found over a pty, 409 meanwhile, the port back at its
#     own, also when the browser goes half way), web-tags (the tags of databases stored as
#     con-uplink stores them; a change without con-uplink), web-terminal (port 1:
#     the typing reaches the device, its output the browser, the text frame break a break),
#     web-terminal-watch (a watcher's typing and break do not), web-terminal-cap (R6's
#     1013 for a fifth: 4 at once, ruling C-28), web-logout-ends-terminal (1008 logged out
#     within 10 s), web-user-admin (a user made, given a new password and removed through
#     the API, the own password set on the password page; PAM and the attach socket follow
#     each step), xff-forged (six logins from one address with six forged X-Forwarded-For
#     are still held off), web-seventeenth (what lighttpd does when con-consoled closes a 17th
#     connection: printed), web-memory-idle and web-memory (con-consoled's and lighttpd's
#     memory before any web request, and with 4 web terminals open and not reading: printed);
#   - lighttpd started (and later started again) by the image's S60lighttpd, which makes the
#     unit's TLS pair in the state; console-sync boot makes lighttpd's crypto fragment;
#   - plan 3, root's half one round at a time (console-sync with CON_NG_SYNC_ONCE, in the unit's
#     namespaces): web-offers (/api/me and the page offer aaa accept-ra alerts backup crypto devices
#     dhcp-server erase-button findspeed mothership net-both network notes ntp-default offbox-backup panel password-policy power recovery-tftp snapshots systems update-image ups usb-consoles; the Settings
#     tabs Network, Crypto, Backup, Login servers and Mothership are left), web-network-trial-confirm (a change applied on trial: eth0 fixed
#     with a gateway, its DHCP client stopped, eth1 untouched, the host name, resolv.conf and
#     ntpd; GET shows the trial; confirmed, it becomes network.good.json), web-network-trial-
#     undone (a change moving eth1, on trial for the good settings' minutes, undone at the
#     deadline (CON_NG_NOW, the test's short rollback): eth1 and its DHCP server back, the
#     ALERT logged, GET shows undone), web-crypto-change (the 409 of a choice that cuts this client off; the change: sshd's lines
#     taken by sshd -t, lighttpd's fragment by lighttpd -tt, lighttpd started again, and
#     `openssl s_client -groups` sees only the groups chosen, AES-128 off), web-backup-restore (download,
#     a change, a refused restore and con-consoled's 413, the restore: the service ends and is
#     started again, the change is gone, the restored TLS pair is given to the running lighttpd,
#     the backup's network settings come on trial and are confirmed), web-cert (con-cert
#     install: P-256 refused, a P-384 pair served by the same lighttpd process within two of
#     its looks, a broken pair kept out, the pair before used at a start), and the memory of this
#     plan's parts (web-memory-restore: a restore of 1 MiB through lighttpd; memory-openssl, a
#     restore's two openssl runs with the image's openssl; memory-lighttpd-check, lighttpd
#     -tt; memory-daemons, udhcpc, udhcpd and ntpd: printed);
#   - `con-consoled accounts` gives root "*" while must_change (before the web change);
#     `passwd root` sets it again and the accounts take root's new hash;
#   - ssh-gate-cap: the image's ssh-gate in the image's BusyBox sh, with a table of 9 established connections to the
#     device ports' SSH (this one included), writes the refusal line to the connection,
#     logs, and starts no sshd; with 8, it starts sshd for the port; its children are the
#     image's programs when the VM has a binfmt_misc entry for qemu-arm (else a SKIP line);
#   - SIGTERM: the service ends with 0, its sockets are gone, and a port-log line still in
#     progress (no newline yet) is ended in the file.
#
# Usage: test_e2e.sh [OUT]   (OUT is Buildroot's output tree; default /srv/slc16/out-opengear)
# E2E_OVER=DIR: DIR's files (usr/sbin/con-consoled, usr/share/con-ng/web/...) are put over
# the copy of the target tree, to test newer ones than the image's without building it.
#
# Everything is under a temporary directory removed at the end; nothing of the VM's own
# system is changed.
set -eu

out=${1:-/srv/slc16/out-opengear}
here=$(cd "$(dirname "$0")" && pwd)
overlay=$(cd "$here/../../br-external/board/opengear-im42xx/rootfs-overlay" && pwd)
if [ "$(id -u)" != 0 ]; then
    if sudo -n true 2> /dev/null; then
        exec sudo -n E2E_OVER="${E2E_OVER:-}" sh "$here/${0##*/}" "$out"
    fi
    echo "FAIL: run as root, or as a user who may use sudo -n"
    exit 1
fi
target=$out/target
QEMU=${QEMU:-qemu-arm}

target_cc=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && target_cc=$c && break; done
[ -n "$target_cc" ] || { echo "FAIL: no target compiler in $out/host/bin (make opengear-build)"; exit 1; }
for f in usr/sbin/con-consoled usr/bin/con-attach usr/lib/con-ng/ssh-gate usr/lib/security/pam_slc.so \
    usr/sbin/lighttpd usr/bin/openssl usr/share/con-ng/web/templates/console.html; do
    [ -f "$target/$f" ] || { echo "FAIL: no $target/$f (make opengear-build)"; exit 1; }
done
for c in "$QEMU" setpriv python3 ss; do
    command -v "$c" > /dev/null 2>&1 || { echo "FAIL: no $c"; exit 1; }
done

W=$(mktemp -d /tmp/con-ng-e2e.XXXXXX)
case "$W" in *[!A-Za-z0-9/._-]*) echo "FAIL: odd temporary directory $W"; exit 1 ;; esac
pids=""
dpid=""
nsids=""
cleanup() {
    exec 9>&- 2> /dev/null || :
    # shellcheck disable=SC2086 # pids is a list of numbers
    [ -z "$pids" ] || kill $pids 2> /dev/null || :
    [ -z "$dpid" ] || kill -KILL "$dpid" 2> /dev/null || :
    # lighttpd as S60lighttpd last started it (its pid file).
    p=$(cat "$W/lt/lighttpd.pid" 2> /dev/null || :)
    [ -z "$p" ] || kill "$p" 2> /dev/null || :
    # Every process in the namespaces the test made (the daemons root's half started; the
    # holders are in pids): the namespaces and their veth pairs go with the last of them.
    # Never the test's own namespace (the VM's): nsids holds only ids checked to differ from
    # it, and each is checked again here.
    self=$(readlink /proc/$$/ns/net 2> /dev/null || :)
    for n in $nsids; do
        [ -n "$n" ] && [ -n "$self" ] && [ "$n" != "$self" ] || continue
        for p in /proc/[0-9]*; do
            if [ "$(readlink "$p/ns/net" 2> /dev/null)" = "$n" ]; then kill -KILL "${p##*/}" 2> /dev/null || :; fi
        done
    done
    # Whatever else still runs on the work directory (a program a failed step left).
    pkill -KILL -f "$W/" 2> /dev/null || :
    sleep 0.3
    rm -rf "${W:?}"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
chmod 0755 "$W"

failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
ok() { echo "ok: $*"; }

# wait_for FILE TEXT [SECONDS]: until FILE holds TEXT (a fixed string); 1 if it does not in
# time (default 30 s: qemu-user is slow) or the service has ended.
wait_for() {
    i=0
    while [ $i -lt $((${3:-30} * 10)) ]; do
        grep -qF -- "$2" "$1" 2> /dev/null && return 0
        if [ -n "$dpid" ] && ! kill -0 "$dpid" 2> /dev/null; then return 1; fi
        sleep 0.1
        i=$((i + 1))
    done
    return 1
}
# send K TEXT: the device on port K sends TEXT (printf format).
send() {
    # shellcheck disable=SC2059 # the format is the caller's
    printf "$2" > "$W/ptys/send-$1.new" && mv "$W/ptys/send-$1.new" "$W/ptys/send-$1"
}
logfile() { ls "$W/logs/port-0$1"/*.log 2> /dev/null | tail -n 1; }

echo "== the target tree and the test's accounts"
T=$W/t
cp -a "$target" "$T"
[ -z "${E2E_OVER:-}" ] || cp -R "$E2E_OVER/." "$T/"
rm -f "$T/etc/passwd" "$T/etc/group" "$T/etc/shadow"
cat > "$T/etc/passwd" << 'EOF'
root:x:0:0:root:/root:/bin/sh
sshd:x:100:101:SSH privilege separation:/var/empty:/bin/false
consoled:x:101:102:con-ng console service:/:/bin/false
lighttpd:x:103:103:con-ng web server:/:/bin/false
og-alice:x:2001:102:console user:/var/empty:/usr/lib/con-ng/ports-shell
og-bob:x:2002:102:console user:/var/empty:/usr/lib/con-ng/ports-shell
EOF
cat > "$T/etc/group" << 'EOF'
root:x:0:
wheel:x:10:root
dialout:x:18:consoled
sshd:x:101:
console:x:102:
lighttpd:x:103:
EOF
printf 'root:*:::::::\nsshd:*:::::::\nconsoled:*:::::::\nlighttpd:*:::::::\n' > "$T/etc/shadow"
mkdir -p "$W/base"
cp "$T/etc/passwd" "$T/etc/group" "$T/etc/shadow" "$W/base/"
# The base as the image has it: the system's accounts only.
sed -i '/^og-/d' "$W/base/passwd"
cp "$here/e2e_helper.py" "$W/h.py"
chmod 0644 "$W/h.py"
novdso=$W/qemu-no-vdso.so
"$target_cc" -Wall -Wextra -Werror -shared -fPIC -o "$novdso" "$here/qemu-no-vdso.c"
brk=$W/qemu-break-log.so
"$target_cc" -Wall -Wextra -Werror -shared -fPIC -o "$brk" "$here/qemu-break-log.c"
: > "$W/breaks.log"
chmod 0666 "$W/breaks.log"
# Whether the VM hands ARM programs to qemu-arm (binfmt_misc): the image's programs that
# start others (sshd, ssh-gate) then start the image's.
binfmt=no
[ "$(head -n 1 /proc/sys/fs/binfmt_misc/qemu-arm 2> /dev/null)" = enabled ] && binfmt=yes
sshso=$W/qemu-sshd.so
"$target_cc" -Wall -Wextra -Werror -shared -fPIC -o "$sshso" "$here/qemu-sshd.c"
# nothp PROGRAM...: run it with transparent huge pages off (prctl PR_SET_THP_DISABLE, kept
# across exec), so that its memory is counted in 4 KiB pages as on the unit; it becomes the
# program (exec), so that $! of `python3 -I -c "$nothp" ... &` is the program's pid.
nothp='import ctypes, os, sys
if ctypes.CDLL(None, use_errno=True).prctl(41, 1, 0, 0, 0) != 0:
    sys.exit("prctl(PR_SET_THP_DISABLE): " + os.strerror(ctypes.get_errno()))
os.execvp(sys.argv[1], sys.argv[1:])'
q() { "$QEMU" -cpu ti925t -L "$T" -E LD_PRELOAD="$novdso" "$@"; }
# pam_slc_check (its "ask" mode: the image's libpam and pam_slc.so against the service's
# socket), with the image's compiler and console-c's objects, as test_pam_slc_qemu.sh.
src=$(cd "$here/../../console-c" && pwd)
make -s -C "$src" BUILD="$W/cbuild" CC="$target_cc" all
objs=$(find "$W/cbuild/src" "$W/cbuild/third_party" -name '*.o' ! -name main.o ! -name con-attach.o ! -name con-second.o ! -name uplink-files.o | sort)
# shellcheck disable=SC2086  # objs is a list of files
"$target_cc" -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -I"$src/src" \
    -o "$W/pam_slc_check" "$here/pam_slc_check.c" $objs -lpam -lcrypt -lz -lm -pthread
# pam USER PASSWORD: what the service's PAM socket answers (as root, from 192.0.2.7).
mkdir -p "$W/pamc"
pam() { q "$W/pam_slc_check" ask "$W/pamc" "$T/usr/lib/security/pam_slc.so" "$W/state/pam.sock" "$1" "$2" 192.0.2.7 2>&1 || :; }
# as UID PROGRAM...: run as that uid, group console, no other groups (in the foreground; in
# the background setpriv is called as it is, so that $! is the program's pid).
as() { u=$1; shift; setpriv --reuid="$u" --regid=102 --clear-groups "$@"; }

mkdir -p "$W/state" "$W/run" "$W/logs" "$W/dev" "$W/ptys" "$W/web" "$W/webc" "$W/lt"
chown 101:102 "$W/state" "$W/run" "$W/logs"
chmod 0700 "$W/state" "$W/webc"
chmod 0750 "$W/run" "$W/logs"
# The web socket's folder as S70console makes it; lighttpd's pid file and log in its own.
chown 101:103 "$W/web"
chmod 0750 "$W/web"
chown 103:103 "$W/lt"

echo "== the unit's network: namespaces of its own, eth0 and eth1 as veth pairs"
# Root's half of the network (S40network, console-sync, net-apply and the DHCP script) runs as
# on the unit: the image's BusyBox sh with its ip, udhcpc, udhcpd, ntpd and hostname, ARM
# programs the kernel hands to qemu-arm (binfmt_misc, QEMU_LD_PREFIX=T, QEMU_CPU=ti925t,
# qemu-no-vdso.so), in network, host-name and mount namespaces of the unit's own (U). In U,
# /run and /var/lib are tmpfs of their own with /run/con-ng and /var/lib/con-ng bound to the
# test's UR and UL, so that the unit's own paths (net-trial, network.good.json, the DHCP
# server's pid and lease files) are real and the VM's are not touched. eth0 is a veth pair to
# a LAN namespace (192.0.2.1/24, where the VM's BusyBox udhcpd leases 192.0.2.100-110 with the
# router 192.0.2.1), eth1 one to a laptop's namespace (the emergency port's DHCP client is the
# VM's BusyBox udhcpc). The service runs in U too (GET /api/network lists eth0's and eth1's
# addresses); lighttpd and the browsers stay in the VM's own namespaces (the Unix sockets are
# files in W), where console-sync starts lighttpd again (S60lighttpd, through nsenter).
[ "$binfmt" = yes ] || { echo "FAIL: the unit's network needs the VM's binfmt_misc entry for qemu-arm"; exit 1; }
for c in unshare nsenter ip ping busybox openssl timeout; do
    command -v "$c" > /dev/null 2>&1 || { echo "FAIL: no $c"; exit 1; }
done
UR=$W/unitrun
UL=$W/unitlib
U=$W/unit
ash=$T/bin/sh
qemu=$(command -v "$QEMU")
py=$(command -v python3)
mkdir -p "$UR" "$UL" "$U/accounts" "$W/bin" "$W/lan" "$W/laptop"
printf '%s\n' "$nothp" > "$W/nothp.py"
nsof() { readlink "/proc/$1/ns/net" 2> /dev/null || :; }
myns=$(nsof $$)
unshare --net --uts --mount --propagation private sh -c '
    mount -t tmpfs -o mode=0755,size=4m con-ng-e2e /run && mkdir /run/con-ng && mount --bind "$1/unitrun" /run/con-ng &&
    mount -t tmpfs -o mode=0755,size=1m con-ng-e2e /var/lib && mkdir /var/lib/con-ng && mount --bind "$1/unitlib" /var/lib/con-ng &&
    : > "$1/unit/ready" && exec sleep 100000' sh "$W" > "$U/ns.log" 2>&1 &
upid=$!
unshare --net sleep 100000 &
lanpid=$!
unshare --net sleep 100000 &
lappid=$!
pids="$pids $upid $lanpid $lappid" # the holders, by pid, whatever happens below
i=0
while { [ ! -e "$U/ready" ] || [ "$(nsof $lanpid)" = "$myns" ] || [ "$(nsof $lappid)" = "$myns" ]; } && [ $i -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
# nsids (what the cleanup empties) is set only once all three are namespaces of their own.
made="$(nsof $upid) $(nsof $lanpid) $(nsof $lappid)"
for n in $made; do
    [ -n "$n" ] && [ "$n" != "$myns" ] || { echo "FAIL: the namespaces were not made: $(cat "$U/ns.log")"; exit 1; }
done
[ "$(echo "$made" | wc -w)" = 3 ] && [ -e "$U/ready" ] || { echo "FAIL: the namespaces were not made: $(cat "$U/ns.log")"; exit 1; }
nsids=$made
ip link add eth0 netns "$upid" type veth peer name lan0 netns "$lanpid" &&
    ip link add eth1 netns "$upid" type veth peer name laptop0 netns "$lappid" ||
    { echo "FAIL: the veth pairs were not made"; exit 1; }
uip() { nsenter -t "$upid" -n ip "$@"; }
lan() { nsenter -t "$lanpid" -n "$@"; }
lap() { nsenter -t "$lappid" -n "$@"; }
lan ip link set lo up && lan ip addr add 192.0.2.1/24 dev lan0 && lan ip link set lan0 up &&
    lap ip link set lo up && lap ip link set laptop0 up || { echo "FAIL: the peers' ends were not set up"; exit 1; }
printf '%s\n' "interface lan0" "start 192.0.2.100" "end 192.0.2.110" "lease_file $W/lan/leases" "pidfile $W/lan/udhcpd.pid" \
    "option subnet 255.255.255.0" "option router 192.0.2.1" "option lease 3600" > "$W/lan/udhcpd.conf"
: > "$W/lan/leases"
lan busybox udhcpd -f "$W/lan/udhcpd.conf" > "$W/lan/udhcpd.log" 2>&1 &
pids="$pids $!"
ok "the unit's namespaces (network, host name, mount) and the veth pairs eth0 (LAN, a DHCP server) and eth1 (a laptop)"

# Root's commands in U are the image's, with stand-ins only for what would reach the VM
# itself (the system log: logger; inetd: killall; syslogd: start-stop-daemon) and for what
# must run elsewhere (sshd -t needs qemu-sshd.so; S60lighttpd starts lighttpd in the VM's own
# namespaces). Each is a script of the image's sh.
mkstub() { printf '#!%s\n%s\n' "$ash" "$2" > "$W/bin/$1" && chmod 0755 "$W/bin/$1"; }
mkstub logger "echo \"\$*\" >> $U/syslog"
mkstub killall "echo \"killall \$*\" >> $U/calls"
mkstub start-stop-daemon "echo \"start-stop-daemon \$*\" >> $U/calls"
mkstub net-apply "exec $ash $T/usr/lib/con-ng/net-apply \"\$@\""
mkstub net-routes "exec $ash $T/usr/lib/con-ng/net-routes \"\$@\""
mkstub dhcp-script "exec $ash $T/usr/lib/con-ng/dhcp-script \"\$@\""
mkstub sshd "unset LD_PRELOAD; exec $qemu -cpu ti925t -L $T -E LD_PRELOAD=$novdso:$W/qemu-sshd.so $T/usr/sbin/sshd \"\$@\""
mkstub lighttpd "unset LD_PRELOAD; exec $py -I $W/nothp.py $T/usr/sbin/lighttpd \"\$@\""
mkstub S60lighttpd "unset LD_PRELOAD; export CON_NG_RUN=$UR CON_NG_LIGHTTPD=$W/bin/lighttpd CON_NG_LIGHTTPD_PID=$W/lt/lighttpd.pid
exec $(command -v nsenter) -t $$ -n -u -m $ash $T/etc/init.d/S60lighttpd \"\$@\""
: > "$U/syslog"
: > "$U/calls"
# uenv PROGRAM...: with the surroundings of root's half (the unit's paths in U are its defaults).
uenv() {
    env -u LD_PRELOAD PATH="$W/bin:$T/usr/sbin:$T/usr/bin:$T/sbin:$T/bin" QEMU_LD_PREFIX="$T" QEMU_CPU=ti925t \
        QEMU_SET_ENV="LD_PRELOAD=$novdso" CON_NG_CONSOLED="$T/usr/sbin/con-consoled" CON_NG_STATE_DIR="$W/state" \
        CON_NG_NET_APPLY="$W/bin/net-apply" CON_NG_NET_ROUTES="$W/bin/net-routes" CON_NG_DHCP_SCRIPT="$W/bin/dhcp-script" CON_NG_LOGGER="$W/bin/logger" \
        CON_NG_RESOLV="$U/resolv.conf" CON_NG_SSD="$W/bin/start-stop-daemon" CON_NG_KILLALL="$W/bin/killall" \
        CON_NG_SSHD="$W/bin/sshd" CON_NG_SSHD_CONFIGS="$U/sshd_config" CON_NG_SSHD_PID="$U/sshd.pid" CON_NG_SYSLOGD_PID="$U/syslogd.pid" \
        CON_NG_ACCOUNTS_MNT="$U/accounts" CON_NG_LIGHTTPD="$T/usr/sbin/lighttpd" CON_NG_LIGHTTPD_CONF="$W/lt/lighttpd.conf" \
        CON_NG_S60LIGHTTPD="$W/bin/S60lighttpd" CON_NG_PORTS="$W/dev/tty%d" CON_NG_FIRST=1 "$@"
}
# unit PROGRAM...: run in U as root, transparent huge pages off (as the service, for the
# daemons' memory figures).
unit() { uenv "$(command -v nsenter)" -t "$upid" -n -u -m "$py" -I "$W/nothp.py" "$@"; }
# addrs IFACE: the unit's IPv4 addresses on it, sorted, each followed by a space.
addrs() { uip -4 -o addr show dev "$1" 2> /dev/null | awk '{ print $4 }' | sort | tr '\n' ' '; }
# daemon PIDFILE NAME: the pid in PIDFILE if it is a running NAME, else nothing.
daemon() {
    p=$(head -c 16 "$1" 2> /dev/null || :)
    [ -n "$p" ] && [ "$(cat "/proc/$p/comm" 2> /dev/null)" = "$2" ] && echo "$p" || :
}
# logged TEXT: the stand-in logger got TEXT (a whole line: the logger's arguments).
logged() { grep -qxF -- "$1" "$U/syslog"; }

unit "$T/sbin/sysctl" -p "$T/etc/sysctl.d/10-con-ng.conf" > "$U/sysctl.out" 2>&1 || fail "sysctl: $(cat "$U/sysctl.out")"
[ "$(nsenter -t "$upid" -n cat /proc/sys/net/ipv4/ip_forward)" = 0 ] && ok "the image's sysctl.d: no forwarding in the unit" ||
    fail "forwarding in the unit: $(nsenter -t "$upid" -n cat /proc/sys/net/ipv4/ip_forward)"
unit "$ash" "$T/etc/init.d/S40network" start > "$U/s40.out" 2>&1 || fail "S40network start: exit $?: $(cat "$U/s40.out")"
grep -qxF "Starting network: OK (eth0: both 192.168.0.1/24, eth1: static 192.168.250.1/24)" "$U/s40.out" &&
    ok "S40network (no settings): OK (eth0: both 192.168.0.1/24, eth1: static 192.168.250.1/24)" ||
    fail "S40network: $(cat "$U/s40.out")"
# route: the unit's default route, as "via GATEWAY dev IFACE" (empty if none).
route() { uip route show default | sed -n 's/^default \(via [^ ]* dev [^ ]*\).*/\1/p'; }
# The lease comes from the DHCP script: its address, then its route.
i=0
until { addrs eth0 | grep -q '192\.0\.2\.1[01][0-9]/24' && [ -n "$(route)" ]; } || [ $i -ge 600 ]; do sleep 0.1; i=$((i + 1)); done
a=$(addrs eth0)
case "$a" in
"192.0.2.1"[01][0-9]"/24 192.168.0.1/24 ") ok "eth0: the fixed 192.168.0.1/24 and a DHCP lease beside it ($a) (R1)" ;;
*) fail "eth0's addresses: $a; udhcpc: $(daemon "$UR/udhcpc.eth0.pid" udhcpc); log: $(cat "$U/syslog")" ;;
esac
[ "$(route)" = "via 192.0.2.1 dev eth0" ] && ok "eth0: the default route the lease gave (via 192.0.2.1)" ||
    fail "the unit's default route: $(uip route show default)"
[ "$(addrs eth1)" = "192.168.250.1/24 " ] && ok "eth1: 192.168.250.1/24" || fail "eth1's addresses: $(addrs eth1)"
[ -z "$(daemon "$UR/udhcpd-eth1.pid" udhcpd)" ] && [ ! -e "$UR/net/udhcpd-eth1.conf" ] &&
    ok "eth1: no DHCP server by default" || fail "eth1: a DHCP server by default: $(cat "$U/syslog")"
[ "$(nsenter -t "$upid" -u hostname)" = con-ng ] && ok "the host name: con-ng" || fail "the host name: $(nsenter -t "$upid" -u hostname)"
python3 -I "$W/h.py" mem memory-daemons "udhcpc on eth0 (DHCP beside the fixed address)" "$(daemon "$UR/udhcpc.eth0.pid" udhcpc)" || fail "memory-daemons"

ra() { nsenter -t "$upid" -n cat "/proc/sys/net/ipv6/conf/$1/accept_ra"; }
[ "$(ra eth0)" = 1 ] && [ "$(ra eth1)" = 0 ] && ok "router advertisements: taken on eth0, not on eth1, by default" ||
    fail "router advertisements by default: eth0 $(ra eth0), eth1 $(ra eth1)"

echo "== emergency-port: a laptop on eth1"
# The DHCP server turned on, as good settings an admin confirmed have it.
printf '%s\n' '{"hostname":"con-ng","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}}}' > "$UL/network.good.json"
unit "$ash" "$T/etc/init.d/S40network" start > "$U/s40.out" 2>&1 || fail "S40network with the server: $(cat "$U/s40.out")"
[ -n "$(daemon "$UR/udhcpd-eth1.pid" udhcpd)" ] && ok "eth1: udhcpd runs once the DHCP server is turned on (R2)" ||
    fail "eth1: no udhcpd: $(cat "$UR/udhcpd-eth1.pid" 2> /dev/null); $(cat "$U/syslog")"
python3 -I "$W/h.py" mem memory-daemons "udhcpd on eth1 (the emergency port)" "$(daemon "$UR/udhcpd-eth1.pid" udhcpd)" ||
    fail "memory-daemons"
cat > "$W/laptop/script" << EOF
#!/bin/sh
case "\$1" in
bound | renew)
    printf '%s\n' "ip=\$ip" "subnet=\${subnet:-}" "router=\${router:-}" "dns=\${dns:-}" "serverid=\${serverid:-}" \
        "lease=\${lease:-}" > "$W/laptop/lease"
    ip addr add "\$ip/24" dev "\$interface"
    ;;
esac
exit 0
EOF
chmod 0755 "$W/laptop/script"
lap timeout 120 busybox udhcpc -i laptop0 -f -q -n -t 20 -T 3 -s "$W/laptop/script" > "$W/laptop/udhcpc.log" 2>&1 ||
    fail "emergency-port: the laptop's DHCP client got no lease: $(cat "$W/laptop/udhcpc.log")"
lv() { sed -n "s/^$1=//p" "$W/laptop/lease" 2> /dev/null; }
case "$(lv ip)" in
192.168.250.1[0-9][0-9]) ok "emergency-port: the laptop got $(lv ip), inside 192.168.250.100-199" ;;
*) fail "emergency-port: the laptop's address: '$(lv ip)' ($(cat "$W/laptop/udhcpc.log"))" ;;
esac
[ -z "$(lv router)" ] && [ -z "$(lv dns)" ] && ok "emergency-port: no router and no name server offered (the laptop keeps its own route)" ||
    fail "emergency-port: router '$(lv router)', dns '$(lv dns)'"
[ "$(lv subnet)" = 255.255.255.0 ] && [ "$(lv serverid)" = 192.168.250.1 ] && [ "$(lv lease)" = 3600 ] &&
    ok "emergency-port: subnet 255.255.255.0, from 192.168.250.1, for an hour" ||
    fail "emergency-port: subnet '$(lv subnet)', server '$(lv serverid)', lease '$(lv lease)'"
lap ping -c 1 -W 10 192.168.250.1 > /dev/null 2>&1 && ok "emergency-port: the laptop reaches the unit at 192.168.250.1" ||
    fail "emergency-port: the laptop does not reach 192.168.250.1"
nsenter -t "$upid" -n ping -c 1 -W 10 192.0.2.1 > /dev/null 2>&1 || fail "the unit does not reach 192.0.2.1 on eth0"
# The LAN routes eth1's network back through the unit (its lease on eth0), so that only the
# unit's forwarding (off) keeps the laptop out: were it on, the ping would be answered.
lease=$(addrs eth0 | tr ' ' '\n' | sed -n 's|^\(192\.0\.2\.1[01][0-9]\)/24$|\1|p')
if [ -n "$lease" ] && lan ip route add 192.168.250.0/24 via "$lease" 2> /dev/null &&
    lap ip route add 192.0.2.0/24 via 192.168.250.1 2> /dev/null; then
    lap ping -c 2 -W 3 192.0.2.1 > /dev/null 2>&1 && fail "emergency-port: the laptop reached eth0's network through the unit" ||
        ok "emergency-port: the laptop does not reach eth0's network (192.0.2.1) through the unit, which does"
else
    fail "emergency-port: no routes through the unit (lease '$lease'; the laptop with no address on eth1's network?)"
fi

# The defaults again (no good settings) for what follows: the server stops.
rm -f "$UL/network.good.json"
unit "$ash" "$T/etc/init.d/S40network" start > "$U/s40.out" 2>&1 || fail "S40network, the defaults again: $(cat "$U/s40.out")"
[ -z "$(daemon "$UR/udhcpd-eth1.pid" udhcpd)" ] && [ "$(addrs eth1)" = "192.168.250.1/24 " ] &&
    ok "eth1: the DHCP server stopped with the defaults again" || fail "eth1: after the defaults: $(addrs eth1)"

echo "== the devices"
python3 -I "$W/h.py" ptys 48 "$W/ptys" "$W/dev" 18 > "$W/ptys.log" 2>&1 &
pids="$pids $!"
i=0
while [ ! -e "$W/dev/tty48" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
[ -e "$W/dev/tty48" ] || { echo "FAIL: the pseudo-terminals were not made: $(cat "$W/ptys.log")"; exit 1; }

echo "== the service"
# Not through q: a function in the background is a subshell, and $! must be qemu's own pid
# (qemu-user runs the program in its own process: its uids, descriptors and signals); nsenter
# and python3 become it (exec). It runs in the unit's namespaces (U), where its network is.
# The web files are the image's default (-web-files /usr/share/con-ng/web, found under T).
# start_service: the service started (again, after a restore, as S70console's loop does).
start_service() {
    nsenter -t "$upid" -n -u -m python3 -I -c "$nothp" "$QEMU" -cpu ti925t -L "$T" -E LD_PRELOAD="$novdso:$brk" \
        -E CON_NG_BREAK_LOG="$W/breaks.log" "$T/usr/sbin/con-consoled" -state "$W/state" -ports "$W/dev/tty%d" -first 1 \
        -attach-socket "$W/run/attach.sock" -pam-socket "$W/state/pam.sock" -web-socket "$W/web/web.sock" -user consoled \
        -logs "$W/logs" >> "$W/daemon.log" 2>&1 &
    dpid=$!
}
start_service
sock=$W/run/attach.sock
if wait_for "$W/state/audit.log" "- - the service started: 48 ports on $W/dev/tty%d"; then
    ok "the service started and wrote its activity line"
else
    fail "no start line in the activity log; the service said: $(cat "$W/daemon.log")"
    exit 1
fi
grep -qF "no users: made the default administrator root/default, whose password must be changed at the first login" "$W/daemon.log" &&
    ok "the default administrator root/default" || fail "no default administrator line: $(cat "$W/daemon.log")"
python3 -I -c 'import json,sys
u = {x["name"]: x for x in json.load(open(sys.argv[1]))["users"]}
sys.exit(0 if list(u) == ["root"] and u["root"].get("uid", 0) == 0 and u["root"]["role"] == "admin" and u["root"].get("must_change") else 1)' \
    "$W/state/users.json" && ok "users.json: root, uid 0, admin, must_change" || fail "users.json: $(cat "$W/state/users.json")"
[ "$(stat -c '%a %u' "$sock")" = "660 101" ] && ok "the attach socket: 0660, consoled's" ||
    fail "the attach socket: $(stat -c '%a %u' "$sock" 2>&1)"
[ "$(stat -c '%a %u' "$W/state/pam.sock")" = "600 101" ] && ok "the PAM socket: 0600, consoled's" ||
    fail "the PAM socket: $(stat -c '%a %u' "$W/state/pam.sock" 2>&1)"
wait_for "$W/daemon.log" "web socket $W/web/web.sock, 48 ports on" &&
    ok "the service's log names the web socket" || fail "no web socket in the service's log: $(cat "$W/daemon.log")"
[ "$(stat -c '%a %u' "$W/web/web.sock")" = "666 101" ] && ok "the web socket: 0666, consoled's (the folder is consoled:lighttpd 0750)" ||
    fail "the web socket: $(stat -c '%a %u' "$W/web/web.sock" 2>&1)"
uid=$(awk '/^Uid:/ { print $2 $3 $4 $5 }' "/proc/$dpid/status")
[ "$uid" = 101101101101 ] && ok "the service runs as consoled" || fail "the service's uids: $uid"
grep -q '^NoNewPrivs:[[:space:]]*1' "/proc/$dpid/status" && ok "no_new_privs" || fail "no_new_privs is not set"
# Both ports opened (the descriptors of the qemu process are the service's).
for k in 1 2; do
    name=$(cat "$W/ptys/name-$k")
    i=0
    while ! ls -l "/proc/$dpid/fd" 2> /dev/null | grep -q " $name\$" && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    ls -l "/proc/$dpid/fd" 2> /dev/null | grep -q " $name\$" && ok "port $k is open" || fail "port $k ($name) was not opened"
done

echo "== the users"
python3 -I -c 'import json,os,sys
p = sys.argv[1]
d = json.load(open(p))
h = d["users"][0]["hash"]
d["users"] += [
    {"name": "og-alice", "hash": h, "role": "user", "uid": 2001, "ports": [1, 2]},
    {"name": "og-bob", "hash": h, "role": "user", "uid": 2002, "ports": [], "watch": [1]},
]
d["next_uid"] = 2003
with open(p + ".new", "w") as f:
    json.dump(d, f, indent=2)
os.chown(p + ".new", 101, 102)
os.chmod(p + ".new", 0o600)
os.rename(p + ".new", p)' "$W/state/users.json"

echo "== the service's PAM socket"
r=$(pam root default)
case "$r" in "NO "*) ok "PAM: root, the right password, must_change: $r" ;; *) fail "PAM: root while must_change: $r" ;; esac
wait_for "$W/state/audit.log" "root - SSH password from 192.0.2.7 refused (the password must be changed in the web UI first)" 5 &&
    ok "PAM: root refused, the must_change text in the activity log" || fail "PAM: the activity log: $(tail -n 3 "$W/state/audit.log")"
r=$(pam og-alice default)
[ "$r" = OK ] && ok "PAM: og-alice, the right password: OK" || fail "PAM: og-alice: $r"
wait_for "$W/state/audit.log" "og-alice - SSH password from 192.0.2.7 accepted (the unit's own password)" 5 &&
    ok "PAM: og-alice accepted, in the activity log" || fail "PAM: the activity log: $(tail -n 3 "$W/state/audit.log")"
r=$(pam og-alice wrong-password)
case "$r" in "NO "*) ok "PAM: og-alice, a wrong password: $r" ;; *) fail "PAM: og-alice, a wrong password: $r" ;; esac

echo "== a session"
send 1 'boot-banner-1\r\n'
i=0
while ! grep -qF boot-banner-1 "$(logfile 1)" 2> /dev/null && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
grep -qF boot-banner-1 "$(logfile 1)" 2> /dev/null && ok "the device's output is in the port log" || fail "port 1's log: no boot-banner-1"
: > "$W/a1.out"
chmod 0666 "$W/a1.out"
setpriv --reuid=2001 --regid=102 --clear-groups python3 -I "$W/h.py" attach "$sock" 1 "$W/a1.out" 60 &
pids="$pids $!"
wait_for "$W/a1.out" boot-banner-1 && ok "og-alice (raw): the scrollback" || fail "og-alice (raw): $(od -c "$W/a1.out" | head)"
[ "$(head -n 1 "$W/a1.out")" = "OK port-01" ] && ok "og-alice (raw): OK port-01 first" || fail "og-alice (raw): the answer: $(head -c 40 "$W/a1.out" | od -c | head -3)"
send 1 'live-2\r\n'
wait_for "$W/a1.out" live-2 && ok "og-alice (raw): live output" || fail "og-alice (raw): no live-2"

mkfifo "$W/in1"
chmod 0666 "$W/in1"
: > "$W/ca.out"
: > "$W/ca.err"
chmod 0666 "$W/ca.out" "$W/ca.err"
exec 9<> "$W/in1"
# (Without the test's own end of the pipe, descriptor 9: the end of input is its closing.)
setpriv --reuid=2001 --regid=102 --clear-groups "$QEMU" -cpu ti925t -L "$T" -E LD_PRELOAD="$novdso" \
    "$T/usr/bin/con-attach" -socket "$sock" 1 < "$W/in1" > "$W/ca.out" 2> "$W/ca.err" 9>&- &
capid=$!
pids="$pids $capid"
wait_for "$W/ca.out" live-2 && ok "con-attach 1: the scrollback" || fail "con-attach 1: $(cat "$W/ca.err"; od -c "$W/ca.out" | head -5)"
grep -qF boot-banner-1 "$W/ca.out" && ok "con-attach 1: all of it" || fail "con-attach 1: no boot-banner-1"
send 1 'live-3\r\n'
wait_for "$W/ca.out" live-3 && ok "con-attach 1: live output" || fail "con-attach 1: no live-3"
printf 'typed-by-alice\r' >&9
wait_for "$W/ptys/typed-1" typed-by-alice && ok "con-attach 1: the typing reached the device" ||
    fail "con-attach 1: the device got: $(cat "$W/ptys/typed-1" 2> /dev/null)"
exec 9>&-
i=0
while kill -0 "$capid" 2> /dev/null && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
if kill -0 "$capid" 2> /dev/null; then
    fail "con-attach did not end at the end of its input"
else
    st=0
    wait "$capid" || st=$?
    [ "$st" = 0 ] && ok "con-attach ended (0) at the end of its input" || fail "con-attach: exit $st: $(cat "$W/ca.err")"
fi
wait_for "$W/state/audit.log" "og-alice - ssh session on port 1" && ok "the activity log: og-alice's session" ||
    fail "the activity log: $(cat "$W/state/audit.log")"

echo "== watching only"
: > "$W/b1.out"
chmod 0666 "$W/b1.out"
setpriv --reuid=2002 --regid=102 --clear-groups python3 -I "$W/h.py" attach "$sock" 1 "$W/b1.out" 4 "typed-by-bob" &
bpid=$!
wait "$bpid" || :
printf 'OK port-01\n\r\n[watching only: what you type is not sent]\r\n' > "$W/b1.want"
[ "$(head -c "$(wc -c < "$W/b1.want")" "$W/b1.out" | od -c)" = "$(od -c < "$W/b1.want")" ] &&
    ok "og-bob: OK, then the watch line" || fail "og-bob: $(head -c 80 "$W/b1.out" | od -c | head -5)"
grep -qF live-3 "$W/b1.out" && ok "og-bob: the scrollback" || fail "og-bob: no scrollback"
grep -qF typed-by-bob "$W/ptys/typed-1" 2> /dev/null && fail "og-bob's typing reached the device" ||
    ok "og-bob's typing did not reach the device"

echo "== nine people on one port"
: > "$W/many.out"
chmod 0666 "$W/many.out"
as 2001 python3 -I "$W/h.py" many "$sock" 2 9 "$W/many.out" || :
printf '%s\n' "1 OK port-02" "2 OK port-02" "3 OK port-02" "4 OK port-02" "5 OK port-02" "6 OK port-02" \
    "7 OK port-02" "8 OK port-02" "9 ERR the port already has 8 people attached" > "$W/many.want"
cmp -s "$W/many.out" "$W/many.want" && ok "the ninth is refused: the port already has 8 people attached" ||
    fail "nine on one port: $(cat "$W/many.out")"
: > "$W/c1.out"
chmod 0666 "$W/c1.out"
as 2003 python3 -I "$W/h.py" attach "$sock" 1 "$W/c1.out" 3 || :
[ "$(cat "$W/c1.out")" = "ERR not allowed" ] && ok "uid 2003 (no user): not allowed" || fail "uid 2003: $(cat "$W/c1.out")"

echo "== root's accounts while must_change"
acc() { q "$T/usr/sbin/con-consoled" -state "$W/state" -accounts-out "$W/acc" -accounts-base "$W/base" -root-hash "$W/root.hash" "$@"; }
mkdir -p "$W/acc"
acc accounts > "$W/acc.log" 2>&1 || fail "accounts: $(cat "$W/acc.log")"
[ "$(awk -F: '$1 == "root" { print $2 }' "$W/acc/shadow")" = "*" ] && ok "accounts: root's shadow is * while must_change" ||
    fail "accounts: root's line: $(grep '^root:' "$W/acc/shadow")"
grep -q '^wheel:x:10:root$' "$W/acc/group" && ok "accounts: root in wheel" || fail "accounts: $(grep '^wheel' "$W/acc/group")"

echo "== lighttpd"
# The overlay's lighttpd.conf with only paths, addresses and ports rewritten (its TLS pair and
# crypto fragment under UR, which is /run/con-ng in U); started, and started again, by the
# image's S60lighttpd as on the unit (it makes the unit's TLS pair in the state, copies it to
# UR/tls/pem; lighttpd loads it as root, then becomes lighttpd, 103), in the VM's namespaces.
webfiles=$T/usr/share/con-ng/web
sed -e "s|/run/con-ng/tls/|$UR/tls/|g" \
    -e "s|\"/etc/lighttpd/assets\.con\[f\]\"|\"$W/lt/assets.con[f]\"|" \
    -e "s|/usr/share/con-ng/web|$webfiles|g" \
    -e "s|/run/con-ng/web/web.sock|$W/web/web.sock|" \
    -e "s|^server.pid-file = .*|server.pid-file = \"$W/lt/lighttpd.pid\"|" \
    -e "s|^server.errorlog-use-syslog = .*|server.errorlog = \"$W/lt/error.log\"|" \
    -e 's|"0\.0\.0\.0|"127.0.0.1|g' -e 's|"\[::\]|"[::1]|g' \
    -e 's|:443"|:8443"|g' -e 's|:80"|:8080"|g' -e 's|^server.port = 80$|server.port = 8080|' \
    "$overlay/etc/lighttpd/lighttpd.conf" > "$W/lt/lighttpd.conf"
sed -e "s|/usr/share/con-ng/web|$webfiles|g" "$T/etc/lighttpd/assets.conf" > "$W/lt/assets.conf"
grep -q "$W/web/web.sock" "$W/lt/lighttpd.conf" && grep -qF "\"$UR/tls/pem\"" "$W/lt/lighttpd.conf" &&
    grep -qF "include \"$UR/tls/crypto.con[f]\"" "$W/lt/lighttpd.conf" &&
    ! grep -q '/run/con-ng\|0\.0\.0\.0\|\[::\]\|:443"\|:80"\|server.port = 80$' "$W/lt/lighttpd.conf" ||
    { echo "FAIL: lighttpd.conf could not be rewritten for the test"; exit 1; }
for port in 8443 8080; do
    ! ss -Hltn "sport = :$port" | grep -q . || { echo "FAIL: something already listens on port $port"; exit 1; }
done
# s60 start|restart: the image's S60lighttpd, in the VM's namespaces.
s60() { uenv CON_NG_RUN="$UR" CON_NG_LIGHTTPD="$W/bin/lighttpd" CON_NG_LIGHTTPD_PID="$W/lt/lighttpd.pid" "$ash" "$T/etc/init.d/S60lighttpd" "$@"; }
# listening OLDPID: lighttpd's pid once a new one (not OLDPID) listens on 8443; nothing if none in 60 s.
listening() {
    i=0
    while [ $i -lt 120 ]; do
        p=$(cat "$W/lt/lighttpd.pid" 2> /dev/null || :)
        if [ -n "$p" ] && [ "$p" != "$1" ] && kill -0 "$p" 2> /dev/null && ss -Hltn "sport = :8443" | grep -q .; then
            echo "$p"
            return 0
        fi
        sleep 0.5
        i=$((i + 1))
    done
}
s60 start > "$W/lt/s60.out" 2>&1 || :
lpid=$(listening none)
[ -n "$lpid" ] || { echo "FAIL: lighttpd did not listen on 8443: $(cat "$W/lt/s60.out" "$W/lt/error.log" "$U/syslog" 2> /dev/null)"; exit 1; }
grep -qx "Starting lighttpd: OK" "$W/lt/s60.out" && ok "S60lighttpd start: Starting lighttpd: OK" || fail "S60lighttpd start: $(cat "$W/lt/s60.out")"
grep -q "^-t web the unit's TLS certificate made (P-384, CN=con-ng): " "$U/syslog" &&
    [ "$(stat -c '%a %u %g' "$W/state/tls-key.pem")" = "600 101 102" ] && [ "$(stat -c '%a %u %g' "$W/state/tls-cert.pem")" = "644 101 102" ] &&
    ok "S60lighttpd made the unit's TLS pair in the state (consoled:console, the key 0600)" ||
    fail "S60lighttpd's TLS pair: $(ls -ln "$W/state"); $(cat "$U/syslog")"
cp "$W/state/tls-cert.pem" "$W/lt/cert.pem"
uid=$(awk '/^Uid:/ { print $2 }' "/proc/$lpid/status")
[ "$uid" = 103 ] && ok "lighttpd runs as lighttpd (103)" || fail "lighttpd's uid: $uid"
# console-sync boot (S70console runs it before the service; here the service is there
# already): with no crypto.json there is no fragment to make (with one, it would be made and
# checked by lighttpd -tt, without a restart); the good network settings (none: R1's
# defaults) applied again, which changes nothing.
unit "$ash" "$T/usr/lib/con-ng/console-sync" boot > "$U/boot.out" 2>&1 || fail "console-sync boot: exit $?: $(cat "$U/boot.out")"
[ ! -e "$UR/tls/crypto.conf" ] && ! grep -q refused "$U/syslog" && [ "$(cat "$W/lt/lighttpd.pid")" = "$lpid" ] &&
    ok "console-sync boot: no crypto settings, so no fragment (lighttpd.conf's own TLS lines are the defaults'), lighttpd not started again" ||
    fail "console-sync boot: $(ls "$UR/tls"); $(cat "$U/boot.out" "$U/syslog")"
[ "$(addrs eth1)" = "192.168.250.1/24 " ] && [ -z "$(cat "$U/calls")" ] && ok "console-sync boot: the network as it was" ||
    fail "console-sync boot: eth1 $(addrs eth1); calls $(cat "$U/calls")"

echo "== the web UI"
export E2E_CERT="$W/lt/cert.pem" E2E_HTTPS=127.0.0.1:8443 E2E_HTTP=127.0.0.1:8080 E2E_DIR="$W/webc" \
    E2E_PTYS="$W/ptys" E2E_BREAKLOG="$W/breaks.log" E2E_AUDIT="$W/state/audit.log" E2E_SOCK="$W/web/web.sock" \
    E2E_PIDS="con-consoled $dpid lighttpd $lpid" E2E_LTLOG="$W/lt/error.log"
# web NAME [ARG...]: one of e2e_helper.py's web checks; its lines shown, its failures counted.
web() {
    python3 -I "$W/h.py" web "$@" > "$W/web.out" 2>&1 || :
    cat "$W/web.out"
    failures=$((failures + $(grep -c '^FAIL' "$W/web.out" || :)))
    grep -q "^ok: $1: " "$W/web.out" || fail "$1: nothing checked: $(cat "$W/web.out")"
}
web web-memory-idle
web web-login-root-default
web web-forced-change w3b-pass-word
r=$(pam root w3b-pass-word)
[ "$r" = OK ] && ok "web-forced-change: PAM (as SSH asks it) takes root's new password" || fail "web-forced-change: PAM: $r"

echo "== SSH to port 22 with the password set in the web (the image's sshd)"
# The image's sshd as root under qemu-user on 127.0.0.1:2222, its sshd_config with only
# paths, the port, the login grace time and qemu's needs changed; sshd-session and
# sshd-auth are the image's (binfmt_misc), with qemu-sshd.so (no seccomp filter under qemu;
# the privilege separation chroot in the target tree). PAM is the image's pam.d/sshd with
# pam_slc.so asking the service's socket. SSH passwords as console-sync writes them from the
# accounts (`con-consoled accounts`). The client is the VM's ssh, the password given by
# SSH_ASKPASS.
if [ "$binfmt" != yes ]; then
    fail "ssh-port-22: needs the VM's binfmt_misc entry for qemu-arm (sshd starts sshd-session)"
else
    S=$W/sshd
    mkdir -p "$S"
    ssh-keygen -q -t ed25519 -N '' -f "$S/host_ed25519"
    chown root:root "$T/var/empty"
    chmod 0755 "$T/var/empty"
    cp "$W/state/notice.txt" "$S/notice" 2> /dev/null || : > "$S/notice"
    acc accounts > "$W/acc.log" 2>&1 || fail "accounts: $(cat "$W/acc.log")"
    line="PasswordAuthentication no"
    [ "$(head -c 8 "$W/acc/ssh-passwords" 2> /dev/null)" = yes ] && line="PasswordAuthentication yes"
    echo "$line" > "$S/passwords.conf"
    sed -i "s|pam_slc.so\$|pam_slc.so socket=$W/state/pam.sock|" "$T/etc/pam.d/sshd"
    sed -e "s|^Port 22\$|Port 2222\nListenAddress 127.0.0.1|" \
        -e "s|^HostKey .*|HostKey $S/host_ed25519|" -e "s|^PidFile .*|PidFile $S/sshd.pid|" \
        -e "s|/run/con-ng/sshd-passwords.conf|$S/passwords.conf|" -e "s|/run/con-ng/sshd-crypto.conf|$S/crypto.conf|" \
        -e "s|^Banner .*|Banner $S/notice|" -e "s|^LoginGraceTime .*|LoginGraceTime 120|" \
        "$overlay/etc/ssh/sshd_config" > "$S/sshd_config"
    cat >> "$S/sshd_config" << EOF
SshdSessionPath $T/usr/libexec/sshd-session
SshdAuthPath $T/usr/libexec/sshd-auth
PerSourcePenalties no
StrictModes no
SetEnv QEMU_LD_PREFIX=$T QEMU_CPU=ti925t QEMU_SET_ENV=LD_PRELOAD=$novdso
EOF
    grep -qx "PasswordAuthentication yes" "$S/passwords.conf" && ok "ssh-port-22: SSH passwords on, as console-sync writes them" ||
        fail "ssh-port-22: SSH passwords: $(cat "$S/passwords.conf")"
    sq() { "$QEMU" -cpu ti925t -L "$T" -E LD_PRELOAD="$novdso:$sshso" -E QEMU_LD_PREFIX="$T" -E QEMU_CPU=ti925t "$@"; }
    if sq "$T/usr/sbin/sshd" -t -f "$S/sshd_config" > "$S/t.out" 2>&1; then ok "ssh-port-22: sshd -t takes the configuration"
    else fail "ssh-port-22: sshd -t: $(cat "$S/t.out")"; fi
    ! ss -Hltn "sport = :2222" | grep -q . || fail "ssh-port-22: something already listens on port 2222"
    "$QEMU" -cpu ti925t -L "$T" -E LD_PRELOAD="$novdso:$sshso" -E QEMU_LD_PREFIX="$T" -E QEMU_CPU=ti925t \
        "$T/usr/sbin/sshd" -D -e -f "$S/sshd_config" > "$S/log" 2>&1 &
    spid=$!
    pids="$pids $spid"
    i=0
    until ss -Hltn "sport = :2222" | grep -q . || [ $i -ge 120 ] || ! kill -0 "$spid" 2> /dev/null; do sleep 0.5; i=$((i + 1)); done
    printf '#!/bin/sh\ncat "%s/pw"\n' "$S" > "$S/askpass"
    chmod 0700 "$S/askpass"
    # ssh_as PASSWORD COMMAND: root's login to port 2222 with that password; its exit status.
    ssh_as() {
        printf '%s\n' "$1" > "$S/pw"
        SSH_ASKPASS="$S/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 timeout 240 setsid ssh -F /dev/null \
            -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR \
            -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
            -o ConnectTimeout=120 -p 2222 root@127.0.0.1 "$2" < /dev/null > "$S/out" 2> "$S/err"
    }
    st=0
    ssh_as w3b-pass-word 'echo logged-in-with-the-web-password' || st=$?
    [ "$st" = 0 ] && grep -qx logged-in-with-the-web-password "$S/out" &&
        ok "ssh-port-22: root logs in through sshd with the password set in the web, and runs a command" ||
        fail "ssh-port-22: login with the new password: exit $st: $(cat "$S/out" "$S/err"); sshd: $(tail -n 15 "$S/log")"
    wait_for "$W/state/audit.log" "root - SSH password from 127.0.0.1 accepted (the unit's own password)" 5 &&
        ok "ssh-port-22: the activity log has the login through PAM" || fail "ssh-port-22: the activity log: $(tail -n 3 "$W/state/audit.log")"
    st=0
    ssh_as default 'echo logged-in-with-the-old-password' || st=$?
    [ "$st" != 0 ] && ! grep -q logged-in "$S/out" && ok "ssh-port-22: the old password (default) is refused (exit $st)" ||
        fail "ssh-port-22: the old password: exit $st: $(cat "$S/out" "$S/err")"
    wait_for "$W/state/audit.log" "root - SSH password from 127.0.0.1 refused (the unit's own password)" 5 &&
        ok "ssh-port-22: the activity log has the refusal" || fail "ssh-port-22: the activity log: $(tail -n 3 "$W/state/audit.log")"
    kill "$spid" 2> /dev/null || :
fi
web web-ports-list
web web-static-headers
web web-80-redirect
web web-alerts
grep -qF "ALERT port 7 (core): the device sent: FATAL trap 12: page fault" "$W/daemon.log" &&
    ok "web-alerts: the service's log has the alert" || fail "web-alerts: the service's log: $(tail -n 5 "$W/daemon.log")"
web web-find-speed
web web-tags
web web-login og-alice default
web web-terminal
web web-login og-bob default
web web-terminal-watch
web web-terminal-cap
web web-logout-ends-terminal w3b-pass-word
# attach_as UID PORT: the attach socket's first line for that uid.
attach_as() {
    : > "$W/aa.out"
    chmod 0666 "$W/aa.out"
    as "$1" python3 -I "$W/h.py" attach "$sock" "$2" "$W/aa.out" 3 || :
    head -n 1 "$W/aa.out"
}
# accounts_out: the users written out as system accounts and put in force, as console-sync
# and S70console's bind mount do on the unit (the attach socket names its peer by them).
accounts_out() {
    acc accounts > "$W/acc.log" 2>&1 || fail "accounts: $(cat "$W/acc.log")"
    cp "$W/acc/passwd" "$W/acc/group" "$W/acc/shadow" "$T/etc/"
}
web web-user-admin create
# The SSH side knows the new user at once: the password is right, but must be changed first.
r=$(pam og-carol carol-pass-1)
case "$r" in "NO "*) ;; *) fail "web-user-admin: PAM og-carol while must_change: $r" ;; esac
wait_for "$W/state/audit.log" "og-carol - SSH password from 192.0.2.7 refused (the password must be changed in the web UI first)" 5 &&
    ok "web-user-admin: PAM knows the new user and the password (refused: it must be changed first)" ||
    fail "web-user-admin: PAM og-carol: $r; $(tail -n 2 "$W/state/audit.log")"
accounts_out
grep -q '^og-carol:x:2003:' "$T/etc/passwd" && ok "web-user-admin: the accounts written out have og-carol (uid 2003)" ||
    fail "web-user-admin: the accounts: $(cat "$W/acc/passwd")"
r=$(attach_as 2003 1)
[ "$r" = "OK port-01" ] && ok "web-user-admin: the new user (uid 2003) attaches to port 1" || fail "web-user-admin: attach as 2003: $r"
web web-user-admin change
r=$(pam og-carol carol-pass-1)
case "$r" in "NO "*) ;; *) fail "web-user-admin: the old password: $r" ;; esac
wait_for "$W/state/audit.log" "og-carol - SSH password from 192.0.2.7 refused (the unit's own password)" 5 &&
    ok "web-user-admin: PAM refuses the old password" || fail "web-user-admin: the old password: $(tail -n 2 "$W/state/audit.log")"
web web-user-admin own-password
r=$(pam og-carol carol-pass-3)
[ "$r" = OK ] && ok "web-user-admin: PAM takes the password set on the password page" || fail "web-user-admin: the own password: $r"
web web-user-admin delete
r=$(pam og-carol carol-pass-3)
case "$r" in "NO "*) ;; *) fail "web-user-admin: the removed user: $r" ;; esac
wait_for "$W/state/audit.log" "? - SSH password from 192.0.2.7 refused (no such user)" 5 &&
    ok "web-user-admin: PAM no longer knows the removed user" || fail "web-user-admin: the removed user: $(tail -n 2 "$W/state/audit.log")"
accounts_out
grep -q '^og-carol:' "$T/etc/passwd" && fail "web-user-admin: the accounts still have og-carol"
r=$(attach_as 2003 1)
[ "$r" = "ERR not allowed" ] && ok "web-user-admin: the removed user may not attach" || fail "web-user-admin: attach after removal: $r"
web xff-forged
web web-seventeenth
web web-memory
kill -0 "$lpid" 2> /dev/null || fail "lighttpd ended during the test: $(cat "$W/lt/error.log")"

echo "== web-offers"
web web-offers

# Root's half (console-sync) as the unit runs it every 2 s, here one round at a time
# (CON_NG_SYNC_ONCE), in U; sync_round [NOW]: a round, NOW standing for the uptime clock.
sync_round() {
    unit /usr/bin/env CON_NG_SYNC_ONCE=1 ${1:+CON_NG_NOW=$1} "$ash" "$T/usr/lib/con-ng/console-sync" > "$U/sync.out" 2>&1 ||
        fail "console-sync: exit $?: $(cat "$U/sync.out")"
    [ ! -s "$U/sync.out" ] || echo "console-sync said: $(cat "$U/sync.out")"
}
# gone PID: true once PID has ended (5 s at most).
gone() {
    i=0
    while kill -0 "$1" 2> /dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    ! kill -0 "$1" 2> /dev/null
}
# The configuration sshd -t checks the crypto lines with (root's ssh_crypto): the overlay's
# sshd_config (its crypto lines /run/con-ng/sshd-crypto.conf, UR) with the test's host key.
sed -e "s|^HostKey .*|HostKey $S/host_ed25519|" "$overlay/etc/ssh/sshd_config" > "$U/sshd_config"
printf 'SshdSessionPath %s\nSshdAuthPath %s\n' "$T/usr/libexec/sshd-session" "$T/usr/libexec/sshd-auth" >> "$U/sshd_config"

echo "== web-network-trial-confirm: a change applied on trial by root's half, then confirmed"
web web-network-trial-confirm before
ucpid=$(daemon "$UR/udhcpc.eth0.pid" udhcpc)
web web-network-trial-confirm put
t1=$(cat "$W/webc/trial-1" 2> /dev/null || :)
sync_round
id=""
dl=""
read -r id dl < "$UR/net-trial" 2> /dev/null || :
[ -n "$t1" ] && [ "$id" = "$t1" ] && logged "-t console the network change $t1 is applied, on trial for 2 minutes" &&
    ok "web-network-trial-confirm: root applied $t1 on trial for 2 minutes (no good settings yet)" ||
    fail "web-network-trial-confirm: the trial '$id' (want '$t1'); $(cat "$U/syslog")"
[ "$(addrs eth0)" = "192.0.2.50/24 " ] && ok "web-network-trial-confirm: eth0 has the change's fixed address alone (192.168.0.1 and the lease gone)" ||
    fail "web-network-trial-confirm: eth0's addresses: $(addrs eth0)"
[ "$(route)" = "via 192.0.2.1 dev eth0" ] &&
    ok "web-network-trial-confirm: the default route via the change's gateway" || fail "web-network-trial-confirm: the route: $(uip route show default)"
[ -n "$ucpid" ] && gone "$ucpid" && [ ! -e "$UR/udhcpc.eth0.pid" ] && ok "web-network-trial-confirm: eth0's DHCP client stopped" ||
    fail "web-network-trial-confirm: eth0's DHCP client ($ucpid) still runs"
udpid=$(daemon "$UR/udhcpd-eth1.pid" udhcpd)
[ -n "$udpid" ] && grep -qx "start 192.168.250.100" "$UR/net/udhcpd-eth1.conf" && [ "$(addrs eth1)" = "192.168.250.1/24 " ] &&
    ok "web-network-trial-confirm: eth1's DHCP server turned on by the change, on .100-.199" ||
    fail "web-network-trial-confirm: eth1: $(addrs eth1), udhcpd $udpid"
[ "$(nsenter -t "$upid" -u hostname)" = con-ng-e2e ] && grep -qx "nameserver 192.0.2.53" "$U/resolv.conf" 2> /dev/null &&
    ok "web-network-trial-confirm: the host name con-ng-e2e, resolv.conf's name server" ||
    fail "web-network-trial-confirm: host name $(nsenter -t "$upid" -u hostname), resolv.conf $(cat "$U/resolv.conf" 2> /dev/null)"
ntpid=$(daemon "$UR/ntpd.pid" ntpd)
[ -n "$ntpid" ] && tr '\0' ' ' < "/proc/$ntpid/cmdline" | grep -q -- "ntpd -n -S [^ ]*/net-apply -p 192.0.2.123 *$" &&
    ok "web-network-trial-confirm: ntpd on the time server set (ntpd -n -S net-apply -p 192.0.2.123, R6)" ||
    fail "web-network-trial-confirm: ntpd: $ntpid $(tr '\0' ' ' < "/proc/$ntpid/cmdline" 2> /dev/null)"
python3 -I "$W/h.py" mem memory-daemons "ntpd (a client of one time server)" "$ntpid" || fail "memory-daemons: ntpd"
web web-network-trial-confirm shown
web web-network-trial-confirm confirm
sync_round
[ ! -e "$UR/net-trial" ] && grep -qF "\"trial\": \"$t1\"" "$UL/network.good.json" 2> /dev/null &&
    cmp -s "$UL/network.good.json" "$UR/net/settings.json" && logged "-t console the network change $t1 was confirmed" &&
    ok "web-network-trial-confirm: root: the trial ended, network.good.json is the copy it applied" ||
    fail "web-network-trial-confirm: after the confirmation: $(ls "$UR" "$UL"); $(tail -n 3 "$U/syslog")"
web web-network-trial-confirm confirmed

echo "== web-network-trial-undone: a change cutting the emergency port, not confirmed"
web web-network-trial-undone put
t2=$(cat "$W/webc/trial-2" 2> /dev/null || :)
sync_round
id=""
dl=""
read -r id dl < "$UR/net-trial" 2> /dev/null || :
[ -n "$t2" ] && [ "$id" = "$t2" ] && logged "-t console the network change $t2 is applied, on trial for 4 minutes" &&
    ok "web-network-trial-undone: $t2 on trial for the good settings' 4 minutes" ||
    fail "web-network-trial-undone: the trial '$id $dl' (want '$t2'); $(tail -n 3 "$U/syslog")"
ud2=$(daemon "$UR/udhcpd-eth1.pid" udhcpd)
[ "$(addrs eth1)" = "192.168.251.1/24 " ] && grep -qx "start 192.168.251.100" "$UR/net/udhcpd-eth1.conf" &&
    grep -qx "end 192.168.251.150" "$UR/net/udhcpd-eth1.conf" && [ -n "$ud2" ] && [ "$ud2" != "$udpid" ] && gone "$udpid" &&
    ok "web-network-trial-undone: eth1 moved to 192.168.251.1/24, its udhcpd started again on .100-.150" ||
    fail "web-network-trial-undone: eth1 $(addrs eth1), udhcpd $ud2 (was $udpid): $(cat "$UR/net/udhcpd-eth1.conf")"
[ "$(addrs eth0)" = "192.0.2.50/24 " ] && [ "$(daemon "$UR/ntpd.pid" ntpd)" = "$ntpid" ] &&
    ok "web-network-trial-undone: eth0 and ntpd untouched" || fail "web-network-trial-undone: eth0 $(addrs eth0), ntpd $(daemon "$UR/ntpd.pid" ntpd)"
web web-network-trial-undone shown
case "$dl" in '' | *[!0-9]*) dl=0 ;; esac
sync_round $((dl - 1))
[ -e "$UR/net-trial" ] && [ "$(addrs eth1)" = "192.168.251.1/24 " ] && ok "web-network-trial-undone: a second before the deadline it is still on trial" ||
    fail "web-network-trial-undone: before the deadline: eth1 $(addrs eth1); $(tail -n 2 "$U/syslog")"
# The test's hook for a short rollback: the round's uptime clock at the deadline.
sync_round "$dl"
logged "-t console -p user.warning ALERT the network change $t2 was not confirmed in 4 minutes: undone" && [ ! -e "$UR/net-trial" ] &&
    ok "web-network-trial-undone: at the deadline: ALERT the network change $t2 was not confirmed in 4 minutes: undone" ||
    fail "web-network-trial-undone: at the deadline: $(tail -n 3 "$U/syslog")"
[ "$(addrs eth1)" = "192.168.250.1/24 " ] && grep -qx "start 192.168.250.100" "$UR/net/udhcpd-eth1.conf" &&
    [ -n "$(daemon "$UR/udhcpd-eth1.pid" udhcpd)" ] && [ "$(addrs eth0)" = "192.0.2.50/24 " ] &&
    ok "web-network-trial-undone: the good settings again: eth1 192.168.250.1/24 with its DHCP server on .100-.199, eth0 as it was" ||
    fail "web-network-trial-undone: after the undoing: eth0 $(addrs eth0), eth1 $(addrs eth1), udhcpd $(daemon "$UR/udhcpd-eth1.pid" udhcpd)"
web web-network-trial-undone undone

echo "== web-crypto-change: lighttpd's TLS and sshd's lines, applied by root's half"
web web-crypto-change put
sync_round
printf 'KexAlgorithms mlkem768x25519-sha256\nCiphers aes256-ctr\nMACs hmac-sha2-512-etm@openssh.com\n' > "$U/sshd-crypto.want"
cmp -s "$U/sshd-crypto.want" "$UR/sshd-crypto.conf" && ! grep -q "sshd refused" "$U/syslog" &&
    ok "web-crypto-change: sshd's crypto lines changed (mlkem768x25519-sha256, aes256-ctr, hmac-sha2-512-etm), sshd -t took them" ||
    fail "web-crypto-change: sshd's lines: $(cat "$UR/sshd-crypto.conf" 2> /dev/null); $(tail -n 3 "$U/syslog")"
grep -q '"Groups" => "SecP384r1MLKEM1024:secp384r1"' "$UR/tls/crypto.conf" && ! grep -q "lighttpd refused" "$U/syslog" &&
    ok "web-crypto-change: lighttpd's fragment: Groups SecP384r1MLKEM1024:secp384r1, taken by lighttpd -tt" ||
    fail "web-crypto-change: the fragment: $(cat "$UR/tls/crypto.conf"); $(tail -n 3 "$U/syslog")"
old=$lpid
lpid=$(listening "$old")
[ -n "$lpid" ] && ok "web-crypto-change: lighttpd started again by S60lighttpd (pid $old, now $lpid)" ||
    { fail "web-crypto-change: lighttpd was not started again: $(tail -n 5 "$W/lt/error.log")"; lpid=$old; }
export E2E_PIDS="con-consoled $dpid lighttpd $lpid"
# hs ARGS...: "connected GROUP SUITE" or "refused", by the VM's openssl s_client.
hs() {
    if o=$(timeout 120 openssl s_client -connect 127.0.0.1:8443 -brief -tls1_3 "$@" < /dev/null 2>&1); then
        g=$(printf '%s\n' "$o" | sed -n 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: [^,]*, \([^,]*\),.*/\1/p' | head -n 1)
        s=$(printf '%s\n' "$o" | sed -n 's/^Ciphersuite: //p')
        echo "connected $g $s"
    else
        echo refused
    fi
}
r=$(hs -groups X25519MLKEM768)
[ "$r" = refused ] && ok "web-crypto-change: X25519MLKEM768 alone is refused now" || fail "web-crypto-change: X25519MLKEM768: $r"
r=$(hs -groups secp384r1)
[ "$r" = "connected secp384r1 TLS_AES_256_GCM_SHA384" ] && ok "web-crypto-change: P-384 alone: $r" || fail "web-crypto-change: P-384: $r"
r=$(hs -groups SecP384r1MLKEM1024)
[ "$r" = "connected SecP384r1MLKEM1024 TLS_AES_256_GCM_SHA384" ] && ok "web-crypto-change: ML-KEM-1024 with P-384 alone: $r" ||
    fail "web-crypto-change: SecP384r1MLKEM1024: $r"
r=$(hs -ciphersuites TLS_AES_128_GCM_SHA256)
[ "$r" = refused ] && ok "web-crypto-change: a client with AES-128 alone is refused now" || fail "web-crypto-change: AES-128: $r"

echo "== web-backup-restore"
web web-backup-restore backup
web web-backup-restore change
web web-backup-restore restore
i=0
while kill -0 "$dpid" 2> /dev/null && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
if kill -0 "$dpid" 2> /dev/null; then
    fail "web-backup-restore: the service did not end after the restore"
else
    st=0
    wait "$dpid" || st=$?
    [ "$st" = 0 ] && grep -q "settings restored: starting again" "$W/daemon.log" &&
        [ "$(cat "$W/state/start-reason" 2> /dev/null)" = "after a settings restore" ] &&
        ok "web-backup-restore: the service ended (0) to start again, start-reason written" ||
        fail "web-backup-restore: the service ended with $st: $(tail -n 3 "$W/daemon.log")"
fi
# As S70console's loop: the service started again.
started=$(grep -c " - - the service started: 48 ports on " "$W/state/audit.log")
start_service
i=0
until [ "$(grep -c " - - the service started: 48 ports on " "$W/state/audit.log")" -gt "$started" ] && [ -S "$W/web/web.sock" ] ||
    [ $i -ge 600 ] || ! kill -0 "$dpid" 2> /dev/null; do
    sleep 0.1
    i=$((i + 1))
done
[ -S "$W/web/web.sock" ] && kill -0 "$dpid" 2> /dev/null && ok "web-backup-restore: the service started again" ||
    fail "web-backup-restore: the service did not start again: $(tail -n 5 "$W/daemon.log")"
export E2E_PIDS="con-consoled $dpid lighttpd $lpid"
sync_round
t3=$(sed -n 's/.*"trial": *"\([0-9a-f]*\)".*/\1/p' "$W/state/network.json")
id=""
read -r id dl < "$UR/net-trial" 2> /dev/null || :
[ -n "$t3" ] && [ "$id" = "$t3" ] && [ "$t3" != "$t2" ] && logged "-t console the network change $t3 is applied, on trial for 4 minutes" &&
    ok "web-backup-restore: the backup's network settings applied on trial (a new id, $t3)" ||
    fail "web-backup-restore: the network after the restore: trial '$id', network.json's '$t3'; $(tail -n 3 "$U/syslog")"
[ "$(cat "$W/lt/lighttpd.pid")" = "$lpid" ] || fail "web-backup-restore: lighttpd started again in the restore's first round"
sync_round
logged "-t web a new TLS pair: lighttpd takes it within about a minute" && [ "$(cat "$W/lt/lighttpd.pid")" = "$lpid" ] && kill -0 "$lpid" &&
    cmp -s "$W/lt/cert.pem" "$W/state/tls-cert.pem" &&
    ok "web-backup-restore: the restored TLS pair (the same certificate) given to the running lighttpd once it had stood still a round" ||
    fail "web-backup-restore: lighttpd after the restored pair: $(tail -n 3 "$U/syslog")"
web web-backup-restore after
sync_round
[ ! -e "$UR/net-trial" ] && grep -qF "\"trial\": \"$t3\"" "$UL/network.good.json" &&
    ok "web-backup-restore: root took the confirmation of the restored network settings" ||
    fail "web-backup-restore: after confirming $t3: $(tail -n 3 "$U/syslog")"

echo "== web-cert: con-cert install, taken by the running lighttpd"
# served: the certificate lighttpd gives (SHA-256).
served() { timeout 120 openssl s_client -connect 127.0.0.1:8443 -tls1_3 < /dev/null 2> /dev/null | openssl x509 -noout -fingerprint -sha256 2> /dev/null || :; }
printed() { openssl x509 -in "$1" -noout -fingerprint -sha256; }
ccert() { uenv "$T/usr/sbin/con-consoled" -state "$W/state" cert "$@"; }
newpair() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:"$2" -nodes -days 30 -subj "/CN=$1" -keyout "$U/$1.key" -out "$U/$1.crt" 2> /dev/null; }
newpair cert-one P-384; newpair cert-weak P-256
was=$(served)
if cat "$U/cert-weak.key" "$U/cert-weak.crt" | ccert install > "$U/cert.out" 2>&1; then fail "web-cert: P-256 installed"
else ok "web-cert: P-256 refused: $(cat "$U/cert.out")"; fi
cat "$U/cert-one.key" "$U/cert-one.crt" | ccert install > "$U/cert.out" 2>&1 && ok "web-cert: $(cat "$U/cert.out")" || fail "web-cert: $(cat "$U/cert.out")"
[ "$(stat -c '%a %u %g' "$W/state/tls-key.pem" "$W/state/tls-cert.pem" "$W/state/tls-key.pem.prev" | sort -u)" = "600 101 102" ] ||
    fail "web-cert: the files: $(ls -ln "$W/state")"
sync_round
sync_round
[ "$(stat -c '%a %u %g' "$UR/tls/pem")" = "640 0 103" ] || fail "web-cert: lighttpd's copy: $(ls -ln "$UR/tls")"
# taken FILE: until lighttpd gives FILE's certificate (two of its looks at most), the seconds it took.
taken() { t0=$(date +%s); while [ $(($(date +%s) - t0)) -lt 140 ]; do [ "$(served)" = "$(printed "$1")" ] && { echo $(($(date +%s) - t0)); return 0; }; sleep 2; done; return 1; }
[ "$was" != "$(printed "$U/cert-one.crt")" ] && n=$(taken "$U/cert-one.crt") && [ "$(cat "$W/lt/lighttpd.pid")" = "$lpid" ] && kill -0 "$lpid" &&
    ok "web-cert: lighttpd (the same process) gives the new certificate after $n s" ||
    fail "web-cert: lighttpd does not give the new certificate: $(tail -n 5 "$W/lt/error.log" "$U/syslog")"
# An install cut off between its files: lighttpd keeps the pair it has; started again, it uses
# the pair kept from before the last install.
newpair cert-two P-384
cat "$U/cert-two.key" "$U/cert-two.crt" | ccert install > "$U/cert.out" 2>&1 || fail "web-cert: $(cat "$U/cert.out")"
cat "$U/cert-weak.key" > "$W/state/tls-key.pem"
sync_round
sync_round
i=0
while ! grep -q "continuing to use already-loaded" "$W/lt/error.log" && [ $i -lt 140 ]; do sleep 1; i=$((i + 1)); done
grep -q "continuing to use already-loaded" "$W/lt/error.log" && [ "$(served)" = "$(printed "$U/cert-one.crt")" ] &&
    ok "web-cert: a pair that does not go together: lighttpd goes on with the one it has" ||
    fail "web-cert: a pair that does not go together: $(tail -n 5 "$W/lt/error.log")"
old=$lpid
s60 restart > "$W/lt/s60.out" 2>&1 || :
lpid=$(listening "$old")
[ -n "$lpid" ] && [ "$(served)" = "$(printed "$U/cert-one.crt")" ] && ok "web-cert: started again, lighttpd uses the pair from before" ||
    { fail "web-cert: started again: $(cat "$W/lt/s60.out")"; lpid=$old; }
cat "$U/cert-two.key" "$U/cert-two.crt" | ccert install > "$U/cert.out" 2>&1 || fail "web-cert: $(cat "$U/cert.out")"
old=$lpid
s60 restart > "$W/lt/s60.out" 2>&1 || :
lpid=$(listening "$old")
[ -n "$lpid" ] && [ "$(served)" = "$(printed "$U/cert-two.crt")" ] || { fail "web-cert: the last pair: $(cat "$W/lt/s60.out")"; lpid=$old; }
cp "$W/state/tls-cert.pem" "$W/lt/cert.pem"
export E2E_PIDS="con-consoled $dpid lighttpd $lpid"

echo "== the memory of this plan's parts (spec §5.6)"
web web-memory-restore
# The openssl runs of a restore's certificate check (settings.c run_openssl's two commands, one
# after the other) with the image's openssl, on the unit's pair as DER (as the restore gives it).
openssl x509 -in "$W/state/tls-cert.pem" -outform DER -out "$U/cert.der" &&
    openssl pkey -in "$W/state/tls-key.pem" -outform DER -out "$U/key.der" || fail "the pair as DER"
uenv "$py" -I "$W/h.py" peak memory-openssl "openssl x509 -pubkey (a restore's certificate)" "$U/pub-cert" \
    "$py" -I "$W/nothp.py" "$T/usr/bin/openssl" x509 -inform DER -in "$U/cert.der" -noout -pubkey || fail "memory-openssl: x509"
uenv "$py" -I "$W/h.py" peak memory-openssl "openssl pkey -pubout (its key)" "$U/pub-key" \
    "$py" -I "$W/nothp.py" "$T/usr/bin/openssl" pkey -inform DER -in "$U/key.der" -pubout -passin pass: || fail "memory-openssl: pkey"
grep -q "BEGIN PUBLIC KEY" "$U/pub-cert" && cmp -s "$U/pub-cert" "$U/pub-key" &&
    ok "memory-openssl: the image's openssl gives the certificate's and the key's public key alike (the restore's check)" ||
    fail "memory-openssl: $(cat "$U/pub-cert" "$U/pub-key")"
uenv "$py" -I "$W/h.py" peak memory-lighttpd-check "lighttpd -tt (a crypto change's check)" "$U/tt.out" \
    "$py" -I "$W/nothp.py" "$T/usr/sbin/lighttpd" -tt -f "$W/lt/lighttpd.conf" || fail "memory-lighttpd-check: $(cat "$U/tt.out")"
uenv "$py" -I "$W/h.py" peak memory-root-half "sshd -t (a crypto change's check of the SSH lines)" "$U/sshd-t.out" \
    "$py" -I "$W/nothp.py" "$W/bin/sshd" -t -f "$U/sshd_config" || fail "memory-root-half: sshd -t: $(cat "$U/sshd-t.out")"
mkdir -p "$U/nf"
uenv "$py" -I "$W/h.py" peak memory-root-half "con-consoled network-files (a network change's files)" "$U/nf.out" \
    "$py" -I "$W/nothp.py" "$T/usr/sbin/con-consoled" -state "$W/state" network-files "$UL/network.good.json" "$U/nf" ||
    fail "memory-root-half: network-files: $(cat "$U/nf.out")"
python3 -I "$W/h.py" mem memory-daemons "udhcpd (the emergency port, after the changes)" "$(daemon "$UR/udhcpd-eth1.pid" udhcpd)" \
    "ntpd" "$(daemon "$UR/ntpd.pid" ntpd)" || fail "memory-daemons"
kill -0 "$lpid" 2> /dev/null || fail "lighttpd ended during the test: $(cat "$W/lt/error.log")"

echo "== root's password"
printf 'n3w-pass-word\n' | acc passwd root > "$W/passwd.log" 2>&1 || fail "passwd root: $(cat "$W/passwd.log")"
grep -qx "password set for root" "$W/passwd.log" && ok "passwd root: password set for root" || fail "passwd root: $(cat "$W/passwd.log")"
python3 -I -c 'import json,sys
u = {x["name"]: x for x in json.load(open(sys.argv[1]))["users"]}
sys.exit(0 if not u["root"].get("must_change") and u["root"].get("uid", 0) == 0 and u["root"]["role"] == "admin" else 1)' \
    "$W/state/users.json" && ok "passwd root: root is still uid 0, admin, not must_change" || fail "passwd root: $(cat "$W/state/users.json")"
[ "$(stat -c %u "$W/state/users.json")" = 101 ] && ok "users.json is still consoled's" || fail "users.json's owner: $(stat -c %u "$W/state/users.json")"
case "$(awk -F: '$1 == "root" { print $2 }' "$W/acc/shadow")" in
'$6$'*) ok "accounts: root's new hash" ;;
*) fail "accounts after passwd: $(grep '^root:' "$W/acc/shadow")" ;;
esac
r=$(pam root n3w-pass-word)
[ "$r" = OK ] && ok "PAM: root's new password: OK" || fail "PAM: root's new password: $r"
# The service reads the changed file at the next lookup: og-alice still gets in.
: > "$W/a2.out"
chmod 0666 "$W/a2.out"
as 2001 python3 -I "$W/h.py" attach "$sock" 2 "$W/a2.out" 2 || :
[ "$(head -n 1 "$W/a2.out")" = "OK port-02" ] && ok "after con-consoled passwd: og-alice still attaches" ||
    fail "after passwd: $(head -c 60 "$W/a2.out")"

echo "== ssh-gate-cap"
# The gate runs as on the unit: the image's BusyBox sh under qemu-user, and the programs it
# starts (cat, tr, awk, the stand-ins for logger and sshd, which are BusyBox sh scripts
# too) are the image's ARM programs, which the kernel hands to qemu-arm through the VM's
# binfmt_misc entry, with QEMU_LD_PREFIX and QEMU_CPU (ti925t) from the environment. Without
# that entry the gate's own sh still runs under qemu, and its children are the VM's.
gsh=/bin/sh
[ "$binfmt" = yes ] && gsh=$T/bin/sh
gpath=$W/gate/bin:/usr/bin:/bin
[ "$binfmt" = yes ] && gpath=$W/gate/bin:$T/bin:$T/usr/bin:$T/sbin:$T/usr/sbin
mkdir -p "$W/gate/bin" "$W/gate/net"
printf '#!%s\necho "sshd $*" >> "%s/gate/calls"\n' "$gsh" "$W" > "$W/gate/bin/sshd"
printf '#!%s\necho "logger $*" >> "%s/gate/calls"\nuname -m > "%s/gate/machine"\n' "$gsh" "$W" "$W" > "$W/gate/bin/logger"
chmod +x "$W/gate/bin/sshd" "$W/gate/bin/logger"
mkdir -p "$W/gate/proc/self/fd"
ln -s 'socket:[500]' "$W/gate/proc/self/fd/0"
# tables N: this connection (inode 500), N sessions the gate has let through before, and one
# connection that does not count.
tables() {
    rm -rf "$W/gate/wait"
    mkdir "$W/gate/wait"
    {
        echo '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
        echo '   0: 0100000A:0016 0200000A:C001 01 00000000:00000000 00:00000000 00000000     0        0 1 1 0 20 4 30 10 -1'
        echo '   1: 0100000A:0BB9 0200000A:C002 01 00000000:00000000 00:00000000 00000000     0        0 500 1 0 20 4 30 10 -1'
        i=0
        while [ $i -lt "$1" ]; do
            n=$((1000 + i))
            mkdir -p "$W/gate/proc/$n"
            printf 'sshd-session: root [postauth]\0' > "$W/gate/proc/$n/cmdline"
            echo "$n 0200000A in" > "$W/gate/wait/$n"
            echo "   $((i + 2)): 0100000A:0BB9 0200000A:C1$((10 + i)) 01 00000000:00000000 00:00000000 00000000     0        0 $n 1 0 20 4 30 10 -1"
            i=$((i + 1))
        done
    } > "$W/gate/net/tcp"
    echo '  sl  local_address                         remote_address                        st' > "$W/gate/net/tcp6"
}
gate() {
    : > "$W/gate/calls"
    env -u CON_NG_SSH_MAX PATH="$gpath" QEMU_LD_PREFIX="$T" QEMU_CPU=ti925t CON_NG_SSHD="$W/gate/bin/sshd" \
        CON_NG_PROC_NET="$W/gate/net" CON_NG_PROC="$W/gate/proc" CON_NG_SSH_WAIT="$W/gate/wait" CON_NG_SSH_PASSWORDS="$W/gate/none" \
        CON_NG_MEMINFO="$W/gate/meminfo" CON_NG_SSH_LOCK="$W/gate/lock" \
        "$qemu" -cpu ti925t -L "$T" -E LD_PRELOAD="$novdso" "$T/bin/sh" "$T/usr/lib/con-ng/ssh-gate" "$1" \
        > "$W/gate/out" 2> "$W/gate/err"
}
qemu=$(command -v "$QEMU")
if [ "$binfmt" = yes ]; then
    ok "ssh-gate runs in the image's sh, its programs the image's (binfmt_misc)"
else
    echo "SKIP: ssh-gate's children as the image's programs: the VM has no binfmt_misc entry for qemu-arm" \
        "(the gate's own sh runs under qemu, its children are the VM's)"
fi
echo 'MemAvailable:      20000 kB' > "$W/gate/meminfo"
tables 8
gate 1 || fail "ssh-gate refusing: exit $?"
printf 'con-ng: at most 8 SSH sessions to the ports at once\r\n' > "$W/gate/want"
cmp -s "$W/gate/out" "$W/gate/want" && ok "ssh-gate-cap: the ninth gets the line" ||
    fail "ssh-gate-cap: wrote $(od -c "$W/gate/out" | head -3)"
grep -q "^logger -t ssh-gate refused a connection to the device ports' SSH: 9 open, at most 8$" "$W/gate/calls" &&
    ok "ssh-gate-cap: logged" || fail "ssh-gate-cap: calls: $(cat "$W/gate/calls")"
grep -q '^sshd' "$W/gate/calls" && fail "ssh-gate-cap: started sshd for the ninth" || ok "ssh-gate-cap: no sshd for the ninth"
tables 7
gate 2 || fail "ssh-gate letting through: exit $?"
grep -qx "sshd -i -f /etc/ssh/sshd_config_ports -o PasswordAuthentication=no -o ForceCommand /usr/bin/con-attach -no-leave 2" "$W/gate/calls" &&
    ok "ssh-gate: the eighth goes to sshd for port 2" || fail "ssh-gate with 8: $(cat "$W/gate/calls")"
[ -s "$W/gate/out" ] && fail "ssh-gate with 8 wrote to the connection: $(cat "$W/gate/out")"
if [ "$binfmt" = yes ]; then
    grep -q . "$W/gate/err" && fail "ssh-gate's errors: $(cat "$W/gate/err")"
    case "$(cat "$W/gate/machine" 2> /dev/null)" in
    # qemu-arm names a ti925t "armv5tel" (its default CPU "armv7l"): QEMU_CPU reached them.
    armv5tel) ok "ssh-gate's programs ran as the ti925t ($(cat "$W/gate/machine"))" ;;
    *) fail "ssh-gate's programs ran as $(cat "$W/gate/machine" 2> /dev/null)" ;;
    esac
fi

echo "== SIGTERM"
send 2 'pending-tail'
f=
i=0
while [ $i -lt 100 ]; do
    f=$(logfile 2)
    [ -n "$f" ] && grep -qF pending-tail "$f" && break
    sleep 0.1
    i=$((i + 1))
done
if [ -n "$f" ] && grep -qF pending-tail "$f"; then
    [ "$(tail -c 1 "$f" | od -An -c | tr -d ' ')" = '\n' ] && fail "the line was ended before SIGTERM (cannot tell the flush)"
else
    fail "port 2's log has no pending-tail before SIGTERM"
fi
kill -TERM "$dpid"
st=0
wait "$dpid" || st=$?
dp=$dpid
dpid=""
[ "$st" = 0 ] && ok "SIGTERM: the service ended with 0" || fail "SIGTERM: exit $st: $(tail -n 5 "$W/daemon.log")"
f=$(logfile 2)
if [ -n "$f" ] && tail -n 1 "$f" | grep -qE '^[0-9]{2}:[0-9]{2}:[0-9]{2} pending-tail$' &&
    [ "$(tail -c 1 "$f" | od -An -c | tr -d ' ')" = '\n' ]; then
    ok "SIGTERM: the pending port-log line was written and ended"
else
    fail "SIGTERM: port 2's log ends: $(tail -c 60 "$f" 2> /dev/null | od -c | tail -4)"
fi
[ ! -e "$sock" ] && [ ! -e "$W/state/pam.sock" ] && [ ! -e "$W/web/web.sock" ] && ok "SIGTERM: the sockets are gone" ||
    fail "SIGTERM: a socket is left"
kill -0 "$dp" 2> /dev/null && fail "the service is still there"
grep -E 'Sanitizer|runtime error|Segmentation|Aborted' "$W/daemon.log" && fail "the service's log has errors"

echo "--- the service's log"
cat "$W/daemon.log"
if [ -s "$W/lt/error.log" ]; then
    echo "--- lighttpd's log"
    cat "$W/lt/error.log"
fi
echo "---"
if [ "$failures" -gt 0 ]; then
    echo "test_e2e: $failures failure(s)"
    exit 1
fi
echo "test_e2e: all passed"
