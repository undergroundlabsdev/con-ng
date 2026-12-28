#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# An ordinary start on a copy of the settings changes none of them by itself: else con-usb would
# note a change nobody made, and logins would be refused later for nothing. The image's own
# S40network, S50sshd, S60lighttpd and S70console with console-sync, net-apply and the real
# con-consoled (built here), twice, on settings that con-usb put in place from a copy; con-usb looks
# for a change every second meanwhile. In user, mount, network and pid namespaces of its own: no
# root needed, and nothing listens outside of them. The servers and clients of other packages
# (sshd, lighttpd, inetd, udhcpc, udhcpd, ntpd) are stand-ins; none of them writes to the settings.
# Run from the repository root; CON_NG_TEST_SECONDS: how long (default 25).
set -u
SECS=${CON_NG_TEST_SECONDS:-25}
if [ "${1:-}" != inside ]; then
    unshare -Urmnup --fork --map-auto true 2> /dev/null || { echo "SKIP: test_start_on_copy: no user namespaces here"; exit 0; }
    exec timeout -k 5 $((SECS + 240)) unshare -Urmnup --fork --kill-child --map-auto --mount-proc --propagation private sh "$0" inside
fi
O=$PWD/br-external/board/opengear-im42xx/rootfs-overlay
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
T=$(mktemp -d /tmp/start-on-copy.XXXXXX) && [ -d "$T" ] || exit 2
chmod 755 "$T"
trap 'umount "$T/accounts" "$T/run/uplink" "$T/run/usb/uplink" 2> /dev/null; rm -rf "${T:?}"' EXIT
mkdir -p "$T/bin" "$T/run/usb" "$T/etc" "$T/accounts" "$T/sys/mtd3" "$T/sys/mtd5" "$T/mtd" "$T/set" "$T/public"
make -s -C console-c BUILD="$T/build" -j"$(nproc)" "$T/build/con-consoled" "$T/build/con-second" "$T/build/uplink-files" > "$T/build.out" 2>&1 ||
    { echo "FAIL: the build: $(tail -n 5 "$T/build.out")"; exit 1; }
cp -r console/internal/web/static "$T/web" && cp -r console/internal/web/templates console/internal/webterm/term "$T/web/" || exit 2
chmod -R a+rX "$T/build" "$T/web"
# the unit's accounts, over the machine's in this namespace only
{ grep '^root:' /etc/passwd; echo 'consoled:x:101:102::/:/bin/false'; echo 'lighttpd:x:103:103::/:/bin/false'; echo 'uplink:x:104:104::/:/bin/false'; } > "$T/etc/passwd"
{ grep '^root:' /etc/group; echo 'console:x:102:'; echo 'lighttpd:x:103:'; echo 'uplink:x:104:'; echo 'dialout:x:18:consoled'; } > "$T/etc/group"
mount --bind "$T/etc/passwd" /etc/passwd && mount --bind "$T/etc/group" /etc/group || exit 2
# the boot record's flash
echo con-ng-image > "$T/sys/mtd3/name"; echo 2359296 > "$T/sys/mtd3/offset"; echo 13893632 > "$T/sys/mtd3/size"; echo 131072 > "$T/sys/mtd3/erasesize"
echo con-ng-bootrec > "$T/sys/mtd5/name"; echo 16515072 > "$T/sys/mtd5/offset"; echo 131072 > "$T/sys/mtd5/size"; echo 131072 > "$T/sys/mtd5/erasesize"
python3 - "$T" << 'PY' || exit 2 # (a small image at its start: the record is written only after one)
import os, struct, sys
def image(version, n):
    p = os.urandom(n)
    k = 0x800 + 4096
    s = bytearray(0x800)
    struct.pack_into("<9I", s, 0, 0xEA00002A, 0x42534E43, 0x01000000, 0x00800000, 0x800, 0x03FFE000, k, 0x01800000, 3)
    s[84:84 + len(version)] = version
    z = bytearray(os.urandom(4096)); struct.pack_into("<3I", z, 0x24, 0x016F2818, 0, 4096)
    return b"\x45\x3d\xcd\x28" + struct.pack("<I", 8 + n) + p + bytes(s) + bytes(z)
one = image(b"con-ng one", 4000)
open(sys.argv[1] + "/mtd/mtd3", "wb").write(one + b"\xff" * (13893632 - len(one)))
open(sys.argv[1] + "/mtd/mtd5", "wb").write(b"\xff" * 131072)
PY
stub() { printf '#!/bin/sh\n%s\n' "$2" > "$T/bin/$1"; chmod 755 "$T/bin/$1"; }
stub setuidgid '[ "$1" = consoled ] || exit 111
shift
exec setpriv --reuid=101 --regid=102 --clear-groups --no-new-privs "$@"'
stub logger "case \"\$*\" in '-t consoled') exec cat >> $T/log ;; esac; echo \"\$*\" >> $T/log"
stub con-second "exec env CON_NG_SYS_MTD=$T/sys CON_NG_DEV=$T/mtd $T/build/con-second \"\$@\""
for n in sshd lighttpd inetd killall hwclock; do stub $n "echo \"$n \$*\" >> $T/calls"; done
for n in udhcpd ntpd; do stub $n "echo \"$n \$*\" >> $T/calls; exec sleep 100000"; done
stub udhcpc "echo \"udhcpc \$*\" >> $T/calls
i=eth0; s=; while [ \$# -gt 0 ]; do case \"\$1\" in -i) i=\$2 ;; -s) s=\$2 ;; esac; shift; done
export interface=\$i ip=192.0.2.100 mask=24 subnet=255.255.255.0 router=192.0.2.1 dns=192.0.2.1 lease=8 serverid=192.0.2.1
w=bound; while [ -n \"\$s\" ]; do \"\$s\" \$w; w=renew; sleep 4; done"
# con-uplink: runs as its account until it is ended, and what mothership sends comes every 3 s
printf '#!/bin/sh\nn=0\nwhile :; do n=$((n + 1)); echo $n > "$2/.db" && mv "$2/.db" "$2/mothership-db.json"; sleep 3; done\n' > "$T/link.sh"; chmod 755 "$T/link.sh"
stub con-uplink "echo \"con-uplink \$*\" >> $T/calls
exec setpriv --reuid=104 --regid=104 --clear-groups --no-new-privs /bin/sh $T/link.sh \"\$@\""
ip link set lo up; ip link add eth0 type dummy && ip link add eth1 type dummy || exit 2
SET=$T/set
E() {
    env PATH="$T/bin:$PATH" CON_NG_SETTINGS_DIR="$SET" CON_NG_STATE_DIR="$SET/console" CON_NG_LOGS_DIR="$SET/logs" CON_NG_RUN="$T/run" \
        CON_NG_SSH_KEYDIR="$SET/ssh" CON_NG_HOSTKEY="$SET/ssh/ssh_host_ed25519_key" CON_NG_ROOT_HASH="$SET/root.hash" \
        CON_NG_NET_GOOD="$SET/network.good.json" CON_NG_SEED_DIR="$SET/seedrng" CON_NG_CONSOLED="$T/build/con-consoled" \
        CON_NG_SECOND="$T/bin/con-second" CON_NG_CONSOLE="$T/console" CON_NG_UPLINK_FILES="$T/build/uplink-files" CON_NG_UPLINK="$T/bin/con-uplink" CON_NG_UPLINK_DIR="$SET/uplink" CON_NG_PUBLIC_DIRS="$T/public" CON_NG_LOGGER="$T/bin/logger" \
        CON_NG_FOLDER_LIB="$O/usr/lib/con-ng/consoled-folder" CON_NG_NET_APPLY="$O/usr/lib/con-ng/net-apply" \
        CON_NG_DHCP_SCRIPT="$O/usr/lib/con-ng/dhcp-script" CON_NG_CONSOLE_SYNC="$O/usr/lib/con-ng/console-sync" CON_NG_RESOLV="$T/etc/resolv.conf" \
        CON_NG_SSHD="$T/bin/sshd" CON_NG_SSHD_PID="$T/run/sshd.pid" CON_NG_SSHD_CONFIGS="$T/etc/sshd_config" CON_NG_SSD="$T/bin/killall" \
        CON_NG_KILLALL="$T/bin/killall" CON_NG_LIGHTTPD="$T/bin/lighttpd" CON_NG_LIGHTTPD_CONF="$T/etc/lighttpd.conf" CON_NG_LIGHTTPD_PID="$T/run/lighttpd.pid" \
        CON_NG_S60="$O/etc/init.d/S60lighttpd" CON_NG_S60LIGHTTPD="$O/etc/init.d/S60lighttpd" CON_NG_INETD="$T/bin/inetd" CON_NG_INETD_IMAGE="$O/etc/inetd.conf" \
        CON_NG_ACCOUNTS_MNT="$T/accounts" CON_NG_PORTS="$T/tty%d" CON_NG_WEB_FILES="$T/web" "$@"
}
u() { E sh -c 'set -- --lib; . "$0"; '"$1" "$O/usr/sbin/con-usb"; }
changed() { "$T/bin/con-second" show | grep '^changed='; }
list() { ( cd "$SET" && find . -path ./logs -prune -o -type f -exec sha256sum {} + -o -type d -print; find . -path ./logs -prune -o -exec stat -c '%a %u %g %n' {} + ) | sort; }
start() { for s in S40network S50sshd S60lighttpd S70console; do E sh "$O/etc/init.d/$s" start > "$T/out.$s" 2>&1 < /dev/null || fail "$s: $(cat "$T/out.$s")"; done; }
up() { i=0; while [ ! -S "$T/run/web/web.sock" ] && [ $i -lt 60 ]; do sleep 0.5; i=$((i + 1)); done; [ -S "$T/run/web/web.sock" ] || fail "$1: the service is not there: $(tail -n 5 "$T/log")"; }

start; up "the first start"; sleep 5
for f in console/users.json console/tls-key.pem ssh/ssh_host_ed25519_key; do [ -s "$SET/$f" ] || fail "the first start made no $f: $(cat "$T/log")"; done
for s in S70console S60lighttpd S40network; do E timeout 60 sh "$O/etc/init.d/$s" stop > /dev/null 2>&1; done
rm -f "$T/run/web/web.sock"
# settings of every kind, as somebody has made them: alert texts on a port and on a system, a port's
# speed, the front panel; the systems without their logins, as every copy is; a held log
cat > "$SET/console/ports.json" << 'J'
{"ports":[{"n":1,"name":"rtr-a","line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},"alerts":["PANIC","%SYS-2-"]},
{"n":2,"name":"sw","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},"ssh_port":2222,"log_off":true}]}
J
echo '{"systems":[{"n":101,"name":"core","host":"192.0.2.1","tcp_port":22,"username":"admin","alerts":["<up>"]}]}' > "$SET/console/systems.json"
cat > "$SET/console/usb-consoles.json" << 'J'
{"ports":[{"n":201,"what":"FTDI cable","cable":true,"id":{"vendor":"0403","product":"6001","serial":"","path":"1-1.4","iface":"00"},"by":"socket",
"name":"fw","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},"alerts":["PANIC"]}]}
J
echo '{"held":[202]}' > "$SET/console/usb-logs-held.json"
echo '{"factory_reset":false,"reset_users":false}' > "$SET/console/front-panel.json"
echo '{"held":[102]}' > "$SET/console/system-logs-held.json"
for f in ports systems usb-consoles front-panel system-logs-held usb-logs-held; do chown consoled:console "$SET/console/$f.json"; chmod 600 "$SET/console/$f.json"; done
# port 1 talks, and says what is waited for every 2 s: alerts are raised and recorded meanwhile
python3 - "$T/tty0" << 'PY' &
import os, sys, time, tty
m, s = os.openpty(); tty.setraw(s); os.chmod(os.ttyname(s), 0o666); os.symlink(os.ttyname(s), sys.argv[1])
os.set_blocking(m, False)
while True:
    for x in (b"all is well\r\n", b"kernel PANIC: here\r\n"):
        try: os.write(m, x); os.read(m, 4096)
        except BlockingIOError: pass
    time.sleep(2)
PY
# the service has run with them, as on every unit whose drive has a copy: it gave the systems and the USB consoles
# their permanent numbers, once. What it recorded meanwhile goes: the start on the copy has to raise its own alert
start; up "the start that numbers the systems"; sleep 3
for s in S70console S60lighttpd S40network; do E timeout 60 sh "$O/etc/init.d/$s" stop > /dev/null 2>&1; done
rm -rf "$T/run/web/web.sock" "$SET/logs/port-01"; : > "$SET/console/audit.log"; : > "$T/log"
for f in systems usb-consoles; do grep -q '"n": *[12]01' "$SET/console/$f.json" && [ -s "$SET/console/$f-ids.json" ] || fail "no permanent numbers: $f"; done
# joined to a mothership
for f in mothership-key.pem mothership-cert.pem mothership-ca.pem mothership.json; do echo "$f" | E "$T/build/uplink-files" put "$SET/uplink" $f || fail "the enrolment: $f"; done
E "$T/build/con-consoled" -state "$SET/console" joined || fail "the enrolment's record"
echo '{"hostname":"con-ng","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}},"ntp":["192.0.2.1"]}' > "$SET/network.good.json"
chmod 600 "$SET/network.good.json"
# a copy, put in place as con-usb does when the flash's settings cannot be read
u 'book .settings-gen 0; settings_id > /dev/null; pack "$RUN/c.tar" && put_in_place "$SETTINGS" "$RUN/c.tar"' || fail "the copy was not put in place"
u 's=$(contents use); book .settings-base "${s% *}"; echo "copy 1" > "$SOURCE"; echo "${s% *}" > "$RUN/settings-s"'
[ "$(changed)" = changed=no ] || fail "before the start: $(changed)"
[ "$(cat "$SET/uplink/mothership-key.pem")" = mothership-key.pem ] && [ "$(stat -c '%a %u' "$SET/uplink" "$SET/uplink/mothership-key.pem" | tr '\n' ' ')" = "710 104 600 104 " ] || fail "the enrolment in the copy: $(ls -la "$SET/uplink")"
list > "$T/l1"; : > "$T/calls"
start; up "the start on the copy"
n=0
while [ $n -lt "$SECS" ]; do
    sleep 1; n=$((n + 1)); u note_change
    [ "$(changed)" = changed=no ] || { list > "$T/l2"; fail "after $n s a change is noted that nobody made: $(changed) $(diff "$T/l1" "$T/l2")"; break; }
done
list > "$T/l2"
diff "$T/l1" "$T/l2" > "$T/diff" || echo "note: differences that are no change of the settings: $(cat "$T/diff")"
for c in udhcpc udhcpd ntpd lighttpd inetd; do grep -q "^$c " "$T/calls" || fail "$c was not started: $(cat "$T/calls")"; done
ps -eo args | grep -q "[c]on-consoled -state" && ps -eo args | grep -q "[c]onsole-sync" || fail "the service or console-sync does not run at the end"
grep -q "^con-uplink -state $SET/uplink " "$T/calls" && [ "$(ps -eo args | grep -c "[l]ink.sh -state")" = 1 ] || fail "not one link to mothership: $(ps -eo args | grep "[l]ink.sh"; tail -n 20 "$T/calls")"
grep -q "[0-9]" "$SET/uplink/mothership-db.json" || fail "nothing came from mothership: the check above says little"
grep -q "ALERT.*PANIC" "$SET/console/audit.log" || fail "no alert was raised: $(tail -n 5 "$SET/console/audit.log" "$T/log")"
grep -q "all is well" "$SET"/logs/port-01/*.log || fail "port 1 was not logged"
u notes; grep -q "enter them again" "$T/run/status-notes" || fail "the systems' logins are not asked for: $(cat "$T/run/status-notes")"
# the check would see one
echo x > "$SET/root.hash"; u note_change
[ "$(changed)" = changed=1 ] || fail "a real change is not noted: $(changed)"

[ $failures = 0 ] && echo "test_start_on_copy: all passed ($n s)" || { echo "test_start_on_copy: $failures failure(s)"; exit 1; }
