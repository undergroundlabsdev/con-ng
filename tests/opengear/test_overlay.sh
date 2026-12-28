#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the Opengear image's plumbing (br-external/board/opengear-im42xx), on the
# workstation with stand-ins for the programs: every script parses (sh and dash); ssh-gate's
# cap of 8 and its line; ports-shell; con-reset, alone; S40network (the good settings or the
# defaults through net-apply, the factory addresses when they cannot be made) and the DHCP script;
# S50sshd's host key; console-sync's users, notice, listeners and removed users (its network:
# test_console_sync.sh); S70console's
# start and stop, the web socket's folder and lighttpd started again once the socket is
# there (the S60/S70 order), con-uplink run while the unit is enrolled; S60lighttpd's TLS pair, lighttpd.conf's settings, the lighttpd account and
# packages, post-build.sh's removal of the package's S50lighttpd; the SSH servers' settings;
# inetd.conf, securetty and the accounts base.
# Run from the repository root.
set -u
B=$PWD/br-external/board/opengear-im42xx
O=$B/rootfs-overlay
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
sleeper=""
trap '[ -z "$sleeper" ] || kill $sleeper 2> /dev/null; kill -9 $(cat "$T/stand-ins" 2> /dev/null) 2> /dev/null; find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
calls() { cat "$T/calls" 2> /dev/null; }
mkdir -p "$T/bin"
# rec NAME [CODE]: a stand-in that records its arguments in calls (and exits CODE).
rec() { printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit %s\n' "$1" "$T" "${2:-0}" > "$T/bin/$1"; chmod +x "$T/bin/$1"; }

# No function of a script has the name of a command (BusyBox's applets and a few more): a line that
# means the program would call the function instead. con-flash's install() once called itself that
# way, and wrote the flash again and again. FUNCTIONS_OK: script:function, each looked at: only
# ever meant as the function.
COMMANDS=" $(echo $(cat << 'EOF'
acpid addgroup adduser adjtimex ar arch arp arping ascii ash awk base64 basename bc beep blkdiscard blkid
blockdev brctl bunzip2 bzcat bzip2 cal cat chat chgrp chmod chown chpasswd chroot chrt chvt cksum clear cmp
comm cp cpio crc32 crond crontab cttyhack cut date dc dd deallocvt delgroup deluser depmod devmem df dhcprelay
diff dirname dmesg dnsd dnsdomainname dos2unix dpkg du dumpkmap dumpleases echo ed egrep eject env envdir
expand expr factor fallocate false fatattr fdisk fgrep find findfs flash_eraseall flash_lock flash_unlock
flashcp flock fold free freeramdisk fsfreeze fstrim fsync ftpd ftpget ftpput fuser getfattr getopt getty grep
groups gunzip gzip halt hdparm head hexdump hostid hostname httpd hwclock i2cdetect i2cdump i2cget i2cset
i2ctransfer id ifconfig ifdown ifup inetd init insmod install ionice iostat ip ipcalc join kill killall klogd
last less link linux32 linux64 linuxrc ln loadfont loadkmap logger login logname logread losetup ls lsmod lsof
lspci lsscsi lsusb lzcat lzma lzop man md5sum mdev mesg microcom mim mkdir mkdosfs mke2fs mkfifo mknod
mkpasswd mkswap mktemp modinfo modprobe more mount mountpoint mpstat mt mv nameif nanddump nandwrite nc
netstat nice nl nmeter nohup nologin nproc nsenter nslookup ntpd nuke od openvt partprobe passwd paste patch
pgrep pidof ping ping6 pivot_root pkill pmap poweroff printf ps pstree pwd rdate readlink realpath reboot
renice reset resume rev rm rmdir rmmod route rpm rpm2cpio runlevel rx script sed seedrng seq setkeycodes
setpriv setserial setsid setuidgid sh sha1sum sha256sum sha3sum sha512sum showkey shred shuf sleep smemcap
softlimit sort split ssl_client stat strings stty su sulogin sum sv svc svok swapoff swapon switch_root sync
sysctl syslogd tac tail tar taskset tc tcpsvd tee telnet test tftp tftpd time timeout top touch tr traceroute
traceroute6 true truncate ts tsort tty tunctl ubirename udhcpc udhcpc6 udhcpd udpsvd uevent umount uname
uncompress unexpand uniq unix2dos unlink unlzma unshare unxz unzip uptime users usleep uudecode uuencode
vconfig vi volname w wall watch watchdog wc wget which who whoami whois xargs xxd xz xzcat yes zcat
EOF
)) "
FUNCTIONS_OK=" S70console:who console-sync:users "
for f in "$O/usr/lib/con-ng/consoled-folder" $(grep -rlE '^#! ?/bin/(ba)?sh' "$B" "$PWD/br-external/package/openssh-lean"); do
    for n in $(sed -nE 's/^[[:space:]]*(function[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*\(\).*/\2/p' "$f"); do
        case "$FUNCTIONS_OK" in *" ${f##*/}:$n "*) continue ;; esac
        case "$COMMANDS" in *" $n "*) fail "${f#"$B/"}: its function $n() has the name of a command" ;; esac
    done
done
[ "$(echo "$COMMANDS" | grep -c ' install ')" = 1 ] || fail "the list of commands is not read"

scripts="etc/init.d/S12key usr/lib/con-ng/key-form etc/init.d/S00second etc/init.d/S15usb etc/init.d/S98bootconfirm usr/lib/con-ng/boot-confirm usr/lib/con-ng/force-restart usr/sbin/con-usb etc/init.d/S01rtc etc/init.d/S99watchdog etc/init.d/S40network etc/init.d/S50sshd etc/init.d/S60lighttpd etc/init.d/S70console usr/lib/con-ng/console-sync
usr/lib/con-ng/dhcp-script usr/lib/con-ng/net-apply usr/lib/con-ng/ports-shell usr/lib/con-ng/recovery-store usr/lib/con-ng/ssh-gate usr/sbin/con-cert usr/sbin/con-crypto usr/sbin/con-mothership usr/sbin/con-reset usr/sbin/con-tftp usr/sbin/con-users"
for f in $scripts; do
    [ -x "$O/$f" ] || fail "$f is not executable"
    sh -n "$O/$f" || fail "$f does not parse (sh)"
    if command -v dash > /dev/null 2>&1; then dash -n "$O/$f" || fail "$f does not parse (dash)"; fi
done
sh -n "$B/post-fakeroot.sh" || fail "post-fakeroot.sh does not parse"

# ---- S01rtc: the clock from the RTC at boot, only from a believable time ----
# The kernel's rtc-ds1307 refuses a read while the M41T11's oscillator is stopped (EINVAL:
# since_epoch cannot be read); a restarted oscillator counts from 2000-01-01. Anything before
# 2026-01-01 is not believed. Messages go to the kernel's log (syslogd is not up yet).
rtc=$O/etc/init.d/S01rtc
mkdir -p "$T/rtc/sys"
touch "$T/rtc/dev"
rtc() { : > "$T/calls"; : > "$T/rtc/kmsg"; env PATH="$T/bin:$PATH" CON_NG_RTC="$T/rtc/dev" CON_NG_RTC_SYSFS="$T/rtc/sys" \
    CON_NG_HWCLOCK="$T/bin/hwclock" CON_NG_KMSG="$T/rtc/kmsg" sh "$rtc" "$@" > "$T/rtc/out" 2>&1; }
kmsg() { grep -qF "$1" "$T/rtc/kmsg"; }
rec hwclock
echo 1797998400 > "$T/rtc/sys/since_epoch"
rtc start
grep -qx "hwclock -s -u -f $T/rtc/dev" "$T/calls" || fail "S01rtc: a good RTC did not set the clock: $(calls)"
kmsg "con-ng rtc: the clock is set from the RTC" || fail "S01rtc: not logged: $(cat "$T/rtc/kmsg")"
grep -q '^<[0-7]>' "$T/rtc/kmsg" || fail "S01rtc: the kernel log line has no level: $(cat "$T/rtc/kmsg")"
echo 946684805 > "$T/rtc/sys/since_epoch"
rtc start
grep -q '^hwclock' "$T/calls" && fail "S01rtc: a time of 2000 set the clock: $(calls)"
kmsg "con-ng rtc: the RTC holds no believable time (946684805 s, before 2026): the clock is not set from it" ||
    fail "S01rtc: a time of 2000 not logged: $(cat "$T/rtc/kmsg")"
echo 'garbage' > "$T/rtc/sys/since_epoch"
rtc start
grep -q '^hwclock' "$T/calls" && fail "S01rtc: garbage set the clock: $(calls)"
kmsg "con-ng rtc: the RTC holds no believable time" || fail "S01rtc: garbage not logged: $(cat "$T/rtc/kmsg")"
rm "$T/rtc/sys/since_epoch"
rtc start
grep -q '^hwclock' "$T/calls" && fail "S01rtc: an unreadable RTC set the clock: $(calls)"
kmsg "con-ng rtc: the RTC's time cannot be read (its oscillator stopped, or it was never set): the clock is not set from it" ||
    fail "S01rtc: an unreadable RTC not logged: $(cat "$T/rtc/kmsg")"
rm "$T/rtc/dev"
rtc start
grep -q '^hwclock' "$T/calls" && fail "S01rtc: no RTC, yet hwclock: $(calls)"
kmsg "con-ng rtc: no RTC" || fail "S01rtc: no RTC not logged: $(cat "$T/rtc/kmsg")"
touch "$T/rtc/dev"; echo 1797998400 > "$T/rtc/sys/since_epoch"
rec hwclock 1
rtc start
kmsg "con-ng rtc: the clock could not be set from the RTC" || fail "S01rtc: a failed hwclock not logged: $(cat "$T/rtc/kmsg")"
rec hwclock
rtc stop
[ -s "$T/calls" ] && fail "S01rtc stop: did something (the RTC is written only by ntpd's events): $(calls)"
rtc start; [ $? = 0 ] || fail "S01rtc: exit status not 0"

# ---- S99watchdog: the KS8695's watchdog (S00second arms it first; its own place is last), fed by BusyBox watchdog ----
# watchdog -F -T 60 -t 10 DEV, in the background through start-stop-daemon (with its pid file:
# this BusyBox writes none itself); the feeder is kept from the OOM killer (oom_score_adj -1000); stop leaves it running (the kernel's
# WATCHDOG_NOWAYOUT keeps the timer armed: a reboot resets through it, a halt resets in 60 s).
wd=$O/etc/init.d/S99watchdog
mkdir -p "$T/wd/proc/4242"
printf '#!/bin/sh\necho "start-stop-daemon $*" >> "%s/calls"\necho 4242 > "%s/wd/watchdog.pid"\nexit 0\n' "$T" "$T" > "$T/bin/ssd"
chmod +x "$T/bin/ssd"
wdrun() { : > "$T/calls"; env PATH="$T/bin:$PATH" CON_NG_WATCHDOG=/sbin/watchdog CON_NG_SSD="$T/bin/ssd" CON_NG_WATCHDOG_DEV="$T/wd/dev" \
    CON_NG_WATCHDOG_PIDFILE="$T/wd/watchdog.pid" CON_NG_PROC="$T/wd/proc" CON_NG_LOGGER="$T/bin/logger" sh "$wd" "$@" > "$T/wd/out" 2>&1; }
touch "$T/wd/dev"
wdrun start
grep -qx "start-stop-daemon --start --background --make-pidfile --pidfile $T/wd/watchdog.pid --exec /sbin/watchdog -- -F -T 60 -t 10 $T/wd/dev" "$T/calls" ||
    fail "S99watchdog: not armed as watchdog -F -T 60 -t 10: $(calls)"
[ "$(cat "$T/wd/proc/4242/oom_score_adj" 2> /dev/null)" = -1000 ] || fail "S99watchdog: the feeder is not kept from the OOM killer"
echo watchdog > "$T/wd/proc/4242/comm" # armed already, by S00second
wdrun start
grep -q '^start-stop-daemon' "$T/calls" && fail "S99watchdog: a second feeder: $(calls)"
echo other > "$T/wd/proc/4242/comm"
wdrun start
grep -q '^start-stop-daemon' "$T/calls" || fail "S99watchdog: another program's pid was taken for the feeder"
rm -f "$T/wd/watchdog.pid" "$T/wd/proc/4242/oom_score_adj"
wdrun stop
[ -s "$T/calls" ] && fail "S99watchdog stop: did something (the feeder must run until the end): $(calls)"
# ... but at shutdown (called by init's rcK) the whole of it gets a limit, then force-restart
printf '#!/bin/sh\necho "force $*" >> "%s/calls"\n' "$T" > "$T/bin/force"; chmod +x "$T/bin/force"
mkdir -p "$T/wd/proc/77"
for c in "/bin/sh /etc/init.d/rcK " "-sh "; do
    printf '%s' "$c" | tr ' ' '\000' > "$T/wd/proc/77/cmdline"
    CON_NG_CALLER=77 CON_NG_FORCE_RESTART="$T/bin/force" CON_NG_SHUTDOWN_LIMIT=1 wdrun stop
    [ ! -s "$T/calls" ] || fail "S99watchdog stop: did not wait for the shutdown: $(calls)"
    sleep 2
    case "$c" in
    *rcK*) grep -qx "force " "$T/calls" || fail "S99watchdog stop at shutdown: no limit: $(calls)" ;;
    *) [ ! -s "$T/calls" ] || fail "S99watchdog stop by hand: a restart: $(calls)" ;;
    esac
done
rm "$T/wd/dev"
wdrun start
grep -q '^start-stop-daemon' "$T/calls" && fail "S99watchdog: started with no device: $(calls)"
grep -q 'no watchdog device' "$T/wd/out" "$T/calls" || fail "S99watchdog: no device not said: $(cat "$T/wd/out") $(calls)"

# ---- ssh-gate ----
gate=$O/usr/lib/con-ng/ssh-gate
rec sshd
rec logger
mkdir -p "$T/net"
head4='  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
line4() { echo "   0: 0100000A:$1 0200000A:BE4C $2 00000000:00000000 00:00000000 00000000     0        0 1 1 0 20 4 30 10 -1"; }
# The gate's own connection is inode 500 (standard input's), from 10.0.0.2.
mkdir -p "$T/proc/self/fd"; ln -s 'socket:[500]' "$T/proc/self/fd/0"
# tables N [ADDRESS TITLE]: N other connections, recorded by the gates that let them through,
# whose processes have that title now (else: logged in), and this one.
tables() {
    rm -rf "$T/wait" "$T"/proc/[1-9]*; mkdir "$T/wait"
    { echo "$head4"; echo "   1: 0100000A:0BB9 0200000A:BE4C 01 00000000:00000000 00:00000000 00000000     0        0 500 1 0 20 4 30 10 -1"
      i=1000; while [ $i -lt $((1000 + $1)) ]; do
          echo "$i ${2:-0200000A} in" > "$T/wait/$i"; mkdir "$T/proc/$i"; printf '%s\0' "${3:-sshd-session: root [postauth]}" > "$T/proc/$i/cmdline"
          echo "   1: 0100000A:0BB9 0200000A:BE4C 01 00000000:00000000 00:00000000 00000000     0        0 $i 1 0 20 4 30 10 -1"
          i=$((i + 1)); done; } > "$T/net/tcp"
    echo "$head4" > "$T/net/tcp6"
}
gate() { : > "$T/calls"; env -u CON_NG_SSH_MAX PATH="$T/bin:$PATH" CON_NG_SSHD="$T/bin/sshd" CON_NG_PROC_NET="$T/net" \
    CON_NG_PROC="$T/proc" CON_NG_SSH_WAIT="$T/wait" CON_NG_SSH_PASSWORDS="$T/ssh-passwords" CON_NG_MEMINFO="$T/meminfo" \
    CON_NG_SSH_LOCK="$T/ssh-gate.lock" timeout "${LIMIT:-60}" sh "$gate" "$1" > "$T/gate.out" 2>&1; }
# has KB: the unit has that much memory available.
has() { printf 'MemTotal:          48000 kB\nMemFree:             900 kB\nMemAvailable:    %s kB\n' "$1" > "$T/meminfo"; }
has 20000
ran() { grep -qx "sshd -i -f /etc/ssh/sshd_config_ports -o PasswordAuthentication=$2 -o ForceCommand /usr/bin/con-attach -no-leave $1" "$T/calls"; }
tables 7; gate 1; ran 1 no || fail "ssh-gate: the eighth connection was not let through: $(calls)"
[ -s "$T/gate.out" ] && fail "ssh-gate: wrote to a connection it let through"
tables 8; gate 1; ran 1 no && fail "ssh-gate: the ninth connection was let through"
printf 'con-ng: at most 8 SSH sessions to the ports at once\r\n' | cmp -s - "$T/gate.out" ||
    fail "ssh-gate: the ninth got $(od -c "$T/gate.out" | head -2)"
grep -qx "logger -t ssh-gate refused a connection to the device ports' SSH: 9 open, at most 8" "$T/calls" ||
    fail "ssh-gate: the refusal was not logged: $(calls)"
# Not logged in: 2 for an address and 6 in all, the last 4 for addresses that have none; who
# comes next waits its turn.
turn() { LIMIT=0.7 gate 1; ! ran 1 no && ! grep -q refused "$T/calls" && grep -qx "500 0200000A waits" "$T"/wait/*; }
W="sshd-session: [accepted]"
tables 1 0200000A "$W"; gate 1; ran 1 no || fail "ssh-gate: the second of an address that logs in: $(calls)"
tables 2 0200000A "$W"; turn || fail "ssh-gate: the third of an address does not wait its turn: $(calls)"
tables 5 0A0A0A0A "$W"; gate 1; ran 1 no || fail "ssh-gate: the last place, for an address that has none: $(calls)"
tables 6 0A0A0A0A "$W"; turn || fail "ssh-gate: a seventh that has not logged in: $(calls)"
echo yes > "$T/ssh-passwords"; tables 1; gate 7; ran 7 yes || fail "ssh-gate: the passwords switch: $(calls)"
gate "7;id"; grep -q '^sshd' "$T/calls" && fail "ssh-gate: a port that is not a number started sshd"
# Short of memory: no SSH server is started, the person is told and the log says so.
grep -q "^low=\${CON_NG_SSH_LOW:-$(sed -n 's/^#define PORTLOG_RAM_GATE_KB //p' console-c/src/portlog.h)}\$" "$gate" ||
    fail "ssh-gate: its mark is not the one at which the port logs give way to sessions (portlog.h)"
tables 1; has 7168; gate 7; ran 7 yes || fail "ssh-gate: refused at the mark: $(calls)"
has 7167; gate 7; grep -q '^sshd' "$T/calls" && fail "ssh-gate: started sshd below the mark"
printf 'con-ng: the unit is short of memory: no new SSH session to a port now\r\n' | cmp -s - "$T/gate.out" ||
    fail "ssh-gate: short of memory, wrote $(od -c "$T/gate.out" | head -3)"
grep -qx "logger -t ssh-gate refused a connection to the device ports' SSH: 7167 kB of memory available, at least 7168 needed" "$T/calls" ||
    fail "ssh-gate: short of memory: not logged: $(calls)"
# It must not stop SSH by itself: what it cannot read lets the connection through.
echo "MemTotal: 48000 kB" > "$T/meminfo"; gate 7; ran 7 yes || fail "ssh-gate: no MemAvailable: $(calls)"
rm -f "$T/meminfo"; gate 7; ran 7 yes || fail "ssh-gate: no meminfo: $(calls)"
# Many at the same moment go one after the other, so that each sees the memory the one before
# has taken: the stand-in for sshd takes 768 kB half a second after its start.
printf '#!/bin/sh\nsleep 0.5\nk=$(awk "/^MemAvailable/ { print \\$2 }" "%s/meminfo")\necho "MemAvailable: $((k - 768)) kB" > "%s/meminfo.$$"; mv "%s/meminfo.$$" "%s/meminfo"\necho started >> "%s/started"\n' \
    "$T" "$T" "$T" "$T" "$T" > "$T/bin/sshd-slow"; chmod +x "$T/bin/sshd-slow"
has 8736; : > "$T/started"; pids=
for i in 1 2 3 4 5 6 7 8; do
    PATH="$T/bin:$PATH" CON_NG_SSHD="$T/bin/sshd-slow" CON_NG_PROC_NET="$T/net" CON_NG_SSH_WAIT="$T/wait" \
        CON_NG_MEMINFO="$T/meminfo" CON_NG_SSH_LOCK="$T/ssh-gate.lock" sh "$gate" 1 > /dev/null 2>&1 & pids="$pids $!"
done
# shellcheck disable=SC2086
wait $pids
[ "$(wc -l < "$T/started")" = 3 ] || fail "ssh-gate: eight at once with room for three: $(wc -l < "$T/started") started"
# The wait keeps nothing of the connection: who reads it sees its end when sshd has ended.
has 20000; s=$(date +%s%N)
PATH="$T/bin:$PATH" CON_NG_SSHD=/bin/true CON_NG_PROC_NET="$T/net" CON_NG_SSH_WAIT="$T/wait" CON_NG_MEMINFO="$T/meminfo" \
    CON_NG_SSH_LOCK="$T/ssh-gate2.lock" sh "$gate" 1 2>&1 | cat
[ $(($(date +%s%N) - s)) -lt 1500000000 ] || fail "ssh-gate: something held the connection after sshd ended"

# ---- ports-shell ----
ps=$O/usr/lib/con-ng/ports-shell
printf '#!/bin/sh\necho "attach $*"\n' > "$T/bin/attach"; chmod +x "$T/bin/attach"
[ "$(CON_NG_ATTACH="$T/bin/attach" sh "$ps" -c "/usr/bin/con-attach 12")" = "attach -no-leave 12" ] || fail "ports-shell: con-attach 12"
[ "$(CON_NG_ATTACH="$T/bin/attach" sh "$ps" -c "/usr/bin/con-attach -ssh")" = "attach -no-leave -ssh" ] || fail "ports-shell: -ssh"
for n in 101 109 110 116 201 209 210 216; do # the defined systems and the USB consoles, as ssh-gate gives them
    [ "$(CON_NG_ATTACH="$T/bin/attach" sh "$ps" -c "/usr/bin/con-attach $n")" = "attach -no-leave $n" ] || fail "ports-shell: con-attach $n"
    [ "$(CON_NG_ATTACH="$T/bin/attach" sh "$ps" -c "/usr/bin/con-attach -no-leave $n")" = "attach -no-leave $n" ] || fail "ports-shell: con-attach -no-leave $n"
done
for n in 0 100 117 120 200 217 220 301 2010 1010 NET-A USB-1 "101 2" "101;id"; do
    [ -z "$(CON_NG_ATTACH="$T/bin/attach" sh "$ps" -c "/usr/bin/con-attach $n" 2> /dev/null)" ] || fail "ports-shell ran con-attach $n"
done
CON_NG_ATTACH="$T/bin/attach" sh "$ps" -c "/bin/sh" > "$T/ps.out" 2>&1 && fail "ports-shell ran /bin/sh"
grep -q "for the device ports only" "$T/ps.out" || fail "ports-shell: no refusal text"

# ---- con-reset ----
export CALLS="$T/calls" CON_NG_UPLINK_FILES="$T/bin/uplink-files" # never the real one: "end" stops every process of an account
cat > "$T/bin/uplink-files" << 'EOF'
#!/bin/sh
# the stand-in: does what is asked the simple way ("end" needs root: test_uplink_account.sh)
echo "files $*" >> "$CALLS"
while [ "${1#-}" != "$1" ]; do shift 2; done
case "$1" in
look) [ -z "${LOOK_FAILS:-}" ] || exit 3; echo "$(du -sk --apparent-size "$2" | cut -f1) $(($(find "$2" | wc -l) - 1))" ;;
tidy) find "$2" -mindepth 1 -maxdepth 1 ! -name mothership.json ! -name 'mothership-*' -exec rm -rf {} + ;;
empty) [ -z "${EMPTY_FAILS:-}" ] || { echo "uplink-files: $2: x stays" >&2; exit 1; }; [ ! -d "$2" ] || find "$2" -mindepth 1 -delete ;;
put) cat > "$2/$3" ;;
esac
EOF
chmod +x "$T/bin/uplink-files"
reset=$O/usr/sbin/con-reset
setup_reset() {
    rm -rf "$T/r"; mkdir -p "$T/r/state" "$T/r/logs/port-01" "$T/r/ssh"
    mkdir -p "$T/r/run/console/systems/101"; echo key > "$T/r/run/console/systems/101/key"
    mkdir -p "$T/r/run/console/offbox"; echo key > "$T/r/run/console/offbox/101-1.key"
    for f in users.json ports.json notice.txt audit.log .hidden systems.json system-keys.json systems-secrets.json system-logs-held.json usb-consoles.json usb-logs-held.json snapshots.json ups.json ups-sealed.json ups-again offbox-backup.json offbox-backup-secret.json offbox-backup-status.json; do echo x > "$T/r/state/$f"; done
    echo log > "$T/r/logs/port-01/2026-12-13.log"
    mkdir -p "$T/r/logs/snapshots/port-01"; echo snap > "$T/r/logs/snapshots/port-01/000001-00000000.snap"
    echo old > "$T/r/ssh/ssh_host_ed25519_key"
    echo hash > "$T/r/root.hash"
    mkdir -p "$T/r/seedrng"; echo seed > "$T/r/seedrng/seed.credit"
    mkdir -p "$T/r/uplink"; for f in mothership.json mothership-key.pem .mothership-key.pem-x; do echo x > "$T/r/uplink/$f"; done
    mkdir -p "$T/r/elsewhere"; echo keep > "$T/r/elsewhere/keep"; ln -s "$T/r/elsewhere" "$T/r/state/link"
    : > "$T/calls"
}
printf '#!/bin/sh\necho "keygen $*" >> "%s/calls"\nwhile [ $# -gt 1 ]; do shift; done\necho new > "$1"; echo pub > "$1.pub"\n' "$T" > "$T/bin/keygen"
chmod +x "$T/bin/keygen"
rec S70console; rec reboot; rec rstore
run_reset() {
    PATH="$T/bin:$PATH" CON_NG_NET_GOOD="$T/r/network.good.json" CON_NG_RUN="$T/r/run" CON_NG_STATE_DIR="$T/r/state" CON_NG_LOGS_DIR="$T/r/logs" CON_NG_SSH_KEYDIR="$T/r/ssh" \
        CON_NG_ROOT_HASH="$T/r/root.hash" CON_NG_S70="$T/bin/S70console" CON_NG_KEYGEN="$T/bin/keygen" \
        CON_NG_SEED_DIR="$T/r/seedrng" CON_NG_UPLINK_DIR="$T/r/uplink" CON_NG_REBOOT="$T/bin/reboot" CON_NG_AS_CONSOLED=1 CON_NG_RECOVERY_STORE="$T/bin/rstore" sh "$reset" "$@"
}
setup_reset
run_reset -y > "$T/reset.out" 2>&1 || fail "con-reset -y: exit $?"
[ -d "$T/r/state" ] && [ -z "$(ls -A "$T/r/state")" ] || fail "con-reset: the state was not emptied: $(ls -A "$T/r/state")"
[ -d "$T/r/logs" ] && [ -z "$(ls -A "$T/r/logs")" ] || fail "con-reset: the port logs were not removed"
[ -e "$T/r/root.hash" ] && fail "con-reset: root.hash is left"
[ -d "$T/r/uplink" ] && [ -z "$(ls -A "$T/r/uplink")" ] || fail "con-reset: the enrolment with a mothership is left: $(ls -A "$T/r/uplink")"
grep -qx "files -limit 60 empty $T/r/uplink" "$T/calls" || fail "con-reset: con-uplink's directory was emptied by root: $(calls)"
[ -d "$T/r/run/console" ] && [ ! -e "$T/r/run/console/systems" ] && [ ! -e "$T/r/run/console/offbox" ] || fail "con-reset: the systems' files in RAM are left"
[ -e "$T/r/seedrng" ] && fail "con-reset: the random seed is left"
[ "$(cat "$T/r/elsewhere/keep" 2> /dev/null)" = keep ] || fail "con-reset followed a link out of the state"
[ "$(cat "$T/r/ssh/ssh_host_ed25519_key" 2> /dev/null)" = new ] || fail "con-reset: no new host key"
[ "$(stat -c %a "$T/r/ssh")" = 700 ] || fail "con-reset: the key's directory is $(stat -c %a "$T/r/ssh")"
[ "$(grep -E '^(S70console stop|rstore wipe|keygen|reboot)' "$T/calls" | cut -d' ' -f1 | tr '\n' ' ')" = "S70console rstore keygen reboot " ] ||
    fail "con-reset: the order (stop, recovery files, key, reboot): $(calls)"
grep -q "^logger -t console factory reset (con-reset)$" "$T/calls" || grep -q "factory reset" "$T/calls" ||
    fail "con-reset: not logged"
grep -q "factory settings: the administrator root, password default" "$T/reset.out" || fail "con-reset: $(cat "$T/reset.out")"
setup_reset
echo no | run_reset > "$T/reset.out" 2>&1 && fail "con-reset: went on without 'reset'"
grep -q "the link to a mothership" "$T/reset.out" && grep -q "policy" "$T/reset.out" || fail "con-reset does not say that the link to a mothership and its policy go: $(cat "$T/reset.out")"
[ -f "$T/r/state/users.json" ] && [ -f "$T/r/root.hash" ] && ! grep -q 'reboot\|S70console' "$T/calls" ||
    fail "con-reset: changed something without 'reset': $(calls)"
echo reset | run_reset > /dev/null 2>&1 || fail "con-reset: 'reset' typed: exit $?"
[ -f "$T/r/state/users.json" ] && fail "con-reset: 'reset' typed, the users are left"
printf '#!/bin/sh\necho "it is still mounted"; exit 1\n' > "$T/bin/rstore"
setup_reset; run_reset -y > "$T/reset.out" 2>&1
grep -q "FILES WERE NOT ERASED: it is still mounted" "$T/reset.out" && grep -q '^reboot' "$T/calls" || fail "con-reset: recovery files not erased: $(cat "$T/reset.out")"
# the flash holds nothing that starts: no reset, as it ends with a restart
: > "$T/r/run/flash-unsure"; : > "$T/calls"; mkdir -p "$T/r/state"; echo x > "$T/r/state/users.json"
run_reset -y > "$T/reset.out" 2>&1 && fail "con-reset, no whole system in the flash: went on"
grep -q "holds no whole system" "$T/reset.out" && [ -f "$T/r/state/users.json" ] && ! grep -q '^reboot' "$T/calls" || fail "con-reset, no whole system in the flash: $(cat "$T/reset.out" "$T/calls")"
rm "$T/r/run/flash-unsure"
run_reset users > /dev/null 2>&1; [ $? = 2 ] || fail "con-reset users: not a usage error"

# ---- S40network and the DHCP script ----
rec udhcpc
cat > "$T/bin/ip" << EOF
#!/bin/sh
echo "ip \$*" >> "$T/calls"
exit 0
EOF
chmod +x "$T/bin/ip"
# con-consoled's network-files, as it makes the defaults (or refuses: T/n/fail); net-apply,
# which takes the directory it is given as the files in force.
cat > "$T/bin/consoled40" << EOF
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
[ "\$3" = network-files ] || exit 1
[ -f "$T/n/fail" ] && { echo "the state directory: stat x: no such file" >&2; exit 1; }
printf 'mode=both\naddress=192.168.0.1/24\nv6=auto\naccept_ra=yes\n' > "\$5/eth0"
printf 'mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=no\n' > "\$5/eth1"
echo con-ng > "\$5/hostname"
EOF
cat > "$T/bin/netapply" << EOF
#!/bin/sh
echo "netapply \$*" >> "$T/calls"
[ "\$1" = factory ] && exec sh "$O/usr/lib/con-ng/net-apply" "\$@"
[ -d "\$1" ] || exit 0
rm -rf "$T/n/run/net"; mv "\$1" "$T/n/run/net"
EOF
chmod +x "$T/bin/consoled40" "$T/bin/netapply"
net() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled40" CON_NG_STATE_DIR="$T/n/state" CON_NG_RUN="$T/n/run" \
    CON_NG_NET_GOOD="$T/n/good.json" CON_NG_NET_APPLY="$T/bin/netapply" sh "$O/etc/init.d/S40network" "$@" > "$T/net.out" 2>&1; }
mkdir -p "$T/n"
net start || fail "S40network start: exit $?"
for want in "ip link set lo up" "consoled -state $T/n/state network-files $T/n/good.json $T/n/run/net.new" "netapply $T/n/run/net.new"; do
    grep -qxF "$want" "$T/calls" || fail "S40network start: no '$want': $(calls)"
done
[ "$(stat -c %a "$T/n/state" 2> /dev/null)" = 700 ] || fail "S40network: the state directory (con-consoled wants it, 0700) not made"
grep -qx "Starting network: OK (eth0: both 192.168.0.1/24, eth1: static 192.168.250.1/24)" "$T/net.out" || fail "S40network: $(cat "$T/net.out")"
# The settings cannot be made: the factory settings (net-apply factory), so that the unit is
# reachable.
touch "$T/n/fail"
net start
grep -q "^logger -t network the network settings could not be made (the state directory: stat x: no such file): the factory settings instead$" "$T/calls" ||
    fail "S40network: a refusal not logged: $(calls)"
grep -qx "netapply factory $T/n/run/net.new" "$T/calls" || fail "S40network: not net-apply's factory settings: $(calls)"
[ "$(cat "$T/n/run/net/eth0")" = "mode=both
address=192.168.0.1/24
v6=auto
accept_ra=yes" ] || fail "S40network: the factory eth0: $(cat "$T/n/run/net/eth0")"
grep -qx "address=192.168.250.1/24" "$T/n/run/net/eth1" && grep -qx "mode=static" "$T/n/run/net/eth1" &&
    grep -qx "accept_ra=no" "$T/n/run/net/eth1" && ! grep -q "^dhcp_" "$T/n/run/net/eth1" && [ ! -e "$T/n/run/net/udhcpd-eth1.conf" ] &&
    ! grep -q dhcp_server "$T/n/run/net/settings.json" ||
    fail "S40network: the factory eth1 (no DHCP server)"
[ "$(cat "$T/n/run/net/hostname")" = con-ng ] || fail "S40network: the factory host name"
grep -qx "Starting network: OK (factory settings; eth0: both 192.168.0.1/24, eth1: static 192.168.250.1/24)" "$T/net.out" || fail "S40network: $(cat "$T/net.out")"
rm -f "$T/n/fail"
net stop
grep -qx "netapply stop" "$T/calls" || fail "S40network stop: $(calls)"
dhcp() { : > "$T/calls"; env PATH="$T/bin:$PATH" CON_NG_RUN="$T/dr" CON_NG_RESOLV="$T/resolv.conf" CON_NG_LOGGER="$T/bin/logger" \
    interface=eth0 "$@" sh "$O/usr/lib/con-ng/dhcp-script" "$DHCP_EV"; }
printf 'nameserver 9.9.9.9 # other\n' > "$T/resolv.conf"
DHCP_EV=bound dhcp ip=10.1.2.3 subnet=255.255.254.0 router="10.1.2.1 10.1.2.9" dns="10.1.2.53 10.1.2.54" domain=example.net
grep -qx "ip addr replace 10.1.2.3/23 dev eth0" "$T/calls" || fail "dhcp bound: $(calls)"
grep -qx "ip route add default via 10.1.2.1 dev eth0" "$T/calls" || fail "dhcp bound: no default route: $(calls)"
grep -q 'ip addr \(del\|flush\).*192.168.0.1\|ip addr flush' "$T/calls" && fail "dhcp bound: the fixed address touched"
# No comment on its lines (musl takes the rest of a search line as domains): what was added
# is recorded beside it.
[ "$(cat "$T/resolv.conf")" = "nameserver 9.9.9.9 # other
search example.net
nameserver 10.1.2.53
nameserver 10.1.2.54" ] || fail "dhcp bound: resolv.conf: $(cat "$T/resolv.conf")"
[ "$(cat "$T/dr/dhcp-resolv.eth0" 2> /dev/null)" = "search example.net
nameserver 10.1.2.53
nameserver 10.1.2.54" ] || fail "dhcp bound: the record of the lines added: $(cat "$T/dr/dhcp-resolv.eth0" 2> /dev/null)"
DHCP_EV=renew dhcp ip=10.1.2.3 mask=23 router=10.1.2.1 dns=10.1.2.53
grep -q "addr" "$T/calls" && fail "dhcp renew with the same address: $(calls)"
[ "$(cat "$T/resolv.conf")" = "nameserver 9.9.9.9 # other
nameserver 10.1.2.53" ] || fail "dhcp renew: resolv.conf: $(cat "$T/resolv.conf")"
DHCP_EV=renew dhcp ip=10.1.4.4 mask=24 dns=10.1.2.53
grep -n . "$T/calls" | grep -q "^1:ip addr del 10.1.2.3/23 dev eth0$" && grep -qx "ip addr replace 10.1.4.4/24 dev eth0" "$T/calls" ||
    fail "dhcp: a new address: $(calls)"
DHCP_EV=deconfig dhcp
grep -qx "ip addr del 10.1.4.4/24 dev eth0" "$T/calls" || fail "dhcp deconfig: $(calls)"
[ "$(cat "$T/resolv.conf")" = "nameserver 9.9.9.9 # other" ] || fail "dhcp deconfig: resolv.conf: $(cat "$T/resolv.conf")"
[ -e "$T/dr/dhcp.eth0" ] && fail "dhcp deconfig: the lease is still recorded"
# Hostile leases: refused whole, logged, nothing changed, no file made by a value.
DHCP_EV=bound dhcp ip=10.9.9.9 mask=24 dns=10.9.9.53 domain=ok.example
cp "$T/resolv.conf" "$T/resolv.before"
mkdir -p "$T/hostile"
cd "$T/hostile" || exit 2
for bad in 'ip=10.1.2.3;touch${IFS}pwned' 'ip=10.1.2.300' 'ip=10.1.2' 'ip=-v' 'ip=1.2.3.4.5' 'ip=1..2.3' \
    'mask=24;id' 'mask=33' 'mask=0' 'mask=-1' 'subnet=255.255.255.0x' \
    'router=10.1.2.1 *' 'router=$(touch pwned)' 'router=-6' 'dns=10.1.2.53 /etc/*' 'dns=`touch pwned`' \
    'domain=evil.example # x' 'domain=a;touch pwned' 'domain=a b' 'domain=$(touch pwned)' 'domain=*'; do
    case "$bad" in ip=*) DHCP_EV=bound dhcp mask=24 "$bad" ;; *) DHCP_EV=bound dhcp ip=10.1.2.3 "$bad" ;; esac
    grep -q "^logger -t dhcp eth0: a lease with a bad .* was refused$" "$T/calls" || fail "dhcp: '$bad' not refused: $(calls)"
    grep -q '^ip ' "$T/calls" && fail "dhcp: '$bad' changed the network: $(calls)"
    cmp -s "$T/resolv.conf" "$T/resolv.before" || fail "dhcp: '$bad' changed resolv.conf: $(cat "$T/resolv.conf")"
done
[ -z "$(ls -A "$T/hostile")" ] || fail "dhcp: a hostile value made files: $(ls -A "$T/hostile")"
cd "$OLDPWD" || exit 2
DHCP_EV=deconfig dhcp

# ---- S50sshd ----
cat > "$T/bin/keygen2" << EOF
#!/bin/sh
echo "keygen \$*" >> "$T/calls"
case "\$1" in
-y) n=\$(cat "$T/fail-y" 2> /dev/null || echo 0); [ "\$n" = 0 ] || { echo \$((n - 1)) > "$T/fail-y"; exit 137; }
    [ "\$(cat "\$3")" = good ] ;;
-l*) echo "256 SHA256:x root (ED25519)" ;;
*) while [ \$# -gt 1 ]; do shift; done; echo good > "\$1"; echo pub > "\$1.pub" ;;
esac
EOF
chmod +x "$T/bin/keygen2"
rec sshd; rec consoled50
s50() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled50" CON_NG_KEY_PAUSE=0 CON_NG_HOSTKEY="$T/k/ssh/key" CON_NG_SSHD="$T/bin/sshd" CON_NG_KEYGEN="$T/bin/keygen2" \
    CON_NG_SSHD_HOSTKEY_FILE="$T/run/sshd-hostkey" sh "$O/etc/init.d/S50sshd" "${1:-start}" > "$T/s50.out" 2>&1; }
rm -rf "$T/k"; mkdir -p "$T/k"
s50
[ "$(cat "$T/k/ssh/key" 2> /dev/null)" = good ] || fail "S50sshd: no key made: $(cat "$T/s50.out")"
[ "$(stat -c %a "$T/k/ssh" 2> /dev/null)" = 700 ] || fail "S50sshd: the key's directory"
grep -qx "sshd " "$T/calls" || fail "S50sshd: sshd not started: $(calls)"
[ "$(cat "$T/run/sshd-hostkey" 2> /dev/null)" = "$T/k/ssh/key" ] || fail "S50sshd: sshd-hostkey"
s50; grep -q "keygen -q" "$T/calls" && fail "S50sshd: a usable key was made again"
echo bad > "$T/k/ssh/key"; s50
[ "$(cat "$T/k/ssh/key")" = good ] && grep -q "could not be used; a new one was made" "$T/s50.out" || fail "S50sshd: an unusable key: $(cat "$T/s50.out")"
grep -q "^logger -t sshd .*new one was made" "$T/calls" && grep -q "^consoled50 .* audit system - ALERT ssh: .*new one was made" "$T/calls" ||
    fail "S50sshd: an unusable key: not in the log and the activity record: $(calls)"
[ "$(cat "$T/k/ssh/key.unusable" 2> /dev/null)" = bad ] && grep -q "kept as $T/k/ssh/key.unusable" "$T/s50.out" || fail "S50sshd: the unusable key is not kept"
echo bad2 > "$T/k/ssh/key"; s50
[ "$(cat "$T/k/ssh/key.unusable" "$T/k/ssh/key.unusable.2" 2> /dev/null | tr '\n' ' ')" = "bad bad2 " ] || fail "S50sshd: a second unusable key"
# ssh-keygen killed twice (no memory): a good key stays the unit's.
echo 2 > "$T/fail-y"; s50
grep -q "keygen -q" "$T/calls" && fail "S50sshd: ssh-keygen fails twice: a good key was replaced"
grep -qx "sshd " "$T/calls" || fail "S50sshd: ssh-keygen fails twice: sshd not started"
# again (console-sync, for a sshd that has ended): no key is looked at or made; without one, no sshd.
echo 99 > "$T/fail-y"; s50 again
[ "$(calls)" = "sshd " ] || fail "S50sshd again: $(calls)"
[ -e "$T/run/sshd.started" ] || fail "S50sshd: no note that sshd is wanted"
echo 999999999 > "$T/dead.pid"
CON_NG_SSHD_PID="$T/dead.pid" CON_NG_SSHD_HOSTKEY_FILE="$T/run/sshd-hostkey" sh "$O/etc/init.d/S50sshd" stop > /dev/null 2>&1
[ ! -e "$T/run/sshd.started" ] || fail "S50sshd stop: the note that sshd is wanted stays"
[ ! -e "$T/dead.pid" ] || fail "S50sshd stop: the pid file of one that had died stays"
mv "$T/k/ssh/key" "$T/k/ssh/away"; s50 again
! grep -q '^sshd\|^keygen' "$T/calls" && [ ! -e "$T/k/ssh/key" ] || fail "S50sshd again, no key: $(calls)"
grep -q "^logger -t sshd .*no host key" "$T/calls" && grep -q "^consoled50 .*ALERT ssh: .*no host key" "$T/calls" || fail "S50sshd again, no key: not said: $(calls)"
s50 again && fail "S50sshd again, no key: exit 0"
[ -z "$(calls)" ] || fail "S50sshd again, still no key: said again: $(calls)"
# At a start: a key that cannot be checked and no new one (no memory, a full partition): sshd judges
# the key itself, and console-sync goes on trying; an empty file is none.
mv "$T/k/ssh/away" "$T/k/ssh/key"; rm -f "$T/run/sshd.started"; s50
grep -qx "sshd " "$T/calls" && [ -e "$T/run/sshd.started" ] && [ "$(cat "$T/k/ssh/key")" = good ] || fail "S50sshd: a key that cannot be checked: sshd not started: $(calls)"
grep -q "^logger -t sshd .*could not be checked" "$T/calls" || fail "S50sshd: a key that cannot be checked: not said: $(calls)"
mv "$T/k/ssh/key" "$T/k/ssh/away"; : > "$T/k/ssh/key"; s50 && fail "S50sshd: an empty key and no new one: exit 0"
grep -qx "sshd " "$T/calls" && fail "S50sshd: an empty key: sshd started"
rm "$T/k/ssh/key"
rm "$T/fail-y"; mv "$T/k/ssh/away" "$T/k/ssh/key"
grep -q "HostKey $(sed -n 's/^KEY=\${CON_NG_HOSTKEY:-\(.*\)}$/\1/p' "$O/etc/init.d/S50sshd")\$" "$O/etc/ssh/sshd_config" ||
    fail "sshd_config's HostKey is not S50sshd's key"
grep -qx "HostKey /var/lib/con-ng/ssh/ssh_host_ed25519_key" "$O/etc/ssh/sshd_config_ports" || fail "sshd_config_ports' HostKey"
grep -q 'KEYDIR=${CON_NG_SSH_KEYDIR:-/var/lib/con-ng/ssh}' "$reset" || fail "con-reset does not renew S50sshd's key"

# ---- console-sync ----
mkdir -p "$T/cs/state" "$T/cs/run/accounts" "$T/proc/201" "$T/proc/202" "$T/proc/203"
cat > "$T/bin/consoled" << EOF
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
case "\$3" in
notice-copy) cat "$T/cs/state/notice.txt" > "\$4"; exit 0 ;;
-accounts-out) cp "$T/cs/next-passwd" "$T/cs/run/accounts/passwd"; cp "$T/cs/next-group" "$T/cs/run/accounts/group"
    echo "root:\$(cat "$T/cs/root-field"):::::::" > "$T/cs/run/accounts/shadow"; exit 0 ;;
-ports) [ -f "$T/cs/listeners-fail" ] && { echo "bad ports" >&2; exit 1; }; exit 0 ;;
esac
EOF
chmod +x "$T/bin/consoled"
rec mount; rec mountpoint 1; rec killall; rec kill
sync1() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/cs/state" CON_NG_RUN="$T/cs/run" \
    CON_NG_SSHD_PID="$T/cs/sshd.pid" CON_NG_SYSLOGD_PID="$T/cs/syslogd.pid" CON_NG_PROC="$T/proc" CON_NG_KILL="$T/bin/kill" CON_NG_KILLALL="$T/bin/killall" \
    CON_NG_ACCOUNTS_MNT="$T/cs/etc-accounts" CON_NG_SYNC_ONCE=1 sh "$O/usr/lib/con-ng/console-sync" > /dev/null 2>&1; }
printf 'root:x:0:0::/root:/bin/sh\nog-a:x:2000:102::/var/empty:/bin/sh\nog-b:x:2001:102::/var/empty:/x\n' > "$T/cs/next-passwd"
printf 'wheel:x:10:root,og-a\nconsole:x:102:\n' > "$T/cs/next-group"
echo '$6$h' > "$T/cs/root-field"
echo '{"users": []}' > "$T/cs/state/users.json"
echo "the notice" > "$T/cs/state/notice.txt"
echo '{"ports": []}' > "$T/cs/state/ports.json"
echo 4242 > "$T/cs/sshd.pid"; mkdir -p "$T/proc/4242"; echo sshd > "$T/proc/4242/comm"
sync1
grep -qx "consoled -state $T/cs/state -accounts-out $T/cs/run/accounts accounts" "$T/calls" || fail "console-sync: accounts: $(calls)"
grep -qx "mount --bind $T/cs/run/accounts $T/cs/etc-accounts" "$T/calls" || fail "console-sync: the bind mount: $(calls)"
grep -qx "consoled -state $T/cs/state -ports /dev/ttyS%d -first 0 listeners $T/cs/run/inetd.conf $T/cs/run/ssh-ports" "$T/calls" ||
    fail "console-sync: listeners: $(calls)"
grep -qx "killall -HUP inetd" "$T/calls" || fail "console-sync: inetd not told: $(calls)"
[ "$(cat "$T/cs/run/notice" 2> /dev/null)" = "the notice" ] || fail "console-sync: the notice was not copied"
[ "$(cat "$T/cs/run/sshd-passwords.conf")" = "PasswordAuthentication no" ] && grep -qx "kill -HUP 4242" "$T/calls" ||
    fail "console-sync: port 22's switch: $(calls)"
sync1; [ -z "$(grep -v '^mountpoint' "$T/calls")" ] || fail "console-sync: a round with nothing changed did something: $(calls)"
# a defined system: the listeners made again, once; its removal too; a link is not read
for how in "a system" "a system changed"; do
    echo "{\"systems\": [\"$how\"]}" > "$T/cs/state/systems.json"
    sync1; grep -q " listeners $T/cs/run/inetd.conf " "$T/calls" && grep -qx "killall -HUP inetd" "$T/calls" || fail "console-sync: $how: $(calls)"
    sync1; grep -q " listeners " "$T/calls" && fail "console-sync: $how: made again with nothing changed"
done
mv "$T/cs/state/ports.json" "$T/cs/ports.json"; sync1 # a unit whose ports were never set
echo '{"systems": [3]}' > "$T/cs/state/systems.json"; sync1
grep -q " listeners " "$T/calls" || fail "console-sync: a system, with no port settings: $(calls)"
mv "$T/cs/ports.json" "$T/cs/state/ports.json"; rm "$T/cs/state/systems.json"; sync1
grep -q " listeners " "$T/calls" || fail "console-sync: the systems gone: $(calls)"
echo '{"ports": [{"n": 201}]}' > "$T/cs/state/usb-consoles.json"; sync1 # a USB console's, likewise
grep -q " listeners " "$T/calls" || fail "console-sync: a USB console: $(calls)"
sync1; grep -q " listeners " "$T/calls" && fail "console-sync: a USB console: made again with nothing changed"
rm "$T/cs/state/usb-consoles.json"; sync1
ln -s /etc/passwd "$T/cs/state/systems.json"; sync1; grep -q " listeners " "$T/calls" && fail "console-sync: read a link"
rm "$T/cs/state/systems.json"
# og-a removed, og-b's processes stay; root (uid 0) is never a candidate.
printf 'Name:\tsh\nState:\tS (sleeping)\nPid:\t201\nUid:\t2000\t2000\t2000\t2000\n' > "$T/proc/201/status"
printf 'Name:\tsh\nState:\tS (sleeping)\nPid:\t202\nUid:\t2001\t2001\t2001\t2001\n' > "$T/proc/202/status"
printf 'Name:\tsh\nState:\tS (sleeping)\nPid:\t203\nUid:\t0\t0\t0\t0\n' > "$T/proc/203/status"
printf 'root:x:0:0::/root:/bin/sh\nog-b:x:2001:102::/var/empty:/x\n' > "$T/cs/next-passwd"
printf 'wheel:x:10:root\nconsole:x:102:\n' > "$T/cs/next-group"
echo '{"users": [1]}' > "$T/cs/state/users.json"
sync1
[ "$(grep '^kill -KILL' "$T/calls" | sort -u)" = "kill -KILL 201" ] || fail "console-sync: removed user's processes: $(calls)"
# root's field changed another way: put back
echo '*' > "$T/cs/root-field"
echo 'root:changed:::::::' > "$T/cs/run/accounts/shadow"
sync1
grep -q "put back" "$T/calls" && grep -q "accounts$" "$T/calls" || fail "console-sync: root's field changed: $(calls)"
touch "$T/cs/listeners-fail"; echo '{"ports": [1]}' > "$T/cs/state/ports.json"; sync1
grep -q "logger -t console the SSH listeners were not made from the port settings: bad ports" "$T/calls" &&
    ! grep -q "killall -HUP" "$T/calls" || fail "console-sync: a refused listeners: $(calls)"

# ---- S70console ----
rec install; rec inetd; rec logger; rec chgrp; rec chmod
# chown: each argument in brackets, so that the words it was given show.
printf '#!/bin/sh\nprintf chown >> "%s/calls"\nfor a; do printf " [%%s]" "$a" >> "%s/calls"; done\necho >> "%s/calls"\n' "$T" "$T" "$T" > "$T/bin/chown"
chmod +x "$T/bin/chown"
cat > "$T/bin/consoled70" << EOF
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
case " \$* " in
*" accounts "*) mkdir -p "$T/s/run/accounts"; echo "root:*:::::::" > "$T/s/run/accounts/shadow" ;;
*" listeners "*) [ -f "$T/s/listeners-fail" ] && { echo "no" >&2; exit 1; }; echo "3001 x" > "$T/s/run/inetd.conf" ;;
*" -attach-socket "*)
    cat /proc/self/oom_score_adj > "$T/s/oom-consoled"
    echo \$\$ >> "$T/stand-ins"
    # the web socket, as the service makes it (unless the test says it never comes)
    if [ ! -f "$T/s/no-web-sock" ]; then
        mkdir -p "$T/s/run/web"
        python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$T/s/run/web/web.sock"
    fi
    exec sleep 30 ;;
esac
exit 0
EOF
printf '#!/bin/sh\n[ "$1" = boot ] && { echo "sync boot" >> "%s/calls"; exit 0; }\necho "sync${1:+ $1}" >> "%s/calls"\necho $$ >> "%s/stand-ins"\n# told by console.stopped (a TERM would end it inside a round), it ends its round\ntrap "echo TERM > %s/s/ending-pid; exit 0" TERM\nwhile [ ! -e "%s/s/run/console.stopped" ]; do sleep 0.2; done\nsleep 1; cp %s/s/run/console-sync.pid %s/s/ending-pid\n' "$T" "$T" "$T" "$T" "$T" "$T" "$T" > "$T/bin/sync70"
# S60lighttpd: records how it was called, and whether the web socket was there by then.
printf '#!/bin/sh\n[ -S "%s/s/run/web/web.sock" ] && w=after || w=before\necho "S60lighttpd $* ($w the socket)" >> "%s/calls"\ncat /proc/self/oom_score_adj > "%s/s/oom-s60"\n' "$T" "$T" "$T" > "$T/bin/s60"
# inetd: the sessions' programs are its children.
printf '#!/bin/sh\necho "inetd $*" >> "%s/calls"\ncat /proc/self/oom_score_adj > "%s/s/oom-inetd"\n' "$T" "$T" > "$T/bin/inetd"
chmod +x "$T/bin/inetd"
chmod +x "$T/bin/consoled70" "$T/bin/sync70" "$T/bin/s60"
mkdir -p "$T/s/run" "$T/s/state" "$T/s/uplink" "$T/s/fakeproc" "$T/s/dev"
touch "$T/s/dev/ttyS0" "$T/s/dev/ttyS1" "$T/s/dev/ttyS3"
# Names the service's account could give its files: split or globbed, they would name other
# paths (/etc, everything in the current directory).
for f in users.json "x etc" "y *" ".hidden" "..odd" "-h"; do echo x > "$T/s/state/$f"; done
ln -s /etc/passwd "$T/s/state/link"
# A hard link to a file outside the state (root's, say): never chowned.
echo root > "$T/s/roots-file"; ln "$T/s/roots-file" "$T/s/state/hard"
mkdir -p "$T/s/state/dir"
s70() { PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled70" CON_NG_CONSOLE_SYNC="$T/bin/sync70" CON_NG_STATE_DIR="$T/s/state" \
    CON_NG_UPLINK_DIR="$T/s/uplink" CON_NG_PUBLIC_DIRS="$T/s/tmp $T/s/shm" \
    CON_NG_LOGS_DIR="$T/s/logs" CON_NG_RUN="$T/s/run" CON_NG_INETD="$T/bin/inetd" CON_NG_ACCOUNTS_MNT="$T/s/etc-accounts" \
    CON_NG_PROC="$T/s/fakeproc" CON_NG_KILLALL="$T/bin/killall" CON_NG_CONSOLE="$T/s/console" CON_NG_INETD_IMAGE="$O/etc/inetd.conf" \
    CON_NG_PORTS="$T/s/dev/ttyS%d" CON_NG_S60="$T/bin/s60" CON_NG_WEB_WAIT=3 CON_NG_SYNC_PAUSE=${PAUSE:-1} CON_NG_OOM_SCORE=990 sh "$O/etc/init.d/S70console" "$@"; }
# s60_called: until S60lighttpd's stand-in has been called (at most 6 s).
s60_called() { i=0; while ! grep -q '^S60lighttpd' "$T/calls" && [ $i -lt 60 ]; do sleep 0.1; i=$((i + 1)); done; }
: > "$T/calls"
s70 start
i=0; while ! grep -q -- '-attach-socket' "$T/calls" && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
grep -qx "install -d -o consoled -g console -m 0700 $T/s/state" "$T/calls" || fail "S70console: the state: $(calls)"
want=""
for f in -h ..odd .hidden users.json "x etc" "y *"; do want="${want}chown [-h] [consoled:console] [$T/s/state/$f]
"; done
got=$(grep '^chown' "$T/calls" | LC_ALL=C sort)
[ "$got" = "$(printf '%s' "$want" | LC_ALL=C sort)" ] || fail "S70console: the state's files' owner: got
$got"
grep -qx "install -d -o consoled -g console -m 0750 $T/s/logs" "$T/calls" || fail "S70console: the logs' folder: $(calls)"
grep -qx "consoled -state $T/s/state -accounts-out $T/s/run/accounts accounts" "$T/calls" || fail "S70console: accounts: $(calls)"
grep -qx "mount --bind $T/s/run/accounts $T/s/etc-accounts" "$T/calls" || fail "S70console: the bind mount: $(calls)"
grep -qx "consoled -state $T/s/state -ports $T/s/dev/ttyS%d -first 0 -attach-socket $T/s/run/console/attach.sock -mothership-socket $T/s/run/mothership/mothership.sock -uplink-user uplink -uplink-state $T/s/uplink -uplink-status $T/s/run/uplink/uplink.json -web-socket $T/s/run/web/web.sock -web-files /usr/share/con-ng/web -user consoled -ended $T/s/run/console/ended -logs $T/s/logs -logs-max 2" "$T/calls" ||
    fail "S70console: the service's command line: $(calls)"
grep -qx "install -d -o consoled -g lighttpd -m 0750 $T/s/run/web" "$T/calls" || fail "S70console: the web socket's folder: $(calls)"
# The S60/S70 order: S60lighttpd starts lighttpd first (rc order); S70console starts it again
# once the service's web socket is there, so that lighttpd has never failed to reach it.
s60_called
grep -qx "S60lighttpd restart (after the socket)" "$T/calls" || fail "S70console: lighttpd not started again after the web socket: $(calls)"
# Memory: the service alone has the score (here 990, which needs no right), not what the
# sessions come from. The values in the scripts keep each from the kernel's choice, never wholly.
own=$(cat /proc/self/oom_score_adj)
[ "$(cat "$T/s/oom-consoled")" = 990 ] || fail "S70console: the service's oom_score_adj is $(cat "$T/s/oom-consoled")"
[ "$(cat "$T/s/oom-inetd")" = "$own" ] || fail "S70console: inetd, and so the sessions, have oom_score_adj $(cat "$T/s/oom-inetd"), not $own"
[ "$(cat "$T/s/oom-s60")" = "$own" ] || fail "S70console: S60lighttpd has oom_score_adj $(cat "$T/s/oom-s60"), not $own"
grep -q '^OOM=${CON_NG_OOM_SCORE:--900}$' "$O/etc/init.d/S70console" || fail "S70console: the service's oom_score_adj is not -900"
grep -q '^OOM=${CON_NG_OOM_SCORE:--800}$' "$O/etc/init.d/S60lighttpd" || fail "S60lighttpd: lighttpd's oom_score_adj is not -800"
[ "$(grep -c '^S60lighttpd' "$T/calls")" = 1 ] || fail "S70console: S60lighttpd called more than once: $(calls)"
grep -q 'root-is-user' "$T/calls" && fail "S70console passes -root-is-user (the default)"
grep -qx "consoled -state $T/s/state -ports $T/s/dev/ttyS%d -first 0 listeners $T/s/run/inetd.conf $T/s/run/ssh-ports" "$T/calls" ||
    fail "S70console: listeners: $(calls)"
grep -qx "inetd -R 600 $T/s/run/inetd.conf" "$T/calls" || fail "S70console: inetd: $(calls)"
[ "$(grep -E '^(chgrp|chmod)' "$T/calls" | grep -v uplink | tr '\n' ' ')" = "chgrp dialout $T/s/dev/ttyS0 chmod 0660 $T/s/dev/ttyS0 chgrp dialout $T/s/dev/ttyS1 chmod 0660 $T/s/dev/ttyS1 " ] ||
    fail "S70console: the ports' devices (ttyS0 and ttyS1, not ttyS3 after the gap): $(calls)"
[ "$(cat "$T/s/run/inetd.conf")" = "3001 x" ] || fail "S70console: inetd.conf is not the listeners'"
grep -q "^sync$" "$T/calls" || fail "S70console: console-sync not started"
# console-sync boot (the good network settings; a change never confirmed dropped) before the
# service starts.
[ "$(grep -n -e '^sync boot$' -e '-attach-socket' "$T/calls" | head -n 1 | cut -d: -f2)" = "sync boot" ] ||
    fail "S70console: console-sync boot not run before the service: $(calls)"
# stop: the loop, console-sync and the service found by its command line
sleep 30 &
sleeper=$!
mkdir -p "$T/s/fakeproc/$sleeper"
printf '/usr/sbin/con-consoled\0-state\0%s\0-ports\0/dev/ttyS%%d\0-attach-socket\0/run/a\0' "$T/s/state" > "$T/s/fakeproc/$sleeper/cmdline"
loop=$(cat "$T/s/run/console.pid")
syncpid=$(cat "$T/s/run/console-sync.pid")
syncloop=$(cat "$T/s/run/console-sync-loop.pid")
# console-sync ends: started again; and it may look after inetd.
kill -9 "$syncpid"
i=0; while [ "$(cat "$T/s/run/console-sync.pid")" = "$syncpid" ] && [ $i -lt 80 ]; do sleep 0.1; i=$((i + 1)); done
[ "$(cat "$T/s/run/console-sync.pid")" != "$syncpid" ] || fail "S70console: console-sync killed, not started again"
syncpid=$(cat "$T/s/run/console-sync.pid")
[ -e "$T/s/run/inetd.started" ] || fail "S70console: inetd's start not noted for console-sync"
: > "$T/calls"
s70 stop
wait "$sleeper" # reaped (kill -0 succeeds on an ended child not yet reaped): see S60lighttpd's stop below
st=$?
[ "$st" -gt 128 ] || fail "S70console stop: the service (by its command line) was not ended (status $st)"
kill -0 "$loop" 2> /dev/null && fail "S70console stop: the service's loop is still there"
kill -0 "$syncpid" 2> /dev/null && fail "S70console stop: console-sync is still there"
[ "$(cat "$T/s/ending-pid" 2> /dev/null)" = "$syncpid" ] || fail "S70console stop: console-sync's pid is gone while it ends its last round (con-crypto default waits for it)"
[ ! -e "$T/s/run/console-sync.pid" ] || fail "S70console stop: console-sync's pid file is left"
[ "$(grep '^sync ' "$T/calls" | tr '\n' ,)" = "sync proxies-stop,sync bye," ] || fail "S70console stop: the systems' ports, then the neighbours: $(calls)"
kill -0 "$syncloop" 2> /dev/null && fail "S70console stop: console-sync's loop is still there"
[ ! -e "$T/s/run/inetd.started" ] || fail "S70console stop: console-sync may still start inetd"
grep -qx "killall inetd" "$T/calls" || fail "S70console stop: inetd: $(calls)"
sleeper=""
# listeners that cannot be made: the image's list; a web socket that never comes: said, and
# lighttpd not started again
touch "$T/s/listeners-fail" "$T/s/no-web-sock"; rm -f "$T/s/run/inetd.conf" "$T/s/run/web/web.sock"
: > "$T/calls"
s70 start
cmp -s "$T/s/run/inetd.conf" "$O/etc/inetd.conf" || fail "S70console: no listeners: not the image's inetd.conf"
grep -q "^logger -t console the SSH listeners were not made from the port settings (no): SSH on 3001 to 3048$" "$T/calls" ||
    fail "S70console: no listeners: not said: $(calls)"
i=0; while ! grep -q 'no web socket' "$T/calls" && [ $i -lt 60 ]; do sleep 0.1; i=$((i + 1)); done
grep -qx "logger -t console no web socket at $T/s/run/web/web.sock after 3 s: lighttpd not started again (it answers 503 until the service is there)" "$T/calls" ||
    fail "S70console: no web socket: not said: $(calls)"
grep -q '^S60lighttpd' "$T/calls" && fail "S70console: lighttpd started again without the web socket: $(calls)"
s70 stop
# The systems' ports: the service is told of them only with both programs there (the first start above had none).
for p in con-proxyd con-proxydial; do printf '#!/bin/sh\n' > "$T/bin/$p"; done
export CON_NG_PROXYD="$T/bin/con-proxyd" CON_NG_PROXYDIAL="$T/bin/con-proxydial"
for n in 1 2; do
    if [ $n = 1 ]; then chmod +x "$T/bin/con-proxyd"; else chmod +x "$T/bin/con-proxydial"; fi
    : > "$T/calls"; s70 start
    i=0; while ! grep -q -- '-attach-socket' "$T/calls" && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    s70 stop
    grep -q -- '-attach-socket' "$T/calls" || fail "S70console: $n of the two programs for the ports: no service: $(calls)"
    got=$(grep -c -- "-logs-max 2 -proxy-dir $T/s/run/proxy\$" "$T/calls")
    [ "$got" -ge $((n - 1)) ] && [ "$got" -le $(((n - 1) * 9)) ] || fail "S70console: $n of the two programs for the ports: -proxy-dir $got times"
done
unset CON_NG_PROXYD CON_NG_PROXYDIAL
# stopped while the waiter still waits (con-flash does, soon after a boot), and a socket there
# after all: lighttpd is left stopped
: > "$T/calls"
s70 start
s70 stop
python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$T/s/run/web/web.sock"
sleep 2
grep -q '^S60lighttpd' "$T/calls" && fail "S70console: stopped, yet its waiter started lighttpd: $(calls)"

# stop waits for the service, whose last saves may wait for the flash, longer than for the
# rest: one that takes a while is let end by itself, one that never does is killed, and stop
# returns only when it is gone (con-reset empties the state then). (setsid: not this shell's
# child, so that it is reaped at once and kill -0 tells the truth.)
slow_service() {
    rm -rf "$T/s/fakeproc"; mkdir -p "$T/s/fakeproc"; rm -f "$T/s/slow.pid" "$T/s/slow.end"
    setsid -f sh -c "trap '$1' TERM; echo \$\$ > '$T/s/slow.pid'; while :; do sleep 0.2; done" > /dev/null 2>&1 < /dev/null
    i=0; while [ ! -s "$T/s/slow.pid" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    slow=$(cat "$T/s/slow.pid"); echo "$slow" >> "$T/stand-ins"
    mkdir -p "$T/s/fakeproc/$slow"
    printf '/usr/sbin/con-consoled\0-state\0%s\0-ports\0/dev/ttyS%%d\0-attach-socket\0/run/a\0' "$T/s/state" > "$T/s/fakeproc/$slow/cmdline"
}
slow_service "sleep 12; echo ended > $T/s/slow.end; exit 0"
s70 stop
[ -s "$T/s/slow.end" ] || fail "S70console stop: did not wait for the service's last saves (12 s)"
kill -0 "$slow" 2> /dev/null && fail "S70console stop: returned with the service still there"
slow_service ""
: > "$T/calls"
CON_NG_STOP_WAIT=2 s70 stop
kill -0 "$slow" 2> /dev/null && fail "S70console stop: a service that does not end was not killed"
grep -qx "logger -t console the service did not end in 2 s: killed" "$T/calls" || fail "S70console stop: the kill was not said: $(calls)"
rm -rf "$T/s/fakeproc"; mkdir -p "$T/s/fakeproc"
# What a power cut or a kill left of a save: gone at the next start; nothing else is.
for f in .users-a1B2c3 .new-zzzzzz .users-toolong1 users-a1B2c3; do echo x > "$T/s/state/$f"; done
echo keep > "$T/s/kept"; ln -s "$T/s/kept" "$T/s/state/.link-abcdef"; mkdir -p "$T/s/state/.dir-abcdef" "$T/s/state/.restore-abcdef"
echo x > "$T/s/state/.restore-abcdef/users.json"
# (a second start with the service running leaves them alone)
echo $$ > "$T/s/run/console.pid"
s70 start
[ -e "$T/s/state/.users-a1B2c3" ] && [ -d "$T/s/state/.restore-abcdef" ] || fail "S70console: a second start removed a running service's temporary files"
kill $(cat "$T/s/run/console.pid" "$T/s/run/console-sync-loop.pid" "$T/s/run/console-sync.pid") 2> /dev/null; rm -f "$T/s/run/console.pid"
s70 start
s70 stop
for f in .users-a1B2c3 .new-zzzzzz .link-abcdef .restore-abcdef; do
    [ -e "$T/s/state/$f" ] || [ -L "$T/s/state/$f" ] && fail "S70console: $f, left of a save, is still there"
done
for f in .users-toolong1 users-a1B2c3 .dir-abcdef .hidden users.json; do [ -e "$T/s/state/$f" ] || fail "S70console: $f was removed"; done
[ "$(cat "$T/s/kept")" = keep ] || fail "S70console: a link's target was removed"
# ---- S70console: con-uplink ----
# The stand-ins put themselves in the stand-in /proc, so that no other process of this
# machine is ever looked at (S70console kills what it finds there).
inproc="mkdir -p '$T/s/fakeproc/'\$\$; ln -sf /proc/\$\$/cmdline '$T/s/fakeproc/'\$\$/cmdline; echo \$\$ >> '$T/stand-ins'"
printf '#!/bin/sh\n%s\nexec "$@"\n' "$inproc" > "$T/bin/setsid"
printf '#!/bin/sh\n%s\necho "uplink $*" >> "%s/calls"\nwhile :; do sleep 0.2; done\n' "$inproc" "$T" > "$T/bin/con-uplink"
chmod +x "$T/bin/setsid" "$T/bin/con-uplink"
up() { CON_NG_UPLINK="$T/bin/con-uplink" s70 "$@"; }
mkdir -p "$T/s/tmp"; ln -s "$T/s/tmp" "$T/s/shm" # a link is not followed
# running N: until N con-uplinks run (at most 6 s; a dead process's cmdline is gone)
running() { i=0; while [ "$(cat "$T"/s/fakeproc/[0-9]*/cmdline 2> /dev/null | tr '\0' ' ' | grep -o 'con-uplink -state [^ ]*' | wc -l)" != "$1" ]; do
    [ $i -lt 60 ] || return 1; sleep 0.1; i=$((i + 1)); done; }
want="uplink -state $T/s/uplink -status $T/s/run/uplink/uplink.json -mothership-socket $T/s/run/mothership/mothership.sock -uplink-socket $T/s/run/uplink/uplink.sock -ports $T/s/dev/ttyS%d -first 0 -user uplink"
: > "$T/calls"
up uplink > "$T/up.out" 2>&1 || fail "S70console uplink, stopped: exit $?"
grep -q 'the console service is stopped: con-uplink is not started' "$T/up.out" || fail "S70console uplink, stopped: $(cat "$T/up.out")"
rm -f "$T/s/no-web-sock"
up start
running 0 && ! grep -q '^uplink' "$T/calls" || fail "S70console: con-uplink started though the unit is not enrolled"
echo joined > "$T/s/state/mothership-joined"
echo '{}' > "$T/s/uplink/mothership.json"; rm "$T/s/state/mothership-joined"
up uplink; sleep 0.5; running 0 || fail "S70console uplink: con-uplink started by a mothership.json its account can make"
echo joined > "$T/s/state/mothership-joined"
up uplink; running 1 || fail "S70console uplink: con-uplink not started: $(calls)"
grep -qxF "$want" "$T/calls" || fail "S70console uplink: its command line: $(grep '^uplink' "$T/calls")"
up uplink; up uplink; sleep 1; running 1 && [ "$(grep -c '^uplink' "$T/calls")" = 1 ] || fail "S70console uplink: started more than once"
rm "$T/s/state/mothership-joined"
up uplink; running 0 || fail "S70console uplink: con-uplink not stopped after a leave"
echo joined > "$T/s/state/mothership-joined"
up uplink; running 1 || fail "S70console uplink: con-uplink not started again"
up stop; running 0 || fail "S70console stop: con-uplink is still there"
up uplink > /dev/null; sleep 1; running 0 || fail "S70console uplink: con-uplink started though the service is stopped"
up start; running 1 || fail "S70console start: con-uplink not started though the unit is enrolled"
up stop; running 0 || fail "S70console stop: con-uplink is still there after a start"
# con-uplink that ends at once is started again less and less often, not every few seconds.
mv "$T/bin/con-uplink" "$T/bin/con-uplink.runs"
printf '#!/bin/sh\necho "uplink $*" >> "%s/calls"\n' "$T" > "$T/bin/con-uplink"; chmod +x "$T/bin/con-uplink"
: > "$T/calls"
CON_NG_UPLINK_WAIT=1 up start; sleep 6
n=$(grep -c '^uplink' "$T/calls"); [ "$n" -ge 2 ] && [ "$n" -le 4 ] || fail "S70console: con-uplink ending at once was started $n times in 6 s (want 3: after 1, 2, 4 s)"
up stop
mv "$T/bin/con-uplink.runs" "$T/bin/con-uplink"
# What con-uplink's account has left running is ended by uplink-files, as that account
# (test_uplink_account.sh has the processes); here: when, and which are spared.
rm -f "$T/s/state/mothership-joined"
: > "$T/calls"; up uplink; [ "$(grep '^files' "$T/calls")" = "files -limit 8 end others" ] || fail "S70console uplink, not joined: $(calls)"
# A process of con-uplink's account that calls itself the loop does not keep con-uplink from running.
printf '#!/bin/sh\ncase "$*" in "-u uplink") echo 104 ;; "-u consoled") echo 101 ;; esac\nexit 0\n' > "$T/bin/id"; chmod +x "$T/bin/id"
rm -f "$T/s/run/console.stopped"; echo joined > "$T/s/state/mothership-joined"
(exec sleep 60) & fake=$!; echo $! >> "$T/stand-ins"
mkdir "$T/s/fakeproc/$fake"; printf 'Name:\tcat\nPPid:\t1\nUid:\t104\t104\t104\t104\n' > "$T/s/fakeproc/$fake/status"
printf '%s\0' sh /etc/init.d/S70console uplink-loop > "$T/s/fakeproc/$fake/cmdline"
up uplink; running 1 || fail "S70console uplink: a false loop kept con-uplink from starting"
kill -9 "$fake"; rm -rf "$T/s/fakeproc/$fake" "$T/bin/id"
# An administrator has the unit leave: the service's record goes, the processes, all files,
# and the mark last.
mkdir -p "$T/s/run/mothership" "$T/s/run/uplink" "$T/s/uplink/dir/deep"; touch "$T/s/run/mothership/leaving" "$T/s/run/uplink.held" "$T/s/uplink/.hid"
: > "$T/calls"; up uplink; running 0 || fail "S70console uplink, leaving: con-uplink runs on"
[ "$(grep '^files' "$T/calls" | tr '\n' ';')" = "files -limit 8 end leave;files -limit 15 empty $T/s/uplink;files -limit 3 empty $T/s/run/uplink;files -limit 8 end others;" ] || fail "S70console uplink, leaving: $(calls)"
[ -z "$(ls -A "$T/s/uplink")" ] || fail "S70console uplink, leaving: $(ls -A "$T/s/uplink")"
for f in run/mothership/leaving run/uplink.held state/mothership-joined run/mothership/leaving.failed; do [ ! -e "$T/s/$f" ] || fail "S70console uplink, leaving: $f is there"; done
# Not all can be removed: said, and the leave has ended all the same.
echo joined > "$T/s/state/mothership-joined"; touch "$T/s/run/mothership/leaving"
EMPTY_FAILS=1 up uplink
[ ! -e "$T/s/run/mothership/leaving" ] && [ ! -e "$T/s/state/mothership-joined" ] && grep -q "x stays" "$T/s/run/mothership/leaving.failed" || fail "S70console uplink, a leave that cannot remove all: $(ls "$T/s/run/mothership")"
grep -q "^logger -t console ALERT leaving mothership: not all was removed: .*x stays" "$T/calls" || fail "S70console uplink, a leave that cannot remove all: not said"
# The service's record cannot be removed: said, and the link stays down.
mkdir -p "$T/s/state/mothership-joined/x"; touch "$T/s/run/mothership/leaving"
up uplink
[ ! -e "$T/s/run/mothership/leaving" ] && [ -e "$T/s/run/uplink.held" ] && grep -q "record that it has joined" "$T/s/run/mothership/leaving.failed" || fail "S70console uplink, a leave whose record stays: $(ls "$T/s/run" "$T/s/run/mothership")"
rm -r "$T/s/state/mothership-joined"; rm "$T/s/run/uplink.held"
# Too much in con-uplink's directory: its processes end, the enrolment stays, the rest goes,
# and the link stays down until the unit left and joined again or the service starts again.
echo joined > "$T/s/state/mothership-joined"; echo '{}' > "$T/s/uplink/mothership.json"; touch "$T/s/uplink/big"
up uplink; running 1 || fail "S70console uplink: not started before uplink-clean"
: > "$T/calls"; up uplink-clean "1900 KiB in it"; running 0 || fail "S70console uplink-clean: con-uplink runs on"
[ "$(ls -A "$T/s/uplink")" = mothership.json ] || fail "S70console uplink-clean left: $(ls -A "$T/s/uplink")"
grep -qx "files -limit 8 end leave" "$T/calls" && grep -qx "files tidy $T/s/uplink" "$T/calls" || fail "S70console uplink-clean: not by its account: $(calls)"
grep -q "^logger -t console ALERT con-uplink's directory: 1900 KiB in it" "$T/calls" && grep -q "^consoled .*audit system - ALERT mothership: con-uplink filled its directory" "$T/calls" ||
    fail "S70console uplink-clean: not said: $(calls)"
[ "$(cat "$T/s/run/uplink.held")" = "con-uplink's directory: 1900 KiB in it" ] || fail "S70console uplink-clean: the reason is not kept"
: > "$T/calls"; up uplink-clean "1900 KiB in it"; grep -q "files\|ALERT" "$T/calls" && fail "S70console uplink-clean: a second time while the link is held: $(calls)"
up uplink; sleep 0.5; running 0 || fail "S70console uplink: the link was started again after uplink-clean"
# No reason given: the flash is nearly full. It is con-uplink's doing if ending it makes room.
printf '#!/bin/sh\necho "Filesystem 1K-blocks Used Available Use%%%% Mounted on"; echo "x 2048 1 $(head -n 1 "%s/free") 9%%%% /x"; [ "$(wc -l < "%s/free")" = 1 ] || sed -i 1d "%s/free"\n' "$T" "$T" "$T" > "$T/bin/df"; chmod +x "$T/bin/df"
rm "$T/s/run/uplink.held"; up uplink; running 1 || fail "S70console uplink: not started before uplink-clean without a reason"
printf '100\n120\n' > "$T/free"; up uplink-clean; running 1 && [ ! -e "$T/s/run/uplink.held" ] && [ "$(cat "$T/s/run/uplink.room")" = 120 ] || fail "S70console uplink-clean: the full flash is not its doing"
: > "$T/calls"; echo 100 > "$T/free"; up uplink-clean; grep -q files "$T/calls" && fail "S70console uplink-clean: the link is stopped again and again: $(calls)"
printf '20\n900\n' > "$T/free"; up uplink-clean; running 0 && grep -q "880 KiB came free" "$T/s/run/uplink.held" || fail "S70console uplink-clean: its processes held the room: $(calls)"
rm "$T/bin/df"
: > "$T/calls"; up start; [ ! -e "$T/s/run/uplink.held" ] || fail "S70console start: the link is still held"
running 1 || fail "S70console start: con-uplink not started after uplink-clean"
grep -qx "files tidy $T/s/uplink" "$T/calls" || fail "S70console start: con-uplink's directory is not put in order: $(calls)"
grep -qx "chgrp uplink $T/s/tmp" "$T/calls" && grep -qx "chmod 1707 $T/s/tmp" "$T/calls" && ! grep -q "ch.* $T/s/shm" "$T/calls" || fail "S70console start: /tmp is not closed to con-uplink's account: $(calls)"
grep -qx "mount -t tmpfs -o size=128k,nr_inodes=32,mode=0750,nosuid,nodev,noexec tmpfs $T/s/run/uplink" "$T/calls" || fail "S70console start: the status directory has no limit: $(calls)"
[ "$(stat -c %a "$T/s/run/uplink.lock")" = 600 ] || fail "S70console: anybody can hold the lock: $(stat -c %a "$T/s/run/uplink.lock")"
: > "$T/calls"; up stop; [ "$(grep '^files' "$T/calls" | tail -n 1)" = "files -limit 20 end all" ] || fail "S70console stop: $(calls)"
rm "$T/bin/setsid" "$T/s/state/mothership-joined"

# ---- con-uplink's own account and directories; a unit enrolled before it had them ----
: > "$T/calls"
echo '{"address":"m"}' > "$T/s/state/mothership.json"; echo KEY > "$T/s/state/mothership-key.pem"; echo C > "$T/s/state/mothership-cert.pem"
echo CA > "$T/s/state/mothership-ca.pem"; echo DB > "$T/s/state/mothership-db.json"; echo half > "$T/s/state/.mothership-key.pem-Ab12Cd"
echo '{"ports":"none"}' > "$T/s/state/mothership-policy.json"
echo mine > "$T/s/uplink/mothership-ca.pem"; echo mine > "$T/s/uplink/else"
cp "$T/bin/consoled70" "$T/consoled70"; printf '#!/bin/sh\nfor a; do :; done; [ "$a" != joined ] || echo joined > "%s/s/state/mothership-joined"\nexec sh "%s/consoled70" "$@"\n' "$T" "$T" > "$T/bin/consoled70"
# (first a full flash: nothing of the old is lost, and no enrolment is recorded)
CON_NG_UPLINK_FILES=false up start; up stop
[ "$(cat "$T/s/state/mothership-key.pem")" = KEY ] && [ "$(cat "$T/s/state/mothership.json")" = '{"address":"m"}' ] && [ ! -e "$T/s/state/mothership-joined" ] || fail "S70console: a move that failed lost the enrolment"
up start; up stop
for f in mothership.json:'{"address":"m"}' mothership-key.pem:KEY mothership-cert.pem:C mothership-ca.pem:CA mothership-db.json:DB; do
    [ "$(cat "$T/s/uplink/${f%%:*}" 2> /dev/null)" = "${f#*:}" ] || fail "S70console: ${f%%:*} not moved to con-uplink's directory"
    [ ! -e "$T/s/state/${f%%:*}" ] || fail "S70console: ${f%%:*} is still in the service's directory"
    grep -qx "files put $T/s/uplink ${f%%:*}" "$T/calls" || fail "S70console: ${f%%:*} not written by con-uplink's account: $(calls)"
done
[ "$(grep -n "^files put .* mothership.json$" "$T/calls" | cut -d: -f1)" -lt "$(grep -n "^consoled .* joined$" "$T/calls" | cut -d: -f1)" ] || fail "S70console: the service's record is not made after the files: $(calls)"
grep -q "^chown.*uplink" "$T/calls" && fail "S70console: root gives files to con-uplink by path: $(grep '^chown.*uplink' "$T/calls")"
[ ! -e "$T/s/state/.mothership-key.pem-Ab12Cd" ] || fail "S70console: what a cut write of the key left is still there"
[ "$(cat "$T/s/state/mothership-policy.json")" = '{"ports":"none"}' ] && [ ! -e "$T/s/uplink/mothership-policy.json" ] || fail "S70console: the policy is not the service's any more"
for want in "install -d -o uplink -g console -m 0710 $T/s/uplink" "install -d -o consoled -g uplink -m 0750 $T/s/run/mothership" \
    "install -d -o uplink -g console -m 0750 $T/s/run/uplink"; do
    grep -qx "$want" "$T/calls" || fail "S70console: not done: $want: $(grep '^install' "$T/calls")"
done
# The enrolment con-uplink has is the one that counts; an old one is not laid over it. A link
# in the service's directory is not followed.
echo joined > "$T/s/state/mothership-joined"
echo OLD > "$T/s/state/mothership-key.pem"; echo '{"old":1}' > "$T/s/state/mothership.json"; ln -sf /etc/passwd "$T/s/state/mothership-ca.pem"
up start; up stop
[ "$(cat "$T/s/uplink/mothership-key.pem")" = KEY ] && [ "$(cat "$T/s/uplink/mothership.json")" = '{"address":"m"}' ] || fail "S70console: an old enrolment took the new one's place"
[ ! -e "$T/s/state/mothership-key.pem" ] && [ ! -e "$T/s/state/mothership.json" ] && [ ! -L "$T/s/state/mothership-ca.pem" ] || fail "S70console: the old enrolment is left in the service's directory"
# Files in con-uplink's directory without the service's record are no enrolment.
rm "$T/s/state/mothership-joined"; : > "$T/calls"; up start; up stop
[ -z "$(ls -A "$T/s/uplink")" ] && grep -qx "files empty $T/s/uplink" "$T/calls" || fail "S70console start: an enrolment nobody made is kept: $(ls -A "$T/s/uplink")"
rm -f "$T/s/uplink/"mothership*


# ---- S60lighttpd and lighttpd.conf ----
# chmod and install are still S70console's stand-ins: chmod must work here, install records.
rm -f "$T/bin/chmod"
cat > "$T/bin/openssl60" << EOF
#!/bin/sh
echo "openssl \$*" >> "$T/calls"
[ -f "$T/l/openssl-fail" ] && { echo "unable to write the key" >&2; exit 1; }
case "\$1" in
req) while [ \$# -gt 0 ]; do case "\$1" in -keyout) echo KEY > "\$2"; shift ;; -out) echo CERT > "\$2"; shift ;; esac; shift; done ;;
x509) case "\$*" in *-pubkey*) echo "PUB \$(cat "$T/l/pub" 2> /dev/null)" ;; *) echo "sha256 Fingerprint=AB:CD" ;; esac ;;
pkey) echo "PUB A" ;;
esac
exit 0
EOF
cat > "$T/bin/lighttpd60" << EOF
#!/bin/sh
echo "lighttpd \$*" >> "$T/calls"
grep -q "TLS of refused" "$T/l/run/tls/crypto.conf" 2> /dev/null && { echo "SSL: ssl-conf-cmd refused" >&2; exit 255; }
[ -f "$T/l/no-mlkem" ] && grep -q MLKEM "$T/l/run/tls/crypto.conf" 2> /dev/null && { echo "SSL: no such group" >&2; exit 255; }
[ "\$1" = -tt ] && exit 0
cat "$T/l/run/tls/crypto.conf" > "$T/l/tls-used" 2> /dev/null || : > "$T/l/tls-used"
cat /proc/self/oom_score_adj > "$T/l/oom"
[ -f "$T/l/old-only" ] && ! grep -q OLD "$T/l/run/tls/pem" && { echo "SSL: no match" >&2; exit 255; }
[ -f "$T/l/lighttpd-fail" ] && { echo "SSL: Private key does not match the certificate public key" >&2; exit 255; }
# As lighttpd: in the background, its pid in its pid file (removed when it ends by a TERM).
(trap 'rm -f "$T/l/lighttpd.pid"; exit 0' TERM; while :; do sleep 0.1; done) > /dev/null 2>&1 < /dev/null &
echo \$! > "$T/l/lighttpd.pid"
echo \$! >> "$T/stand-ins"
exit 0
EOF
# con-consoled crypto-lighttpd: "TLS of" what crypto.json holds.
cat > "$T/bin/consoled60" << EOF
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
[ -f "$T/l/consoled-fail" ] && exit 1
[ "\$3" = crypto-lighttpd ] && echo "TLS of \$(cat "\$2/crypto.json")" > "\$4"
EOF
chmod +x "$T/bin/openssl60" "$T/bin/lighttpd60" "$T/bin/consoled60"
rec chgrp
s60() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_STATE_DIR="$T/l/state" CON_NG_RUN="$T/l/run" CON_NG_LIGHTTPD="$T/bin/lighttpd60" \
    CON_NG_LIGHTTPD_CONF=/etc/lighttpd/lighttpd.conf CON_NG_OPENSSL="$T/bin/openssl60" CON_NG_LIGHTTPD_PID="$T/l/lighttpd.pid" CON_NG_OOM_SCORE=980 CON_NG_CONSOLED="$T/bin/consoled60" \
    CON_NG_WEB_AGAIN=1 CON_NG_WEB_AGAIN_MAX=2 sh "$O/etc/init.d/S60lighttpd" "$@" > "$T/s60.out" 2>&1; }
# fresh60: a start with none running.
fresh60() { s60 stop; s60 start; }
webpid() { cat "$T/l/lighttpd.pid" 2> /dev/null; }
webloop() { cat "$T/l/run/lighttpd-loop.pid" 2> /dev/null; }
webs() { pgrep -f "$T/bin/lighttpd60" | wc -l; } # how many run
loops() { pgrep -f "sh $O/etc/init.d/S60lighttpd" | wc -l; }
# within SECONDS COMMAND...: it comes true.
within() { n=$(($1 * 10)); shift; while ! "$@"; do [ $n -gt 0 ] || return 1; sleep 0.1; n=$((n - 1)); done; }
runs() { p=$(webpid); [ -n "$p" ] && kill -0 "$p" 2> /dev/null; }
runs_not() { ! kill -0 "$1" 2> /dev/null; }
started() { grep -qx "lighttpd -f /etc/lighttpd/lighttpd.conf" "$T/calls"; }
made() { grep -q "^openssl req " "$T/calls"; }
logged() { grep -q "^logger -t web .*$1" "$T/calls"; }
mkdir -p "$T/l/state"
# Both missing: made, given to the service, copied for lighttpd, lighttpd started.
s60 start
grep -qx "install -d -o consoled -g console -m 0700 $T/l/state" "$T/calls" || fail "S60lighttpd: the state's folder: $(calls)"
grep -qx "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3650 -subj /CN=con-ng -keyout $T/l/run/tls/new/key -out $T/l/run/tls/new/cert" "$T/calls" ||
    fail "S60lighttpd: the pair's command: $(calls)"
grep -qx "chown \[consoled:console\] \[$T/l/run/tls/new/key\] \[$T/l/run/tls/new/cert\]" "$T/calls" || fail "S60lighttpd: the pair's owner: $(calls)"
[ "$(cat "$T/l/state/tls-key.pem" 2> /dev/null)" = KEY ] && [ "$(stat -c %a "$T/l/state/tls-key.pem")" = 600 ] ||
    fail "S60lighttpd: the key ($(ls -l "$T/l/state" 2>&1))"
[ "$(cat "$T/l/state/tls-cert.pem" 2> /dev/null)" = CERT ] && [ "$(stat -c %a "$T/l/state/tls-cert.pem")" = 644 ] ||
    fail "S60lighttpd: the certificate ($(ls -l "$T/l/state" 2>&1))"
[ "$(cat "$T/l/run/tls/pem" 2> /dev/null)" = "KEY
CERT" ] && [ "$(stat -c %a "$T/l/run/tls/pem")" = 600 ] && [ "$(stat -c %a "$T/l/run/tls")" = 710 ] &&
    grep -qx "chgrp lighttpd $T/l/run/tls" "$T/calls" ||
    fail "S60lighttpd: lighttpd's copy is not key then certificate, 0600, in a folder only its group may pass (0710)"
[ -e "$T/l/run/tls/new" ] && fail "S60lighttpd: the folder the pair was made in is left"
started || fail "S60lighttpd: lighttpd not started: $(calls) $(cat "$T/s60.out")"
[ "$(cat "$T/l/oom")" = 980 ] || fail "S60lighttpd: lighttpd's oom_score_adj is $(cat "$T/l/oom")"
logged "the unit's TLS certificate made" || fail "S60lighttpd: the new pair not logged: $(calls)"
# A pair there: not made again.
fresh60
made && fail "S60lighttpd: a pair there was made again"
started || fail "S60lighttpd: lighttpd not started with the pair there: $(calls)"
# The crypto settings hold from lighttpd's very first start (a cipher turned off is not offered
# until console-sync's round): made before it, once; none kept, or no plain file: not made.
[ -e "$T/l/run/tls/crypto.conf" ] && fail "S60lighttpd: TLS lines made with no crypto settings"
echo AES-256-GCM > "$T/l/state/crypto.json"
fresh60
[ "$(cat "$T/l/tls-used")" = "TLS of AES-256-GCM" ] || fail "S60lighttpd: lighttpd started without the crypto settings' TLS lines: $(calls)"
fresh60
grep -q '^consoled ' "$T/calls" && fail "S60lighttpd: TLS lines there were made again (console-sync does that): $(calls)"
rm "$T/l/run/tls/crypto.conf"
touch "$T/l/consoled-fail"
fresh60
started && logged "the crypto settings' TLS lines could not be made" || fail "S60lighttpd: TLS lines not made: $(calls)"
# strictest: with the strictest TLS lighttpd takes, not with its own settings (AES-128 on)
strictest() { grep -q '"MinProtocol" => "TLSv1.3"' "$T/l/tls-used" && grep -q '"Ciphersuites" => "TLS_AES_256_GCM_SHA384"' "$T/l/tls-used" && grep -q "\"Groups\" => \"$1\"" "$T/l/tls-used"; }
strictest SecP384r1MLKEM1024:secp384r1 || fail "S60lighttpd: TLS lines not made: lighttpd started with $(cat "$T/l/tls-used")"
rm "$T/l/consoled-fail" "$T/l/run/tls/crypto.conf"
# lines lighttpd refuses: the page comes up with the strictest that work; console-sync looks
# at the choice again
echo A > "$T/l/pub" # the pair is one
echo refused > "$T/l/state/crypto.json"; echo x > "$T/l/run/tls-crypto.stamp"
fresh60
runs && strictest SecP384r1MLKEM1024:secp384r1 || fail "S60lighttpd, refused TLS lines: $(calls) $(cat "$T/l/tls-used")"
logged "the crypto settings are refused" || fail "S60lighttpd, refused TLS lines: not logged: $(calls)"
[ -e "$T/l/run/tls-crypto.stamp" ] && fail "S60lighttpd, refused TLS lines: console-sync takes the choice for done"
rm "$T/l/run/tls/crypto.conf"; touch "$T/l/no-mlkem"
fresh60
runs && strictest secp384r1 || fail "S60lighttpd, refused TLS lines, no ML-KEM: $(calls) $(cat "$T/l/tls-used")"
rm "$T/l/no-mlkem" "$T/l/run/tls/crypto.conf"
# the same with a broken pair in force and a good one before it (.prev)
cp "$T/l/state/tls-key.pem" "$T/l/key.good"; echo OLD > "$T/l/state/tls-key.pem.prev"; echo OLD > "$T/l/state/tls-cert.pem.prev"
echo B > "$T/l/pub"; touch "$T/l/old-only"
fresh60
runs && strictest SecP384r1MLKEM1024:secp384r1 && grep -q OLD "$T/l/run/tls/pem" || fail "S60lighttpd, refused TLS lines and a broken pair: $(calls) $(cat "$T/l/tls-used")"
echo A > "$T/l/pub"; rm "$T/l/old-only" "$T/l/key.good" "$T/l/state/tls-key.pem.prev" "$T/l/state/tls-cert.pem.prev" "$T/l/run/tls/crypto.conf"
# neither the choice's lines nor the strictest can be written: not started (its own settings
# have AES-128 on), until they can
touch "$T/l/consoled-fail"; mkdir "$T/l/run/tls/crypto.conf.new"
fresh60
started && fail "S60lighttpd: started without any TLS lines, though there are crypto settings: $(calls)"
logged "TLS lines could not be written" || fail "S60lighttpd: no TLS lines at all: not logged: $(calls)"
rmdir "$T/l/run/tls/crypto.conf.new"
within 8 runs && strictest SecP384r1MLKEM1024:secp384r1 || fail "S60lighttpd: not started once the TLS lines could be written: $(calls)"
rm -f "$T/l/consoled-fail" "$T/l/run/tls/crypto.conf"
# lighttpd fails for another reason: the choice's lines stay
echo AES-256-GCM > "$T/l/state/crypto.json"; touch "$T/l/lighttpd-fail"
fresh60
[ "$(cat "$T/l/run/tls/crypto.conf")" = "TLS of AES-256-GCM" ] || fail "S60lighttpd: another failure changed the TLS lines: $(cat "$T/l/run/tls/crypto.conf")"
rm "$T/l/lighttpd-fail" "$T/l/run/tls/crypto.conf" "$T/l/pub"
rm "$T/l/state/crypto.json"; ln -s "$T/l/other.json" "$T/l/state/crypto.json"; echo x > "$T/l/other.json"
fresh60
grep -q '^consoled ' "$T/calls" && fail "S60lighttpd: crypto settings read through a link: $(calls)"
rm "$T/l/state/crypto.json" "$T/l/other.json"
# One missing: not made, not started, said; no copy left for lighttpd.
rm "$T/l/state/tls-cert.pem"
fresh60
made && fail "S60lighttpd: one missing, a pair was made"
started && fail "S60lighttpd: one missing, lighttpd was started"
logged "tls-cert.pem is missing" || fail "S60lighttpd: one missing, not logged: $(calls)"
[ -e "$T/l/run/tls/pem" ] && fail "S60lighttpd: one missing, the old copy is left"
# A link, or a file with two names: never copied.
echo CERT > "$T/l/state/tls-cert.pem"
echo KEY > "$T/l/elsewhere"
rm "$T/l/state/tls-key.pem"; ln -s "$T/l/elsewhere" "$T/l/state/tls-key.pem"
fresh60
started && fail "S60lighttpd: the key a link, lighttpd was started"
[ -e "$T/l/run/tls/pem" ] && fail "S60lighttpd: the key a link, it was copied"
logged "tls-key.pem is not a plain file" || fail "S60lighttpd: the key a link, not logged: $(calls)"
rm "$T/l/state/tls-key.pem"; ln "$T/l/elsewhere" "$T/l/state/tls-key.pem"
fresh60
started && fail "S60lighttpd: the key with two names, lighttpd was started"
[ -e "$T/l/run/tls/pem" ] && fail "S60lighttpd: the key with two names, it was copied"
logged "tls-key.pem is not a plain file" || fail "S60lighttpd: the key with two names, not logged: $(calls)"
# A dangling link is not "missing": no pair is made through it.
rm "$T/l/state/tls-key.pem" "$T/l/state/tls-cert.pem"; ln -s "$T/l/nowhere" "$T/l/state/tls-key.pem"
fresh60
made && fail "S60lighttpd: a pair was made with a dangling link for the key"
[ -e "$T/l/nowhere" ] && fail "S60lighttpd: wrote through a dangling link"
started && fail "S60lighttpd: a dangling link for the key, lighttpd was started"
rm "$T/l/state/tls-key.pem"
# The pair cannot be made: not started, said.
touch "$T/l/openssl-fail"
fresh60
started && fail "S60lighttpd: no pair could be made, lighttpd was started"
logged "no TLS certificate could be made (unable to write the key)" || fail "S60lighttpd: the failure to make one not logged: $(calls)"
rm "$T/l/openssl-fail"
# lighttpd cannot use the pair: said at once, with lighttpd's words, and once: it is tried
# again, and runs as soon as it can.
fresh60
s60 stop
touch "$T/l/lighttpd-fail"
s60 start && fail "S60lighttpd: lighttpd refused, start succeeded"
logged "lighttpd did not start (SSL: Private key does not match the certificate public key)" ||
    fail "S60lighttpd: lighttpd's refusal not logged: $(calls) $(cat "$T/s60.out")"
tried() { [ "$(grep -c '^lighttpd -f' "$T/calls")" -ge "$1" ]; }
within 8 tried 3 || fail "S60lighttpd: a refused lighttpd is not tried again: $(calls)"
[ "$(grep -c '^logger .*did not start' "$T/calls")" = 1 ] || fail "S60lighttpd: the same refusal said again: $(calls)"
rm "$T/l/lighttpd-fail"
within 5 runs || fail "S60lighttpd: lighttpd not started once it could: $(calls)"
# It ends: started again, by one loop, with its score (the loop and lighttpd).
[ "$(cat "/proc/$(webloop)/oom_score_adj")" = 980 ] || fail "S60lighttpd: the loop's oom_score_adj"
rm "$T/l/oom"
was=$(webpid); kill -9 "$was"
again() { runs && [ "$(webpid)" != "$was" ]; }
within 6 again || fail "S60lighttpd: lighttpd killed, not started again: $(calls)"
[ "$(cat "$T/l/oom")" = 980 ] || fail "S60lighttpd: started again, lighttpd's oom_score_adj is $(cat "$T/l/oom")"
logged "lighttpd has ended: started again in" || fail "S60lighttpd: the end not logged: $(calls)"
# A second start: one loop, one lighttpd. Two restarts at once: the same.
s60 start
[ "$(loops) $(webs)" = "1 1" ] || fail "S60lighttpd: a second start: $(loops) loops, $(webs) lighttpd"
was=$(webpid); wasloop=$(webloop)
s60 restart & r1=$!
s60 restart & r2=$!
wait $r1; wait $r2
[ "$(loops) $(webs)" = "1 1" ] || fail "S60lighttpd: two restarts at once: $(loops) loops, $(webs) lighttpd"
again && [ "$(webloop)" != "$wasloop" ] || fail "S60lighttpd restart: not a new lighttpd and loop"
# stop while the loop waits to start it again: nothing comes back; a restart that waited for
# the stop leaves it stopped, one after it starts it.
s60 stop
touch "$T/l/lighttpd-fail"
s60 start
wasloop=$(webloop)
s60 stop
runs_not "$wasloop" || fail "S60lighttpd stop: the loop in its pause is still there"
rm "$T/l/lighttpd-fail"
sleep 3
[ "$(loops) $(webs)" = "0 0" ] || fail "S60lighttpd: stopped, yet $(loops) loops, $(webs) lighttpd"
s60 start
(exec 9> "$T/l/run/lighttpd.lock"; flock 9; sleep 2; : > "$T/l/run/lighttpd.stopped") &
holder=$!
sleep 0.5
rm -f "$T/l/run/lighttpd.stopped"
was=$(webpid)
s60 restart
wait $holder
grep -q "stopped meanwhile" "$T/s60.out" && [ "$(webpid)" = "$was" ] || fail "S60lighttpd: a restart that waited for a stop: $(cat "$T/s60.out")"
s60 restart
again || fail "S60lighttpd: a restart after a stop did not start it"
grep -q '^AGAIN=${CON_NG_WEB_AGAIN:-5}$' "$O/etc/init.d/S60lighttpd" && grep -q '^AGAIN_MAX=${CON_NG_WEB_AGAIN_MAX:-60}$' "$O/etc/init.d/S60lighttpd" ||
    fail "S60lighttpd: the pauses are not 5 s to a minute"
s60 stop
# The pair from before the last con-cert install: tried when lighttpd cannot use the new one
# (an install cut off between its two files), or when one of the two is missing.
touch "$T/l/old-only"
echo OLDKEY > "$T/l/state/tls-key.pem.prev"; echo OLDCERT > "$T/l/state/tls-cert.pem.prev"
fresh60 || fail "S60lighttpd: the pair before not used: $(calls)"
[ "$(cat "$T/l/run/tls/pem")" = "OLDKEY
OLDCERT" ] || fail "S60lighttpd: lighttpd's copy is not the pair before"
logged "lighttpd did not start (SSL: no match): the pair from before the last con-cert install is tried" || fail "S60lighttpd: the pair before not logged: $(calls)"
# ... by the loop too, which says it once for the same reason.
[ "$(cat "$T/l/oom")" = 980 ] || fail "S60lighttpd: with the pair before, lighttpd's oom_score_adj is $(cat "$T/l/oom")"
rm "$T/l/oom"
was=$(webpid); kill -9 "$was"
within 6 again || fail "S60lighttpd: lighttpd killed, not started again with the pair before: $(calls)"
[ "$(cat "$T/l/oom")" = 980 ] || fail "S60lighttpd: again with the pair before, lighttpd's oom_score_adj is $(cat "$T/l/oom")"
[ "$(grep -c "the pair from before" "$T/calls")" = 1 ] || fail "S60lighttpd: the pair before said again: $(calls)"
# ... but not when the pair in force is one: lighttpd failed for another reason.
echo A > "$T/l/pub"
fresh60 && fail "S60lighttpd: started with the pair before, though the pair in force is good"
logged "the pair from before" && fail "S60lighttpd: the pair before tried, though the pair in force is good"
rm "$T/l/pub"
rm "$T/l/state/tls-key.pem.prev"; ln -s "$T/l/elsewhere" "$T/l/state/tls-key.pem.prev"
fresh60 && fail "S60lighttpd: a link as the pair before was used"
rm "$T/l/state/tls-key.pem.prev" "$T/l/state/tls-cert.pem.prev"
rm "$T/l/old-only"
# reload: lighttpd running: the new pair put in its place, readable by its group for a while,
# its time ahead of now; lighttpd not started again, not ended.
fresh60
was=$(webpid); wasloop=$(webloop)
echo 1000 > "$T/l/run/tls/loaded"
echo NEWKEY > "$T/l/state/tls-key.pem"
before=$(date +%s)
CON_NG_RELOAD_S=2 s60 reload || fail "S60lighttpd reload: exit $?: $(calls)"
[ "$(cat "$T/l/run/tls/pem")" = "NEWKEY
CERT" ] && [ "$(stat -c %a "$T/l/run/tls/pem")" = 640 ] || fail "S60lighttpd reload: the copy: $(ls -l "$T/l/run/tls")"
[ "$(stat -c %Y "$T/l/run/tls/pem")" -gt "$before" ] || fail "S60lighttpd reload: the copy's time is not ahead"
grep -qx "chgrp lighttpd $T/l/run/tls/pem.new" "$T/calls" || fail "S60lighttpd reload: its group: $(calls)"
started && fail "S60lighttpd reload: lighttpd started again"
runs && [ "$(webpid)" = "$was" ] && [ "$(webloop)" = "$wasloop" ] && kill -0 "$wasloop" || fail "S60lighttpd reload: lighttpd or its loop was ended"
[ "$(cat "$T/l/run/tls/loaded")" -ge "$before" ] || fail "S60lighttpd reload: when is not kept"
sleep 3
[ "$(loops) $(webs)" = "1 1" ] || fail "S60lighttpd reload: $(loops) loops, $(webs) lighttpd"
[ "$(stat -c %a "$T/l/run/tls/pem")" = 600 ] || fail "S60lighttpd reload: the copy is still its group's: $(ls -l "$T/l/run/tls")"
# a pair that is not plain files: lighttpd keeps what it has.
mv "$T/l/state/tls-key.pem" "$T/l/kept"; ln -s "$T/l/elsewhere" "$T/l/state/tls-key.pem"
echo 1000 > "$T/l/run/tls/loaded"
s60 reload && fail "S60lighttpd reload: a link taken"
grep -q NEWKEY "$T/l/run/tls/pem" || fail "S60lighttpd reload: a link refused, but the copy changed"
logged "tls-key.pem is not a plain file (a link, or a file with more than one name): lighttpd keeps the pair it has" || fail "S60lighttpd reload: a link not logged: $(calls)"
rm "$T/l/state/tls-key.pem"; mv "$T/l/kept" "$T/l/state/tls-key.pem"
# the clock set back since lighttpd loaded its pair: started again.
echo 9999999999 > "$T/l/run/tls/loaded"
s60 reload
started || fail "S60lighttpd reload: the clock set back, lighttpd not started again: $(calls)"
again && [ "$(loops) $(webs) $(cat "$T/l/oom")" = "1 1 980" ] || fail "S60lighttpd reload: the clock set back: $(loops) loops, $(webs) lighttpd"
# not running (its loop waits): started at once, by one loop.
was=$(webpid); kill -9 "$was"
s60 reload
started && again && [ "$(loops) $(webs)" = "1 1" ] || fail "S60lighttpd reload: not running, not started: $(loops) loops, $(webs) lighttpd, $(calls)"
s60 stop
# stop: a lighttpd with no loop; never another process that has its number since.
sleep 30 &
sleeper=$!
echo "$sleeper" > "$T/l/lighttpd.pid"
s60 stop
kill -0 "$sleeper" 2> /dev/null || fail "S60lighttpd stop: ended a process that is not lighttpd"
kill "$sleeper"; wait "$sleeper"
cp "$(command -v sleep)" "$T/l/lighttpd60"
"$T/l/lighttpd60" 30 &
sleeper=$!
echo "$sleeper" > "$T/l/lighttpd.pid"
s60 stop
# Waited for: kill -0 succeeds on a child that has ended but is not reaped yet. Ended by a
# signal, its status is above 128; one S60lighttpd did not end runs its 30 s and gives 0.
wait "$sleeper"
st=$?
[ "$st" -gt 128 ] || fail "S60lighttpd stop: lighttpd was not ended (status $st)"
sleeper=""
rec chmod
lc=$O/etc/lighttpd/lighttpd.conf
for l in 'server.username = "lighttpd"' 'server.groupname = "lighttpd"' 'server.max-connections = 32' \
    'ssl.pemfile = "/run/con-ng/tls/pem"' '"MinProtocol" => "TLSv1.3",' \
    '"Ciphersuites" => "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",' \
    '"Groups" => "SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:secp384r1:prime256v1:secp521r1",' \
    'proxy.server = ( "" => ( ( "host" => "/run/con-ng/web/web.sock" ) ) )' 'proxy.header = ( "upgrade" => "enable" )' \
    'proxy.forwarded = ( "for" => 1 )' 'url.redirect-code = 301' 'server.feature-flags = ( "server.h2proto" => "disable", "ssl.refresh-certs" => "enable", "server.clock-jump-restart" => 0 )' \
    'server.max-request-size = 64' 'server.stream-response-body = 2' 'server.stream-request-body = 2' \
    'include "/run/con-ng/tls/crypto.con[f]"' '$HTTP["url"] == "/api/recovery/files" {' 'server.max-request-size = 4194368'; do
    grep -qF -- "$l" "$lc" || fail "lighttpd.conf lacks '$l'"
done
grep -qx "MAKE_PAIR='req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3650 -subj /CN=con-ng'" "$O/etc/init.d/S60lighttpd" ||
    fail "S60lighttpd: MAKE_PAIR (test_lighttpd.sh reads it)"
mk=$PWD/br-external/package/con-ng-console-c/con-ng-console-c.mk
grep -q "^	uplink 104 uplink 104 \* - - - con-ng link to mothership$" "$mk" || fail "con-ng-console-c.mk: con-uplink has no account of its own (104), in no other group"
grep -q "^	lighttpd 103 lighttpd 103 \* - - - con-ng web server$" "$mk" || fail "con-ng-console-c.mk: no lighttpd account (103)"
dc=$PWD/br-external/configs/con_ng_opengear_defconfig
[ "$(grep '^BR2_PACKAGE_LIGHTTPD' "$dc" | tr '\n' ' ')" = "BR2_PACKAGE_LIGHTTPD=y BR2_PACKAGE_LIGHTTPD_OPENSSL=y " ] ||
    fail "the defconfig's lighttpd lines: $(grep '^BR2_PACKAGE_LIGHTTPD' "$dc" | tr '\n' ' ')"
grep -qx "# BR2_PACKAGE_LIGHTTPD_PAM is not set" "$dc" || fail "the defconfig leaves lighttpd's PAM module on (its default with Linux-PAM)"
# TCP socket buffers of at most 64 KiB (ruling C-28) and 64 KiB defaults for the others
# (C-30), applied at boot by S02sysctl
sc=$O/etc/sysctl.d/20-con-ng-memory.conf
[ "$(grep -v '^#' "$sc" | grep . | tr '\n' '|')" = "net.ipv4.tcp_wmem = 4096 16384 65536|net.ipv4.tcp_rmem = 4096 32768 65536|net.core.wmem_default = 65536|net.core.rmem_default = 65536|vm.watermark_boost_factor = 0|" ] ||
    fail "sysctl.d: the memory lines: $(cat "$sc" 2>&1)"
# Every group and cipher the unit offers is one lighttpd's patch tells the Crypto page of.
patch=$B/patches/lighttpd/0001-mod_openssl-the-clients-tls-for-con-ng.patch
for n in $(sed -n '/ssl-conf-cmd = (/,/^)/s/.*"\(Groups\|Ciphersuites\)" => "\(.*\)",/\2/p' "$O/etc/lighttpd/lighttpd.conf" | tr ':' ' ' | sed 's/prime256v1/secp256r1/'); do
    grep -q "^+.*{ 0x.*\"$n\"" "$patch" || fail "lighttpd's patch does not know $n"
done
# post-build.sh takes the package's own S50lighttpd away (S60lighttpd starts it, after the pair), and
# has the log daemons' stop mended (test_logger_stop.sh), here on what counts of the two scripts.
mkdir -p "$T/pb/etc/init.d"; touch "$T/pb/etc/init.d/S50lighttpd"
for f in S01syslogd S02klogd; do printf 'stop() {\n\t\techo "FAIL"\n\trm -f "$PIDFILE"\n}\n' > "$T/pb/etc/init.d/$f"; done
sh "$B/post-build.sh" "$T/pb" > /dev/null 2>&1 || fail "post-build.sh: exit $?"
grep -qE "^$(cat "$B/../../../VERSION") ([0-9a-f]{12}|unknown)\$" "$T/pb/etc/con-ng-root" || fail "post-build.sh: /etc/con-ng-root is not 'VERSION COMMIT': $(cat "$T/pb/etc/con-ng-root")"
[ -e "$T/pb/etc/init.d/S50lighttpd" ] && fail "post-build.sh leaves the package's S50lighttpd"
for f in S01syslogd S02klogd; do [ "$(grep -c 'rm -f "$PIDFILE"' "$T/pb/etc/init.d/$f")" = 2 ] || fail "post-build.sh: $f is not mended"; done

# ---- the SSH servers' settings, inetd.conf, securetty, PAM, the accounts base ----
c=$O/etc/ssh/sshd_config
p=$O/etc/ssh/sshd_config_ports
for l in "Port 22" "PermitRootLogin yes" "MaxStartups 5" "PerSourceMaxStartups 1" "PerSourceNetBlockSize 32:64" "LoginGraceTime 45" "MaxSessions 1" "PasswordAuthentication no" "UsePAM yes" \
    "AllowGroups root wheel recovery" "Subsystem sftp internal-sftp -u 0002 -P mkdir,rmdir,symlink,hardlink,posix-rename,rename" "Ciphers aes256-ctr" "DisableForwarding yes" "Banner /run/con-ng/notice"; do
    grep -qxF "$l" "$c" || fail "sshd_config lacks '$l'"
done
for l in "PermitRootLogin yes" "AllowGroups console root" "MaxSessions 1" "MaxAuthTries 3" "LoginGraceTime 45" \
    "ForceCommand /usr/bin/con-attach -no-leave -ssh" "Ciphers aes256-ctr" "UsePAM yes" "AuthorizedKeysFile /run/con-ng/accounts/keys/%u"; do
    grep -qxF "$l" "$p" || fail "sshd_config_ports lacks '$l'"
done
grep -qxF "MaxAuthTries 3" "$c" || fail "sshd_config lacks 'MaxAuthTries 3'"
[ "$(grep -c '^MaxStartups\|^LoginGraceTime' "$c")" = 2 ] || fail "sshd_config: MaxStartups or LoginGraceTime given twice"
# R21 is the Opengear's (its own copy): the SLC's package file is left as it was.
grep -qx "MaxStartups 30" "$PWD/br-external/package/openssh-lean/sshd_config" || fail "the SLC's package sshd_config does not have its own MaxStartups"
grep -rqi chacha "$O" && fail "the overlay names ChaCha20"
[ "$(grep -c "	stream	tcp6	nowait	root	/usr/lib/con-ng/ssh-gate	ssh-gate " "$O/etc/inetd.conf")" = 48 ] ||
    fail "inetd.conf: not 48 ports"
grep -qx "3048	stream	tcp6	nowait	root	/usr/lib/con-ng/ssh-gate	ssh-gate 48" "$O/etc/inetd.conf" || fail "inetd.conf: no port 48 on 3048"
# Root at the serial console, with its own password only (owner, 2026-12-24): securetty names
# that one terminal, and the unit's own passwords decide (pam_unix), never the factory one, as
# root's shadow field then holds no hash (test_console_login.sh).
[ "$(grep -v '^#' "$O/etc/securetty")" = ttyAM0 ] || fail "securetty does not name ttyAM0 alone"
# noconsole: the file alone decides, not the kernel's command line (console=).
[ "$(grep -v '^#' "$O/etc/pam.d/login" | tr -s ' ')" = "auth required pam_securetty.so noconsole
auth optional pam_con_console.so
auth required pam_unix.so
account required pam_unix.so
session required pam_unix.so
session optional pam_con_console.so" ] || fail "pam.d/login is not pam_securetty noconsole, then pam_unix, with pam_con_console's two optional lines"
# The SLC's: root never logs in at its console port (owner, 2026-12-03).
[ "$(grep -v '^#' "$PWD/br-external/board/con-ng/rootfs-overlay/etc/securetty")" = no-terminal ] || fail "the SLC's securetty was changed"
grep -q 'pam_slc.so' "$O/etc/pam.d/sshd" || fail "pam.d/sshd: no pam_slc"
# The console port: getty shows the notice (console-sync's copy) before the login prompt, in
# place of /etc/issue; nothing (/etc/motd) shows it again after the login. Both boards.
for d in con_ng_opengear_defconfig con_ng_defconfig; do
    grep -qxF 'BR2_TARGET_GENERIC_GETTY_OPTIONS="-f /run/con-ng/issue"' "$PWD/br-external/configs/$d" ||
        fail "$d: getty does not show /run/con-ng/issue"
done
for o in "$O" "$PWD/br-external/board/con-ng/rootfs-overlay"; do
    { [ -e "$o/etc/motd" ] || [ -L "$o/etc/motd" ]; } && fail "$o/etc/motd: the notice again after the login"
done
mkdir -p "$T/pf/etc" "$T/pf/var"; echo 0123abc > "$T/pf/etc/con-ng-root"
printf 'root:x:0:0::/root:/bin/sh\n' > "$T/pf/etc/passwd"; printf 'root::::::::\n' > "$T/pf/etc/shadow"
printf 'root:x:0:\nwheel:x:10:\nconsole:x:102:\n' > "$T/pf/etc/group"
sh "$B/post-fakeroot.sh" "$T/pf" || fail "post-fakeroot.sh: exit $?"
cmp -s "$T/pf/etc/con-ng-root" "$T/pf/var/zz-end-of-image" || fail "post-fakeroot.sh: no mark of the end of the image"
grep -qx "wheel:x:10:root" "$T/pf/usr/share/con-ng/accounts-base/group" || fail "the accounts base: root not in wheel"
grep -qx "root:\*:::::::" "$T/pf/usr/share/con-ng/accounts-base/shadow" || fail "the accounts base: root's shadow"

# LLDP and CDP: this make has too little memory for con-neighbours, which listens, and sends them
# by con-announce, once a minute. The Opengear has no other; the SLC's
# image has both and runs one of them (tests/test_console_net.sh). The memory that
# decides is said in one place (console/internal/lowram).
mk=$PWD/br-external/package/con-ng-console-c/con-ng-console-c.mk
for u in 'conproxy 108 conproxy 108' 'condial 109 condial 109'; do
    grep -qE "^[[:space:]]$u \\* - - - " "$mk" || fail "the account $u"
done
grep -qE '^[[:space:]]con-neigh 105 con-neigh 105 \* - - - ' "$mk" || fail "con-announce's account"
if grep -rhE 'con-neighbours' "$O" "$PWD/br-external/configs/con_ng_opengear_defconfig" | grep -qv '^[[:space:]]*#'; then fail "con-neighbours in the Opengear's image"; fi
if grep -rnE 'NeedKB|96 ?<< ?10|98304' "$PWD/console-c/src" "$PWD/console-c/announce" "$O" "$PWD/br-external/board/con-ng/rootfs-overlay"; then fail "a second place for the limit of internal/lowram"; fi
[ -x "$O/usr/sbin/con-net" ] || fail "con-net is not executable"
for f in $(sed -n 's/^CON_NG_CONSOLE_C_WEB_WITHOUT = //p' "$PWD/br-external/package/con-ng-console-c/con-ng-console-c.mk"); do
    [ -f "$PWD/console/internal/web/static/$f" ] || fail "$f, left out of the image, is not among the page's files"
done

if [ "$failures" -gt 0 ]; then
    echo "test_overlay (opengear): $failures failure(s)"
    exit 1
fi
echo "test_overlay (opengear): all passed"
