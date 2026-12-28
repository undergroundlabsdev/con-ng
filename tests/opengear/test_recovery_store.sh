#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the recovery file server's store on the Opengear (usr/lib/con-ng/recovery-store)
# and of what starts and stops it (console-sync, S70console, con-reset, S50sshd), with stand-ins
# for the drive, mke2fs and its kin, mount, ip, sshd, con-recovery and con-consoled: off by
# default, no drive or a drive not prepared, the partition's three states, sizes, the chosen
# sockets, sshd's block and its refusal, letting go, a failed drive. The real drive, mounts and
# servers: test_recovery_e2e.sh. Run from the repository root.
set -u
O=$PWD/br-external/board/opengear-im42xx/rootfs-overlay
SH=sh
command -v busybox > /dev/null 2>&1 && busybox sh -c true 2> /dev/null && SH="busybox sh"
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'store stop > /dev/null 2>&1; find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT
failures=0
ok() { echo "ok: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
check() { w=$1; shift; if "$@"; then ok "$w"; else fail "$w (log: $(tail -n 4 "$T/log"); calls: $(tail -n 8 "$T/calls"))"; fi; }
no() { ! "$@"; }
logged() { grep -qF -- "$1" "$T/log"; }
called() { grep -qE -- "$1" "$T/calls"; }
wait_for() { n=0; until "$@"; do [ $n -lt 60 ] || return 1; sleep 0.1; n=$((n + 1)); done; }

R=$T/run B=$T/run/usb
mkdir -p "$T/bin" "$T/keep" "$T/state" "$B/system" "$B/logs" "$T/dev" "$T/sys/sda/sda3" "$T/proc"
: > "$T/calls"; : > "$T/log"; : > "$T/mounts"; : > "$T/dev/sda"
stub() { { echo '#!/bin/sh'; echo "T='$T'"; echo "echo \"$1 \$*\" >> \"\$T/calls\""; cat; } > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
printf '#!/bin/sh\nif [ $# = 2 ]; then cat >> "%s/log"; else shift 2; echo "$*" >> "%s/log"; fi\n' "$T" "$T" > "$T/bin/logger"; chmod +x "$T/bin/logger"
stub chown < /dev/null; stub sync < /dev/null; stub blkid < /dev/null
stub nice << 'X'
shift 2; exec "$@"
X
stub e2fsck << 'X'
exit "$(cat "$T/fsck" 2> /dev/null || echo 0)"
X
stub e2label << 'X'
[ $# = 2 ] && { echo "$2" > "$T/label"; exit 0; }
[ ! -e "$T/fail.read" ] || exit 1
cat "$T/label" 2> /dev/null
X
stub mke2fs << 'X'
for a; do l=$a; done
echo "${l%m}" > "$T/size"; echo con-ng-rec-new > "$T/label"
n=$(($(cat "$T/made" 2> /dev/null || echo 0) + 1)); echo $n > "$T/made"; echo "uuid-$n" > "$T/uuid"
X
# a drive that cannot be read, or written: dd says so, as it does
stub dd << 'X'
case " $* " in
*" if=$T/dev/"*) [ ! -e "$T/fail.read" ] || { echo "dd: read error" >&2; exit 1; } ;;
*" of=$T/dev/"*) [ ! -e "$T/fail.write" ] || { echo "dd: write error" >&2; exit 1; } ;;
esac
exec /bin/dd "$@"
X
stub tune2fs << 'X'
echo "Filesystem UUID:          $(cat "$T/uuid" 2> /dev/null)"
echo "Block count: $(($(cat "$T/size") * 256))"; echo "Block size: 4096"
X
stub resize2fs << 'X'
[ ! -e "$T/fail.resize" ] || exit 1
echo "${2%M}" > "$T/size"
X
stub mount << 'X'
p= d=
for a; do d=$p; p=$a; done
echo "$d $p ext4 rw,nosuid,nodev 0 0" >> "$T/mounts"
X
stub umount << 'X'
grep -v " $1 " "$T/mounts" > "$T/mounts.n"; mv "$T/mounts.n" "$T/mounts"
X
stub ip << 'X'
cat "$T/addr.$5" 2> /dev/null
X
stub sshd << 'X'
[ ! -e "$T/fail.sshd" ]
X
stub consoled << 'X'
case "$3" in recovery-env) cat "$T/env" ;; recovery-record) cat >> "$T/record" ;; esac
X
# con-recovery: round makes the usage; tftp stays, as a process with its real command line
cat > "$T/bin/con-recovery" << X
#!/bin/sh
echo "con-recovery \$*" >> "$T/calls"
case "\$1" in
part) [ ! -e "$T/fail.part" ] || { echo "the drive has a third partition that is not con-ng's" >&2; exit 1; }; [ -e "$T/dev/sda3" ] || head -c 2000000 /dev/zero > "$T/dev/sda3"; echo 9445376 > "$T/sys/sda/sda3/start" ;;
round) [ ! -e "$T/slow-round" ] || { : > "$T/in-round"; sleep 1; }; echo "1 2 3" > "\$4"; [ ! -e "$T/news" ] || { cat "$T/news"; mv "$T/news" "$T/news.old"; } ;;
tftp) cat /proc/self/oom_score_adj > "$T/oom"; trap 'kill \$!; exit 0' TERM; sleep 60 & wait \$! ;;
esac
X
chmod +x "$T/bin/con-recovery"
store() {
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_RECOVERY_PROG="$T/bin/con-recovery" CON_NG_STATE_DIR="$T/state" \
        CON_NG_KEEP_DIR="$T/keep" CON_NG_RUN="$R" CON_NG_SYS_BLOCK="$T/sys" CON_NG_DEV="$T/dev" CON_NG_PROC_MOUNTS="$T/mounts" CON_NG_SSHD="$T/bin/sshd" \
        CON_NG_SSHD_PID="$T/none" CON_NG_RECOVERY_TICK=0.1 $SH "$O/usr/lib/con-ng/recovery-store" "$@"
}
# env_is ENABLED CAP IFACES UPLOAD SFTP
env_is() {
    printf 'ENABLED=%s\nCAP_MIB=%s\nIFACES="%s"\nSLOW=1\nUPLOAD=%s\nSFTP=%s\n' "$1" "$2" "$3" "$4" "$5" > "$T/env"
    echo "$*" > "$T/state/new"; mv "$T/state/new" "$T/state/recovery.json"
}
ended() { [ ! -e "$R/recovery/pid" ]; }
closed() { [ "$(sed -n 2p "$R/sshd-recovery.conf")" = "    PasswordAuthentication no" ]; }
opened() { grep -q "LocalAddress" "$R/sshd-recovery.conf" 2> /dev/null; }
in_use() { printf '%s/sda1 %s/system ext4 rw 0 0\n%s/sda2 %s/logs ext4 rw 0 0\n' "$T/dev" "$B" "$T/dev" "$B" > "$T/mounts"; : > "$B/up"; }
mounted() { grep -q " $B/recovery " "$T/mounts"; }
forget() { for f; do rm -f "${T:?}/${f:?}"; done; }
fresh() {
    store stop > /dev/null 2>&1
    : > "$T/calls"; : > "$T/log"
    forget label uuid dev/sda3 fsck fail.part fail.resize fail.sshd fail.read fail.write keep/recovery-stores keep/recovery-erase
    in_use
}
touches='^(mount|mke2fs|con-recovery|e2label)'
echo '2: eth0 inet 10.0.0.5/24 scope global eth0\ x' > "$T/addr.eth0"
printf '3: eth1 inet 10.9.0.1/24 scope global eth1\n3: eth1 inet6 2001:db8::1/64 scope global\n3: eth1 inet6 fe80::1/64 scope link\n' > "$T/addr.eth1"

echo "== off, and no drive"
in_use; env_is 0 256 eth0 0 0; store run
check "off: ends, nothing mounted, the drive not touched" no called "$touches"
check "off: says for which settings" [ "$(cat "$R/recovery/idle")" = "$(ls -lni "$T/state/recovery.json")" ]
check "off: the device account's block is closed" closed
fresh; forget run/usb/up; env_is 1 256 eth0 0 1; store run
check "drive not in use: ends, not touched" no called "$touches"
fresh; echo "$T/dev/sda1 $B/system ext4 rw 0 0" > "$T/mounts"; store run & wait_for logged "the internal USB drive is not in use"
check "only one of con-usb's partitions mounted: off, said" logged "the internal USB drive is not in use"
check "... and not touched" no called "$touches"
fresh; : > "$T/fail.part"; store run & wait_for logged "not con-ng's"
check "a table that is not con-usb's: off, with con-recovery's reason" logged "the recovery store is off: the drive has a third partition that is not con-ng's"
sleep 0.5; check "... tried once" [ "$(grep -c 'con-recovery part' "$T/calls")" = 1 ]

echo "== the store made, mounted, served"
fresh; env_is 1 256 "eth0 eth1" 1 1; store run & wait_for opened
check "made, with only this kernel's features, at the cap" called '^mke2fs .*-O none,has_journal.* 256m$'
check "mounted nosuid,nodev" called "^mount .*nosuid,nodev,errors=remount-ro.* $T/dev/sda3 $B/recovery\$"
check "the label is final once it was made" [ "$(cat "$T/label")" = con-ng-recovery ]
check "TFTP on the chosen sockets, with upload" called "^con-recovery tftp -dir $B/recovery/files -iface eth0,eth1 -state $T/state .* -upload -slow\$"
check "sshd's block: the chosen sockets' addresses, no link-local" grep -qx "Match Group recovery LocalAddress 10.0.0.5,10.9.0.1,2001:db8::1" "$R/sshd-recovery.conf"
check "... confined to the store" grep -qx "    ChrootDirectory $B/recovery" "$R/sshd-recovery.conf"
check "... and closed for every other address" [ "$(tail -n 5 "$R/sshd-recovery.conf")" = "Match Group recovery
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication no
    MaxSessions 0" ]
check "the TFTP server ends before a session when memory runs out" [ "$(cat "$T/oom")" = 500 ]
check "... and recovery-store itself is ordinary" [ "$(cat "/proc/$(cat "$R/recovery/pid")/oom_score_adj")" = "$(cat /proc/self/oom_score_adj)" ]
check "pam_slc is told the sockets and the limits" [ "$(cat "$R/recovery/ssh-gate")" = "ifaces eth0 eth1
oom 500
most 3
each 2
free 8192" ]
check "an idle login ends" grep -q "ChannelTimeout session=300" "$R/sshd-recovery.conf"
check "the shell in the store is con-recovery" cmp -s "$T/bin/con-recovery" "$B/recovery/bin/con-recovery-shell"
check "usage is there for the web UI" [ "$(cat "$R/recovery/usage")" = "1 2 3" ]
echo "device or TFTP: new file x (3 bytes)" > "$T/news"; wait_for grep -q "new file x" "$T/record"
check "the round's lines are recorded" grep -qx "device or TFTP: new file x (3 bytes)" "$T/record"
: > "$T/calls"; echo "2: eth0 inet 10.0.0.77/24 scope global eth0" > "$T/addr.eth0"; wait_for called 'con-recovery tftp'
check "an address changed: TFTP started again, sshd's block follows" wait_for grep -q "LocalAddress 10.0.0.77," "$R/sshd-recovery.conf"
: > "$T/calls"; env_is 1 512 eth1 0 0; wait_for closed
check "sftp off: the block closed, still mounted" mounted
check "... and pam_slc's list gone" [ ! -e "$R/recovery/ssh-gate" ]
check "a new size waits for the next mount, said" wait_for logged "new size (512 MiB) takes effect when it is next mounted"
check "TFTP now on eth1 only, without upload" wait_for called '^con-recovery tftp .* -iface eth1 .*consoled -slow$'
env_is 0 512 eth1 0 0; wait_for ended
check "turned off: unmounted" no mounted
check "... no usage, no TFTP" [ -z "$(ls "$R/recovery/usage" "$R/recovery/tftp.pid" 2> /dev/null)" ]
check "... the last look records everything" called '^con-recovery round .* all$'

echo "== a store that is there"
: > "$T/calls"; env_is 1 512 eth0 0 0; store run & wait_for mounted
check "never made again" no called '^mke2fs'
check "grown to the cap" called "^resize2fs $T/dev/sda3 512M\$"
wait_for called 'con-recovery tftp'
: > "$T/slow-round"; wait_for [ -e "$T/in-round" ]; t0=$(date +%s); store stop
check "stop, in the middle of a round: by itself, not after 20 s by force" [ $(($(date +%s) - t0)) -lt 15 ]
rm -f "$T/slow-round"
check "stop: ended" ended
check "stop: nothing mounted" no mounted
: > "$T/fail.resize"; env_is 1 64 eth0 0 0; store run & wait_for mounted
check "holds more than a smaller cap: kept, said" logged "holds more than the new cap: kept at 512 MiB"
sed "s|\($B/recovery ext4\) rw|\1 ro|" "$T/mounts" > "$T/mounts.n"; mv "$T/mounts.n" "$T/mounts"
check "the drive failed (read only): off, said" wait_for logged "cannot be written any more (the drive failed)"
check "... and let go" wait_for no mounted
sleep 0.4; check "... not mounted again by itself" no mounted
forget run/usb/up; check "con-usb let the drive go: ended" wait_for ended
fresh; echo something > "$T/label"; store run & wait_for logged "not con-ng's"
check "another file system there: never made over" no called '^(mke2fs|mount)'
fresh; echo junk > "$T/dev/sda3"; store run & wait_for logged "not con-ng's"
check "unknown contents there: never made over" no called '^(mke2fs|mount)'
fresh; echo con-ng-rec-new > "$T/label"; store run & wait_for mounted
check "a make that did not end is made again" called '^mke2fs'
fresh; echo con-ng-recovery > "$T/label"; echo 64 > "$T/size"; echo 4 > "$T/fsck"; store run & wait_for logged "needs a repair"
check "past repair: not mounted" no mounted

fresh; head -c 2000000 /dev/zero > "$T/dev/sda3"; : > "$T/fail.read"; store run & wait_for logged "cannot be read"
check "a drive that cannot be read is not an empty one: never made over" no called '^(mke2fs|mount|resize2fs)'
fresh; echo con-ng-recovery > "$T/label"; echo 64 > "$T/size"; echo u1 > "$T/uuid"; : > "$T/fail.read"; store run & wait_for logged "cannot be read"
check "... nor one with a store on it" no called '^(mke2fs|mount)'
fresh; head -c 5000 /dev/zero > "$T/dev/sda3"; store run & wait_for logged "cannot be read"
check "a short read is no full one" no called '^mke2fs'
fresh; { head -c 60000 /dev/zero; echo x; head -c 100000 /dev/zero; } > "$T/dev/sda3"; store run & wait_for logged "not con-ng's"
check "something further in: not blank" no called '^mke2fs'
fresh; : > "$T/fail.part"; store run & wait_for logged "not con-ng's"
sleep 1.1; forget fail.part run/usb/up; in_use; check "let go and taken in use again within a round: tried again" wait_for mounted
store stop

echo "== a factory reset while the drive is away, or fails"
fresh; store run & wait_for mounted; store stop; id=$(cat "$T/uuid")
check "a store that is used is remembered on the flash" grep -qx "$id" "$T/keep/recovery-stores"
mv "$T/sys/sda" "$T/sys-away"
r=$(store wipe); rc=$?
check "wipe, the drive away: an error, said ($r)" [ $rc != 0 ] && check "... with the reason" eval 'case "$r" in *"not there"*) ;; *) false ;; esac'
mv "$T/sys-away" "$T/sys/sda"; : > "$T/calls"; in_use; store run & wait_for mounted
check "back: emptied before it is mounted" eval '[ "$(grep -nE "^(mke2fs|mount)" "$T/calls" | head -n 1 | grep -c mke2fs)" = 1 ]'
check "... said" logged "factory reset"
store stop; check "... and not a second time" [ ! -e "$T/keep/recovery-erase" ]
: > "$T/calls"; in_use; store run & wait_for mounted; check "... the new one is kept" no called '^mke2fs'; store stop
: > "$T/fail.read"; : > "$T/fail.write"; r=$(store wipe); rc=$?
check "wipe, the drive fails: an error, said ($r)" [ $rc != 0 ]
forget fail.read fail.write; : > "$T/calls"; in_use; : > "$T/fail.write"; store run & wait_for logged "could not be emptied"
check "cannot be emptied: never mounted" no called '^mount'
store stop; forget fail.write; : > "$T/calls"; in_use; store run & wait_for mounted; check "readable again: emptied first" called '^mke2fs'
store stop; : > "$T/fail.read"; head -c 2000000 /dev/urandom > "$T/dev/sda3"; store wipe > /dev/null; forget fail.read
check "wipe: a label that cannot be read, at the store's place: emptied" [ "$(head -c 1048576 "$T/dev/sda3" | tr -d '\000' | wc -c)" = 0 ]
fresh; store run & wait_for mounted; r=$(store wipe); check "wipe while it is mounted: an error, remembered ($r)" [ -s "$T/keep/recovery-erase" ]
store stop
fresh; store run & wait_for mounted; id=$(cat "$T/uuid"); store stop
check "id: the store's on that drive" [ "$(store id sda)" = "$id" ]
check "... none on another" [ -z "$(store id sdb)" ]
echo other-id >> "$T/keep/recovery-stores"; echo "$id" > "$T/keep/recovery-erase"
store forget "$id"; check "forget: no longer looked for, the others are" [ "$(cat "$T/keep/recovery-stores")$(cat "$T/keep/recovery-erase" 2> /dev/null)" = other-id ]
# "all": a reset that did not know which stores were used
fresh; store run & wait_for mounted; store stop; echo all > "$T/keep/recovery-erase"
: > "$T/calls"; in_use; store run & wait_for mounted; check "all: a store noted since the reset is kept" no called '^mke2fs'; store stop
echo other-id > "$T/keep/recovery-stores"; : > "$T/calls"; in_use; store run & wait_for mounted
check "... another is emptied" called '^mke2fs'; store stop
: > "$T/calls"; in_use; store run & wait_for mounted; check "... once" no called '^mke2fs'; store stop
echo other-id > "$T/keep/recovery-stores"; forget keep/recovery-erase
store forget ""; check "forget nothing: nothing" [ "$(cat "$T/keep/recovery-stores")" = other-id ]
fresh; rm -rf "${T:?}/keep"; : > "$T/keep"; store run & wait_for logged "could not be noted"
check "a store that cannot be noted on the flash is not used" no called '^mount'
store stop; rm -f "${T:?}/keep"; mkdir "$T/keep"

echo "== sshd refuses the lines"
fresh; echo con-ng-recovery > "$T/label"; echo u2 > "$T/uuid"; : > "$T/fail.sshd"; env_is 1 64 eth0 0 1; store run & wait_for logged "sshd refused"
check "refused: closed" wait_for closed
sleep 0.4; check "... tried once" [ "$(grep -c '^sshd' "$T/calls")" = 1 ]
store stop

echo "== console-sync, S50sshd, wipe"
stub rstore < /dev/null
sync1() {
    : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$R" CON_NG_PROC="$T/proc" \
        CON_NG_KILL=true CON_NG_KILLALL=true CON_NG_SSHD="$T/bin/sshd" CON_NG_RECOVERY_STORE="$T/bin/rstore" CON_NG_S60LIGHTTPD=true \
        CON_NG_NET_APPLY=true CON_NG_LIGHTTPD=true CON_NG_SYNC_ONCE=1 $SH "$O/usr/lib/con-ng/console-sync"
    sleep 0.2
}
forget run/recovery/idle; : > "$B/up"; sync1
check "console-sync starts it" called '^rstore run'
ls -lni "$T/state/recovery.json" > "$R/recovery/idle"; sync1; check "... not for settings it ended for" no called '^rstore'
env_is 1 128 eth0 0 0; mkdir -p "$T/proc/77"; echo recovery-store > "$T/proc/77/comm"; echo 77 > "$R/recovery/pid"; sync1
check "... not while it runs" no called '^rstore'
echo sh > "$T/proc/77/comm"; sync1; check "... again when it is gone" called '^rstore run'
forget run/usb/up; sync1; check "... not without the drive" no called '^rstore'
: > "$B/up"; mv "$T/state/recovery.json" "$T/r.json"; ln -s "$T/r.json" "$T/state/recovery.json"; sync1; check "... not for a link" no called '^rstore'
mkdir -p "$T/k"; echo k > "$T/k/key"; stub keygen < /dev/null; forget run/sshd-recovery.conf
CON_NG_HOSTKEY="$T/k/key" CON_NG_SSHD="$T/bin/sshd" CON_NG_KEYGEN="$T/bin/keygen" CON_NG_SSHD_HOSTKEY_FILE="$R/sshd-hostkey" \
    $SH "$O/etc/init.d/S50sshd" start > /dev/null
want=$(sed -n '/^RCLOSED="/,/"$/p' "$O/usr/lib/con-ng/recovery-store" | sed 's/^RCLOSED="//;s/"$//')
check "S50sshd writes the closed block, recovery-store's" [ "$(cat "$R/sshd-recovery.conf")" = "$want" ]
check "sshd_config ends with the include" [ "$(tail -n 1 "$O/etc/ssh/sshd_config")" = "Include /run/con-ng/sshd-recovery.conf" ]
fresh; forget run/usb/up; echo con-ng-recovery > "$T/label"; head -c 2000000 /dev/urandom > "$T/dev/sda3"
store wipe; check "wipe: the store's first MiB zeroed" [ "$(head -c 1048576 "$T/dev/sda3" | tr -d '\000' | wc -c)" = 0 ]
echo other > "$T/label"; echo data > "$T/dev/sda3"; store wipe; check "wipe: another partition is left" [ "$(cat "$T/dev/sda3")" = data ]

[ $failures = 0 ] && echo PASS && exit 0
echo "$failures failed"
exit 1
