#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the Opengear's internal USB drive and second image, on the workstation: con-usb,
# S00second, boot-confirm, con-reset and S10settings' use-copy together, with the real
# con-second (built here). It runs in a user and mount namespace of its own (unshare -Urm): bind
# mounts and tmpfs are real; an ext4 or JFFS2 "mount" is a bind of a directory that stands for
# the partition ($T/fs/NAME). The preparing of the drive uses the real mke2fs, e2fsck and
# sfdisk on sparse files.
# Run from the repository root, under sh, then again with BusyBox's applets first in PATH.
set -u
if [ -z "${IN_NS:-}" ]; then
    unshare -Urm true 2> /dev/null || { echo "SKIP: no user namespaces here"; exit 0; }
    IN_NS=yes exec unshare -Urm sh "$0" "$@"
fi
PATH=$PATH:/sbin:/usr/sbin
HERE=$PWD
O=$HERE/br-external/board/opengear-im42xx/rootfs-overlay
CU=$O/usr/sbin/con-usb
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
mount --make-rprivate / 2> /dev/null
mount -t tmpfs tmpfs "$T" || exit 2
trap 'cd /; umount -l "$T"; rmdir "$T"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
calls() { cat "$T/calls" 2> /dev/null; }
sum() { sha256sum "$1" | cut -d' ' -f1; }
for f in "$CU" "$O/etc/init.d/S00second" "$O/etc/init.d/S15usb" "$O/etc/init.d/S98bootconfirm" "$O/usr/lib/con-ng/boot-confirm" "$O/usr/lib/con-ng/force-restart"; do
    [ -x "$f" ] || fail "$f is not executable"
    sh -n "$f" || fail "$f does not parse"
done
mkdir -p "$T/bin" "$T/real"
${CC:-cc} -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O1 -Iconsole-c/src -o "$T/real/con-second" \
    console-c/src/con-second.c console-c/src/bootrec.c console-c/src/kexecimg.c console-c/src/sha256.c ||
    { echo "FAIL: con-second does not build"; exit 1; }

make -s -C console-c BUILD="$T/build" -j"$(nproc)" "$T/build/con-consoled" > "$T/build.out" 2>&1 || { echo "FAIL: con-consoled does not build: $(tail -n 5 "$T/build.out")"; exit 1; }

# ---- the fakes ----
RM=$(command -v mount) RU=$(command -v umount)
# mounts: /proc/mounts, with the types the fake mounts stand for.
cat > "$T/bin/remounts" << EOF
#!/bin/sh
grep " $T/" /proc/mounts | while read -r d p t o r; do
    grep -qx "\$p" "$T/jffs2-at" 2> /dev/null && t=jffs2
    echo "\$d \$p \$t \$o \$r"
done > "$T/mounts"
EOF
cat > "$T/bin/mount" << EOF
#!/bin/sh
echo "mount \$*" >> "$T/calls"
case "\$1" in --bind) "$RM" "\$@"; rc=\$?; "$T/bin/remounts"; exit \$rc ;; esac
t="" o=""
while [ \$# -gt 2 ]; do case "\$1" in -t) t=\$2; shift 2 ;; -o) o=\$2; shift 2 ;; *) shift ;; esac; done
case "\$t" in
ext4 | jffs2)
    dev=\${1##*/}; dev=\${dev#mtd:}
    [ -e "$T/bad-\$dev" ] && { echo "mount: \$dev: bad superblock (fake)" >&2; exit 32; }
    [ -d "$T/fs/\$dev" ] || { echo "mount: \$dev: no file system (fake)" >&2; exit 32; }
    "$RM" --bind "$T/fs/\$dev" "\$2" || exit 1
    case ",\$o," in *,ro,*) "$RM" -o remount,ro,bind "\$2" ;; esac
    [ "\$t" != jffs2 ] || echo "\$2" >> "$T/jffs2-at"
    true ;;
"") exit 32 ;;
tmpfs*) case "\$2" in */usb/uplink) [ ! -e "$T/bad-tmpfs" ] || exit 32 ;; esac; "$RM" -t "\$t" -o "\$o" "\$1" "\$2" ;;
*) "$RM" -t "\$t" -o "\$o" "\$1" "\$2" ;;
esac
rc=\$?
"$T/bin/remounts"
exit \$rc
EOF
cat > "$T/bin/umount" << EOF
#!/bin/sh
"$RU" "\$@" 2> /dev/null
rc=\$?
"$T/bin/remounts"
exit \$rc
EOF
for n in consoled logger reboot s60 s70 s99 modprobe chown partprobe fstrim; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$n" "$T" > "$T/bin/$n"
done
# (the real one's "refuse": whose logins are refused)
cat > "$T/bin/consoled" << EOF
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
case " \$* " in *" settings-keep "*) [ ! -e "$T/keep-fails" ] || { echo "con-consoled: the reason of the test" >&2; exit 1; } ;; esac
case " \$* " in *" refuse "* | *" settings-keep "*) exec "$T/build/con-consoled" "\$@" ;; esac
exit 0
EOF
# dd: one that writes a settings copy takes as long as slow-dd says once it has written (the mark: it has).
# Zeros on the whole drive (a sparse file): a hole made there reads the same and takes no memory; a
# clock goes on by 3 s each time. At the count in dd-at, dd-does happens instead (\$PPID: con-usb).
cat > "$T/bin/dd" << EOF
#!/bin/sh
case " \$* " in *" if=/dev/zero of=$T/dev/sda "*" seek="*)
    n=\$((\$(cat "$T/dd-n" 2> /dev/null || echo 0) + 1)); echo \$n > "$T/dd-n"
    [ "\$n" != "\$(cat "$T/dd-at" 2> /dev/null)" ] || { . "$T/dd-does"; }
    for a; do case "\$a" in bs=* | seek=* | count=*) eval "\$a" ;; esac; done
    case " \$* " in *notrunc*fsync*) ;; *) echo "\$*" >> "$T/dd-bad" ;; esac
    echo "\$((\$(cut -d. -f1 "$T/up") + 3)).00 1.00" > "$T/up"
    exec /usr/bin/fallocate --punch-hole -o \$((bs * seek)) -l \$((bs * count)) "$T/dev/sda" ;;
esac
PATH=\${PATH#"$T/bin:"} dd "\$@"
rc=\$?
case " \$* " in *"/settings/.new "*) [ ! -e "$T/slow-dd" ] || { : > "$T/dd-wrote"; sleep "\$(cat "$T/slow-dd")"; } ;; esac
exit \$rc
EOF
printf '#!/bin/sh\ncat "%s/labels/${1##*/}"\n' "$T" > "$T/bin/e2label"
printf '#!/bin/sh\necho "Filesystem state:         $(cat "%s/state/${2##*/}" 2> /dev/null || echo clean)"\n' "$T" > "$T/bin/tune2fs"
cat > "$T/bin/e2fsck" << EOF
#!/bin/sh
echo "e2fsck \$*" >> "$T/calls"
rm -f "$T/state/\${2##*/}" "$T/bad-\${2##*/}"
exit \$(cat "$T/fsck-rc" 2> /dev/null || echo 1)
EOF
cat > "$T/bin/conflash" << EOF
#!/bin/sh
echo "conflash \$*" >> "$T/calls"
[ "\$1" != drive-needed ] || { cat "$T/drive-needed" 2> /dev/null; exit; }
if [ "\$1" = format-settings ]; then
    mv "$T/fs/con-ng-settings" "$T/fs/old-settings.\$\$"
    mkdir -p "$T/fs/con-ng-settings"
    case " \$* " in *" --unmarked "*) ;; *) echo m > "$T/fs/con-ng-settings/.con-ng-settings" ;; esac
    while [ \$# -gt 1 ]; do [ "\$1" != --reset-ids ] || cp "\$2" "$T/fs/con-ng-settings/.reset-ids"; [ "\$1" != --recovery-ids ] || cp "\$2" "$T/fs/con-ng-settings/recovery-erase"; shift; done
fi
exit 0
EOF
# sync: the files here are plain ones, and the real one waits for the whole machine's disk (over 20 s while images are built).
printf '#!/bin/sh\nexit 0\n' > "$T/bin/sync"
chmod +x "$T/bin"/*

# end-group: ends what this test runs in the process group that the file s00.pid names, itself aside. Never by the
# number alone: once that group has ended it may be another program's, within seconds on a busy machine.
cat > "$T/bin/end-group" << EOF
#!/bin/sh
[ -s "$T/s00.pid" ] || exit 0
l=""
for p in \$(pgrep -g "\$(cat "$T/s00.pid")" 2> /dev/null); do
    [ "\$p" != \$\$ ] && { tr '\\0' '\\n' < "/proc/\$p/environ"; } 2> /dev/null | grep -qF "$T/" && l="\$l \$p"
done
[ -z "\$l" ] || kill -9 \$l 2> /dev/null
exit 0
EOF
chmod +x "$T/bin/end-group"

# The real con-second (its "exec" and kexec_load written down instead).
cat > "$T/bin/con-second" << EOF
#!/bin/sh
echo "con-second \$*" >> "$T/calls"
[ "\$1" != "\$(cat "$T/cut" 2> /dev/null)" ] || { : > "$T/was-cut"; "$T/bin/end-group"; }
[ "\$1 \$2" != "\$(cat "$T/cut-after" 2> /dev/null)" ] || after=yes
case "\$1" in
exec)
    [ ! -e "$T/exec-fails" ] || { echo "con-second: not started (fake)" >&2; exit 1; }
    echo yes > "$T/started"; "$T/bin/end-group" ;; # (a kexec ends everything)
esac
env CON_NG_KEXEC_DUMP="$T/dump" CON_NG_PROC="$T/proc" CON_NG_SYS_MTD="$T/sysmtd" CON_NG_DEV="$T/mtd" "$T/real/con-second" "\$@"
rc=\$?
[ -z "\$after" ] || { : > "$T/was-cut"; "$T/bin/end-group"; }
exit \$rc
EOF
chmod +x "$T/bin/con-second"
python3 -I - "$T" << 'PY'
import os, struct, sys
t = sys.argv[1]
def image(version, n):
    p = os.urandom(n)
    k = 0x800 + 4096
    s = bytearray(0x800)
    struct.pack_into("<9I", s, 0, 0xEA00002A, 0x42534E43, 0x01000000, 0x00800000, 0x800, 0x03FFE000, k, 0x01800000, 3)
    s[84:84 + len(version)] = version
    z = bytearray(os.urandom(4096)); struct.pack_into("<3I", z, 0x24, 0x016F2818, 0, 4096)
    return b"\x45\x3d\xcd\x28" + struct.pack("<I", 8 + n) + p + bytes(s) + bytes(z)
open(t + "/one.bin", "wb").write(image(b"con-ng one", 4000))
open(t + "/two.bin", "wb").write(image(b"con-ng two", 8000))
os.makedirs(t + "/proc", exist_ok=True)
open(t + "/proc/atags", "wb").write(struct.pack("<5I", 5, 0x54410001, 1, 4096, 0) + struct.pack("<4I", 4, 0x54410002, 0x4000000, 0) + struct.pack("<2I", 0, 0))
PY

PORT1=pci0000:00/0000:00:0c.2/usb1/1-1/1-1:1.0/host0/target0:0:0/0:0:0:0/block
plug() { # plug NAME SYSFS-PATH: a disk there
    mkdir -p "$T/devices/$2/$1/device" "$T/sysblock"
    echo 30670848 > "$T/devices/$2/$1/size"
    echo "FireFly" > "$T/devices/$2/$1/device/model"
    ln -sfn "$T/devices/$2/$1" "$T/sysblock/$1"
}
unplug() { rm -f "$T/sysblock"/sd*; mkdir -p "$T/sysblock"; }
clear_mounts() {
    cd "$HERE" || exit 2
    for m in $(awk -v t="$T/" 'index($2, t) == 1 { print $2 }' /proc/mounts | sort -r); do "$RU" -l "$m" 2> /dev/null; done
}
# aside NAME...: what an earlier case left is moved out of the way (the whole is a tmpfs).
mkdir -p "$T/old"
aside() {
    to=$(mktemp -d "$T/old/XXXXXX")
    for f; do [ -e "$T/$f" ] && mv "$T/$f" "$to/"; done
    return 0
}
# fresh: a unit running from the flash with its settings on it, and a prepared empty drive.
fresh() {
    clear_mounts
    aside settings run fs dev labels state bad-sda1 bad-sda2 fsck-rc away mtd sysmtd held
    mkdir -p "$T/mtd" "$T/sysmtd/mtd3" "$T/sysmtd/mtd5" "$T/held"
    echo con-ng-image > "$T/sysmtd/mtd3/name"; echo 2359296 > "$T/sysmtd/mtd3/offset"; echo 13893632 > "$T/sysmtd/mtd3/size"; echo 131072 > "$T/sysmtd/mtd3/erasesize"
    echo con-ng-bootrec > "$T/sysmtd/mtd5/name"; echo 16515072 > "$T/sysmtd/mtd5/offset"; echo 131072 > "$T/sysmtd/mtd5/size"; echo 131072 > "$T/sysmtd/mtd5/erasesize"
    head -c 131072 /dev/zero | tr '\000' '\377' > "$T/mtd/mtd5"
    { cat "$T/one.bin"; head -c 13893632 /dev/zero | tr '\000' '\377'; } | head -c 13893632 > "$T/mtd/mtd3"
    unplug
    mkdir -p "$T/settings" "$T/run" "$T/dev" "$T/labels" "$T/state" "$T/fs/sda1" "$T/fs/sda2" "$T/fs/con-ng-settings"
    key_is "$KEY"
    plug sda "$PORT1"
    : > "$T/dev/sda1"; : > "$T/dev/sda2"
    echo con-ng-system > "$T/labels/sda1"; echo con-ng-logs > "$T/labels/sda2"
    : > "$T/console"; : > "$T/calls"; : > "$T/jffs2-at"
    echo "100.00 1.00" > "$T/up"
    echo "console=x con-ng.boot=flash" > "$T/cmdline"
    echo flash > "$T/run/image-running"; echo flash > "$T/run/settings-source"
    s=$T/fs/con-ng-settings
    mkdir -p "$s/console" "$s/ssh" "$s/logs" "$s/seedrng"; chmod 700 "$s/console"
    echo m > "$s/.con-ng-settings"; echo SEED > "$s/seedrng/seed.credit"
    echo '{"users":["first"]}' > "$s/console/users.json"
    echo TLSKEY > "$s/console/tls-key.pem"; echo HOSTKEY > "$s/ssh/ssh_host_ed25519_key"; chmod 600 "$s/ssh/ssh_host_ed25519_key"
    echo "line" > "$s/console/audit.log"; echo hash > "$s/root.hash"; echo '{"good":1}' > "$s/network.good.json"
    "$T/bin/mount" -t jffs2 -o rw mtd:con-ng-settings "$T/settings"
    "$T/bin/mount" -t tmpfs -o mode=0750 tmpfs "$T/settings/logs"
}
envs() {
    env PATH="$T/bin:$PATH" CON_NG_SYS_BLOCK="$T/sysblock" CON_NG_DEV="$T/dev" CON_NG_PROC_MOUNTS="$T/mounts" CON_NG_CMDLINE="$T/cmdline" \
        CON_NG_UPTIME="$T/up" CON_NG_SETTINGS_DIR="$T/settings" CON_NG_STATE_DIR="$T/settings/console" CON_NG_RUN="$T/run" \
        CON_NG_LOGS_DIR="$T/settings/logs" CON_NG_SSH_KEYDIR="$T/settings/ssh" CON_NG_ROOT_HASH="$T/settings/root.hash" \
        CON_NG_NET_GOOD="$T/settings/network.good.json" CON_NG_SEED_DIR="$T/settings/seedrng" CON_NG_KEYGEN=true \
        CON_NG_CONSOLED="$T/bin/consoled" CON_NG_CON_FLASH="$T/bin/conflash" CON_NG_S70="$T/bin/s70" CON_NG_S60="$T/bin/s60" \
        CON_NG_REBOOT="$T/bin/reboot" CON_NG_DROP_CACHES="$T/drop" CON_NG_CONSOLE="$T/console" CON_NG_LOG_SWITCH_WAIT=0 \
        CON_NG_FORCE_RESTART="$O/usr/lib/con-ng/force-restart" CON_NG_FORCE_WAIT="${FW:-0}" CON_NG_FORCE_HOLD=0 CON_NG_SOFT_LIMIT=0 \
        CON_NG_WATCHDOG_PIDFILE="$T/run/watchdog.pid" CON_NG_SECOND="$T/bin/con-second" \
        CON_NG_RECOVERY_STORE="$O/usr/lib/con-ng/recovery-store" CON_NG_KEEP_DIR="$T/settings" CON_NG_SSHD=true CON_NG_SSHD_PID="$T/none" \
        CON_NG_SYS_NET="$T/net" CON_NG_OOM="$T/oom" CON_NG_UPLINK_FILES="$T/bin/uplink-files" CON_NG_OWNERS="$(id -u)" CON_NG_UPLINK_UID="$(id -u)" \
        CON_NG_AS_CONSOLED=1 CON_NG_FOLDER_LIB="$O/usr/lib/con-ng/consoled-folder" CON_NG_CON_USB="${USB_CMD:-$CU}" CON_NG_ROOT_ONLY=no CON_NG_USB_ROUND="${USB_ROUND:-1}" CON_NG_COPIES_WAIT="${COPIES_WAIT:-30}" "$@"
}
rec() { "$T/bin/con-second" "$@"; }
cu() { envs $SH "$CU" "$@"; }
# hold NAME: another has the lock $T/run/NAME, from now until let_lock (never for a time only: on a
# loaded machine what is tested may come after it).
hold() {
    rm -f "$T/lock-held"
    ( exec 7>> "$T/run/$1"; flock 7; : > "$T/lock-held"; exec sleep 3600 ) &
    hold=$!
    i=0; until [ -f "$T/lock-held" ] || [ $i -ge 600 ]; do sleep 0.1; i=$((i + 1)); done
    [ -f "$T/lock-held" ] || fail "the test could not take the lock $1"
}
let_lock() { kill $hold; wait $hold 2> /dev/null; }
# u SCRIPT: con-usb's functions, run in one shell (the service's rounds, one at a time).
u() { envs $SH -c 'set -- --lib; . "$0"; '"$1" "$CU"; }
cps() { ls "$T/fs/sda1/settings" 2> /dev/null | grep '\.tar$' | sort -t- -k2,2; }
ncps() { cps | wc -l | tr -d ' '; }
newest() { cps | tail -n 1; }
intar() {
    case "$2" in
    console/*) tar -xOf "$T/fs/sda1/settings/$1" ./console.tar 2> /dev/null | tar -xOf - "./${2#console/}" 2> /dev/null ;;
    *) tar -xOf "$T/fs/sda1/settings/$1" "./$2" 2> /dev/null ;;
    esac
}
consoletar() { tar -xOf "$T/fs/sda1/settings/$1" ./console.tar 2> /dev/null | tar -tf -; }
# The service's first rounds (a change must stand still for one); it then ends without a word,
# as at a power cut.
UP='begin; round; round; round; notes'
# The next start: on the flash's settings, or with them unusable (S10settings' use-copy).
# key_is WORD: what con-key load found in the flash ("": there is no such file). At each start it finds it only
# after S10settings (settle, use-copy) has run: S12key.
key_is() { KEY=$1; if [ -n "$1" ]; then mkdir -p "$T/run/key"; printf '%s 0123456789abcdef\nwhy\n' "$1" > "$T/run/key/state"; else rm -rf "$T/run/key"; fi; }
KEY=""
power_cut() { clear_mounts; aside run; mkdir -p "$T/run"; [ -z "${CUT:-}" ] || echo cut > "$T/run/not-whole"; echo flash > "$T/run/image-running"; : > "$T/jffs2-at"; "$T/bin/remounts"; }
boot_nor() {
    power_cut
    "$T/bin/mount" -t jffs2 -o rw mtd:con-ng-settings "$T/settings"
    mkdir -p "$T/settings/logs"
    "$T/bin/mount" -t tmpfs -o mode=0750 tmpfs "$T/settings/logs"
    echo flash > "$T/run/settings-source"
    cu settle # as S10settings does
    key_is "$KEY"
}
boot_copy() {
    power_cut
    aside settings
    mkdir -p "$T/settings"
    n=$(cu use-copy 0) || return 1
    echo "copy $n" > "$T/run/settings-source"
    key_is "$KEY"
}

# The end of the service (a shutdown): whatever it is doing, by itself, soon, with a last copy of
# what was changed since its last round.
end_suite() {
SH=$1
echo "-- the service's end under $SH"
for when in asleep "in a round"; do
    fresh; r=60
    [ "$when" = asleep ] || r=1
    USB_ROUND=$r cu start
    i=0; until grep -q "drive is in use" "$T/console" || [ $i -ge 300 ]; do sleep 0.1; i=$((i + 1)); done
    if [ "$when" = asleep ]; then
        i=0; until [ -s "$T/run/usb.pid.nap" ] || [ $i -ge 300 ]; do sleep 0.1; i=$((i + 1)); done
        echo "{\"users\":[\"at the end\"]}" > "$T/settings/console/users.json"
    else
        # (a round that copies: the change stands still for one, then dd is slow)
        echo 2 > "$T/slow-dd"; rm -f "$T/dd-wrote"
        echo "{\"users\":[\"in the round\"]}" > "$T/settings/console/users.json"
        i=0; until [ -e "$T/dd-wrote" ] || [ $i -ge 600 ]; do sleep 0.1; i=$((i + 1)); done
        [ -e "$T/dd-wrote" ] || fail "the service's end, $when: no copy was begun: $(cat "$T/console")"
        echo "{\"users\":[\"at the end\"]}" > "$T/settings/console/users.json"
    fi
    t0=$(cut -d" " -f1 /proc/uptime | tr -d .); cu stop; t1=$(cut -d" " -f1 /proc/uptime | tr -d .)
    rm -f "$T/slow-dd"
    echo "   $when: ended in $(((t1 - t0) / 100)).$(((t1 - t0) / 10 % 10)) s ($(cat "$T/run/usb/ended" 2> /dev/null))"
    [ $((t1 - t0)) -lt 4000 ] && [ -s "$T/run/usb/ended" ] || fail "the service's end, $when: not by itself: $(cat "$T/console")"
    [ "$(intar "$(newest)" console/users.json)" = '{"users":["at the end"]}' ] || fail "the service's end, $when: no last copy: $(cps) $(intar "$(newest)" console/users.json)"
    [ -z "$(ls "$T/run"/usb.pid* 2> /dev/null)" ] || fail "the service's end, $when: left: $(ls "$T/run")"
    grep -q "$T/run/usb/" "$T/mounts" && fail "the service's end, $when: mounts left: $(cat "$T/mounts")"
done
}

run_suite() {
SH=$1
end_suite "$1"
echo "-- the internal drive under $SH"

# ---- which drive ----
fresh
[ "$(u find_drive)" = sda ] || fail "the internal drive is not found"
for p in platform/sl811-hcd/usb4/4-1/4-1:1.0/host0/t/x/block pci0000:00/0000:00:0c.2/usb1/1-2/1-2:1.0/host0/t/x/block \
    pci0000:00/0000:00:0c.2/usb1/1-1/1-1.1/1-1.1:1.0/host0/t/x/block pci0000:00/0000:00:0c.0/usb2/2-1/2-1:1.0/host0/t/x/block; do
    unplug; plug sda "$p"
    u find_drive > /dev/null && fail "a drive at $p was taken for the internal one"
    echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare went on with the drive at $p"
done
unplug; plug sda platform/sl811-hcd/usb4/4-1/4-1:1.0/host0/t/x/block; plug sdb "$PORT1"
[ "$(u find_drive)" = sdb ] || fail "the internal drive as sdb is not found"

# ---- prepare ----
if command -v mke2fs > /dev/null 2>&1 && command -v sfdisk > /dev/null 2>&1; then
    fresh
    truncate -s 5G "$T/dev/sda"; echo 10485760 > "$T/sysblock/sda/size"
    echo old > "$T/dev/sda1"
    mkdir -p "$T/fakes"
    for n in e2label tune2fs partprobe; do mv "$T/bin/$n" "$T/fakes/$n"; done
    cat > "$T/bin/partprobe" << EOF
#!/bin/sh
sfdisk -d "\$1" | sed -n 's/.*start= *\([0-9]*\), size= *\([0-9]*\), type=83.*/\1 \2/p' | {
    i=1
    [ ! -e "$T/sysblock/sda/sda3" ] || { echo gone > "$T/sysblock/sda/sda3/start"; : > "\$13"; }
    while read -r a b; do
        mkdir -p "$T/sysblock/sda/sda\$i"
        echo \$a > "$T/sysblock/sda/sda\$i/start"; echo \$b > "$T/sysblock/sda/sda\$i/size"
        : > "\$1\$i"; truncate -s \$((b * 512)) "\$1\$i"
        i=\$((i + 1))
    done
}
EOF
    chmod +x "$T/bin/partprobe"
    before=$(sum "$T/dev/sda1")
    # its images are the way back (con-flash says so): refused before the question
    echo "the second image on the drive is the system that runs now" > "$T/drive-needed"
    echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare: the only good image erased"
    grep -q "is the system that runs now.*con-flash no-way-back" "$T/out" && ! grep -q "ERASED" "$T/out" && [ "$(sum "$T/dev/sda1")" = "$before" ] || fail "prepare, the images needed: $(cat "$T/out")"
    rm "$T/drive-needed"
    echo yes | cu prepare > "$T/out" 2>&1 && fail "prepare: 'yes' is not 'erase', but it went on"
    [ "$(sum "$T/dev/sda1")" = "$before" ] || fail "prepare, not confirmed: written"
    grep -q "ALL OF THAT IS ERASED" "$T/out" && grep -q "sda1" "$T/out" || fail "prepare does not say what is erased: $(cat "$T/out")"
    # another drive has the name by the time "erase" is typed (sent once the question is there)
    { sleep 2; unplug; plug sda platform/sl811-hcd/usb4/4-1/4-1:1.0/host0/t/x/block; echo 10485760 > "$T/sysblock/sda/size"; echo erase; } | cu prepare > "$T/out" 2>&1 && fail "prepare: another drive than the one shown was erased"
    [ "$(sum "$T/dev/sda1")" = "$before" ] || fail "prepare, another drive: written"
    unplug; plug sda "$PORT1"; echo 10485760 > "$T/sysblock/sda/size"
    hold con-flash.lock
    echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare: went on while con-flash runs"
    let_lock
    # both locks are root's alone, made here or found with another mode (an older version's)
    for m in none 644; do
        for l in con-flash update; do
            rm -f "$T/run/$l.lock"
            [ $m = none ] || { : > "$T/run/$l.lock"; chmod $m "$T/run/$l.lock"; }
        done
        hold usb.copies.lock
        ( umask 022; echo erase | COPIES_WAIT=1 cu prepare > "$T/out" 2>&1 ) && fail "prepare ($m before): went on while a settings copy is made"
        let_lock
        grep -q "a copy is being made already" "$T/out" || fail "prepare ($m before), while a settings copy is made: $(cat "$T/out")"
        for l in con-flash update; do
            [ "$(stat -c %a "$T/run/$l.lock")" = 600 ] || fail "prepare, $l.lock ($m before): $(ls -l "$T/run/$l.lock")"
        done
    done
    # a helper nobody asks (somebody only looked at the page) holds its lock for 15 s: prepare waits,
    # and goes on (as far as the copies' lock, held here so that it does nothing)
    hold usb.copies.lock
    ( exec 9>> "$T/run/update.lock"; flock 9; sleep 17 ) & look=$!
    sleep 1; echo erase | COPIES_WAIT=1 cu prepare > "$T/out" 2>&1 && fail "prepare: went on while a settings copy is made"
    let_lock
    grep -q "a copy is being made already" "$T/out" || fail "prepare after a look at the page: $(cat "$T/out")"
    wait $look
    # an image on its way from the web page (its helper's lock)
    hold update.lock
    echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare: went on while an update is being sent"
    grep -q "an update is being sent from the web page: nothing done" "$T/out" || fail "prepare while an update is being sent: $(cat "$T/out")"
    [ "$(sum "$T/dev/sda1")" = "$before" ] || fail "prepare while an update is being sent: written"
    let_lock
    hold usb.copies.lock
    echo erase | COPIES_WAIT=1 cu prepare > "$T/out" 2>&1 && fail "prepare: went on while a settings copy is made"
    [ "$(sum "$T/dev/sda1")" = "$before" ] || fail "prepare, while a settings copy is made: written"
    let_lock; cu stop
    # a recovery store was used on it (the third partition; the flash remembers its id), another elsewhere
    mkdir -p "$T/sysblock/sda/sda3"; echo 9445376 > "$T/sysblock/sda/sda3/start"
    truncate -s 32M "$T/dev/sda3"; mke2fs -q -F -t ext4 -L con-ng-recovery "$T/dev/sda3" 2> /dev/null
    id=$(/sbin/tune2fs -l "$T/dev/sda3" | awk '/UUID/ { print $3 }')
    other=11111111-2222-3333-4444-555555555555
    printf '%s\n%s\n' "$other" "$id" > "$T/settings/recovery-stores"
    # the settings copies that were on it are overwritten, wherever they were: in the place of the system
    # partition (first and last bytes, and its middle), whatever the table says now, and in a partition with
    # its label elsewhere (another layout). MARKS: sectors
    marks="8192 8194 500001 1056767"; five="5000063 5002110 5002112 5065598"
    mark() { for m; do printf SECRET | command dd of="$T/dev/sda" bs=512 seek="$m" conv=notrunc 2> /dev/null; done; }
    marked() { for m; do command dd if="$T/dev/sda" bs=512 skip="$m" count=1 2> /dev/null | grep -q SECRET && printf '%s ' "$m"; done; }
    part5() { # (63: not aligned to anything)
        mkdir -p "$T/sysblock/sda/sda5"; echo 5000063 > "$T/sysblock/sda/sda5/start"; echo 65537 > "$T/sysblock/sda/sda5/size"
        rm -f "$T/dev/sda5"; truncate -s 32M "$T/dev/sda5"; mke2fs -q -F -t ext4 -L con-ng-system "$T/dev/sda5" 2> /dev/null
    }
    # ... cut off in the middle, twice: what was not reached is still known, and the service leaves the drive alone
    echo 'kill -9 $PPID; exit 1' > "$T/dd-does"; part5; mark $marks $five
    for at in 1 3; do
        rm -f "$T/dd-n"; echo $at > "$T/dd-at"; echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare, cut off: exit 0"
        [ "$(/sbin/e2label "$T/dev/sda5")" = con-ng-wiping ] || fail "prepare, cut off at $at: the older place is not known any more: $(/sbin/e2label "$T/dev/sda5")"
    done
    rm -f "$T/dd-at" "$T/dd-n"
    # ... a write that fails, a drive that goes away: said, and nothing goes on
    echo 'echo "dd: I/O error" >&2; exit 1' > "$T/dd-does"; echo 70 > "$T/dd-at"
    echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare: goes on after a write that failed"
    grep -q "could not be overwritten.*may still be readable" "$T/out" || fail "prepare, a write that failed: $(cat "$T/out")"
    cu stop; [ "$(sum "$T/dev/sda1")" = "$before" ] || fail "prepare, a write that failed: the partitions are made anew"
    # ... a session that ends: the same, and the service goes on
    echo 'kill -HUP $PPID; exit 1' > "$T/dd-does"; rm -f "$T/dd-n"; echo 5 > "$T/dd-at"
    echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare: goes on without its session"
    grep -q "interrupted.*may still be readable" "$T/out" || fail "prepare, its session gone: $(cat "$T/out")"
    cu stop
    echo 'mv "$T/sysblock/sda" "$T/sda.away"; mv "$T/dev/sda" "$T/devsda.away"; exit 1' | sed "s|\$T|$T|g" > "$T/dd-does"; rm -f "$T/dd-n"; echo 2 > "$T/dd-at"
    echo erase | cu prepare > "$T/out" 2>&1 && fail "prepare: goes on without the drive"
    cu stop; [ ! -e "$T/dev/sda" ] || fail "prepare: a file is made where the drive was"
    mv "$T/sda.away" "$T/sysblock/sda"; mv "$T/devsda.away" "$T/dev/sda"
    rm -f "$T/dd-at" "$T/dd-n" "$T/dd-bad"; part5; mark $marks $five
    [ "$(marked $marks $five)" = "$marks $five " ] || fail "the test's marks: $(marked $marks $five)"
    echo erase | cu prepare > "$T/out" 2>&1 || fail "prepare: exit $?: $(cat "$T/out")"
    [ -z "$(marked $marks $five)" ] || fail "prepare: old settings copies can be read at sectors $(marked $marks $five)"
    [ ! -e "$T/dd-bad" ] || fail "prepare: overwriting that is not flushed, or cuts the drive: $(cat "$T/dd-bad")"
    grep -q "of 544 MiB.*s left" "$T/out" && grep -q "overwritten: 544 MiB in [0-9]* s" "$T/out" || fail "prepare: no progress: $(cat "$T/out")"
    grep -q "recovery file server" "$T/out" || grep -q "sda3:.*con-ng-recovery" "$T/out" || fail "prepare does not name the recovery files: $(cat "$T/out")"
    [ "$(cat "$T/settings/recovery-stores")" = "$other" ] || fail "prepare: the old recovery store is still looked for: $(cat "$T/settings/recovery-stores")"
    [ "$(sfdisk -d "$T/dev/sda" | grep -c 'type=83')" = 2 ] || fail "prepare: the partitions: $(sfdisk -d "$T/dev/sda")"
    for i in 1 2; do
        /sbin/e2fsck -fn "$T/dev/sda$i" > "$T/fsck" 2>&1 || fail "prepare: sda$i is not clean: $(cat "$T/fsck")"
        feat=$(/sbin/dumpe2fs -h "$T/dev/sda$i" 2> /dev/null | sed -n 's/^Filesystem features: *//p')
        case " $feat " in *" has_journal "*) ;; *) fail "prepare: sda$i has no journal: $feat" ;; esac
        for f in $feat; do case "$f" in has_journal | ext_attr | dir_index | filetype | extent | flex_bg | sparse_super | large_file | metadata_csum) ;; *) fail "prepare: a feature the kernel may not know: $f" ;; esac; done
    done
    [ "$(/sbin/e2label "$T/dev/sda1")" = con-ng-system ] || fail "prepare: the label"
    grep -q "^conflash second" "$T/calls" || fail "prepare: no second image asked for: $(calls)"
    i=0; while [ "$(ncps)" = 0 ] && [ $i -lt 20 ]; do sleep 1; i=$((i + 1)); done
    [ "$(ncps)" = 1 ] || fail "prepare: the service made no copy: $(cat "$T/console")"
    tar -tf "$T/fs/sda1/settings/$(newest)" | grep -q recovery- && fail "a copy holds what the flash knows of the recovery stores"
    # a reset after it: nothing of the store that was is missed
    mv "$T/settings/recovery-stores" "$T/old/"
    envs $SH "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1
    grep -q "RECOVERY FILE SERVER" "$T/out" && fail "a reset after prepare: $(cat "$T/out")"
    [ ! -e "$T/settings/recovery-erase" ] || fail "a reset after prepare: a store is still to be emptied"
    cu stop
    [ ! -e "$T/run/usb.pid" ] || fail "the service did not end"
    grep -q "$T/run/usb/" "$T/mounts" && fail "the service left mounts: $(cat "$T/mounts")"
    for n in e2label tune2fs partprobe; do mv "$T/fakes/$n" "$T/bin/$n"; done
fi

# a prepare that was cut off: the drive is not used, and it is said
fresh; echo con-ng-wiping > "$T/labels/sda1"; u "$UP"
[ "$(ncps)" = 0 ] && grep -q "con-usb prepare did not end.*run it again" "$T/console" || fail "a drive whose prepare was cut off: $(cat "$T/console")"

# ---- the service: the logs ----
fresh
mkdir -p "$T/settings/logs/port-01" "$T/fs/sda2/port-logs/port-01"
echo "ram line" > "$T/settings/logs/port-01/2026-12-01.log"
echo "from before" > "$T/fs/sda2/port-logs/port-01/2026-12-01.log"
u "$UP"
[ "$(cat "$T/settings/logs/port-01/2026-12-01.log")" = "from before
ram line" ] || fail "the logs on the drive: $(cat "$T/settings/logs/port-01/2026-12-01.log")"
[ "$(cat "$T/settings/logs/.logs-max")" = 3000 ] || fail "no limit for the drive's logs"
grep -q "USB drive .*% free" "$T/run/status-notes" || fail "the status words: $(cat "$T/run/status-notes")"
[ "$(stat -c %a "$T/fs/sda1")" = 700 ] || fail "the system partition is open to others"
# what comes to RAM after the first copying, before the switch: neither lost nor twice
fresh
mkdir -p "$T/settings/logs/port-02"; printf 'one\n' > "$T/settings/logs/port-02/2026-12-01.log"
# shellcheck disable=SC2016
u 'base; mount_part sda2 "$LOGM"; ADD="$ADD
echo two >> \"\$1/port-02/2026-12-01.log\"; mkdir \"\$1/port-03\"; echo new > \"\$1/port-03/2026-12-01.log\""; logs_on'
[ "$(cat "$T/fs/sda2/port-logs/port-02/2026-12-01.log")" = "one
two" ] && [ "$(cat "$T/fs/sda2/port-logs/port-03/2026-12-01.log")" = new ] || fail "the logs' switch: $(cat "$T/fs/sda2/port-logs"/port-0*/*.log)"
# the service shortens a day's file in RAM (its last 64 KiB) after the first copying: the place
# reached before means nothing in it now: all of it comes, whether smaller than before or grown past it
for more in "" "$(seq 1 40)"; do
    fresh
    mkdir -p "$T/settings/logs/port-02"
    { echo "07:00:00 the start"; seq 100 140; } > "$T/settings/logs/port-02/2026-12-01.log"
    { echo "07:00:05 [only the end of this day's log is kept: 64 KiB at most]"; echo "07:00:05 the end"; echo "$more"; } > "$T/short"
    # shellcheck disable=SC2016
    SHORT=$T/short u 'base; mount_part sda2 "$LOGM"; ADD="$ADD
cat \"$SHORT\" > \"\$1/port-02/2026-12-01.log\""; export SHORT; logs_on'
    got=$(cat "$T/fs/sda2/port-logs/port-02/2026-12-01.log")
    case "$got" in "07:00:00 the start
100"*"
140
$(cat "$T/short")") ;; *) fail "a log shortened during the switch${more:+, and grown}: $got" ;; esac
done
# the defined systems' (port-101 and up): moved and freed alike; a former system's never shown
# under a new one at its number
sysjson() { echo "{\"systems\":[$1]}" > "$T/settings/console/systems.json"; }
SY='{"n":101,"name":"sw1","host":"192.0.2.1","tcp_port":22,"username":"a"}'
fresh; sysjson "$SY"
mkdir -p "$T/settings/logs/port-101"; echo "sw1 ram" > "$T/settings/logs/port-101/2026-12-01.log"
u "$UP; ls \"\$BASE/ram\" > '$T/ramleft'"
[ "$(cat "$T/fs/sda2/port-logs/port-101/2026-12-01.log")" = "sw1 ram" ] || fail "a system's log was not moved to the drive"
clear_mounts; "$T/bin/remounts"
[ -z "$(find "$T/settings/logs" -name '*.log' 2> /dev/null)" ] || fail "a system's log still takes RAM"
boot_nor; sysjson "${SY%\}},\"idle_min\":5}"; u "$UP" # (changed, but the same system)
[ -f "$T/settings/logs/port-101/2026-12-01.log" ] || fail "a system's log was set aside for nothing: $(ls "$T/settings/logs")"
u "begin; round; round"; boot_nor
sysjson "$(echo "$SY" | sed 's/sw1/fw9/; s/192.0.2.1/192.0.2.9/')"
mkdir -p "$T/settings/logs/port-101"; echo "fw9 ram" > "$T/settings/logs/port-101/2026-12-02.log"
u "$UP"
[ "$(cat "$T/settings/logs/port-101"/*.log)" = "fw9 ram" ] || fail "a former system's log is shown under the new one: $(ls -R "$T/settings/logs")"
ls "$T/fs/sda2/port-logs" | grep -q '^port-101\.removed-[0-9]\{8\}-[0-9]\{6\}$' || fail "a former system's log is lost: $(ls "$T/fs/sda2/port-logs")"
# the USB consoles' (port-201 and up) likewise: the same adapter, moved to another socket when it is
# known by its serial number; another one's is set aside
usbjson() { printf '{\n  "ports": [\n    {\n      "n": 201,\n      "what": "FTDI cable",\n      "cable": true,\n      "id": {\n        "vendor": "0403",\n        "product": "6001",\n        "serial": "%s",\n        "path": "%s",\n        "iface": "00"\n      },\n      "by": "%s",\n      "name": "%s"\n    }\n  ]\n}\n' "$1" "$2" "$3" "$4" > "$T/settings/console/usb-consoles.json"; }
fresh; usbjson A9XK3B7Q 1-1.4 serial sw1
mkdir -p "$T/settings/logs/port-201"; echo "usb ram" > "$T/settings/logs/port-201/2026-12-01.log"
u "$UP"
[ "$(cat "$T/fs/sda2/port-logs/port-201/2026-12-01.log")" = "usb ram" ] || fail "a USB console's log was not moved to the drive"
grep -q '^201,"id":{"vendor":"0403","product":"6001","serial":"A9XK3B7Q","iface":"00"$' "$T/fs/sda2/port-logs/.systems" || fail "the marks: $(cat "$T/fs/sda2/port-logs/.systems")"
boot_nor; usbjson A9XK3B7Q 1-1.2 serial edge; u "$UP"
[ -f "$T/settings/logs/port-201/2026-12-01.log" ] || fail "a USB console's log was set aside for nothing: $(ls "$T/settings/logs")"
u "begin; round; round"; boot_nor; usbjson "" 1-1.2 socket edge; u "$UP"
[ ! -e "$T/settings/logs/port-201/2026-12-01.log" ] || fail "a former USB console's log is shown under the new one"
ls "$T/fs/sda2/port-logs" | grep -q '^port-201\.removed-[0-9]\{8\}-[0-9]\{6\}$' || fail "a former USB console's log is lost: $(ls "$T/fs/sda2/port-logs")"
rm -f "$T/settings/console/usb-consoles.json"
# a link in the drive's log folder is not written through
fresh
mkdir -p "$T/settings/logs/port-01" "$T/fs/sda2/port-logs/port-01"; echo x > "$T/settings/logs/port-01/2026-12-01.log"
echo victim > "$T/victim"; ln -s "$T/victim" "$T/fs/sda2/port-logs/port-01/2026-12-01.log"
u "$UP"
[ "$(cat "$T/victim")" = victim ] || fail "a link in the log folder was written through"
# the drive gone: the logs in RAM, an ALERT, once; back again: in use again
fresh
u "begin; round; mv '$T/sysblock/sda' '$T/away'; round; round; notes"
grep -q "/run/usb/" "$T/mounts" && fail "the drive gone: still mounted: $(cat "$T/mounts")"
grep " $T/settings/logs " "$T/mounts" | tail -n 1 | grep -q tmpfs || fail "the drive gone: the logs are not in RAM: $(cat "$T/mounts")"
[ "$(grep -c "ALERT the drive is gone" "$T/console")" = 1 ] || fail "the drive gone: $(cat "$T/console")"
grep -q "FAILED" "$T/run/status-notes" || fail "the drive gone: the status words: $(cat "$T/run/status-notes")"
fresh
u "begin; round; mv '$T/sysblock/sda' '$T/away'; round; mv '$T/away' '$T/sysblock/sda'; round; notes"
grep -q "% free" "$T/run/status-notes" || fail "the drive back: $(cat "$T/run/status-notes")"
# read only after an error
fresh
u "begin; round; $RM -o remount,ro,bind '$T/run/usb/logs'; '$T/bin/remounts'; round; notes"
grep -qx failed "$T/run/usb-state" && grep -q "ALERT the drive has failed (read only): " "$T/console" || fail "a drive that turned read only: $(cat "$T/run/usb-state" "$T/console")"
# not clean: checked by the service, then used; not repairable: RAM, an ALERT
fresh
echo "not clean" > "$T/state/sda2"
u "$UP"
grep -q "^e2fsck -p $T/dev/sda2" "$T/calls" && grep -q "% free" "$T/run/status-notes" || fail "an unclean drive: $(calls)"
fresh
: > "$T/bad-sda2"; echo 4 > "$T/fsck-rc"
u "$UP"
grep -q "ALERT the drive cannot be used: sda2 could not be repaired (e2fsck 4" "$T/console" || fail "a broken drive: $(cat "$T/console")"
# not prepared: nothing touched
fresh
echo STICK > "$T/labels/sda1"; : > "$T/calls"
u "$UP"
grep -q "^mount.*ext4\|^e2fsck" "$T/calls" && fail "an unprepared drive was mounted or checked: $(calls)"
grep -q "is not prepared" "$T/console" || fail "an unprepared drive: $(cat "$T/console")"
# none at all: quiet
fresh; unplug
u "$UP" || fail "no drive: failed"
[ ! -s "$T/console" ] || fail "no drive: $(cat "$T/console")"

# ---- the copies ----
fresh
u "$UP"
[ "$(ncps)" = 1 ] || fail "the first copy: $(cps)"
c=$(newest)
case "$c" in settings-00000001-nor-*) ;; *) fail "the first copy's name: $c" ;; esac
[ "$(sum "$T/fs/sda1/settings/$c")" = "$(echo "$c" | sed 's/.*-\(.*\)\.tar/\1/')" ] || fail "the first copy's checksum"
[ "$(stat -c %a "$T/fs/sda1/settings/$c")" = 600 ] && [ "$(stat -c %a "$T/fs/sda1/settings")" = 700 ] || fail "the copy is open to others"
[ "$(intar "$c" console/tls-key.pem)" = TLSKEY ] && [ "$(intar "$c" ssh/ssh_host_ed25519_key)" = HOSTKEY ] && [ "$(intar "$c" root.hash)" = hash ] ||
    fail "the copy misses the unit's identity: $(tar -tf "$T/fs/sda1/settings/$c")"
tar -tf "$T/fs/sda1/settings/$c" | grep -q "seedrng\|logs\|con-ng-settings" && fail "the copy holds the seed, the logs or the marker: $(tar -tf "$T/fs/sda1/settings/$c")"
# nothing changed: nothing written, not in this run nor in the next
u "$UP; round; round; round"
[ "$(ncps)" = 1 ] || fail "nothing changed, but copied: $(cps)"
# a change: copied once it stands still; the activity log alone: not before an hour
N="ls '$T/fs/sda1/settings' | grep -c 'tar\$' >> '$T/n'"
: > "$T/n"
u "begin; round; round; round; echo '{\"users\":[\"second\"]}' > '$T/settings/console/users.json'; round; $N; round; $N
echo more >> '$T/settings/console/audit.log'; round; round; round; $N; echo 3800.00 > '$T/up'; round; round; $N"
[ "$(tr '\n' ' ' < "$T/n")" = "1 2 2 3 " ] || fail "when copies are made: $(tr '\n' ' ' < "$T/n"), not 1 2 2 3"
intar "$(newest)" console/users.json | grep -q second || fail "the newest copy holds the old users"
# a change made while a copy is being written is in the next one (a removed user!)
# shellcheck disable=SC2016
u "begin; round; prune() { [ -e '$T/once' ] || { : > '$T/once'; echo '{\"users\":[\"late\"]}' > '$T/settings/console/users.json'; }; }; echo x > '$T/settings/root.hash'; round; round; round; round; round"
rm -f "$T/once"
intar "$(newest)" console/users.json | grep -q late || fail "a change made while a copy was written was never copied"
# only the activity log has changed: the files are not all read again every round
# shellcheck disable=SC2016
u 'begin; round; round; round; round; contents() { echo c >> "$RUN/reads"; echo "$(cut -d" " -f1 "$COPIES/last") other"; }
    echo l >> "$STATE/audit.log"; round; round; round; round; round; round'
[ "$(wc -l < "$T/run/reads" | tr -d ' ')" -le 2 ] || fail "the activity log alone: the files are read $(wc -l < "$T/run/reads") times in six rounds"
# the systems' saved passwords and keys are in the copies, and one changed makes a copy like any setting
echo '{"NET-A":"secret"}' > "$T/settings/console/systems-secrets.json"; chmod 600 "$T/settings/console/systems-secrets.json"; echo y > "$T/settings/root.hash"
u "begin; round; copy_now"
[ "$(intar "$(newest)" console/systems-secrets.json)" = '{"NET-A":"secret"}' ] || fail "a copy without systems-secrets.json"
[ -z "$(find "$T/fs/sda1/settings" -name '*.tar' ! -perm 600)" ] && [ "$(stat -c %a "$T/run/usb/system")" = 700 ] || fail "the copies can be read by others: $(ls -la "$T/fs/sda1/settings")"
echo '{"NET-A":"another"}' > "$T/settings/console/systems-secrets.json"; u "base; tried=sda; round; round; round; round"
[ "$(intar "$(newest)" console/systems-secrets.json)" = '{"NET-A":"another"}' ] || fail "a changed password makes no copy"
# (what is made of it on the way, checksums too, is root's alone)
# shellcheck disable=SC2016
u 'base; rm() { find "$BASE" -maxdepth 1 -type f -size +0 ! -perm 600 ! -name "own-failed" ! -name up ! -name logs-on >> "$RUN/open"; command rm "$@"; }; quick; contents x; pack "$BASE/x.tar"' > /dev/null
[ ! -s "$T/run/open" ] || fail "work files that others can read: $(sort -u "$T/run/open" | tr '\n' ' ')"
rm -f "$T/run/open" "$T/run/usb/x.tar"
consoletar "$(newest)" | grep -q users.json || fail "the copy misses the users: $(consoletar "$(newest)")"
rm -f "$T/settings/console/systems-secrets.json"
# the off-box backup's are in them only sealed, whatever the master key's state: one changed in clear
# makes no copy either; what it notes of each copy it sent never makes one
for c in secret: secret:ok sealed: sealed:none sealed:lost sealed:unusable sealed:ok sealed:weak; do
    k=${c%:*}; key_is "${c#*:}"
    in="" n=1; case $c in sealed:*) in='{"password":"off"}' n=2 ;; esac
    echo '{"password":"off"}' > "$T/settings/console/offbox-backup-$k.json"; echo "y$c" > "$T/settings/root.hash"; u "base; tried=sda; round; round; round; round"
    [ "$(intar "$(newest)" root.hash)" = "y$c" ] && [ "$(intar "$(newest)" console/offbox-backup-$k.json)" = "$in" ] || fail "$c: the copy's offbox-backup-$k.json: $(intar "$(newest)" console/offbox-backup-$k.json)"
    : > "$T/n"; L="ls '$T/fs/sda1/settings' | grep '^settings-' | sort | tail -n 1 >> '$T/n'"
    echo "z$c" > "$T/settings/root.hash" # (one copy within the hour first)
    u "base; tried=sda; round; round; round; $L; echo '{\"last_try\":5}' > '$T/settings/console/offbox-backup-status.json'; echo '{\"people\":[]}' > '$T/settings/console/ldap-kept.json'; round; round; round; round; $L
    echo '{\"password\":\"2\"}' > '$T/settings/console/offbox-backup-$k.json'; round; round; round; $L"
    [ "$(sed -n 1p "$T/n")" = "$(sed -n 2p "$T/n")" ] || fail "$c: the off-box backup's status, or what LDAP keeps, made a copy"
    [ "$(uniq "$T/n" | wc -l | tr -d ' ')" = $n ] || fail "$c: a changed password for the off-box backup: $(tr '\n' ' ' < "$T/n")"
    cu status > "$T/out" 2>&1
    case $c in
    sealed:ok | sealed:weak) w="are in the copies, encrypted" ;;
    sealed:*) w="encrypted, in the copies too, and this unit's master key cannot be used" ;;
    secret:ok) w="NOT in the copies: they are not encrypted yet" ;;
    *) w="NOT in the copies: this unit has no master key" ;;
    esac
    grep -q "^off-box: .*$w" "$T/out" || fail "$c: con-usb status: $(cat "$T/out")"
    rm -f "$T/settings/console/"offbox-backup-*.json
done
cu status | grep -q "^off-box:" && fail "con-usb status speaks of an off-box backup that nobody set up"
key_is ""
# sealed logins of the systems are in the copies like the clear ones, whatever the key does
echo '{"NET-A":"con-ng:1:x"}' > "$T/settings/console/systems-sealed.json"; echo sealed > "$T/settings/root.hash"; u "begin; round; copy_now"
[ "$(intar "$(newest)" console/systems-sealed.json)" = '{"NET-A":"con-ng:1:x"}' ] || fail "a copy without systems-sealed.json"
rm -f "$T/settings/console/systems-sealed.json"
# kept from the OOM killer while a copy is written, and no longer
echo 300 > "$T/oom"; echo z > "$T/settings/root.hash"
# shellcheck disable=SC2016
u 'dd() { case "$*" in *"/.new "*) cat "$OOM" > "$OOM.dd" ;; esac; command dd "$@"; }; begin; round; copy_now; cp "$OOM" "$OOM.after"'
[ "$(cat "$T/oom.dd" 2> /dev/null)" = -1000 ] && [ "$(cat "$T/oom.after")" = 300 ] || fail "a copy's OOM score: written at $(cat "$T/oom.dd" 2> /dev/null), then $(cat "$T/oom.after")"
# the last three stay
u "begin; round; for i in 1 2 3 4 5; do echo \$i > '$T/settings/root.hash'; copy_now; done"
[ "$(ncps)" = 3 ] || fail "the copies kept: $(cps)"
# the end of the service (a shutdown) copies the last change
boot_nor; : > "$T/console"
cu start
i=0; while ! grep -q "is in use" "$T/console" && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
echo last3 > "$T/settings/root.hash"
cu stop
[ "$(intar "$(newest)" root.hash)" = last3 ] || fail "the last change before a shutdown was not copied"
# ... and says so to a safe shutdown (con-power's note for con-hold), only when it did
last_copy() { # last_copy NAME WANT: the service ends after a change; WANT: the note then
    mkdir -p "$T/run/power-due"; echo x > "$T/run/power-due/copy"; echo x > "$T/run/power-due/service"
    [ "$1" = "no service" ] || { cu start; i=0; until [ -e "$T/run/usb/up" ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i + 1)); done; }
    [ "$1" = "nothing changed" ] || echo "end $1" > "$T/settings/root.hash"
    [ "$1" != "it fails" ] || { chmod 500 "$T/fs/sda1/settings"; mv "$T/fs/sda1/settings" "$T/fs/sda1/settings.away"; : > "$T/fs/sda1/settings"; }
    hold=""
    [ "$1" != locked ] || hold usb.copies.lock
    cu stop
    [ -z "$hold" ] || let_lock
    [ ! -d "$T/fs/sda1/settings.away" ] || { rm -f "$T/fs/sda1/settings"; mv "$T/fs/sda1/settings.away" "$T/fs/sda1/settings"; chmod 700 "$T/fs/sda1/settings"; }
    [ "$(ls "$T/run/power-due" | tr '\n' ' ')" = "$2" ] || fail "a shutdown, the last copy: $1: still to save: $(ls "$T/run/power-due" | tr '\n' ' ')"
    rm -rf "${T:?}/run/power-due"
}
boot_copy || fail "a shutdown on a copy: no copy used"
last_copy changed "service "
last_copy "nothing changed" "service "
last_copy "no service" "copy service "
COPIES_WAIT=4 last_copy locked "copy service "
last_copy "it fails" "copy service "
last_copy changed "service "
echo last3 > "$T/settings/root.hash"; boot_nor; echo last3 > "$T/settings/root.hash"; u "begin; round; copy_now"
# a power cut while a copy is written: the ones before stay, the piece is swept away
good=$(newest)
# (the piece is overwritten, not only removed: SECRET is looked for in what a wiped file holds)
seen() { u 'command() { :; }; rm() { for f; do case "$f" in */settings/.new) [ ! -f "$f" ] || cat "$f" >> "'"$T/gone"'" ;; esac; done; /bin/rm "$@"; }; '"$1"; }
echo SECRET > "$T/fs/sda1/settings/.new"; boot_nor; rm -f "$T/gone"; seen "begin; round"
[ -s "$T/gone" ] && ! grep -q SECRET "$T/gone" && [ ! -e "$T/fs/sda1/settings/.new" ] || fail "a piece of a copy is removed, but not overwritten"
echo SECRET > "$T/fs/sda1/settings/.new"; echo wiped > "$T/settings/root.hash"; rm -f "$T/gone"; seen "copy_now"
[ -s "$T/gone" ] && ! grep -q SECRET "$T/gone" || fail "a copy written over the piece of another: its blocks are let go as they are"
rm -f "$T/gone"; echo wiped2 > "$T/settings/root.hash"; seen 'sha() { case "$1" in */.new) echo no ;; *) sha256sum "$1" | cut -d" " -f1 ;; esac; }; copy_now'
[ -s "$T/gone" ] && [ -z "$(tr -d '\000' < "$T/gone")" ] || fail "a copy that did not read back is removed, but not overwritten"
echo last3 > "$T/settings/root.hash"; u copy_now; good=$(newest)
head -c 100 "$T/fs/sda1/settings/$good" > "$T/fs/sda1/settings/.new"
boot_nor; u "begin; round"
[ ! -e "$T/fs/sda1/settings/.new" ] && [ -f "$T/fs/sda1/settings/$good" ] || fail "after a cut write: $(ls -A "$T/fs/sda1/settings")"
# the newest damaged: the one before is used
echo changed > "$T/settings/root.hash"; u "begin; round; copy_now"
[ "$(newest)" != "$good" ] || fail "no newer copy to damage"
printf X | dd of="$T/fs/sda1/settings/$(newest)" bs=1 seek=600 conv=notrunc 2> /dev/null
boot_copy || fail "no copy used after the newest was damaged"
[ "$(cat "$T/settings/root.hash")" = last3 ] || fail "the damaged copy, or none, was used: $(cat "$T/settings/root.hash")"
grep -q "ALERT the newest copy of the settings ([0-9]*) is damaged: the older copy" "$T/console" || fail "the newest copy damaged: not said: $(cat "$T/console")"
# a full drive: an ALERT once, no piece left, nothing else stops
fresh
"$RM" -t tmpfs -o size=64k tmpfs "$T/fs/sda1"; mkdir -m 700 "$T/fs/sda1/settings" "$T/fs/sda1/images"; head -c 60000 /dev/zero > "$T/fs/sda1/fill"
u "$UP; round; round; echo z > '$T/settings/root.hash'; round; round; round"
[ "$(grep -c "ALERT the settings could not be copied" "$T/console")" = 1 ] || grep -c "ALERT internal drive: the settings could not" "$T/calls" > /dev/null ||
    fail "a full drive: $(cat "$T/console")"
[ "$(ncps)" = 0 ] && [ ! -e "$T/fs/sda1/settings/.new" ] || fail "a full drive: left $(ls -A "$T/fs/sda1/settings")"

# ---- after a failover: a copy in use, changes on it, and back ----
fresh
u "$UP"
boot_copy || fail "no copy to use"
grep -q first "$T/settings/console/users.json" && [ "$(cat "$T/settings/ssh/ssh_host_ed25519_key")" = HOSTKEY ] || fail "use-copy: $(ls -R "$T/settings")"
[ "$(stat -c %a "$T/settings/ssh/ssh_host_ed25519_key")" = 600 ] || fail "use-copy: the key's mode"
[ ! -e "$T/settings/seedrng" ] || fail "use-copy: a random seed"
u "$UP"
grep -q "settings from the USB copy" "$T/run/status-notes" || fail "the status words on a copy: $(cat "$T/run/status-notes")"
# a copy without the systems' logins (another unit's, or an older release's): the status line says that they must be entered again,
# until they are
grep -q "systems" "$T/run/status-notes" && fail "no system is defined, but the status words name them: $(cat "$T/run/status-notes")"
kept=$(ls -A "$T/settings/console")
printf '{\n  "systems": [\n    {\n      "n": 101,\n      "name": "sw1"\n    }\n  ]\n}\n' > "$T/settings/console/systems.json"
u "notes"
grep -qx "the systems' passwords and keys are not in the copy: enter them again (Settings, Systems)" "$T/run/status-notes" || fail "a copy with systems: $(cat "$T/run/status-notes")"
printf '{\n  "systems": {},\n  "keys": {}\n}\n' > "$T/settings/console/systems-secrets.json"
u "notes"; grep -q "enter them again" "$T/run/status-notes" || fail "no login entered yet: $(cat "$T/run/status-notes")"
printf '{\n  "systems": {\n    "101": {\n      "password": "x"\n    }\n  }\n}\n' > "$T/settings/console/systems-secrets.json"
u "notes"; grep -q "enter them again" "$T/run/status-notes" && fail "a login entered: $(cat "$T/run/status-notes")"
rm -f "$T/settings/console/systems.json" "$T/settings/console/systems-secrets.json"
[ "$(ls -A "$T/settings/console")" = "$kept" ] || fail "the test left files: $(ls -A "$T/settings/console")"
# the list of the systems' held logs is no setting: nothing waits for it
echo '{"held":[101]}' > "$T/settings/console/system-logs-held.json"
# (nor the id that the service makes at its start in a copy without one)
echo 00112233445566778899aabbccddeeff > "$T/settings/console/unit-id"; chmod 600 "$T/settings/console/unit-id"
echo '{"held":[201]}' > "$T/settings/console/usb-logs-held.json"
# only the activity log changed there: nothing waits afterwards
echo more >> "$T/settings/console/audit.log"; echo more >> "$T/settings/console/audit.log.keep"; u "base; copy_now"
case "$(newest)" in *-usblog-*) ;; *) fail "an activity line on a copy: $(newest)" ;; esac
[ "$(consoletar "$(newest)" | grep -c "^\./audit\.log\(\.keep\)\{0,1\}$")" = 2 ] || fail "the activity record's two files are not in the copy: $(consoletar "$(newest)")"
boot_nor; u "$UP"
cps | grep -q "usb" && fail "back on the flash after no change: $(cps)"
# a user changed there: the flash's settings, once they can be used again, are those, at once and
# without anyone's doing; the older ones stay on the drive as one copy
U() { printf '{"name":"%s","hash":"%s","role":"%s","uid":%s}' "$1" "$2" "$3" "$4"; }
ROOT='{"name":"root","hash":"r","role":"admin"}'
users_are() { echo "{\"users\":[$1]}" > "$T/settings/console/users.json"; chmod 600 "$T/settings/console/users.json"; }
on() { grep -o '"name":"[a-z]*"' "$T/settings/console/users.json" | cut -d'"' -f4 | tr '\n' ' '; }
# two_users: a unit with root, amy and bob, copied, then on that copy
two_users() {
    fresh
    users_are "$ROOT,$(U amy h admin 2000),$(U bob h user 2001)"
    u "$UP"
    boot_copy
}
two_users
[ "$(rec show | grep changed)" = changed=no ] || fail "a copy in use, nothing changed yet: $(rec show)"
users_are "$ROOT,$(U bob new user 2001)" # amy is removed, bob's password changed
u "$UP; round"
# a system that was not unpacked whole takes no settings, and leaves the decision to the next one
CUT=yes; boot_nor; CUT=""
[ "$(rec show | grep changed)" = changed=1 ] && ! grep -q '"new"' "$T/settings/console/users.json" && grep -q "not unpacked whole, so it takes none" "$T/console" || fail "not whole: the settings were settled: $(rec show) $(cat "$T/console")"
cu settings-to-flash -y -n > "$T/out" 2>&1 && fail "not whole: settings-to-flash was done"; grep -q "not unpacked whole" "$T/out" || fail "not whole: settings-to-flash: $(cat "$T/out")"
boot_copy
[ "$(rec show | grep changed)" = changed=1 ] || fail "a change on a copy is not in the boot record: $(rec show)"
for i in 1 2 3 4; do echo $i >> "$T/settings/console/audit.log"; u "base; note_change; copy_now"; done
[ "$(rec show | grep changed)" = changed=1 ] || fail "the activity log alone was taken for a change: $(rec show)"
newest | grep -q -- "-usb-" || fail "a change on a copy, then activity: $(cps)"
cps | grep -q -- "-nor-" || fail "the newest copy of the flash's own settings was pruned: $(cps)"
: > "$T/console"
boot_nor
[ "$(on)" = "root bob " ] && grep -q '"new"' "$T/settings/console/users.json" || fail "back on the flash: the removed user or the old password is back: $(cat "$T/settings/console/users.json")"
grep -q "ALERT the settings were changed while a copy.* are the newer" "$T/console" && grep -q "audit system - ALERT internal drive: the settings were changed" "$T/calls" || fail "the newer settings taken: not said: $(cat "$T/console")"
[ -f "$T/settings/.con-ng-settings" ] && [ -f "$T/settings/seedrng/seed.credit" ] && [ "$(cat "$T/settings/ssh/ssh_host_ed25519_key")" = HOSTKEY ] || fail "the newer settings taken: something of the flash's is lost: $(ls -AR "$T/settings")"
[ "$(rec show | grep changed)" = changed=no ] && [ ! -e "$T/run/logins-refused" ] || fail "settled, but still open: $(rec show)"
u "$UP"
grep -q "settings taken" "$T/run/status-notes" || fail "the page does not say so: $(cat "$T/run/status-notes")"
k=$(cps | grep '^kept-'); case "$k" in kept-*-nor-*) ;; *) fail "the flash's older settings are not kept: $(cps)" ;; esac
intar "$k" console/users.json | grep -q amy || fail "the kept copy is not the older settings"
cps | grep -q -- "-usb-" && fail "a changed copy still waits: $(cps)"
cu settings > "$T/out" 2>&1; grep -q WAITS "$T/out" && fail "nothing waits: $(cat "$T/out")"
: > "$T/console"; boot_nor; u "$UP"; grep -q ALERT "$T/console" && fail "the next start says it again: $(cat "$T/console")"
# the flash fails again: not the older, set-aside copy
boot_copy; [ "$(on)" = "root bob " ] || fail "a set-aside copy was used: $(on)"
# a wrong clock changes nothing (nothing goes by it)
two_users; users_are "$ROOT"; u "$UP; round"
touch -d 1980-01-01 "$T/fs/sda1/settings"/*; touch -d 2037-01-01 "$T/fs/con-ng-settings/console/users.json"
boot_nor; [ "$(on)" = "root " ] || fail "a wrong clock decided: $(on)"
# power cuts while the newer ones are put in place: always one or the other, whole
for step in "mkdir .*/.new" "tar -xf" "mv .*/.new " "rmdir .*/console" "mv .*/.take " "mv .*/.taken/console" "rmdir .*/.taken" "con-second add V"; do
    two_users; users_are "$ROOT,$(U bob new user 2001)"; u "$UP; round"
    power_cut
    "$T/bin/mount" -t jffs2 -o rw mtd:con-ng-settings "$T/settings"
    # shellcheck disable=SC2016
    # (in a process group of its own: the power goes for all of it)
    SH="setsid $SH" u 'cut_at() { echo "$*" | grep -q "'"$step"'" && [ ! -e "$RUN/cut" ] && : > "$RUN/cut" && kill -9 0; }
        for c in mkdir tar mv rm rmdir; do eval "$c() { cut_at $c \"\$@\"; command $c \"\$@\"; }"; done
        add() { cut_at "con-second $*"; command con-second "$@"; }; SECOND=add
        settle' > /dev/null 2>&1
    [ -e "$T/run/cut" ] || fail "a power cut at '$step': never came there"
    boot_nor
    [ "$(on)" = "root bob " ] && [ -f "$T/settings/ssh/ssh_host_ed25519_key" ] && [ -f "$T/settings/.con-ng-settings" ] && [ ! -e "$T/settings/.take" ] && [ ! -e "$T/settings/.taken" ] ||
        fail "a power cut at '$step': $(on)$(ls -A "$T/settings")"
    [ "$(rec show | grep changed)" = changed=no ] && [ ! -e "$T/run/logins-refused" ] || fail "a power cut at '$step': not settled: $(rec show | grep changed) $(cat "$T/console")"
done
# the flash's settings cannot be read to compare them, and the copy names no base: no win
two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"
u 'base; rm -f "$SETTINGS/.settings-base"; pack "$RUN/nobase.tar"; c=$(copies | grep -- -usb- | tail -n 1); s=$(sha "$RUN/nobase.tar"); n=${c%-*}-$s.tar; mv "$RUN/nobase.tar" "$COPIES/$n"; rm -f "$COPIES/$c"'
u 'contents() { return 1; }; g=$(rec_field changed); judge "$g" "$BASE/early"; echo "$verdict" > "$RUN/verdict"'
[ "$(cat "$T/run/verdict")" = conflict ] || fail "no base and an unreadable comparison: $(cat "$T/run/verdict")"
# the newer settings do not fit: that is the reason given
two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"; : > "$T/console"
power_cut; "$T/bin/mount" -t jffs2 -o rw mtd:con-ng-settings "$T/settings"
u 'put_in_place() { return 1; }; settle'
grep -q "ALERT .*could not be written.*full" "$T/console" && ! grep -q "not certain" "$T/console" || fail "the newer settings do not fit: $(cat "$T/console")"
# both changed: the flash's are in use, but whoever is not the same in both does not log in
conflict() {
    two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"
    # (changed on the flash too, by a start of which the drive knew nothing)
    echo '{"good":2}' > "$T/fs/con-ng-settings/network.good.json"
    : > "$T/console"; boot_nor
}
conflict
[ "$(on)" = "root amy bob " ] || fail "both changed: the flash's settings were replaced: $(on)"
[ "$(cat "$T/run/logins-refused")" = amy ] || fail "both changed: refused are $(cat "$T/run/logins-refused")"
grep -q "ALERT .*refused: amy.*settings-to-flash" "$T/console" || fail "both changed: $(cat "$T/console")"
u "$UP"
grep -q "changed settings wait" "$T/run/status-notes" && grep -q "logins are REFUSED" "$T/run/status-notes" || fail "both changed: the page: $(cat "$T/run/status-notes")"
case "$(newest)" in settings-*-nor-*) ;; *) fail "the flash's settings are not the newest copy: $(cps)" ;; esac
k=$(cps | grep '^kept-'); [ "$(echo "$k" | wc -w | tr -d ' ')" = 1 ] || fail "the changed settings are not kept: $(cps)"
for i in 1 2 3 4 5; do echo $i > "$T/settings/root.hash"; u "base; copy_now"; done
[ "$(cps | grep '^kept-')" = "$k" ] || fail "the kept settings were pruned"
cu settings > "$T/out" 2>&1; grep -q "WAITS" "$T/out" && grep -q "refused.*amy" "$T/out" || fail "con-usb settings: $(cat "$T/out")"
boot_nor; [ "$(cat "$T/run/logins-refused")" = amy ] || fail "both changed, the next start: refused are $(cat "$T/run/logins-refused")"
u "$UP"
# ... taken
echo no | cu settings-to-flash > "$T/out" 2>&1 && fail "settings-to-flash, 'no': went on"
[ "$(on)" = "root amy bob " ] || fail "settings-to-flash, 'no': written"
echo '{"NET-A":"secret"}' > "$T/settings/console/systems-secrets.json"
: > "$T/run/flash-unsure"; : > "$T/calls"
cu settings-to-flash -y > "$T/out" 2>&1 && fail "settings-to-flash, no whole system in the flash: went on"
grep -q "holds no whole system" "$T/out" && ! grep -q "^reboot\|flash_erase" "$T/calls" && [ "$(on)" = "root amy bob " ] || fail "settings-to-flash, no whole system in the flash: $(cat "$T/out" "$T/calls")"
rm "$T/run/flash-unsure"
cu settings-to-flash -y > "$T/out" 2>&1 || fail "settings-to-flash: exit $?: $(cat "$T/out")"
[ "$(on)" = "root bob " ] && [ -f "$T/fs/con-ng-settings/.con-ng-settings" ] || fail "settings-to-flash: $(on)"
grep -q secret "$T/settings/console/systems-secrets.json" || fail "settings-to-flash: the unit's systems-secrets.json is lost"
grep -q "^reboot" "$T/calls" || fail "settings-to-flash: no restart"
grep -q "audit system - settings: copy $(echo "$k" | cut -d- -f2 | sed 's/^0*//') written to the flash" "$T/calls" || fail "settings-to-flash: the activity log: $(grep audit "$T/calls" | tail -n 1)"
: > "$T/console"; boot_nor; u "$UP"
grep -q ALERT "$T/console" && fail "after settings-to-flash: $(cat "$T/console")"
[ ! -e "$T/run/logins-refused" ] || fail "after settings-to-flash: logins refused"
intar "$(newest)" console/users.json | grep -q amy && fail "after settings-to-flash: the newest copy: $(cps)"
# ... or dropped
conflict; u "$UP"
cu settings-drop -y > "$T/out" 2>&1 || fail "settings-drop: $(cat "$T/out")"
cps | grep -q -- -usb- && fail "settings-drop: still there"
[ "$(on)" = "root amy bob " ] && [ ! -e "$T/run/logins-refused" ] || fail "settings-drop changed the settings, or still refuses: $(on)"
: > "$T/console"; boot_nor; u "$UP"; grep -q ALERT "$T/console" && fail "after settings-drop: $(cat "$T/console")"
# the drive is away when the flash's settings are used again: nobody but root; back: settled
two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"
mv "$T/sysblock/sda" "$T/away"; : > "$T/console"
sed 's/mount_early 20/mount_early 0/' "$CU" > "$T/bin/cu0"; chmod +x "$T/bin/cu0"; CUs=$CU; CU=$T/bin/cu0
boot_nor
[ "$(tr '\n' ' ' < "$T/run/logins-refused")" = "amy bob " ] || fail "the drive away: refused are $(cat "$T/run/logins-refused")"
grep -q "ALERT .*not at hand.*let in: root" "$T/console" || fail "the drive away: $(cat "$T/console")"
mv "$T/away" "$T/sysblock/sda"; : > "$T/console"; u "$UP"
[ "$(cat "$T/run/logins-refused")" = amy ] && grep -q "the next restart takes them" "$T/console" || fail "the drive back: $(cat "$T/run/logins-refused" "$T/console")"
boot_nor; [ "$(on)" = "root bob " ] && [ ! -e "$T/run/logins-refused" ] || fail "the drive back, the next start: $(on)"
# ... or decided without it; the copy on it is then known as dropped
two_users; users_are "$ROOT"; u "$UP; round"
mv "$T/sysblock/sda" "$T/away"; boot_nor
cu settings-drop -y > "$T/out" 2>&1 || fail "settings-drop without the drive: $(cat "$T/out")"
[ ! -e "$T/run/logins-refused" ] || fail "settings-drop without the drive: logins refused"
mv "$T/away" "$T/sysblock/sda"; : > "$T/console"; boot_nor; u "$UP"
[ "$(on)" = "root amy bob " ] && ! grep -q ALERT "$T/console" || fail "dropped without the drive, the drive back: $(on)$(cat "$T/console")"
cps | grep -q -- -usb- && fail "dropped without the drive: the copy is still there"
# ... also when the copy on it is not the last change (that one was made with the drive away)
two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"
mv "$T/sysblock/sda" "$T/away"; users_are "$ROOT"; u "begin; round; round"; boot_nor
cu settings-drop -y > "$T/out" 2>&1 || fail "settings-drop, a change in no copy: $(cat "$T/out")"
mv "$T/away" "$T/sysblock/sda"; : > "$T/console"; u "$UP"
[ "$(rec show | grep changed)" = changed=no ] && [ ! -e "$T/run/logins-refused" ] && ! grep -q ALERT "$T/console" || fail "dropped settings come back: $(rec show | grep changed) $(cat "$T/console")"
cps | grep -q -- -usb- && fail "dropped settings: the copy is still there: $(cps)"
boot_nor; [ "$(on)" = "root amy bob " ] || fail "dropped settings are in use: $(on)"
[ "$(ncps)" -ge 1 ] || fail "settings-drop: no copy of the settings in use"
# a drive that hangs at that moment does not hold the start up
two_users; users_are "$ROOT"; u "$UP; round"
power_cut; "$T/bin/mount" -t jffs2 -o rw mtd:con-ng-settings "$T/settings"
timeout 20 env PATH="$T/bin:$PATH" true
CON_NG_SETTLE_LIMIT=1 u 'mount_early() { sleep 4; mounted "$SYSM"; }; settle'
[ "$(tr '\n' ' ' < "$T/run/logins-refused")" = "amy bob " ] || fail "a drive that hangs at the start: refused are $(cat "$T/run/logins-refused")"
# ... nor does what is left of that disturb the service, once the drive answers after all
u "begin; round"; sleep 5
u 'mounted "$SYSM" rw' && [ ! -e "$T/run/usb/early.said" ] || fail "a drive that answers late: its partition is unmounted under the service: $(cat "$T/mounts")"
# a changed copy that the next restart takes is not pruned by what is changed until then
two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"; rec add V; boot_nor; u "$UP"
for i in 1 2 3 4 5; do echo $i > "$T/settings/root.hash"; u "base; copy_now"; done
cps | grep -q -- "-usb-" || fail "a changed copy that waits for the restart was pruned: $(cps)"
CU=$CUs
# a change that was noted but in no copy, and a copy is used again: said, nobody but root logs in,
# and what is changed after that does not make this copy the newer settings
two_users; users_are "$ROOT,$(U bob new user 2001)"; u "base; note_change"
: > "$T/console"; boot_copy
[ "$(on)" = "root amy bob " ] || fail "a noted change in no copy: $(on)"
[ "$(tr '\n' ' ' < "$T/run/logins-refused" 2> /dev/null)" = "amy bob " ] && grep -q "ALERT .*is in no copy.*root logs in with the password from before" "$T/console" ||
    fail "a noted change in no copy: refused $(cat "$T/run/logins-refused" 2> /dev/null), said: $(cat "$T/console")"
u "$UP"; echo x > "$T/settings/root.hash"; u "$UP; round"
boot_copy; [ "$(tr '\n' ' ' < "$T/run/logins-refused" 2> /dev/null)" = "amy bob " ] || fail "a noted change in no copy, the start after: refused $(cat "$T/run/logins-refused" 2> /dev/null)"
boot_nor; [ ! -e "$T/settings/root.hash" ] || [ "$(cat "$T/settings/root.hash")" != x ] || fail "a copy that lacks a change won by itself"
[ "$(rec show | grep changed)" = changed=2 ] || fail "a copy that lacks a change: settled by itself: $(rec show | grep changed)"
# the last change was made when the drive had failed: its copy is not complete, and does not win
two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"
mv "$T/sysblock/sda" "$T/away"; users_are "$ROOT"; u "begin; round; round"
mv "$T/away" "$T/sysblock/sda"
boot_nor; [ "$(on)" = "root amy bob " ] && [ "$(cat "$T/run/logins-refused")" = amy ] || fail "a change that no copy has: $(on)/ $(cat "$T/run/logins-refused")"
# the note is lost (an image was written meanwhile): found when the drive is seen
two_users; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"; rec add V; boot_nor
[ "$(on)" = "root amy bob " ] || fail "no note, but settled"
u "$UP"; [ "$(cat "$T/run/logins-refused")" = amy ] || fail "no note: refused are $(cat "$T/run/logins-refused")"
boot_nor; [ "$(on)" = "root bob " ] || fail "no note, the start after: $(on)"
# ---- two at the copies at the same moment ----
# (a copy that has written its file and not looked at it yet: slow-dd)
wrote() { i=0; until [ -e "$T/dd-wrote" ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i + 1)); done; [ -e "$T/dd-wrote" ] || fail "$1: no copy was being written"; }
whole_ones() { for x in $(cps); do case "$x" in *"-$(sum "$T/fs/sda1/settings/$x").tar") ;; *) fail "$1: a damaged copy: $x" ;; esac; done; [ ! -e "$T/fs/sda1/settings/.new" ] || fail "$1: .new is left"; }
quiet() { grep -q ALERT "$T/console" && fail "$1: a false alarm: $(cat "$T/console")"; }
again() { rm -f "$T/dd-wrote"; echo "{\"users\":[\"$1\"]}" > "$T/settings/console/users.json"; }
ROUNDS='base; tried=sda; round; round; round; round'
# the service's, and a command meanwhile
fresh; u "$UP"; echo 3 > "$T/slow-dd"; again second
u "$ROUNDS" & wrote "the service's copy"
cu copy > "$T/out" 2>&1 || fail "a copy by hand during the service's: $(cat "$T/out")"
wait; quiet "a copy by hand during the service's"; whole_ones "a copy by hand during the service's"
[ "$(intar "$(newest)" console/users.json)" = '{"users":["second"]}' ] || fail "the service's copy, one by hand meanwhile: $(cps)"
# a command's, and the service meanwhile: it leaves it alone, and copies what came after in a later round
again third; cu copy > "$T/out" 2>&1 & wrote "a copy by hand"
echo '{"users":["fourth"]}' > "$T/settings/console/users.json"; k=$(ncps)
u "base; tried=sda; round; round"; [ "$(ncps)" = "$k" ] && [ -e "$T/fs/sda1/settings/.new" ] || fail "the service did not leave a command's copy alone"
wait; quiet "the service during a copy by hand"; whole_ones "the service during a copy by hand"
grep -q "were copied" "$T/out" || fail "a copy by hand, the service meanwhile: $(cat "$T/out")"
rm -f "$T/slow-dd"; u "$ROUNDS"; [ "$(intar "$(newest)" console/users.json)" = '{"users":["fourth"]}' ] || fail "what was changed during a copy by hand is not copied"
# the wait has an end, and is no alarm; a busy one that never ends is one
again fifth; k=$(cps); hold usb.copies.lock
COPIES_WAIT=1 cu copy > "$T/out" 2>&1 && fail "a copy while another holds the lock: exit 0"
grep -q "a copy is being made already" "$T/out" || fail "a copy while another holds the lock: $(cat "$T/out")"
[ "$(cps)" = "$k" ] || fail "a copy while another holds the lock: made"
quiet "a copy while another holds the lock"
u "BUSY_ROUNDS=3; $ROUNDS; round; round; round"; [ "$(grep -c "ALERT.*not copied.*for a long time" "$T/console")" = 1 ] || fail "nothing is copied for good, and it is not said once: $(cat "$T/console")"
# ... the service ends all the same
COPIES_WAIT=4 cu start; i=0; until [ -f "$T/run/usb.pid" ] || [ $i -ge 50 ]; do sleep 0.1; i=$((i + 1)); done; sleep 1
t0=$(date +%s); cu stop; [ $(($(date +%s) - t0)) -lt 20 ] && [ ! -e "$T/run/usb.pid" ] || fail "the service does not end while another holds the lock"
let_lock; wait
# one that is killed leaves no lock: the next goes on when what it had started has ended
fresh; u "$UP"; echo 3 > "$T/slow-dd"; again sixth; : > "$T/console"
envs $SH "$CU" copy > /dev/null 2>&1 & wrote "a copy to be killed"
for p in $(ps -eo pid,args | awk -v c="$CU copy" 'index($0, c) && !/awk/ { print $1 }'); do kill -9 "$p"; done; wait
rm -f "$T/slow-dd"; cu copy > "$T/out" 2>&1 || fail "after a copy was killed: $(cat "$T/out")"
quiet "after a copy was killed"; whole_ones "after a copy was killed"
[ "$(intar "$(newest)" console/users.json)" = '{"users":["sixth"]}' ] || fail "after a copy was killed: $(cps)"
# a reset during a copy: nothing is left of it, and none comes after
echo 3 > "$T/slow-dd"; again seventh; cu copy > "$T/out2" 2>&1 & wrote "a copy, then a reset"
cu forget-settings > "$T/out" 2>&1 || fail "a reset during a copy: $(cat "$T/out")"
wait; [ -z "$(ls -A "$T/fs/sda1/settings")" ] || fail "a reset during a copy leaves $(ls -A "$T/fs/sda1/settings")"
rm -f "$T/slow-dd"
# the lock is root's alone, and no program of another account's gets it
[ "$(stat -c %a "$T/run/usb.copies.lock")" = 600 ] || fail "the copies' lock: $(ls -l "$T/run/usb.copies.lock")"
printf '#!/bin/sh\nls -l /proc/$$/fd >> "%s/fd7"\n' "$T" > "$T/bin/uplink-files"; chmod +x "$T/bin/uplink-files"
fresh; mkdir "$T/settings/uplink"; rm -f "$T/fd7"; u "$UP"
[ -e "$T/fd7" ] && ! grep -q "copies\.lock" "$T/fd7" || fail "con-uplink's helper gets the lock: $(cat "$T/fd7" 2>&1)"
u 'copies_lock 0; ls -l /proc/$$/fd' | grep -q "copies\.lock" || fail "the check for the lock sees nothing"
u 'copies_lock 0; as_consoled "ls -l /proc/\$\$/fd"' | grep -q "copies\.lock" && fail "the console service's account gets the lock"
rm -f "$T/bin/uplink-files"

# folders another account can write in (uplink, con-uplink's): root never goes in there by path.
# Here they are closed (mode 000) but while the helper, which works as that account, is in them.
cat > "$T/uplink-files" << EOF
#!/bin/sh
echo "uplink-files \$*" >> "$T/calls"
PATH=/usr/bin:/bin # (a program in C: not of the shell under test)
[ "\$1" = -limit ] && shift 2
case "\$1" in
copy) [ ! -e "$T/uplink-fails" ] || exit 3
    m=\$(stat -c %a "\$2"); chmod 700 "\$2"; cp "\$2"/*.pem "\$2"/*.json "\$3/" 2> /dev/null; chmod "\$m" "\$2"; ln -s /etc/passwd "\$3/planted"
    [ ! -e "$T/uplink-hog" ] || { head -c 3000000 /dev/zero > "\$3/hog"; stat -c %s "\$3/hog" > "$T/uplink-hog"; } 2> /dev/null ;;
empty) chmod 700 "\$2"; find "\$2" -mindepth 1 -delete ;;
esac
EOF
chmod +x "$T/uplink-files"
closed() { mkdir -p "$1"; chmod 700 "$1"; echo "$2" > "$1/key.pem"; chmod 000 "$1"; }
key() { chmod 700 "$T/settings/uplink"; cat "$T/settings/uplink/key.pem"; }
# ... without the helper: left out, and what the flash has stays
two_users; closed "$T/settings/uplink" old; closed "$T/settings/recovery" r
users_are "$ROOT"; u "$UP; round"
case "$(newest)" in '') fail "a closed folder: no copy" ;; esac
tar -tf "$T/fs/sda1/settings/$(newest)" | grep -q "uplink\|recovery" && fail "no helper: a folder of another account's is in the copy"
chmod 700 "$T/settings/recovery" "$T/settings/uplink"; closed "$T/fs/con-ng-settings/uplink" flash
boot_nor; [ "$(on)" = "root " ] && [ "$(key)" = flash ] || fail "no helper: $(on)/ $(ls -la "$T/settings")"
# ... with it
cp "$T/uplink-files" "$T/bin/uplink-files"
fresh; users_are "$ROOT,$(U amy h admin 2000)"; closed "$T/settings/uplink" one; u "$UP"
c=$(newest); [ "$(intar "$c" uplink/key.pem)" = one ] || fail "the enrolment is not in the copy: $(tar -tf "$T/fs/sda1/settings/$c")"
tar -tf "$T/fs/sda1/settings/$c" | grep -q planted && fail "a link planted in the folder is in the copy"
[ -z "$(find "$T/run/usb" -name '*.pem')" ] || fail "the enrolment is left in $(find "$T/run/usb" -name '*.pem')"
chmod 700 "$T/settings/uplink"; closed "$T/settings/uplink" two; touch "$T/settings/uplink"
u "begin; round; round; round; round"
[ "$(intar "$(newest)" uplink/key.pem)" = two ] || fail "a changed enrolment is not copied"
boot_copy; [ "$(key)" = two ] || fail "use-copy: the enrolment"
closed "$T/settings/uplink" three; users_are "$ROOT"; : > "$T/calls"; u "$UP; round"
boot_nor; [ "$(on)" = "root " ] && [ "$(key)" = three ] || fail "the newer settings taken, the enrolment: $(on)"
grep -q "uplink-files.* empty $T/settings/uplink$" "$T/calls" || fail "the older enrolment was not removed by the helper"
[ ! -e "$T/run/logins-refused" ] || fail "with an enrolment: logins refused"
# ... what mothership sends by itself (its databases) is no changed setting, but in the copies; a
# renewed certificate is one: the flash's older one would not be taken any more
sent() { chmod 700 "$T/settings/uplink"; for f in db tags; do echo "$1" > "$T/settings/uplink/mothership-$f.json.new"; mv "$T/settings/uplink/mothership-$f.json.new" "$T/settings/uplink/mothership-$f.json"; done; chmod 000 "$T/settings/uplink"; }
fresh; users_are "$ROOT"; closed "$T/settings/uplink" six; sent 1; u "$UP"; boot_copy; u "$UP"
sent 2; u "begin; round; round; copy_now"
[ "$(rec show | grep changed)" = changed=no ] || fail "mothership's data counts as a changed setting: $(rec show | grep changed)"
[ "$(intar "$(newest)" uplink/mothership-db.json)" = 2 ] || fail "mothership's data is not in the copy"
closed "$T/settings/uplink" seven; touch "$T/settings/uplink"; u "begin; round; round; round; round"
[ "$(rec show | grep changed)" != changed=no ] || fail "a renewed certificate is no changed setting"
boot_nor; [ "$(key)" = seven ] || fail "a certificate renewed on a copy is lost on the flash: $(key)"
# ... con-uplink is told which certificate the newest copy has, while copies are made: it presents a
# renewed one only then
cert() { chmod 700 "$T/settings/uplink"; echo "$1" > "$T/settings/uplink/mothership-cert.pem"; touch "$T/settings/uplink"; chmod 000 "$T/settings/uplink"; }
told() { cat "$T/run/uplink-copied" 2> /dev/null; }
is() { [ "$(told)" = "$(echo "$1" | sha256sum | cut -d' ' -f1)" ]; }
fresh; users_are "$ROOT"; closed "$T/settings/uplink" k; cert c1; u "$UP"
is c1 && [ "$(stat -c %a "$T/run/uplink-copied")" = 644 ] || fail "the certificate in the first copy is not told: '$(told)'"
cert c2; u "base; tried=sda; round"; is c1 || fail "told before the copy has it"
u "base; tried=sda; round; round; round"; is c2 && [ "$(intar "$(newest)" uplink/mothership-cert.pem)" = c2 ] || fail "a renewed certificate copied is not told: '$(told)'"
# (a full drive)
cert c3; u 'base; tried=sda; dd() { case "$*" in *"/.new "*) return 1 ;; esac; command dd "$@"; }; round; round; round; round'
is c2 || fail "the copy failed: told '$(told)'"
# (the next start: what the copy has, before a new one is made)
power_cut; "$T/bin/mount" -t jffs2 -o rw mtd:con-ng-settings "$T/settings"; closed "$T/settings/uplink" k; cert c4; u "begin; round"
is c2 || fail "after a start the newest copy's certificate is not told: '$(told)'"
u "base; tried=sda; let_go"; [ ! -e "$T/run/uplink-copied" ] || fail "the drive let go: a copy is still waited for"
# ... a drive from another unit: its settings are used, but not its link to a mothership, which
# would be that unit a second time. The unit's own copies are known by its network address.
mkdir -p "$T/net/eth0"; echo 0 > "$T/net/eth0/addr_assign_type"
for there in 02:00:00:00:00:01 02:00:00:00:00:02 ""; do
    echo 02:00:00:00:00:01 > "$T/net/eth0/address"
    fresh; users_are "$ROOT"; closed "$T/settings/uplink" mine; echo x > "$T/settings/console/mothership-joined"; u "$UP"
    echo "$there" > "$T/net/eth0/address"; : > "$T/console"; boot_copy || fail "a drive of '$there': no copy used"
    [ "$(on)" = "root " ] && [ -z "$(find "$T/settings" -maxdepth 1 -name '.copy-unit')" ] || fail "a drive of '$there': $(on)/ $(ls -A "$T/settings")"
    if [ "$there" = 02:00:00:00:00:02 ]; then
        [ ! -e "$T/settings/uplink" ] && [ ! -e "$T/settings/console/mothership-joined" ] || fail "another unit's drive: its link to a mothership is taken over"
        [ "$(grep -c "ALERT.*another unit.*this unit.s own.*Join" "$T/console")" = 1 ] || fail "another unit's drive: not said: $(cat "$T/console")"
    else
        [ "$(key)" = mine ] && [ -e "$T/settings/console/mothership-joined" ] || fail "the unit's own drive (address '$there'): the link to its mothership is lost"
        grep -q "another unit" "$T/console" && fail "the unit's own drive: $(cat "$T/console")"
    fi
done
echo 1 > "$T/net/eth0/addr_assign_type"; [ -z "$(u unit_addr)" ] || fail "an address made up at the start is taken for the unit's"
rm -rf "$T/net"
# ... the USB consoles, with the rights to them, are the unit's own (usb-consoles.json): in the
# copies, for a failover, but no other unit's are used, and a copy that a person chooses leaves
# those in use as they are; its own only if none in use can be read.
usb_is() {
    printf '{\n  "ports": [\n    {\n      "n": 201,\n      "what": "Cisco console",\n      "id": {\n        "vendor": "05a6",\n        "product": "0009",\n        "serial": "%s",\n        "path": "1-1",\n        "iface": "00"\n      },\n      "by": "serial",\n      "rights": [\n        {\n          "user": "bob",\n          "uid": 2001,\n          "level": "use"\n        }\n      ],\n      "name": "",\n      "off": false,\n      "line": {\n        "baud": 9600,\n        "data_bits": 8,\n        "parity": "N",\n        "stop_bits": 1,\n        "rtscts": false\n      }\n    }\n  ]\n}\n' "$1" > "$T/settings/console/usb-consoles.json"
    chmod 600 "$T/settings/console/usb-consoles.json"
}
usb_of() { sed -n 's/.*"serial": "\([^"]*\)".*/\1/p' "${1:-$T/settings}/console/usb-consoles.json" 2> /dev/null; }
mkdir -p "$T/net/eth0"; echo 0 > "$T/net/eth0/addr_assign_type"
usb_copy() { echo 02:00:00:00:00:01 > "$T/net/eth0/address"; fresh; users_are "$ROOT"; usb_is INCOPY1; echo '{"held":"copy"}' > "$T/settings/console/usb-logs-held.json"; u "$UP"; n1=$(newest | cut -d- -f2 | sed 's/^0*//'); }
usb_copy; boot_copy; [ "$(usb_of)" = INCOPY1 ] || fail "failover to the unit's own copy: its USB consoles are lost"
usb_is ONCOPY2; echo '{"held":"now"}' > "$T/settings/console/usb-logs-held.json"; u "$UP; round"
: > "$T/calls"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1 || fail "settings-to-flash $n1 on a copy: $(cat "$T/out")"
# (the service does not change what is read of it: stopped first)
[ "$(grep -n -m 1 "^s70 stop" "$T/calls" | cut -d: -f1)" -lt "$(grep -n -m 1 "settings-keep" "$T/calls" | cut -d: -f1)" ] || fail "settings-to-flash NUMBER on a copy: the service runs while its settings are read: $(cat "$T/calls")"
[ "$(usb_of "$T/fs/con-ng-settings")" = ONCOPY2 ] && grep -q now "$T/fs/con-ng-settings/console/usb-logs-held.json" || fail "settings-to-flash NUMBER on a copy: the USB consoles in use did not stay: $(usb_of "$T/fs/con-ng-settings")"
usb_copy; boot_copy; usb_is ONCOPY2; u "$UP; round"
cu settings-to-flash -y -n > "$T/out" 2>&1 || fail "settings-to-flash on a copy: $(cat "$T/out")"
[ "$(usb_of "$T/fs/con-ng-settings")" = ONCOPY2 ] || fail "settings-to-flash without a number: not the USB consoles in use"
usb_copy; boot_copy; usb_is ONCOPY2; u "$UP; round"; boot_nor
[ "$(usb_of)" = ONCOPY2 ] || fail "changed on a copy, the flash's used again: the newer USB consoles were not taken: $(usb_of)"
usb_copy; users_are "$ROOT,$(U amy h admin 2000)"; usb_is INUSE22; echo '{"held":"now"}' > "$T/settings/console/usb-logs-held.json"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1 || fail "settings-to-flash $n1: $(cat "$T/out")"
[ "$(on)" = "root " ] && [ "$(usb_of)" = INUSE22 ] && grep -q now "$T/settings/console/usb-logs-held.json" || fail "settings-to-flash NUMBER: the USB consoles in use did not stay: $(on)$(usb_of)"
usb_copy; echo '{"ports":[' > "$T/settings/console/usb-consoles.json"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(usb_of)" = INCOPY1 ] || fail "settings-to-flash NUMBER, those in use not readable: not the copy's"
usb_copy; rm "$T/settings/console/usb-consoles.json"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(usb_of)" = INCOPY1 ] || fail "settings-to-flash NUMBER, none in use: not the copy's"
usb_copy; rm "$T/settings/console/usb-consoles.json"; ln -s "$T/held" "$T/settings/console/usb-consoles.json"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(usb_of)" = INCOPY1 ] && [ ! -L "$T/settings/console/usb-consoles.json" ] || fail "settings-to-flash NUMBER, a link in use: not the copy's"
# the defined systems the same, and each choice by its word (what each does: test_restorepick.c)
hosts() { tr -d ' \n\t' < "$1/console/systems.json" | grep -o '"host":"[^"]*"' | cut -d'"' -f4 | tr '\n' ' '; }
sys1() { sysjson "{\"n\":101,\"name\":\"a\",\"host\":\"$1\",\"tcp_port\":22,\"username\":\"x\"}"; chmod 600 "$T/settings/console/systems.json"; }
bob() { printf '{"name":"bob","hash":"h","role":"user","uid":2001,"systems":{"101":"%s"}}' "$1"; }
right() { tr -d ' \n\t' < "$1/console/users.json" | sed -n 's/.*"101":"\([a-z]*\)".*/\1/p'; }
secret() { echo "{\"systems\":{\"101\":{\"password\":\"$1\"}}}" > "$T/settings/console/systems-secrets.json"; chmod 600 "$T/settings/console/systems-secrets.json"; }
secret_of() { sed 's/[^A-Z]//g' "${1:-$T/settings}/console/systems-secrets.json" 2> /dev/null; }
sys_copy() { echo 02:00:00:00:00:01 > "$T/net/eth0/address"; fresh; rm -f "$T/settings/console/"system*-held.json; secret COPY; users_are "$ROOT,$(bob use)"; sys1 192.0.2.1; usb_is INCOPY1; u "$UP"; n1=$(newest | cut -d- -f2 | sed 's/^0*//'); }
for c in "::192.0.2.9 watch INUSE22" "systems-settings::192.0.2.1  INUSE22" "systems-settings systems-rights::192.0.2.1 use INUSE22" "systems-rights::192.0.2.9 watch INUSE22" "usb-settings:: 192.0.2.9 watch INCOPY1"; do
    sys_copy; users_are "$ROOT,$(bob watch)"; sys1 192.0.2.9; usb_is INUSE22; secret INUSE
    # shellcheck disable=SC2086
    cu settings-to-flash -y -n "$n1" ${c%%::*} > "$T/out" 2>&1 || fail "settings-to-flash NUMBER ${c%%::*}: $(cat "$T/out")"
    got="$(hosts "$T/settings")$(right "$T/settings") $(usb_of)"; want=${c#*::}
    [ "$got" = "${want# }" ] || fail "settings-to-flash NUMBER ${c%%::*}: $got, not $want"
    [ ! -e "$T/settings/console/.users-first" ] || fail "settings-to-flash NUMBER: a file of its making is left"
    # (the passwords go with the systems they are for)
    case "$c" in systems-settings*) want=COPY ;; *) want=INUSE ;; esac
    [ "$(secret_of)" = $want ] || fail "settings-to-flash NUMBER ${c%%::*}: the systems' passwords: $(secret_of), not $want"
    case "$c" in systems-settings*) grep -q 101 "$T/settings/console/system-logs-held.json" || fail "settings-to-flash: another system's log is not held" ;; esac
done
grep -q "Not restored: 1 defined system" "$T/out" || fail "settings-to-flash: what was not taken is not said: $(cat "$T/out")"
sys_copy; users_are "$ROOT,$(bob watch)"; echo '{' > "$T/settings/console/systems.json"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(hosts "$T/settings")$(right "$T/settings")" = "192.0.2.1 use" ] || fail "settings-to-flash NUMBER, the systems in use not readable: not the copy's"
cu settings-to-flash -y -n "$n1" usb-everything > /dev/null 2>&1 && fail "settings-to-flash: a word that is no choice is taken"
cu settings-to-flash -y -n usb-settings > /dev/null 2>&1 && fail "settings-to-flash: a choice without a number is taken"
# ... the systems' passwords: a failover on the unit's own copy uses them, and nothing asks for them
sys_copy; : > "$T/console"; boot_copy; u notes
[ "$(secret_of)" = COPY ] && [ "$(stat -c %a "$T/settings/console/systems-secrets.json")" = 600 ] || fail "failover: the systems' passwords: $(ls -l "$T/settings/console")"
grep -q "enter them again" "$T/run/status-notes" && fail "failover: passwords that are there are asked for"
# (written to a flash partition made new: with the systems)
for c in "::INUSE" "systems-settings::COPY"; do
    sys_copy; boot_copy; sys1 192.0.2.9; secret INUSE
    cu settings-to-flash -y -n "$n1" ${c%%::*} > "$T/out" 2>&1 || fail "settings-to-flash NUMBER ${c%%::*} on a copy: $(cat "$T/out")"
    [ "$(secret_of "$T/fs/con-ng-settings")" = "${c#*::}" ] || fail "settings-to-flash NUMBER ${c%%::*} on a copy: the systems' passwords: $(secret_of "$T/fs/con-ng-settings")"
done
# (one changed on a copy goes to the flash; a copy of an older release has none: the unit's own stay)
sys_copy; boot_copy; u "$UP"; secret NEWER; u "$UP; round"; boot_nor
[ "$(secret_of)" = NEWER ] || fail "a password changed on a copy is lost on the flash: $(secret_of)"
sys_copy; rm "$T/settings/console/systems-secrets.json"; u "copy_now force"; n1=$(newest | cut -d- -f2 | sed 's/^0*//'); secret INUSE
cu settings-to-flash -y -n "$n1" systems-settings > "$T/out" 2>&1; [ "$(secret_of)" = INUSE ] || fail "a copy without passwords: the unit's own are lost: $(secret_of)"
left_of() { find "$T/settings" "$T/run" -path "$T/run/usb/system" -prune -o -type f -exec grep -l "$1" {} +; }
# (another unit's, or one that nobody can tell: used without them, nothing is left of them, and it is said)
for who in another unknown; do
    sys_copy
    if [ $who = another ]; then echo 02:00:00:00:00:02 > "$T/net/eth0/address"; else echo 1 > "$T/net/eth0/addr_assign_type"; fi
    : > "$T/console"; boot_copy || fail "a copy ($who): not used"
    [ "$(hosts "$T/settings")" = "192.0.2.1 " ] && [ ! -e "$T/settings/console/systems-secrets.json" ] && [ -z "$(left_of 'password":"COPY')" ] || fail "a copy ($who): its systems' passwords are used, or left: $(left_of 'password":"COPY')"
    [ "$(grep -c "ALERT.*passwords and private keys of its defined systems.*left out" "$T/console")" = 1 ] || fail "a copy ($who): passwords left out, not said: $(cat "$T/console")"
    u notes; grep -q "enter them again" "$T/run/status-notes" || fail "a copy ($who): the page does not ask for the passwords"
    boot_nor; [ "$(secret_of)" = COPY ] || fail "a copy ($who): the flash's own passwords are lost"
    secret INUSE; sys1 192.0.2.9; cu settings-to-flash -y -n "$n1" systems-settings > "$T/out" 2>&1
    [ $who = unknown ] || [ "$(secret_of)" = INUSE ] || fail "another unit's copy by its number: its systems' passwords are taken: $(secret_of)"
    echo 0 > "$T/net/eth0/addr_assign_type"
done
# ... the off-box backup's password and key: used from the unit's own copy, not from another's; what the unit
# knows of its copies on that server is never an older copy's word, nor another unit's
off() {
    rm -f "$T/settings/console/"offbox-backup-*.json
    for f in $FORM status; do echo "{\"$f\":\"$1\"}" > "$T/settings/console/offbox-backup-$f.json"; done; echo "{\"host\":\"$1\"}" > "$T/settings/console/offbox-backup.json"
}
off_copy() { sys_copy; off COPY; u "copy_now force"; n1=$(newest | cut -d- -f2 | sed 's/^0*//'); }
# off_is [SETTINGS]: whose the server, its password (clear, or sealed; both: both) and the status are.
off_is() {
    for f in .json '-se*.json' -status.json; do
        # shellcheck disable=SC2086
        cat "${1:-$T/settings}/console/offbox-backup"$f 2> /dev/null | sed 's/[^A-Z]//g' | tr '\n' ' ' | sed 's/^$/none/' | grep . || printf 'none '
    done | tr -d '\n'
}
# (sealed, with the master key there: they are in the copies)
asks() { u notes; grep -q "off-box backup's password and key are not in the copy: enter them again" "$T/run/status-notes"; }
FORM=sealed; key_is ok
off_copy; boot_copy
[ "$(off_is)" = "COPY COPY COPY " ] || fail "failover, the off-box backup: $(off_is)"
asks && fail "failover: the off-box backup's password is there and is asked for"
off INUSE; cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1
[ "$(off_is "$T/fs/con-ng-settings")" = "COPY COPY INUSE " ] || fail "settings-to-flash NUMBER during a failover, the off-box backup: $(off_is "$T/fs/con-ng-settings")"
off_copy; off INUSE; cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1
[ "$(off_is)" = "COPY COPY INUSE " ] || fail "settings-to-flash NUMBER, the off-box backup: $(off_is)"
# Nobody changed anything: a start on the copy, and one on the flash again, note no change, and refuse nobody. (The
# copy is compared with the settings before the key is looked for.)
for away in no yes; do
    off_copy; boot_copy; u "$UP; round"
    rec show | grep -q '^changed=no' || fail "a start on a copy that nobody changed: $(rec show)"
    [ $away = no ] || mv "$T/sysblock/sda" "$T/away"
    : > "$T/console"; boot_nor
    ! grep -q ALERT "$T/console" && [ ! -e "$T/run/logins-refused" ] || fail "back on the flash, nothing changed (the drive away: $away): $(cat "$T/console")"
    [ $away = no ] || mv "$T/away" "$T/sysblock/sda"
done
# (the older copy that is made at the start, before the key is looked for, has the sealed password as well)
off_copy; boot_copy; u "$UP"; off NEWER; u "$UP; round"; boot_nor
for c in $(cps); do [ -z "$(intar "$c" console/offbox-backup.json)" ] || [ -n "$(intar "$c" console/offbox-backup-sealed.json)" ] || fail "a copy without the sealed password: $c"; done
# A copy with sealed logins written to the flash while an older image can start: in clear, first.
for from in flash copy; do
    off_copy; [ $from = flash ] || boot_copy
    echo clear > "$T/run/key/form"; : > "$T/calls"; cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1 || fail "settings-to-flash, an older image there: $(cat "$T/out")"
    grep -q '^consoled -state . reform$' "$T/calls" || fail "settings-to-flash from the $from: the logins stay sealed although an older image can start: $(calls)"
    off_copy; [ $from = flash ] || boot_copy
    echo sealed > "$T/run/key/form"; : > "$T/calls"; cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1
    grep -q 'reform$' "$T/calls" && fail "settings-to-flash from the $from: put in clear for nothing"
done
for who in another unknown; do
    off_copy
    if [ $who = another ]; then echo 02:00:00:00:00:02 > "$T/net/eth0/address"; else echo 1 > "$T/net/eth0/addr_assign_type"; fi
    : > "$T/console"; boot_copy || fail "a copy ($who): not used"
    [ "$(off_is)" = "COPY none none " ] && [ -z "$(left_of 'sealed":"COPY')" ] || fail "a copy ($who): its off-box backup's password is used, or left: $(off_is) $(left_of 'sealed":"COPY')"
    grep -q "ALERT.*of its off-box backup are left out" "$T/console" || fail "a copy ($who): the off-box backup's password left out, not said"
    boot_nor; echo 0 > "$T/net/eth0/addr_assign_type"
done
# (coming back from a failover, the settings changed on the copy are the newer in all of it: so is what the
# unit knows of its copies on that server)
off_copy; boot_copy; u "$UP"; off NEWER; u "$UP; round"; boot_nor
[ "$(off_is)" = "NEWER NEWER NEWER " ] || fail "back from a failover, the off-box backup: $(off_is)"
# (sealed since the copy was made, or not any more: the copy's is taken alone, never one beside the other)
off_copy; FORM=secret; off INUSE; cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1
[ "$(off_is)" = "COPY COPY INUSE " ] && [ ! -e "$T/settings/console/offbox-backup-secret.json" ] || fail "a sealed copy over a clear password: $(off_is)"
FORM=secret; off_copy; FORM=sealed; boot_copy; u "$UP"; off NEWER; u "$UP; round"; boot_nor
[ "$(off_is)" = "NEWER NEWER NEWER " ] && [ ! -e "$T/settings/console/offbox-backup-secret.json" ] || fail "back from a failover, a clear password on the flash: $(off_is)"
# (the key gone, on a start with a copy: nothing opens what is sealed: asked for)
off_copy; boot_copy; key_is lost; asks || fail "failover, the master key lost: the off-box backup's password is not asked for"
# (in clear: the password is in no copy, and the unit's own stays)
FORM=secret; sys_copy; off COPY; u "copy_now force"; n1=$(newest | cut -d- -f2 | sed 's/^0*//')
consoletar "$(newest)" > "$T/out"; grep -q offbox-backup.json "$T/out" && ! grep -q offbox-backup-secret "$T/out" || fail "in clear: the password's file is in a copy all the same, or nothing is: $(cat "$T/out")"
off INUSE; cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(off_is)" = "COPY INUSE INUSE " ] || fail "in clear: $(off_is)"
sys_copy; off COPY; u "copy_now force"; boot_copy; [ "$(off_is)" = "COPY none COPY " ] || fail "in clear, failover: $(off_is)"
[ "$(secret_of)" = COPY ] || fail "in clear: the systems' passwords are left out too"
asks || fail "in clear, failover: the off-box backup's password is not asked for: $(cat "$T/run/status-notes")"
boot_nor; [ "$(off_is)" = "COPY COPY COPY " ] || fail "in clear, back on the flash: $(off_is)"
asks && fail "in clear, back on the flash: the password is there and is asked for"
# (... entered, and a copy taken by its number: what was entered stays)
off_copy; boot_copy; off INUSE; asks && fail "in clear, failover: the password entered is asked for"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1
[ "$(off_is "$T/fs/con-ng-settings")" = "COPY INUSE INUSE " ] || fail "in clear, settings-to-flash NUMBER during a failover: $(off_is "$T/fs/con-ng-settings")"
# The switches for the mothership are in no copy, and off after one is taken: an older image's copies have them.
MS="restart updates usb neighbours users"
ms_on() { for f in $MS; do echo on > "$T/settings/console/mothership-$f.json"; done; }
ms_left() { for f in $MS; do [ ! -e "$1/console/mothership-$f.json" ] || printf '%s ' "$f"; done; }
sys_copy; ms_on; echo '{}' > "$T/settings/console/update-job.json"; u "copy_now force"; n1=$(newest | cut -d- -f2 | sed 's/^0*//')
consoletar "$(newest)" | grep -q update-job && fail "a mothership's update is in a copy"
consoletar "$(newest)" | grep -q 'mothership-[run]' && fail "the mothership's switches are in a copy: $(consoletar "$(newest)" | tr '\n' ' ')"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ -z "$(ms_left "$T/settings")" ] || fail "settings-to-flash NUMBER leaves the mothership's switches: $(ms_left "$T/settings")"
sed 's, console/\(mothership-[a-z]*\.json\|update-job\.json\|pushed-users\.box\),,g' "$CU" > "$T/older"; grep -q 'secret.json"$' "$T/older" || fail "an older con-usb could not be made"
sys_copy; ms_on; envs $SH -c 'set -- --lib; . "$0"; copy_now force' "$T/older"; n1=$(newest | cut -d- -f2 | sed 's/^0*//')
consoletar "$(newest)" | grep -q mothership-restart || fail "the older image's copy is not as meant"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ -z "$(ms_left "$T/settings")" ] || fail "settings-to-flash of an older copy turns the mothership's switches on: $(ms_left "$T/settings")"
sys_copy; ms_on; envs $SH -c 'set -- --lib; . "$0"; copy_now force' "$T/older"; boot_copy
[ -z "$(ms_left "$T/settings")" ] || fail "a failover to an older copy turns the mothership's switches on: $(ms_left "$T/settings")"
boot_nor
# (... settings changed on the copy: they are taken, and the flash's own password stays with them)
off_copy; boot_copy; u "$UP"; off NEWER; u "$UP; round"; boot_nor
[ "$(off_is)" = "NEWER COPY NEWER " ] || fail "in clear, back from a failover with changes: $(off_is)"
# (... no backup server set: nothing is asked for)
sys_copy; off COPY; rm "$T/settings/console/"offbox-backup-*.json; printf '{\n  "schedule": "off",\n  "host": ""\n}\n' > "$T/settings/console/offbox-backup.json"; u "copy_now force"; boot_copy
asks && fail "no backup server: its password is asked for"
sys_copy; off COPY; rm "$T/settings/console/"offbox-backup-*.json; u "copy_now force"; n1=$(newest | cut -d- -f2 | sed 's/^0*//'); off INUSE
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(off_is)" = "COPY INUSE INUSE " ] || fail "a copy without the off-box backup's password: the unit's own is lost: $(off_is)"
rm -f "$T/settings/console/"offbox-backup*.json; key_is ""
# (a changed copy that waits for a decision is the unit's newer state, all of it)
fresh; users_are "$ROOT,$(U amy h admin 2000),$(U bob h user 2001)"; usb_is ONFLASH; u "$UP"; boot_copy; u "$UP"; usb_is ONCOPY2; users_are "$ROOT,$(U bob h user 2001)"; u "$UP; round"
echo '{"good":2}' > "$T/fs/con-ng-settings/network.good.json"; boot_nor; u "$UP"
[ "$(usb_of)" = ONFLASH ] || fail "both changed: the flash's USB consoles are not in use: $(usb_of)"
cu settings-to-flash -y -n > "$T/out" 2>&1; [ "$(usb_of)" = ONCOPY2 ] || fail "the changed copy taken without its USB consoles: $(usb_of) $(cat "$T/out")"
# another unit's drive
usb_copy; echo ffeeddccbbaa99887766554433221100 > "$T/settings/console/unit-id"; chmod 600 "$T/settings/console/unit-id"; u "copy_now force"
echo 02:00:00:00:00:02 > "$T/net/eth0/address"; : > "$T/console"; boot_copy
[ ! -e "$T/settings/console/unit-id" ] || fail "another unit's drive: this unit's backups say that they are the other's"
[ "$(on)" = "root " ] && [ ! -e "$T/settings/console/usb-consoles.json" ] && [ ! -e "$T/settings/console/usb-logs-held.json" ] || fail "another unit's drive: its USB consoles are used"
[ "$(grep -c "ALERT.*another unit.*USB consoles.*left out" "$T/console")" = 1 ] || fail "another unit's drive: its USB consoles left out, not said: $(cat "$T/console")"
usb_is INUSE22; cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(usb_of "$T/fs/con-ng-settings")" = INUSE22 ] || fail "another unit's copy by its number: the USB consoles in use did not stay"
# ... its UPS stays, without the safe shutdown and the password; on the unit itself it stays as it is
for who in 1 2; do
    usb_copy; printf '{\n\t"entries":\t[{"server":"nas"}],\n\t"shutdown":\ttrue,\n\t"wait":\t120\n}\n' > "$T/settings/console/ups.json"; echo s > "$T/settings/console/ups-sealed.json"; u "copy_now force"
    echo 02:00:00:00:00:0$who > "$T/net/eth0/address"; boot_copy
    case $who in 1) want=true ;; *) want=false ;; esac
    grep -q "\"shutdown\":[[:space:]]*$want" "$T/settings/console/ups.json" && grep -q nas "$T/settings/console/ups.json" || fail "a drive of unit 1 on unit $who: the UPS: $(cat "$T/settings/console/ups.json")"
    if [ $who = 1 ]; then [ -e "$T/settings/console/ups-sealed.json" ]; else [ ! -e "$T/settings/console/ups-sealed.json" ]; fi || fail "a drive of unit 1 on unit $who: the UPS's password"
    rm -f "$T/settings/console/"ups*
done
usb_copy; echo 02:00:00:00:00:02 > "$T/net/eth0/address"; rm "$T/settings/console/usb-consoles.json"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1; [ "$(on)" = "root " ] && [ ! -e "$T/settings/console/usb-consoles.json" ] || fail "another unit's copy by its number: its USB consoles are taken"
# ... the unit's address, or the copy's, not known: by the ID of the settings in use; with none (the
# flash's cannot be read) nobody can tell, and the USB consoles are left out, not the link to the
# mothership; the flash's own come back with it
unknown() { echo 1 > "$T/net/eth0/addr_assign_type"; }
idis() { echo "$1" > "$T/settings/console/unit-id"; chmod 600 "$T/settings/console/unit-id"; }
for who in copy unit; do
    one_unknown() {
        echo 0 > "$T/net/eth0/addr_assign_type"; [ $who = unit ] || unknown
        usb_copy; closed "$T/settings/uplink" mine; idis ffeeddccbbaa99887766554433221100; u "copy_now force"
        n1=$(newest | cut -d- -f2 | sed 's/^0*//'); echo 0 > "$T/net/eth0/addr_assign_type"; [ $who = copy ] || unknown
    }
    one_unknown; usb_is INUSE22; cu settings-to-flash -y -n "$n1" usb-settings > "$T/out" 2>&1
    [ "$(usb_of)" = INCOPY1 ] || fail "the $who's address not known, the same settings: not known as the unit's own: $(usb_of) $(cat "$T/out")"
    one_unknown; usb_is INUSE22; idis 00112233445566778899aabbccddeeff; cu settings-to-flash -y -n "$n1" usb-settings > "$T/out" 2>&1
    [ "$(usb_of)" = INUSE22 ] || fail "the $who's address not known, another unit-id: its USB consoles are taken: $(usb_of) $(cat "$T/out")"
    one_unknown; : > "$T/console"; boot_copy
    [ "$(on)" = "root " ] && [ ! -e "$T/settings/console/usb-consoles.json" ] && [ ! -e "$T/settings/console/usb-logs-held.json" ] && [ ! -e "$T/settings/console/unit-id" ] ||
        fail "a start on a copy, the $who's address not known: the USB consoles are used"
    [ "$(key)" = mine ] || fail "a start on a copy, the $who's address not known: the link to the mothership is lost"
    [ "$(grep -c "ALERT.*cannot be told.*USB consoles.*left out.*mothership.*stays" "$T/console")" = 1 ] || fail "a start on a copy, the $who's address not known: not said: $(cat "$T/console")"
    u "$UP"; users_are "$ROOT,$(U amy h admin 2000)"; u "$UP; round"; boot_nor
    # (without all of the flash's it is no newer state of it: a person decides, and the flash's USB consoles stay)
    [ "$(on)" = "root " ] && [ "$(usb_of)" = INCOPY1 ] || fail "changed on such a copy, the flash's used again: not the flash's: $(on)$(usb_of)"
    u "$UP"; cu settings-to-flash -y -n > "$T/out" 2>&1 || fail "changed on such a copy, taken: $(cat "$T/out")"
    [ "$(on)" = "root amy " ] && [ "$(usb_of)" = INCOPY1 ] || fail "changed on such a copy, taken: the flash's USB consoles are lost: $(on)$(usb_of)"
done
echo 0 > "$T/net/eth0/addr_assign_type"
# ... a safe shutdown by the UPS is off then, which is said, with other things left out or alone
for with in alone others; do
    if [ $with = alone ]; then fresh; users_are "$ROOT"; rm -f "$T/settings/console/usb-consoles.json" "$T/settings/console/usb-logs-held.json"; else usb_copy; fi
    unknown; printf '{\n\t"shutdown":\ttrue,\n\t"wait":\t120\n}\n' > "$T/settings/console/ups.json"; u "$UP; copy_now force"
    : > "$T/console"; boot_copy; echo 0 > "$T/net/eth0/addr_assign_type"
    grep -q '"shutdown":[[:space:]]*false' "$T/settings/console/ups.json" || fail "nobody can tell whose copy, $with: the safe shutdown is on: $(cat "$T/settings/console/ups.json")"
    [ "$(grep -c "ALERT.*cannot be told.*safe shutdown by its UPS is switched off" "$T/console")" = 1 ] || fail "nobody can tell whose copy, $with: the safe shutdown off, not said: $(cat "$T/console")"
    rm -f "$T/settings/console/ups.json"
done
# ... settings-to-flash that cannot be done: nothing is changed, the services run again, and why
usb_copy; : > "$T/calls"; echo no > "$T/keep-fails"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1 && fail "settings-to-flash: done, though it could not be"
rm -f "$T/keep-fails"
grep -q "nothing changed, the services run again: the reason of the test" "$T/out" || fail "settings-to-flash that fails: $(cat "$T/out")"
[ "$(grep "^s[67]0 " "$T/calls" | tr '\n' ' ')" = "s70 stop s60 stop s70 start s60 start " ] || fail "settings-to-flash that fails: the services: $(cat "$T/calls")"
[ ! -e "$T/run/usb.nocopy" ] && [ "$(usb_of)" = INCOPY1 ] && [ ! -e "$T/settings/.new" ] || fail "settings-to-flash that fails: $(ls -A "$T/run" "$T/settings")"
cu settings-to-flash -y -n "$n1" > "$T/out" 2>&1 || fail "settings-to-flash after one that failed: $(cat "$T/out")"
rm -rf "$T/net"
# ... the folder that the account gets for the copy has a limit: a small filesystem of its own,
# mounted once (what is still open in one put away would stay in RAM)
fresh; users_are "$ROOT"; closed "$T/settings/uplink" one; : > "$T/calls"; : > "$T/uplink-hog"; u "$UP; copy_now force"; u "copy_now"
[ "$(grep -c "^mount .* $T/run/usb/uplink$" "$T/calls")" = 1 ] && grep -qx "mount -t tmpfs -o size=1m,nr_inodes=32,mode=0700,nosuid,nodev,noexec tmpfs $T/run/usb/uplink" "$T/calls" ||
    fail "the folder for con-uplink's account: $(grep "usb/uplink" "$T/calls")"
[ "$(cat "$T/uplink-hog")" -le 1048576 ] || fail "con-uplink's account fills the RAM: $(cat "$T/uplink-hog") bytes"
rm -f "$T/uplink-hog"; u copy_now; [ "$(intar "$(newest)" uplink/key.pem)" = one ] || fail "the enrolment is not copied once there is room again"
# ... without it that account gets no folder at all, and it is said
fresh; users_are "$ROOT"; closed "$T/settings/uplink" one; : > "$T/bad-tmpfs"; : > "$T/calls"; : > "$T/console"; u "$UP"
grep -q "^uplink-files .*copy " "$T/calls" && fail "no filesystem for con-uplink's account: it got the open folder"
[ "$(grep -c "ALERT.*con-uplink's" "$T/console")" = 1 ] && intar "$(newest)" console/users.json | grep -q root && [ -z "$(intar "$(newest)" uplink/key.pem)" ] || fail "no filesystem for con-uplink's account: $(cat "$T/console")"
rm -f "$T/bad-tmpfs"
# ... a helper that fails for a while is no change of the settings on a copy, and the enrolment
# is in the copies again afterwards
fresh; users_are "$ROOT"; closed "$T/settings/uplink" one; u "$UP"; boot_copy; u "$UP"
: > "$T/uplink-fails"; touch "$T/settings/uplink"; echo y > "$T/settings/console/audit.log"; u "begin; round; round; round; round"
[ "$(rec show | grep changed)" = changed=no ] || fail "the helper failing counts as a change: $(rec show | grep changed)"
u copy_now; rm -f "$T/uplink-fails"; u copy_now
[ "$(rec show | grep changed)" = changed=no ] && [ "$(intar "$(newest)" uplink/key.pem)" = one ] || fail "the helper works again: $(rec show | grep changed), $(cps)"
# ... and when it fails: the rest is copied
two_users; closed "$T/settings/uplink" x; : > "$T/uplink-fails"; : > "$T/console"; users_are "$ROOT"; u "$UP; round; copy_now"; rm -f "$T/uplink-fails"
intar "$(newest)" console/users.json | grep -q amy && fail "the helper failing: nothing is copied any more"
[ "$(grep -c "ALERT.*con-uplink's" "$T/console")" = 1 ] || fail "the helper failing: not said once: $(cat "$T/console")"
chmod 700 "$T/settings/uplink"
[ "$(CON_NG_X=1 u "OWNERS=none; foreign '$T/settings'" | sort | tr '\n' ' ')" = "$(cd "$T/settings" && ls -Ad */ .[!.]*/ 2> /dev/null | tr -d / | sort | tr '\n' ' ')" ] || fail "folders of other accounts are not known by their owner"
# ... written to the flash from a copy in use: unpacked where no other account gets to
closed "$T/settings/uplink" four; boot_copy; closed "$T/settings/uplink" five; : > "$T/calls"
cu settings-to-flash -y -n > "$T/out" 2>&1 || fail "settings-to-flash with an enrolment: $(cat "$T/out")"
[ "$(cat "$T/fs/con-ng-settings/uplink/key.pem")" = five ] || fail "settings-to-flash: the enrolment"
[ "$(stat -c %a "$T/run/usb/put")" = 700 ] || fail "settings-to-flash: unpacked in an open folder"
mv "$T/bin/uplink-files" "$T/uplink-files.used"; chmod -R u+rwX "$T/settings" "$T/fs"
# the settings in use (a copy, changed) written to a flash partition made new
u "$UP"; boot_copy; echo '{"users":["fourth"]}' > "$T/settings/console/users.json"; echo SECRET > "$T/settings/console/systems-secrets.json"; u "$UP"
cu settings-to-flash -y -n > "$T/out" 2>&1 || fail "settings-to-flash from a copy: exit $?: $(cat "$T/out")"
grep -q fourth "$T/fs/con-ng-settings/console/users.json" || fail "settings-to-flash from a copy: not the settings in use"
grep -q SECRET "$T/fs/con-ng-settings/console/systems-secrets.json" && [ -f "$T/fs/con-ng-settings/.con-ng-settings" ] || fail "settings-to-flash from a copy: something of the settings in use is missing"
boot_nor; : > "$T/console"; u "$UP"
grep -q ALERT "$T/console" && fail "after settings-to-flash from a copy: $(cat "$T/console")"
# a recovery system's settings (in RAM), and con-ng.settings=ram: never copied
for c in "con-ng.boot=net" "con-ng.boot=flash con-ng.settings=ram"; do
    fresh
    clear_mounts; : > "$T/jffs2-at"; "$T/bin/remounts"; mkdir -p "$T/settings/console"; echo x > "$T/settings/console/users.json"
    echo "$c" > "$T/cmdline"; [ "$c" != con-ng.boot=net ] || echo net > "$T/run/image-running"
    echo ram > "$T/run/settings-source"
    u "$UP"
    [ "$(ncps)" = 0 ] || fail "$c: its settings were copied"
done

# ---- the stored logins are encrypted from now on: the older copies, with them in clear, go ----
fresh; u "$UP"; again second; u "$ROUNDS"; c=$(newest)
for k in usb nor; do cp "$T/fs/sda1/settings/$c" "$T/fs/sda1/settings/kept-00000000-$k-aa-$(sum "$T/fs/sda1/settings/$c").tar"; done
again third; cu copy-alone > "$T/out" 2>&1 || fail "copy-alone: $(cat "$T/out")"
[ "$(intar "$(newest)" console/users.json)" = '{"users":["third"]}' ] && [ "$(ncps)" = 2 ] && cps | grep -q '^kept-.*-usb-' || fail "copy-alone: left are $(cps)"
cu copy-alone && [ "$(ncps)" = 2 ] || fail "copy-alone, nothing changed: left are $(cps)"

# ---- con-reset ----
# The master key: renewed once the settings are gone, and nothing of it holds the reset up.
for k in 0 1 hang; do
    fresh; echo x > "$T/settings/console/systems-sealed.json"
    printf '#!/bin/sh\necho "con-key $* $(ls -A "%s")" >> "%s"\n[ %s != hang ] || exec sleep 6\necho "said by con-key"; exit %s\n' "$T/settings/console" "$T/calls" $k $k > "$T/bin/con-key"; chmod +x "$T/bin/con-key"
    CON_NG_DRIVE_LIMIT=2 envs env CON_NG_KEYCMD="$T/bin/con-key" $SH "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1
    grep -qx "con-key reset " "$T/calls" && grep -q "^reboot" "$T/calls" || fail "con-reset, con-key's answer $k: $(calls)"
    if grep -q "MASTER KEY WAS NOT RENEWED" "$T/out"; then [ $k != 0 ]; else [ $k = 0 ]; fi || fail "con-reset, con-key's answer $k: $(cat "$T/out")"
done
# ... only with the settings that it encrypts: a system from the network, and one told to leave the flash's
# settings alone, leave them, and so the key.
for c in "flash=con-ng.boot=flash=yes" "copy 3=con-ng.boot=flash=yes" "ram=con-ng.boot=net=no" "escape=con-ng.boot=flash con-ng.settings#ram=no"; do
    fresh; want=${c##*=} src=${c%%=*} line=${c#*=}; line=$(echo "${line%=*}" | tr '#' =)
    echo "$src" > "$T/run/settings-source"; echo "$line" > "$T/cmdline"
    printf '#!/bin/sh\necho "con-key $*; $(ls -A "%s" | grep key-reset)" >> "%s"\n' "$T/settings" "$T/calls" > "$T/bin/con-key"
    envs env CON_NG_KEYCMD="$T/bin/con-key" $SH "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1
    if grep -q "^con-key reset" "$T/calls"; then [ $want = yes ]; else [ $want = no ] && grep -q "master key stays" "$T/out"; fi || fail "con-reset, settings from $src ($line): the key: $(calls) $(cat "$T/out")"
    [ $want = no ] || grep -q "^con-key reset; .key-reset" "$T/calls" || fail "con-reset: no mark while the key is not renewed"
    [ ! -e "$T/settings/.key-reset" ] || fail "con-reset: the mark stays"
done
# (cut between the settings and the key: the next start renews it, once)
fresh; : > "$T/settings/.key-reset"; : > "$T/calls"
for i in 1 2; do envs env CON_NG_KEYCMD="$T/bin/con-key" CON_NG_KEYFORM=true sh "$O/etc/init.d/S12key" start; done
[ "$(grep '^con-key' "$T/calls" | cut -d' ' -f2 | tr '\n' ' ')" = "reset; load; load; " ] || fail "a reset cut short, the next starts: $(calls)"
rst() { envs $SH "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1; }
fresh
u "$UP"
c=$(newest); cp "$T/fs/sda1/settings/$c" "$T/fs/sda1/settings/kept-00000000-usb-aa-$(sum "$T/fs/sda1/settings/$c").tar"
mkdir -p "$T/fs/sda2/port-logs/port-01"; echo secret > "$T/fs/sda2/port-logs/port-01/2026-12-01.log"
boot_nor; : > "$T/console"
cu start
i=0; while ! grep -q "is in use" "$T/console" && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
rst || fail "con-reset: $(cat "$T/out")"
[ -z "$(ls -A "$T/fs/sda1/settings")" ] || fail "con-reset left copies: $(ls -A "$T/fs/sda1/settings")"
[ -z "$(ls -A "$T/fs/sda2/port-logs")" ] || fail "con-reset left port logs on the drive: $(ls -R "$T/fs/sda2/port-logs")"
cu start; sleep 4; cu stop # nothing is copied until the restart
[ "$(ncps)" = 0 ] || fail "con-reset: copied again before the restart"
boot_copy && fail "con-reset: old settings came back: $(cat "$T/settings/console/users.json")"
# a drive away during the reset: its copies are erased when it is seen again
fresh
u "$UP"; [ "$(ncps)" = 1 ] || fail "no copy before the reset"
boot_nor
mv "$T/sysblock/sda" "$T/away"
rst
[ -s "$T/settings/.reset-ids" ] || fail "con-reset without the drive: $(cat "$T/out")"
mv "$T/away" "$T/sysblock/sda"
boot_nor; mkdir -p "$T/settings/console"; echo '{"users":["factory"]}' > "$T/settings/console/users.json"
u "$UP"
for c in $(cps); do intar "$c" console/users.json | grep -q first && fail "a copy from before the reset is still there: $c"; done
[ "$(ncps)" = 1 ] || fail "after the reset: $(cps)"
# a copy in use because the flash's settings did not mount: their partition is made new
fresh
u "$UP"; boot_copy
rst
grep -q "^conflash format-settings -y" "$T/calls" || fail "con-reset on a copy: the flash's settings partition stays: $(calls)"
[ "$(ncps)" = 0 ] || fail "con-reset on a copy: copies left"
# ... with the drive away: known on the flash, so that they are erased when it is back
two_users; users_are "$ROOT"; u "$UP; round"
mv "$T/sysblock/sda" "$T/away"; rst; mv "$T/away" "$T/sysblock/sda"
grep -qx all "$T/fs/con-ng-settings/recovery-erase" || fail "con-reset on a copy: the recovery stores in use before are not known on the flash"
grep -qx all "$T/fs/con-ng-settings/.reset-ids" && grep -Eqx '[0-9a-f]{32}' "$T/fs/con-ng-settings/.reset-ids" || fail "con-reset on a copy, the drive away: nothing of it on the flash: $(ls -A "$T/fs/con-ng-settings")"
[ "$(rec show | grep changed)" = changed=no ] || fail "con-reset: changed settings still wait"
boot_nor; mkdir -p "$T/settings/console"; echo '{"users":["factory"]}' > "$T/settings/console/users.json"; u "$UP"
for c in $(cps); do intar "$c" console/users.json | grep -q factory || fail "con-reset on a copy, the drive back: an old copy is there: $c"; done
# ... and said loudly if the partition cannot be made new
two_users; mv "$T/bin/conflash" "$T/conflash"; printf '#!/bin/sh\nexit 1\n' > "$T/bin/conflash"; chmod +x "$T/bin/conflash"
rst; mv "$T/conflash" "$T/bin/conflash"
grep -q "COULD NOT BE MADE NEW" "$T/out" && grep -q "COULD NOT BE MADE NEW" "$T/console" || fail "con-reset, the partition not made new: $(cat "$T/out")"
# ... and a drive that hangs does not keep it from restarting
fresh; USB_CMD="$T/bin/hangusb"; printf '#!/bin/sh\nexec sleep 6\n' > "$T/bin/hangusb"; chmod +x "$T/bin/hangusb"; : > "$T/calls"
CON_NG_DRIVE_LIMIT=1 rst; USB_CMD=""
grep -q "^reboot" "$T/calls" && grep -q "NOT ERASED" "$T/out" || fail "con-reset, a drive that hangs: $(cat "$T/out")"
# ... nor one that hangs while the recovery files are erased; one with a store that is away is said
fresh; printf '#!/bin/sh\n[ "$1" != wipe ] || exec sleep 6\n' > "$T/bin/hangstore"; chmod +x "$T/bin/hangstore"
CON_NG_DRIVE_LIMIT=1 envs env CON_NG_RECOVERY_STORE="$T/bin/hangstore" $SH "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1
grep -q "^reboot" "$T/calls" && grep -q "RECOVERY FILE SERVER'S FILES WERE NOT ERASED: the drive does not answer" "$T/out" || fail "con-reset, the store's drive hangs: $(cat "$T/out")"
# ... and its late end is not taken for the next step's: the copies were not erased either
fresh; printf '#!/bin/sh\n[ "$1" != wipe ] || exec sleep 1.5\n' > "$T/bin/latestore"; chmod +x "$T/bin/latestore"
USB_CMD="$T/bin/hangusb"; CON_NG_DRIVE_LIMIT=1 envs env CON_NG_RECOVERY_STORE="$T/bin/latestore" $SH "$O/usr/sbin/con-reset" -y > "$T/out" 2>&1; USB_CMD=""
grep -q "COPIES OF THE SETTINGS ON THE INTERNAL DRIVE WERE NOT ERASED" "$T/out" || fail "con-reset: a late answer is taken for another's: $(cat "$T/out")"
fresh; echo 11111111-2222-3333-4444-555555555555 > "$T/settings/recovery-stores"; rst
grep -q "^reboot" "$T/calls" && grep -q "RECOVERY FILE SERVER'S FILES WERE NOT ERASED" "$T/console" && grep -q 5555 "$T/settings/recovery-erase" || fail "con-reset, the store away: $(cat "$T/out")"
# the copies cannot be erased: said loudly
fresh
u "$UP"; boot_nor; : > "$T/bad-sda1"; echo 4 > "$T/fsck-rc"
rst
grep -q "WERE NOT ERASED" "$T/out" || fail "con-reset, the drive failing: $(cat "$T/out")"

# a list of refused logins that cannot be written, twice in a row: everyone but root, without a word of rm's
fresh; mkdir "$T/run/logins-refused"
[ -z "$(u refuse 2>&1)" ] && [ -d "$T/run/logins-refused" ] || fail "no list of refused logins, twice: $(u refuse 2>&1)"

# ---- S00second ----
S=$O/etc/init.d/S00second
started() { [ "$(cat "$T/started" 2> /dev/null)" = yes ]; }
# no_leftovers: the last start's limits, still waiting in the background, end with it, as at every
# restart. (Else they "restart" a later case's start; when, depends on how fast the machine is.)
no_leftovers() { "$T/bin/end-group"; rm -f "$T/s00.pid"; }
restarted() { grep -q "^reboot -n -f" "$T/calls"; }
# until_true SECONDS COMMAND...: waits for it, so long at most.
until_true() { left=$(($1 * 10)); shift; until "$@"; do [ $left -gt 0 ] || return 1; left=$((left - 1)); sleep 0.1; done; }
s00() {
    no_leftovers
    echo no > "$T/started"
    clear_mounts
    aside run dump was-cut
    mkdir -p "$T/dump" "$T/run"
    cp "$T/cmdline" "$T/proc/cmdline"
    "$T/bin/remounts"
    echo c0mm17 > "$T/root-mark"
    printf '#!/bin/sh\n%s\n' "${DMESG_SAYS:-echo '[ 0.92] Unpacking initramfs...'}" > "$T/bin/dmesg-fake"; chmod +x "$T/bin/dmesg-fake"
    if [ "${CUT_OFF:-}" = yes ]; then rm -f "$T/end-mark"; else echo c0mm17 > "$T/end-mark"; fi
    envs env CON_NG_END_MARK="$T/end-mark" CON_NG_ROOT_MARK="$T/root-mark" CON_NG_DMESG="$T/bin/dmesg-fake" \
        CON_NG_SECOND="${SECOND_CMD:-$T/bin/con-second}" CON_NG_S99="$T/bin/s99" CON_NG_IMAGE_SYSFS="$T/held" CON_NG_BOOT_DEADLINE="${DL:-20}" CON_NG_SECOND_LIMIT="${SL:-20}" CON_NG_DRIVE_WAIT=0 CON_NG_RESTART_WAIT="${RW:-600}" \
        setsid sh -c 'echo $$ > "$0"; exec "$@"' "$T/s00.pid" $SH "$S" start 2> /dev/null
}
flash_unit() {
    fresh
    mkdir -p "$T/fs/sda1/images"; cp "$T/two.bin" "$T/fs/sda1/images/second.bin"; sum "$T/two.bin" > "$T/fs/sda1/images/second.sha256"
}
image_part() { sha256sum < "$T/mtd/mtd3"; }
flash_unit
before=$(image_part)
for i in 1 2 3; do
    s00
    ! started && [ "$(cat "$T/run/image-running")" = flash ] || fail "start $i: not the flash's system"
done
grep -q "^s99 start" "$T/calls" || fail "the watchdog was not armed"
s00
started || fail "the fourth unconfirmed start: the second image was not started: $(cat "$T/console")"
[ "$(sum "$T/dump/00400000")" = "$(sum "$T/two.bin")" ] || fail "the second image as loaded is not the drive's"
tail -c $((0x800 + 4096)) "$T/two.bin" | cmp -s - "$T/dump/00008000" || fail "the stub and kernel as loaded"
tr '\000' '\n' < "$T/dump/00001000" | grep -aq "con-ng.second=failover" || fail "the second image's command line"
[ "$(image_part)" = "$before" ] || fail "the boot record reached the image"
s00; started || fail "the second image's second try"
for i in 1 2 3; do
    s00; started && fail "start $i after an unhealthy second image: the two take turns"
    [ "$(cat "$T/run/image-running")" = flash ] && [ ! -e "$T/run/boot-guard" ] || fail "after both failed: not left alone on the flash's system"
done
cp "$T/one.bin" "$T/fs/sda1/images/previous.bin"; sum "$T/one.bin" > "$T/fs/sda1/images/previous.sha256"
s00; started && [ "$(sum "$T/dump/00400000")" = "$(sum "$T/one.bin")" ] || fail "three further starts: the image before the second was not tried"
# healthy, the second image goes on; "use-flash"'s entry ends that
rec add H 0; s00; started || fail "a healthy second image does not go on"
rec add N; s00; started && fail "use-flash: the second image again"
# a trial: once; damaged: not at all, and not tried again
flash_unit
cp "$T/one.bin" "$T/fs/sda1/images/next.bin"; sum "$T/one.bin" > "$T/fs/sda1/images/next.sha256"
rec add T 0; s00
started && [ "$(sum "$T/dump/00400000")" = "$(sum "$T/one.bin")" ] || fail "a trial was not started"
tr '\000' '\n' < "$T/dump/00001000" | grep -aq "con-ng.second=trial" || fail "a trial's command line"
s00; started && fail "a trial twice"
printf X | dd of="$T/fs/sda1/images/next.bin" bs=1 seek=99 conv=notrunc 2> /dev/null
rec add C; rec add T 0; s00; started && fail "a damaged image was started"
[ "$(rec decide)" = flash ] || fail "a damaged trial stays asked for: $(rec decide)"
# the second image damaged: the previous one; the drive gone: the flash's system goes on
flash_unit
for i in 1 2 3; do rec add S; done
cp "$T/fs/sda1/images/second.bin" "$T/fs/sda1/images/previous.bin"; cp "$T/fs/sda1/images/second.sha256" "$T/fs/sda1/images/previous.sha256"
printf X | dd of="$T/fs/sda1/images/second.bin" bs=1 seek=99 conv=notrunc 2> /dev/null
s00; started || fail "the second image damaged: the previous one was not started"
unplug; s00
! started && [ "$(cat "$T/run/image-running")" = flash ] || fail "no drive: the flash's system did not go on"
# as the second image: the held copy freed, nothing decided or counted
flash_unit
: > "$T/held/release"; echo "console=x con-ng.second=failover con-ng.boot=net" > "$T/cmdline"
: > "$T/calls"; s00
[ "$(cat "$T/held/release")" = 1 ] && [ "$(cat "$T/run/image-running")" = failover ] || fail "the second image's own start"
grep -q "con-second add\|con-second decide" "$T/calls" && fail "the second image counted itself as the flash's: $(calls)"
# a recovery system: nothing of all this
echo "console=x con-ng.boot=net" > "$T/cmdline"; : > "$T/calls"; s00
grep -q "^con-second" "$T/calls" && fail "a recovery system used the boot record"
# ---- a system that was not unpacked whole ----
SAYS="echo '[   16.13] Initramfs unpacking failed: write error'"
# the second image: back to the flash's at once, by force; the held copy freed first
for m in trial failover; do
    flash_unit; : > "$T/held/release"; echo "console=x con-ng.second=$m con-ng.boot=net" > "$T/cmdline"
    CUT_OFF=yes DMESG_SAYS=$SAYS s00
    grep -qx "reboot -n -f" "$T/calls" || fail "a second image cut off ($m): not restarted at once: $(calls)"
    grep -q "ALERT this system was not unpacked whole (the kernel says: write error)" "$T/console" || fail "a second image cut off: not said: $(cat "$T/console")"
    "$T/bin/end-group"
done
# (cut off with the kernel saying nothing; the kernel's word with every file there)
CUT_OFF=yes s00; grep -q "whole (its last file is not there)" "$T/console" || fail "no last file: not noticed: $(cat "$T/console")"
"$T/bin/end-group"
flash_unit; DMESG_SAYS=$SAYS s00; started || fail "the kernel says it failed, all files there: not noticed"
# the flash's system: the second image at once, at the first start
flash_unit; CUT_OFF=yes s00
started && tr '\000' '\n' < "$T/dump/00001000" | grep -aq "con-ng.second=failover" || fail "the flash's system cut off: the second image was not started: $(cat "$T/console")"
# both cut off: two tries, then the flash's system for good, said, not to be confirmed
CUT_OFF=yes s00; started || fail "both cut off: no second try"
for i in 1 2; do
    : > "$T/console"; : > "$T/calls"; CUT_OFF=yes s00; started && fail "both cut off: the two take turns without an end (start $i)"
    [ "$(cat "$T/run/image-running")" = flash ] && [ ! -e "$T/run/boot-guard" ] && [ -s "$T/run/not-whole" ] || fail "both cut off: not left alone on the flash's system"
    grep -q "ALERT it goes on with the files that are there" "$T/console" || fail "both cut off: not said: $(cat "$T/console")"
    grep -q "^reboot" "$T/calls" && fail "both cut off: still restarting"
done
envs env CON_NG_START_WATCH="$HERE/br-external/package/con-ng-pam/src/power/start-watch" $SH "$O/usr/lib/con-ng/boot-confirm"
[ ! -e "$T/run/boot-confirmed" ] && ! grep -q "^conflash" "$T/calls" || fail "a system cut off was confirmed, or kept as the second image"
grep -q "consoled .*ALERT boot: this system (flash) was not unpacked whole" "$T/calls" || fail "a system cut off: not in the activity log: $(calls)"
# without the drive: it goes on, said, counted; no word of it on a whole system
flash_unit; unplug; CUT_OFF=yes s00
! started && rec show | grep -qx starts=1 && rec show | grep -qx second_fails=0 || fail "cut off, no drive: $(rec show)"
flash_unit; s00; [ ! -e "$T/run/not-whole" ] && ! grep -q ALERT "$T/console" || fail "a whole system: $(cat "$T/console")"
# a recovery system: only said
flash_unit; echo "console=x con-ng.boot=net" > "$T/cmdline"; CUT_OFF=yes s00
grep -q "ALERT it goes on" "$T/console" && ! grep -q "^con-second\|^reboot" "$T/calls" || fail "a recovery system cut off: $(calls)"
# S98bootconfirm: the notes to the log, and not a word when there are none
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"; chmod +x "$T/bin/logger"
aside run; mkdir -p "$T/run"; : > "$T/calls"
[ -z "$(envs env CON_NG_BOOT_CONFIRM=true $SH "$O/etc/init.d/S98bootconfirm" start 2>&1)" ] || fail "S98bootconfirm without notes complains"
printf 'one\ntwo\n' > "$T/run/boot-notes"; envs env CON_NG_BOOT_CONFIRM=true $SH "$O/etc/init.d/S98bootconfirm" start
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q "two" "$T/calls" && break; sleep 0.2; done # (beside the rest)
[ "$(grep -c "^logger -t boot" "$T/calls")" = 2 ] || fail "S98bootconfirm: the notes are not logged: $(calls)"
sleep 1
# what happens before the second image runs costs one try, whatever it is: the try is recorded and
# the watchdog armed before the drive is touched
order() { grep -E "^(s99 start|con-second (add F|load|exec|add X)|modprobe|mount -t ext4)" "$T/calls" | sed 's/^\(con-second [a-z]*\) *\([FX]*\).*/\1 \2/; s/^\(s99\|modprobe\|mount\) .*/\1/' | tr '\n' ','; }
flash_unit; for i in 1 2 3; do rec add S; done; : > "$T/calls"; s00
[ "$(order)" = "s99,con-second add F,modprobe,mount,con-second load ,con-second exec ," ] || fail "the order of a failover: $(order)"
# the kernel does not take it: no try
flash_unit; for i in 1 2 3; do rec add S; done; : > "$T/exec-fails"; s00; rm -f "$T/exec-fails"
[ "$(cat "$T/run/image-running")" = flash ] && rec show | grep -qx second_fails=0 || fail "a kexec that is refused: $(rec show)"
# a hang while mounting (or in the USB controller): ended by the limit; then the flash's system.
# "late": the drive answers after all, once the limit has fired and before the restart: the try
# counts all the same, else a drive that is always so slow restarts the unit without an end; "late
# again": a second image that was healthy before (it is tried again after ONE start that counts).
limit_fired() { grep -q "drive's image was not started in 1 s: restarting" "$T/console"; }
printf '#!/bin/sh\necho "hang $*" >> "%s/calls"\nexec sleep 600\n' "$T" > "$T/bin/hangusb"
printf '#!/bin/sh\necho "hang $*" >> "%s/calls"\nuntil grep -q "not started in 1 s: restarting" "%s/console"; do sleep 0.1; done\necho "no drive (fake)"\nexit 1\n' "$T" "$T" > "$T/bin/lateusb"
chmod +x "$T/bin/hangusb" "$T/bin/lateusb"
ended() { restarted || [ -e "$T/s00-ended" ]; }
for what in failover trial "failover, late" "failover, late again" "trial, late"; do
    flash_unit
    case "$what" in
    trial*) rec add T 1; tries=1 ;;
    *again) for i in 1 2 3; do rec add S; done; rec add F 0; rec add H 0; tries=2 ;;
    *) for i in 1 2 3; do rec add S; done; tries=2 ;;
    esac
    case "$what" in *late*) usb=$T/bin/lateusb FW=2 ;; *) usb=$T/bin/hangusb FW=0 ;; esac
    n=0
    while [ $n -lt 5 ]; do
        : > "$T/calls"; : > "$T/console"; rm -f "$T/s00-ended"
        { USB_CMD=$usb SL=1 s00 > /dev/null 2>&1; : > "$T/s00-ended"; } &
        p=$!
        until_true 120 ended || fail "$what, a drive that hangs: neither restarted nor went on: $(calls)"
        restarted || break
        limit_fired || fail "$what, a drive that hangs: restarted, but not by the limit: $(cat "$T/console")"
        no_leftovers; wait $p 2> /dev/null
        n=$((n + 1))
    done
    no_leftovers; wait $p 2> /dev/null
    [ $n = $tries ] || fail "$what, a drive that hangs: $n starts ended by the limit, not $tries: $(calls; rec show)"
    [ "$(cat "$T/run/image-running" 2> /dev/null)" = flash ] || fail "$what, a drive that hangs: the flash's system did not go on"
done
FW=0
# (the restart does not come about at all: the flash's system goes on, the try counted)
flash_unit; for i in 1 2 3; do rec add S; done; : > "$T/calls"
USB_CMD="$T/bin/lateusb" SL=1 RW=1 s00
[ "$(cat "$T/run/image-running")" = flash ] && rec show | grep -qx second_fails=1 || fail "the limit's restart does not come: $(rec show)"
# a crash in kexec_load, and power cuts at each step: the flash's system goes on by itself
for cut in "cut decide" "cut-after add F" "cut load" "cut-after load $T/run/usb/system/images/second.bin" "cut exec" "cut-after add S"; do
    flash_unit; for i in 1 2 3; do rec add S; done
    f=${cut%% *}; echo "${cut#* }" > "$T/$f"
    cuts=0 flash=0
    for i in 1 2 3 4 5 6; do
        s00 > /dev/null 2>&1
        if [ -e "$T/was-cut" ]; then cuts=$((cuts + 1)); elif ! started; then flash=1; break; fi
    done
    aside cut cut-after
    case "$cut" in
    "cut decide" | "cut-after add S") s00; s00; s00 ;; # (no loop of the script's own: the power is back)
    *) [ $cuts = 2 ] && [ $flash = 1 ] || fail "$cut: $cuts starts cut, then the flash's system: $flash" ;;
    esac
    [ "$(image_part)" = "$before" ] || fail "$cut: the image in the flash changed"
done
# a flash that takes no more entries: no failover without an end
flash_unit; for i in 1 2 3; do rec add S; done
printf '#!/bin/sh\n[ "$1" = add ] && exit 1\nexec "%s" "$@"\n' "$T/bin/con-second" > "$T/bin/noadd"; chmod +x "$T/bin/noadd"
SECOND_CMD="$T/bin/noadd" s00
! started && [ "$(cat "$T/run/image-running")" = flash ] || fail "a try that cannot be recorded was made"
# a start that hangs is ended; one that got through is not; nor one in which con-flash writes
flash_unit
DL=1 s00
until_true 60 restarted || fail "a start that hangs was not ended: $(calls)"
: > "$T/calls"; DL=2 s00; : > "$T/run/boot-done"; sleep 4
grep -q "^reboot" "$T/calls" && fail "a finished start was ended"
: > "$T/calls"; DL=1 s00; rm -f "$T/run/boot-guard"; sleep 3
grep -q "^reboot" "$T/calls" && fail "ended while con-flash was at work (its guard taken away)"
# con-flash writing at that very moment (it has the lock, and takes the guard away under it)
: > "$T/calls"; DL=2 s00
( exec 8>> "$T/run/restart.lock"; flock 8; sleep 3; rm -f "$T/run/boot-guard"; sleep 1 )
sleep 2
grep -q "^reboot" "$T/calls" && fail "ended in the middle of a flash write"
# force-restart: the watchdog's feeder ends first, so the hardware ends what the kernel cannot
sleep 60 & p=$!; mkdir -p "$T/proc/$p"; echo watchdog > "$T/proc/$p/comm"; echo $p > "$T/run/watchdog.pid"
: > "$T/calls"; envs env CON_NG_PROC="$T/proc" $SH "$O/usr/lib/con-ng/force-restart"
kill -0 $p 2> /dev/null && [ "$(cut -d' ' -f3 "/proc/$p/stat")" != Z ] && fail "force-restart: the watchdog is still fed"
grep -q "^reboot -n -f" "$T/calls" || fail "force-restart: $(calls)"

no_leftovers
# (boot-confirm itself, over whole sequences of starts: test_good_start.sh)
}

run_suite sh
if [ -z "${ONLY_SH:-}" ] && command -v busybox > /dev/null 2>&1; then
    mkdir -p "$T/bb"
    for a in od dd tr head tail wc sha256sum cut awk sed grep cat cp mkdir rm printf date find sort ls mv touch sleep id tar stat df readlink nice setsid; do
        busybox --list | grep -qx "$a" && ln -sf "$(command -v busybox)" "$T/bb/$a"
    done
    save=$PATH
    PATH="$T/bb:$PATH"
    export PATH
    run_suite "busybox sh"
    PATH=$save
fi
if [ "$failures" = 0 ]; then echo "PASS: the internal drive and the second image"; else echo "FAIL ($failures)"; exit 1; fi
