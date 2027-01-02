#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the factory reset (br-external/board/con-ng/rootfs-overlay/usr/sbin/con-reset).
# Run from the repository root.
set -u
tool=$PWD/br-external/board/con-ng/rootfs-overlay/usr/sbin/con-reset
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$tool" || fail "the tool does not parse"
mkdir -p "$T/bin" "$T/state" "$T/root"
printf '#!/bin/sh\necho "S70console $*" >> "%s/calls"\n' "$T" > "$T/bin/S70console"
printf '#!/bin/sh\necho "reboot $*" >> "%s/calls"\n' "$T" > "$T/bin/reboot"
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"
for c in mke2fs umount blockdev; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
# mount: only a directory is made; but a bank ($T/sda1, $T/sda5) shows what $T/bank1 or bank5
# holds, if it is there (no such directory: not an ext2 image), and umount takes it away.
cat > "$T/bin/mount" <<EOS
#!/bin/sh
echo "mount \$*" >> "$T/calls"
for a in "\$@"; do prev=\${last:-}; last=\$a; done
case "\$prev" in
"$T"/sda*) [ -d "$T/bank\${prev#"$T"/sda}" ] || exit 1; rmdir "\$last" && ln -s "$T/bank\${prev#"$T"/sda}" "\$last" ;;
*) mkdir -p "\$last" ;;
esac
EOS
cat > "$T/bin/umount" <<EOS
#!/bin/sh
echo "umount \$*" >> "$T/calls"
[ ! -L "\$1" ] || { rm "\$1"; mkdir "\$1"; }
[ -e "$T/umount-fails" ] && exit 1
grep -v " \$1 " "$T/mounts" > "$T/mounts.new"; mv "$T/mounts.new" "$T/mounts"
EOS
cp "$T/bin/mount" "$T/mount.real"
# ssh-keygen -q -t ed25519 -N "" -f FILE: a new key, NEWKEY.
printf '#!/bin/sh\necho "ssh-keygen $*" >> "%s/calls"\nfor a in "$@"; do f=$a; done\necho NEWKEY > "$f"; echo NEWPUB > "$f.pub"\n' "$T" > "$T/bin/ssh-keygen"
# debugfs -c -R "dump PATH DEST" DEVICE: the salvage from settings that no longer mount. The
# stand-in gives what $T/damaged holds (nothing, unless a case puts a file there), and
# refuses anything but a catastrophic read-only dump.
cat > "$T/bin/debugfs" <<EOS
#!/bin/sh
echo "debugfs \$*" >> "$T/calls"
[ \$# -eq 4 ] && [ "\$1" = -c ] && [ "\$2" = -R ] || exit 1
set -- \$3
[ "\$1" = dump ] && [ -f "$T/damaged/\$2" ] && cat "$T/damaged/\$2" > "\$3"
exit 0
EOS
# con-key reset: a new master key, once nothing encrypted with the old one is stored.
cat > "$T/bin/con-key" <<EOS
#!/bin/sh
echo "con-key \$*" >> "$T/calls"
[ "\$(ls -A "$T/state" "$T/card/console" 2> /dev/null | grep -c sealed)" = 0 ] || { echo "con-key: encrypted values are still stored" >&2; exit 1; }
: > "$T/newkey"
[ ! -e "$T/key-fails" ] || { echo "ALERT: the master key could not be renewed"; exit 1; }
EOS
export CON_NG_KEYCMD="$T/bin/con-key"
chmod +x "$T/bin/"*
# The known design files' hashes are the test's own here (the real ones are checked below).
SHA1=$(echo salvaged | sha256sum | cut -d' ' -f1); SHA0=$(echo salvaged0 | sha256sum | cut -d' ' -f1)
DEBUGFS=$T/bin/debugfs
# The card's partition table (sysfs) and whether the state is mounted.
layout() { rm -rf "$T/sys"; echo "$1" | while read -r n s z; do mkdir -p "$T/sys/class/block/sda$n"; echo "$s" > "$T/sys/class/block/sda$n/start"; echo "$z" > "$T/sys/class/block/sda$n/size"; done; }
NEW="1 32 131040
2 131072 163840
3 294912 32768
5 327712 131040
6 458784 32768"
OLD="1 32 143328
2 143360 184320
3 327680 14336
5 342048 143328
6 485408 16352"
layout "$NEW"; mkdir -p "$T/fs"; echo "/dev/sda2 $T/fs ext4 rw 0 0" > "$T/mounts"
mkdir -p "$T/fpga"; echo jam > "$T/fpga/multi1_rev1.jam"; echo jam0 > "$T/fpga/multi1_rev0.jam"
oldkey() { mkdir -p "$T/fs/ssh"; echo OLDKEY > "$T/fs/ssh/ssh_host_ed25519_key"; echo OLDPUB > "$T/fs/ssh/ssh_host_ed25519_key.pub"; }
# Mothership's files: the enrolment (con-uplink's) and the unit's policy for it (design 4.3:
# a full factory reset removes them; a unit handed on must not carry another site's link),
# with the defined systems' setting for it (mothership-systems.json).
MSHIP="mothership.json mothership-ca.pem mothership-key.pem mothership-cert.pem mothership-db.json mothership-tags.json mothership-policy.json mothership-systems.json mothership-restart.json mothership-usb.json mothership-users.json pushed-users.box"
# front-panel.json: what the front panel is allowed (owner, 2026-12-22), one of the settings: a
# full reset removes it (both resets allowed again), a users reset keeps it.
# port1.json: port 1 as an ACM7000's own console, the same: a device port again after a full reset.
# offbox-backup*.json: where copies of the settings go, and the password and key for it.
fill() { oldkey; for f in users.json ports.json network.json network.good.json network.confirm audit.log audit.log.1 audit.log.keep audit.log.keep.1 tls-key.pem tls-cert.pem notice.txt tls-key.pem.prev tls-cert.pem.prev \
        recovery.json front-panel.json port1.json offbox-backup.json offbox-backup-secret.json offbox-backup-status.json snmp.json snmp-keys.json snapshots.json ups.json ups-sealed.json ups-again user-rights.json usb-consoles.json usb-consoles-ids.json systems-ids.json usb-logs-held.json aaa.json aaa-ca.pem aaa-client.pem aaa-key.new.pem ldap-kept.json $MSHIP; do echo x > "$T/state/$f"; done
    echo x > "$T/root/network.good.json"; echo x > "$T/root/root.hash"; : > "$T/calls"
    mkdir -p "$T/run/console"; echo x > "$T/run/console/ldap-keys.json"; echo x > "$T/run/console/other"; }
# No real sync: it saves the whole machine's files, and took 12 s and more on a build machine at
# work (2026-12-25), more than the waits that are timed here.
printf '#!/bin/sh\nexit 0\n' > "$T/bin/sync"; chmod +x "$T/bin/sync"
run() { printf '%s\n' "$1" | PATH="$T/bin:$PATH" CON_NG_STATE_DIR="$T/state" CON_NG_S70="$T/bin/S70console" \
    CON_NG_SYSFS="$T/sys" CON_NG_MOUNTS="$T/mounts" CON_NG_STATE_MNT="$T/fs" CON_NG_STATE_P2="$T/p2" \
    CON_NG_FPGA_LOCAL="$T/fpga/multi1_rev1.jam" CON_NG_FPGA_KEEP="$T/keep" CON_NG_TMPMNT="$T/tmpmnt" \
    CON_NG_FPGA_SALVAGE="$T/salvage" CON_NG_FPGA_SHA="$SHA1" CON_NG_FPGA_SHA0="$SHA0" CON_NG_DEBUGFS="$DEBUGFS" \
    CON_NG_NET_GOOD="$T/root/network.good.json" CON_NG_ROOT_HASH="$T/root/root.hash" CON_NG_RUN="$T/run" sh "$tool" $2 > "$T/out" 2>&1; rc=$?; }
# The defined systems (ruling E-10): their definitions, the keys' names and public halves
# (system-keys.json), their saved passwords and the keys' private halves (systems-secrets.json),
# and what the service keeps of them while it runs (RUN/systems, or the service's own
# RUN/console/systems: a key file, known hosts, an askpass socket). A full reset removes
# them all: a unit handed on must not carry another site's device passwords. The numbers whose
# former system's log could not be set aside (system-logs-held.json) go with them.
SYSFILES="systems.json system-keys.json systems-secrets.json system-logs-held.json usb-consoles.json usb-logs-held.json"
systems() { for f in $SYSFILES; do echo x > "$T/state/$f"; done
    for d in "$T/run/systems" "$T/run/console/systems"; do mkdir -p "$d/sub"; echo KEY > "$d/101.key"; echo x > "$d/101.known"; echo x > "$d/sub/askpass-1"; done; }
systems_gone() { # WHAT: fails unless neither file nor anything under the run-time directories is left
    for f in $SYSFILES; do [ -e "$T/state/$f" ] && fail "$1 kept $f"; done
    for d in "$T/run/systems" "$T/run/console/systems"; do [ -e "$d" ] && fail "$1 kept ${d#$T/}: $(find "$d" | tr '\n' ' ')"; done
    [ -d "$T/run/console" ] || fail "$1 removed the service's run-time directory itself"; }

# The master key is renewed once the settings are gone, before the restart; a flash that cannot be
# written holds nothing up, and is said; a reset of the users leaves the key alone.
fill; echo x > "$T/state/systems-sealed.json"; run reset ""
[ "$rc" = 0 ] && [ "$(grep -n '^con-key reset$\|^reboot' "$T/calls" | sed 's/^[0-9]*://' | tr '\n' ' ')" = "con-key reset reboot  " ] || fail "the master key: exit $rc, $(cat "$T/calls")"
grep -q 'still stored' "$T/calls" "$T/out" && fail "the master key was to be renewed with the old settings still there"
fill; : > "$T/key-fails"; run reset ""; rm -f "$T/key-fails"
[ "$rc" = 0 ] && grep -q '^reboot' "$T/calls" && grep -q 'Note: .*ALERT: the master key could not' "$T/out" && grep -q '^logger .*ALERT: the master key' "$T/calls" || fail "a master key that cannot be renewed: exit $rc: $(cat "$T/out")"
# hold LOCK: that lock taken, really, by another process until release.
hold() { : > "$1"; rm -f "$T/held"; flock "$1" sh -c 'echo > "$0"; exec sleep 60' "$T/held" & holder=$!; while [ ! -e "$T/held" ]; do sleep 0.05; done; }
release() { pkill -P $holder 2> /dev/null; kill $holder 2> /dev/null; wait $holder 2> /dev/null; }
# real_con_key DEVICE STATE RUN: the real con-key (the service's program), if it can be built here; else a
# stand-in that takes the same lock as it does.
real_con_key() {
    if command -v go > /dev/null 2>&1 && ( cd console && CGO_ENABLED=0 go build -o "$T/real-consoled" ./cmd/con-consoled ) > /dev/null 2>&1; then
        printf '#!/bin/sh\nexec "%s" -state "%s" -key-dev "%s" -key-run "%s" master-key "$@"\n' "$T/real-consoled" "$2" "$1" "$3"
    else
        echo "(no go here: con-key is a stand-in that takes the real lock)" >&2
        printf '#!/bin/sh\nexec 8>> "%s/con-key.lock"\nflock -w "${CON_NG_KEY_WAIT:-60}" 8 || { echo "con-key: at work" >&2; exit 1; }\nmkdir -p "%s/key"; echo none > "%s/key/state"\n' "$3" "$3" "$3"
    fi > "$T/bin/con-key-real"
    chmod +x "$T/bin/con-key-real"
    head -c 131072 /dev/zero | tr '\000' '\377' > "$1"
}
# ... a con-key that never ends, and the lock held by an update (really, with the real con-key), too.
mkdir -p "$T/run"; real_con_key "$T/flash" "$T/state" "$T/run"
printf '#!/bin/sh\nexec sleep 30\n' > "$T/bin/con-key-hangs"; chmod +x "$T/bin/con-key-hangs"
for how in held hangs; do
    fill; t0=$(date +%s)
    [ $how = hangs ] || hold "$T/run/con-key.lock"
    case $how in held) CON_NG_KEYCMD=$T/bin/con-key-real ;; hangs) CON_NG_KEYCMD=$T/bin/con-key-hangs ;; esac
    export CON_NG_KEY_WAIT=1 CON_NG_KEY_LIMIT=3
    run reset ""; t1=$(date +%s)
    [ $how = hangs ] || release
    [ "$rc" = 0 ] && grep -q '^reboot' "$T/calls" && [ $((t1 - t0)) -lt 25 ] || fail "con-key $how: exit $rc after $((t1 - t0)) s: $(cat "$T/calls")"
    grep -q 'THE MASTER KEY WAS NOT RENEWED' "$T/out" && grep -q '^logger .*NOT RENEWED' "$T/calls" || fail "con-key $how: not said: $(cat "$T/out")"
done
unset CON_NG_KEY_WAIT CON_NG_KEY_LIMIT; export CON_NG_KEYCMD="$T/bin/con-key"
# The flash chip left in a command: the boot loader may not be there for a restart.
mkdir -p "$T/run/key"; : > "$T/run/key/stuck"; fill; run reset ""
[ "$rc" = 1 ] && ! grep -q '^reboot' "$T/calls" && grep -q 'NOT restarted.*Switch it off and on' "$T/out" && [ ! -e "$T/state/users.json" ] || fail "a stuck flash chip: exit $rc: $(cat "$T/out")"
rm -f "$T/run/key/stuck"
fill; run reset users; grep -q '^con-key' "$T/calls" && fail "a reset of the users renewed the master key"
# Everything in the service's directory goes, whatever its name: files a later release keeps,
# what a save cut short left, hidden ones and directories; links are removed and not followed.
# So too root's part beside it (network.good.json.new, the installer's import/), but for
# the FPGA design file, the only copy on the card.
fill; mkdir -p "$T/outside" "$T/state/later/deep" "$T/fs/fpga" "$T/fs/import" "$T/fs/lost+found"; echo keep > "$T/outside/file"
for f in crypto.json tls-key.pem.new tls-cert.pem.new start-reason later/deep/x ..odd "with a space" -y .users-123 .aaa-1 .tmp-2 .recovery-3 .network-4 .ports-5 .crypto-6 .notice-7 .new-8 .audit-9 .settings-1; do echo x > "$T/state/$f"; done
ln -s "$T/outside" "$T/state/alink"; ln -s "$T/outside/file" "$T/state/.flink"; ln -s /nowhere "$T/state/dangling"
echo jam > "$T/fs/fpga/multi1_rev1.jam"
for f in network.good.json.new .root-hash-1 .network.json.new import/network.json.done lost+found/12 later.json; do echo x > "$T/fs/$f"; done
run reset ""
[ "$rc" = 0 ] || fail "whatever its name: exit $rc: $(cat "$T/out")"
[ -d "$T/state" ] || fail "whatever its name: the service's directory itself was removed"
[ -z "$(ls -A "$T/state")" ] || fail "whatever its name: kept $(ls -A "$T/state" | tr '\n' ' ')"
[ "$(cat "$T/outside/file")" = keep ] || fail "whatever its name: a link was followed"
[ "$(cat "$T/fs/fpga/multi1_rev1.jam" 2>/dev/null)" = jam ] || fail "the FPGA design file did not stay"
[ "$(LC_ALL=C ls -A "$T/fs" | tr '\n' ' ')" = "fpga lost+found ssh " ] || fail "root's part: $(LC_ALL=C ls -A "$T/fs" | tr '\n' ' ')"
[ -z "$(ls -A "$T/fs/lost+found")" ] || fail "lost+found was not emptied"
grep -q 'con-ng-settings' "$T/out" && grep -q 'con-ng-recovery.img' "$T/out" && grep -q 'con-logcard format' "$T/out" || fail "not said what stays on the log card: $(cat "$T/out")"
fill; run no ""
grep -q 'con-ng-settings' "$T/out" || fail "not said before it is confirmed what stays on the log card"
# A mount in there (nothing of ours is, but the log card must never be wiped by accident): let
# go; if it cannot be, it is not entered, and the reset says that something is left.
fill; mkdir -p "$T/state/card/sub"; echo keep > "$T/state/card/sub/log"; printf '%s\n' "/dev/sda2 $T/fs ext4 rw 0 0" "/dev/sdb1 $T/state/card/sub ext4 rw 0 0" > "$T/mounts"; : > "$T/umount-fails"
run reset ""
[ "$(cat "$T/state/card/sub/log" 2>/dev/null)" = keep ] || fail "a mounted card in the service's directory was wiped"
[ "$(ls -A "$T/state")" = card ] || fail "a mount in the service's directory: the rest was not removed: $(ls -A "$T/state" | tr '\n' ' ')"
[ "$rc" != 0 ] && grep -q 'still there: card' "$T/out" && ! grep -q 'Done:' "$T/out" || fail "a mount that stays: exit $rc: $(cat "$T/out")"
grep -q '^logger .*could not be removed: card' "$T/calls" || fail "a mount that stays: not logged"
grep -q '^reboot' "$T/calls" || fail "a mount that stays: no restart"
rm -f "$T/umount-fails"; fill; run reset ""
grep -qx "umount $T/state/card/sub" "$T/calls" || fail "a mount in the service's directory: not let go"
[ "$rc" = 0 ] && [ -z "$(ls -A "$T/state")" ] || fail "a mount let go: exit $rc, left $(ls -A "$T/state")"
# Emptied where it is (here for a mount that stays), users.json goes first: with it and no aaa.json
# pam_slc would take the outside password check for never set, while sshd still runs.
fill; echo x > "$T/state/aaa.json"; echo x > "$T/state/users.json"; mkdir -p "$T/state/card/sub"; printf '%s\n' "/dev/sda2 $T/fs ext4 rw 0 0" "/dev/sdb1 $T/state/card/sub ext4 rw 0 0" > "$T/mounts"; : > "$T/umount-fails"
cat > "$T/bin/rm" <<'EOS'
#!/bin/sh
# (one name at a time, and after each: users without the outside check's setting?)
for a; do
    case "$a" in -*) continue ;; esac
    /usr/bin/rm -rf -- "$a"
    [ -e "$LOOK/aaa.json" ] || [ ! -e "$LOOK/users.json" ] || echo "after $a" >> "$LOOKED"
done
EOS
chmod +x "$T/bin/rm"; : > "$T/looked"; export LOOK="$T/state" LOOKED="$T/looked"
run reset ""
/usr/bin/rm -f "$T/bin/rm" "$T/umount-fails"
[ "$(ls -A "$T/state")" = card ] || fail "emptied where it is: left are $(ls -A "$T/state" | tr '\n' ' ')"
[ ! -s "$T/looked" ] || fail "emptied where it is: users.json was there without aaa.json: $(head -n 1 "$T/looked")"
fill; run reset ""
# A mount that stayed: the mark stays with it, for the next start.
fill; mkdir -p "$T/state/card/sub"; printf '%s\n' "/dev/sda2 $T/fs ext4 rw 0 0" "/dev/sdb1 $T/state/card/sub ext4 rw 0 0" > "$T/mounts"; : > "$T/umount-fails"
run reset ""
[ -d "$T/state.reset" ] || fail "a mount that stays: the next start would not finish the reset"
rm -f "$T/umount-fails"; echo "/dev/sda2 $T/fs ext4 rw 0 0" > "$T/mounts"; : > "$T/calls"; run "" "--finish"
[ -z "$(ls -A "$T/state" | grep -v -x -e audit.log -e audit.log.keep)" ] && [ ! -e "$T/state.reset" ] || fail "the next start did not finish: $(ls -A "$T/state")"
grep -q '^reboot\|^S70' "$T/calls" && fail "the next start's finish: restarts the unit or the service"
# What the next start cannot remove either is put out of the way: no later start may take
# the new settings for old ones. (An rm that fails for keepme and what holds it.)
fill; mkdir -p "$T/state.reset/old0/keepme"; realrm=$(command -v rm)
printf '#!/bin/sh\ncase "$*" in *keepme*|*state.reset) exit 1 ;; esac\nexec %s "$@"\n' "$realrm" > "$T/bin/rm"; chmod +x "$T/bin/rm"
run "" "--finish"; "$realrm" -f "$T/bin/rm"
[ ! -e "$T/state.reset" ] && [ -d "$T/state.reset-left0" ] || fail "a rest that cannot be removed: the mark stays, and every start would reset the unit"
grep -q '^logger .*could not be removed: keepme' "$T/calls" || fail "a rest that cannot be removed: not logged"
rm -rf "$T/state.reset-left0" "$T/state/audit.log" "$T/state/audit.log.keep"
# The finish deletes nothing in a mount that stays: the mark is put out of the way with it.
fill; mkdir -p "$T/state.reset/old0/card"; echo keep > "$T/state.reset/old0/card/log"; : > "$T/umount-fails"
printf '%s\n' "/dev/sda2 $T/fs ext4 rw 0 0" "/dev/sdb1 $T/state.reset/old0/card ext4 rw 0 0" > "$T/mounts"
run "" "--finish"
[ "$(cat "$T/state.reset-left0/old0/card/log" 2> /dev/null)" = keep ] || fail "the finish deleted in a mount that is in use"
[ ! -e "$T/state.reset" ] || fail "the finish, a mount in use: the mark stays"
rm -f "$T/umount-fails"; echo "/dev/sda2 $T/fs ext4 rw 0 0" > "$T/mounts"; rm -rf "$T/state.reset-left0" "$T/state/audit.log" "$T/state/audit.log.keep"
# Beside a restore by command (con-settings restore), which writes under RUN/restore.lock: the
# reset waits for its end, so that nothing of the backup is left in the new state; none begins
# until the restart; and the service, which waits for the lock at its start, finds it free.
cp "$T/bin/reboot" "$T/reboot.was"; cp "$T/bin/S70console" "$T/S70.was"
for c in reboot S70console; do
    printf 'flock -n "%s/run/restore.lock" true && echo "%s $*: free" >> "%s/calls" || echo "%s $*: held" >> "%s/calls"\n' "$T" "$c" "$T" "$c" "$T" >> "$T/bin/$c"
done
restoring() { # SECONDS: a restore that writes users.json that long after it began, by path
    rm -f "$T/began"
    ( flock 8; : > "$T/began"; sleep "$1"; echo BACKUP > "$T/state/users.json" ) 8>> "$T/run/restore.lock" &
    while [ ! -e "$T/began" ]; do sleep 0.05; done; }
mkdir -p "$T/run"
for what in "" users; do
    fill; restoring 1.5; run reset "$what"; wait
    [ "$rc" = 0 ] && [ ! -e "$T/state/users.json" ] || fail "reset $what beside a restore: exit $rc, the backup's users are there"
    grep -q 'does not end' "$T/calls" && fail "reset $what beside a restore: not waited for"
done
grep -qx 'S70console restart: free' "$T/calls" || fail "reset users: the service would wait for the reset's own lock: $(cat "$T/calls")"
fill; run reset ""
grep -qx 'reboot : held' "$T/calls" || fail "a restore could begin before the restart: $(cat "$T/calls")"
flock -n "$T/run/restore.lock" true || fail "the lock is still held after the reset"
fill; restoring 5; export CON_NG_RESTORE_WAIT=1; run reset ""; unset CON_NG_RESTORE_WAIT
[ "$rc" = 0 ] && grep -q '^reboot' "$T/calls" && grep -q 'does not end' "$T/calls" || fail "a restore that hangs holds the reset up: exit $rc"
wait; rm -f "$T/state/users.json"
mv "$T/reboot.was" "$T/bin/reboot"; mv "$T/S70.was" "$T/bin/S70console"
# A link where a directory of the settings should be is removed, never emptied.
fill; mkdir -p "$T/state.reset" "$T/linked"; echo keep > "$T/linked/f"; ln -s "$T/linked" "$T/state.reset/old0"
run "" "--finish"
[ "$(cat "$T/linked/f" 2> /dev/null)" = keep ] || fail "a link among the old settings was followed"
fill; rm -rf "$T/state"; ln -s "$T/linked" "$T/state"; run reset ""
[ "$(cat "$T/linked/f" 2> /dev/null)" = keep ] || fail "a link in place of the service's directory was followed"
[ -d "$T/state" ] && [ ! -L "$T/state" ] || fail "a link in place of the service's directory stays"
# No room for the mark (a full partition): the activity record, which goes anyway, makes it.
# Where that is not enough it is said that a power cut would leave the reset half done.
realmkdir=$(command -v mkdir)
printf '#!/bin/sh\ncase "$*" in *state.reset) [ ! -e "%s/full" ] && [ ! -e "%s/state/audit.log" ] && [ ! -e "%s/state/audit.log.keep" ] || exit 1 ;; esac\nexec %s "$@"\n' "$T" "$T" "$T" "$realmkdir" > "$T/bin/mkdir"; chmod +x "$T/bin/mkdir"
cp "$T/bin/logger" "$T/logger.plain"
printf '[ -e "%s/state/audit.log" ] && echo "(record there) $*" >> "%s/calls"\nexit 0\n' "$T" "$T" >> "$T/bin/logger"
fill; run reset ""
grep -q '^(record there) .*the activity record is removed first' "$T/calls" || fail "a full partition: the record went without a word: $(cat "$T/calls")"
mv "$T/logger.plain" "$T/bin/logger"
grep -q 'half done' "$T/out" && fail "a full partition: the record's room was not used: $(cat "$T/out")"
[ "$rc" = 0 ] && [ -z "$(ls -A "$T/state")" ] || fail "a full partition: exit $rc, left $(ls -A "$T/state")"
fill; : > "$T/full"; run reset ""
grep -q 'half done.*run con-reset again' "$T/out" && grep -q '^logger .*half done' "$T/calls" || fail "no room for the mark: not said: $(cat "$T/out")"
[ "$rc" = 0 ] && [ -z "$(ls -A "$T/state")" ] || fail "no room for the mark: exit $rc, left $(ls -A "$T/state")"
rm -f "$T/bin/mkdir" "$T/full"
# With no reset begun, --finish does nothing.
fill; run "" "--finish"
[ "$(ls "$T/state" | wc -l)" = 48 ] && [ ! -s "$T/calls" ] || fail "--finish with nothing begun: $(cat "$T/calls")"
# A reset writes to no bank: con-reset does not know their partitions.
grep -q 'sda1}\|sda5\|blockdev' "$tool" && fail "con-reset knows a bank's partition"

fill; run no ""
[ "$(ls "$T/state" | wc -l)" = 48 ] || fail "not confirmed: something was removed"
grep -q '^reboot\|^S70' "$T/calls" && fail "not confirmed: something was done"
fill; mkdir -p "$T/root/net-good"; echo x > "$T/root/net-good/interfaces"; run reset ""
[ -z "$(ls "$T/state")" ] || fail "a full reset kept: $(ls "$T/state" | tr '\n' ' ')"
# The recovery TFTP setting holds the device account's password hash and keys.
[ -e "$T/state/recovery.json" ] && fail "a full reset kept recovery.json"
[ -e "$T/root/net-good" ] && fail "a full reset kept the good network settings' files (the RAM copy would use the old address)"
[ -f "$T/root/network.good.json" ] && fail "a full reset kept the confirmed network settings (root's copy)"
[ -f "$T/root/root.hash" ] && fail "a full reset kept root's password (the next start makes another)"
grep -q '^S70console stop' "$T/calls" || fail "the service was not stopped first"
grep -q '^reboot' "$T/calls" || fail "a full reset did not restart the unit"
grep -q '^logger .*factory reset' "$T/calls" || fail "not logged"
# A factory reset gives the unit a new SSH host key (owner, 2026-12-05): made on the state,
# each bank takes it at its next start (S50sshd).
[ "$(cat "$T/fs/ssh/ssh_host_ed25519_key" 2>/dev/null)" = NEWKEY ] || fail "a full reset kept the SSH host key"
[ "$(stat -c %a "$T/fs/ssh" 2>/dev/null)" = 700 ] || fail "a full reset: the key's directory is not private"
fill; systems; run reset ""
systems_gone "a full reset"
fill; systems; run no ""
[ -f "$T/state/systems-secrets.json" ] && [ -f "$T/run/systems/101.key" ] || fail "not confirmed: the systems were removed"
fill; systems; run reset users
for f in $SYSFILES; do [ -f "$T/state/$f" ] || fail "a users reset removed $f"; done
for f in $SYSFILES; do rm -f "$T/state/$f"; done
# con-uplink's directory is another account's: that account's processes are ended and it
# empties it itself; root removes no more than the empty directory. A link in its place goes,
# not what it leads to.
printf '#!/bin/sh\necho "uplink-files $*" >> "%s/calls"\n[ "$3" != empty ] || [ -e "%s/keep-uplink" ] || rm -f "$4/key"\n' "$T" "$T" > "$T/bin/uplink-files"; chmod +x "$T/bin/uplink-files"
export CON_NG_UPLINK_FILES="$T/bin/uplink-files" CON_NG_UPLINK_DIR="$T/fs/uplink"
fill; mkdir "$T/fs/uplink"; echo k > "$T/fs/uplink/key"; run reset ""
[ ! -e "$T/fs/uplink" ] && [ "$(grep ^uplink-files "$T/calls" | tr '\n' ,)" = "uplink-files -limit 20 end all,uplink-files -limit 60 empty $T/fs/uplink," ] || fail "con-uplink's directory: $(ls -R "$T/fs"; cat "$T/calls")"
fill; mkdir "$T/fs/uplink"; echo k > "$T/fs/uplink/key"; : > "$T/keep-uplink"; run reset ""
[ -e "$T/fs/uplink/key" ] && grep -q "still there: uplink" "$T/out" || fail "con-uplink's directory could not be emptied: $(cat "$T/out")"
rm -f "$T/keep-uplink"; rm -f "$T/fs/uplink/key"; rmdir "$T/fs/uplink"
mkdir "$T/elsewhere-up"; echo k > "$T/elsewhere-up/key"; ln -s "$T/elsewhere-up" "$T/fs/uplink"; fill; run reset ""
[ ! -L "$T/fs/uplink" ] && [ -e "$T/elsewhere-up/key" ] || fail "a link in the place of con-uplink's directory"
rm -rf "$T/fs/console.reset"
fill; run reset users
[ "$(LC_ALL=C ls "$T/state" | tr '\n' ' ')" = "aaa-ca.pem aaa-client.pem aaa-key.new.pem aaa.json audit.log audit.log.1 audit.log.keep audit.log.keep.1 front-panel.json mothership-ca.pem mothership-cert.pem mothership-db.json mothership-key.pem mothership-policy.json mothership-restart.json mothership-systems.json mothership-tags.json mothership-usb.json mothership.json network.confirm network.good.json network.json notice.txt offbox-backup-secret.json offbox-backup-status.json offbox-backup.json port1.json ports.json recovery.json snapshots.json snmp-keys.json snmp.json systems-ids.json tls-cert.pem tls-cert.pem.prev tls-key.pem tls-key.pem.prev ups-again ups-sealed.json ups.json usb-consoles-ids.json usb-consoles.json usb-logs-held.json " ] ||
    fail "a users reset removed more than the users: $(ls "$T/state" | tr '\n' ' ')"
[ -e "$T/run/console/ldap-keys.json" ] && fail "a users reset kept the SSH keys from LDAP"
[ -e "$T/run/console/other" ] || fail "a users reset removed what else the service keeps in memory"
grep -q '^S70console restart' "$T/calls" || fail "a users reset did not start the service again"
[ "$(cat "$T/fs/ssh/ssh_host_ed25519_key" 2>/dev/null)" = OLDKEY ] || fail "a users reset changed the SSH host key"
grep -q '^reboot' "$T/calls" && fail "a users reset restarted the unit"
grep -q 'its server decides' "$T/out" || fail "a users reset: not said that the outside password check stays"
fill; rm -f "$T/state/aaa.json"; echo x > "$T/state/.users-77"; run reset users
[ -e "$T/state/.users-77" ] && fail "a users reset kept what a save cut short left of the users"
grep -q 'If the outside' "$T/out" && fail "a users reset, no outside check: spoken of"
fill; run "" "-y"
[ -z "$(ls "$T/state")" ] || fail "-y: not reset"
[ -e "$T/run/console/ldap-keys.json" ] && fail "a full reset kept the SSH keys from LDAP"
fill; run reset nonsense
grep -q 'usage' "$T/out" || fail "an unknown argument: no usage"
[ "$(ls "$T/state" | wc -l)" = 48 ] || fail "an unknown argument: something was removed"
# From the front panel (con-consoled panel runs it with CON_NG_RESET_FROM=panel): the log says
# so, and the activity record, which a full reset removes with the rest, starts again with the
# line that says the reset came from the front panel (in the record's own form, from "panel").
export CON_NG_RESET_FROM=panel
fill; run "" "-y"
[ "$(LC_ALL=C ls "$T/state" | tr '\n' ' ')" = "audit.log audit.log.keep " ] || fail "from the panel: the state after a full reset: $(ls "$T/state" | tr '\n' ' ')"
grep -Eqx '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} - panel factory reset from the front panel \(con-reset -y\): the record starts again' "$T/state/audit.log" ||
    fail "from the panel: the new record: $(cat "$T/state/audit.log" 2>/dev/null)"
[ "$(stat -c %a "$T/state/audit.log" "$T/state/audit.log.keep" 2>/dev/null | tr '\n' ' ')" = "600 600 " ] || fail "from the panel: the new record is not private"
# The same line in the record's second file, which sessions cannot push it out of.
cmp -s "$T/state/audit.log" "$T/state/audit.log.keep" || fail "from the panel: the second file has another line: $(cat "$T/state/audit.log.keep" 2>&1)"
grep -q '^logger .*factory reset (con-reset, from the front panel)' "$T/calls" || fail "from the panel: not logged as such: $(cat "$T/calls")"
fill; run "" "users -y"
grep -q '^logger .*factory reset of the users' "$T/calls" || fail "users -y: asked, or not done: $(cat "$T/calls")"
fill; run "" "-y user"
grep -q '^logger .*factory reset' "$T/calls" && fail "a wrong word: reset all the same"
fill; run "" "-y users"
grep -q '^logger .*factory reset of the users (con-reset users, from the front panel)' "$T/calls" || fail "from the panel, users: not logged as such"
[ "$(cat "$T/state/audit.log")" = x ] || fail "from the panel, users: the record was changed (the panel writes its own lines)"
# The record is written beside and renamed into place: a link planted where it was (the
# directory is the service account's) is replaced, never written through
# (The link is planted once the old files are gone: by the stand-in for ssh-keygen, which
# runs after them and before the record is written.)
for rf in audit.log audit.log.keep; do
    [ $rf = audit.log ] && other=audit.log.keep || other=audit.log
    fill; echo keep > "$T/elsewhere"; cp "$T/bin/ssh-keygen" "$T/keygen.real"
    printf '#!/bin/sh\nln -s "%s/elsewhere" "%s/state/%s"\nexec "%s/keygen.real" "$@"\n' "$T" "$T" $rf "$T" > "$T/bin/ssh-keygen"
    run "" "-y"
    mv "$T/keygen.real" "$T/bin/ssh-keygen"
    [ "$(cat "$T/elsewhere")" = keep ] || fail "from the panel: written through a link at $rf"
    [ -f "$T/state/$rf" ] && [ ! -L "$T/state/$rf" ] || fail "from the panel: the new $rf is not a plain file"
    rm -f "$T/state/audit.log" "$T/state/audit.log.keep"
    # A directory planted there: the line is left out there rather than put inside it.
    fill; cp "$T/bin/ssh-keygen" "$T/keygen.real"
    printf '#!/bin/sh\nmkdir "%s/state/%s"\nexec "%s/keygen.real" "$@"\n' "$T" $rf "$T" > "$T/bin/ssh-keygen"
    run "" "-y"
    mv "$T/keygen.real" "$T/bin/ssh-keygen"
    [ -z "$(ls -A "$T/state/$rf")" ] || fail "from the panel: the record was put inside a directory: $(ls -A "$T/state/$rf")"
    [ -s "$T/state/$other" ] || fail "from the panel: a directory at $rf kept the line out of $other"
    [ -z "$(ls -A "$T/state" | grep -v -x -e audit.log -e audit.log.keep)" ] || fail "from the panel: a temporary record was left: $(ls -A "$T/state")"
    rmdir "$T/state/$rf"; rm -f "$T/state/$other"
done
printf '#!/bin/sh\necho "S70console $*" >> "%s/calls"\n' "$T" > "$T/bin/S70console"
CON_NG_RESET_FROM=elsewhere; fill; run "" "-y"
[ -z "$(ls "$T/state")" ] || fail "an unknown CON_NG_RESET_FROM: a record was made: $(ls "$T/state")"
grep -q 'from the front panel' "$T/calls" && fail "an unknown CON_NG_RESET_FROM: logged as the panel's"
# From the Erase button of a unit that has one: in its own words.
CON_NG_RESET_FROM=erase; fill; run "" "-y"
for f in audit.log audit.log.keep; do
    grep -Eqx '[0-9: -]{19} - panel factory reset from the Erase button \(con-reset -y\): the record starts again' "$T/state/$f" || fail "from the Erase button: the new $f: $(cat "$T/state/$f" 2>&1)"
done
grep -q '^logger .*factory reset (con-reset, from the Erase button)' "$T/calls" || fail "from the Erase button: not logged as such: $(cat "$T/calls")"
grep -q 'front panel' "$T/calls" "$T/state/audit.log" && fail "the Erase button's reset speaks of a front panel"
grep -q 'Let go of' "$T/calls" && fail "a button that is let go: spoken of"
# The button pressed when the restart comes (the boot loader would start its network recovery): waited for, and said;
# for a bounded time.
cp "$T/bin/reboot" "$T/reboot.real"
printf '#!/bin/sh\n[ -e "%s/run/erase-pressed" ] && echo held >> "%s/calls"\necho "reboot $*" >> "%s/calls"\n' "$T" "$T" "$T" > "$T/bin/reboot"
for from in erase ""; do
    fill; : > "$T/run/erase-pressed"; export CON_NG_RESET_FROM=$from CON_NG_LETGO_WAIT=30
    ( while ! grep -q 'Let go of' "$T/calls"; do sleep 0.1; done; sleep 1; grep -q '^reboot' "$T/calls" && echo early >> "$T/calls"; rm "$T/run/erase-pressed" ) & helper=$!
    run "" "-y"; wait $helper
    [ "$rc" = 0 ] && grep -q '^reboot' "$T/calls" && ! grep -qx 'held\|early' "$T/calls" || fail "the button pressed at the restart (from '$from'): exit $rc, $(cat "$T/calls")"
    grep -q '^logger .*Let go of the Erase button: the restart waits for it (at most 30 s)' "$T/calls" || fail "the wait for the button is not in the log: $(cat "$T/calls")"
done
fill; : > "$T/run/erase-pressed"; export CON_NG_LETGO_WAIT=2
run "" "-y"
[ "$rc" = 0 ] && grep -qx held "$T/calls" && grep -q '^logger .*still reads pressed: restarting all the same' "$T/calls" || fail "a button that stays pressed: exit $rc, $(cat "$T/calls")"
rm -f "$T/run/erase-pressed"; mv "$T/reboot.real" "$T/bin/reboot"
unset CON_NG_RESET_FROM CON_NG_LETGO_WAIT
# A unit of another make (con-ng-board), whose settings are a volume on its flash. From RAM (no mark of the flash) a
# full reset is refused, by hand and from the button, and nothing is touched, the master key least of all; a reset of
# the users goes on. From the flash with settings that do not mount: made new by usr/lib/con-ng/settings, and
# never the SLC's partition, though the table of a USB drive at /dev/sda looks like the SLC card's.
printf '#!/bin/sh\necho "settings $*" >> "%s/calls"\n[ ! -e "%s/settings-fail" ] || exit 1\necho "ubi0 %s/fs ubifs rw 0 0" > "%s/mounts"\n' "$T" "$T" "$T" "$T" > "$T/bin/settings"; chmod +x "$T/bin/settings"
: > "$T/board"; export CON_NG_BOARD="$T/board" CON_NG_FLASH_MARK="$T/flash-mark" CON_NG_SETTINGS="$T/bin/settings"
for from in "" erase; do
    fill; export CON_NG_RESET_FROM=$from; run reset "-y"
    [ "$rc" = 1 ] && [ "$(ls "$T/state" | wc -l)" = 48 ] && ! grep -q '^con-key\|^reboot\|^S70console\|^ssh-keygen' "$T/calls" || fail "from RAM (from '$from'): exit $rc, $(cat "$T/calls")"
    grep -q '^logger .*refused.*runs from RAM' "$T/calls" || fail "from RAM: not in the log"
done
unset CON_NG_RESET_FROM
grep -q 'Nothing was changed' "$T/out" "$T/calls" || fail "from RAM: not said"
fill; run reset users; [ "$rc" = 0 ] && [ ! -e "$T/state/users.json" ] || fail "from RAM, users: exit $rc"
: > "$T/flash-mark"
fill; run reset ""; [ "$rc" = 0 ] && grep -q '^reboot' "$T/calls" && ! grep -q '^settings' "$T/calls" || fail "from the flash, mounted: exit $rc, $(cat "$T/calls")"
fill; rm -rf "$T/state"; mkdir "$T/state"; : > "$T/mounts"; CON_NG_RESET_FROM=erase; export CON_NG_RESET_FROM; run "" "-y"; unset CON_NG_RESET_FROM
[ "$rc" = 0 ] && [ "$(grep -o '^settings new\|^ssh-keygen\|^con-key reset\|^reboot' "$T/calls" | tr '\n' ,)" = "settings new,ssh-keygen,con-key reset,reboot," ] || fail "settings that do not mount on another make's flash: exit $rc, $(cat "$T/calls")"
grep -q '^mke2fs\|^mount' "$T/calls" && fail "another make's unit: /dev/sda was touched: $(cat "$T/calls")"
[ ! -e "$T/fs/console.reset" ] && grep -q 'from the Erase button' "$T/state/audit.log" || fail "settings made new: $(ls -A "$T/fs") $(cat "$T/state/audit.log" 2>&1)"
fill; : > "$T/mounts"; : > "$T/settings-fail"; run "" "-y"
[ "$rc" = 1 ] && ! grep -q '^con-key\|^reboot\|^mke2fs' "$T/calls" || fail "settings that cannot be made new: exit $rc, $(cat "$T/calls")"
rm -f "$T/settings-fail" "$T/state"/audit.log*; echo "/dev/sda2 $T/fs ext4 rw 0 0" > "$T/mounts"
export CON_NG_BOARD="$T/none" # (the SLC again)
# A state that cannot be mounted (damaged past e2fsck's repair): on the new layout, where
# partition 2 is the state's own (told by the partition table, not by the partition's own
# label, which may be what is damaged), a factory reset makes it again, empty, with the FPGA
# design file for the copy in RAM; it is made with a journal (-j) and mounted as ext4
# (2026-12-09). On the old layout partition 2 is the stock /www: never.
fill; systems; : > "$T/mounts"; run reset ""
grep -qx "mke2fs -q -F -j -b 1024 -L con-ng-state -m 0 $T/p2" "$T/calls" || fail "unmountable state, new layout: not made again: $(cat "$T/calls")"
for d in "$T/run/systems" "$T/run/console/systems"; do [ -e "$d" ] && fail "unmountable state: kept ${d#$T/}"; done
for f in $SYSFILES; do rm -f "$T/state/$f"; done
grep -q "^mount -t ext4 $T/p2 $T/tmpmnt" "$T/calls" || fail "unmountable state: the new one not mounted to put the FPGA file on"
[ -f "$T/tmpmnt/fpga/multi1_rev1.jam" ] || fail "unmountable state: the FPGA file not put on the new state"
[ -f "$T/tmpmnt/fpga/multi1_rev0.jam" ] || fail "unmountable state: the rev0 design (handoff 008) not put on the new state"
[ "$(cat "$T/tmpmnt/ssh/ssh_host_ed25519_key" 2>/dev/null)" = NEWKEY ] || fail "unmountable state: no new SSH host key on the new state"
# The installer's 512 MB layout: partition 2 is the state's own there too.
layout "1 32 131040
2 131072 661504
3 792576 32768
5 825376 131040
6 956448 32768"; fill; : > "$T/mounts"; rm -rf "$T/tmpmnt"; run reset ""
grep -qx "mke2fs -q -F -j -b 1024 -L con-ng-state -m 0 $T/p2" "$T/calls" || fail "unmountable state, 512 MB layout: not made again: $(cat "$T/out")"
layout "$NEW"
grep -q '^reboot' "$T/calls" || fail "unmountable state: no restart"
layout "$OLD"; fill; : > "$T/mounts"; run reset ""
grep -q '^mke2fs' "$T/calls" && fail "unmountable state, old layout: partition 2 (stock /www) was made"
grep -q '^reboot' "$T/calls" && fail "unmountable state, old layout: restarted as if reset"
grep -q '^S70console start' "$T/calls" || fail "unmountable state, old layout: the service not started again"
grep -q 'cannot be reached' "$T/out" || fail "unmountable state, old layout: no word of it: $(cat "$T/out")"
layout "$NEW"; fill; : > "$T/mounts"; printf '#!/bin/sh\nexit 1\n' > "$T/bin/mke2fs"; run reset ""
grep -q '^S70console start' "$T/calls" || fail "the remake fails: the service left stopped"
printf '#!/bin/sh\necho "mke2fs $*" >> "%s/calls"\n' "$T" > "$T/bin/mke2fs"; chmod +x "$T/bin/mke2fs"
layout "$NEW"; echo "/dev/sda2 $T/fs ext4 rw 0 0" > "$T/mounts"
fill; run reset ""
grep -q '^mke2fs' "$T/calls" && fail "a mounted state: made again"

# The FPGA design file (review C1, 2026-12-09). A public SquashFS image carries none: the only
# copy on the card is on the settings, which this path wipes. fpga-load keeps the file it
# loaded in RAM ($T/keep here); the reset finds a file to put back BEFORE anything is
# destroyed: the system's own, else the kept copy; with neither it refuses.
unmountable() { layout "$NEW"; fill; : > "$T/mounts"; rm -rf "$T/tmpmnt" "$T/keep" "$T/fpga" "$T/damaged" "$T/salvage"; }
sysfpga() { mkdir -p "$T/fpga"; echo jam > "$T/fpga/multi1_rev1.jam"; echo jam0 > "$T/fpga/multi1_rev0.jam"; }
keptfpga() { mkdir -p "$T/keep"; echo keptjam > "$T/keep/multi1_rev1.jam"; [ -z "${1:-}" ] || echo keptjam0 > "$T/keep/multi1_rev0.jam"; }
# The image has its own (a development build): that one, and it is verified and said done.
unmountable; sysfpga; keptfpga; run reset ""
[ "$rc" = 0 ] || fail "C1, in the system: exit $rc: $(cat "$T/out")"
[ "$(cat "$T/tmpmnt/fpga/multi1_rev1.jam" 2>/dev/null)" = jam ] || fail "C1, in the system: the system's file was not the one put back"
grep -q 'Done:' "$T/out" || fail "C1, in the system: not said done: $(cat "$T/out")"
# The image has no fpga directory, the kept copy is there: used, rev0 with it.
unmountable; keptfpga rev0; run reset ""
[ "$rc" = 0 ] || fail "C1, kept copy: exit $rc: $(cat "$T/out")"
grep -q '^mke2fs' "$T/calls" || fail "C1, kept copy: the settings were not made again"
[ "$(cat "$T/tmpmnt/fpga/multi1_rev1.jam" 2>/dev/null)" = keptjam ] || fail "C1, kept copy: not put on the new settings"
[ "$(cat "$T/tmpmnt/fpga/multi1_rev0.jam" 2>/dev/null)" = keptjam0 ] || fail "C1, kept copy: rev0 not put on the new settings"
grep -q '^reboot' "$T/calls" || fail "C1, kept copy: no restart"
grep -q 'serial ports will not work' "$T/out" && fail "C1, kept copy: warned of ports though the file was put back"
# The image's directory is there but its file is empty: the kept copy.
unmountable; mkdir -p "$T/fpga"; : > "$T/fpga/multi1_rev1.jam"; keptfpga; run reset ""
[ "$(cat "$T/tmpmnt/fpga/multi1_rev1.jam" 2>/dev/null)" = keptjam ] || fail "C1, empty file in the system: the kept copy was not used"
# Neither: refused before anything is destroyed, the service started again, and the way on named.
for kind in none empty; do
    unmountable; [ "$kind" = empty ] && { mkdir -p "$T/keep"; : > "$T/keep/multi1_rev1.jam"; }
    run reset ""
    [ "$rc" != 0 ] || fail "C1, neither ($kind): exit 0"
    grep -q '^mke2fs\|^mount\|^reboot\|^ssh-keygen' "$T/calls" && fail "C1, neither ($kind): something was done: $(cat "$T/calls")"
    grep -q '^S70console start' "$T/calls" || fail "C1, neither ($kind): the service left stopped"
    grep -q 'FPGA design file' "$T/out" && grep -q 'serial ports' "$T/out" || fail "C1, neither ($kind): no word of the design file and the ports: $(cat "$T/out")"
    grep -qi 'nothing was changed' "$T/out" || fail "C1, neither ($kind): not said that nothing was changed: $(cat "$T/out")"
    grep -q -e '--without-fpga' "$T/out" || fail "C1, neither ($kind): the option to go on regardless is not named: $(cat "$T/out")"
    grep -q 'Done:' "$T/out" && fail "C1, neither ($kind): said done"
done
# --without-fpga: goes on, and says plainly what that costs and how to mend it.
unmountable; run reset "--without-fpga"
[ "$rc" = 0 ] || fail "C1, --without-fpga: exit $rc: $(cat "$T/out")"
grep -q '^mke2fs' "$T/calls" || fail "C1, --without-fpga: the settings were not made again"
grep -q '^reboot' "$T/calls" || fail "C1, --without-fpga: no restart"
grep -q 'serial ports will not work' "$T/out" && grep -q 'fpga/multi1_rev1.jam' "$T/out" || fail "C1, --without-fpga: no plain warning: $(cat "$T/out")"
[ "$(cat "$T/tmpmnt/ssh/ssh_host_ed25519_key" 2>/dev/null)" = NEWKEY ] || fail "C1, --without-fpga: no new SSH host key"
# -y and the option in either order; with a file to put back the option changes nothing.
unmountable; run "" "--without-fpga -y"
grep -q '^mke2fs' "$T/calls" || fail "C1, --without-fpga -y: not done: $(cat "$T/out")"
unmountable; keptfpga; run "" "-y --without-fpga"
[ "$(cat "$T/tmpmnt/fpga/multi1_rev1.jam" 2>/dev/null)" = keptjam ] || fail "C1, --without-fpga with a kept copy: the copy was not put back"
grep -q 'serial ports will not work' "$T/out" && fail "C1, --without-fpga with a kept copy: warned though the file was put back"
# The copy fails (the new settings cannot be mounted; or what was written is not the file):
# said, exit non-zero, not "Done", and no restart (the copy in RAM would go with it).
unmountable; keptfpga; printf '#!/bin/sh\necho "mount $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/mount"; run reset ""
[ "$rc" != 0 ] || fail "C1, the new settings cannot be mounted: exit 0"
grep -q 'Done:' "$T/out" && fail "C1, the new settings cannot be mounted: said done"
grep -q '^reboot' "$T/calls" && fail "C1, the new settings cannot be mounted: restarted (the kept copy is lost)"
grep -q 'could not be put' "$T/out" || fail "C1, the new settings cannot be mounted: not said: $(cat "$T/out")"
cp "$T/mount.real" "$T/bin/mount"
printf '#!/bin/sh\nfor a in "$@"; do last=$a; done\necho cut > "$last"\n' > "$T/bin/cp"; chmod +x "$T/bin/cp"
unmountable; keptfpga; run reset ""
[ "$rc" != 0 ] || fail "C1, the copy is not the file: exit 0"
grep -q 'Done:' "$T/out" && fail "C1, the copy is not the file: said done"
grep -q '^reboot' "$T/calls" && fail "C1, the copy is not the file: restarted"
rm -f "$T/bin/cp"
# The salvage (2026-12-09): settings found unmountable at start gave fpga-load no file, so
# there is no copy in RAM either. Before refusing, the file is read out of the damaged
# filesystem itself (debugfs -c, read-only), into a private directory, before mke2fs; a
# damaged filesystem can return a damaged file, so only a file with a known design's
# SHA-256 counts.
damaged() { mkdir -p "$T/damaged/fpga"; echo "$1" > "$T/damaged/fpga/multi1_rev1.jam"; [ -z "${2:-}" ] || echo "$2" > "$T/damaged/fpga/multi1_rev0.jam"; }
unmountable; damaged salvaged salvaged0; run reset ""
[ "$rc" = 0 ] || fail "salvage: exit $rc: $(cat "$T/out")"
grep -qx "debugfs -c -R dump fpga/multi1_rev1.jam $T/salvage/multi1_rev1.jam $T/p2" "$T/calls" || fail "salvage: debugfs not called as meant: $(grep debugfs "$T/calls")"
[ "$(grep -n '^debugfs' "$T/calls" | tail -1 | cut -d: -f1)" -lt "$(grep -n '^mke2fs' "$T/calls" | cut -d: -f1)" ] 2>/dev/null || fail "salvage: not before mke2fs: $(cat "$T/calls")"
[ "$(cat "$T/tmpmnt/fpga/multi1_rev1.jam" 2>/dev/null)" = salvaged ] || fail "salvage: the file was not put on the new settings"
[ "$(cat "$T/tmpmnt/fpga/multi1_rev0.jam" 2>/dev/null)" = salvaged0 ] || fail "salvage: rev0 was not put on the new settings"
grep -q 'recovered from the damaged settings' "$T/out" || fail "salvage: the source is not said: $(cat "$T/out")"
grep -q 'Done:' "$T/out" && grep -q '^reboot' "$T/calls" || fail "salvage: not done and restarted"
grep -q 'serial ports will not work' "$T/out" && fail "salvage: warned of the ports though the file was put back"
[ ! -e "$T/salvage" ] || fail "salvage: the salvaged copy was left behind"
# A rev0 that comes back damaged is left out; rev1 still counts.
unmountable; damaged salvaged broken0; run reset ""
[ "$rc" = 0 ] && [ "$(cat "$T/tmpmnt/fpga/multi1_rev1.jam" 2>/dev/null)" = salvaged ] || fail "salvage, rev0 damaged: rev1 not used"
[ ! -e "$T/tmpmnt/fpga/multi1_rev0.jam" ] || fail "salvage, rev0 damaged: the damaged rev0 was put on the new settings"
# The file comes back with another hash (damaged): discarded, and so refused as before.
unmountable; damaged "salvaged, nearly"; run reset ""
[ "$rc" != 0 ] || fail "salvage, wrong hash: exit 0"
grep -q '^mke2fs\|^reboot' "$T/calls" && fail "salvage, wrong hash: something was done: $(cat "$T/calls")"
grep -q -e '--without-fpga' "$T/out" && grep -qi 'nothing was changed' "$T/out" || fail "salvage, wrong hash: not refused as meant: $(cat "$T/out")"
[ ! -e "$T/salvage" ] || fail "salvage, wrong hash: the damaged file was left behind"
grep -q '^S70console start' "$T/calls" || fail "salvage, wrong hash: the service left stopped"
# ...and with --without-fpga the damaged file is still not used.
unmountable; damaged "salvaged, nearly"; run reset "--without-fpga"
[ "$rc" = 0 ] && grep -q 'serial ports will not work' "$T/out" || fail "salvage, wrong hash, --without-fpga: $(cat "$T/out")"
[ ! -e "$T/tmpmnt/fpga/multi1_rev1.jam" ] || fail "salvage, wrong hash, --without-fpga: the damaged file was put on the new settings"
# No debugfs on the unit: not found, refused.
unmountable; damaged salvaged; DEBUGFS=$T/bin/no-debugfs; run reset ""; DEBUGFS=$T/bin/debugfs
[ "$rc" != 0 ] || fail "no debugfs: exit 0"
grep -q '^mke2fs' "$T/calls" && fail "no debugfs: the settings were made again"
grep -q -e '--without-fpga' "$T/out" || fail "no debugfs: not refused as meant: $(cat "$T/out")"
# The system's own file, or the copy in RAM: debugfs is not called at all, and the source is said.
unmountable; sysfpga; damaged salvaged; run reset ""
grep -q '^debugfs' "$T/calls" && fail "the system has the file: debugfs was called"
grep -q 'from the running system' "$T/out" || fail "the system has the file: the source is not said: $(cat "$T/out")"
unmountable; keptfpga; damaged salvaged; run reset ""
grep -q '^debugfs' "$T/calls" && fail "a copy in RAM: debugfs was called"
[ "$(cat "$T/tmpmnt/fpga/multi1_rev1.jam" 2>/dev/null)" = keptjam ] || fail "a copy in RAM: not the one put back"
grep -q 'copy in RAM' "$T/out" || fail "a copy in RAM: the source is not said: $(cat "$T/out")"
# The old layout: nothing is salvaged, nothing touched (partition 2 is the stock /www).
layout "$OLD"; fill; : > "$T/mounts"; damaged salvaged; run reset ""
grep -q '^debugfs\|^mke2fs' "$T/calls" && fail "old layout: partition 2 was read or made: $(cat "$T/calls")"
layout "$NEW"
# The hashes con-reset knows are the installer's (JAM_SHA, JAM0_SHA).
inst=$PWD/installer/slc/br-external/board/installer/rootfs-overlay/usr/lib/slc-installer/install
if [ -f "$inst" ]; then
    for v in JAM_SHA JAM0_SHA; do
        h=$(sed -n "s/^$v=\([0-9a-f]\{64\}\)$/\1/p" "$inst")
        [ -n "$h" ] && grep -q "^$v=.*:-$h}" "$tool" || fail "con-reset's $v is not the installer's ($h)"
    done
fi

# No new SSH host key could be made: the log does not say an old one stays (it was removed;
# the next start makes one, S50sshd).
printf '#!/bin/sh\nexit 1\n' > "$T/bin/ssh-keygen"
layout "$NEW"; echo "/dev/sda2 $T/fs ext4 rw 0 0" > "$T/mounts"; fill; run reset ""
grep -q '^logger .*no new SSH host key' "$T/calls" || fail "no host key made: not logged"
grep -q 'old one stays' "$T/calls" && fail "no host key made: the log says the old one stays, and none does"
[ -e "$T/fs/ssh/ssh_host_ed25519_key" ] && fail "no host key made: the old key is still there (the test's own premise)"

# ---- a log that takes nothing ----
# The pipe behind stderr full with nobody reading, and /dev/log (here $T/log.sock) full with a syslogd
# that is stopped: con-reset goes to its end all the same, in a bounded time.
cat > "$T/deaf.py" << 'EOF'
import os, signal, socket, sys
d = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(d + "/log.sock")
def lines(): # from many programs: until a new one's first line finds no room
    while True:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); c.connect(d + "/log.sock"); c.setblocking(False)
        c.send(b"x")
        try:
            while True: c.send(b"x")
        except BlockingIOError: pass
os.mkfifo(d + "/pipe"); p = os.open(d + "/pipe", os.O_RDWR | os.O_NONBLOCK)
for fill in (lines, lambda: os.write(p, b"x" * 4096), lambda: os.write(p, b"x")):
    try:
        while True: fill()
    except BlockingIOError: pass
open(d + "/deaf", "w").close()
signal.pause()
EOF
python3 -I "$T/deaf.py" "$T" & deaf=$!
i=0; while [ ! -e "$T/deaf" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
mv "$T/bin/logger" "$T/logger.plain"
cat > "$T/bin/logger" << EOF
#!$(command -v python3) -I
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.connect("$T/log.sock"); s.send(b"line")
EOF
chmod +x "$T/bin/logger"
timeout 1 "$T/bin/logger" x; [ $? = 124 ] || fail "the test's own premise: the log takes a line"
timeout 1 sh -c 'echo x > "$1"' x "$T/pipe"; [ $? = 124 ] || fail "the test's own premise: the pipe takes a line"
deaf_run() { # OUTPUT ARGS: as run, from the panel
    fill; : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_RESET_FROM=panel CON_NG_HOLD="$T/bin/hold" CON_NG_STATE_DIR="$T/state" CON_NG_S70="$T/bin/S70console" CON_NG_KEYCMD="$T/bin/badkey" \
        CON_NG_SYSFS="$T/sys" CON_NG_MOUNTS="$T/mounts" CON_NG_STATE_MNT="$T/fs" CON_NG_STATE_P2="$T/p2" \
        CON_NG_FPGA_LOCAL="$T/fpga/multi1_rev1.jam" CON_NG_FPGA_KEEP="$T/keep" CON_NG_TMPMNT="$T/tmpmnt" \
        CON_NG_NET_GOOD="$T/root/network.good.json" CON_NG_ROOT_HASH="$T/root/root.hash" CON_NG_RUN="$T/run" \
        timeout 40 sh "$tool" $2 > "$1" 2>&1 < /dev/null
    rc=$?
    [ $rc = 0 ] && [ ! -e "$T/state/users.json" ] && grep -q "^$3" "$T/calls" && [ "$(head -n 1 "$T/calls")" = "hold console" ] || fail "con-reset $2, $4: exit $rc, $(cat "$T/calls")"
}
printf '#!/bin/sh\necho "ALERT no key"; exit 1\n' > "$T/bin/badkey"; printf '#!/bin/sh\necho "hold $*" >> "%s/calls"\n' "$T" > "$T/bin/hold"; chmod +x "$T/bin/badkey" "$T/bin/hold" # (so that it has more to say)
layout "$NEW"; echo "/dev/sda2 $T/fs ext4 rw 0 0" > "$T/mounts"
for a in "-y" "-y users"; do
    want=reboot; [ "$a" = -y ] || want="S70console restart"
    deaf_run "$T/pipe" "$a" "$want" "syslogd stopped and the pipe full"
done
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\ncat >> "%s/log"\n' "$T" "$T" > "$T/bin/logger"
deaf_run "$T/pipe" -y reboot "the pipe to the log full"
grep -q "^Done: the unit restarts now" "$T/log" && grep -q "^logger -t panel" "$T/calls" || fail "what con-reset said did not reach the log at its end: $(cat "$T/log")"
mv "$T/logger.plain" "$T/bin/logger"
kill $deaf

# A power cut after every step (2026-12-23, review N1). The settings here are as on the unit: the
# service's directory in the mounted one. Every command that changes something is a stand-in
# that counts, and at the CUT-th kills con-reset before doing it (an rm of a directory has
# removed part of it by then); nothing after it runs. Then the next start (console-state)
# runs, and may be cut too. In the end the unit is as it was, whole, or wholly reset.
state=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-state
mkdir -p "$T/cutbin"
for c in rm mv mkdir rmdir mktemp chmod sync cp umount mount mke2fs ssh-keygen logger reboot con-key; do
    case "$c" in
    sync|logger|reboot|umount|mount|mke2fs) real=$(command -v true) ;;
    ssh-keygen) real=$T/bin/keygen ;;
    con-key) real=$T/bin/con-key ;;
    *) real=$(command -v "$c") ;;
    esac
    cat > "$T/cutbin/$c" <<EOS
#!/bin/sh
[ ! -e "$T/dead" ] || exit 1
n=\$((\$(cat "$T/n") + 1)); echo "\$n" > "$T/n"
if [ "\$n" = "\$CUT" ]; then
    : > "$T/dead"; echo "$c \$*" > "$T/cutat"
    if [ $c = rm ]; then
        for a in "\$@"; do [ ! -d "\$a" ] || [ -L "\$a" ] || find "\$a" -type f | sort | sed -n 'p;n' | while read -r f; do $realrm -f "\$f"; done; done
    fi
    kill -9 \$(cat "$T/pid"); exit 1
fi
exec $real "\$@"
EOS
done
printf '#!/bin/sh\nfor a in "$@"; do f=$a; done\necho NEWKEY > "$f"; echo NEWPUB > "$f.pub"\n' > "$T/bin/keygen"
printf '#!/bin/sh\necho $$ >> "%s/pid"\nexec sh "%s" "$@"\n' "$T" "$tool" > "$T/bin/con-reset-now"
chmod +x "$T/cutbin/"* "$T/bin/keygen" "$T/bin/con-reset-now"
D=$T/card
cardfill() { rm -rf "$D" "$T/newkey"; mkdir -p "$D/console/later/deep" "$D/ssh" "$D/fpga" "$D/lost+found" "$D/net-good" "$D/import"
    for f in users.json user-rights.json ldap-kept.json .users-1 tls-key.pem tls-cert.pem aaa.json audit.log audit.log.1 audit.log.keep audit.log.keep.1 systems-sealed.json later/deep/x later/y; do echo x > "$D/console/$f"; done
    echo OLDKEY > "$D/ssh/ssh_host_ed25519_key"; echo OLDPUB > "$D/ssh/ssh_host_ed25519_key.pub"
    for f in fpga/multi1_rev1.jam net-good/i import/n network.good.json root.hash lost+found/1; do echo x > "$D/$f"; done
    echo "/dev/sda2 $D ext4 rw 0 0" > "$T/mounts"; (cd "$D" && find . | LC_ALL=C sort) > "$T/whole"; }
cutrun() { # N SCRIPT ARGS: SCRIPT cut at its Nth step (0: not cut); true if it was cut
    at=$1; shift; echo 0 > "$T/n"; rm -f "$T/dead" "$T/cutat"
    env CUT="$at" CON_NG_KEYCMD="$T/cutbin/con-key" PATH="$T/cutbin:$T/bin:$PATH" CON_NG_RESET="$T/bin/con-reset-now" CON_NG_STATE_DIR="$D/console" CON_NG_STATE_MNT="$D" \
        CON_NG_STATE_MOUNTS="$T/mounts" CON_NG_MOUNTS="$T/mounts" CON_NG_NET_GOOD="$D/network.good.json" CON_NG_ROOT_HASH="$D/root.hash" \
        CON_NG_S70="$T/bin/S70console" CON_NG_SYSFS="$T/sys" CON_NG_RUN="$T/run" CON_NG_STATE_P2="$T/p2" CON_NG_TMPMNT="$D" \
        CON_NG_FPGA_LOCAL="$T/fpga/multi1_rev1.jam" CON_NG_FPGA_KEEP="$T/keep" CON_NG_FPGA_SALVAGE="$T/salvage" \
        sh -c 'echo $$ > "$0"; exec sh "$@"' "$T/pid" "$@" > "$T/out" 2>&1
    [ -e "$T/dead" ]
} 2> /dev/null
nextstart() { cutrun 0 "$state"; }
reset_whole() { # WHAT: wholly reset
    [ -z "$(ls -A "$D/console" 2> /dev/null | grep -v -x -e audit.log -e audit.log.keep)" ] || fail "$1: the settings kept $(ls -A "$D/console" | tr '\n' ' ')"
    [ "$(LC_ALL=C ls -A "$D" | grep -v '^console$' | tr '\n' ' ')" = "fpga lost+found ssh " ] || fail "$1: root's part: $(LC_ALL=C ls -A "$D" | tr '\n' ' ')"
    [ "$(cat "$D/ssh/ssh_host_ed25519_key" 2> /dev/null)" = NEWKEY ] || fail "$1: no new host key"
    [ -e "$D/fpga/multi1_rev1.jam" ] || fail "$1: the FPGA design file is gone"
    [ -e "$T/newkey" ] || fail "$1: the master key is still the old one"
}
as_it_was() { (cd "$D" && find . | LC_ALL=C sort) | cmp -s - "$T/whole"; }
for from in "" panel erase; do
    export CON_NG_RESET_FROM=$from
    i=1
    while cardfill; cutrun $i "$tool" -y; do
        what="cut $i${from:+ ($from)}, before $(cat "$T/cutat")"
        nextstart; [ "$(cat "$T/out")" = "state: already mounted" ] || fail "$what: the start says $(cat "$T/out")"
        as_it_was || reset_whole "$what"
        # (once it is marked where the reset came from, its finish says so)
        case "$from$(cat "$D/console/audit.log" 2> /dev/null)" in
        erase*"from the front panel"* | panel*"from the Erase button"*) fail "$what: the record names the other one: $(cat "$D/console/audit.log")" ;;
        *"Erase button"*finished*) told=yes ;;
        esac
        i=$((i + 1)); [ $i -lt 200 ] || break
    done
    [ $i -gt 10 ] && [ $i -lt 200 ] || fail "cuts: $i steps seen"
    [ "$from" != erase ] || [ "${told:-}" = yes ] || fail "a reset from the Erase button, cut and finished, never says where it came from"
    reset_whole "not cut"
done
CON_NG_RESET_FROM=
# The next start is cut as well, at every step of its own.
i=1
while cardfill; cutrun 6 "$tool" -y; cutrun $i "$state"; do
    nextstart; reset_whole "cut 6, its finish cut at $i"
    i=$((i + 1)); [ $i -lt 200 ] || break
done
[ $i -gt 10 ] || fail "cuts of the finish: $i steps seen"
reset_whole "cut 6, finished"
grep -Eq '^[0-9: -]{19} - - a factory reset \(con-reset\), cut short, was finished at this start: the record starts again$' "$D/console/audit.log" || fail "the finish is not in the record: $(cat "$D/console/audit.log" 2>&1)"
# A finished reset is finished once: settings made since stay.
echo new > "$D/console/users.json"; nextstart; [ "$(cat "$D/console/users.json")" = new ] || fail "a later start reset the unit again"
# The users alone: cut anywhere, the old users or none, and never the old users' rights alone.
i=1
while cardfill; cutrun $i "$tool" -y users; do
    nextstart; [ -e "$D/console/users.json" ] || [ ! -e "$D/console/user-rights.json" ] || fail "users, cut $i: the old users' rights stay for new users of those names"
    [ -e "$D/console/users.json" ] || [ ! -e "$D/console/ldap-kept.json" ] || fail "users, cut $i: the old users' SSH keys from LDAP stay for new users"
    [ -e "$D/console/tls-key.pem" ] && [ -e "$D/console/aaa.json" ] || fail "users, cut $i: more than the users went"
    i=$((i + 1)); [ $i -lt 50 ] || break
done
# Settings made again on their partition: once the new ones are mounted, a cut is finished by
# the next start.
layout "$NEW"; mkdir -p "$T/fpga"; echo jam > "$T/fpga/multi1_rev1.jam"
i=1 seen=no
while rm -rf "$D" "$T/newkey"; mkdir "$D"; : > "$T/mounts"; cutrun $i "$tool" -y; do
    echo "/dev/sda2 $D ext4 rw 0 0" > "$T/mounts"; begun=no; [ ! -d "$D/console.reset" ] || begun=yes seen=yes
    nextstart
    [ ! -e "$D/console.reset" ] || fail "made again, cut $i: not finished"
    [ $begun = no ] || [ "$(cat "$D/ssh/ssh_host_ed25519_key" 2> /dev/null)" = NEWKEY ] || fail "made again, cut $i: no new host key"
    [ $begun = no ] || [ -e "$T/newkey" ] || fail "made again, cut $i: the master key is still the old one"
    i=$((i + 1)); [ $i -lt 100 ] || break
done
[ $seen = yes ] && [ ! -e "$D/console.reset" ] && [ -e "$D/fpga/multi1_rev1.jam" ] || fail "made again: $(ls -A "$D")"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
