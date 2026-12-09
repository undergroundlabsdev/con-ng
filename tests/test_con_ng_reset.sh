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
for c in mke2fs umount; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
printf '#!/bin/sh\necho "mount $*" >> "%s/calls"\nfor a in "$@"; do last=$a; done; mkdir -p "$last"\n' "$T" > "$T/bin/mount"
# ssh-keygen -q -t ed25519 -N "" -f FILE: a new key, NEWKEY.
printf '#!/bin/sh\necho "ssh-keygen $*" >> "%s/calls"\nfor a in "$@"; do f=$a; done\necho NEWKEY > "$f"; echo NEWPUB > "$f.pub"\n' "$T" > "$T/bin/ssh-keygen"
chmod +x "$T/bin/"*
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
layout "$NEW"; mkdir -p "$T/fs"; echo "/dev/sda2 $T/fs ext2 rw 0 0" > "$T/mounts"
mkdir -p "$T/fpga"; echo jam > "$T/fpga/multi1_rev1.jam"; echo jam0 > "$T/fpga/multi1_rev0.jam"
oldkey() { mkdir -p "$T/fs/ssh"; echo OLDKEY > "$T/fs/ssh/ssh_host_ed25519_key"; echo OLDPUB > "$T/fs/ssh/ssh_host_ed25519_key.pub"; }
# Mothership's files: the enrolment (con-uplink's) and the unit's policy for it (design 4.3:
# a full factory reset removes them; a unit handed on must not carry another site's link).
MSHIP="mothership.json mothership-ca.pem mothership-key.pem mothership-cert.pem mothership-db.json mothership-tags.json mothership-policy.json"
fill() { oldkey; for f in users.json ports.json network.json network.good.json network.confirm audit.log audit.log.1 tls-key.pem tls-cert.pem notice.txt tls-key.pem.prev tls-cert.pem.prev \
        $MSHIP; do echo x > "$T/state/$f"; done
    echo x > "$T/root/network.good.json"; echo x > "$T/root/root.hash"; : > "$T/calls"; }
run() { printf '%s\n' "$1" | PATH="$T/bin:$PATH" CON_NG_STATE_DIR="$T/state" CON_NG_S70="$T/bin/S70console" \
    CON_NG_SYSFS="$T/sys" CON_NG_MOUNTS="$T/mounts" CON_NG_STATE_MNT="$T/fs" CON_NG_STATE_P2="$T/p2" \
    CON_NG_FPGA_LOCAL="$T/fpga/multi1_rev1.jam" CON_NG_TMPMNT="$T/tmpmnt" \
    CON_NG_NET_GOOD="$T/root/network.good.json" CON_NG_ROOT_HASH="$T/root/root.hash" sh "$tool" $2 > "$T/out" 2>&1; }

fill; run no ""
[ "$(ls "$T/state" | wc -l)" = 19 ] || fail "not confirmed: something was removed"
grep -q '^reboot\|^S70' "$T/calls" && fail "not confirmed: something was done"
fill; mkdir -p "$T/root/net-good"; echo x > "$T/root/net-good/interfaces"; run reset ""
[ -z "$(ls "$T/state")" ] || fail "a full reset kept: $(ls "$T/state" | tr '\n' ' ')"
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
fill; run reset users
[ "$(LC_ALL=C ls "$T/state" | tr '\n' ' ')" = "audit.log audit.log.1 mothership-ca.pem mothership-cert.pem mothership-db.json mothership-key.pem mothership-policy.json mothership-tags.json mothership.json network.confirm network.good.json network.json notice.txt ports.json tls-cert.pem tls-cert.pem.prev tls-key.pem tls-key.pem.prev " ] ||
    fail "a users reset removed more than the users: $(ls "$T/state" | tr '\n' ' ')"
grep -q '^S70console restart' "$T/calls" || fail "a users reset did not start the service again"
[ "$(cat "$T/fs/ssh/ssh_host_ed25519_key" 2>/dev/null)" = OLDKEY ] || fail "a users reset changed the SSH host key"
grep -q '^reboot' "$T/calls" && fail "a users reset restarted the unit"
fill; run "" "-y"
[ -z "$(ls "$T/state")" ] || fail "-y: not reset"
fill; run reset nonsense
grep -q 'usage' "$T/out" || fail "an unknown argument: no usage"
[ "$(ls "$T/state" | wc -l)" = 19 ] || fail "an unknown argument: something was removed"
# A state that cannot be mounted (damaged past e2fsck's repair): on the new layout, where
# partition 2 is the state's own (told by the partition table, not by the partition's own
# label, which may be what is damaged), a factory reset makes it again, empty, with the FPGA
# design file for the copy in RAM. On the old layout partition 2 is the stock /www: never.
fill; : > "$T/mounts"; run reset ""
grep -qx "mke2fs -q -F -b 1024 -L con-ng-state -m 0 $T/p2" "$T/calls" || fail "unmountable state, new layout: not made again: $(cat "$T/calls")"
grep -q "^mount -t ext2 $T/p2 $T/tmpmnt" "$T/calls" || fail "unmountable state: the new one not mounted to put the FPGA file on"
[ -f "$T/tmpmnt/fpga/multi1_rev1.jam" ] || fail "unmountable state: the FPGA file not put on the new state"
[ -f "$T/tmpmnt/fpga/multi1_rev0.jam" ] || fail "unmountable state: the rev0 design (handoff 008) not put on the new state"
[ "$(cat "$T/tmpmnt/ssh/ssh_host_ed25519_key" 2>/dev/null)" = NEWKEY ] || fail "unmountable state: no new SSH host key on the new state"
# The installer's 512 MB layout: partition 2 is the state's own there too.
layout "1 32 131040
2 131072 661504
3 792576 32768
5 825376 131040
6 956448 32768"; fill; : > "$T/mounts"; rm -rf "$T/tmpmnt"; run reset ""
grep -qx "mke2fs -q -F -b 1024 -L con-ng-state -m 0 $T/p2" "$T/calls" || fail "unmountable state, 512 MB layout: not made again: $(cat "$T/out")"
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
layout "$NEW"; echo "/dev/sda2 $T/fs ext2 rw 0 0" > "$T/mounts"
fill; run reset ""
grep -q '^mke2fs' "$T/calls" && fail "a mounted state: made again"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
