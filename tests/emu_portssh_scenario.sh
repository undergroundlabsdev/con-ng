#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# SSH to a device port and to a defined system, through inetd, ssh-gate and the image's own
# sshd, in emulation (check A58).
#
# Usage: emu_portssh_scenario.sh OUT_DIR EMU_KERNEL WORK_DIR
#
# Makes a card with tools/make-card.sh (this build's system, a SquashFS image, on both
# banks; the host key on the settings, as on every unit since 2026-12-09: the image carries
# none) and boots bank 2 in QEMU. The emulated machine has no device ports: its own first
# serial port stands in for port 1. On the unit an ordinary user is made, with an SSH key,
# port 1 and the system NET-A; there is no ports.json, as on a unit whose ports were never
# set. Then, from the host, each login checked against the host key put on the settings:
#   1. port 22 answers with that key;
#   2. TCP port 3001, as the user: con-attach on device port 1;
#   3. console-sync makes a listener for the new system, with no ports.json;
#   4. TCP port 3101, as the user: con-attach on NET-A;
#   5. with the path S50sshd leaves gone, port 1 still answers with the key;
# and the key on the settings is still root's alone (0600).
# Prints "scenario ok" or the first thing that went wrong.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 OUT_DIR EMU_KERNEL WORK_DIR" >&2; exit 2; }
out=$1 kernel=$2 work=$3
repo=$(cd "$(dirname "$0")/.." && pwd)
images=$out/images
die() { echo "scenario FAILED: $*"; exit 1; }
H=$out/host/sbin

mkdir -p "$work"
sh "$repo/tools/emu-login-images.sh" "$images" "$work" "$out/host/bin" || die "could not make the copies with a console login"
rootfs=$work/emu-rootfs.squashfs cpio=$work/emu-rootfs.cpio
"$out/host/bin/unsquashfs" -l "$rootfs" 2> /dev/null | grep -q '/etc/ssh/ssh_host_' && die "the system image carries a host key"

rm -f "$work/hostkey" "$work/hostkey.pub" "$work/key" "$work/key.pub"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$work/hostkey"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$work/key"
pub=$(cut -d' ' -f1,2 "$work/key.pub")
printf 'not the design\n' > "$work/fake.jam"
card=$work/portssh.img
DEBUGFS=$H/debugfs E2FSCK=$H/e2fsck RESIZE2FS=$H/resize2fs MKE2FS=$H/mke2fs SFDISK=${SFDISK:-/usr/sbin/sfdisk} \
    sh "$repo/tools/make-card.sh" "$card" --rootfs "$rootfs" --kernel "$images/uImage-uncompressed" --fpga "$work/fake.jam" \
    --hostkey "$work/hostkey" > /dev/null || die "could not make the card"

port=$((20000 + $$ % 10000)) p1=$((30000 + $$ % 10000)) sys=$((40000 + $$ % 10000))
for p in $port $p1 $sys; do echo "[127.0.0.1]:$p $(cut -d' ' -f1,2 "$work/hostkey.pub")"; done > "$work/known_hosts"
opts="-i $work/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$work/known_hosts -o ConnectTimeout=60"
# try NAME TCP-PORT TEXT: a login as the user, held open 20 s; TEXT must be in what it shows.
# Tried again only when the login came through and the console service was too slow to answer
# con-attach (10 s): an emulated unit on a busy machine's disk.
cat > "$work/try.sh" <<EOS
for i in 1 2 3 4; do
    sleep 20 | timeout 90 ssh -tt -p "\$2" $opts ops@127.0.0.1 > "$work/\$1.txt" 2>&1
    grep -q "no answer from the console service" "$work/\$1.txt" || break
    echo "\$1: the console service did not answer in time (try \$i)"
done
grep -qF "\$3" "$work/\$1.txt" || { echo "\$1: what ssh showed:"; cat "$work/\$1.txt"; exit 1; }
EOS
users='{"users":[{"name":"ops","hash":"*","role":"user","uid":2000,"keys":["'$pub'"],"ports":[1],"systems":{"101":"use"}}],"next_uid":2001}'
# The console service again, and wait until it answers (in emulation it takes a while).
restart='/etc/init.d/S70console restart > /dev/null 2>&1; i=0; while [ $i -lt 180 ] && ! { [ -S /run/con-ng/console/attach.sock ] && [ -s /run/con-ng/accounts/keys/ops ]; }; do sleep 1; i=$((i+1)); done; sleep 3'
systems='{"systems":[{"n":101,"name":"lab-switch","host":"127.0.0.1","tcp_port":9,"username":"netops","ssh_off":false,"algorithms":{}}]}'

# Expected texts are never part of the command typed before them (the console echoes it).
S=/var/lib/con-ng/console
cat > "$work/portssh.script" <<EOS
!login
? init: root filesystem: card
> grep ' / ' /proc/mounts
< /dev/sda5 / squashfs ro
> ls /etc/ssh/ssh_host_ed25519_key 2>/dev/null | wc -l | sed 's/^/keys in the image: /'
< keys in the image: 0
> ln -s ttyS0 /dev/ttyM0
> echo '$users' > $S/users.json; chown consoled $S/users.json; chmod 600 $S/users.json
> $restart
> [ -S /run/con-ng/console/attach.sock ] && echo up | sed 's/^/console service: /' || grep consoled /var/log/messages | tail -5
< console service: up
> grep -c '^ops:' /etc/passwd | sed 's/^/accounts: /'
< accounts: 1
> ls $S/ports.json 2>/dev/null | wc -l | sed 's/^/port settings: /'
< port settings: 0
> i=0; while [ \$i -lt 60 ] && ! ip -4 addr show eth0 | grep -q inet; do sleep 1; i=\$((i+1)); done; echo "addresses: \$(ip -4 addr show eth0 | grep -c inet)"
< addresses: 1
!host ssh-keyscan -T 60 -t ed25519 -p $port 127.0.0.1 2>/dev/null | grep -qF "\$(cut -d' ' -f2 $work/hostkey.pub)"
!host sh $work/try.sh port1 $p1 '[port 1: '
> echo '$systems' > $S/systems.json; chown consoled $S/systems.json; chmod 600 $S/systems.json; i=0; while [ \$i -lt 120 ] && ! grep -q 'ssh-gate 101\$' /run/con-ng/inetd.conf; do sleep 1; i=\$((i+1)); done; sleep 2
> grep -c 'ssh-gate 101\$' /run/con-ng/inetd.conf | sed 's/^/listeners for the system: /'
< listeners for the system: 1
> $restart
!host sh $work/try.sh system $sys '[NET-A: lab-switch.'
> mv /run/con-ng/sshd-hostkey /run/con-ng/sshd-hostkey.away
!host sh $work/try.sh nopath $p1 '[port 1: '
> ls -ln /var/lib/con-ng/ssh/ssh_host_ed25519_key | cut -d' ' -f1 | sed 's/^/the key: /'
< the key: -rw-------
EOS
python3 -I "$repo/tools/emu-boot.py" "$kernel" "$cpio" "$work/portssh.log" 900 --user emu \
    --disk "$card" --ssh-port $port --forward $p1:3001 --forward $sys:3101 --append x15.bank=2 --script "$work/portssh.script" ||
    die "SSH to the ports (log: $work/portssh.log)"
rm -f "$card"
echo "scenario ok"
