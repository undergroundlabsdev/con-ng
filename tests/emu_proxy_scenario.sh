#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The systems reached through a TCP port of the unit, with an SLC image made with PROXY=1, on a MIPS32
# release 1 kernel in emulation: tests/webproxy_unit's parts, unit.sh watching. It shows above all that the
# sandbox (seccomp) lets con-proxydial's children do their work on a real MIPS kernel.
#
# Usage: emu_proxy_scenario.sh OUT_DIR EMU_KERNEL WORK_DIR [PART...]
#
# OLD: an openssl of this machine that can do SSL 3, RC4 and 3DES (see check.py). On the build VM; it takes a
# quarter of an hour. Prints "scenario ok" or the first thing that went wrong.
set -eu

[ $# -ge 3 ] || { echo "usage: $0 OUT_DIR EMU_KERNEL WORK_DIR [PART...]" >&2; exit 2; }
out=$1 kernel=$2 work=$3
shift 3
repo=$(cd "$(dirname "$0")/.." && pwd)
images=$out/images
die() { echo "scenario FAILED: $*"; exit 1; }
H=$out/host/sbin

mkdir -p "$work"
sh "$repo/tools/emu-login-images.sh" "$images" "$work" "$out/host/bin" || die "could not make the copies with a console login"
rm -f "$work/hostkey" "$work/hostkey.pub"
ssh-keygen -q -t ed25519 -N "" -C "" -f "$work/hostkey"
printf 'not the design\n' > "$work/fake.jam"
card=$work/proxy.img
DEBUGFS=$H/debugfs E2FSCK=$H/e2fsck RESIZE2FS=$H/resize2fs MKE2FS=$H/mke2fs SFDISK=${SFDISK:-/usr/sbin/sfdisk} \
    sh "$repo/tools/make-card.sh" "$card" --rootfs "$work/emu-rootfs.squashfs" --kernel "$images/uImage-uncompressed" --fpga "$work/fake.jam" \
    --hostkey "$work/hostkey" > /dev/null || die "could not make the card"
# unit.sh as a disk of its own, whole blocks of it
{ cat "$repo/tests/webproxy_unit/unit.sh"; head -c 1048576 /dev/zero | tr '\0' '\n'; } | head -c 1048576 > "$work/unit.disk"

ssh=$((20000 + $$ % 9000)) web=$((30000 + $$ % 9000)) first=$((40000 + $$ % 9000))
forward=""
for i in 0 1 2 3 4 5 6 7; do forward="$forward --forward $((first + i)):$((first + i))"; done
export UNIT_PASSWORD="${UNIT_PASSWORD:-admin}" UNIT_NEW_PASSWORD="made-up-Passw0rd-1"
check="python3 -B $repo/tests/webproxy_unit/check.py --make slc --device 10.0.2.2 --listen 127.0.0.1 --forwarded --ports $first ${OLD:+--old $OLD} 127.0.0.1:$web"
cat > "$work/proxy.script" <<EOS
!login
> [ -x /usr/libexec/con-ng/con-proxydial ] && echo there | sed 's/^/the programs: /'
< the programs: there
> cat /dev/sdb > /tmp/unit.sh; (sh /tmp/unit.sh watch 100000 > /tmp/watch 2>&1 & echo \$! > /tmp/watch.pid)
> i=0; while [ \$i -lt 180 ] && ! { [ -S /run/con-ng/console/attach.sock ] && ip -4 addr show eth0 | grep -q inet && netstat -ltn | grep -q ':443 '; }; do sleep 1; i=\$((i+1)); done; echo "waited \$i"
!host $check --first-password $* > $work/check.txt 2>&1
> kill \$(cat /tmp/watch.pid); sleep 3; cat /tmp/watch
< available memory:
> grep -c ' [1-9][0-9]* times in their sandbox' /tmp/watch | sed 's/^/watch saw the sandbox: /'
< watch saw the sandbox: 1
> (sh /tmp/unit.sh hang > /tmp/hang 2>&1 &)
!host UNIT_PASSWORD=\$UNIT_NEW_PASSWORD $check hang > $work/hang.txt 2>&1
> sleep 2; cat /tmp/hang
? ok: child
? ok: it was ended after
EOS
rc=0
python3 -I "$repo/tools/emu-boot.py" "$kernel" "$work/emu-rootfs.cpio" "$work/proxy.log" 2400 --user emu --disk "$card" --source "$work/unit.disk" \
    --ssh-port $ssh --forward $web:443 $forward --append x15.bank=2 --script "$work/proxy.script" || rc=1
cat "$work/check.txt" "$work/hang.txt" 2> /dev/null || :
sed -n '/^available memory/,/^the logs/p' "$work/proxy.log" | tr -d '\r'
rm -f "$card" "$work/unit.disk"
[ $rc = 0 ] || die "the systems' ports (log: $work/proxy.log)"
echo "scenario ok"
