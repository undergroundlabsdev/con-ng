#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-neighbours (LLDP and CDP) on real sockets, in network and mount namespaces of its own: what
# it hears, sends and does not send, what rights it keeps, a flood (tests/neighbours_net.py); and
# that it stays off with too little memory. As root by sudo -n; on the build VM only (never on a
# workstation). About two minutes. test_neighbours.sh PROGRAM [RUNNER] (qemu-mipsel). TCPDUMP is
# the tcpdump that reads what was sent, if it is not in the PATH.
set -u
prog=$(readlink -f "${1:?the program}")
here=$(dirname "$(readlink -f "$0")")
W=$(mktemp -d)
trap 'sudo -n rm -rf "${W:?}"' EXIT
chmod 755 "$W"
mkdir "$W/dir"
cat > "$W/in.sh" <<EOS
set -e
mount --make-rprivate /
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=256k,nr_inodes=32,mode=0750 tmpfs "$W/dir"
chown nobody "$W/dir"
ip link set lo up
rc=0
TCPDUMP="${TCPDUMP:-tcpdump}" NEIGH_RUNNER="${2:-}" python3 -I -B "$here/neighbours_net.py" "$prog" "$W/dir" || rc=1
cat "$W/log"
${2:-} "$prog" memory && echo "ok: memory enough" || { echo "FAIL: this machine has memory enough"; rc=1; }
sed 's/^MemTotal:.*/MemTotal:          59000 kB/' /proc/meminfo > "$W/meminfo"
mount --bind "$W/meminfo" /proc/meminfo
for a in memory "-user nobody -dir $W/dir -listen eth0"; do
    got=0
    ${2:-} "$prog" \$a 2> "$W/said" || got=\$?
    if [ \$got = 3 ] && grep -q 'too little memory' "$W/said"; then echo "ok: 64 MB: stays off (\$a)"
    else echo "FAIL: 64 MB: exit \$got (\$a)"; rc=1; fi
done
exit \$rc
EOS
# In a pid namespace too: when this ends, however it ends, the kernel ends every program it started.
timeout 400 sudo -n unshare -n -m -p -f --kill-child sh "$W/in.sh" || { echo "test_neighbours.sh: FAIL"; exit 1; }
echo PASS
