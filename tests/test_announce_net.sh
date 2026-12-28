#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-announce (LLDP and CDP sent once) on real sockets, in network and mount namespaces of its
# own: what it sends, read by tcpdump and by con-neighbours; what rights it keeps; that it gets
# no frame (tests/announce_net.py). As root by sudo -n; on the build VM only (never on a
# workstation). Some 25 s. test_announce_net.sh PROGRAM CON-NEIGHBOURS [RUNNER] (qemu-arm, for the
# unit's own program). TCPDUMP is the tcpdump, if it is not in the PATH.
set -u
prog=$(readlink -f "${1:?con-announce}") listener=$(readlink -f "${2:?con-neighbours}")
here=$(dirname "$(readlink -f "$0")")
W=$(mktemp -d)
trap 'sudo -n rm -rf "${W:?}"' EXIT
chmod 755 "$W"
mkdir "$W/dir" "$W/empty"
cat > "$W/shim.c" << 'EOS'
/* write() that stays: what the program is by then can be looked at. */
#include <stddef.h>
#include <sys/types.h>
ssize_t write(int fd, const void *p, size_t n)
{
	(void)fd, (void)p;
	for (volatile int go = 1; go;)
		;
	return (ssize_t)n;
}
EOS
cc -shared -fPIC -o "$W/shim.so" "$W/shim.c" || exit 1
cat > "$W/in.sh" << EOS
set -e
mount --make-rprivate /
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o size=256k,nr_inodes=32,mode=0750 tmpfs "$W/dir"
chown nobody "$W/dir"
chown root:root "$W/empty"
chmod 555 "$W/empty"
ip link set lo up
TCPDUMP="${TCPDUMP:-tcpdump}" NEIGH_RUNNER="${3:-}" python3 -I -B "$here/announce_net.py" "$prog" "$W/empty" "$listener" "$W/dir" "$W/shim.so"
EOS
# In a pid namespace too: when this ends, however it ends, the kernel ends every program it started.
timeout 200 sudo -n unshare -n -m -p -f --kill-child sh "$W/in.sh" || { echo "test_announce_net.sh: FAIL"; exit 1; }
echo PASS
