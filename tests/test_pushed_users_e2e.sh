#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The users that mothership gives a unit, end to end, for either make: the real mothership, con-uplink
# and con-consoled, root's half (console-sync's own functions, which write the accounts and end the
# sessions of who is gone), pam_slc.so, this machine's sshd with the unit's two configurations and the
# serial console's PAM. On the build VM, as root (sudo -n), in mount, pid and network namespaces of its
# own: nothing is installed, and nothing listens outside them. pushed_users_e2e.py has the parts.
#
# Usage: test_pushed_users_e2e.sh go|c UNIT MOTHERSHIP PAM_INCLUDE
#   UNIT        a folder with con-consoled, con-uplink and con-attach, built for this machine
#               (c: and con-aaa, con-aaa-tls)
#   MOTHERSHIP  the program
#   PAM_INCLUDE a folder with security/pam_modules.h
#   OLD=unit or OLD=mothership: that side is from before the users; then only that nothing comes of it
#   MANY=N: with N more people, and the memory that the service then has
set -eu
usage="usage: test_pushed_users_e2e.sh go|c UNIT MOTHERSHIP PAM_INCLUDE"
make=${1:?$usage}
unit=$(cd "${2:?$usage}" && pwd)
ms=$(realpath "${3:?$usage}")
inc=$(cd "${4:?$usage}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
ext=$here/../br-external
slc=$ext/board/con-ng/rootfs-overlay
case "$make" in
go) overlay=$slc sshd_conf=$ext/package/openssh-lean/sshd_config ;;
c) overlay=$ext/board/opengear-im42xx/rootfs-overlay sshd_conf=$overlay/etc/ssh/sshd_config ;;
*) echo "$usage"; exit 1 ;;
esac
W=$(mktemp -d -p /dev/shm pushed-e2e.XXXXXX)
trap 'sudo -n rm -rf "${W:?}"' EXIT
chmod 755 "$W"
mkdir -p "$W/base" "$W/etc/pam.d" "$W/sbin" "$W/lib/con-ng" "$W/inc" "$W/web"
cp "$unit/con-consoled" "$unit/con-attach" "$W/"
cp "$unit/con-uplink" "$W/" # goes to /usr/bin, as in the images: the service looks for its helper there
cp "$ms" "$W/mothership"
cp "$overlay/usr/lib/con-ng/ports-shell" "$W/lib/con-ng/" # ordinary users' shell
[ "$make" = go ] || cp "$unit/con-aaa" "$unit/con-aaa-tls" "$W/lib/con-ng/"
cp -R "$here/../console/internal/web/static" "$here/../console/internal/web/templates" "$here/../console/internal/webterm/term" "$W/web/"
echo 0123456789abcdef > "$W/web/templates/assets-version"
ln -s "$inc/security" "$W/inc/security"
src=$ext/package/con-ng-pam/src
${CC:-gcc} -shared -fPIC -O2 -Wall -I"$W/inc" -o "$W/pam_slc.so" -Wl,-z,defs "$src/pam_slc.c" "$src/recovery.c" "$src/tries.c" -lcrypt -l:libpam.so.0
for f in "$overlay"/etc/pam.d/*; do
    sed "/^#/!s|pam_slc.so|$W/pam_slc.so socket=/run/con-ng/state/pam.sock|; /pam_con_console.so/d" "$f" > "$W/etc/pam.d/${f##*/}"
done
cp "$overlay/etc/securetty" "$W/etc/"
ssh-keygen -q -t ed25519 -N '' -C hostkey -f "$W/hostkey"
echo notice > "$W/notice"
conf() { # FROM TO [sed's arguments]
    from=$1 to=$2; shift 2
    sed -e "s|^HostKey .*|HostKey $W/hostkey|" -e "s|^Banner .*|Banner $W/notice|" -e "s|^PidFile .*|PidFile $W/sshd.pid|" "$@" "$from" > "$to"
}
conf "$sshd_conf" "$W/sshd_config" -e 's|^Port 22$|Port 2222|'
conf "$overlay/etc/ssh/sshd_config_ports" "$W/ports_config" -e '/^ForceCommand /d'
grep -E '^(root|sshd):' /etc/passwd > "$W/base/passwd"
echo 'uplink:x:104:104::/:/bin/false' >> "$W/base/passwd"
printf 'root:x:0:\nwheel:x:10:root\nuplink:x:104:\nconsole:x:1000:\nnogroup:x:65534:\ntty:x:5:\n' > "$W/base/group"
printf 'root:*:::::::\nsshd:*:::::::\nuplink:*:::::::\n' > "$W/base/shadow"
# console-sync's own functions, which need nothing else of it
for f in plain rootfield accounts_now lost users; do
    sed -n "/^$f() {.*}\$/p; /^$f() {\$/,/^}/p" "$overlay/usr/lib/con-ng/console-sync"
done > "$W/sync-functions"
[ "$(grep -c '() {' "$W/sync-functions")" = 5 ] || { echo "FAIL: console-sync's functions"; exit 1; }
sudo -n env W="$W" HERE="$here" MAKE="$make" OLD="${OLD:-}" MANY="${MANY:-}" timeout -k 5 900 unshare --mount --pid --net --fork --kill-child --propagation private sh -euc '
    mount -t proc proc /proc
    ip link set lo up
    mount -t tmpfs -o mode=755 tmpfs /run
    # sshd notes each login there: not in this machine'"'"'s, and not on a disk whose load a login would wait for
    mount -t tmpfs -o mode=755 tmpfs /var/log
    touch /var/log/wtmp /var/log/lastlog
    mkdir -p /run/sshd /run/con-ng/accounts "$W/up/e" "$W/up/ew" "$W/up/s" "$W/up/sw"
    chown -R root:root "$W"
    mount -t overlay overlay -o "lowerdir=/etc,upperdir=$W/up/e,workdir=$W/up/ew" /etc
    mount -t overlay overlay -o "lowerdir=$W/sbin:/usr/sbin" /usr/sbin
    mount -t overlay overlay -o "lowerdir=$W/lib:/usr/lib" /usr/lib
    mkdir -p /run/bin && cp "$W/con-attach" "$W/con-uplink" /run/bin/ && mount -t overlay overlay -o "lowerdir=/run/bin:/usr/bin" /usr/bin
    cp "$W"/etc/pam.d/* /etc/pam.d/
    cp "$W/etc/securetty" /etc/securetty
    mkdir /etc/accounts
    exec python3 -I -B "$HERE/pushed_users_e2e.py" "$W" "$MAKE" "$OLD"'
