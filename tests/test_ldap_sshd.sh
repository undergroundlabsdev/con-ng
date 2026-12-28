#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Logins with LDAP through this machine's sshd with the unit's configuration for the device ports,
# pam_slc.so, con-consoled and con-aaa-tls, against a directory of the tests' own: keys from the
# directory, passwords, the administrator who always has the unit's own, an outage, the service
# stopped. On the build VM, as root (sudo -n) in mount, pid and network namespaces of its own:
# nothing is installed, and nothing listens outside them. Takes about five minutes.
#
# Usage: test_ldap_sshd.sh CON-CONSOLED CON-AAA-TLS AAA.TEST PAM_INCLUDE
#   (con-consoled built with the tag ldap; aaa.test: go test -c ./internal/aaa)
set -eu
[ $# = 4 ] || { echo "usage: test_ldap_sshd.sh CON-CONSOLED CON-AAA-TLS AAA.TEST PAM_INCLUDE" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
ext=$here/../br-external
etc=$ext/board/con-ng/rootfs-overlay/etc
W=$(mktemp -d -p /dev/shm)
trap 'sudo -n rm -rf "$W"' EXIT
chmod 755 "$W"
mkdir -p "$W/state" "$W/pam.d" "$W/base" "$W/inc" "$W/dir"
chmod 700 "$W/state"
cp "$1" "$W/con-consoled"
cp "$2" "$W/con-aaa-tls"
cp "$3" "$W/aaa.test"
ln -s "$(realpath "$4")/security" "$W/inc/security"
${CC:-gcc} -shared -fPIC -O2 -Wall -I"$W/inc" -o "$W/pam_slc.so" -Wl,-z,defs \
    "$ext/package/con-ng-pam/src/pam_slc.c" "$ext/package/con-ng-pam/src/recovery.c" "$ext/package/con-ng-pam/src/tries.c" -lcrypt -l:libpam.so.0
sed "/^#/!s|pam_slc.so|$W/pam_slc.so socket=$W/state/pam.sock|" "$etc/pam.d/sshd" > "$W/pam.d/sshd"
for k in key own one two; do ssh-keygen -q -t ed25519 -N '' -C '' -f "$W/$k"; done
echo "PasswordAuthentication yes" > "$W/passwords.conf"
echo "notice" > "$W/notice"
sed -e "s|^HostKey .*|HostKey $W/key|" -e "s|/run/con-ng/sshd-|$W/|" -e "s|^Banner .*|Banner $W/notice|" \
    -e '/^ForceCommand /d' "$etc/ssh/sshd_config_ports" > "$W/ports_config"
grep -v '^wheel:\|^console:' /etc/group > "$W/base/group"
printf '%s\n' "console:x:2900:" "wheel:x:2910:root" >> "$W/base/group"
cp /etc/passwd "$W/base/passwd"
echo "root:*:19000::::::" > "$W/base/shadow"
sudo -n env W="$W" HERE="$here" unshare --mount --pid --net --fork --kill-child sh -euc '
    mount -t proc proc /proc
    chown -R root:root "$W/state" "$W/base" "$W/dir" "$W/key" "$W/own" "$W/one" "$W/two"
    mount --bind "$W/pam.d" /etc/pam.d
    mount -t tmpfs -o mode=755 tmpfs /run
    mkdir -p /run/sshd /run/con-ng/console /run/con-ng/accounts
    ip link set lo up
    exec python3 -I -B "$HERE/ldap_sshd.py" "$W"'
