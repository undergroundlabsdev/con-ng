#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The unit's own password over SSH while every TACACS+ or RADIUS server is silent, on a device
# port and on port 22: this machine's sshd with the unit's two configurations (their
# LoginGraceTime above all), pam_slc.so and con-consoled, on the build VM, as root (sudo -n) in
# mount, pid and network namespaces of its own: nothing is installed, and nothing listens
# outside them. And what a login does while con-consoled is away (killed), with and without an
# outside check set: passwords, keys, the serial console's login. Takes about seven minutes. `make aaa-sshd` builds what it needs and runs it.
#
# Usage: test_aaa_sshd.sh CON-CONSOLED PAM_INCLUDE   (built for this machine; a folder with
#                                                     security/pam_modules.h)
#   GRACE   another LoginGraceTime for the device ports, to see what it does
set -eu
bin=$(realpath "${1:?usage: test_aaa_sshd.sh CON-CONSOLED PAM_INCLUDE}")
inc=$(cd "${2:?usage: test_aaa_sshd.sh CON-CONSOLED PAM_INCLUDE}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
ext=$here/../br-external
etc=$ext/board/con-ng/rootfs-overlay/etc
W=$(mktemp -d -p /dev/shm)
trap 'sudo -n rm -rf "$W"' EXIT
chmod 755 "$W"
mkdir -p "$W/state" "$W/pam.d" "$W/etc" "$W/inc"
chmod 700 "$W/state"
cp "$bin" "$W/con-consoled"
ln -s "$inc/security" "$W/inc/security"
${CC:-gcc} -shared -fPIC -O2 -Wall -I"$W/inc" -o "$W/pam_slc.so" -Wl,-z,defs \
    "$ext/package/con-ng-pam/src/pam_slc.c" "$ext/package/con-ng-pam/src/recovery.c" "$ext/package/con-ng-pam/src/tries.c" -lcrypt -l:libpam.so.0
sed "/^#/!s|pam_slc.so|$W/pam_slc.so socket=$W/state/pam.sock|" "$etc/pam.d/sshd" > "$W/pam.d/sshd"
cp "$etc/pam.d/login" "$W/pam.d/login" # the serial console's, as it is
cp "$etc/securetty" "$W/"
ssh-keygen -q -t ed25519 -N '' -f "$W/key"
echo "PasswordAuthentication yes" > "$W/passwords.conf"
echo "notice" > "$W/notice"
conf() { # FROM TO [sed's arguments]
    from=$1 to=$2; shift 2
    sed -e "s|^HostKey .*|HostKey $W/key|" -e "s|/run/con-ng/sshd-|$W/|" -e "s|^Banner .*|Banner $W/notice|" "$@" "$from" > "$to"
}
conf "$ext/package/openssh-lean/sshd_config" "$W/sshd_config" -e "s|^Port 22\$|Port 2222|" -e "s|^PidFile .*|PidFile $W/sshd.pid|"
conf "$etc/ssh/sshd_config_ports" "$W/ports_config" -e '/^ForceCommand /d' ${GRACE:+-e "s|^LoginGraceTime .*|LoginGraceTime $GRACE|"}
for f in passwd group; do cp "/etc/$f" "$W/etc/$f"; done
printf '%s\n' "amy:x:2901:2900::/:/bin/sh" "bob:x:2902:2900::/:/bin/sh" >> "$W/etc/passwd"
sed -i '/^wheel:/d; /^console:/d' "$W/etc/group"
printf '%s\n' "console:x:2900:" "wheel:x:2910:amy" >> "$W/etc/group"
own=$(openssl passwd -6 "own password") # as con-consoled accounts writes them out
printf '%s\n' "root:*:19000::::::" "amy:$own:19000::::::" "bob:$own:19000::::::" "recovery:$own:19000::::::" > "$W/etc/shadow"
sudo -n env W="$W" HERE="$here" unshare --mount --pid --net --fork --kill-child sh -euc '
    mount -t proc proc /proc
    chown -R root:root "$W/state" "$W/etc" "$W/key"
    for f in pam.d; do mount --bind "$W/$f" /etc/$f; done
    for f in passwd group shadow; do mount --bind "$W/etc/$f" /etc/$f; done
    mount --bind "$W/securetty" /etc/securetty # (Debian has one too)
    mount -t tmpfs -o mode=755 tmpfs /run
    mkdir -p /run/sshd
    ip link set lo up
    /usr/sbin/sshd -t -f "$W/sshd_config"
    /usr/sbin/sshd -t -f "$W/ports_config" -h "$W/key" # the key given as ssh-gate does
    exec python3 -I -B "$HERE/aaa_sshd.py" "$W"'
