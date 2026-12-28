#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Logins from outside, end to end, with TACACS+ or RADIUS servers that refuse, answer late or are
# silent, on the build VM: this machine's sshd with the Opengear's two configurations (port 22;
# the device ports through ssh-gate), the image's lighttpd (under qemu-user) with the Opengear's
# configuration, pam_slc.so, con-consoled and its helpers. It runs as root (sudo -n) in mount,
# pid and network namespaces of its own: nothing is installed, and nothing listens outside them.
# aaa-interop/logins.py has the parts:
#   silent    the unit's own password over SSH while every server is silent, with the most time
#             the page lets them take
#   hangup    a client that closes its sending half, or resets, while its login is decided: the
#             server's answer decides all the same (web through lighttpd and straight, port 22,
#             device ports)
#   restart   con-consoled is away (killed), with and without an outside check set: passwords on
#             port 22 and a device port, keys, root at the serial console (pam.d/login)
#   sources   how many of port 22's places one address, or one IPv6 network, can hold
#
# Usage: test_aaa_logins.sh BUILD OUT [PART...]   (console-c's build folder; Buildroot's output)
#   GRACE   another LoginGraceTime, to see what it does
set -eu
usage="usage: test_aaa_logins.sh BUILD OUT [PART...]"
build=$(cd "${1:?$usage}" && pwd)
out=$(cd "${2:?$usage}" && pwd)
shift 2
[ $# -gt 0 ] || set -- silent hangup sources restart
inc=$out/staging/usr/include
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
overlay=$root/br-external/board/opengear-im42xx/rootfs-overlay
etc=$overlay/etc
W=$(mktemp -d -p /dev/shm)
trap 'sudo -n rm -rf "${W:?}"' EXIT
mkdir -p "$W/lib/con-ng" "$W/web" "$W/pam.d" "$W/ssh"
chmod 755 "$W"
cp "$build/con-aaa" "$build/con-aaa-tls" "$W/lib/con-ng/"
cp "$build/con-consoled" "$W/"
cp -R "$root/console/internal/web/static" "$root/console/internal/web/templates" "$root/console/internal/webterm/term" "$W/web/"
echo 0123456789abcdef > "$W/web/templates/assets-version"
mkdir "$W/inc"
ln -s "$inc/security" "$W/inc/security"
${CC:-gcc} -shared -fPIC -O2 -Wall -I"$W/inc" -o "$W/pam_slc.so" -Wl,-z,defs \
    "$root/br-external/package/con-ng-pam/src/pam_slc.c" "$root/br-external/package/con-ng-pam/src/recovery.c" \
    "$root/br-external/package/con-ng-pam/src/tries.c" \
    -lcrypt -l:libpam.so.0
sed "/^#/!s|pam_slc.so|$W/pam_slc.so socket=/run/con-ng/state/pam.sock|" "$etc/pam.d/sshd" > "$W/pam.d/sshd"
cp "$etc/pam.d/login" "$W/pam.d/login" # the serial console's, as it is
cp "$etc/securetty" /etc/passwd "$W/"
own=$(openssl passwd -6 default)
{ printf '%s\n' "root:$own:19000::::::" "recovery:$own:19000::::::"; sed '/^root:/d; /^recovery:/d; s/^\([^:]*\):.*/\1:*:19000::::::/' /etc/passwd; } > "$W/shadow"
ssh-keygen -q -t ed25519 -N '' -f "$W/key"
echo "PasswordAuthentication yes" > "$W/passwords.conf"
echo "notice" > "$W/notice"
conf() {
    sed -e "s|^HostKey .*|HostKey $W/key|" -e "s|^PidFile .*|PidFile $W/sshd.pid|" \
    -e "s|/run/con-ng/sshd-passwords.conf|$W/passwords.conf|" -e "s|/run/con-ng/sshd-crypto.conf|$W/crypto.conf|" \
    -e "s|^Banner .*|Banner $W/notice|" ${GRACE:+-e "s|^LoginGraceTime .*|LoginGraceTime $GRACE|"} \
        "$etc/ssh/$1" > "$W/ssh/$1"
}
conf sshd_config
conf sshd_config_ports
cp "$overlay/usr/lib/con-ng/ssh-gate" "$W/ssh-gate"
# lighttpd: the image's, its configuration with only the web files' folder, the log, the account
# (none here) and the build's assets.conf changed
T=$out/target
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && "$c" -shared -fPIC -o "$W/novdso.so" "$here/qemu-no-vdso.c" && break; done
sed -e "s|/usr/share/con-ng/web|$T/usr/share/con-ng/web|g" -e "/^server.username\|^server.groupname/d" \
    -e "/include .*assets/d" -e "s|^server.errorlog-use-syslog = .*|server.errorlog = \"$W/lighttpd.log\"|" \
    "$etc/lighttpd/lighttpd.conf" > "$W/lighttpd.conf"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3 -sha384 -subj /CN=unit -addext subjectAltName=DNS:unit \
    -keyout "$W/k.pem" -out "$W/c.pem" 2> /dev/null
cat "$W/k.pem" "$W/c.pem" > "$W/pem"
for part; do
    echo "== $part"
    P=$W/part-$part
    mkdir -m 700 "$P"
    sudo -n env W="$W" P="$P" HERE="$here" T="$T" PART="$part" unshare --mount --pid --net --fork --kill-child sh -euc '
        mount -t proc proc /proc
        mount -t overlay overlay -o "lowerdir=$W/lib:/usr/lib" /usr/lib
        mount --bind "$W/pam.d" /etc/pam.d
        mount --bind "$W/ssh" /etc/ssh
        chown 0:0 "$W/shadow" "$W/passwd"
        mount --bind "$W/passwd" /etc/passwd
        chmod 600 "$W/shadow"
        mount --bind "$W/shadow" /etc/shadow
        mount --bind "$W/securetty" /etc/securetty # (Debian has one too)
        mount -t tmpfs -o mode=755 tmpfs /run
        mkdir -p /run/sshd /run/con-ng/tls /run/con-ng/web /run/con-ng/accounts
        mkdir -m 700 /run/con-ng/state
        cp "$W/pem" /run/con-ng/tls/pem
        echo yes > /run/con-ng/accounts/ssh-passwords
        ip link set lo up
        /usr/sbin/sshd -t -f /etc/ssh/sshd_config
        exec python3 -I -B "$HERE/aaa-interop/logins.py" "$W" "$P" "$T" "$PART"'
done
