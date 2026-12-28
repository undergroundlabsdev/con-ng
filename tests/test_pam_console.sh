#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# pam_con_console.so (con-ng-pam), which tells the console service of the serial console's
# logins: built for this machine and run through both makes' own pam.d/login, as BusyBox
# login calls PAM, in a mount namespace with accounts of its own (as root, by sudo -n). On the
# build VM: it listens on a socket in its own folder.
#
# Usage: test_pam_console.sh [OUT]   (a Buildroot output tree, for libpam's headers)
set -u
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || exec sudo -n sh "$0" "$@"
    W=$(mktemp -d /var/tmp/pam-console.XXXXXX) || exit 1
    trap 'find "${W:?}" -xdev -delete 2> /dev/null; [ ! -e "$W" ] || echo "left: $W"' EXIT
    chmod 755 "$W"
    here=$(cd "$(dirname "$0")" && pwd) || exit 1
    inc=$(ls -d "${1:-/srv/slc16/out}"/host/*/sysroot/usr/include/security /usr/include/security 2> /dev/null | head -n 1)
    mkdir "$W/inc" && ln -s "$inc" "$W/inc/security"
    gcc -Wall -Wextra -Werror -O2 -fPIC -shared -I"$W/inc" -o "$W/pam_con_console.so" \
        "$here/../br-external/package/con-ng-pam/src/console/pam_con_console.c" -l:libpam.so.0 || exit 1
    gcc -Wall -Wextra -Werror -O2 -I"$W/inc" -o "$W/login" "$here/pam_console_login.c" -l:libpam.so.0 || exit 1
    timeout -k 5 300 unshare --net --mount --pid --fork --kill-child --propagation private sh "$0" --inside "$W"
    exit $?
fi
W=$2
here=$(cd "$(dirname "$0")" && pwd)
grep -v '^alice:' /etc/passwd > "$W/passwd"; echo 'alice:x:2000:2000::/:/bin/sh' >> "$W/passwd"
grep -v '^alice:' /etc/shadow > "$W/shadow"; chmod 600 "$W/shadow"
echo "alice:$(openssl passwd -6 "alice's word"):20000:0:99999:7:::" >> "$W/shadow"
echo ttyAM0 > "$W/securetty"
mount --bind "$W/passwd" /etc/passwd && mount --bind "$W/shadow" /etc/shadow || exit 1
[ -e /etc/securetty ] || { mkdir "$W/up" "$W/work" && mount -t overlay overlay -o lowerdir=/etc,upperdir="$W/up",workdir="$W/work" /etc && : > /etc/securetty && mount --bind "$W/passwd" /etc/passwd && mount --bind "$W/shadow" /etc/shadow; } || exit 1
mount --bind "$W/securetty" /etc/securetty || exit 1
python3 -I "$here/pam_console.py" "$W" "$here/.."
