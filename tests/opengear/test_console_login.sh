#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Who gets in at the serial console (owner, 2026-12-24: root with its own password, never with
# the factory one): the image's own login (BusyBox), PAM modules and shell under qemu-user, in a
# chroot of a copy of the target tree with this tree's pam.d/login and securetty over it, on a
# terminal that is /dev/ttyAM0 there. The account files are those of each state the unit can be
# in, made by the image's last build step (post-fakeroot.sh) and by this tree's con-consoled as
# S70console and console-sync call it; no service runs: the login never asks one.
#
# And what the console service is told of each (pam_con_console, built here with the tree's
# compiler): a BusyBox whose login stays for the logout is needed, the tree's own or BUSYBOX.
#
# Nothing of the unit's start is run, and nothing listens: it has mount, network and process
# namespaces of its own, and one of users where there is newuidmap (else sudo -n).
#
# Usage: test_console_login.sh [OUT] [BUSYBOX]   (default /srv/slc16/out-opengear and its own)
set -eu
if [ "${1:-}" != --inside ]; then
    out=${1:-/srv/slc16/out-opengear}
    [ -x "$out/target/bin/busybox" ] || { echo "FAIL: no $out/target (make opengear-build)"; exit 1; }
    grep -q '^flags:.*F' /proc/sys/fs/binfmt_misc/qemu-arm 2> /dev/null || { echo "FAIL: needs a binfmt_misc entry for qemu-arm, flag F"; exit 1; }
    ns="unshare -mnp --fork --kill-child --mount-proc --propagation private"
    if unshare -Urmnp --fork --map-auto true 2> /dev/null; then
        run="$ns -Ur --map-auto"
    elif sudo -n true 2> /dev/null; then # (no newuidmap here: the logins need more than one uid)
        run="sudo -n $ns"
    else
        echo "FAIL: needs newuidmap (user namespaces), or sudo -n"
        exit 1
    fi
    # shellcheck disable=SC2086  # run is a command and its arguments
    exec timeout -k 5 1200 $run sh "$0" --inside "$out" "${2:-}"
fi
out=$2
busybox=${3:-}
[ -n "$busybox" ] || cat "$out"/build/busybox-*/.config | grep -qx 'CONFIG_LOGIN_SESSION_AS_CHILD=y' ||
    { echo "FAIL: the tree's BusyBox was built without LOGIN_SESSION_AS_CHILD (make busybox-reconfigure, or give one)"; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
board=$repo/br-external/board/opengear-im42xx
W=$(mktemp -d /tmp/console-login.XXXXXX)
trap 'umount -R "$W/t/etc/accounts" "$W/t/proc" "$W/t/dev/null" 2> /dev/null || :; find "${W:?}" -xdev -delete' EXIT
chmod 755 "$W"
make -s -C "$repo/console-c" BUILD="$W/build" -j"$(nproc)" "$W/build/con-consoled" > "$W/make.log" 2>&1 || { cat "$W/make.log"; exit 1; }

T=$W/t
mkdir "$T"
(cd "$out/target" && tar cf - --exclude=./lib/modules --exclude=./usr/share/con-ng .) | tar xf - -C "$T"
cp "$board/rootfs-overlay/etc/pam.d/login" "$T/etc/pam.d/login"
cp "$board/rootfs-overlay/etc/securetty" "$T/etc/securetty"
[ -z "$busybox" ] || cp "$busybox" "$T/bin/busybox"
"$out"/host/bin/arm-linux-gcc -Os -Wall -Wextra -Werror -fPIC -shared -o "$T/usr/lib/security/pam_con_console.so" \
    "$repo/br-external/package/con-ng-pam/src/console/pam_con_console.c" -lpam
cp "$board/rootfs-overlay/usr/lib/con-ng/ports-shell" "$T/usr/lib/con-ng/ports-shell"
# the accounts as Buildroot has them before its last step, then that step
rm -f "$T/etc/passwd" "$T/etc/group" "$T/etc/shadow"
printf '%s\n' root:x:0:0:root:/root:/bin/sh 'consoled:x:101:102:con-ng console service:/:/bin/false' > "$T/etc/passwd"
printf '%s\n' root:x:0: wheel:x:10:root dialout:x:18:consoled console:x:102: > "$T/etc/group"
printf '%s:*:::::::\n' root consoled > "$T/etc/shadow"
chmod 600 "$T/etc/shadow"
sh "$board/post-fakeroot.sh" "$T"
mkdir -p "$T/proc" "$T/dev" "$T/var/empty" "$T/run/con-ng"
echo "the notice" > "$T/run/con-ng/notice"
mount --rbind /proc "$T/proc"
: > "$T/dev/null"
mount --bind /dev/null "$T/dev/null"
python3 -I "$here/console_login.py" "$W" "$W/build/con-consoled"
