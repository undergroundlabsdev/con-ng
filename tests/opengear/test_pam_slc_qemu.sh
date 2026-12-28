#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The image's pam_slc.so against console-c's PAM socket server, on the build VM: a small
# caller (pam_slc_check.c) linked with the image's libpam and console-c's modules, cross-built
# with the image's compiler, runs under qemu-user as an ARM922T (`qemu-arm -cpu ti925t`) and
# asks libpam as the SSH server does; the server answers through the module's socket.
#
# Usage: test_pam_slc_qemu.sh [OUT]   (OUT is Buildroot's output tree; default
#                                      /srv/slc16/out-opengear)
#
# Run as root, or by a user with `sudo -n`, the server's "root only" check is the kernel's
# (SO_PEERCRED); otherwise the caller tells the server the peer is root, and says so.
set -eu

out=${1:-/srv/slc16/out-opengear}
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../../console-c" && pwd)
target=$out/target
module=$target/usr/lib/security/pam_slc.so
QEMU=${QEMU:-qemu-arm}

target_cc=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && target_cc=$c && break; done
if [ -z "$target_cc" ]; then
    echo "FAIL: no target compiler in $out/host/bin (build the image: make opengear-build)"
    exit 1
fi
[ -f "$module" ] || { echo "FAIL: no $module (build the image: make opengear-build)"; exit 1; }
command -v "$QEMU" > /dev/null 2>&1 || { echo "FAIL: no $QEMU"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "$work" in *[[:space:]]*) echo "FAIL: the temporary directory has a space: $work"; exit 1 ;; esac

novdso=$work/qemu-no-vdso.so
"$target_cc" -Wall -Wextra -Werror -shared -fPIC -o "$novdso" "$here/qemu-no-vdso.c"

echo "== building console-c and pam_slc_check with ${target_cc##*/}"
make -s -C "$src" BUILD="$work/build" CC="$target_cc" all
objs=$(find "$work/build/src" "$work/build/third_party" -name '*.o' ! -name main.o ! -name con-attach.o ! -name con-second.o ! -name uplink-files.o | sort)
for o in ldapcfg ldapfilter ber; do [ ! -f "$work/build/aaa/$o.o" ] || objs="$objs $work/build/aaa/$o.o"; done # LDAP's setting
# shellcheck disable=SC2086  # objs is a list of files
"$target_cc" -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -I"$src/src" \
    -o "$work/pam_slc_check" "$here/pam_slc_check.c" $objs -lpam -lcrypt -lz -lm -pthread

mkdir -p "$work/run/pam.d"
runner=
if [ "$(id -u)" != 0 ] && sudo -n true 2> /dev/null; then
    runner="sudo -n"
fi
echo "== pam_slc_check under $QEMU -cpu ti925t${runner:+ (with sudo)}"
# shellcheck disable=SC2086  # runner is a command and its arguments, or nothing
$runner "$QEMU" -cpu ti925t -L "$target" -E LD_PRELOAD="$novdso" \
    "$work/pam_slc_check" "$work/run" "$module"
