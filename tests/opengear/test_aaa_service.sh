#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Logins through con-consoled itself and its helpers, on the build VM, 127.0.0.1 only: the web
# UI's and the PAM socket's, with a RADIUS server (aaa-interop/service.py's) that answers, says
# no, is silent, and is back; and the event loop's delay while the silent one is waited for;
# then with a master key that cannot be read just now: no login by the unit's own password.
# con-consoled runs in a user and mount namespace of its own, where /usr/lib/con-ng holds the
# helpers: nothing is installed.
#
# Usage: test_aaa_service.sh BUILD   (console-c's build folder: con-consoled, con-aaa, con-aaa-tls, con-key)
set -eu
build=$(cd "${1:?usage: test_aaa_service.sh BUILD}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
web=$here/../../console/internal
# in memory: the service syncs its files to the disk on its loop, and what is measured here is
# not a busy build machine's disk
if [ -w /dev/shm ]; then W=$(mktemp -d -p /dev/shm); else W=$(mktemp -d); fi
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/lib/con-ng" "$W/sbin" "$W/web" "$W/state"
chmod 700 "$W/state"
cp "$build/con-aaa" "$build/con-aaa-tls" "$W/lib/con-ng/"
cp "$build/con-key" "$W/sbin/"
cp -R "$web/web/static" "$web/web/templates" "$web/webterm/term" "$W/web/"
echo 0123456789abcdef > "$W/web/templates/assets-version"
export W BUILD="$build" HERE="$here"
unshare --user --map-root-user --mount --pid --fork --kill-child sh -euc '
    mount -t overlay overlay -o "lowerdir=$W/lib:/usr/lib" /usr/lib
    mount -t overlay overlay -o "lowerdir=$W/sbin:/usr/sbin" /usr/sbin
    mount -t tmpfs tmpfs /run
    mount -t proc proc /proc
    exec python3 -I "$HERE/aaa-interop/service.py" "$BUILD/con-consoled" "$W"'
