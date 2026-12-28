#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# A break (~B), SysRq and hang-up over SSH on both makes, end to end: see ssh_signals.py. On the
# build VM, as a user who may use sudo -n; about three minutes and 300 MB in a temporary folder.
# Usage: test_ssh_signals.sh TARBALL   (openssh-lean's source; GO: the Go to build with)
set -eu
cd "$(dirname "$0")/.."
[ $# = 1 ] || { echo "usage: test_ssh_signals.sh TARBALL"; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/ssh-signals.XXXXXX")
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
sh tests/patched-sshd.sh "$1" "$work/sshd"
(cd console && CGO_ENABLED=0 "${GO:-go}" build -o "$work/" ./cmd/con-consoled ./cmd/con-attach)
make -s -C console-c BUILD="$work/c" "$work/c/con-consoled" "$work/c/con-attach" > /dev/null
gcc -shared -fPIC -O1 -Wall -o "$work/shim.so" tests/ssh_signals_shim.c
rc=0
run() {
    sudo -n unshare -n -m --propagation private env SIGNALS_NOT_net="$(readlink /proc/self/ns/net)" SIGNALS_NOT_mnt="$(readlink /proc/self/ns/mnt)" \
        timeout 600 python3 -I tests/ssh_signals.py "$@" || rc=1
}
run go "$work/sshd" "$work/con-consoled" "$work/con-attach"
run c "$work/sshd" "$work/c/con-consoled" "$work/c/con-attach" "$work/shim.so"
exit $rc
