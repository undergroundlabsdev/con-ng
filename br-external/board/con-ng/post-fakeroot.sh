#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot runs this inside fakeroot on each image's copy of the tree, after the users are
# made. $1 is the tree.
#
# The account files move to /etc/accounts, and /etc/passwd, group and shadow become links
# into it. On the unit the console service's start lays a directory holding the same files
# plus the service's users over /etc/accounts (a bind mount, S70console); if that never
# happens, these stay in force, and in them root takes no password ("*": root's SSH key
# still works; root never logs in at a terminal, /etc/securetty). A copy is kept in
# /usr/share/con-ng/accounts-base: what the service's users are added to.
set -eu
t=${1:?tree}
mkdir -p "$t/etc/accounts" "$t/usr/share/con-ng/accounts-base"
if [ ! -L "$t/etc/shadow" ]; then
    sed -i 's/^root:[^:]*:/root:*:/' "$t/etc/shadow"
fi
for f in passwd group shadow; do
    if [ ! -L "$t/etc/$f" ]; then
        mv "$t/etc/$f" "$t/etc/accounts/$f"
        ln -s "accounts/$f" "$t/etc/$f"
    fi
    cp -p "$t/etc/accounts/$f" "$t/usr/share/con-ng/accounts-base/$f"
done
chmod 0755 "$t/etc/accounts"
