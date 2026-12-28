#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot runs this inside fakeroot on each image's copy of the tree, after the users are
# made. $1 is the tree.
#
# As on the SLC (board/con-ng/post-fakeroot.sh): the account files move to /etc/accounts,
# and /etc/passwd, group and shadow become links into it, so that the console service can
# lay its own copy (these files plus its users) over /etc/accounts at start. Until it does,
# these stay in force, and in them root takes no password ("*": no password login; an SSH
# key still works). A copy is kept in /usr/share/con-ng/accounts-base: what the service's
# users are added to (root, the store's uid 0, takes the store's password there).
set -eu
t=${1:?tree}
mkdir -p "$t/etc/accounts" "$t/usr/share/con-ng/accounts-base"
if [ ! -L "$t/etc/shadow" ]; then
    sed -i 's/^root:[^:]*:/root:*:/' "$t/etc/shadow"
fi
# Root is the Opengear's administrator, a console user (con-consoled's store holds it, uid
# 0): the base names it in wheel, as Buildroot's group file does, and this keeps it so.
if [ ! -L "$t/etc/group" ]; then
    grep -q '^wheel:' "$t/etc/group" || echo 'wheel:x:10:root' >> "$t/etc/group"
    if ! grep -q '^wheel:[^:]*:[^:]*:\(.*,\)\{0,1\}root\(,.*\)\{0,1\}$' "$t/etc/group"; then
        sed -i '/^wheel:/{s/:$/:root/;t;s/$/,root/}' "$t/etc/group"
    fi
fi
for f in passwd group shadow; do
    if [ ! -L "$t/etc/$f" ]; then
        mv "$t/etc/$f" "$t/etc/accounts/$f"
        ln -s "accounts/$f" "$t/etc/$f"
    fi
    cp -p "$t/etc/accounts/$f" "$t/usr/share/con-ng/accounts-base/$f"
done
chmod 0755 "$t/etc/accounts"

# The mark that the whole image was unpacked: the last file of image.bin's archive
# (imagebin/order-cpio.py), the same text as /etc/con-ng-root, which is among the first.
# S00second looks for it.
cp "$t/etc/con-ng-root" "$t/var/zz-end-of-image"
chmod 0644 "$t/var/zz-end-of-image"
