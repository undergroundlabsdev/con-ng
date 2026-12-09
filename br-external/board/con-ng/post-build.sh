#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot runs this on the finished root filesystem tree, before the images are made.
# $1 is the tree.
#
# /etc/con-ng-root marks a root filesystem as this project's. The system switches to
# partition 5 of the card only when that file is there (usr/lib/con-ng/choose-root), which is
# what keeps it from starting the vendor's old bank 2 system. (What keeps it from starting
# a half-written image is con-update, which writes the first block last.) It holds the
# commit the tree was built from.
set -eu

target=${1:?target directory}
commit_file=$(dirname "$0")/../../../.deployed-commit
if [ -f "$commit_file" ]; then
    cat "$commit_file" > "$target/etc/con-ng-root"
else
    echo unknown > "$target/etc/con-ng-root"
fi
chmod 644 "$target/etc/con-ng-root"
# The marker under its names of before the renames too (slc-ng to 0.1.0-test10, slc16
# before): an older system's slc-update and choose-root know only those, and must take this
# system as theirs (an update from one).
cp "$target/etc/con-ng-root" "$target/etc/slc-ng-root"
cp "$target/etc/con-ng-root" "$target/etc/slc16-root"

# The commands' names of before the rename (slc-update...), kept for a while as links, for
# people's habits and scripts, and the acme.sh hook copied to their machines (slc-cert).
for c in update net users cert crypto logcard reset settings consoled; do
    ln -sfn "con-$c" "$target/usr/sbin/slc-$c"
done
ln -sfn con-attach "$target/usr/bin/slc-attach"

# The development key (rootfs-overlay/root/.ssh/authorized_keys, where there is one: the
# public tree has none): the SSH server ignores a key file that others could write.
mkdir -p "$target/root/.ssh"
chmod 700 "$target/root" "$target/root/.ssh"
if [ -f "$target/root/.ssh/authorized_keys" ]; then chmod 600 "$target/root/.ssh/authorized_keys"; fi

# Where the console service's state filesystem is mounted (usr/lib/con-ng/console-state).
mkdir -p "$target/var/lib/con-ng"

# A public release: no stock FPGA design file (the installer adds the unit's own copy to
# each bank) and no development key. The kernel's copy of the system is made from this
# tree, so neither is in the kernel either.
if grep -q '^BR2_CON_NG_PUBLIC_RELEASE=y' "${BR2_CONFIG:-/nonexistent}" 2>/dev/null; then
    rm -f "$target/usr/share/con-ng/fpga/multi1_rev1.jam" "$target/root/.ssh/authorized_keys"
fi
# The design file's directory is there in every image, with the file or without it (the
# public tree does not have it): the installer writes the unit's own copy into it.
mkdir -p "$target/usr/share/con-ng/fpga"

