#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot runs this on the finished root filesystem tree, before the images are made.
# $1 is the tree.
#
# /etc/con-ng-root marks a system image as this project's. The system switches to its
# bank's system partition (1 or 5) only when that file is there (usr/lib/con-ng/choose-root),
# which is what keeps it from starting the vendor's old system. (What keeps it from starting
# a half-written image is con-update, which writes the first block last.) It holds one
# line: the version (the file VERSION) and the first 12 digits of the commit the tree was built from.
set -eu

target=${1:?target directory}
commit_file=$(dirname "$0")/../../../.deployed-commit
commit=unknown
[ ! -s "$commit_file" ] || commit=$(head -c 12 "$commit_file")
read -r version < "$(dirname "$0")/../../../VERSION"
case "$version" in '' | *[!0-9A-Za-z.-]*) echo "post-build: the file VERSION holds no version" >&2; exit 1 ;; esac
echo "$version $commit" > "$target/etc/con-ng-root"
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

# The log daemons' stop also holds for one that has died.
sh "$(dirname "$0")/../logger-stop.sh" "$target"

# Where the console service's state filesystem is mounted (usr/lib/con-ng/console-state).
mkdir -p "$target/var/lib/con-ng"

# A public release: no stock FPGA design file (the installer puts the unit's own copy on
# the settings partition, fpga/, where fpga-load looks; nothing is ever written into a
# system image) and no development key. The kernel's copy of the system is made from this
# tree, so neither is in the kernel either. The file's directory goes with it: only a
# development build, which carries the file in its image, has it.
if grep -q '^BR2_CON_NG_PUBLIC_RELEASE=y' "${BR2_CONFIG:-/nonexistent}" 2>/dev/null; then
    rm -f "$target/usr/share/con-ng/fpga/multi1_rev1.jam" "$target/root/.ssh/authorized_keys"
    rmdir "$target/usr/share/con-ng/fpga" 2>/dev/null || true
fi

# Buildroot's seedrng script keeps its seed in /var/lib/seedrng, which is read-only here: it kept nothing and said so
# at every start and stop. The kernel's generator fills by itself.
rm -f "$target/etc/init.d/S01seedrng"
