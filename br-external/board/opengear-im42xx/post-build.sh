#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Buildroot runs this on the finished root filesystem tree, before the images are made.
# $1 is the tree. The SLC's (board/con-ng/post-build.sh), without its card banks' old
# names, the old commands' links and the FPGA design file.
#
# /etc/con-ng-root marks a root filesystem as this project's, and holds one line: the
# version (the file VERSION) and the first 12 digits of the commit it was built from.
set -eu

target=${1:?target directory}
commit_file=$(dirname "$0")/../../../.deployed-commit
commit=unknown
[ ! -s "$commit_file" ] || commit=$(head -c 12 "$commit_file")
read -r version < "$(dirname "$0")/../../../VERSION"
case "$version" in '' | *[!0-9A-Za-z.-]*) echo "post-build: the file VERSION holds no version" >&2; exit 1 ;; esac
echo "$version $commit" > "$target/etc/con-ng-root"
chmod 644 "$target/etc/con-ng-root"

# The SSH server ignores a key file that others could write.
mkdir -p "$target/root/.ssh"
chmod 700 "$target/root" "$target/root/.ssh"
if [ -f "$target/root/.ssh/authorized_keys" ]; then chmod 600 "$target/root/.ssh/authorized_keys"; fi

# The log daemons' stop also holds for one that has died.
sh "$(dirname "$0")/../logger-stop.sh" "$target"

# Where the console service's state lives.
mkdir -p "$target/var/lib/con-ng"

# lighttpd's package installs its own S50lighttpd, which would start it before its TLS pair
# is there; S60lighttpd (the overlay's) makes the pair and starts it.
rm -f "$target/etc/init.d/S50lighttpd"

# What the packages install and this unit never uses goes: its files are all in its 48 MB of
# RAM. One script for each kind (post-build.d, in the order of their names), each of which can
# be taken out alone; tests/opengear/smoke.d has a check for each.
for f in "$(dirname "$0")"/post-build.d/*.sh; do
    if [ -f "$f" ]; then sh "$f" "$target"; fi
done
