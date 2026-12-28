#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# make-patch.sh VERSION IMAGES-DIR OUT-DIR
# The stock firmware update package that starts the con-ng installer:
#   OUT/con-ng-slc-installer-VERSION.tgz     (one directory of the same name: pre-update.sh, the
#                                         installer's uImage, slc-bootsel, MD5SUMS)
#   OUT/con-ng-slc-installer-VERSION.md5     the package's MD5, the stock update's "key"
# The stock update removes /www/NAME* before it fetches a package, so the name is long and
# plain: letters, digits, dots and dashes only.
set -eu
[ $# = 3 ] || { echo "usage: make-patch.sh VERSION IMAGES-DIR OUT-DIR" >&2; exit 2; }
version=$1 images=$2 out=$3
case "$version" in ''|*[!A-Za-z0-9.-]*) echo "make-patch.sh: bad version '$version'" >&2; exit 2 ;; esac
here=$(cd "$(dirname "$0")/.." && pwd)
name=con-ng-slc-installer-$version
for f in uImage slc-bootsel; do [ -s "$images/$f" ] || { echo "make-patch.sh: no $images/$f" >&2; exit 1; }; done
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir "$work/$name"
install -m 0755 "$here/patch/pre-update.sh" "$work/$name/pre-update.sh"
install -m 0644 "$images/uImage" "$work/$name/installer.uImage"
install -m 0755 "$images/slc-bootsel" "$work/$name/slc-bootsel"
(cd "$work/$name" && md5sum installer.uImage slc-bootsel pre-update.sh > MD5SUMS)
mkdir -p "$out"
tar -C "$work" --owner=0 --group=0 --numeric-owner --mtime=@0 --sort=name -cf - "$name" | gzip -9 -n > "$out/$name.tgz"
md5sum < "$out/$name.tgz" | cut -c1-32 > "$out/$name.md5"
echo "$out/$name.tgz ($(wc -c < "$out/$name.tgz") bytes), key $(cat "$out/$name.md5")"
