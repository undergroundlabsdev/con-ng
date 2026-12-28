#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copy the workstation's Go to out/go-patched and apply the con-ng crypto/tls
# patch (the same one Buildroot's go-src gets). Go builds its standard library
# from source, so the copy needs no rebuild.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
dest=$root/out/go-patched
patch=$root/br-external/board/con-ng/patches/go-src/0003-crypto-tls-TLS-1.3-suites-from-Config.CipherSuites.patch
goroot=$(go env GOROOT)
ver=$(go env GOVERSION)
if [ -x "$dest/bin/go" ] && [ "$(GOROOT=$dest "$dest/bin/go" env GOVERSION)" = "$ver" ] \
	&& [ -f "$dest/.con-ng-patched" ] && cmp -s "$patch" "$dest/.con-ng-patched"; then
	echo "go-patched: up to date ($ver)"
	exit 0
fi
tmp=$(mktemp -d "$root/out.go-patched.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$root/out"
cp -a "$goroot/." "$tmp/"
# Buildroot's own Go has the patch already. (--batch would guess, and take it out again or find it where it is not.)
if (cd "$tmp" && patch -p1 --force --dry-run -R < "$patch" > /dev/null); then
	echo "go-patched: this Go has the patch already"
elif (cd "$tmp" && patch -p1 --batch --forward --dry-run < "$patch" > /dev/null); then
	(cd "$tmp" && patch -p1 --batch --forward < "$patch" > /dev/null)
else
	echo "go-patched: the patch does not apply cleanly to $ver" >&2
	exit 1
fi
cp "$patch" "$tmp/.con-ng-patched"
old=$(mktemp -d "$root/out.go-patched-old.XXXXXX")
[ ! -e "$dest" ] || mv "$dest" "$old/prev"
mv "$tmp" "$dest"
rm -rf "$old"
trap - EXIT
echo "go-patched: $ver patched in $dest"
