#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# This tree's OpenSSH server for the machine it is run on, for its tests (ssh_flood.py): the
# package's source with the package's patches, which must apply as they are; without PAM.
# Usage: patched-sshd.sh TARBALL DIR   (makes DIR/sshd, sshd-session, sshd-auth; about a minute, 60 MB)
set -eu
package=$(cd "$(dirname "$0")/../br-external/package/openssh-lean" && pwd)
tarball=$1 dir=$2
sum=$(cat "$tarball" "$package"/*.patch "$0" | sha256sum)
[ "$sum" != "$(cat "$dir/made" 2> /dev/null)" ] || exit 0
want=$(sed -n 's/^sha256  \([0-9a-f]*\)  openssh-.*/\1/p' "$package/openssh-lean.hash")
[ "$(sha256sum < "$tarball")" = "$want  -" ] || { echo "patched-sshd: $tarball is not the package's"; exit 1; }
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
rm -rf "$dir/src" "$dir/made"
mkdir "$dir/src"
tar xzf "$tarball" -C "$dir/src" --strip-components=1
cd "$dir/src"
for p in "$package"/*.patch; do patch -s -p1 -F0 < "$p"; done
{ ./configure --without-openssl --without-zlib --without-pam --disable-pkcs11 --disable-security-key \
    --with-privsep-path=/var/empty --libexecdir="$dir" CFLAGS="-O1 -g -Wall ${CFLAGS:-}" LDFLAGS="${LDFLAGS:-}" &&
    make -j"$(nproc)" sshd sshd-session sshd-auth; } > "$dir/log" 2>&1 || { tail -n 30 "$dir/log"; exit 1; }
cp sshd sshd-session sshd-auth "$dir/"
cd / && rm -rf "$dir/src"
echo "$sum" > "$dir/made"
