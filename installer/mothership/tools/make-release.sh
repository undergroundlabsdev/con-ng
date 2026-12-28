#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make a mothership release: a package and a signed manifest.
#
# Usage: make-release.sh VERSION BINARY SERVICE-FILE COMMIT SERIAL OUT-DIR SIGNING-KEY
#
#   VERSION      letters, digits, . and -, starting with a letter or digit (as install.sh asks);
#                BINARY's `version` must print "mothership VERSION"
#   BINARY       the mothership binary (linux-amd64), built with `make mothership-build
#                MOTHERSHIP_VERSION=VERSION`
#   SERVICE-FILE the systemd unit (console/cmd/mothership/mothership.service)
#   COMMIT       the commit the binary is built from: 40 lower-case hex digits
#   SERIAL       the commit's time in seconds (git show -s --format=%ct COMMIT): digits only; it
#                is the modification time of the package's files and the manifest's serial.
#                COMMIT must be in this repository and SERIAL its time; for tests only,
#                CON_NG_RELEASE_SERIAL_ANY=1 skips that check
#   OUT-DIR      the release goes into OUT-DIR/VERSION (refused if it is there already: a
#                version is never made twice)
#   SIGNING-KEY  the Ed25519 private key (PEM), kept outside the repository
#
# The release: con-ng-mothership-VERSION-linux-amd64.tar.gz (mothership 0755, mothership.service
# 0644, LICENSE 0644, in that order, owner 0:0, time SERIAL, gzip without name or time: the same
# inputs give the same bytes), `manifest`, and `manifest.sig` (its Ed25519 signature, hex):
#
#   con-ng-mothership-release 1
#   version VERSION
#   commit COMMIT
#   serial SERIAL
#   package linux-amd64 NAME SIZE SHA256
#
# The signature is checked with the public half of SIGNING-KEY before the release is kept.
set -eu
# hex_to_bin HEX: the bytes of HEX on standard output (as install.sh turns them back).
hex_to_bin() {
    _h=$1 _e=
    while [ -n "$_h" ]; do
        _r=${_h#??}
        _v=$((0x${_h%"$_r"}))
        _e="$_e\\$((_v / 64))$((_v / 8 % 8))$((_v % 8))"
        _h=$_r
    done
    printf "$_e"
}
ver=${1:?version} bin=${2:?binary} svc=${3:?service file} commit=${4:?commit} serial=${5:?serial} out=${6:?out dir} key=${7:?signing key}
case "$ver" in *[!A-Za-z0-9.-]*|''|[!A-Za-z0-9]*) echo "make-release: version $ver: letters, digits, . and -, starting with a letter or digit" >&2; exit 2 ;; esac
case "$serial" in *[!0-9]*|'') echo "make-release: serial $serial: digits only" >&2; exit 2 ;; esac
case "$commit" in *[!0-9a-f]*) echo "make-release: commit $commit: 40 lower-case hex digits" >&2; exit 2 ;; esac
[ "${#commit}" = 40 ] || { echo "make-release: commit $commit: 40 lower-case hex digits" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
if [ "${CON_NG_RELEASE_SERIAL_ANY:-}" != 1 ]; then
    git -C "$here" cat-file -e "$commit^{commit}" 2>/dev/null ||
        { echo "make-release: commit $commit is not in this repository" >&2; exit 1; }
    ct=$(git -C "$here" show -s --format=%ct "$commit") ||
        { echo "make-release: cannot read the time of commit $commit" >&2; exit 1; }
    [ "$serial" = "$ct" ] ||
        { echo "make-release: serial $serial is not the time of commit $commit ($ct)" >&2; exit 1; }
fi
lic=$here/../../../LICENSE
[ -r "$lic" ] || { echo "make-release: no LICENSE at $lic" >&2; exit 1; }
[ -f "$bin" ] && [ -x "$bin" ] || { echo "make-release: $bin is not an executable file" >&2; exit 1; }
[ -r "$svc" ] || { echo "make-release: cannot read $svc" >&2; exit 1; }
[ -r "$key" ] || { echo "make-release: cannot read the key $key" >&2; exit 1; }
got=$("$bin" version) || got=
[ "$got" = "mothership $ver" ] ||
    { echo "make-release: $bin says \"$got\", not \"mothership $ver\"" >&2; exit 1; }
R=$out/$ver
[ -e "$R" ] && { echo "make-release: $R exists: a version is made once" >&2; exit 1; }
pkg=con-ng-mothership-$ver-linux-amd64.tar.gz
mkdir -p "$R.part"
trap 'rm -rf "$R.part"' EXIT
mkdir "$R.part/stage"
cp "$bin" "$R.part/stage/mothership"
cp "$svc" "$R.part/stage/mothership.service"
cp "$lic" "$R.part/stage/LICENSE"
chmod 0755 "$R.part/stage/mothership"
chmod 0644 "$R.part/stage/mothership.service" "$R.part/stage/LICENSE"
tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$serial" -C "$R.part/stage" \
    -cf - mothership mothership.service LICENSE | gzip -n > "$R.part/$pkg"
rm -rf "$R.part/stage"
{
    echo "con-ng-mothership-release 1"
    echo "version $ver"
    echo "commit $commit"
    echo "serial $serial"
    echo "package linux-amd64 $pkg $(wc -c < "$R.part/$pkg" | tr -d ' ') $(sha256sum < "$R.part/$pkg" | cut -d' ' -f1)"
} > "$R.part/manifest"
openssl pkeyutl -sign -inkey "$key" -rawin -in "$R.part/manifest" -out "$R.part/manifest.sig.bin"
od -An -tx1 "$R.part/manifest.sig.bin" | tr -d ' \n' > "$R.part/manifest.sig"
echo >> "$R.part/manifest.sig"
rm "$R.part/manifest.sig.bin"
# The signature, from its hex as an installer reads it, checked with the key's public half.
openssl pkey -in "$key" -pubout -out "$R.part/pub.pem"
sig=$(cat "$R.part/manifest.sig")
case $sig in *[!0-9a-f]*) sig= ;; esac
[ "${#sig}" = 128 ] || { echo "make-release: the signature just made is not 128 hex digits" >&2; exit 1; }
hex_to_bin "$sig" > "$R.part/check.bin"
openssl pkeyutl -verify -pubin -inkey "$R.part/pub.pem" -rawin -in "$R.part/manifest" \
    -sigfile "$R.part/check.bin" > /dev/null 2>&1 ||
    { echo "make-release: the signature just made does not verify with the key's public half" >&2; exit 1; }
rm "$R.part/pub.pem" "$R.part/check.bin"
mv "$R.part" "$R"
trap - EXIT
echo "$R"
cat "$R/manifest"
