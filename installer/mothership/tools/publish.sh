#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Publish a mothership release (make-release.sh) and its install.sh to the download host: an
# R2 bucket behind https://downloads.undergroundlabs.dev, through its S3 API.
#
# Usage: publish.sh [-n] RELEASE-DIR INSTALL-SH R2-ENV
#
#   RELEASE-DIR  OUT-DIR/VERSION as make-release.sh left it
#   INSTALL-SH   installer/mothership/install.sh; its release key must be the firmware's
#   R2-ENV       R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_ENDPOINT, R2_BUCKET (never printed)
#   -n           only say what would be uploaded, in order
#
# Before anything is uploaded, the release is checked as install.sh checks it: the manifest's
# signature with the release key (installer/slc/keys/release-signing-key.pub.pem), the
# manifest exactly its five lines, its version (letters, digits, . and -, starting with a
# letter or digit), and the package's size and SHA-256. For tests only, CON_NG_PUBLISH_KEY
# names another public key to check the signature with (a note says so); install.sh's key
# must still be the release key.
#
# con-ng/mothership/releases/VERSION/ gets the package, manifest, manifest.sig and install.sh,
# cached for a year (they never change); then con-ng/mothership/install.sh; then
# latest/manifest.sig and, last, latest/manifest, cached for a minute: an installer never sees a
# manifest whose files are not there yet. Nothing is deleted, and a version already on the host
# is not uploaded again.
set -eu
# hex_to_bin HEX: the bytes of HEX (an even number of hex digits) on standard output, as
# octal escapes for printf (no xxd; dash's printf has no \x). The same as install.sh's.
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
dry=no
[ "${1:-}" = -n ] && { dry=yes; shift; }
[ $# -eq 3 ] || { echo "publish.sh: usage: publish.sh [-n] RELEASE-DIR INSTALL-SH R2-ENV" >&2; exit 2; }
R=$1 INST=$2 ENV=$3
HERE=$(cd "$(dirname "$0")" && pwd)
PUB=$HERE/../../slc/keys/release-signing-key.pub.pem
[ -s "$R/manifest" ] && [ -s "$R/manifest.sig" ] || { echo "publish.sh: $R is not a release" >&2; exit 2; }
ver=$(sed -n 's/^version //p' "$R/manifest")
case $ver in
'' | *[!A-Za-z0-9.-]* | [!A-Za-z0-9]*)
    echo "publish.sh: version $ver: letters, digits, . and -, starting with a letter or digit" >&2; exit 2 ;;
esac
[ "$(basename "$R")" = "$ver" ] || { echo "publish.sh: $R does not hold version $ver" >&2; exit 2; }
pkg=con-ng-mothership-$ver-linux-amd64.tar.gz
[ -s "$R/$pkg" ] || { echo "publish.sh: $R has no $pkg" >&2; exit 2; }
[ -s "$INST" ] || { echo "publish.sh: cannot read $INST" >&2; exit 2; }
[ -s "$PUB" ] || { echo "publish.sh: cannot read the release key $PUB" >&2; exit 2; }
# The key lines of install.sh (between the markers) must be the firmware's release key.
keys=$(sed -n '/^# BEGIN RELEASE KEY$/,/^# END RELEASE KEY$/p' "$INST" | sed '1d;$d')
[ -n "$keys" ] && [ "$keys" = "$(cat "$PUB")" ] || {
    echo "publish.sh: the release key in $INST is not installer/slc/keys/release-signing-key.pub.pem" >&2
    exit 1
}
# The release, checked as install.sh checks it, with the release key (or CON_NG_PUBLISH_KEY).
KEY=${CON_NG_PUBLISH_KEY:-$PUB}
[ -s "$KEY" ] || { echo "publish.sh: cannot read the key $KEY" >&2; exit 2; }
cmp -s "$KEY" "$PUB" ||
    echo "publish.sh: note: the signature is checked with $KEY (CON_NG_PUBLISH_KEY), not the release key" >&2
W=$(mktemp -d) || { echo "publish.sh: cannot make a work directory" >&2; exit 1; }
trap 'rm -rf "$W"' EXIT
sig=$(cat "$R/manifest.sig")
case $sig in '' | *[!0-9a-f]*) sig= ;; esac
[ "${#sig}" = 128 ] || { echo "publish.sh: the manifest's signature is not 128 hex digits: refused" >&2; exit 1; }
hex_to_bin "$sig" > "$W/manifest.sig.bin"
openssl pkeyutl -verify -pubin -inkey "$KEY" -rawin -in "$R/manifest" -sigfile "$W/manifest.sig.bin" > /dev/null 2>&1 || {
    echo "publish.sh: the manifest's signature does not verify with $KEY: refused" >&2
    exit 1
}
commit=$(sed -n 's/^commit //p' "$R/manifest")
serial=$(sed -n 's/^serial //p' "$R/manifest")
size=$(wc -c < "$R/$pkg" | tr -d ' ')
sha=$(sha256sum < "$R/$pkg" | cut -d' ' -f1)
bad=
case $commit in *[!0-9a-f]*) bad="its commit" ;; esac
[ "${#commit}" = 40 ] || bad="its commit"
case $serial in '' | *[!0-9]*) bad="its serial" ;; esac
# (exactly the five lines its fields make; the package line with the size and SHA-256 found)
printf 'con-ng-mothership-release 1\nversion %s\ncommit %s\nserial %s\n' "$ver" "$commit" "$serial" > "$W/head"
head -n 4 "$R/manifest" | cmp -s - "$W/head" || bad="its form (not exactly five lines)"
pline=$(sed -n 5p "$R/manifest")
case $pline in "package linux-amd64 $pkg "*) ;; *) bad="its package line" ;; esac
m_size=$(echo "$pline" | cut -d' ' -f4) m_sha=$(echo "$pline" | cut -d' ' -f5)
{ cat "$W/head"; printf 'package linux-amd64 %s %s %s\n' "$pkg" "$m_size" "$m_sha"; } | cmp -s - "$R/manifest" ||
    bad="its form (not exactly five lines)"
[ -z "$bad" ] || { echo "publish.sh: the manifest is signed but not valid: $bad: refused" >&2; exit 1; }
[ "$size" = "$m_size" ] || { echo "publish.sh: the package's size is $size bytes, its manifest says $m_size: refused" >&2; exit 1; }
[ "$sha" = "$m_sha" ] || { echo "publish.sh: the package's SHA-256 is not the one in its manifest: refused" >&2; exit 1; }
B=con-ng/mothership
if [ "$dry" = no ]; then
    [ -r "$ENV" ] || { echo "publish.sh: cannot read $ENV" >&2; exit 2; }
    set -a; . "$ENV"; set +a
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -I "https://downloads.undergroundlabs.dev/$B/releases/$ver/manifest") ||
        { echo "publish.sh: cannot ask the host whether $ver is published" >&2; exit 1; }
    [ "$code" = 404 ] || { echo "publish.sh: version $ver is on the host already (HTTP $code): never published twice" >&2; exit 1; }
fi
FOREVER="public, max-age=31536000, immutable"
SHORT="public, max-age=60"
put() { # FILE KEY TYPE CACHE
    if [ "$dry" = yes ]; then echo "PUT $2"; return; fi
    c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1800 --retry 3 \
        --aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
        -H "Content-Type: $3" -H "Cache-Control: $4" --upload-file "$1" "$R2_ENDPOINT/$R2_BUCKET/$2") ||
        { echo "publish.sh: upload of $2 failed: curl error" >&2; exit 1; }
    [ "$c" = 200 ] || { echo "publish.sh: upload of $2 failed: HTTP $c" >&2; exit 1; }
    echo "  $2"
}
base=$B/releases/$ver
put "$R/$pkg" "$base/$pkg" application/octet-stream "$FOREVER"
put "$R/manifest" "$base/manifest" "text/plain; charset=utf-8" "$FOREVER"
put "$R/manifest.sig" "$base/manifest.sig" "text/plain; charset=utf-8" "$FOREVER"
put "$INST" "$base/install.sh" "text/x-shellscript; charset=utf-8" "$FOREVER"
put "$INST" "$B/install.sh" "text/x-shellscript; charset=utf-8" "$SHORT"
put "$R/manifest.sig" "$B/latest/manifest.sig" "text/plain; charset=utf-8" "$SHORT"
put "$R/manifest" "$B/latest/manifest" "text/plain; charset=utf-8" "$SHORT"
[ "$dry" = yes ] || echo "publish.sh: published $ver"
