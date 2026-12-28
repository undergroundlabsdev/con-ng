#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Publish an update package (make-patch.sh) to the download host, beside the releases.
#
# Usage: publish-patch.sh [-n] PACKAGE.tgz R2-ENV
#
#   PACKAGE.tgz  con-ng-slc-installer-VERSION.tgz, with its .md5 beside it (and, when
#                there is one, its corresponding source: NAME-source.tar)
#   R2-ENV       R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_ENDPOINT, R2_BUCKET (never printed)
#   -n           only say what would be uploaded
#
# con-ng/installer/ gets the package and its key (the .md5), cached for a year: a package
# is published once and never replaced (one already on the host is refused).
set -eu
dry=no
[ "${1:-}" = -n ] && { dry=yes; shift; }
P=${1:?package} ENV=${2:?r2.env}
name=$(basename "$P" .tgz)
case "$name" in con-ng-slc-installer-*) ;; *) echo "publish-patch: $P is not a con-ng-slc-installer package" >&2; exit 2 ;; esac
case "$name" in *[!A-Za-z0-9.-]*) echo "publish-patch: bad name $name" >&2; exit 2 ;; esac
md5=$(dirname "$P")/$name.md5
[ -s "$P" ] && [ -s "$md5" ] || { echo "publish-patch: no $P or no $md5" >&2; exit 2; }
[ "$(md5sum < "$P" | cut -c1-32)" = "$(cut -c1-32 "$md5")" ] || { echo "publish-patch: $md5 is not the package's MD5" >&2; exit 1; }
base=con-ng/installer
if [ "$dry" = no ]; then
    [ -r "$ENV" ] || { echo "publish-patch: cannot read $ENV" >&2; exit 2; }
    set -a; . "$ENV"; set +a
    code=$(curl -s -o /dev/null -w '%{http_code}' -I "https://downloads.undergroundlabs.dev/$base/$name.tgz")
    [ "$code" = 404 ] || { echo "publish-patch: $name is on the host already (HTTP $code): never published twice" >&2; exit 1; }
fi
put() { # FILE KEY TYPE
    if [ "$dry" = yes ]; then echo "PUT $2"; return; fi
    c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1800 --retry 3 \
        --aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
        -H "Content-Type: $3" -H "Cache-Control: public, max-age=31536000, immutable" \
        --upload-file "$1" "$R2_ENDPOINT/$R2_BUCKET/$2")
    [ "$c" = 200 ] || { echo "publish-patch: upload of $2 failed: HTTP $c" >&2; exit 1; }
    echo "  $2"
}
put "$P" "$base/$name.tgz" application/gzip
put "$md5" "$base/$name.md5" "text/plain; charset=utf-8"
# The package's corresponding source, when it is beside it (NAME-source.tar).
src=$(dirname "$P")/$name-source.tar
if [ -s "$src" ]; then put "$src" "$base/$name-source.tar" application/x-tar; fi
[ "$dry" = yes ] || echo "published $name"
