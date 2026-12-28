#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Publish the Opengear IM4200's image to the download host, beside the SLC's release: an R2
# bucket behind https://downloads.undergroundlabs.dev, through its S3 API.
#
# Usage: publish.sh [-n] RELEASE-DIR R2-ENV
#
#   RELEASE-DIR  a directory named VERSION with con-ng-VERSION-im4200-image.bin, its SHA-256 beside it
#                (the same name and .sha256, as sha256sum writes it) and its corresponding source,
#                con-ng-VERSION-im4200-source.tar
#   R2-ENV       R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_ENDPOINT, R2_BUCKET (never printed)
#   -n           only say what would be uploaded, in order
#
# con-ng/releases/VERSION/opengear/ gets the three, the image last, cached for a year: a version is
# published once and never replaced (one already on the host is refused).
set -eu
dry=no
[ "${1:-}" = -n ] && { dry=yes; shift; }
R=${1:?release dir} ENV=${2:?r2.env}
ver=$(basename "$R")
case "$ver" in '' | [!A-Za-z0-9]* | *[!A-Za-z0-9.-]*) echo "publish: bad version '$ver'" >&2; exit 2 ;; esac
name=con-ng-$ver-im4200
for f in image.bin image.bin.sha256 source.tar; do [ -s "$R/$name-$f" ] || { echo "publish: no $R/$name-$f" >&2; exit 2; }; done
(cd "$R" && sha256sum -c --status "$name-image.bin.sha256") || { echo "publish: $name-image.bin.sha256 is not the image's" >&2; exit 1; }
base=con-ng/releases/$ver/opengear
if [ "$dry" = no ]; then
    [ -r "$ENV" ] || { echo "publish: cannot read $ENV" >&2; exit 2; }
    set -a; . "$ENV"; set +a
    code=$(curl -s -o /dev/null -w '%{http_code}' -I "https://downloads.undergroundlabs.dev/$base/$name-image.bin")
    [ "$code" = 404 ] || { echo "publish: $name is on the host already (HTTP $code): never published twice" >&2; exit 1; }
fi
put() { # FILE TYPE
    if [ "$dry" = yes ]; then echo "PUT $base/$1"; return; fi
    c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1800 --retry 3 \
        --aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
        -H "Content-Type: $2" -H "Cache-Control: public, max-age=31536000, immutable" \
        --upload-file "$R/$1" "$R2_ENDPOINT/$R2_BUCKET/$base/$1")
    [ "$c" = 200 ] || { echo "publish: upload of $base/$1 failed: HTTP $c" >&2; exit 1; }
    echo "  $base/$1"
}
put "$name-source.tar" application/x-tar
put "$name-image.bin.sha256" "text/plain; charset=utf-8"
put "$name-image.bin" application/octet-stream
[ "$dry" = yes ] || echo "published $name"
