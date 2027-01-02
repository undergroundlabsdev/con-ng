#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Publish an Opengear's image (IM4200 or ACM7004-2) to the download host, beside the SLC's release: an R2
# bucket behind https://downloads.undergroundlabs.dev, through its S3 API.
#
# Usage: publish.sh [-n] RELEASE-DIR R2-ENV [im4200|acm7004-2]
#
#   RELEASE-DIR  a directory named VERSION with, for the IM4200 (the default), con-ng-VERSION-im4200-image.bin;
#                for the ACM7004-2, con-ng-VERSION-acm7004-2-flash.img (the image of every update) and
#                con-ng-VERSION-acm7004-2-kit.tar (the five files of its install guide). Each with its SHA-256
#                beside it (the same name and .sha256, as sha256sum writes it); and the corresponding
#                source, con-ng-VERSION-MODEL-source.tar
#   R2-ENV       R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_ENDPOINT, R2_BUCKET (never printed)
#   -n           only say what would be uploaded, in order
#
# con-ng/releases/VERSION/opengear/ gets them, the image last, cached for a year: a version is
# published once and never replaced (one already on the host is refused).
set -eu
dry=no
[ "${1:-}" = -n ] && { dry=yes; shift; }
R=${1:?release dir} ENV=${2:?r2.env} model=${3:-im4200}
case "$model" in
im4200) images=image.bin ;;
acm7004-2) images="kit.tar flash.img" ;;
*) echo "publish: im4200 or acm7004-2, not '$model'" >&2; exit 2 ;;
esac
ver=$(basename "$R")
case "$ver" in '' | [!A-Za-z0-9]* | *[!A-Za-z0-9.-]*) echo "publish: bad version '$ver'" >&2; exit 2 ;; esac
name=con-ng-$ver-$model
[ -s "$R/$name-source.tar" ] || { echo "publish: no $R/$name-source.tar" >&2; exit 2; }
for f in $images; do
    for g in "$f" "$f.sha256"; do [ -s "$R/$name-$g" ] || { echo "publish: no $R/$name-$g" >&2; exit 2; }; done
    [ "$(cd "$R" && sha256sum "$name-$f")" = "$(cat "$R/$name-$f.sha256")" ] || { echo "publish: $name-$f.sha256 is not the file's" >&2; exit 1; }
done
base=con-ng/releases/$ver/opengear
if [ "$dry" = no ]; then
    [ -r "$ENV" ] || { echo "publish: cannot read $ENV" >&2; exit 2; }
    set -a; . "$ENV"; set +a
    for f in $images; do
        code=$(curl -s -o /dev/null -w '%{http_code}' -I "https://downloads.undergroundlabs.dev/$base/$name-$f")
        [ "$code" = 404 ] || { echo "publish: $name-$f is on the host already (HTTP $code): never published twice" >&2; exit 1; }
    done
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
for f in $images; do
    put "$name-$f.sha256" "text/plain; charset=utf-8"
    put "$name-$f" application/octet-stream
done
[ "$dry" = yes ] || echo "published $name"
