#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Publish a release (make-release.sh) to the download host: an R2 bucket behind
# https://downloads.undergroundlabs.dev, through its S3 API.
#
# Usage: publish.sh [-n] RELEASE-DIR R2-ENV
#
#   RELEASE-DIR  OUT-DIR/VERSION as make-release.sh left it
#   R2-ENV       R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_ENDPOINT, R2_BUCKET (never printed)
#   -n           only say what would be uploaded, in order
#
# con-ng/releases/VERSION/ gets the version's files, cached for a year (they never change);
# then con-ng/latest/ the manifest and its signature, cached for a minute, last: an
# installer never sees a manifest whose files are not there yet. Nothing is deleted, and a
# version already on the host is not uploaded again.
set -eu
dry=no
[ "${1:-}" = -n ] && { dry=yes; shift; }
R=${1:?release dir} ENV=${2:?r2.env}
[ -s "$R/manifest" ] && [ -s "$R/manifest.sig" ] || { echo "publish: $R is not a release" >&2; exit 2; }
ver=$(sed -n 's/^version //p' "$R/manifest")
[ -n "$ver" ] && [ "$(basename "$R")" = "$ver" ] || { echo "publish: $R does not hold version $ver" >&2; exit 2; }
if [ "$dry" = no ]; then
    [ -r "$ENV" ] || { echo "publish: cannot read $ENV" >&2; exit 2; }
    set -a; . "$ENV"; set +a
    code=$(curl -s -o /dev/null -w '%{http_code}' -I "https://downloads.undergroundlabs.dev/con-ng/releases/$ver/manifest")
    [ "$code" = 404 ] || { echo "publish: version $ver is on the host already (HTTP $code): never published twice" >&2; exit 1; }
fi
FOREVER="public, max-age=31536000, immutable"
SHORT="public, max-age=60"
put() { # FILE KEY TYPE CACHE
    if [ "$dry" = yes ]; then echo "PUT $2"; return; fi
    c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1800 --retry 3 \
        --aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
        -H "Content-Type: $3" -H "Cache-Control: $4" --upload-file "$1" "$R2_ENDPOINT/$R2_BUCKET/$2")
    [ "$c" = 200 ] || { echo "publish: upload of $2 failed: HTTP $c" >&2; exit 1; }
    echo "  $2"
}
base=con-ng/releases/$ver
for f in "$R"/con-ng-*; do put "$f" "$base/$(basename "$f")" application/octet-stream "$FOREVER"; done
put "$R/manifest" "$base/manifest" "text/plain; charset=utf-8" "$FOREVER"
put "$R/manifest.sig" "$base/manifest.sig" "text/plain; charset=utf-8" "$FOREVER"
put "$R/manifest" con-ng/latest/manifest "text/plain; charset=utf-8" "$SHORT"
put "$R/manifest.sig" con-ng/latest/manifest.sig "text/plain; charset=utf-8" "$SHORT"
[ "$dry" = yes ] || echo "published $ver"
