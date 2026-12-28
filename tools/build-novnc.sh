#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make noVNC's drawing part (console/internal/webterm/screen/src/vendor/novnc.js) from the
# published source, as one plain script. The same sources give the same bytes, wherever it runs.
#
# Usage: build-novnc.sh OUTDIR
#
# Needs Go, curl and the internet (the build VM). The tool that joins the files, esbuild, is
# built from its own source, which Go checks against its public checksum database.
#
# novnc-limits.patch bounds what a hostile server can have it do. Two files are left out, with
# a stand-in that has their names only: con-ng makes the login at the device, on the unit, so none of noVNC's ciphers (DES, MD5,
# RSA/AES) is used, and none is shipped.
set -eu

NOVNC=1.7.0
NOVNC_SHA256=b1003a11b6e6e8d8f7f5e5586daae7f8ca651d8aee0aa155ff9ac841c48f52c6
ESBUILD=v0.28.2

here=$(cd "$(dirname "$0")" && pwd)
[ $# -eq 1 ] || { echo "usage: $0 OUTDIR" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
w=$(mktemp -d)
trap 'chmod -R u+w "${w:?}" 2>/dev/null; rm -rf "${w:?}"' EXIT
trap 'exit 1' INT TERM HUP

curl -fsSL -o "$w/novnc.tar.gz" "https://github.com/novnc/noVNC/archive/refs/tags/v$NOVNC.tar.gz"
echo "$NOVNC_SHA256  $w/novnc.tar.gz" | sha256sum -c --quiet
mkdir "$w/src" "$w/bin"
tar -C "$w/src" -xf "$w/novnc.tar.gz"
n=$w/src/noVNC-$NOVNC

(cd "$w" && env GOFLAGS= GO111MODULE=on GOWORK=off CGO_ENABLED=0 GOPATH="$w/go" GOBIN="$w/bin" GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    go install -trimpath "github.com/evanw/esbuild/cmd/esbuild@$ESBUILD")

patch -s -p1 -d "$n" < "$here/novnc-limits.patch"
printf 'export default {};\n' > "$n/core/crypto/crypto.js"
printf 'export default class {}\n' > "$n/core/ra2.js"
printf 'import RFB from "./core/rfb.js";\nglobalThis.novncRFB = RFB;\n' > "$n/con-ng.js"
# noVNC waits for an answer of the browser's while it loads, which only a module may do; a
# frame without an origin gets no modules. So the whole is inside a function, and novncReady is
# there when it has run. (What it waited for, a trial of the browser's H.264, is patched out.)
(cd "$n" && "$w/bin/esbuild" con-ng.js --bundle --format=esm --target=es2022 --minify --legal-comments=none --log-level=warning \
    "--banner:js=/* noVNC $NOVNC, (C) the noVNC authors, MPL 2.0; with pako, MIT. Source: https://github.com/novnc/noVNC/tree/v$NOVNC, changed by con-ng's tools/novnc-limits.patch and joined by its tools/build-novnc.sh. Licences: beside this file in con-ng's source. */
var novncReady=(async()=>{" "--footer:js=})();" "--outfile=$out/novnc.js")
cp "$n/LICENSE.txt" "$out/LICENSE.novnc"
cp "$n/docs/LICENSE.MPL-2.0" "$out/LICENSE.MPL-2.0"
cp "$n/vendor/pako/LICENSE" "$out/LICENSE.pako"
(cd "$out" && sha256sum novnc.js LICENSE.novnc LICENSE.MPL-2.0 LICENSE.pako > SHA256SUMS)
