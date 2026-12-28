#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make an con-ng release for the installer, from a public release build's images.
#
# Usage: make-release.sh VERSION IMAGES-DIR OUT-DIR SIGNING-KEY
#
#   IMAGES-DIR   the build's images: uImage-uncompressed, rootfs.squashfs, con-update (the
#                build's own script), deployed-commit (con-ng's `make config-release build`:
#                no stock FPGA design file, no development key)
#   OUT-DIR      the release goes into OUT-DIR/VERSION (refused if it is there already: a
#                version is never made twice, as it is never published twice)
#   SIGNING-KEY  the Ed25519 private key (PEM); its public half is built into the installer
#
# The release: con-ng-VERSION-uImage and con-ng-VERSION-system.squashfs (both as built: the
# SquashFS image is compressed already, nothing is put around it), con-ng-VERSION-con-update
# (con-update of this build: a unit on an older release, whose own con-update refuses a
# SquashFS image, fetches and runs it), and `manifest`, signed in `manifest.sig` (hex):
#
#   con-ng-release 2
#   version VERSION
#   commit COMMIT
#   kernel NAME SIZE SHA256
#   system NAME SIZE SHA256
#   update NAME SIZE SHA256
set -eu
ver=${1:?version} img=${2:?images dir} out=${3:?out dir} key=${4:?signing key}
case "$ver" in *[!A-Za-z0-9.-]*|'') echo "make-release: version $ver: letters, digits, . and - only" >&2; exit 2 ;; esac
for f in uImage-uncompressed rootfs.squashfs con-update deployed-commit; do [ -s "$img/$f" ] || { echo "make-release: no $img/$f" >&2; exit 1; }; done
[ -r "$key" ] || { echo "make-release: cannot read the key $key" >&2; exit 1; }
# (the image says its own version: a release under another number is refused. Tests' small files say none.)
said=$(head -c 40 "$img/version" 2> /dev/null | head -n 1)
[ -z "$said" ] || [ "$said" = "$ver" ] || { echo "make-release: the images are of version $said, not $ver" >&2; exit 1; }
R=$out/$ver
[ -e "$R" ] && { echo "make-release: $R exists: a version is made once" >&2; exit 1; }
k=con-ng-$ver-uImage r=con-ng-$ver-system.squashfs u=con-ng-$ver-con-update
sum() { sha256sum < "$1" | cut -d' ' -f1; }
size() { wc -c < "$1" | tr -d ' '; }
# The kernel as con-ng installs it itself: uncompressed. The SLC's U-Boot 1.1.5 cannot unpack
# a gzip kernel of this size (0.1.0-test1 panicked: "invalid magic at start of compressed
# archive"). A legacy uImage (magic 27051956) whose compression byte (31) is 0, or nothing.
magic=$(head -c 4 "$img/uImage-uncompressed" | od -An -tx1 | tr -d ' \n')
comp=$(od -An -tu1 -j31 -N1 "$img/uImage-uncompressed" | tr -d ' ')
[ "$magic" = 27051956 ] && [ "$comp" = 0 ] ||
    { echo "make-release: $img/uImage-uncompressed is not an uncompressed uImage (magic $magic, compression $comp)" >&2; exit 1; }
# The system image: SquashFS (its magic at 0), whole 512-byte sectors (con-update and the
# installer write sectors), and at most 40 MiB: the smallest room any card layout gives it
# (the first layout's; the installer's layouts give 64 MiB less the last 4 KiB).
MAX=41943040
[ "$(head -c 4 "$img/rootfs.squashfs")" = hsqs ] ||
    { echo "make-release: $img/rootfs.squashfs is not a SquashFS image (no hsqs at its start)" >&2; exit 1; }
rs=$(size "$img/rootfs.squashfs")
[ $((rs % 512)) = 0 ] ||
    { echo "make-release: $img/rootfs.squashfs is $rs bytes: not a whole number of 512-byte sectors" >&2; exit 1; }
[ "$rs" -le $MAX ] ||
    { echo "make-release: $img/rootfs.squashfs is $rs bytes: more than $MAX (40 MiB)" >&2; exit 1; }
mkdir -p "$R.part"
trap 'rm -rf "$R.part"' EXIT
cp "$img/uImage-uncompressed" "$R.part/$k"
cp "$img/rootfs.squashfs" "$R.part/$r"
cp "$img/con-update" "$R.part/$u"
{
    echo "con-ng-release 2"
    echo "version $ver"
    echo "commit $(head -c 40 "$img/deployed-commit")"
    echo "kernel $k $(size "$R.part/$k") $(sum "$R.part/$k")"
    echo "system $r $(size "$R.part/$r") $(sum "$R.part/$r")"
    echo "update $u $(size "$R.part/$u") $(sum "$R.part/$u")"
} > "$R.part/manifest"
openssl pkeyutl -sign -inkey "$key" -rawin -in "$R.part/manifest" -out "$R.part/manifest.sig.bin"
od -An -tx1 "$R.part/manifest.sig.bin" | tr -d ' \n' > "$R.part/manifest.sig"
echo >> "$R.part/manifest.sig"
rm "$R.part/manifest.sig.bin"
mv "$R.part" "$R"
trap - EXIT
echo "$R"
cat "$R/manifest"
