#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# make-release.sh: from a build's uImage-uncompressed, rootfs.squashfs and con-update, a
# release directory with the kernel, the system image as built (SquashFS: no xz around it) and
# con-update, a manifest of format 2 naming each file's size and SHA-256, and the manifest's
# signature, which slc-verify accepts with the key's public half. It refuses a system image
# that is not SquashFS, not whole sectors, or over 40 MiB. publish.sh -n: what it would upload,
# in order (the version's files, then latest/), with nothing sent.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
cc -O2 -o "$T/slc-verify" src/slc-verify.c third_party/monocypher/monocypher.c third_party/monocypher/monocypher-ed25519.c -Ithird_party/monocypher
openssl genpkey -algorithm ed25519 -out "$T/key.pem"
pub=$(openssl pkey -in "$T/key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
# uimage FILE COMP: a legacy uImage header (magic 27051956, compression byte 31) and a body
uimage() { python3 -c 'import sys,os; h=bytearray(64); h[0:4]=bytes.fromhex("27051956"); h[31]=int(sys.argv[2]); open(sys.argv[1],"wb").write(bytes(h)+os.urandom(100000))' "$1" "$2"; }
mkdir "$T/images"; uimage "$T/images/uImage" 1; uimage "$T/images/uImage-uncompressed" 0; 
# sqfs FILE BYTES: a stand-in for a SquashFS image (its magic, then zeros): nothing here mounts it
sqfs() { { printf hsqs; head -c $(($2 - 4)) /dev/zero; } > "$1"; }
sqfs "$T/images/rootfs.squashfs" 409600
printf '#!/bin/sh\n# con-update of this build\n' > "$T/images/con-update"
echo 0123456789abcdef0123456789abcdef01234567 > "$T/images/deployed-commit"
sh tools/make-release.sh 0.1.0-test1 "$T/images" "$T/out" "$T/key.pem" > /dev/null || fail "make-release"
R=$T/out/0.1.0-test1
# The kernel is the uncompressed one: the SLC's U-Boot 1.1.5 cannot unpack a gzip kernel of
# con-ng's size (0.1.0-test1 on hardware: "invalid magic at start of compressed archive").
cmp -s "$R/con-ng-0.1.0-test1-uImage" "$T/images/uImage-uncompressed" || fail "the release's kernel is not uImage-uncompressed"
mkdir "$T/gz"; cp "$T/images/"* "$T/gz/"; uimage "$T/gz/uImage-uncompressed" 1
sh tools/make-release.sh 0.1.0-gz "$T/gz" "$T/out" "$T/key.pem" > /dev/null 2>&1 && fail "a compressed kernel was released"
rm "$T/gz/uImage-uncompressed"
sh tools/make-release.sh 0.1.0-gz "$T/gz" "$T/out" "$T/key.pem" > /dev/null 2>&1 && fail "released without uImage-uncompressed"
head -c 64 /dev/zero > "$T/gz/uImage-uncompressed"
sh tools/make-release.sh 0.1.0-gz "$T/gz" "$T/out" "$T/key.pem" > /dev/null 2>&1 && fail "released a kernel that is not a uImage"
# The system image: SquashFS (its magic), whole 512-byte sectors, at most 40 MiB (the smallest
# room any card layout gives it); con-update must be there. Each refused, nothing left behind.
refused() { # WHAT: $T/gz must not make a release
    sh tools/make-release.sh 0.1.0-bad "$T/gz" "$T/out" "$T/key.pem" > /dev/null 2>&1 && fail "released $1"
    [ ! -e "$T/out/0.1.0-bad" ] && [ ! -e "$T/out/0.1.0-bad.part" ] || fail "$1: something was left in the out dir"
}
cp "$T/images/uImage-uncompressed" "$T/gz/"
head -c 409600 /dev/zero > "$T/gz/rootfs.squashfs"; refused "a system image that is not SquashFS"
sqfs "$T/gz/rootfs.squashfs" 409601; refused "a system image that is not whole sectors"
sqfs "$T/gz/rootfs.squashfs" 4096; truncate -s $((41943040 + 512)) "$T/gz/rootfs.squashfs"; refused "a system image over 40 MiB"
rm "$T/gz/rootfs.squashfs"; refused "without rootfs.squashfs"
sqfs "$T/gz/rootfs.squashfs" 409600; rm "$T/gz/con-update"; refused "without con-update"
# 40 MiB exactly is taken.
printf '#!/bin/sh\n' > "$T/gz/con-update"; sqfs "$T/gz/rootfs.squashfs" 4096; truncate -s 41943040 "$T/gz/rootfs.squashfs"
sh tools/make-release.sh 0.1.0-max "$T/gz" "$T/out" "$T/key.pem" > /dev/null 2>&1 || fail "a system image of 40 MiB was refused"
for f in manifest manifest.sig con-ng-0.1.0-test1-uImage con-ng-0.1.0-test1-system.squashfs con-ng-0.1.0-test1-con-update; do [ -s "$R/$f" ] || fail "no $f"; done
"$T/slc-verify" "$pub" "$R/manifest" "$R/manifest.sig" || fail "the signature"
grep -qx 'con-ng-release 2' "$R/manifest" && grep -qx 'version 0.1.0-test1' "$R/manifest" &&
    grep -qx 'commit 0123456789abcdef0123456789abcdef01234567' "$R/manifest" || fail "manifest head: $(cat "$R/manifest")"
k=$(sha256sum < "$R/con-ng-0.1.0-test1-uImage" | cut -d' ' -f1)
grep -qx "kernel con-ng-0.1.0-test1-uImage 100064 $k" "$R/manifest" || fail "kernel line: $(cat "$R/manifest")"
# The system image is published as built (it is compressed already), con-update as built.
cmp -s "$R/con-ng-0.1.0-test1-system.squashfs" "$T/images/rootfs.squashfs" || fail "the release's system is not rootfs.squashfs"
cmp -s "$R/con-ng-0.1.0-test1-con-update" "$T/images/con-update" || fail "the release's con-update is not the build's"
r=$(sha256sum < "$T/images/rootfs.squashfs" | cut -d' ' -f1)
grep -qx "system con-ng-0.1.0-test1-system.squashfs 409600 $r" "$R/manifest" || fail "system line: $(cat "$R/manifest")"
u=$(sha256sum < "$T/images/con-update" | cut -d' ' -f1); us=$(wc -c < "$T/images/con-update" | tr -d ' ')
grep -qx "update con-ng-0.1.0-test1-con-update $us $u" "$R/manifest" || fail "update line: $(cat "$R/manifest")"
[ "$(wc -l < "$R/manifest")" = 6 ] || fail "manifest lines: $(cat "$R/manifest")"
grep -q 'rootfs\|\.xz' "$R/manifest" && fail "the manifest still names a rootfs or an xz file"
ls "$R" | grep -q 'xz$\|ext2' && fail "the release still holds an ext2 or xz file: $(ls "$R")"
sh tools/make-release.sh 0.1.0-test1 "$T/images" "$T/out" "$T/key.pem" > /dev/null 2>&1 && fail "a version made twice"
plan=$(sh tools/publish.sh -n "$T/out/0.1.0-test1" /nonexistent) || fail "publish -n: $plan"
first=$(echo "$plan" | head -1); last=$(echo "$plan" | tail -1)
case "$first" in "PUT con-ng/releases/0.1.0-test1/"*) ;; *) fail "publish begins with: $first" ;; esac
[ "$last" = "PUT con-ng/latest/manifest.sig" ] || fail "publish ends with: $last"
echo "$plan" | grep -q "PUT con-ng/latest/manifest$" || fail "no latest manifest"
for f in uImage system.squashfs con-update; do
    echo "$plan" | grep -qx "PUT con-ng/releases/0.1.0-test1/con-ng-0.1.0-test1-$f" || fail "publish: no $f in: $plan"
done
echo PASS
