#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# slc-verify: a manifest signed by OpenSSL with an Ed25519 key is accepted with that key's
# public half, and refused if the manifest, the signature or the key differ.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
cc -O2 -Wall -Wextra -Werror -o "$T/slc-verify" src/slc-verify.c third_party/monocypher/monocypher.c \
    third_party/monocypher/monocypher-ed25519.c -Ithird_party/monocypher || fail "build"
openssl genpkey -algorithm ed25519 -out "$T/key.pem"
pub=$(openssl pkey -in "$T/key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
printf 'con-ng-release 2\nversion 0.1.0-test1\n' > "$T/manifest"
openssl pkeyutl -sign -inkey "$T/key.pem" -rawin -in "$T/manifest" -out "$T/sig.bin"
od -An -tx1 "$T/sig.bin" | tr -d ' \n' > "$T/manifest.sig"
"$T/slc-verify" "$pub" "$T/manifest" "$T/manifest.sig" || fail "a good signature was refused"
printf 'con-ng-release 2\nversion 0.1.0-test2\n' > "$T/other"
"$T/slc-verify" "$pub" "$T/other" "$T/manifest.sig" 2>/dev/null && fail "a changed manifest was accepted"
sed 's/^\(.\)./\10/' "$T/manifest.sig" > "$T/badsig"
cmp -s "$T/badsig" "$T/manifest.sig" && sed 's/^\(.\)./\11/' "$T/manifest.sig" > "$T/badsig"
"$T/slc-verify" "$pub" "$T/manifest" "$T/badsig" 2>/dev/null && fail "a changed signature was accepted"
openssl genpkey -algorithm ed25519 -out "$T/key2.pem"
pub2=$(openssl pkey -in "$T/key2.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
"$T/slc-verify" "$pub2" "$T/manifest" "$T/manifest.sig" 2>/dev/null && fail "another key was accepted"
"$T/slc-verify" "abcd" "$T/manifest" "$T/manifest.sig" 2>/dev/null && fail "a short key was accepted"
printf 'zz' > "$T/junk"; "$T/slc-verify" "$pub" "$T/manifest" "$T/junk" 2>/dev/null && fail "a junk signature was accepted"
echo PASS
