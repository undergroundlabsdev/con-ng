#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Verify a PGP clear-signed file against one pinned publisher key, and print the
# signed text.
#
# Usage: verify-signed.sh SIGNED_FILE KEY_FILE FINGERPRINT
#
# Succeeds only if SIGNED_FILE carries a good signature made by the key in KEY_FILE,
# that key's primary fingerprint is FINGERPRINT, and the key is neither expired nor
# revoked. Only the text covered by the signature is printed: anything outside the
# signed block is dropped, so callers must read checksums from this output, never
# from the file itself.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 SIGNED_FILE KEY_FILE FINGERPRINT" >&2; exit 2; }
signed=$1 keyfile=$2 want=$3

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# A private, empty keyring: the only key gpg can verify against is the one given.
GNUPGHOME=$work/home
export GNUPGHOME
mkdir -m 700 "$GNUPGHOME"

reject() {
    echo "verify-signed: $signed: $1" >&2
    # gpg's own words, so a failure can be diagnosed.
    sed 's/^/  gpg: /' "$work/err" >&2 2>/dev/null || true
    exit 1
}

gpg --batch --quiet --import "$keyfile" 2> "$work/err" || reject "cannot import key $keyfile"

# --decrypt on a clear-signed file checks the signature and writes the signed text.
gpg --batch --status-fd 3 --output "$work/text" --decrypt "$signed" \
    3> "$work/status" 2> "$work/err" || reject "signature check failed"

# GOODSIG is only reported for a good signature from a key that is neither expired
# nor revoked (those report EXPKEYSIG or REVKEYSIG instead, though gpg still exits 0).
grep -q '^\[GNUPG:\] GOODSIG ' "$work/status" ||
    reject "no good signature from a valid key (expired or revoked key?)"

# VALIDSIG's last field is the primary key fingerprint of the signer.
grep -q "^\[GNUPG:\] VALIDSIG .* $want\$" "$work/status" || reject "not signed by $want"

cat "$work/text"
