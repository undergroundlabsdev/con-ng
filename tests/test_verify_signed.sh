#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/verify-signed.sh. Run from the repository root. Needs gpg.
# Uses throwaway keys in a temporary directory; touches no real keyring.
set -eu
verify=tools/verify-signed.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME=$work/home
mkdir -m 700 "$GNUPGHOME"

fail() { echo "FAIL: $1"; exit 1; }

newkey() { # NAME -> prints fingerprint, exports public key to $work/NAME.asc
    gpg --batch --quiet --passphrase '' --quick-generate-key "$1 <$1@test.invalid>" ed25519 sign never 2>/dev/null
    fpr=$(gpg --batch --with-colons --list-keys "$1@test.invalid" 2>/dev/null | awk -F: '/^fpr/ { print $10; exit }')
    gpg --batch --armor --export "$fpr" > "$work/$1.asc"
    echo "$fpr"
}
publisher=$(newkey publisher)
stranger=$(newkey stranger)

printf 'abc123  linux-1.2.3.tar.xz\n' > "$work/sums"
gpg --batch --quiet --local-user "$publisher" --clearsign --output "$work/sums.asc" "$work/sums"
gpg --batch --quiet --local-user "$stranger" --clearsign --output "$work/sums-stranger.asc" "$work/sums"

# 1. A file signed by the pinned publisher key verifies and its text is printed.
out=$("$verify" "$work/sums.asc" "$work/publisher.asc" "$publisher") || fail "good signature rejected"
[ "$out" = 'abc123  linux-1.2.3.tar.xz' ] || fail "verified text is wrong: $out"

# 2. The right key file but a different pinned fingerprint is rejected.
if out=$("$verify" "$work/sums.asc" "$work/publisher.asc" "$stranger" 2>/dev/null); then fail "wrong fingerprint accepted"; fi
[ -z "$out" ] || fail "text printed despite wrong fingerprint"

# 3. A file signed by someone else is rejected, even though the signature itself is valid.
if "$verify" "$work/sums-stranger.asc" "$work/publisher.asc" "$publisher" >/dev/null 2>&1; then fail "stranger's signature accepted"; fi

# 4. A changed checksum inside the signed text is rejected.
sed 's/abc123/evil99/' "$work/sums.asc" > "$work/tampered.asc"
if out=$("$verify" "$work/tampered.asc" "$work/publisher.asc" "$publisher" 2>/dev/null); then fail "tampered text accepted"; fi
[ -z "$out" ] || fail "text printed despite tampering"

# 5. Text added outside the signed block is not part of the verified output.
{ echo 'evil99  linux-1.2.3.tar.xz'; cat "$work/sums.asc"; echo 'evil99  linux-1.2.3.tar.xz'; } > "$work/wrapped.asc"
out=$("$verify" "$work/wrapped.asc" "$work/publisher.asc" "$publisher") || fail "wrapped file rejected"
echo "$out" | grep -q evil99 && fail "unsigned text leaked into the verified output"

# 6. A file with no signature at all is rejected.
if "$verify" "$work/sums" "$work/publisher.asc" "$publisher" >/dev/null 2>&1; then fail "unsigned file accepted"; fi

# 7. A signature made by a key that has since expired is rejected.
gpg --batch --quiet --passphrase '' --quick-generate-key "shortlived <shortlived@test.invalid>" ed25519 sign seconds=2 2>/dev/null
shortlived=$(gpg --batch --with-colons --list-keys shortlived@test.invalid 2>/dev/null | awk -F: '/^fpr/ { print $10; exit }')
gpg --batch --armor --export "$shortlived" > "$work/shortlived.asc"
gpg --batch --quiet --local-user "$shortlived" --clearsign --output "$work/sums-shortlived.asc" "$work/sums"
"$verify" "$work/sums-shortlived.asc" "$work/shortlived.asc" "$shortlived" >/dev/null || fail "signature from a still-valid key rejected"
sleep 3
if "$verify" "$work/sums-shortlived.asc" "$work/shortlived.asc" "$shortlived" >/dev/null 2>&1; then fail "expired key's signature accepted"; fi

# 8. A signature made by a key that has been revoked is rejected.
revoked=$(newkey revoked)
gpg --batch --quiet --local-user "$revoked" --clearsign --output "$work/sums-revoked.asc" "$work/sums"
"$verify" "$work/sums-revoked.asc" "$work/revoked.asc" "$revoked" >/dev/null || fail "signature from an unrevoked key rejected"
# gpg writes a revocation certificate at key creation, with a leading ':' as a safety catch.
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$revoked.rev" | gpg --batch --quiet --import 2>/dev/null
gpg --batch --armor --export "$revoked" > "$work/revoked.asc"
if "$verify" "$work/sums-revoked.asc" "$work/revoked.asc" "$revoked" >/dev/null 2>&1; then fail "revoked key's signature accepted"; fi

# 9. When verification fails, the reason from gpg is shown.
msg=$("$verify" "$work/tampered.asc" "$work/publisher.asc" "$publisher" 2>&1 >/dev/null) && fail "tampered text accepted (9)"
echo "$msg" | grep -qi 'bad signature' || fail "failure message hides gpg's reason: $msg"

echo PASS
