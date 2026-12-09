#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/lib-versions.sh. Run from the repository root.
set -eu
. tools/lib-versions.sh

fail() { echo "FAIL: $1"; exit 1; }

# check_version accepts dotted numbers only (it exits the shell on anything else,
# so each rejection is tried in a subshell).
for good in 6.18.66 6.18 2025.02.20 7; do
    (check_version "$good") 2>/dev/null || fail "rejected good version '$good'"
done
for bad in '' '6.18;reboot' '6.18 x' '$(id)' '6..18' '.6.18' '6.18.' '6.18-rc1' 'v6.18' '6.18
7.0'; do
    if (check_version "$bad") 2>/dev/null; then fail "accepted bad version '$bad'"; fi
done

# version_le A B: true when A is older than or equal to B, comparing numerically.
version_le 6.12 6.18 || fail "6.12 <= 6.18"
version_le 6.18 6.18 || fail "6.18 <= 6.18"
version_le 6.9 6.12 || fail "6.9 <= 6.12 (numeric, not text, order)"
if version_le 6.19 6.18; then fail "6.19 <= 6.18 accepted"; fi
if version_le 7.0 6.18; then fail "7.0 <= 6.18 accepted"; fi

# check_series accepts a Buildroot series (year.month, such as 2026.08) and nothing else:
# not a full release number, and not the word "lts", which the caller handles itself.
for good in 2026.08 2025.02 2027.11; do
    (check_series "$good") 2>/dev/null || fail "rejected good series '$good'"
done
for bad in '' 2026.08.2 2026.8 26.08 '2026.08;id' '2026.08 ' lts 2026-08 '$(id)' '2026.08
2025.02'; do
    if (check_series "$bad") 2>/dev/null; then fail "accepted bad series '$bad'"; fi
done

echo PASS
