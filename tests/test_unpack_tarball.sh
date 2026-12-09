#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/unpack-tarball.sh. Run from the repository root.
set -eu
unpack=$PWD/tools/unpack-tarball.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src/thing-1.0/sub" "$work/dest"
echo hello > "$work/src/thing-1.0/sub/file"
head -c 200000 /dev/urandom > "$work/src/thing-1.0/blob"
tar -C "$work/src" -cJf "$work/thing-1.0.tar.xz" thing-1.0

fail() { echo "FAIL: $1"; exit 1; }
leftovers() { ls -A "$work/dest" | grep -v '^thing-1.0$' || true; }

# 1. A good tarball is unpacked under its own name, with nothing else left behind.
"$unpack" "$work/thing-1.0.tar.xz" "$work/dest" thing-1.0 || fail "good tarball rejected"
[ "$(cat "$work/dest/thing-1.0/sub/file")" = hello ] || fail "content missing"
[ -z "$(leftovers)" ] || fail "leftovers: $(leftovers)"

# 2. An existing complete tree is left alone.
echo marker > "$work/dest/thing-1.0/marker"
"$unpack" "$work/thing-1.0.tar.xz" "$work/dest" thing-1.0 || fail "second run failed"
[ -f "$work/dest/thing-1.0/marker" ] || fail "existing tree was replaced"

# 3. A truncated tarball fails and leaves no tree and no partial directory.
rm -rf "$work/dest/thing-1.0"
head -c 50000 "$work/thing-1.0.tar.xz" > "$work/broken.tar.xz"
if "$unpack" "$work/broken.tar.xz" "$work/dest" thing-1.0 2>/dev/null; then fail "truncated tarball accepted"; fi
[ ! -e "$work/dest/thing-1.0" ] || fail "partial tree left under the final name"
[ -z "$(leftovers)" ] || fail "partial directory left behind: $(leftovers)"

# 4. A partial directory from an earlier interrupted run does not get in the way.
mkdir "$work/dest/.thing-1.0.partial.999"
"$unpack" "$work/thing-1.0.tar.xz" "$work/dest" thing-1.0 || fail "stale partial directory broke the unpack"
[ -z "$(leftovers)" ] || fail "stale partial directory not cleaned: $(leftovers)"

# 5. A tarball that does not contain the expected top-level directory is an error.
rm -rf "$work/dest/thing-1.0"
if "$unpack" "$work/thing-1.0.tar.xz" "$work/dest" other-name 2>/dev/null; then fail "wrong top-level name accepted"; fi
[ ! -e "$work/dest/other-name" ] || fail "wrong name created"

echo PASS
