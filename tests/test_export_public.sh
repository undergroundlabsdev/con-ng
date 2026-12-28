#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# tools/export-public.sh: one fresh commit; excluded paths absent; a planted string (in a
# file's text or its path), a private-key header (but for the listed test keys) and an FPGA
# design refused with file:line only and nothing written; the required settings checked. Then this repository's own HEAD,
# exported with a test pattern file: the paths public-exclude.txt names are not in it.
#
# Usage: sh tests/test_export_public.sh     (needs git; the second part needs a git checkout)
set -u
cd "$(dirname "$0")/.."
here=$PWD
T=$(mktemp -d "${TMPDIR:-/tmp}/export-test.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
fail() { echo "FAIL: $*"; exit 1; }
command -v git > /dev/null || { echo "SKIP: no git"; exit 0; }

# The planted string is made at run time, so that this file does not hold it.
n=314
needle="zq-needle-$n""x"
printf '%s\n' 'zq-needle-[0-9]{3}x' > "$T/forbidden"
export PUBLIC_FORBIDDEN="$T/forbidden" PUBLIC_AUTHOR_NAME="Test Author" PUBLIC_AUTHOR_EMAIL=test@example.invalid
unset EXPORT_VERSION

# --- A small repository with the files the script reads.
R=$T/src
mkdir -p "$R/docs/inner" "$R/local" "$R/keep" "$R/tools" "$R/fpga"
cp "$here/tools/export-public.sh" "$R/tools/"
exp=$R/tools/export-public.sh
cd "$R" || fail "cd"
git init -q -b main
git config user.name t
git config user.email t@example.invalid
git config commit.gpgsign false
printf '%s\n' '# comment' 'local/' 'docs/inner/' 'fpga/design.jam  # with a comment' > public-exclude.txt
echo public > keep/a.txt
echo hidden > docs/inner/x.md
echo hidden > local/x
printf 'NOTE "DEVICE" "x";\r\nBOOLEAN A42[64] = @\r\n0123456789abcdef0123456789abcdefXYZ\r\n' > fpga/design.jam
git add -f -A
git commit -q -m one

sh "$exp" "$T/out1" 0.1.0-test1 > "$T/log" 2>&1 || fail "clean export refused: $(cat "$T/log")"
[ -f "$T/out1/keep/a.txt" ] && [ -f "$T/out1/public-exclude.txt" ] || fail "a kept file is missing"
[ ! -e "$T/out1/local" ] && [ ! -e "$T/out1/docs/inner" ] && [ ! -e "$T/out1/fpga/design.jam" ] ||
    fail "an excluded path was exported"
[ "$(git -C "$T/out1" rev-list --count HEAD)" = 1 ] || fail "not one commit"
[ "$(git -C "$T/out1" log -1 --format=%s)" = "con-ng 0.1.0-test1" ] || fail "commit subject: $(git -C "$T/out1" log -1 --format=%s)"
[ "$(git -C "$T/out1" log -1 --format='%an <%ae> %cn <%ce>')" = "Test Author <test@example.invalid> Test Author <test@example.invalid>" ] ||
    fail "author or committer"
[ -z "$(git -C "$T/out1" status --porcelain)" ] || fail "the export's tree is not all committed"
sh "$exp" "$T/out1" 0.1.0-test1 > /dev/null 2>&1 && fail "an existing DEST accepted"
EXPORT_VERSION=0.1.0-test2 sh "$exp" "$T/out1b" > /dev/null 2>&1 || fail "EXPORT_VERSION not taken"
[ "$(git -C "$T/out1b" log -1 --format=%s)" = "con-ng 0.1.0-test2" ] || fail "EXPORT_VERSION subject"

# A planted string in a kept file: refused, file:line only, DEST not made.
echo "x $needle" >> keep/a.txt
git commit -q -am plant
sh "$exp" "$T/out2" 1 > "$T/log" 2>&1 && fail "a planted string accepted"
[ ! -e "$T/out2" ] || fail "DEST made on a refusal"
grep -q 'keep/a.txt:2' "$T/log" || fail "file:line not reported: $(cat "$T/log")"
grep -q 'needle' "$T/log" && fail "the matched text was printed"
# Case-insensitive.
git checkout -q HEAD~1 -- keep/a.txt
echo "x $needle" | tr a-z A-Z >> keep/a.txt
git commit -q -am upper
sh "$exp" "$T/out2b" 1 > "$T/log" 2>&1 && fail "a planted string in capitals accepted"
# The same string in an excluded file is not in the export: accepted.
git checkout -q HEAD~2 -- keep/a.txt
echo "$needle" > docs/inner/y.md
git add -A
git commit -q -m moved
sh "$exp" "$T/out3" 1 > /dev/null 2>&1 || fail "a planted string in an excluded file refused"
# In a path.
mkdir -p "keep/$needle"
echo ok > "keep/$needle/f"
git add -A
git commit -q -m path
sh "$exp" "$T/out4" 1 > "$T/log" 2>&1 && fail "a planted string in a path accepted"
grep -q needle "$T/log" && fail "the matched path was printed"
git rm -q -r "keep/$needle"
git commit -q -m nopath
# A private-key header.
printf '%s PRIVATE KEY-----\n' '-----BEGIN OPENSSH' > keep/k.pem
git add keep/k.pem
git commit -q -m key
sh "$exp" "$T/out5" 1 > "$T/log" 2>&1 && fail "a private key accepted"
grep -q 'keep/k.pem:1' "$T/log" || fail "the key's file:line not reported"
# tools/public-test-keys.txt: a test key is let through by its exact path and checksum alone.
list() { sha256sum "$@" > "$T/list"; { echo '# test keys'; cat "$T/list"; } > tools/public-test-keys.txt; git add -A; git commit -q -m "list $*"; }
refused() { # WHAT REPORTED: the export of HEAD is refused, with REPORTED in what it says
    sh "$exp" "$T/out5" 1 > "$T/log" 2>&1 && fail "$1: accepted"
    [ ! -e "$T/out5" ] || fail "$1: DEST made"
    grep -qF "$2" "$T/log" || fail "$1: '$2' not reported: $(cat "$T/log")"
}
list keep/k.pem
sh "$exp" "$T/out5a" 1 > "$T/log" 2>&1 || fail "a listed test key refused: $(cat "$T/log")"
[ -f "$T/out5a/keep/k.pem" ] || fail "the listed test key is not in the export"
cp keep/k.pem keep/k2.pem; git add -A; git commit -q -m copy
refused "a listed key's copy at another path" keep/k2.pem:1
grep -q 'keep/k\.pem' "$T/log" && fail "the listed key reported beside its copy"
git rm -q keep/k2.pem; git commit -q -m nocopy
printf '%s PRIVATE KEY-----\n' '-----BEGIN RSA' >> keep/k.pem; git commit -q -am changed
refused "a listed key that has changed" keep/k.pem:2
grep -q 'keep/k.pem:1' "$T/log" || fail "a changed key: only its new line reported"
# The list of HEAD counts, not the working tree's.
sha256sum keep/k.pem > tools/public-test-keys.txt
refused "a list that is not committed" keep/k.pem:1
git checkout -q -- tools/public-test-keys.txt
# A listed file is checked for all else.
echo "$needle" >> keep/k.pem; list keep/k.pem
refused "a planted string in a listed key" keep/k.pem:3
git rm -q --cached keep/k.pem; rm keep/k.pem; git commit -q -m nokey
# An entry for nothing: the file is gone, or holds no key; and a line that is no entry.
refused "a listed key that is gone" "keep/k.pem"
list keep/a.txt
refused "a listed file without a key" "keep/a.txt"
echo 'keep/' > tools/public-test-keys.txt; git commit -q -am bad
refused "a directory in the list" "tools/public-test-keys.txt"
git rm -q tools/public-test-keys.txt
git commit -q -m nolist
# tools/public-licence-texts.txt: in a listed file, a "Copyright" line may match a pattern; no other line may.
printf 'Copyright (c) 2019 Somebody <%s>\n' "$needle" > keep/LIC.txt; git add -A; git commit -q -m licence
refused "a notice in a file that is not listed" keep/LIC.txt:1
lic() { sha256sum keep/LIC.txt > tools/public-licence-texts.txt; git add -A; git commit -q -m lic; }
lic
sh "$exp" "$T/out5l" 1 > "$T/log" 2>&1 || fail "a listed licence text refused: $(cat "$T/log")"
[ -f "$T/out5l/keep/LIC.txt" ] || fail "the listed licence text is not in the export"
echo more >> keep/LIC.txt; git commit -q -am changed
refused "a listed licence text that has changed" keep/LIC.txt:1
echo "see $needle" >> keep/LIC.txt; lic
refused "another line of a listed licence text" keep/LIC.txt:3
grep -q 'LIC.txt:1' "$T/log" && fail "the notice reported beside it"
echo "no notice" > keep/LIC.txt; lic
refused "a listed licence text without a notice" keep/LIC.txt
git rm -q tools/public-licence-texts.txt keep/LIC.txt; git commit -q -m nolic
# An FPGA design under another name, and a .jam file that is not excluded.
cp fpga/design.jam keep/data.txt
git add keep/data.txt
git commit -q -m design
sh "$exp" "$T/out6" 1 > "$T/log" 2>&1 && fail "an FPGA design accepted"
grep -q 'keep/data.txt' "$T/log" || fail "the design's file not reported"
git rm -q keep/data.txt
echo 'not a design' > keep/other.jam
git add keep/other.jam
git commit -q -m jam
sh "$exp" "$T/out7" 1 > /dev/null 2>&1 && fail "a .jam file accepted"
git rm -q keep/other.jam
git commit -q -m nojam
sh "$exp" "$T/out8" 1 > /dev/null 2>&1 || fail "the cleaned repository refused"
# Required settings.
env -u PUBLIC_FORBIDDEN sh "$exp" "$T/out9" 1 > /dev/null 2>&1 && fail "no PUBLIC_FORBIDDEN accepted"
PUBLIC_FORBIDDEN=$T/none sh "$exp" "$T/out9" 1 > /dev/null 2>&1 && fail "an unreadable PUBLIC_FORBIDDEN accepted"
: > "$T/empty"
PUBLIC_FORBIDDEN=$T/empty sh "$exp" "$T/out9" 1 > /dev/null 2>&1 && fail "an empty PUBLIC_FORBIDDEN accepted"
env -u PUBLIC_AUTHOR_NAME sh "$exp" "$T/out9" 1 > /dev/null 2>&1 && fail "no author name accepted"
env -u PUBLIC_AUTHOR_EMAIL sh "$exp" "$T/out9" 1 > /dev/null 2>&1 && fail "no author email accepted"
sh "$exp" "$T/out9" > /dev/null 2>&1 && fail "no VERSION accepted"
sh "$exp" "$T/out9" '1;x' > /dev/null 2>&1 && fail "a bad VERSION accepted"
[ ! -e "$T/out9" ] || fail "DEST made although a setting was missing"

# --- This repository's HEAD.
cd "$here" || fail "cd"
if ! git rev-parse --verify -q HEAD > /dev/null 2>&1 || ! git cat-file -e HEAD:public-exclude.txt 2> /dev/null; then
    echo "SKIP: this repository's own export (not a git checkout, or HEAD has no public-exclude.txt)"
    echo PASS
    exit 0
fi
sh "$here/tools/export-public.sh" "$T/self" 0.0.0-test > "$T/log" 2>&1 || fail "this repository's export refused: $(cat "$T/log")"
for p in br-external/board/con-ng/rootfs-overlay/usr/share/con-ng/fpga/multi1_rev1.jam \
    br-external/board/con-ng/rootfs-overlay/root/.ssh/authorized_keys docs/handoffs local \
    docs/slc16-firmware-analysis.md docs/superpowers/plans; do
    [ ! -e "$T/self/$p" ] || fail "$p is in the export"
done
git show HEAD:public-exclude.txt | sed 's/#.*//; s/[[:space:]]*$//; s/^[[:space:]]*//; /^$/d' | while IFS= read -r x; do
    [ ! -e "$T/self/$x" ] || { echo "FAIL: $x (public-exclude.txt) is in the export"; exit 1; }
done || exit 1
for p in LICENSE README.md public-exclude.txt Makefile docs/user-guide.md console/go.mod tools/export-public.sh; do
    [ -f "$T/self/$p" ] || fail "$p is not in the export"
done
cmp -s "$T/self/LICENSE" "$here/LICENSE" || fail "LICENSE differs"
[ -z "$(find "$T/self" -name '*.jam')" ] || fail "a .jam file is in the export"
[ -d "$T/self/console/vendor" ] || fail "the vendored Go modules are not in the export"
echo PASS
