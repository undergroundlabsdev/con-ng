#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: export-public.sh DEST [VERSION]
#
# Makes the public repository: the tracked files of HEAD, minus the paths listed in HEAD's
# public-exclude.txt, in DEST (which must not exist), as one commit "con-ng VERSION"
# in a fresh git repository. VERSION is the second argument or EXPORT_VERSION, such as
# 0.1.0-preview1. Nothing is pushed.
#
# Environment (all required):
#   PUBLIC_FORBIDDEN     a file of extended regular expressions (matched case-insensitively)
#                        that must not occur in the export, in a file's text or its path; it
#                        is kept outside this repository
#   PUBLIC_AUTHOR_NAME, PUBLIC_AUTHOR_EMAIL    author and committer of the commit
#
# Refuses, and writes nothing, if a pattern matches, if a private-key header or an FPGA design
# (a Jam file's data) is in the export, or if an excluded path is in it after all. It lists
# file:line (or the file) only, never the matched text.
#
# Private-key headers: only the files in HEAD's tools/public-test-keys.txt may hold one, each
# by its exact path and SHA-256 sum (keys made for the tests, for nothing else). A listed file
# that has changed is refused like any other, and so is an entry that lets nothing through.
# Copyright notices: in the files in HEAD's tools/public-licence-texts.txt (the same form), and
# only there, a line that starts with "Copyright" may match a pattern: others' notices stay as they are.
set -eu
usage() { sed -n '3,24p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 1 ] && [ $# -le 2 ] || usage
dest=$1
version=${2:-${EXPORT_VERSION:-}}
die() { echo "export-public: $*" >&2; exit 2; }
[ -n "$version" ] || die "VERSION is required (argument or EXPORT_VERSION)"
case "$version" in *[!A-Za-z0-9.+-]*) die "bad VERSION (letters, digits, . + - only)" ;; esac
[ -n "${PUBLIC_FORBIDDEN:-}" ] || die "PUBLIC_FORBIDDEN (the file of forbidden patterns) is required"
[ -n "${PUBLIC_AUTHOR_NAME:-}" ] || die "PUBLIC_AUTHOR_NAME is required"
[ -n "${PUBLIC_AUTHOR_EMAIL:-}" ] || die "PUBLIC_AUTHOR_EMAIL is required"
[ -r "$PUBLIC_FORBIDDEN" ] && [ -s "$PUBLIC_FORBIDDEN" ] || die "cannot read PUBLIC_FORBIDDEN, or it is empty"
[ -e "$dest" ] || [ -L "$dest" ] && die "$dest exists"
case "$PUBLIC_FORBIDDEN" in /*) ;; *) PUBLIC_FORBIDDEN=$PWD/$PUBLIC_FORBIDDEN ;; esac
case "$dest" in /*) ;; *) dest=$PWD/$dest ;; esac

here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
git rev-parse --verify -q HEAD > /dev/null || die "not a git checkout with a commit"
git cat-file -e HEAD:public-exclude.txt 2> /dev/null || die "HEAD has no public-exclude.txt"
work=$(mktemp -d "${TMPDIR:-/tmp}/export-public.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

# The exclusions of HEAD's own list, not of the working tree.
git show HEAD:public-exclude.txt | sed 's/#.*//; s/[[:space:]]*$//; s/^[[:space:]]*//; /^$/d' > "$work/exclude"
# The test keys that may go out ("SHA-256  PATH", as sha256sum prints it), of HEAD's list too.
{ git show HEAD:tools/public-test-keys.txt 2> /dev/null || true; } | sed '/^#/d; /^[[:space:]]*$/d' > "$work/testkeys"
{ git show HEAD:tools/public-licence-texts.txt 2> /dev/null || true; } | sed '/^#/d; /^[[:space:]]*$/d' > "$work/licences"
excluded() { # PATH: is it listed (a file, or under a directory that ends in /)?
    while IFS= read -r x; do
        case "$x" in
        */) case "$1" in "$x"*) return 0 ;; esac ;;
        *) [ "$1" = "$x" ] && return 0 ;;
        esac
    done < "$work/exclude"
    return 1
}
# Tracked files of HEAD (not submodule links), minus the exclusions.
git ls-tree -r -z --full-tree HEAD | tr '\0' '\n' | while IFS= read -r l; do
    mode=${l%% *} p=${l#*	}
    [ "$mode" = 160000 ] && continue
    excluded "$p" || printf '%s\n' "$p"
done > "$work/paths"
[ -s "$work/paths" ] || die "nothing to export"
mkdir "$work/tree"
tr '\n' '\0' < "$work/paths" | xargs -0 git archive --format=tar HEAD -- | tar -x -i -C "$work/tree"   # -i: xargs may make several archives

# Checks. Each lists file:line or the file, relative to the export, never the text.
bad=0
report() { # TITLE: the list in $work/hits, if any
    if [ -s "$work/hits" ]; then
        echo "export-public: $1:" >&2
        sed 's/^/  /' "$work/hits" >&2
        bad=1
    fi
}
cd "$work/tree"
grep -r -n -a -i -E -f "$PUBLIC_FORBIDDEN" . 2> /dev/null | cut -d: -f1,2 | sed 's#^\./##' > "$work/all" || true
: > "$work/notices"
while read -r _ p; do
    [ -f "./$p" ] && printf '%s  %s\n' "$(sha256sum < "$p" | cut -d' ' -f1)" "$p" | grep -qxFf - "$work/licences" || continue
    grep -n -a -E '^Copyright ' "./$p" | cut -d: -f1 | while IFS= read -r n; do printf '%s:%s\n' "$p" "$n"; done >> "$work/notices"
done < "$work/licences"
grep -vxFf "$work/notices" "$work/all" > "$work/hits" || true
report "a forbidden pattern in the text at"
while read -r _ p; do
    grep -q -F -- "$p:" "$work/notices" || printf '%s\n' "$p"
done < "$work/licences" > "$work/hits"
report "listed in tools/public-licence-texts.txt, but changed, gone, or without a copyright line"
# A path is the matched text itself: only the part before the first name that matches is shown.
find . \( -type f -o -type l \) | sed 's#^\./##' | grep -i -E -f "$PUBLIC_FORBIDDEN" | while IFS= read -r p; do
    shown= rest=$p
    while :; do
        name=${rest%%/*}
        printf '%s\n' "$shown$name" | grep -q -i -E -f "$PUBLIC_FORBIDDEN" && break
        [ "$name" = "$rest" ] && break
        shown=$shown$name/ rest=${rest#*/}
    done
    printf '%s(a name here)\n' "$shown"
done | sort | uniq -c | sed 's/^ *\([0-9]*\) /\1 x /' > "$work/hits" || true
report "a forbidden pattern in a path (count x where)"
grep -r -l -a -E 'BEGIN [A-Z0-9 ]*PRIVATE KEY' . 2> /dev/null | sed 's#^\./##' > "$work/keyfiles" || true
: > "$work/used"
while IFS= read -r f; do
    if printf '%s  %s\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$f" | grep -qxFf - "$work/testkeys"; then
        printf '%s\n' "$f" >> "$work/used"
    else
        grep -n -a -E 'BEGIN [A-Z0-9 ]*PRIVATE KEY' "./$f" | cut -d: -f1 | while IFS= read -r n; do printf '%s:%s\n' "$f" "$n"; done
    fi
done < "$work/keyfiles" > "$work/hits"
report "a private-key header at"
grep -n -v -E '^[0-9a-f]{64}  [^ ].*[^/]$' "$work/testkeys" | sed 's/:.*//; s/^/tools\/public-test-keys.txt, entry /' > "$work/hits" || true
report "not a SHA-256 sum, two spaces and a file's path"
sed -E 's/^[0-9a-f]{64}  //' "$work/testkeys" | grep -vxFf "$work/used" > "$work/hits" || true
report "listed in tools/public-test-keys.txt, but not in the export with that sum and a private-key header"
# Lantronix's FPGA design: a Jam file, or a Jam design's data after its header (the loader's
# source holds the header alone, to find it).
{
    find . -type f -iname '*.jam' | sed 's#^\./##'
    grep -r -l -a -z -P 'BOOLEAN A42\[\d+\] = @\r?\n[!-~]{32}' . 2> /dev/null | sed 's#^\./##'
} | sort -u > "$work/hits" || true
report "an FPGA design file (Lantronix's: never published) in"
while IFS= read -r x; do [ -e "./$x" ] || [ -L "./$x" ] && printf '%s\n' "$x"; done < "$work/exclude" > "$work/hits" || true
report "an excluded path in the export"
cd "$here"
[ $bad = 0 ] || { echo "export-public: refused; nothing written" >&2; exit 1; }

mv "$work/tree" "$dest"
cd "$dest"
git init -q -b main
git add -A
GIT_AUTHOR_NAME=$PUBLIC_AUTHOR_NAME GIT_AUTHOR_EMAIL=$PUBLIC_AUTHOR_EMAIL \
GIT_COMMITTER_NAME=$PUBLIC_AUTHOR_NAME GIT_COMMITTER_EMAIL=$PUBLIC_AUTHOR_EMAIL \
    git -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m "con-ng $version"
echo "exported $(wc -l < "$work/paths" | tr -d ' ') files of $(git -C "$here" rev-parse --short HEAD) to $dest as con-ng $version"
