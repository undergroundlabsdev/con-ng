#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: export-public.sh DEST [VERSION]
#
# Makes the public repository: the tracked files of HEAD, minus the paths listed in HEAD's
# public-exclude.txt, in DEST (which must not exist), as one commit "con-ng VERSION (preview)"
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
set -eu
usage() { sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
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
grep -r -n -a -i -E -f "$PUBLIC_FORBIDDEN" . 2> /dev/null | cut -d: -f1,2 | sed 's#^\./##' > "$work/hits" || true
report "a forbidden pattern in the text at"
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
grep -r -n -a -E 'BEGIN [A-Z0-9 ]*PRIVATE KEY' . 2> /dev/null | cut -d: -f1,2 | sed 's#^\./##' > "$work/hits" || true
report "a private-key header at"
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
    git -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m "con-ng $version (preview)"
echo "exported $(wc -l < "$work/paths" | tr -d ' ') files of $(git -C "$here" rev-parse --short HEAD) to $dest as con-ng $version (preview)"
