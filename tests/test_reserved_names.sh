#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The names no user of the unit may have are those of the unit's own accounts, on both makes
# the same (backups move between them): the list in console/internal/auth/store.go is
# compared with the one in console-c/src/users.c, and with every account an image gets: the
# users tables of the packages here, Buildroot's skeleton, and the recovery store's account,
# which is made on the unit.
#
# Usage: tests/test_reserved_names.sh [PASSWD ...]   (also these files' accounts, such as an
# image's accounts-base/passwd; the artifact checks give theirs)
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

# The quoted names between the line that begins the list and its closing brace.
names_in() { sed -n "/$2/,/}/p" "$1" | sed 's,//.*,,;s,/\*.*\*/,,' | grep -o '"[^"]*"' | tr -d '"'; }
names_in "$here/console/internal/auth/store.go" '^var systemNames = ' > "$work/go"
names_in "$here/console-c/src/users.c" '^static const char \*const system_names\[\] = ' > "$work/c"
for l in go c; do
    [ -s "$work/$l" ] || fail "the $l list was not found"
    [ -z "$(sort "$work/$l" | uniq -d)" ] || fail "the $l list has a name twice: $(sort "$work/$l" | uniq -d | tr '\n' ' ')"
    sort -u "$work/$l" > "$work/$l.sorted"
done
cmp -s "$work/go.sorted" "$work/c.sorted" || fail "the two lists differ: $(comm -3 "$work/go.sorted" "$work/c.sorted" | tr -d '\t' | tr '\n' ' ')"

# NAME WHERE, one a line. The first field of a users table's line is the account ("-": only
# a group). $(...) in a table would hide a name from this: refused.
{
    for n in root daemon bin sys sync mail www-data operator nobody; do echo "$n Buildroot's-skeleton"; done
    echo "recovery the-recovery-store"
    for mk in "$here"/br-external/package/*/*.mk; do
        awk -v f="${mk##*/}" '/^define [A-Z0-9_]*_USERS[ \t]*$/ { t = 1; next } /^endef/ { t = 0 }
            t && NF && $1 != "-" { print $1, f }' "$mk"
    done
    for d in "$here"/br-external/configs/*; do
        sed -n 's/^BR2_ROOTFS_USERS_TABLES="\(.*\)"/\1/p' "$d" | grep -q . && echo "a-users-table-this-test-does-not-read ${d##*/}"
    done
    for p in "$@"; do
        [ -s "$p" ] || { echo "no-such-file $p"; continue; }
        cut -d: -f1 "$p" | sed "s,\$, $p,"
    done
} > "$work/accounts"
for must in consoled uplink lighttpd sshd; do
    grep -q "^$must .*\.mk\$" "$work/accounts" || fail "$must: not found in the packages' users tables (has their form changed?)"
done
while read -r n where; do
    grep -qxF -e "$n" "$work/go" || fail "$n ($where) is an account of the unit's own, and a user may have its name: add it to console/internal/auth/store.go and to console-c/src/users.c"
done < "$work/accounts"

if [ "$failures" -gt 0 ]; then echo "test_reserved_names: $failures failure(s)"; exit 1; fi
echo "test_reserved_names: all passed"
