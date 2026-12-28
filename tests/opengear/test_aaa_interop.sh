#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-aaa and con-aaa-tls against the Go service's own tests, on the build VM: the Go package
# (console/internal/aaa), copied aside, with its Check, MakeRequest, SetCert, SetCA and Info
# answered by the two helpers (aaa-interop/helpers.go) instead of its own code. Its tests, with
# their servers (RADIUS, RadSec, TACACS+ in TCP and in TLS 1.3, written from the RFCs), then
# test the C; aaa-interop/zz_interop_test.go adds what those leave out: servers that are silent,
# slow, talk nonsense or show the wrong certificate, and the panel's texts against Go's.
#
# Usage: test_aaa_interop.sh HELPERS   (the folder of con-aaa and con-aaa-tls, e.g. console-c's
#                                       build/check after make check: with the sanitizers)
#   GO         the go program (default go)
#   T_RUNNER   words before each helper (qemu-arm ...: the target's own programs)
# Go's caches are the caller's (GOCACHE, GOMODCACHE). It listens on 127.0.0.1 only.
set -eu
helpers=$(cd "${1:?usage: test_aaa_interop.sh HELPERS}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$root/console" "$work/console"
p=$work/console/internal/aaa
sed -i 's/^func Check(/func goCheck(/' "$p/aaa.go"
sed -i 's/^func loadTLS(/func goLoadTLS(/; s/^func MakeRequest(/func goMakeRequest(/; s/^func SetCert(/func goSetCert(/
s/^func SetCA(/func goSetCA(/; s/^func Info(/func goInfo(/' "$p/tlsfiles.go"
[ "$(cat "$p/aaa.go" "$p/tlsfiles.go" | grep -c '^func go[A-Z]')" = 6 ] || { echo "FAIL: the Go package has changed"; exit 1; }
cp "$here"/aaa-interop/*.go "$p/"
cd "$work/console"
# Not the two tests of users' rights in a server's answer: the C version does not take them
# (docs/opengear/con-consoled-web-contracts.md), and its helpers do not tell them. Nor those of LDAP
# and of kept keys: no helper answers there, they are Go against Go, slow, and in every run of the Go tests.
# (TestCAWithTheSetting and TestBind...: LDAP's CA is changed under Go's lock, which the C helper waits for.)
CON_AAA=$helpers ${GO:-go} test -count=1 ${T_VERBOSE:+-v} -skip '^Test((RADIUS|TACACS)Rights$|LDAP|Kept|CAWithTheSetting$|Bind(BelongsToItsCA|WhileCAChanges)$)' ./internal/aaa/
