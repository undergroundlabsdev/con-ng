#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# lighttpd's modules: those our lighttpd.conf loads stay (some are built into the program and
# have no file), the others go, HTTP/2 (switched off there) and its hash library with them, the
# watcher program and the package's sample configuration (588 kB).
set -eu
t=${1:?target directory}
conf=$t/etc/lighttpd/lighttpd.conf
[ -d "$t/usr/lib/lighttpd" ] || exit 0

used=$(sed 's/#.*//' "$conf" | grep -o '"mod_[a-z0-9_]*"' | tr -d '"' | sort -u)
case "$used" in *mod_openssl*) ;; *) echo "20-lighttpd: $conf does not load mod_openssl" >&2; exit 1 ;; esac
grep -q '^server.feature-flags.*"server.h2proto" => "disable"' "$conf" ||
    { echo "20-lighttpd: $conf does not switch HTTP/2 off: mod_h2 would be needed" >&2; exit 1; }
for f in "$t"/usr/lib/lighttpd/*; do
    m=${f##*/}
    case " $(echo "$used" | tr '\n' ' ') " in *" ${m%.so} "*) ;; *) rm -f "$f" ;; esac
done
rm -f "$t"/usr/lib/libxxhash.so* "$t"/usr/bin/xxh* "$t/usr/sbin/lighttpd-angel" \
    "$t/etc/lighttpd/modules.conf" "$t/etc/lighttpd/lighttpd.annotated.conf"
rm -rf "$t/etc/lighttpd/conf.d"
