# lighttpd starts with the modules of our lighttpd.conf (-tt loads them), and what it does not
# load is not in the image (post-build.d/20-lighttpd.sh). TLS itself: make opengear-lighttpd.
{
    echo 'server.document-root = "/tmp"'
    echo 'server.port = 8080'
    sed -n '/^server.modules = (/,/^)/p; /^server.feature-flags/p' "$target/etc/lighttpd/lighttpd.conf"
} > "$work/l.conf"
if grep -q mod_openssl "$work/l.conf" &&
    msg=$(run "$target/usr/sbin/lighttpd" -tt -m "$target/usr/lib/lighttpd" -f "$work/l.conf" 2>&1); then
    ok "lighttpd loads its modules: $(find "$target/usr/lib/lighttpd" -type f | sed 's|.*/||' | sort | tr '\n' ' ')"
else
    fail "lighttpd -tt: ${msg:-no mod_openssl in the image's lighttpd.conf}"
fi
bad=
for f in "$target"/usr/lib/lighttpd/*; do
    m=${f##*/}
    grep -q "\"${m%.so}\"" "$work/l.conf" || bad="$bad $m"
done
if [ -z "$bad" ]; then ok "no lighttpd module that is not loaded"; else fail "lighttpd modules nobody loads:$bad"; fi
