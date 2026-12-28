# LDAP (CON_NG_CONSOLE_C_LDAP at the build; the SLC's check is A62 of tests/test_artifacts.sh): con-consoled,
# con-aaa-tls and con-ldap have it all three, or none of them. With it: con-aaa-tls answers the directory's
# question, is linked with nothing but OpenSSL and the C library, the kernel has the filter it shuts itself in
# with, and lighttpd lets a setting with its CA through. LDAP=1 here: it must be there; LDAP=0: it must not.
f=$target/usr/lib/con-ng/con-aaa-tls
svc=0 cmd=0 ask=0
if strings "$target/usr/sbin/con-consoled" | grep -qF /api/aaa/ldap; then svc=1; fi
if [ -x "$target/usr/sbin/con-ldap" ]; then cmd=1; fi
rc=0; said=$(echo x | run "$f" ldap-login 2>&1) || rc=$?
case $rc in
1) ask=1 ;; # a damaged question
2) ;;       # a job it does not know
*) fail "con-aaa-tls ldap-login with a damaged question exits $rc and says '$said'" ;;
esac
case $svc$cmd$ask in
111)
    if [ "${LDAP:-1}" = 0 ]; then fail "LDAP=0, and the image has LDAP"; else ok "LDAP: con-consoled, con-aaa-tls and con-ldap"; fi
    bad=
    for l in $("$READELF" -d "$f" 2> /dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
        case $l in libssl.so.* | libcrypto.so.* | libc.so*) ;; *) bad="$bad $l" ;; esac
    done
    if [ -z "$bad" ]; then ok "con-aaa-tls needs OpenSSL and the C library alone"; else fail "con-aaa-tls needs$bad"; fi
    if grep -qx 'CONFIG_SECCOMP_FILTER=y' "$kconfig"; then ok "the kernel has the filter con-aaa-tls shuts itself in with"
    else fail "the kernel has no CONFIG_SECCOMP_FILTER"; fi
    bad=
    for u in /api/aaa /api/aaa/test; do
        grep -A1 -F "\$HTTP[\"url\"] == \"$u\" {" "$target/etc/lighttpd/lighttpd.conf" | grep -q 'server.max-request-size = 160$' || bad="$bad $u"
    done
    if [ -z "$bad" ]; then ok "lighttpd takes a setting with its CA"; else fail "lighttpd's limit is not 160 KiB for$bad"; fi
    ;;
000) if [ "${LDAP:-0}" = 1 ]; then fail "LDAP=1, and the image has no LDAP"; else ok "no LDAP in con-consoled, con-aaa-tls, nor con-ldap"; fi ;;
*) fail "LDAP by halves: con-consoled $svc, con-ldap $cmd, con-aaa-tls $ask" ;;
esac
bad=$(find "$target/lib" "$target/usr/lib" -name 'libldap*' -o -name 'liblber*')
if [ -z "$bad" ]; then ok "no LDAP library"; else fail "in the image: $bad"; fi
