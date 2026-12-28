# The serial console's login: root on that one terminal only, and by the image's own accounts,
# in force until the console service has written the unit's, with no password at all (the factory
# one is only in the service's users, never in the image). That login itself takes the right
# people: tests/opengear/test_console_login.sh (make opengear-pam).
rfs=${out:?}/images/rootfs.cpio
inimg() { cpio -i --quiet --to-stdout "$1" < "$rfs" 2> /dev/null; }
if [ "$(inimg etc/securetty | grep -v '^#')" = ttyAM0 ]; then ok "root may log in on ttyAM0 alone"
else fail "/etc/securetty: $(inimg etc/securetty | grep -v '^#' | tr '\n' ' ')"; fi
if grep -q '^ttyAM0::respawn:/sbin/getty ' "$target/etc/inittab"; then ok "the serial console's getty is on ttyAM0"
else fail "no getty on ttyAM0"; fi
if [ "$(inimg etc/pam.d/login | grep '^auth' | tr -s ' ' | tr '\n' ,)" = "auth required pam_securetty.so noconsole,auth optional pam_con_console.so,auth required pam_unix.so," ] &&
    [ -f "$target/usr/lib/security/pam_con_console.so" ]; then
    ok "pam.d/login: pam_securetty, then the unit's own passwords (and pam_con_console, which tells the record)"
else fail "pam.d/login: $(inimg etc/pam.d/login | grep '^auth')"; fi
bad=
for f in etc/accounts/shadow usr/share/con-ng/accounts-base/shadow; do
    [ "$(inimg "$f" | grep -c '^root:\*:')" = 1 ] || bad="$bad $f(root)"
    [ -z "$(inimg "$f" | awk -F: '$2 != "*"')" ] || bad="$bad $f"
done
if [ -z "$bad" ]; then ok "the image's accounts have no password"; else fail "accounts with a password, or with none asked:$bad"; fi
# No user may have the name of one of the image's own accounts (Go's list and C's).
inimg usr/share/con-ng/accounts-base/passwd > "$work/accounts-passwd"
if why=$(sh "$here/../test_reserved_names.sh" "$work/accounts-passwd" 2>&1); then ok "the image's accounts are names no user can have"
else fail "$(echo "$why" | grep '^FAIL' | tr '\n' ' ')"; fi
