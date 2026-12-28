# PAM: the modules /etc/pam.d and /usr/lib/pam.d/other (pam_deny) name are there, and no other (post-build.d/10-pam.sh). That they
# decide logins: make opengear-pam and the end-to-end tests.
want=$(sed -n '/^[[:space:]]*#/d; s/.*[[:space:]]\(pam_[a-z0-9_]*\.so\).*/\1/p' "$target"/etc/pam.d/* "$target"/usr/lib/pam.d/other | sort -u | tr '\n' ' ')
got=$(find "$target/usr/lib/security" -mindepth 1 | sed 's|.*/||' | sort | tr '\n' ' ')
if [ -n "$want" ] && [ "$want" = "$got" ]; then ok "the PAM modules are those PAM's settings name: $got"
else fail "PAM modules: $got; its settings name: $want"; fi
if [ -x "$target/usr/sbin/unix_chkpwd" ]; then ok "pam_unix's unix_chkpwd"; else fail "no unix_chkpwd"; fi
other=$(grep -v '^#' "$target/usr/lib/pam.d/other" 2> /dev/null | grep . | tr -s ' \t' ' ' | sort | tr '\n' ,)
if [ "$other" = "account required pam_deny.so,auth required pam_deny.so,password required pam_deny.so,session required pam_deny.so," ] &&
    [ ! -e "$target/etc/pam.d/other" ] && [ -f "$target/usr/lib/security/pam_deny.so" ]; then ok "a service PAM has no file for is refused"
else fail "PAM's \"other\": $other"; fi
