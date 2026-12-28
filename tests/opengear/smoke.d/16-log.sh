# A syslogd that hangs holds up nobody: the C library waits a second at most (patches/musl), and
# console-sync asks (log-ask) and starts another one (syslogd-watch).
if grep -qs '0100-syslog-does-not-wait-for-ever.patch' "$out"/build/musl-*/.applied_patches_list; then ok "the C library does not wait for a syslogd that hangs"
else fail "musl was built without the patch for syslog()"; fi
if [ -x "$target/usr/libexec/con-ng/log-ask" ] && [ -s "$target/usr/lib/con-ng/syslogd-watch" ] && grep -q '^    log_watch$' "$target/usr/lib/con-ng/console-sync"; then ok "console-sync watches syslogd"
else fail "no log-ask or syslogd-watch for console-sync"; fi
