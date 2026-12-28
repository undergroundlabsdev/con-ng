# The console port's getty shows the login notice (console-sync's copy) before its prompt,
# in place of /etc/issue ("con-ng", which the prompt's host name already says), and the
# login does not show it again (no /etc/motd).
if grep -q '^ttyAM0:.*getty .*-f /run/con-ng/issue ' "$target/etc/inittab"; then ok "getty on ttyAM0 shows the login notice"
else fail "inittab: no getty on ttyAM0 with -f /run/con-ng/issue: $(grep getty "$target/etc/inittab")"; fi
if [ -e "$target/etc/motd" ] || [ -L "$target/etc/motd" ]; then fail "/etc/motd shows the notice a second time"
else ok "no /etc/motd"; fi
