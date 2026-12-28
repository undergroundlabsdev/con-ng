# The safe shutdown: init becomes con-hold (inittab's ::restart:), and halt and poweroff are
# con-power, not BusyBox's, after which the hardware watchdog would restart the unit.
if [ "$(grep -c '^::restart:' "$target/etc/inittab")" = 1 ] && grep -qx '::restart:/usr/sbin/con-hold' "$target/etc/inittab" &&
    [ -x "$target/usr/sbin/con-hold" ] && [ -x "$target/usr/sbin/con-power" ]; then ok "a shutdown ends in con-hold"
else fail "con-hold, con-power or inittab's ::restart: line is missing"; fi
for l in halt poweroff; do
    if [ "$(readlink "$target/sbin/$l")" = /usr/sbin/con-power ]; then ok "$l is con-power"; else fail "$l is $(readlink "$target/sbin/$l")"; fi
done
