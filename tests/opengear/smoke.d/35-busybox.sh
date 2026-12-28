# BusyBox has the clock nobody sets (patch 0102, udhcpd's leases, does nothing without it), and the
# log daemons' stop holds for one that has died (board/logger-stop.sh).
if cat "$out"/build/busybox-*/.config 2> /dev/null | grep -qx 'CONFIG_MONOTONIC_SYSCALL=y'; then ok "busybox was built with MONOTONIC_SYSCALL"
else fail "busybox was built without MONOTONIC_SYSCALL"; fi
for f in S01syslogd S02klogd; do
    if [ "$(grep -c 'rm -f "$PIDFILE"' "$target/etc/init.d/$f" 2> /dev/null)" = 2 ]; then ok "$f stop takes the pid file of one that has died away"
    else fail "$f stop leaves the pid file of one that has died"; fi
done
