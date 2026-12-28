#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# br-external/board/logger-stop.sh on Buildroot's S01syslogd and S02klogd: told to stop a daemon
# that has died, they take its pid file away too, or console-sync would start it again. The two
# are Buildroot's without comments and restart; with an argument, those of that target tree.
set -u
fix=$PWD/br-external/board/logger-stop.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "$T/t/etc/init.d" "$T/bin"
for d in syslogd klogd; do
    n=S02klogd; [ $d = klogd ] || n=S01syslogd
    if [ -n "${1:-}" ]; then cp "$1/etc/init.d/$n" "$T/t/etc/init.d/$n"; continue; fi
    { printf '#!/bin/sh\nDAEMON="%s"\nPIDFILE="${PIDS:-/var/run}/$DAEMON.pid"\n' $d; cat << 'EOF'; } > "$T/t/etc/init.d/$n"

start() {
	start-stop-daemon --start --background --make-pidfile \
		--pidfile "$PIDFILE" --exec "/sbin/$DAEMON" -- -n
	status=$?
	if [ "$status" -eq 0 ]; then
		echo "OK"
	else
		echo "FAIL"
	fi
	return "$status"
}

stop() {
	printf 'Stopping %s: ' "$DAEMON"
	start-stop-daemon --stop --pidfile "$PIDFILE" --exec "/sbin/$DAEMON"
	status=$?
	if [ "$status" -eq 0 ]; then
		echo "OK"
	else
		echo "FAIL"
		return "$status"
	fi
	while start-stop-daemon --stop --test --quiet --pidfile "$PIDFILE" \
		--exec "/sbin/$DAEMON"; do
		sleep 0.1
	done
	rm -f "$PIDFILE"
	return "$status"
}

case "$1" in
	start|stop) "$1";;
esac
EOF
done
printf '#!/bin/sh\nexit 1\n' > "$T/bin/start-stop-daemon"; chmod +x "$T/bin/start-stop-daemon" # no such process
stop_dead() { # NAME: its stop with the daemon dead
    d=${1#S0?}; : > "$T/$d.pid"
    sed "s|^PIDFILE=.*|PIDFILE=$T/$d.pid|" "$T/t/etc/init.d/$1" > "$T/run"
    PATH="$T/bin:$PATH" sh "$T/run" stop > /dev/null 2>&1; rc=$?
}
if [ -z "${1:-}" ]; then
    stop_dead S02klogd; [ -e "$T/klogd.pid" ] || fail "Buildroot's own stop takes the file away: logger-stop.sh is not needed any more"
fi
sh "$fix" "$T/t" && sh "$fix" "$T/t" || fail "logger-stop.sh failed" # (twice: a tree built again)
for n in S01syslogd S02klogd; do
    sh -n "$T/t/etc/init.d/$n" || fail "$n does not parse"
    stop_dead $n
    [ ! -e "$T/${n#S0?}.pid" ] || fail "$n stop: the pid file of one that has died stays"
    [ $rc != 0 ] || fail "$n stop: said it stopped one"
done
echo '#!/bin/sh' > "$T/t/etc/init.d/S02klogd"
sh "$fix" "$T/t" 2> /dev/null && fail "a script it does not know passes"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
