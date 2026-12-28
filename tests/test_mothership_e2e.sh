#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The whole system on one machine: the real mothership, con-uplink and con-consoled binaries,
# built with the patched Go, enrol a simulated unit (con-consoled -sim, its 16 simulated
# ports), link, find its port in the Branches tree, bookmark it, follow its old link to the
# front page's window, open its terminal through mothership's web (a line echoed, a break, a
# settings change, the unit's policy lowered to watch while it is open), report health, keep
# the unit's database and the tag database (and be sent neither again once it holds them),
# raise an alert from a port (seen on the Alerts page, in the tree and the summary, acknowledged
# there and on the unit), keep the events made while con-uplink is away, survive mothership's restart, carry port tags both ways (set on mothership and on the
# unit's API, renamed, gathered by constellations; then 1024 tags at the limits), join again
# on the same device with a new join code and handle the device's removal. Takes about two
# minutes a run (con-uplink's health interval is 60 s), so `make mothership-e2e` runs it,
# not `make unit` or `make console-test`. With MSHIP_E2E_IPV6=1 the whole run is over ::1
# instead of 127.0.0.1 (`make mothership-e2e` does both).
# With MSHIP_E2E_OLD=mothership or unit, that side is built from the older tree MSHIP_E2E_OLD_SRC
# (the commit a round started from): the same run, but what the older side does not know must be
# offered nowhere; and an older mothership's database is opened by the new one, then by the older
# one again.
# Every listener is on that address or a unix
# socket in the run's temporary directory. The state directories are in memory (/dev/shm, if
# it has the room): each of the hundreds of small files written there is synced, which a disk
# kept busy by a build can hold up for longer than the test waits.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
GO="$here/out/go-patched/bin/go"
[ -x "$GO" ] || { echo "FAIL: $GO is missing (make go-patched)"; exit 1; }

work=$(mktemp -d)
state=$work
if [ -w /dev/shm ] && [ "$(df -Pk /dev/shm | awk 'NR == 2 { print $4 }')" -ge 65536 ]; then
	state=$(mktemp -d /dev/shm/mothership-e2e.XXXXXX)
fi
MS_PID=
UP_PID=
CC_PID=
DEV_PID=
POWER_PID=
USB_PID=
HELPER_PID=

cleanup() {
	status=$?
	trap - EXIT INT TERM HUP
	[ -n "$UP_PID" ] && kill "$UP_PID" 2>/dev/null || true
	[ -n "$MS_PID" ] && kill "$MS_PID" 2>/dev/null || true
	[ -n "$CC_PID" ] && kill "$CC_PID" 2>/dev/null || true
	[ -n "$DEV_PID" ] && kill "$DEV_PID" 2>/dev/null || true
	[ -n "$POWER_PID" ] && kill "$POWER_PID" 2>/dev/null || true
	[ -n "$USB_PID" ] && kill "$USB_PID" 2>/dev/null || true
	[ -n "$HELPER_PID" ] && kill "$HELPER_PID" 2>/dev/null || true
	[ -n "$UP_PID" ] && wait "$UP_PID" 2>/dev/null || true
	[ -n "$MS_PID" ] && wait "$MS_PID" 2>/dev/null || true
	[ -n "$CC_PID" ] && wait "$CC_PID" 2>/dev/null || true
	# only the directory this script made, and only if it is where mktemp puts them
	case "$work" in
	"${TMPDIR:-/tmp}"/tmp.*) rm -rf "$work" ;;
	esac
	case "$state" in
	/dev/shm/mothership-e2e.*) rm -rf "$state" ;;
	esac
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# fail: with what is needed to tell why: a program that has ended, and each one's last lines
# (con-uplink's are in the system log, tag uplink, where there is one).
fail() {
	echo "FAIL: $*"
	for p in "mothership $MS_PID" "con-uplink $UP_PID" "con-consoled $CC_PID"; do
		[ -z "${p#* }" ] || kill -0 "${p#* }" 2>/dev/null || echo "FAIL: ${p% *} (pid ${p#* }) has ended"
	done
	for f in mothership uplink consoled; do
		[ -s "$work/$f.log" ] && { echo "--- $f.log:"; tail -n 15 "$work/$f.log"; }
	done
	exit 1
}

# wait_for SECONDS DESCRIPTION COMMAND...: poll once a second; on a timeout, the end of
# what the command said the last time is shown.
wait_for() {
	secs=$1; what=$2; shift 2
	i=0
	while ! "$@" >"$work/wait.out" 2>&1; do
		i=$((i + 1))
		[ "$i" -le "$secs" ] || fail "$what (not within $secs s)$(tail -n 3 "$work/wait.out" | sed 's/^/; /')"
		sleep 1
	done
	echo "ok: $what (after $i s)"
}

if [ "${MSHIP_E2E_IPV6:-}" = 1 ]; then
	host=::1 hostport='[::1]'
	family=AF_INET6
	echo "run: over IPv6 ([::1])"
else
	host=127.0.0.1 hostport=127.0.0.1
	family=AF_INET
	echo "run: over IPv4 (127.0.0.1)"
fi

free_port() {
	python3 -I -c 'import socket, sys
s = socket.socket(getattr(socket, sys.argv[1])); s.bind((sys.argv[2], 0)); print(s.getsockname()[1])' "$family" "$host"
}

# ---- build: mothership, con-uplink and the test's web clients with the current crypto
# module (no GOFIPS140); con-consoled as the image builds it (the FIPS module v1.0.0) ----
bin="$work/bin"; mkdir "$bin"
# con-uplink reads what the unit says of itself (its model and number of ports) from a
# system root of the test's own, where this host's /proc is all but the unit's 16 ports:
# mothership offers a terminal on no port beyond the count the hello gives.
sys_root="$work/root"
mkdir -p "$sys_root/sys/firmware/x15"
echo 16 >"$sys_root/sys/firmware/x15/nports"
ln -s /proc "$sys_root/proc"
# con-consoled has a root of its own too, that of a model with USB sockets: tests/usb_adapter.py
# plugs made-up adapters in there.
cc_root="$state/cc-root"
mkdir -p "$cc_root/sys/firmware/x15" "$cc_root/sys/class/tty" "$cc_root/dev"
echo 49 >"$cc_root/sys/firmware/x15/model"
ln -s /etc "$cc_root/etc"
# Its proc/ is this host's but for what tells one start of the unit from another; it runs from bank 2.
mkdir -p "$cc_root/proc/sys/kernel/random" "$cc_root/sys/bus/i2c/devices/0-0057"
for f in cpuinfo loadavg meminfo mounts net stat version; do ln -s "/proc/$f" "$cc_root/proc/$f"; done
cat /proc/sys/kernel/random/uuid >"$cc_root/proc/sys/kernel/random/boot_id"
echo '90000.00 80000.00' >"$cc_root/proc/uptime"
echo 'console=ttyS0' >"$cc_root/proc/cmdline"
echo card >"$cc_root/dev/con-ng-root-mode"
echo 2 >"$cc_root/sys/bus/i2c/devices/0-0057/bank"
# con-consoled asks for a restart in a run-time folder of the test's own, never the host's; in memory,
# as /run is on a unit: the request is synced.
power_run="$state/power"; mkdir -p "$power_run/console"
echo yes >"$power_run/boot-confirmed"
old=${MSHIP_E2E_OLD:-}
case "$old" in
'' | mothership | unit) ;;
*) fail "MSHIP_E2E_OLD=$old: mothership or unit" ;;
esac
[ -z "$old" ] || [ -d "${MSHIP_E2E_OLD_SRC:-}/console/cmd" ] || fail "MSHIP_E2E_OLD_SRC names no older tree"
build_ms() { (cd "$1/console" && env -u GOFIPS140 GOTOOLCHAIN=local CGO_ENABLED=0 "$GO" build -o "$2" ./cmd/mothership); }
build_unit() {
	(cd "$1/console" &&
		env -u GOFIPS140 GOTOOLCHAIN=local CGO_ENABLED=0 "$GO" build -o "$bin/" -ldflags "-X main.sysRoot=$sys_root" ./cmd/con-uplink &&
		GOFIPS140=v1.0.0 GOTOOLCHAIN=local CGO_ENABLED=0 "$GO" build -o "$bin/" -ldflags "-X main.powerRun=$power_run -X main.fsRoot=$cc_root" ./cmd/con-consoled)
}
(cd "$here/console" && env -u GOFIPS140 GOTOOLCHAIN=local CGO_ENABLED=0 "$GO" build -o "$bin/" ./tools/mshipcheck ./tools/webcheck) ||
	fail "build of the web clients"
build_ms "$here" "$bin/mothership" || fail "build of mothership"
if [ "$old" = mothership ]; then
	mv "$bin/mothership" "$bin/mothership-new"
	build_ms "$MSHIP_E2E_OLD_SRC" "$bin/mothership-old" || fail "build of the older mothership"
	cp "$bin/mothership-old" "$bin/mothership"
fi
unit_src=$here
[ "$old" != unit ] || unit_src=$MSHIP_E2E_OLD_SRC
build_unit "$unit_src" || fail "build of the unit's programs"
[ -z "$old" ] || echo "run: with an older $old"
echo "ok: built mothership, con-uplink, con-consoled, mshipcheck and webcheck"

# The unit: con-consoled's state directory is con-uplink's too (the policy file and
# mothership's files are kept there); the two run as this same user, so the mothership
# socket's check of its peer's uid lets con-uplink in.
ms_state="$state/ms"; unit_state="$state/unit"; status_file="$unit_state/uplink.json"
sock="$work/mothership.sock"; usock="$work/uplink.sock"
mkdir -m 0700 "$ms_state" "$unit_state"
link_port=$(free_port); web_port=$(free_port); unit_port=$(free_port)
ms() { "$bin/mothership" -state "$ms_state" "$@"; }
up() { "$bin/con-uplink" -state "$unit_state" -status "$status_file" -mothership-socket "$sock" -uplink-socket "$usock" "$@"; }
cc() { "$bin/con-consoled" -state "$unit_state" "$@"; }

# The unit's administrator, and its policy for mothership: manage (the default is use), as
# set on the unit before it joins, so that mothership may change a port's settings.
unit_pass='a unit password for the test'
printf '%s\n' "$unit_pass" | cc passwd admin 2>/dev/null || fail "con-consoled passwd"
cc policy ports manage 2>/dev/null || fail "con-consoled policy ports manage"
# (the binaries themselves in the background, not the functions: $! must be their process)
start_unit() {
	rm -f "$sock"
	"$bin/con-consoled" -state "$unit_state" -sim -listen "$hostport:$unit_port" -mothership-socket "$sock" \
		-uplink-socket "$usock" >>"$work/consoled.log" 2>&1 &
	CC_PID=$!
	wait_for 20 "con-consoled's mothership socket is there" test -S "$sock"
}
start_unit

start_mothership() {
	"$bin/mothership" -state "$ms_state" -listen "$hostport:$web_port" -link "$hostport:$link_port" \
		>>"$work/mothership.log" 2>&1 &
	MS_PID=$!
	wait_for 20 "mothership's control socket answers" ms devices
}

stop_mothership() {
	kill -TERM "$MS_PID"
	i=0
	while kill -0 "$MS_PID" 2>/dev/null; do
		i=$((i + 1)); [ "$i" -le 20 ] || fail "mothership did not exit after SIGTERM"
		sleep 1
	done
	wait "$MS_PID" 2>/dev/null || true
	MS_PID=
}

ms -name "$host" -link "$hostport:$link_port" init >/dev/null || fail "init"
start_mothership
# init made admin/admin, who must change it: passwd gives admin its password (and clears that)
printf 'correct horse battery\ncorrect horse battery\n' | ms passwd admin >/dev/null || fail "passwd admin"
ms addbranch Lab/Rack1 >/dev/null || fail "addbranch"
out=$(ms adddevice sim1 -branch Lab/Rack1) || fail "adddevice"
join=$(printf '%s\n' "$out" | grep '^doas con-mothership join ') || fail "no join line in: $out"
set -- $join
[ $# -eq 7 ] || fail "join line has $# words: $join"
addr=$4 name=$5 code=$6 fp=$7
# the code on standard input ("-"), as the unit's web UI gives it
printf '%s\n' "$code" | up join "$addr" "$name" - "$fp" >/dev/null || fail "con-uplink join (the code on standard input)"

"$bin/con-uplink" -state "$unit_state" -status "$status_file" -mothership-socket "$sock" -uplink-socket "$usock" \
	>"$work/uplink.log" 2>&1 &
UP_PID=$!

sim_online() { ms devices | grep -Eq '^sim1 Root/Lab/Rack1 online '; }
sim_health() { ms devices | grep -Eq '^sim1 Root/Lab/Rack1 online health '; }
link_state() { # link_state true|false: the status file's first link
	python3 -I -c '
import json, sys
l = json.load(open(sys.argv[1]))["links"]
sys.exit(0 if l and str(l[0]["connected"]).lower() == sys.argv[2] else 1)' "$status_file" "$1"
}
last_error() { # the status file's first link's error equals $1
	python3 -I -c '
import json, sys
l = json.load(open(sys.argv[1]))["links"]
sys.exit(0 if l and l[0]["error"] == sys.argv[2] else 1)' "$status_file" "$1"
}
db_count() { # (the file is signed: {db: base64 JSON, sig}) how many times the unit's database lists this mothership's address
	python3 -I -c '
import base64, json, sys
db = json.loads(base64.b64decode(json.load(open(sys.argv[1]))["db"]))
print(sum(1 for m in db["motherships"] if m["address"] == sys.argv[2]))' "$unit_state/mothership-db.json" "$addr"
}
db_once() { [ "$(db_count)" = 1 ]; }

wait_for 15 "sim1 is online in Root/Lab/Rack1" sim_online

# ---- a port's terminal and its settings, through mothership (while the health report is
# on its way) ----
# Root's admin is admin on every branch (manage on a port), the unit's policy says manage:
# the terminal is opened to use the port and its settings may be changed. Then the unit's
# administrator lowers the policy to watch on the unit while the terminal is open: what is
# typed from then on is not sent, the terminal stays (the unit's own web terminal, typing at
# the same port, shows on it), and mothership's page offers the ports to watch only.
# First the front page's ways to the port: the Branches tree (from Root down) lists it with
# its label as the unit answered, a bookmark of it is kept and listed, and its old link
# /d/ID/p/1 leads to its window on the front page (/?open=ID:1).
export MSHIPCHECK_PASS='correct horse battery' WEBCHECK_PASS="$unit_pass"
unit_url="https://$hostport:$unit_port"
policy_watch="'$bin/con-consoled' -state '$unit_state' policy ports watch"
unit_types="'$bin/webcheck' -url '$unit_url' -user admin -port 1 -send 'help\\r' -expect 'Commands:'"
"$bin/mshipcheck" -url "https://$hostport:$web_port" -cert "$ms_state/web-cert.pem" -user admin -device sim1 -wait 20s \
	ports 16 open \
	tree 1 'sim1 – port 1 (1)' \
	bookmark 1 \
	link 1 \
	open 1 \
	send 'echo-check-4711\r' expect 'echo-check-4711' \
	break expect '[break received]' \
	set 1 baud=19200 \
	send 'show version\r' expect 'Line: 19200 8N1' \
	run "$policy_watch" \
	expect "[the unit's policy now lets mothership only watch this port: what you type is not sent]" \
	send 'not-sent-4711\r' absent 'not-sent-4711' 3s \
	ports 16 watch \
	run "$unit_types" expect 'Commands: help' \
	alive close || fail "port 1 through mothership"

# The settings change is the unit's: its own web API gives the new speed.
out=$("$bin/webcheck" -url "$unit_url" -user admin -port 1 -show) || fail "the unit's /api/ports: $out"
printf '%s\n' "$out" | grep -q '"baud":19200' || fail "the unit's /api/ports does not give port 1 at 19200: $out"
echo "ok: the unit's /api/ports gives port 1 at 19200"

# The unit's audit log has each of these as "admin via mothership".
audit_has() { grep -F -- "admin via mothership - admin via mothership: $1" "$unit_state/audit.log"; }
for what in 'terminal on port 1 (use)' 'port 1 settings: name "", 19200 8N1, on,' \
	"terminal on port 1: watching only from now on (the unit's policy)"; do
	audit_has "$what" >/dev/null || fail "the unit's audit log has no \"admin via mothership: $what\": $(cat "$unit_state/audit.log")"
done
wait_for 10 "the unit's audit log has the terminal's end, via mothership" audit_has 'terminal on port 1 ended: '
echo "ok: the unit's audit log has the terminal, the settings and the policy's change, via mothership"
wait_for 75 "sim1's health report has arrived" sim_health
wait_for 15 "the unit's database lists this mothership once" db_once
link_state true || fail "the uplink's status does not show the link up"

# ---- the mothership is known by its ID, not by the address dialled ----
# The unit pinned the ID in mothership's certificate (con-ng:mothership:ID); the certificate
# is issued to that ID alone and names no address (no IP or DNS SAN). The unit is pointed at
# "localhost", a name the certificate does not carry: it must link all the same, and stay
# there when mothership pushes its database again (which lists the address from init).
# (Before the section that restarts mothership: the address is put back at its end.)
cu() { "$bin/con-uplink" -state "$unit_state" -status "$status_file" -mothership-socket "$sock" -uplink-socket "$usock" "$@"; }
status_field() { # status_field NAME: mothership_id from con-uplink status, else the first link's field
	{ cu status --json 2> /dev/null || cu status; } | python3 -I -c '
import json, sys
st = json.load(sys.stdin)
if sys.argv[1] == "mothership_id":
    print(st.get("mothership_id", ""))
else:
    print(st["links"][0].get(sys.argv[1], "") if st.get("links") else "")' "$1"
}
ms_id=$(status_field mothership_id) || fail "con-uplink status"
[ -n "$ms_id" ] || fail "con-uplink status shows no mothership_id: $(cu status)"
echo "ok: the unit pins mothership's ID ($ms_id)"
linked_at() { # linked_at ADDRESS: up at that address, with the same mothership ID
	[ "$(status_field address)" = "$1" ] && [ "$(status_field mothership_id)" = "$ms_id" ] && link_state true && sim_online
}
unit_db_sum() { sha256sum "$unit_state/mothership-db.json" | cut -d ' ' -f 1; }
cu address "localhost:$link_port" >/dev/null || fail "con-uplink address localhost:$link_port"
wait_for 30 "the unit is linked at localhost:$link_port (a name outside the certificate), same mothership ID" linked_at "localhost:$link_port"
# mothership pushes its database again (a tag on a port changes it, the tag is taken off
# after): the unit takes it, and the address set by hand stays.
db_before=$(unit_db_sum)
ms addtag idcheck >/dev/null || fail "addtag idcheck"
ms porttags sim1 3 idcheck >/dev/null || fail "porttags sim1 3 idcheck"
db_changed() { [ "$(unit_db_sum)" != "$db_before" ]; }
wait_for 30 "mothership's database was pushed again and the unit took it" db_changed
sleep 12
ms porttags sim1 3 >/dev/null || fail "porttags sim1 3 (none)"
ms deltag idcheck >/dev/null || fail "deltag idcheck"
linked_at "localhost:$link_port" || fail "the unit is not linked at localhost:$link_port after the database push (address: $(status_field address))"
echo "ok: the unit stays linked at localhost after mothership's database push"
cu address "$hostport:$link_port" >/dev/null || fail "con-uplink address $hostport:$link_port"
wait_for 30 "the unit is linked at $hostport:$link_port again" linked_at "$hostport:$link_port"

sim_offline() { ms devices | grep -Eq '^sim1 Root/Lab/Rack1 offline '; }
unit_get() { # unit_get PATH: the body of the unit's 200 answer to GET PATH (its administrator)
	"$bin/webcheck" -url "$unit_url" -user admin -call "GET $1" | sed -n 's/^HTTP 200 //p' | grep .
}
mship_check() { # mship_check STEP...: mothership's web pages, as Root's administrator
	"$bin/mshipcheck" -url "https://$hostport:$web_port" -cert "$ms_state/web-cert.pem" -user admin -device sim1 "$@"
}

# ---- an alert from a port, events, and an outage ----
# The unit's policy goes back to manage (the section above lowered it), port 1's alert text is
# set through mothership, and a line with the text typed in port 1's terminal comes back from
# the simulated port's echo: the unit raises the alert, con-uplink relays it on the events
# stream, mothership stores it and shows it: the summary, the Branches tree's mark, the Alerts
# page. Root's administrator acknowledges it there, and the unit's own mark goes too. Then
# con-uplink is stopped, the unit makes activity events (a refused and a good web login) and
# con-uplink is started again: the device's history lists them, none stored twice.
"$bin/con-consoled" -state "$unit_state" policy ports manage 2>/dev/null || fail "con-consoled policy ports manage (again)"
alert_text=E2EALERT-4711
unit_pending() { # the unit's /api/ports gives port 1 exactly $1 unacknowledged alerts
	"$bin/webcheck" -url "$unit_url" -user admin -call "GET /api/ports" | sed -n 's/^HTTP 200 //p' | python3 -I -c '
import json, sys
n = [p["alert"]["count"] for p in json.load(sys.stdin) if p["n"] == 1][0]
sys.exit(0 if n == int(sys.argv[1]) else "port 1 has %d alerts pending on the unit" % n)' "$1"
}
no_dup_events() { # no event stored twice: no (device, run, seq) and no id twice in the day files
	cat "$ms_state"/events/*.jsonl | python3 -I -c '
import json, sys
seen, ids, n = set(), set(), 0
for l in sys.stdin:
    e = json.loads(l)
    if "seq" not in e:
        continue
    k = (e["device"], e["run"], e["seq"])
    if k in seen or e["id"] in ids:
        sys.exit("an event stored twice: %s" % l)
    seen.add(k); ids.add(e["id"]); n += 1
print("%d events stored, none twice" % n)'
}
mship_check -wait 20s ports 16 open \
	set 1 "alerts=$alert_text" \
	open 1 send "typing $alert_text now\\r" expect "typing $alert_text now" \
	alerts 1 "$alert_text" marked 1 on alertspage "$alert_text" \
	close || fail "an alert from port 1 through mothership"
unit_pending 1 || fail "the unit does not hold the alert as pending: $(unit_get /api/ports)"
mship_check -wait 20s ack 1 noalerts marked 1 off || fail "acknowledging the alert on mothership"
wait_for 20 "the unit's /api/ports shows no alert pending on port 1" unit_pending 0

# ---- a defined system, by Telnet, to a device of the test's own; the restart ----
# A unit offers its systems from its own setting on, up to that level, never their address. The
# device keeps all that reaches it: nothing typed at watch may. An alert holds the device's own
# words: below manage the unit keeps it, and the system's address, to itself.
dev_host=127.0.0.2 # an address nothing else in the run has
: >"$work/device.log"
python3 -I "$here/tests/telnet_device.py" "$dev_host" "$work/device.log" "$work/device.port" &
DEV_PID=$!
wait_for 10 "the device is there" test -s "$work/device.port"
device_got() { grep -a -q -- "$1" "$work/device.log"; }
policy() { "$bin/con-consoled" -state "$unit_state" policy "$@" 2>&1; }
out=$("$bin/webcheck" -url "$unit_url" -user admin -call "POST /api/systems" \
	-body "{\"n\":101,\"name\":\"lab-telnet\",\"host\":\"$dev_host\",\"tcp_port\":$(cat "$work/device.port"),\"protocol\":\"telnet\",\"alerts\":[\"SYSALERT-4711\",\"SYSALERT-4712\"]}" 2>&1) || true
case "$out" in
*'HTTP 201 '*) echo "ok: a system by Telnet defined on the unit as NET-A" ;;
*) fail "POST /api/systems: $out" ;;
esac
mship_check -wait 5s ports 16 open systems - hidden lab-telnet noshutdown || fail "a system before the unit's setting allows it"

if [ -n "$old" ]; then
	# An older side offers no restart, whatever the unit's settings. An older unit offers no systems; an
	# older mothership may know them already, and then shows them as the setting allows.
	policy systems use >/dev/null || true
	policy admin on >/dev/null || fail "policy admin on"
	policy restart on >/dev/null || true
	sleep 12 # con-uplink looks at the settings every 10 s
	if [ "$old" = unit ]; then
		mship_check ports 16 open systems - hidden lab-telnet norestart || fail "with an older $old"
	else
		mship_check ports 16 open systems 101 hidden "$dev_host" norestart \
			open 101 expect 'lab login: ' send 'old-ms-4711\r' expect 'you typed: old-ms-4711' close || fail "with an older $old"
	fi
	policy systems none >/dev/null || true
	policy restart off >/dev/null || true
	policy admin default >/dev/null || fail "policy admin default"
	sleep 12
	mship_check systems - || fail "with an older $old, the setting none"
	echo "ok: with an older $old no restart is offered, and systems only as both sides know them"
else
	policy systems use >/dev/null || fail "policy systems use"
	watch_now="'$bin/con-consoled' -state '$unit_state' policy systems watch"
	manage_now="'$bin/con-consoled' -state '$unit_state' policy systems manage"
	none_now="'$bin/con-consoled' -state '$unit_state' policy systems none"
	mship_check -wait 20s systems 101 tree 101 'sim1 – lab-telnet (NET-A)' hidden "$dev_host" \
		open 101 expect 'Telnet: not encrypted' expect 'lab login: ' \
		send 'sys-echo-4711\r' expect 'you typed: sys-echo-4711' \
		send 'SYSALERT-4711\r' expect 'you typed: SYSALERT-4711' absent 'nothing more' 3s noalerts \
		run "$manage_now" expect-host 101 "$dev_host" \
		send 'SYSALERT-4712\r' expect 'you typed: SYSALERT-4712' \
		alerts 1 'SYSALERT-4712' marked 101 on ack 101 noalerts marked 101 off \
		run "$watch_now" expect 'only watch' \
		send 'not-sent-sys\r' absent 'not-sent-sys' 3s alive close \
		open 101 send 'not-sent-either\r' absent 'not-sent-either' 3s \
		run "$none_now" ended 'none of its systems' systems - || fail "a system through mothership"
	device_got sys-echo-4711 || fail "the device has not got what was typed at use"
	if device_got not-sent; then fail "what was typed at watch reached the device"; fi
	echo "ok: nothing typed at watch reached the device"
	audit_has 'terminal on NET-A' >/dev/null || fail "the unit's audit log has no terminal on NET-A via mothership"
	if grep -F "lab-telnet" "$work/mothership.log"; then fail "mothership's log names the unit's system"; fi

	# The restart: both the switch and "administration" are needed; a stand-in for con-power
	# answers; the link ends, the unit is back.
	policy restart on >/dev/null || fail "policy restart on"
	sleep 12
	mship_check norestart || fail "a restart with administration off"
	policy admin on >/dev/null || fail "policy admin on"
	(
		i=0
		while [ ! -s "$power_run/console/power.request" ]; do
			i=$((i + 1)); [ "$i" -le 300 ] || exit 1
			sleep 0.2
		done
		read -r id action _ who from <"$power_run/console/power.request"
		echo "$action $who $from" >"$work/power.asked"
		echo "$action" >"$power_run/power-now"
		echo "$id ok" >"$power_run/power.answer"
	) &
	POWER_PID=$!
	mship_check -wait 30s restart 'It is restarting' ||
		fail "a restart through mothership (the unit's log: $(tail -n 2 "$unit_state/audit.log"); con-power's folder: $(cd "$power_run" && head -v -- * console/* 2>/dev/null))"
	wait "$POWER_PID" || fail "the stand-in for con-power"
	POWER_PID=
	[ "$(cat "$work/power.asked")" = "restart admin mothership" ] || fail "con-power was asked: $(cat "$work/power.asked")"
	audit_has 'restart of the unit' >/dev/null || fail "the unit's audit log has no restart via mothership"
	kill -TERM "$UP_PID"
	wait "$UP_PID" 2>/dev/null || true
	UP_PID=
	wait_for 15 "sim1 is offline while it restarts" sim_offline
	rm -f "$power_run/power-now" "$power_run/power.answer" "$power_run/console/power.request"
	"$bin/con-uplink" -state "$unit_state" -status "$status_file" -mothership-socket "$sock" -uplink-socket "$usock" \
		>>"$work/uplink.log" 2>&1 &
	UP_PID=$!
	wait_for 30 "sim1 is back after its restart" sim_online
	mship_check hidden 'It is restarting' hidden 'has not come back' || fail "the device's page after the restart"
	policy restart off >/dev/null || fail "policy restart off"
	policy admin default >/dev/null || fail "policy admin default"
	sleep 12
	mship_check norestart || fail "a restart with the switch off"
fi
out=$("$bin/webcheck" -url "$unit_url" -user admin -call "DELETE /api/systems/101" 2>&1) || true
case "$out" in *'HTTP 20'*) echo "ok: the system removed again" ;; *) fail "DELETE /api/systems/101: $out" ;; esac

# ---- USB consoles: made-up adapters, pseudo-terminals behind a sys/ of the test's own ----
# Listed on mothership only while the unit's switch is on and the adapter is there; what hangs on
# one (a tag, an open tab) hangs on the adapter, never on the number.
if [ "$old" != unit ]; then
adapters() { # adapters plug|pull WORDS...: done once the file is taken
	what=$1; shift
	echo "$*" >"$work/usb.order" && mv "$work/usb.order" "$usb_ctl/$what"
	i=0
	while [ -e "$usb_ctl/$what" ]; do
		i=$((i + 1)); [ "$i" -le 100 ] || fail "the adapters do not $what"
		sleep 0.1
	done
}
usb_new() { # the key of the adapter that waits to be set up
	unit_get /api/usb-consoles | python3 -I -c '
import json, sys
new = json.load(sys.stdin)["new"]
print(new[0]["key"]) if len(new) == 1 else sys.exit("%d new adapters" % len(new))'
}
usb_setup() { # usb_setup NAME: the new adapter becomes a port
	wait_for 20 "the unit sees a new adapter" usb_new
	out=$("$bin/webcheck" -url "$unit_url" -user admin -call "POST /api/usb-consoles" -body "{\"key\":\"$(usb_new)\",\"name\":\"$1\"}" 2>&1) || true
	case "$out" in *'HTTP 201 '*) echo "ok: $1 set up on the unit" ;; *) fail "POST /api/usb-consoles: $out" ;; esac
}
usb_ctl="$state/usb"; mkdir "$usb_ctl"
python3 -I "$here/tests/usb_adapter.py" "$cc_root" "$usb_ctl" &
USB_PID=$!
wait_for 10 "the adapters' program is there" test -e "$usb_ctl/ready"
adapters plug ttyUSB0 1-1.4 0403 6001 AAAA
usb_setup lab-usb-a
sleep 3
mship_check ports 16 open usb - hidden lab-usb-a hidden USB-1 || fail "a USB console with the unit's switch off"

if [ -n "$old" ]; then
	policy usb on >/dev/null || true
	sleep 12
	adapters pull ttyUSB0
	sleep 3
	adapters plug ttyUSB0 1-1.4 0403 6001 AAAA
	sleep 3
	mship_check ports 16 open usb - hidden lab-usb-a hidden USB-1 || fail "a USB console with an older $old"
	policy usb off >/dev/null || true
	echo "ok: with an older $old no USB console is shown"
else
	policy usb on >/dev/null || fail "policy usb on"
	ms addtag usb-tag >/dev/null && ms addconstellation Adapters -tags usb-tag >/dev/null || fail "a tag for the USB console"
	pull="mv '$work/pull0' '$usb_ctl/pull'"
	plug="mv '$work/plug0' '$usb_ctl/plug'"
	again="echo ttyUSB0 >'$work/pull0'; echo ttyUSB0 1-1.4 0403 6001 AAAA >'$work/plug0'"
	sh -c "$again"
	mship_check -wait 25s usb lab-usb-a ports 16 open usbtag lab-usb-a usb-tag gathered Adapters lab-usb-a \
		open usb:lab-usb-a send 'usb-echo-1\r' expect 'you typed: usb-echo-1' \
		run "$pull" ended unplugged usb - gathered Adapters - \
		open usb:lab-usb-a ended 'this USB console is not there' \
		run "$plug" usb lab-usb-a gathered Adapters lab-usb-a \
		open usb:lab-usb-a send 'usb-echo-2\r' expect 'you typed: usb-echo-2' close || fail "a USB console through mothership"

	# Another adapter on the same number: nothing of the first one's.
	keep=$("$bin/mshipcheck" -url "https://$hostport:$web_port" -cert "$ms_state/web-cert.pem" -user admin -device sim1 usbid lab-usb-a | sed -n 's/^usb-id //p')
	[ ${#keep} = 32 ] || fail "no id of the USB console: $keep"
	adapters pull ttyUSB0
	sleep 2
	out=$("$bin/webcheck" -url "$unit_url" -user admin -call "DELETE /api/usb-consoles/201" 2>&1) || true
	case "$out" in *'HTTP 204'*) ;; *) fail "DELETE /api/usb-consoles/201: $out" ;; esac
	adapters plug ttyUSB0 1-1.4 0403 6001 BBBB
	usb_setup lab-usb-b
	mship_check -wait 25s usb lab-usb-b gathered Adapters - open "usb-$keep" send 'to-the-old-one\r' ended 'this USB console is not there' \
		open usb:lab-usb-b send 'usb-echo-3\r' expect 'you typed: usb-echo-3' \
		run "'$bin/con-consoled' -state '$unit_state' policy usb off" ended '' usb - || fail "another adapter on the same number"
	if grep -q to-the-old-one "$usb_ctl"/got-*; then fail "what was typed for the first adapter reached a device"; fi
	ms delconstellation Adapters >/dev/null && ms deltag usb-tag >/dev/null || fail "the tag and the constellation go again"
fi
out=$("$bin/webcheck" -url "$unit_url" -user admin -call "GET /api/usb-consoles" 2>&1) || true
adapters pull ttyUSB0
sleep 2
out=$("$bin/webcheck" -url "$unit_url" -user admin -call "DELETE /api/usb-consoles/201" 2>&1) || true
case "$out" in *'HTTP 204'*) echo "ok: the USB console forgotten again" ;; *) fail "DELETE /api/usb-consoles/201: $out" ;; esac
kill "$USB_PID"; wait "$USB_PID" 2>/dev/null || true
USB_PID=
if [ "$old" = mothership ] && cat "$ms_state"/events/*.jsonl | grep -E 'USB-|lab-usb|"port":2(0[1-9]|1[0-6])\b'; then
	fail "an older mothership was told of a USB console"
fi
fi

# ---- an update of the unit, brought by mothership ----
# A stand-in for root's update helper takes the images; the test restarts the unit's programs
# with another boot_id and bank, as the boot loader would. "once" is used up by it.
if [ "$old" != mothership ]; then
	python3 -I -c '
import os, struct, sys
k = os.urandom(300000)
open(sys.argv[1], "wb").write(b"\x27\x05\x19\x56" + k[:8] + struct.pack(">I", 299000) + k[8:])
open(sys.argv[2], "wb").write(b"hsqs" + os.urandom(3000000))' "$work/kernel" "$work/rootfs"
	mship_check image v-e2e "$work/kernel" "$work/rootfs" || fail "an image put on mothership"
fi
if [ "$old" = unit ]; then
	mship_check noupdate v-e2e 'takes no updates from mothership' || fail "an update of an older unit"
elif [ -z "$old" ]; then
	mship_check noupdate v-e2e 'its own settings do not allow it' || fail "an update with the unit's settings off"
	policy take-updates once >/dev/null || fail "policy take-updates once"
	sleep 12
	mship_check noupdate v-e2e 'its own settings do not allow it' || fail "an update with the policy's updates off"
	policy updates on >/dev/null || fail "policy updates on"
	sleep 12
	up_ctl="$state/helper"; mkdir "$up_ctl"
	python3 -I "$here/tests/update_helper.py" "$cc_root" "$power_run" "$up_ctl" >"$work/helper.log" 2>&1 &
	HELPER_PID=$!
	wait_for 10 "the helper's stand-in is there" test -e "$up_ctl/ready"
	mship_check -wait 100s open 1 update v-e2e updated 'waiting for people: 1 person' alive close updated 'it restarts with the new version' ||
		fail "an update through mothership (the helper: $(cat "$work/helper.log"))"
	wait_for 10 "the helper was told to restart" test -s "$up_ctl/restart"
	[ "$(cat "$up_ctl/restart")" = 1 ] || fail "a restart into bank $(cat "$up_ctl/restart")"
	cmp "$work/kernel" "$up_ctl/bank1-kernel" && cmp "$work/rootfs" "$up_ctl/bank1-rootfs" || fail "the images in the bank are not those of mothership"
	[ "$(policy 2>&1 | grep '^take-updates ')" = "take-updates off (mothership may not update this unit)" ] || fail "once is not used up: $(policy)"
	kill -TERM "$UP_PID" "$CC_PID"
	wait "$UP_PID" 2>/dev/null || true
	wait "$CC_PID" 2>/dev/null || true
	UP_PID= CC_PID=
	echo 'console=ttyS0 x15.bank=1' >"$cc_root/proc/cmdline"
	cat /proc/sys/kernel/random/uuid >"$cc_root/proc/sys/kernel/random/boot_id"
	rm -r "$power_run/update"; rm "$power_run/boot-confirmed" # /run is empty after a start
	start_unit
	"$bin/con-uplink" -state "$unit_state" -status "$status_file" -mothership-socket "$sock" -uplink-socket "$usock" \
		>>"$work/uplink.log" 2>&1 &
	UP_PID=$!
	wait_for 30 "sim1 is back after the update" sim_online
	mship_check updated 'it restarts with the new version' || fail "an update counted as done before the start is confirmed"
	echo yes >"$power_run/boot-confirmed"
	mship_check -wait 60s updated 'done: it runs the new version' || fail "the update is not reported as done"
	audit_has 'a restart into the update' >/dev/null || fail "the unit's audit log has no restart into the update"
	policy updates default >/dev/null || fail "policy updates default"
	kill "$HELPER_PID"; wait "$HELPER_PID" 2>/dev/null || true
	HELPER_PID=
fi

kill -TERM "$UP_PID"
wait "$UP_PID" 2>/dev/null || true
UP_PID=
wait_for 15 "sim1 is offline while con-uplink is away" sim_offline
WEBCHECK_PASS='not the password' "$bin/webcheck" -url "$unit_url" -user e2eoutage -show >/dev/null 2>&1 && fail "the unit took a wrong password"
"$bin/webcheck" -url "$unit_url" -user admin -show >/dev/null || fail "the unit's web login while con-uplink is away"
"$bin/con-uplink" -state "$unit_state" -status "$status_file" -mothership-socket "$sock" -uplink-socket "$usock" \
	>>"$work/uplink.log" 2>&1 &
UP_PID=$!
wait_for 30 "sim1 is online after the outage" sim_online
mship_check -wait 40s history 'web login refused' history 'web login (' history "$alert_text" || fail "the events made during the outage"
wait_for 5 "no event is stored twice" no_dup_events

stop_mothership
wait_for 15 "the uplink's status shows the link down" link_state false

start_mothership
wait_for 30 "sim1 is online again" sim_online
wait_for 30 "the uplink's status shows the link up again" link_state true
[ "$(db_count)" = 1 ] || fail "the unit's database lists this mothership $(db_count) times after the restart"
echo "ok: listed once after the restart"

# The history and the acknowledged alerts survive the restart.
mship_check -wait 20s history "$alert_text" history 'acknowledged' noalerts || fail "the history after mothership's restart"
echo "ok: the history still lists the alert and its acknowledgement"

# con-uplink started again (as at the unit's start): it holds both documents (the unit's
# database and the tag database), says so in its hello by their content hashes, and
# mothership sends it neither.
[ -f "$unit_state/mothership-tags.json" ] || fail "the unit holds no tag database"
kill -TERM "$UP_PID"
wait "$UP_PID" 2>/dev/null || true
UP_PID=
wait_for 15 "sim1 is offline once con-uplink stopped" sim_offline
from=$(($(wc -l <"$work/mothership.log") + 1))
"$bin/con-uplink" -state "$unit_state" -status "$status_file" -mothership-socket "$sock" -uplink-socket "$usock" \
	>>"$work/uplink.log" 2>&1 &
UP_PID=$!
wait_for 30 "sim1 is online after con-uplink's restart" sim_online
since_restart() { tail -n "+$from" "$work/mothership.log"; }
held() { since_restart | grep -q "unit sim1 (.*): $1 version [0-9]* not sent: the unit holds it (hash [0-9a-f]\{12\})"; }
wait_for 10 "mothership logs that sim1 holds its database" held database
wait_for 10 "mothership logs that sim1 holds the tag database" held "tag database"
sleep 2
if since_restart | grep -q "unit sim1 (.*): .* taken (hash "; then
	fail "a document was sent to sim1 at its reconnection: $(since_restart | grep ' taken (hash ')"
fi
echo "ok: nothing sent to sim1 at its reconnection: it holds both documents"

# ---- tags, both ways, and constellations ----
# Tags made and set on mothership reach the unit with its two documents (its database: the
# ids of its ports' tags; the tag database: the tags), as the unit's own API gives them; a
# tag set on the unit's API goes to mothership through con-uplink's socket and the link, and
# comes back with the next database; a renamed tag keeps its id, so its ports keep it.
tag_id() { # tag_id NAME: the id of the one tag the unit's tag table (/api/tags) calls NAME
	unit_get /api/tags | python3 -I -c '
import json, sys
ids = [t["id"] for t in json.load(sys.stdin)["tags"] if t["name"] == sys.argv[1]]
if len(ids) != 1:
    sys.exit("the unit has %d tags called %s" % (len(ids), sys.argv[1]))
print(ids[0])' "$1"
}
unit_port_tags() { # unit_port_tags "N=ID,ID N=ID ...": the unit's /api/ports gives each port
	# listed exactly those tag ids, and every other port none
	unit_get /api/ports | python3 -I -c '
import json, sys
want = {int(n): sorted(int(i) for i in ids.split(",")) for n, ids in (w.split("=") for w in sys.argv[1].split())}
got = {p["n"]: sorted(p["tags"]) for p in json.load(sys.stdin)}
if len(got) != 16 or any(got[n] != want.get(n, []) for n in got):
    sys.exit("the ports tagged on the unit: %s" % {n: t for n, t in got.items() if t})' "$1"
}

# Made and set on mothership.
ms addtag firewall -color '#c0392b' -comment 'edge firewalls' >/dev/null || fail "addtag firewall"
ms addtag 'web servers' >/dev/null || fail "addtag web servers"
ms porttags sim1 1 firewall >/dev/null || fail "porttags sim1 1 firewall"
ms porttags sim1 2 'web servers' >/dev/null || fail "porttags sim1 2 web servers"
both_tags() { fw=$(tag_id firewall) && web=$(tag_id 'web servers'); }
wait_for 30 "the unit's tag table (/api/tags) has firewall and web servers" both_tags
wait_for 30 "the unit's /api/ports gives port 1 firewall (id $fw) and port 2 web servers (id $web)" \
	unit_port_tags "1=$fw 2=$web"

# Set on the unit: its API asks con-uplink, which asks mothership on the link.
out=$("$bin/webcheck" -url "$unit_url" -user admin -call "POST /api/ports/1/tags" -body "{\"tags\":[$fw,$web]}" 2>&1 |
	grep -v '^certificate ' || true)
case "$out" in
'HTTP 200 '*) ;;
*) fail "the unit's POST /api/ports/1/tags: $out" ;;
esac
echo "ok: the unit's API took the tags firewall and web servers for port 1"
grep -F -q "admin on sim1 set the tags of port 1: [$fw $web]" "$work/mothership.log" ||
	fail "mothership's log has no \"admin on sim1 set the tags of port 1: [$fw $web]\""
mship_check tagged 1 'firewall,web servers' tagged 2 'web servers' tagged 3 - || fail "the port tags on mothership's device page"
wait_for 30 "the unit's /api/ports gives port 1 both tags after its push" unit_port_tags "1=$fw,$web 2=$web"

# Renamed on mothership: the new name on the unit after its push, on the same ports.
mship_check retag firewall 'edge firewall' || fail "renaming firewall on mothership's Tags page"
renamed() { [ "$(tag_id 'edge firewall')" = "$fw" ] && ! tag_id firewall; }
wait_for 30 "the unit's tag table calls tag $fw edge firewall, and no tag firewall" renamed
unit_port_tags "1=$fw,$web 2=$web" || fail "the ports' tags changed on the unit with the rename"
echo "ok: the unit's ports keep the renamed tag"

# Constellations of one tag: each lists exactly the ports that carry it, each port with its
# link to its window on the front page.
ms addconstellation Firewalls -tags 'edge firewall' >/dev/null || fail "addconstellation Firewalls"
ms addconstellation 'Web farm' -tags 'web servers' >/dev/null || fail "addconstellation Web farm"
mship_check constellation Firewalls 1 constellation 'Web farm' 1,2 || fail "the constellations' pages"

# 1024 tags at the limits (64 characters a name, 128 a comment: 15 tags of every 16 in
# 4-byte characters, so at 256 and 512 bytes as well, the rest ASCII), 8 on each port
# mothership allows (1 to 48, the unit's 16 among them): the tag database is built, sent
# and taken by the unit, and stays under 1 MiB. The 1025th is refused.
limit_tags() { # one line a tag: NAME, a tab, COMMENT; tag i of 1024 is line i
	python3 -I -c '
digits = [chr(0x1D7CE + d) for d in range(10)]  # MATHEMATICAL BOLD DIGIT ZERO to NINE
for i in range(1, 1025):
    n = "%04d" % i
    if i % 16:
        wide = "".join(digits[int(c)] for c in n)
        print("\U0001D538" * 60 + wide + "\t" + "\U0001F44D" * 124 + wide)
    else:
        print("limit-tag-" + "x" * 50 + n + "\t" + "c" * 124 + n)'
}
ms deltag 'edge firewall' >/dev/null && ms deltag 'web servers' >/dev/null || fail "deltag"
began=$(date +%s)
i=0
limit_tags | while IFS='	' read -r name comment; do
	i=$((i + 1))
	ms addtag "$name" -color "$(printf '#%06x' $((i * 16411 % 16777216)))" -comment "$comment" >/dev/null ||
		fail "addtag of tag $i at the limits"
done || exit 1 # (fail ends only the pipeline's subshell)
made=$(date +%s)
echo "ok: 1024 tags made at the limits (in $((made - began)) s)"
out=$(ms addtag one-too-many 2>&1) && fail "a 1025th tag was made"
case "$out" in
*"there are already 1024 tags, the most there can be"*) echo "ok: the 1025th tag refused" ;;
*) fail "the 1025th tag: $out" ;;
esac
limit_tags | cut -f 1 | paste - - - - - - - - | {
	p=0
	while IFS='	' read -r t1 t2 t3 t4 t5 t6 t7 t8; do
		p=$((p + 1))
		[ "$p" -le 48 ] || break
		ms porttags sim1 "$p" "$t1" "$t2" "$t3" "$t4" "$t5" "$t6" "$t7" "$t8" >/dev/null || fail "porttags sim1 $p (8 tags)"
	done
} || exit 1
echo "ok: 8 tags at the limits on each of ports 1 to 48 (in $(($(date +%s) - made)) s)"
limits_taken() { # the unit's tag table has the 1024, and its ports 1 to 16 tags 8(N-1)+1 to 8N
	unit_get /api/tags >"$work/tags.json" && unit_get /api/ports >"$work/ports.json" &&
		limit_tags | python3 -I -c '
import json, sys
want = [l.split("\t")[0] for l in sys.stdin.read().splitlines()]
table = json.load(open(sys.argv[1]))
ports = json.load(open(sys.argv[2]))
names = {t["id"]: t["name"] for t in table["tags"]}
if sorted(names.values()) != sorted(want):
    sys.exit("the unit has %d tags, not the 1024" % len(names))
for p in ports:
    got = sorted(names.get(i, "?") for i in p["tags"])
    if got != sorted(want[8 * (p["n"] - 1):8 * p["n"]]):
        sys.exit("port %d does not carry its 8 tags (it carries %d)" % (p["n"], len(got)))
print(table["version"].split(".")[1])' "$work/tags.json" "$work/ports.json" >"$work/tags.version"
}
wait_for 120 "the unit's /api/tags has the 1024 tags and /api/ports 8 on each port" limits_taken
taken_log() { grep -q "unit sim1 (.*): tag database version $(cat "$work/tags.version") taken (hash " "$work/mothership.log"; }
wait_for 10 "mothership logs the tag database version $(cat "$work/tags.version") taken by sim1" taken_log
out=$(python3 -I -c '
import base64, json, sys
signed = open(sys.argv[1], "rb").read()
doc = base64.b64decode(json.loads(signed)["db"])
if len(doc) > 1 << 20:
    sys.exit("the tag database is %d bytes, over 1 MiB" % len(doc))
print("the tag database is %d bytes (%d in its signed file); all checked %d s after the first tag was made"
      % (len(doc), len(signed), int(sys.argv[2])))' "$unit_state/mothership-tags.json" $(($(date +%s) - began)) 2>&1) ||
	fail "$out"
echo "ok: $out"

if [ "$old" = mothership ]; then
	# The older mothership's database under the new program, a change made there, and the older
	# program again (the way back of an update).
	for v in new old; do
		stop_mothership
		cp "$bin/mothership-$v" "$bin/mothership.next" && mv "$bin/mothership.next" "$bin/mothership"
		start_mothership
		wait_for 40 "sim1 links to the $v mothership on the same database" sim_online
		mship_check -wait 40s ports 16 open history "$alert_text" || fail "the database under the $v mothership"
		[ "$v" = old ] || ms adddevice made-by-new -branch Lab/Rack1 >/dev/null || fail "adddevice under the new mothership"
	done
	ms devices | grep -q '^made-by-new Root/Lab/Rack1 ' || fail "the older mothership does not list what the new one made"
	wait_for 30 "the unit still has its 1024 tags" limits_taken
	echo "ok: the database went from the older mothership to the new one and back"
fi

# A new join code: the certificate is withdrawn and the link dropped at once; the unit,
# after leaving, joins again with the code as the same device (id, name and branch).
unit_id() { # the unit id in the unit's certificate: its con-ng:unit: URI, a DER [6] IA5String
	python3 -I -c '
import base64, re, sys
pem = open(sys.argv[1]).read()
der = base64.b64decode("".join(l for l in pem.splitlines() if l and not l.startswith("-----")))
m = list(re.finditer(rb"\x86([\x0d-\x7f])con-ng:unit:", der))
if len(m) != 1:
    sys.exit(1)
uri = der[m[0].start(0) + 2:m[0].start(0) + 2 + m[0].group(1)[0]]
print(uri.decode()[len("con-ng:unit:"):])' "$unit_state/mothership-cert.pem"
}
id_before=$(unit_id) || fail "no unit id in the unit's certificate"
out=$(ms newcode sim1) || fail "newcode"
join=$(printf '%s\n' "$out" | grep '^doas con-mothership join ') || fail "no join line in: $out"
set -- $join
[ $# -eq 7 ] && [ "$5" = sim1 ] && [ "$6" != "$code" ] || fail "newcode's join line: $join"
code=$6
wait_for 30 "after newcode, the uplink's last error is 'removed by mothership, or its certificate withdrawn: join again with a new join code'" last_error "removed by mothership, or its certificate withdrawn: join again with a new join code"
ms devices | grep -Eq '^sim1 Root/Lab/Rack1 offline ' || fail "sim1 is not offline after newcode: $(ms devices)"
up join "$addr" sim1 "$code" "$fp" >/dev/null 2>&1 && fail "con-uplink join while joined, with a valid certificate"
up leave >/dev/null || fail "con-uplink leave"
up join "$addr" sim1 "$code" "$fp" >/dev/null || fail "con-uplink join with the new code"
wait_for 30 "sim1 is online again after joining again" sim_online
wait_for 30 "the uplink's status shows the link up after joining again" link_state true
[ "$(unit_id)" = "$id_before" ] || fail "joined again as unit $(unit_id), not $id_before"
echo "ok: joined again as the same device ($id_before)"

# A rename is mothership's label only: the link goes on (its "since" unchanged).
link_since() {
	python3 -I -c '
import json, sys
print(json.load(open(sys.argv[1]))["links"][0]["since"])' "$status_file"
}
since_before=$(link_since) || fail "no link in the uplink's status"
ms renamedevice sim1 sim-lab-1 >/dev/null || fail "renamedevice"
sleep 1
ms devices | grep -Eq '^sim-lab-1 Root/Lab/Rack1 online ' || fail "sim-lab-1 is not online after the rename: $(ms devices)"
link_state true || fail "the uplink's status does not show the link up after the rename"
[ "$(link_since)" = "$since_before" ] || fail "the link was made again after the rename"
echo "ok: renamed, still linked"

ms removedevice sim-lab-1 >/dev/null || fail "removedevice"
wait_for 30 "the uplink's last error is 'removed by mothership, or its certificate withdrawn: join again with a new join code'" last_error "removed by mothership, or its certificate withdrawn: join again with a new join code"

echo "PASS: test_mothership_e2e"
