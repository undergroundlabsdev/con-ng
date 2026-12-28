#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear's con-consoled and con-uplink (console-c, built for this machine, best with the
# sanitizers) against the real mothership, in Go: join (a wrong fingerprint and a used code
# refused), health, a port's terminal both ways, a settings change, the policy lowered to
# watch and to none, an alert and its acknowledgement, tags both ways, the unit's events, and those made while con-uplink is away, mothership's new
# address, its restart, con-uplink's restart, the device's removal and joining again, leave.
#
#   test_mothership_c_e2e.sh C GO WEB: C the console-c build directory (con-consoled, con-uplink),
#   GO a directory with mothership and mshipcheck (cd console && CGO_ENABLED=0 go build -o GO/
#   ./cmd/mothership ./tools/mshipcheck, with the project's Go; of main, to test against what
#   is in the field), WEB the web files (console/internal/web). It listens on loopback: run it on the build VM. About two and a half
#   minutes (the health report comes after 60 s).
#
# Then the unit's USB consoles, with made-up adapters (tests/usb_adapter.py), and its defined systems, as its setting offers them (a Telnet device of the test's own: list,
# open, type, break, the setting lowered to watch and to none), and a restart asked for and refused.
#
# With OLD_MOTHERSHIP=yes GO's mothership is an older one, which offers no restart (mshipcheck is today's).
#
# With MS_ACCOUNTS=yes, as root and without the sanitizers: both programs run under the image's
# accounts (consoled, uplink), in mount, process and network namespaces of the test's own. Only then
# a system by SSH as well, with a real sshd. With IMAGE=OUT, the Opengear's output tree, C has ARM
# programs (con-askpass too), and the SSH client is the image's: qemu-arm runs them by binfmt_misc (F flag).
set -eu
if [ "${MS_ACCOUNTS:-}" = yes ]; then
    [ "$(id -u)" = 0 ] || { echo "FAIL: MS_ACCOUNTS=yes: run it as root"; exit 1; }
    MS_ACCOUNTS=in exec unshare --mount --pid --fork --mount-proc --net --propagation private sh "$0" "$@"
fi
here=$(cd "$(dirname "$0")" && pwd)
c=${1:?the C programs}
go=${2:?the Go programs}
web=${3:?the web files}
N=48
work=$(mktemp -d)
MS_PID='' UP_PID='' CC_PID='' PT_PID='' DEV_PID='' SSHD_PID='' USB_PID=''
cleanup() {
    status=$?
    trap - EXIT INT TERM HUP
    for p in $UP_PID $MS_PID $CC_PID $PT_PID $DEV_PID $SSHD_PID $USB_PID; do kill "$p" 2> /dev/null && wait "$p" 2> /dev/null || true; done
    if [ "$status" != 0 ]; then
        for l in uplink consoled mothership; do echo "== $l.log"; tail -n 25 "$work/$l.log" 2> /dev/null || true; done
    fi
    case "$work" in "${TMPDIR:-/tmp}"/tmp.*) rm -rf "$work" ;; esac
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
fail() { echo "FAIL: $*"; exit 1; }
wait_for() { # SECONDS WHAT COMMAND...
    secs=$1 what=$2; shift 2
    i=0
    while ! "$@" > "$work/wait.out" 2>&1; do
        i=$((i + 1))
        [ "$i" -le "$secs" ] || fail "$what (not within $secs s) $(tail -n 3 "$work/wait.out")"
        sleep 1
    done
    echo "ok: $what (after $i s)"
}
free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

mkdir -m 0700 "$work/run" "$work/ms" "$work/unit" "$work/uplink" "$work/pt" "$work/dev" "$work/mship" "$work/st"
unit=$work/unit updir=$work/uplink sock=$work/mship/mothership.sock stat=$work/st/uplink.json
as_up='' as_cc='' gid=0
if [ "${MS_ACCOUNTS:-}" = in ]; then
    printf 'root:x:0:0:root:/root:/bin/sh\nconsoled:x:101:102::/:/bin/false\nuplink:x:104:104::/:/bin/false\n' > "$work/passwd"
    printf 'root:x:0:\ndialout:x:18:consoled\nconsole:x:102:\nuplink:x:104:\n' > "$work/group"
    mount --bind "$work/passwd" /etc/passwd
    mount --bind "$work/group" /etc/group
    ip link set lo up
    mount -t tmpfs tmpfs /run
    mkdir -p /run/con-ng/console # where the service asks for a restart (con-power's part is the test's)
    chown consoled:console /run/con-ng/console
    # The SSH client of the systems where the unit has it: this machine's, or the image's.
    mount -t tmpfs tmpfs /usr/libexec
    mkdir /usr/libexec/con-ng
    cp "$c/con-askpass" /usr/libexec/con-ng/
    if [ -n "${IMAGE:-}" ]; then
        mkdir -p /run/libs/upper /run/libs/work
        cp -L "$IMAGE/target/lib/ld-musl-arm.so.1" "$IMAGE"/target/usr/lib/lib*.so.[0-9] /run/libs/upper/
        cp -L "$IMAGE"/target/lib/lib*.so.[0-9] /run/libs/upper/ 2> /dev/null || true
        mount -t overlay -o lowerdir=/usr/lib,upperdir=/run/libs/upper,workdir=/run/libs/work overlay /usr/lib
        cp "$IMAGE/target/usr/libexec/con-ng/ssh" /usr/libexec/con-ng/ssh
    else
        # (a client older than the image's does not know one of the types of host keys)
        cat > /usr/libexec/con-ng/ssh << 'EOF'
#!/bin/sh
for a in "$@"; do
    shift
    case "$a" in *ssh-mldsa44-ed25519,*) a=${a%%ssh-mldsa44-ed25519,*}${a#*ssh-mldsa44-ed25519,} ;; esac
    set -- "$@" "$a"
done
exec /usr/bin/ssh "$@"
EOF
        chmod 755 /usr/libexec/con-ng/ssh
    fi
    chmod 755 "$work" "$work/dev"
    chown consoled:console "$unit" "$work/run"; chown uplink:console "$updir" "$work/st"; chmod 710 "$updir"; chmod 750 "$work/st"
    chown consoled:uplink "$work/mship"; chmod 750 "$work/mship"
    as_up='-user uplink' as_cc='-user consoled -uplink-user uplink' gid=18
fi
link_port=$(free_port) web_port=$(free_port)
ms() { "$go/mothership" -state "$work/ms" "$@"; }
# shellcheck disable=SC2086 # as_up, as_cc: a flag and its value each
up() { "$c/con-uplink" -state "$updir" -status "$stat" -mothership-socket "$sock" $as_up "$@"; }
start_ms() {
    "$go/mothership" -state "$work/ms" -listen "127.0.0.1:$web_port" -link "127.0.0.1:$link_port" >> "$work/mothership.log" 2>&1 &
    MS_PID=$!
    wait_for 20 "mothership answers" ms devices
}
start_up() {
    # shellcheck disable=SC2086
    "$c/con-uplink" -state "$updir" -status "$stat" -mothership-socket "$sock" $as_up \
        -uplink-socket "$work/st/uplink.sock" -ports "$work/dev/tty%d" -first 1 >> "$work/uplink.log" 2>&1 &
    UP_PID=$!
}
stop_pid() { kill -TERM "$1"; wait "$1" || fail "$2 ended with status $?"; }
devices() { ms devices | grep -Eq "^og1 Root/Lab $1"; }
status() { # status EXPR: of the status file, s (st: its first link)
    python3 -I -c 'import json, sys
s = json.load(open(sys.argv[1])); st = (s.get("links") or [{}])[0]
sys.exit(0 if eval(sys.argv[2]) else str(s))' "$stat" "$1"
}
check() { "$go/mshipcheck" -url "https://127.0.0.1:$web_port" -cert "$work/ms/web-cert.pem" -user admin -device og1 -wait 20s "$@"; }

# ---- the unit: its ports are pseudo-terminals ----
mkdir -p "$work/usb/sys/class/tty" "$work/usb/dev" "$work/usbctl"
chmod -R 755 "$work/usb"
python3 -I -c 'import os, runpy, sys
if sys.argv[-1] == "0": os.chown = lambda *a, **k: None
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")' "$here/e2e_helper.py" ptys $N "$work/pt" "$work/dev" "$gid" > "$work/pt.log" 2>&1 &
PT_PID=$!
wait_for 20 "the unit's $N ports" test -e "$work/dev/tty$N"
"$c/con-consoled" -state "$unit" policy ports manage || fail "policy ports manage"
export UNIT_PASS='a unit password 42'
printf '%s\n%s\n' "$UNIT_PASS" "$UNIT_PASS" | "$c/con-consoled" -state "$unit" passwd alice > /dev/null 2>&1 &&
    "$c/con-consoled" -state "$unit" role alice admin > /dev/null 2>&1 || fail "the unit's administrator"
[ "$gid" = 0 ] || chown consoled:console "$unit"/*
# shellcheck disable=SC2086
"$c/con-consoled" -state "$unit" $as_cc -uplink-state "$updir" -uplink-status "$stat" -ports "$work/dev/tty%d" -first 1 -attach-socket "$work/run/attach.sock" \
    -mothership-socket "$sock" -web-socket "$work/run/web.sock" -web-files "$web" -usb-root "$work/usb" > "$work/consoled.log" 2>&1 &
CC_PID=$!
wait_for 20 "con-consoled's mothership socket" test -S "$sock"

# ---- join ----
ms -name 127.0.0.1 -link "127.0.0.1:$link_port" init > /dev/null || fail "init"
start_ms
export MSHIPCHECK_PASS='correct horse battery'
printf '%s\n%s\n' "$MSHIPCHECK_PASS" "$MSHIPCHECK_PASS" | ms passwd admin > /dev/null || fail "passwd admin"
ms addbranch Lab > /dev/null || fail "addbranch"
joinline() { grep '^doas con-mothership join ' | cut -d ' ' -f 4-; }
set -- $(ms adddevice og1 -branch Lab | joinline)
[ $# = 4 ] || fail "adddevice gave no join line"
addr=$1 code=$3 fp=$4
last=${fp#"${fp%?}"}
[ "$last" = 0 ] && bad=${fp%?}1 || bad=${fp%?}0
if out=$(printf '%s\n' "$code" | up join "$addr" og1 - "$bad" 2>&1); then fail "joined with a wrong fingerprint"; fi
case "$out" in *"does not have the fingerprint given"*) ;; *) fail "a wrong fingerprint: $out" ;; esac
[ ! -e "$updir/mothership.json" ] || fail "a refused join left an enrolment"
echo "ok: a wrong fingerprint is refused, before the code is sent (the code still works below)"
printf '%s\n' "$code" | up join "$addr" og1 - "$fp" || fail "join"
"$c/con-consoled" -state "$unit" joined || fail "joined" # as con-mothership join does
mkdir "$work/other"
if out=$(printf '%s\n' "$code" | "$c/con-uplink" -state "$work/other" join "$addr" og1 - "$fp" 2>&1); then fail "a used code joined again"; fi
case "$out" in *"or expired "*code*) # (an older mothership: "spent")
    echo "ok: a used code is refused" ;; *) fail "a used code: $out" ;; esac
for f in mothership.json mothership-key.pem; do
    [ "$(stat -c %a "$updir/$f")" = 600 ] || fail "$f: mode $(stat -c %a "$updir/$f")"
done
start_up
wait_for 20 "og1 is online" devices online
if [ "$gid" != 0 ]; then
    for p in "$CC_PID consoled" "$UP_PID uplink"; do
        set -- $p
        uid=$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$1/status")
        [ "$uid" = "$(id -u "$2")" ] || fail "process $1 has the uid $uid, not $2's"
    done
    echo "ok: con-consoled and con-uplink run under their own accounts"
fi

# ---- a terminal, a settings change, the policy lowered while it is open ----
typed() { grep -qF "$1" "$work/pt/typed-1"; }
check ports $N open tree 1 'og1 – port 1 (1)' open 1 \
    run "printf 'hello from the device\r\n' > '$work/pt/s' && mv '$work/pt/s' '$work/pt/send-1'" expect 'hello from the device' \
    send 'typed-4711\r' run "sleep 1; grep -q typed-4711 '$work/pt/typed-1'" break alive \
    set 1 baud=19200 \
    run "stty -F '$work/dev/tty1' speed | grep -qx 19200" \
    run "'$c/con-consoled' -state '$unit' policy ports watch" \
    expect "[the unit's policy now lets mothership only watch this port: what you type is not sent]" \
    send 'not-sent-4711\r' \
    run "sleep 2; ! grep -q not-sent-4711 '$work/pt/typed-1'" \
    ports $N watch \
    run "printf 'still shown\r\n' > '$work/pt/s' && mv '$work/pt/s' '$work/pt/send-1'" expect 'still shown' \
    alive close || fail "port 1 through mothership"
typed typed-4711 || fail "nothing typed reached the port"
if check open 2 send x expect "nothing" > "$work/w.out" 2>&1; then fail "port 2"; fi
[ ! -s "$work/pt/typed-2" ] || fail "watching only, yet something was typed on port 2"
"$c/con-consoled" -state "$unit" policy ports none || fail "policy ports none"
sleep 12
if check open 1 alive > "$work/w.out" 2>&1; then fail "policy none, yet mothership opened port 1: $(cat "$work/w.out")"; fi
echo "ok: with the policy none no terminal opens: $(tail -n 1 "$work/w.out")"
for what in 'terminal on port 1 (use)' 'port 1 settings: name "", 19200 8N1' "terminal on port 1: watching only from now on (the unit's policy)" 'terminal on port 1 ended: '; do
    grep -qF "admin via mothership - admin via mothership: $what" "$unit/audit.log" || fail "the activity log has no '$what': $(cat "$unit/audit.log")"
done
echo "ok: the unit's activity log has it all, via mothership"
"$c/con-consoled" -state "$unit" policy ports manage || fail "policy ports manage (again)"

# ---- events, and one made while con-uplink is away ----
login() { # NAME: a login refused on the unit's web UI
    python3 -I -c 'import socket, sys
b = "name=%s&password=wrong" % sys.argv[2]
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(("POST /login HTTP/1.1\r\nHost: og1\r\nOrigin: https://og1\r\nX-Forwarded-For: 192.0.2.7\r\nContent-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(b), b)).encode())
print(s.recv(4096).decode().split("\r\n")[0])' "$work/run/web.sock" "$1"
}
echo "the unit's web UI: $(login first-one)"
check history 'terminal on port 1' history first-one || fail "the unit's events"
wait_for 80 "og1's health report" devices 'online health '
stop_pid "$UP_PID" con-uplink; UP_PID=''
wait_for 15 "og1 is offline without con-uplink" devices offline
login while-away
start_up
wait_for 30 "og1 is online again" devices online
check -wait 40s history while-away || fail "the event made while con-uplink was away"
cat "$work"/ms/events/*.jsonl | python3 -I -c 'import json, sys
k = [(e["device"], e["run"], e["seq"]) for e in map(json.loads, sys.stdin) if "seq" in e]
sys.exit(0 if k and len(k) == len(set(k)) else "%d events, %d different" % (len(k), len(set(k))))' || fail "an event stored twice"
echo "ok: no event is stored twice"

# ---- an alert from a port ----
check set 4 'alerts=ALARM-4711' run "printf 'an ALARM-4711 here\r\n' > '$work/pt/s' && mv '$work/pt/s' '$work/pt/send-4'" \
    alerts 1 ALARM-4711 marked 4 on alertspage ALARM-4711 || fail "an alert from port 4"
check -wait 30s ack 4 noalerts marked 4 off history 'acknowledged 1 alert' || fail "its acknowledgement"
grep -qF 'admin via mothership - admin via mothership: acknowledged 1 alert' "$unit/audit.log" || fail "the acknowledgement is not in the unit's log"
cat "$work"/ms/events/*.jsonl | python3 -I -c 'import json, sys
e = [json.loads(l) for l in sys.stdin]
k = [x.get("kind") for x in e if "ALARM-4711" in x.get("text", "") and "settings" not in x.get("text", "")]
sys.exit(0 if k == ["alert"] else "the alert as events: %s" % k)' || fail "one alert is one event"
echo "ok: an alert is one event of its own, acknowledged on mothership and so on the unit"

# ---- tags: mothership's, on the unit; a port's set on the unit ----
ms addtag firewall -color '#c0392b' -comment 'the edge' > /dev/null && ms addtag dmz > /dev/null || fail "addtag"
ms porttags og1 2 firewall > /dev/null || fail "porttags"
web() { # METHOD PATH [BODY]: a request to the unit's web UI by alice
    python3 -I -c 'import http.client, os, socket, sys, urllib.parse
class C(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX); self.sock.connect(sys.argv[1])
def ask(m, p, b, h):
    c = C("og1"); c.request(m, p, b, dict({"Host": "og1", "Origin": "https://og1", "X-Forwarded-For": "192.0.2.8"}, **h))
    r = c.getresponse(); return r, r.read().decode()
r, b = ask("POST", "/login", urllib.parse.urlencode({"name": "alice", "password": os.environ["UNIT_PASS"]}), {"Content-Type": "application/x-www-form-urlencoded"})
k = (r.getheader("Set-Cookie") or "").split(";")[0]
r, b = ask(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None, {"Cookie": k, "X-Con-Ng-Key": r.getheader("X-Con-Ng-Key") or "", "Content-Type": "application/json"})
print(r.status, b)' "$work/run/web.sock" "$@"
}
tags_are() { # PORT NAMES: as the unit shows them
    web GET /api/tags > "$work/tags" && web GET /api/ports > "$work/ports" && python3 -I -c 'import json, sys
t = json.loads(open(sys.argv[1]).read()[4:])["tags"]; p = json.loads(open(sys.argv[2]).read()[4:])
got = ",".join(next(x["name"] for x in t if x["id"] == i) for i in next(x for x in p if x["n"] == int(sys.argv[3]))["tags"])
sys.exit(0 if got == sys.argv[4] else "port %s: %s" % (sys.argv[3], got))' "$work/tags" "$work/ports" "$1" "$2"
}
wait_for 30 "the unit shows port 2's tag" tags_are 2 firewall
for f in mothership-tags.json mothership-db.json; do
    [ "$(stat -c %a "$updir/$f")" = 644 ] || fail "$f: mode $(stat -c %a "$updir/$f")"
done
ids=$(python3 -I -c 'import json, sys; print(json.dumps([t["id"] for t in json.loads(open(sys.argv[1]).read()[4:])["tags"]]))' "$work/tags")
out=$(web POST /api/ports/3/tags "{\"tags\":$ids}")
case "$out" in "200 "*) ;; *) fail "tags set on the unit: $out" ;; esac
wait_for 30 "port 3's tags, set on the unit" tags_are 3 dmz,firewall
check tagged 3 dmz,firewall tagged 2 firewall || fail "tags on mothership"
grep -qF 'port 3 tags set through mothership: ' "$unit/audit.log" || fail "the tags are not in the unit's log"
sleep 2 # mothership takes one a second from a unit
out=$(web POST /api/ports/3/tags '{"tags":[4711]}')
case "$out" in *"There is no tag with the id 4711."*) echo "ok: mothership's refusal of a tag reaches the unit's page" ;; *) fail "a tag that is not there: $out" ;; esac

# ---- a defined system: nothing of it reaches mothership (the owner has not decided on it) ----
out=$(web POST /api/systems '{"name":"hidden-sw","host":"hidden.example","username":"hidden-user","ssh_off":false}')
case "$out" in "201 "*) ;; *) fail "a system defined on the unit: $out" ;; esac
out=$(web POST /api/users '{"name":"carl","password":"another password 43","role":"user","systems":{"101":"manage"}}')
case "$out" in "201 "*) ;; *) fail "a user with a system: $out" ;; esac
out=$(web PUT /api/users/carl '{"systems":{"101":"watch"}}')
case "$out" in "200 "*) ;; *) fail "a user's systems changed: $out" ;; esac
out=$(web PUT /api/systems/101/secret '{"password":"hidden password"}')
case "$out" in "200 "*) ;; *) fail "a system's password: $out" ;; esac
grep -q 'NET-A.*hidden' "$unit/audit.log" || fail "the system is not in the unit's log: $(tail -n 5 "$unit/audit.log")"
# port 2's SSH on the system's TCP port: refused, and mothership is not told why
if check set 2 ssh_port=3101 > "$work/w.out" 2>&1; then fail "port 2 has the system's SSH port"; fi
grep -q 'TCP port 3101 is in use on the unit' "$work/w.out" || fail "the clash's text: $(cat "$work/w.out")"
grep -q 'refused: settings of port 2: SSH to port 2 and NET-A would both be on TCP port 3101' "$unit/audit.log" ||
    fail "the clash is not in the unit's log: $(tail -n 3 "$unit/audit.log")"
clash() { cat "$work"/ms/events/*.jsonl | grep -q 'refused: settings of port 2: TCP port 3101 is in use on the unit'; }
wait_for 30 "mothership has the refusal, without the system" clash
carl() { cat "$work"/ms/events/*.jsonl | grep -c 'user carl c' | grep -qx 2; }
wait_for 30 "mothership has the lines on the user" carl
if grep -rlE 'NET-|hidden|[Dd]efined system|systems? (101|NET)' "$work/ms"; then fail "mothership has something of the unit's system"; fi
echo "ok: a defined system, and a user's right to it, are in the unit's log and not on mothership"

# ---- the systems offered: a device by Telnet (as tests/test_mothership_e2e.sh has it) ----
dev_host=127.0.0.2 # an address nothing else in the run has
: > "$work/device.log"
python3 -I tests/telnet_device.py "$dev_host" "$work/device.log" "$work/device.port" &
DEV_PID=$!
wait_for 10 "the Telnet device" test -s "$work/device.port"
device_got() { grep -aq -- "$1" "$work/device.log"; }
out=$(web POST /api/systems "{\"name\":\"tel-dev\",\"host\":\"$dev_host\",\"protocol\":\"telnet\",\"tcp_port\":$(cat "$work/device.port"),\"ssh_off\":true,\"alerts\":[\"SYSALERT-4711\",\"SYSALERT-4712\"]}")
case "$out" in "201 "*) ;; *) fail "a Telnet system: $out" ;; esac
check systems - hidden tel-dev noshutdown || fail "the setting not set: a system is offered"
if check open 102 alive > "$work/w.out" 2>&1; then fail "the setting not set, yet the system opened"; fi
policy_cmd="'$c/con-consoled' -state '$unit' -mothership-socket '$sock' policy"
setting() { "$c/con-consoled" -state "$unit" -mothership-socket "$sock" policy "$@" || fail "policy $*"; }
cat > "$work/own.py" << 'EOF'
# The memory of its own, in KB, of each process: RssAnon; of an ARM program under qemu-arm the
# anonymous pages below 4 GiB (qemu's own are above; the files are in memory here, so all their pages
# count as dirty, code too).
import os, sys
for p in sys.argv[1:]:
    try:
        if "qemu" in os.readlink(f"/proc/{p}/exe"):
            kb, low = 0, False
            for l in open(f"/proc/{p}/smaps"):
                w = l.split(None, 1)[0]
                if "-" in w and ":" not in w: low = int(w.split("-")[0], 16) < 1 << 32
                elif low and w == "Anonymous:": kb += int(l.split()[1])
        else:
            kb = next(int(l.split()[1]) for l in open(f"/proc/{p}/status") if l.startswith("RssAnon"))
        print(kb, end=" ")
    except (OSError, StopIteration):
        print("gone", end=" ")
EOF
chmod 644 "$work/own.py"
rss() { python3 -I "$work/own.py" $CC_PID $UP_PID $(pgrep -P $CC_PID); }
echo "con-consoled, con-uplink, con-consoled's children, KB of their own, no system offered: $(rss)"
: > "$work/rss"
setting systems use
now_watching="[the unit's policy now lets mothership only watch this system: what you type is not sent]"
if [ -n "${OLD_MOTHERSHIP:-}" ]; then # (it knows systems already, but neither a restart nor their alerts' end)
    setting admin on
    setting restart on
    check -wait 40s systems 101,102 hidden "$dev_host" norestart open 102 expect 'lab login: ' \
        send 'old-ms-4711\r' expect 'you typed: old-ms-4711' close || fail "the systems with an older mothership"
    setting restart off
    setting admin off
elif grep -qa __asan_init "$c/con-consoled"; then # (its limit of memory for a system's client ends one with the sanitizers)
    check -wait 40s systems 101,102 open 102 expect 'Telnet: not encrypted' \
        run "$policy_cmd systems watch" expect "$now_watching" systems 101,102 close || fail "the system through mothership"
else
    check -wait 40s systems 101,102 tree 102 'og1 – tel-dev (NET-B)' hidden "$dev_host" \
        open 102 expect 'Telnet: not encrypted' expect 'lab login: ' \
        send 'sys-echo-4711\r' expect 'you typed: sys-echo-4711' break alive \
        run "python3 -I '$work/own.py' $CC_PID $UP_PID \$(pgrep -P $CC_PID) > '$work/rss'" \
        send 'SYSALERT-4711\r' expect 'you typed: SYSALERT-4711' absent 'nothing more' 3s noalerts \
        run "$policy_cmd systems manage" expect-host 102 "$dev_host" \
        send 'SYSALERT-4712\r' expect 'you typed: SYSALERT-4712' \
        alerts 1 'SYSALERT-4712' marked 102 on ack 102 noalerts marked 102 off \
        run "$policy_cmd systems watch" expect "$now_watching" \
        send 'not-sent-sys\r' absent 'not-sent-sys' 3s alive close \
        open 102 send 'not-sent-either\r' absent 'not-sent-either' 3s \
        run "$policy_cmd systems none" ended 'none of its systems' systems - || fail "the Telnet system through mothership"
    device_got sys-echo-4711 || fail "the device has not got what was typed at use"
    device_got "$(printf '\377\363')" || fail "the device has not got the break"
    if device_got not-sent; then fail "what was typed at watch reached the device"; fi
    if grep -F tel-dev "$work/mothership.log"; then fail "mothership's log names the unit's system"; fi
fi
echo "con-consoled, con-uplink, the children with the Telnet client, with a system open: $(tr '\n' ' ' < "$work/rss")"
grep -qF 'admin via mothership - admin via mothership: terminal on NET-B (use)' "$unit/audit.log" || fail "the system's session is not in the unit's log"
setting systems none
check -wait 40s systems - || fail "the setting none"
sleep 12
if check open 102 alive > "$work/w.out" 2>&1; then fail "the setting none, yet the system opens"; fi
if grep -rl 'hidden password' "$work/ms"; then fail "a saved password has left the unit"; fi
out=$(web DELETE /api/systems/102)
case "$out" in "20"*) ;; *) fail "the Telnet system removed: $out" ;; esac
kill "$DEV_PID" 2> /dev/null || true
DEV_PID=''
echo "ok: the systems are offered, opened, watched and hidden as the unit's setting says"

# ---- a system by SSH: a real server, a password login (in the namespaces only) ----
if [ "${MS_ACCOUNTS:-}" = in ] && [ -z "${OLD_MOTHERSHIP:-}" ]; then
    ssh_pass='the device password 4713'
    ssh-keygen -q -t ecdsa -b 384 -N '' -f "$work/hostkey"
    ssh-keygen -q -t ecdsa -b 384 -N '' -f "$work/hostkey2"
    ssh_port=$(free_port)
    # (a plain sh, whose terminal alone echoes, ends a line at Enter and makes Ctrl-C a signal)
    printf 'sshd:x:105:65534::/run/sshd:/bin/false\nlab:x:2001:2001::/:/bin/sh\n' >> "$work/passwd"
    printf 'lab:%s:20000::::::\n' "$(openssl passwd -6 "$ssh_pass")" > "$work/shadow"
    chmod 600 "$work/shadow"
    mount --bind "$work/shadow" /etc/shadow
    mkdir -m 0755 /run/sshd
    start_sshd() { # HOSTKEY
        /usr/sbin/sshd -D -e -f /dev/null -o "ListenAddress=$dev_host" -o "Port=$ssh_port" -o "HostKey=$1" -o UsePAM=no \
            -o PasswordAuthentication=yes -o PidFile=none -o PrintMotd=no 2>> "$work/sshd.log" &
        SSHD_PID=$!
        wait_for 10 "the SSH server" python3 -I -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2)' "$dev_host" "$ssh_port"
    }
    start_sshd "$work/hostkey"
    says() { # STATUS WHAT ANSWER
        case "$3" in "$1 "*) ;; *) tail -n 5 "$work/sshd.log"; fail "$2: $3" ;; esac
    }
    says 201 "an SSH system" "$(web POST /api/systems "{\"n\":102,\"name\":\"ssh-dev\",\"host\":\"$dev_host\",\"tcp_port\":$ssh_port,\"username\":\"lab\",\"ssh_off\":true}")"
    says 200 "its password" "$(web PUT /api/systems/102/secret "{\"password\":\"$ssh_pass\"}")"
    says 200 "the first connection" "$(web POST /api/systems/102/connect)"
    print=$(ssh-keygen -lf "$work/hostkey.pub" | cut -d ' ' -f 2)
    says 200 "its host key accepted" "$(web POST /api/systems/102/hostkey/accept "{\"fingerprint\":\"$print\"}")"
    : > "$work/rss"
    setting systems use
    check -wait 60s systems 101,102 hidden "$dev_host" open 102 expect '$ ' send 'echo typed-$((4000+713))\r' expect 'echo typed-$((4000+713))' expect 'typed-4713' alive \
        send 'echo wait-$((4000+715)); sleep 60\r' expect 'wait-4715' run 'sleep 1' send "$(printf '\003')" send 'echo rc-$?\r' expect 'rc-130' \
        run "sleep 2; python3 -I '$work/own.py' $CC_PID $UP_PID \$(pgrep -P $CC_PID) > '$work/rss'" \
        run "$policy_cmd systems watch" expect "$now_watching" \
        send 'echo typed-$((4000+714))\r' absent 'typed-4714' 3s alive \
        run "$policy_cmd systems none" ended 'none of its systems' systems - || { tail -n 5 "$work/sshd.log"; fail "the SSH system through mothership"; }
    echo "con-consoled, con-uplink, the children with the SSH client, KB of their own, with a system open: $(cat "$work/rss")"
    # Another host key: nobody is connected, and the saved password is not sent.
    kill $(pgrep -P "$SSHD_PID") "$SSHD_PID"
    wait "$SSHD_PID" 2> /dev/null || true
    logins=$(grep -c 'Accepted password' "$work/sshd.log")
    # (the unit has seen the end of the former connection: opened before that, it would only show it)
    gone102() { web GET /api/ports > "$work/ports" && python3 -I -c 'import json, sys
p = next(x for x in json.loads(open(sys.argv[1]).read()[4:]) if x["n"] == 102)
sys.exit(p["state"] if p["state"] == "open" else 0)' "$work/ports"; }
    wait_for 60 "the unit sees that the connection has ended" gone102
    start_sshd "$work/hostkey2"
    setting systems use
    check -wait 60s systems 101,102 open 102 expect 'host key has changed' || fail "a changed host key, through mothership"
    [ "$(grep -c 'Accepted password\|Failed password' "$work/sshd.log")" = "$logins" ] || fail "the password went to a server with another host key"
    setting systems none
    check -wait 40s systems - || fail "the setting none"
    if grep -rlF "$ssh_pass" "$work/ms" "$work/mothership.log" "$work/uplink.log" "$work/consoled.log" "$updir" "$work/st"; then fail "the SSH system's password has left the service"; fi
    says 20 "the SSH system removed" "$(web DELETE /api/systems/102 | sed 's/^20[0-9]/20/')"
    kill "$SSHD_PID"
    wait "$SSHD_PID" 2> /dev/null || true
    SSHD_PID=''
    echo "ok: a system by SSH through mothership, and none once its host key has changed"
fi

# ---- USB consoles: shown while the switch is on and the adapter is there; bound to the adapter ----
python3 -I tests/usb_adapter.py "$work/usb" "$work/usbctl" &
USB_PID=$!
wait_for 10 "the adapters' program" test -e "$work/usbctl/ready"
adapters() { # adapters plug|pull WORDS...
    what=$1; shift
    echo "$*" > "$work/usb.order" && mv "$work/usb.order" "$work/usbctl/$what"
    for _ in $(seq 100); do [ -e "$work/usbctl/$what" ] || return 0; sleep 0.1; done
    fail "the adapters do not $what"
}
usb_key() { web GET /api/usb-consoles | cut -c 5- | python3 -I -c 'import json, sys; n = json.load(sys.stdin)["new"]; print(n[0]["key"]) if len(n) == 1 else sys.exit("%d new adapters" % len(n))'; }
usb_setup() { # NAME
    wait_for 20 "the unit sees a new adapter" usb_key
    out=$(web POST /api/usb-consoles "{\"key\":\"$(usb_key)\",\"name\":\"$1\"}")
    case "$out" in "201 "*) ;; *) fail "a USB console set up: $out" ;; esac
}
usb_forget() {
    sleep 2
    out=$(web DELETE /api/usb-consoles/201)
    case "$out" in "20"*) ;; *) fail "a USB console forgotten: $out" ;; esac
}
adapters plug ttyUSB0 1-1.4 0403 6001 AAAA
usb_setup lab-usb-a
sleep 3
check ports $N open usb - hidden lab-usb-a || fail "a USB console with the switch off"
setting usb on
if [ -n "${OLD_MOTHERSHIP:-}" ]; then
    sleep 12
    adapters pull ttyUSB0
    sleep 2
    adapters plug ttyUSB0 1-1.4 0403 6001 AAAA
    sleep 3
    check ports $N open usb - hidden lab-usb-a || fail "a USB console with an older mothership"
    if cat "$work"/ms/events/*.jsonl | grep -E 'USB-|lab-usb'; then fail "an older mothership was told of a USB console"; fi
else
    echo ttyUSB0 > "$work/pull0"; echo ttyUSB0 1-1.4 0403 6001 AAAA > "$work/plug0"
    ms addtag usb-tag > /dev/null && ms addconstellation Adapters -tags usb-tag > /dev/null || fail "a tag for the USB console"
    check -wait 30s usb lab-usb-a ports $N open usbtag lab-usb-a usb-tag gathered Adapters lab-usb-a \
        open usb:lab-usb-a send 'usb-echo-1\r' expect 'you typed: usb-echo-1' \
        run "mv '$work/pull0' '$work/usbctl/pull'" ended unplugged usb - gathered Adapters - \
        open usb:lab-usb-a ended 'this USB console is not there' \
        run "mv '$work/plug0' '$work/usbctl/plug'" usb lab-usb-a gathered Adapters lab-usb-a \
        open usb:lab-usb-a send 'usb-echo-2\r' expect 'you typed: usb-echo-2' close || fail "a USB console through mothership"
    keep=$(check usbid lab-usb-a | sed -n 's/^usb-id //p')
    [ ${#keep} = 32 ] || fail "no id of the USB console: $keep"
    adapters pull ttyUSB0
    usb_forget
    adapters plug ttyUSB0 1-1.4 0403 6001 BBBB
    usb_setup lab-usb-b
    check -wait 30s usb lab-usb-b gathered Adapters - open "usb-$keep" ended 'this USB console is not there' \
        open usb:lab-usb-b send 'usb-echo-3\r' expect 'you typed: usb-echo-3' \
        run "$policy_cmd usb off" ended '' usb - || fail "another adapter on the same number"
fi
setting usb off
adapters pull ttyUSB0
usb_forget
kill "$USB_PID" 2> /dev/null || true
USB_PID=''
echo "ok: a USB console is on mothership only while the switch is on and its adapter is there"

# ---- a restart ----
check norestart || fail "a restart nobody allowed"
setting restart on
sleep 11
check norestart || fail "a restart without the policy's admin"
setting admin on
if [ -n "${OLD_MOTHERSHIP:-}" ]; then
    sleep 11
    check norestart || fail "a restart with an older mothership"
elif [ "${MS_ACCOUNTS:-}" = in ]; then
    con_power() { # ANSWER: con-power's, to the request that comes next
        for _ in $(seq 400); do
            # (moved away first, as console-sync does: the next request is not taken for this one)
            if [ -s /run/con-ng/console/power.request ] && mv /run/con-ng/console/power.request /run/con-ng/power.asked; then
                id=$(head -c 16 /run/con-ng/power.asked)
                [ "$1" != ok ] || echo restart > /run/con-ng/power-now
                echo "$id $1" > /run/con-ng/power.answer
                return
            fi
            sleep 0.1
        done
    }
    con_power 'no the flash is being written' &
    check -wait 40s restart 'The unit refused: the flash is being written.' || fail "a restart that con-power refuses"
    con_power ok &
    check restart 'It is restarting (asked at ' || fail "a restart"
    grep -qF 'admin via mothership - admin via mothership: restart of the unit asked' "$unit/audit.log" || fail "the restart is not in the unit's log"
    rm -f /run/con-ng/power-now
    echo "ok: a restart asked for on mothership is con-power's to do, or to refuse"
else # (no folder of root's here: the unit cannot ask for it, and says so)
    check -wait 40s restart 'The unit refused: ' noshutdown || fail "a restart that cannot be asked for is not refused"
fi
setting restart off
check -wait 40s norestart || fail "the switch off again, yet a restart is offered"
setting admin off

# ---- another address; mothership's restart ----
[ -n "$(up status --json | sed -n 's/.*"mothership_id": "\(.*\)".*/\1/p')" ] || fail "no mothership_id pinned: $(up status)"
up address "localhost:$link_port" || fail "address"
wait_for 30 "linked at localhost, a name not in the certificate" status "st['connected'] and st['address'] == 'localhost:$link_port'"
up address "127.0.0.1:$link_port" || fail "address (back)"
wait_for 30 "linked at 127.0.0.1 again" status "st['connected'] and st['address'] == '127.0.0.1:$link_port'"
stop_pid "$MS_PID" mothership; MS_PID=''
wait_for 15 "the status shows the link down" status "not st['connected'] and st['error']"
start_ms
wait_for 40 "og1 is online after mothership's restart" devices online
check -wait 20s history first-one ports $N open open 3 \
    run "printf 'port three\r\n' > '$work/pt/s' && mv '$work/pt/s' '$work/pt/send-3'" expect 'port three' close || fail "after the restart"

# ---- a new join code withdraws the certificate; joined again; leave ----
set -- $(ms newcode og1 2> "$work/w.out" | joinline)
if [ $# = 4 ]; then
    up leave && printf '%s\n' "$3" | up join "$1" og1 - "$4" || fail "join again"
    wait_for 40 "og1 is online after joining again" devices online
else
    fail "no join line from newcode: $(cat "$work/w.out")"
fi
echo "con-uplink: $(ps -o time= -p "$UP_PID") of CPU, $(grep -E '^(VmRSS|RssAnon)' "/proc/$UP_PID/status" | tr -s '\t\n ' ' ')"
ms removedevice og1 > /dev/null || fail "removedevice"
wait_for 30 "the unit is told it was removed" status "'removed by mothership' in st.get('error', '')"
up leave || fail "leave"
[ -z "$(ls -A "$updir")" ] || fail "left after leave: $(ls -A "$updir")"
[ -z "$(ls "$unit" | grep -E '^mothership(-(ca|cert|key|db|tags).*)?\.(json|pem)$')" ] || fail "in the service's directory: $(ls "$unit")"
[ -f "$unit/mothership-policy.json" ] || fail "leave took the unit's policy too"
wait_for 20 "the status says not enrolled" status "not s['configured'] and not s.get('links')"
stop_pid "$UP_PID" con-uplink; UP_PID=''
stop_pid "$CC_PID" con-consoled; CC_PID=''
if grep -hE 'Sanitizer|runtime error' "$work/uplink.log" "$work/consoled.log"; then fail "a sanitizer's report"; fi
echo "test_mothership_c_e2e: all passed"
