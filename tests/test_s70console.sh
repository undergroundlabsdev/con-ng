#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the console service's start script
# (br-external/board/con-ng/rootfs-overlay/etc/init.d/S70console): on the copy of the system
# in RAM it does nothing at all, and a state filesystem that is not there stops it before
# anything is started; with the state there, the service and inetd start whether or not
# there are users yet. What they do is shown on the unit by tools/check-console.sh.
set -u
# In a process namespace of its own, where it may have one: the Opengear's start script of an older
# tree ends every console service it finds, another test's beside it too.
if [ -z "${CON_NG_TEST_NS:-}" ] && unshare -U --map-current-user -pf --mount-proc true 2> /dev/null; then
    CON_NG_TEST_NS=1 exec unshare -U --map-current-user -pf --kill-child --mount-proc sh "$0" "$@"
fi
script=$PWD/br-external/board/con-ng/rootfs-overlay/etc/init.d/S70console
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$script" || fail "the script does not parse"
mkdir -p "$T/bin"
# Every command the script could run records itself and does nothing.
for c in install mount mountpoint inetd logger killall consoled statefs sync logcard chown; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"
    chmod +x "$T/bin/$c"
done
# console-sync's loop is told the port logs' limit (it keeps room for them beside the
# recovery store): the stand-in records it.
printf '#!/bin/sh\necho "sync $* logs-max=${CON_NG_LOGS_MAX:-}" >> "%s/calls"\n' "$T" > "$T/bin/sync"
# chown records each argument in brackets, so that a name split in two or globbed shows.
printf '#!/bin/sh\nprintf chown >> "%s/calls"\nfor a; do printf " [%%s]" "$a" >> "%s/calls"; done\necho >> "%s/calls"\n' "$T" "$T" "$T" > "$T/bin/chown"
# The accounts command reports something while succeeding (root's hash replaced, say).
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\ncase "$*" in *" accounts") echo "root note" ;; esac\nexit 0\n' "$T" > "$T/bin/consoled"
printf '#!/bin/sh\necho "statefs" >> "%s/calls"\necho "state: FAILED cannot reach the state region"\nexit 1\n' "$T" > "$T/bin/statefs-fail"
chmod +x "$T/bin/statefs-fail"
# uplink-files: "run" runs con-uplink (as its account, on the unit); the rest is recorded.
cat > "$T/bin/files" << EOS
#!/bin/sh
echo "files \$*" >> "$T/calls"
case " \$* " in
*" run 64 64 "*) shift 5; exec "\$@" ;;
*" empty "*) [ ! -e "$T/files-fail" ] || { echo "x stays" >&2; exit 1; } ;;
esac
exit 0
EOS
chmod +x "$T/bin/files"
mkdir "$T/public"
export CON_NG_UPLINK_FILES="$T/bin/files" CON_NG_UPLINK_DIR="$T/upstate" CON_NG_PUBLIC_DIRS="$T/public"
run() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" \
    CON_NG_STATEFS="$1" sh "$script" start > /dev/null 2>&1; }

# The master key: loaded, and the logins' form looked at, before the service starts.
printf '#!/bin/sh\necho "con-key $*" >> "%s/calls"; echo "ALERT: this unit'"'"'s master key is lost"\n' "$T" > "$T/bin/con-key"
printf '#!/bin/sh\necho "key-form $*" >> "%s/calls"; exit 1\n' "$T" > "$T/bin/key-form"
chmod +x "$T/bin/con-key" "$T/bin/key-form"
export CON_NG_KEYCMD="$T/bin/con-key" CON_NG_KEYFORM="$T/bin/key-form"
echo ram:requested > "$T/mode"; run "$T/bin/statefs"
[ -s "$T/calls" ] && fail "in RAM: ran $(cat "$T/calls")"

echo card > "$T/mode"; run "$T/bin/statefs-fail"
grep -v '^statefs$\|^logger ' "$T/calls" | grep -q . && fail "without the state: went on: $(cat "$T/calls")"

CON_NG_CONSOLED=$T/none; echo card > "$T/mode"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/none" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" sh "$script" start > /dev/null 2>&1
[ -s "$T/calls" ] && fail "without the program: ran $(cat "$T/calls")"

# With the state and no users file at all, the service still starts (it makes the default
# administrator itself), and so does inetd.
mkdir -p "$T/state" "$T/run"
# Files an older system wrote, under its account's numbers (con-ng's first build numbered the
# service's account differently), and a link that must not be followed.
for f in users.json ports.json audit.log tls-key.pem tls-cert.pem; do echo x > "$T/state/$f"; done
ln -s /etc/passwd "$T/state/elsewhere"
# Names the service's account chose (the folder is its own): one must never become another
# path, split or globbed ("x etc" would give etc, "y *" everything), nor an option ("-h").
for f in "x etc" "y *" ".hidden" "..odd" "-h" "a
b"; do echo x > "$T/state/$f"; done
mkfifo "$T/state/fifo"
# A hard link to a file outside the state (root's, say): never chowned.
echo root > "$T/roots-file"; ln "$T/roots-file" "$T/state/hard"
mkdir -p "$T/state/dir"
echo "image list" > "$T/image-inetd.conf"
echo card > "$T/mode"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
    CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" sh "$script" start > /dev/null 2>&1
i=0
while [ $i -lt 30 ] && ! grep -q -- '^consoled -state .* -listen :443' "$T/calls"; do sleep 0.1; i=$((i + 1)); done
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
grep -q -- '^consoled -state .* -listen :443' "$T/calls" || fail "no users: the service was not started: $(cat "$T/calls")"
grep -q '^inetd ' "$T/calls" || fail "no users: inetd was not started"
grep -q '^sync' "$T/calls" || fail "root's half (console-sync) was not started"
grep -q '^sync boot' "$T/calls" || fail "the confirmed network settings were not applied at start (console-sync boot)"
# One limit for the port logs: the one the service is given is the one console-sync keeps
# room for (both from S70console).
lm=$(sed -n 's/^consoled -state .* -listen :443 .*-logs-max \([0-9][0-9]*\)\( .*\)\{0,1\}$/\1/p' "$T/calls" | head -n 1)
grep -q -- '-devtls-socket' "$T/calls" && fail "an image without con-devtls: the service was given its socket"
[ -n "$lm" ] || fail "the service was not given the port logs' limit (-logs-max): $(grep -- '-listen :443' "$T/calls")"
grep -qx "sync  logs-max=$lm" "$T/calls" || fail "console-sync's loop was not told the port logs' limit ($lm): $(grep '^sync' "$T/calls")"
grep -q '^logcard mount' "$T/calls" || fail "the log card was not mounted at start"
grep -q '^logger -t console root note' "$T/calls" || fail "what the accounts command reported at start was not logged"
# Each regular file of the state with one name is given to the service's account, one by one,
# and nothing else is: not the link, the hard link, the folder, nor a piece of a name.
want=""
for f in users.json ports.json audit.log tls-key.pem tls-cert.pem "x etc" "y *" .hidden ..odd -h "a
b"; do
    want="${want}chown [-h] [consoled:console] [$T/state/$f]
"
done
# (The name with a newline makes two lines of the record: the second, "b]", is kept.)
got=$(grep '^chown\|^b\]$' "$T/calls" | LC_ALL=C sort)
[ "$got" = "$(printf '%s' "$want" | LC_ALL=C sort)" ] ||
    fail "the state's files' owner (an older start's, another numbering's; no link, no split name): got
$got"
grep -q -- "^consoled -state .* -logs $T/card/con-ng-logs" "$T/calls" || fail "the service was not given the log card: $(grep '^consoled -state' "$T/calls" | head -n 1)"
grep -q "^consoled -state $T/state -ports /dev/ttyM%d listeners $T/run/inetd.conf $T/run/ssh-ports" "$T/calls" ||
    fail "the SSH listeners were not made from the port settings before inetd"
# With no listener list made, the image's list is copied to where inetd always reads, so
# that later changes made by console-sync reach it with a reload.
first() { grep -n -m 1 -- "$1" "$T/calls" | cut -d: -f1; }
{ [ "$(first '^con-key load')" -lt "$(first '^key-form look')" ] && [ "$(first '^key-form look')" -lt "$(first '^consoled ')" ] &&
    [ "$(first '^statefs')" -lt "$(first '^con-key load')" ]; } 2> /dev/null ||
    fail "the master key was not loaded, and the logins' form not looked at, after the state and before the service: $(cat "$T/calls")"
grep -q "^logger -t console ALERT: this unit's master key is lost" "$T/calls" || fail "what con-key said at start was not logged"
grep -q "^inetd -R 600 $T/run/inetd.conf" "$T/calls" || fail "inetd does not read the listener list console-sync keeps: $(grep inetd "$T/calls")"
[ "$(cat "$T/run/inetd.conf" 2>/dev/null)" = "image list" ] || fail "with no listener list made, the image's was not copied: '$(cat "$T/run/inetd.conf" 2>/dev/null)'"
[ -e "$T/run/inetd.started" ] || fail "inetd was started without a note: console-sync would not start it again when it has ended"
# The systems' ports (con-proxyd, con-proxydial): not in this image, and the service is not told of them.
grep -q -- "-proxy-dir" "$T/calls" && fail "without the programs: the service was given -proxy-dir"
# console-sync (the stand-in ends at once) is started again, but only after its pause.
grep -c '^sync  ' "$T/calls" | grep -qx 1 || fail "console-sync: started again without a pause: $(grep '^sync' "$T/calls")"
[ -s "$T/run/console-sync-loop.pid" ] && kill "$(cat "$T/run/console-sync-loop.pid")" 2> /dev/null
# With a listener list made, inetd runs on it.
echo made > "$T/run/inetd.conf"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
    CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" sh "$script" start > /dev/null 2>&1
sleep 0.3
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
grep -q "^inetd -R 600 $T/run/inetd.conf" "$T/calls" || fail "inetd did not run on the listener list made: $(grep inetd "$T/calls")"
[ -s "$T/run/console-sync.pid" ] || fail "console-sync's pid was not kept (stop could not end it)"

# A users file that cannot be used: the accounts command fails but still writes accounts
# (no users, root's password); they are laid over /etc/accounts all the same, never left
# as the image's own, where root has no password.
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\ncase "$*" in *" accounts") mkdir -p "%s/run/accounts"; echo "root:x::" > "%s/run/accounts/shadow"; echo "users.json: broken"; exit 1 ;; esac\nexit 0\n' "$T" "$T" "$T" > "$T/bin/consoled"
printf '#!/bin/sh\necho "mountpoint $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/mountpoint" # nothing mounted yet
: > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
    CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" sh "$script" start > /dev/null 2>&1
i=0
while [ $i -lt 30 ] && ! grep -q -- '^consoled -state .* -listen :443' "$T/calls"; do sleep 0.1; i=$((i + 1)); done
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
grep -q "^mount --bind $T/run/accounts /etc/accounts" "$T/calls" || fail "accounts written with an error: not laid over /etc/accounts"
grep -q '^logger -t console .*users.json: broken' "$T/calls" || fail "accounts written with an error: not logged"

# hold LOCK: that lock taken, really, by another process until release.
hold() { : > "$1"; rm -f "$T/held"; flock "$1" sh -c 'echo > "$0"; exec sleep 60' "$T/held" & holder=$!; while [ ! -e "$T/held" ]; do sleep 0.05; done; }
release() { pkill -P $holder 2> /dev/null; kill $holder 2> /dev/null; wait $holder 2> /dev/null; }
# real_con_key DEVICE STATE RUN: the real con-key (the service's program), if it can be built here; else a
# stand-in that takes the same lock as it does.
real_con_key() {
    if command -v go > /dev/null 2>&1 && ( cd console && CGO_ENABLED=0 go build -o "$T/real-consoled" ./cmd/con-consoled ) > /dev/null 2>&1; then
        printf '#!/bin/sh\nexec "%s" -state "%s" -key-dev "%s" -key-run "%s" master-key "$@"\n' "$T/real-consoled" "$2" "$1" "$3"
    else
        echo "(no go here: con-key is a stand-in that takes the real lock)" >&2
        printf '#!/bin/sh\nexec 8>> "%s/con-key.lock"\nflock -w "${CON_NG_KEY_WAIT:-60}" 8 || { echo "con-key: at work" >&2; exit 1; }\nmkdir -p "%s/key"; echo none > "%s/key/state"\n' "$3" "$3" "$3"
    fi > "$T/bin/con-key-real"
    chmod +x "$T/bin/con-key-real"
    head -c 131072 /dev/zero | tr '\000' '\377' > "$1"
}

# An update, or a con-key, that has the lock (really held here, with the real key-form and con-key) keeps the
# service waiting for seconds only; and a start of the service alone loads no key again.
real_con_key "$T/flash" "$T/state" "$T/run"
for had in no yes; do
    find "$T/run" -name key -type d -exec find {} -delete \; 2> /dev/null
    [ $had = no ] || { mkdir -p "$T/run/key"; echo none > "$T/run/key/state"; }
    printf '#!/bin/sh\necho "con-key $*" >> "%s/calls"\nexec "%s/bin/con-key-real" "$@"\n' "$T" "$T" > "$T/bin/con-key"
    hold "$T/run/con-key.lock"; : > "$T/calls"; t0=$(date +%s)
    PATH="$T/bin:$PATH" CON_NG_KEYFORM=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/key-form CON_NG_KEY_WAIT=1 \
        CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" CON_NG_ACCOUNT="" \
        CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" timeout -s KILL 30 sh "$script" start > /dev/null 2>&1
    t1=$(date +%s); release
    i=0; while [ $i -lt 30 ] && ! grep -q -- '^consoled -state .* -listen :443' "$T/calls"; do sleep 0.1; i=$((i + 1)); done
    [ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
    [ $((t1 - t0)) -lt 15 ] && grep -q -- '^consoled -state .* -listen :443' "$T/calls" || fail "the lock held (key loaded: $had): the service did not start, or after $((t1 - t0)) s: $(cat "$T/calls")"
    if grep -q '^con-key load' "$T/calls"; then [ $had = no ]; else [ $had = yes ]; fi || fail "the key loaded already: $had; $(cat "$T/calls")"
done

# The front panel: started first (before the state, which it does not need), as root, once.
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\n[ "$1" = panel ] || [ "$3" = panel ] && exec sleep 30\nexit 0\n' "$T" > "$T/bin/consoled"
: > "$T/panel-dev"; rm -f "$T/run/panel.pid"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs-fail" \
    CON_NG_RUN="$T/run" CON_NG_PANEL_DEV="$T/panel-dev" sh "$script" start > /dev/null 2>&1
sleep 0.5
grep -q "^consoled -panel-dev $T/panel-dev panel$" "$T/calls" || fail "the panel was not started (even without the state): $(cat "$T/calls")"
p1=$(cat "$T/run/panel.pid" 2> /dev/null)
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs-fail" \
    CON_NG_RUN="$T/run" CON_NG_PANEL_DEV="$T/panel-dev" sh "$script" start > /dev/null 2>&1
sleep 0.5
[ "$(grep -c '^consoled .* panel$' "$T/calls")" = 1 ] || fail "a second start started a second panel"
# Stopping the service leaves the panel (a users reset from the panel stops the service),
# and stops the service's own processes, found by their command line.
cp "$T/bin/consoled" "$T/bin/con-consoled"
printf '#!/bin/sh\nsleep 30\n' > "$T/bin/con-consoled" # no exec: its command line stays
"$T/bin/con-consoled" -state "$T/state" -ports /dev/ttyM%d -listen :443 > /dev/null 2>&1 &
svc=$!
# A command of the same program (con-cert install, con-net) is not the service: it stays.
"$T/bin/con-consoled" -state "$T/state" cert install > /dev/null 2>&1 &
cmd=$!
# Nor are a service and a con-uplink on another state directory: on a machine that runs this
# test, those of another test (mothership-e2e lost its con-consoled to this one).
cp "$T/bin/con-consoled" "$T/bin/other-uplink"
"$T/bin/con-consoled" -state "$T/state2" -sim -listen 127.0.0.1:1 > /dev/null 2>&1 &
other_svc=$!
"$T/bin/other-uplink" -state "$T/upstate2" -status "$T/status2" -user uplink > /dev/null 2>&1 &
other_up=$!
# Nor is a con-logcard of another path that only ends as this one's does: test_con_ng_logcard.sh
# runs the tree's (.../rootfs-overlay/usr/sbin/con-logcard), and lost its four mounts to this one.
mkdir -p "$T/other/usr/sbin"; cp "$T/bin/con-consoled" "$T/other/usr/sbin/con-logcard"
sh "$T/other/usr/sbin/con-logcard" mount > /dev/null 2>&1 &
other_lc=$!
sleep 0.3
PATH="$T/bin:$PATH" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" sh "$script" stop > /dev/null 2>&1
[ -e "$T/run/inetd.started" ] && fail "stop left the note that inetd is wanted"
sleep 0.3
kill -0 "$svc" 2> /dev/null && { fail "stop left the service running"; kill "$svc"; }
kill -0 "$cmd" 2> /dev/null || fail "stop killed a command of the program (cert install), not only the service"
kill "$cmd" 2> /dev/null
kill -0 "$other_svc" 2> /dev/null || fail "stop ended a con-consoled on another state directory"
kill -0 "$other_up" 2> /dev/null || fail "stop ended a con-uplink on another state directory"
kill -0 "$other_lc" 2> /dev/null || fail "stop ended a con-logcard of another path"
kill "$other_svc" "$other_up" "$other_lc" 2> /dev/null
# A service that takes a while to end (it closes the day's log files): stop waits for it.
printf '#!/bin/sh\ntrap "sleep 2; echo service ended >> \\"%s/calls\\"; exit 0" TERM\nwhile :; do sleep 0.2; done\n' "$T" > "$T/bin/con-consoled"
"$T/bin/con-consoled" -state "$T/state" -ports /dev/ttyM%d -listen :443 > /dev/null 2>&1 &
svc=$!
# console-sync ends its last round meanwhile: its pid file stays until then (con-crypto default
# waits for that round), and goes with it.
# It is told by console.stopped: a TERM would end it inside a round.
# (its command line names it, as the real one's does)
T=$T sh -c 'trap "echo TERM > \"$T/ending-pid\"; exit 0" TERM; while [ ! -e "$T/run/console.stopped" ]; do sleep 0.2; done; sleep 4; cat "$T/run/console-sync.pid" > "$T/ending-pid" 2> /dev/null' "$T/bin/sync" &
echo $! > "$T/run/console-sync.pid"; syncpid=$!
rm -f "$T/run/console.stopped"; sleep 0.3; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" sh "$script" stop > /dev/null 2>&1
kill -0 "$svc" 2> /dev/null && { fail "stop returned before the service had ended"; kill -9 "$svc"; }
[ "$(cat "$T/ending-pid" 2> /dev/null)" = "$syncpid" ] || fail "stop: console-sync got a TERM, or its pid is gone while it ends its last round: $(cat "$T/ending-pid" 2> /dev/null)"
[ -e "$T/run/console-sync.pid" ] && fail "stop: console-sync's pid is left"
# The recovery store let go (console-sync recovery-stop: tftp-serve, the device's sessions,
# the loop mount on the log card) once the service and console-sync's loop have ended (the
# loop would mount it again; the service may hold a file in it).
order=$(grep -o '^service ended\|^sync proxies-stop\|^sync recovery-stop' "$T/calls" | tr '\n' ,)
[ "$order" = "service ended,sync proxies-stop,sync recovery-stop," ] || fail "stop: the recovery store's release: $order ($(cat "$T/calls"))"
# con-devtls after the service, which logs its screens out first
order=$(grep -o '^service ended\|^sync screens-stop' "$T/calls" | tr '\n' ,)
[ "$order" = "service ended,sync screens-stop," ] || fail "stop: con-devtls: $order"
[ -n "$p1" ] && kill -0 "$p1" 2> /dev/null || fail "stop stopped the panel"
[ -n "$p1" ] && kill "$p1" 2> /dev/null
# console-sync: killed, it is started again; once stopped, or killed while it stops, it stays away.
cat > "$T/bin/sync-stays" << EOS
#!/bin/sh
[ -z "\$*" ] || exit 0
echo "sync \$\$ \${CON_NG_LOGS_MAX:-}" >> "$T/syncs"
while [ ! -e "$T/run/console.stopped" ]; do sleep 0.1; done
EOS
chmod +x "$T/bin/sync-stays"
for p in con-proxyd con-proxydial; do printf '#!/bin/sh\n' > "$T/bin/$p"; done
chmod +x "$T/bin/con-proxyd"
export CON_NG_PROXYD="$T/bin/con-proxyd" CON_NG_PROXYDIAL="$T/bin/con-proxydial"
s70() { PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" CON_NG_SYNC_PAUSE=1 \
    CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync-stays" CON_NG_INETD_IMAGE="$T/image-inetd.conf" CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" sh "$script" "$1" > /dev/null 2>&1; }
syncs() { i=0; while [ "$(grep -c . "$T/syncs")" -lt "$1" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done; [ "$(grep -c . "$T/syncs")" = "$1" ]; }
: > "$T/syncs"; echo card > "$T/mode"
s70 start; sleep 0.5; s70 stop
grep -q "^consoled -state .* -listen :443" "$T/calls" || fail "one of the two programs for the ports: the service was not started"
grep -q -- "-proxy-dir" "$T/calls" && fail "one of the two programs for the ports alone: the service was given -proxy-dir"
chmod +x "$T/bin/con-proxydial"; : > "$T/calls"; : > "$T/syncs"
s70 start; sleep 0.5; grep -q -- "^consoled -state .* -logs-state $T/run/logcard.state -proxy-dir $T/run/proxy\$" "$T/calls" ||
    fail "with the programs for the ports: the service was not told where: $(grep -- '-listen' "$T/calls")"
unset CON_NG_PROXYD CON_NG_PROXYDIAL
syncs 1; first=$(cat "$T/run/console-sync.pid")
: > "$T/calls"; kill -9 "$first"
syncs 2 || fail "console-sync killed: not started again: $(cat "$T/syncs")"
grep -q "^logger -t console console-sync had ended: started again" "$T/calls" || fail "console-sync started again: not logged"
[ "$(cut -d' ' -f3 "$T/syncs" | uniq | grep -c .)" = 1 ] || fail "console-sync started again without the port logs' limit: $(cat "$T/syncs")"
[ "$(cat "$T/run/console-sync.pid")" = "$(tail -n 1 "$T/syncs" | cut -d' ' -f2)" ] || fail "console-sync started again: its pid was not kept"
kill -9 "$(cat "$T/run/console-sync.pid")"; loop=$(cat "$T/run/console-sync-loop.pid" 2> /dev/null)
s70 stop; sleep 1.5
syncs 2 || fail "stop: console-sync was started again: $(cat "$T/syncs")"
[ -n "$loop" ] && ! kill -0 "$loop" 2> /dev/null && [ ! -e "$T/run/console-sync-loop.pid" ] || fail "stop: console-sync's loop is left"
# A pid file left by a panel that died, its number now another process's: a panel starts.
sleep 30 &
other=$!
echo "$other" > "$T/run/panel.pid"; : > "$T/calls"
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\n[ "$3" = panel ] && exec sleep 30\nexit 0\n' "$T" > "$T/bin/consoled"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs-fail" \
    CON_NG_RUN="$T/run" CON_NG_PANEL_DEV="$T/panel-dev" sh "$script" start > /dev/null 2>&1
sleep 0.5
grep -q "^consoled -panel-dev $T/panel-dev panel$" "$T/calls" || fail "a stale pid file (another process) kept the panel from starting"
kill "$other" "$(cat "$T/run/panel.pid")" 2> /dev/null
pkill -f "$T/bin" 2> /dev/null

# con-uplink (the link to mothership): started with the service only when the unit is
# enrolled (mothership.json in the state), as an account of its own, its output not piped
# to the log (it writes to syslog itself); `uplink` makes it match the state of the
# enrolment, starting it after a join and stopping it after a leave.
printf '#!/bin/sh\necho "uplink $*" >> "%s/calls"\nsleep 30\n' "$T" > "$T/bin/con-uplink"
chmod +x "$T/bin/con-uplink"
printf '#!/bin/sh\necho "setsid $*" >> "%s/calls"\nexec "$@"\n' "$T" > "$T/bin/setsid"
chmod +x "$T/bin/setsid"
rm -f "$T/state/mothership.json"
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/consoled"
uplink_env() {
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATEFS="$T/bin/statefs" \
        CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" CON_NG_INETD_IMAGE="$T/image-inetd.conf" \
        CON_NG_LOGCARD="$T/bin/logcard" CON_NG_CARD_MNT="$T/card" CON_NG_UPLINK="$T/bin/con-uplink" CON_NG_UPLINK_WAIT=5 sh "$script" "$@" > /dev/null 2>&1
}
uplink_running() { pgrep -f "con-uplink -state $T/upstate -status $T/run/uplink/uplink.json .*-user uplink" > /dev/null; }
echo card > "$T/mode"; : > "$T/calls"
uplink_env start
sleep 0.5
grep -qx "files empty $T/upstate" "$T/calls" || fail "not enrolled: what is in con-uplink's directory stays"
grep -q '^uplink' "$T/calls" && fail "not enrolled: con-uplink was started: $(grep '^uplink' "$T/calls")"
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
echo '{}' > "$T/state/mothership.json"; : > "$T/calls"
uplink_env start
sleep 0.5
grep -q "^uplink -state $T/upstate -status $T/run/uplink/uplink.json -mothership-socket $T/run/mothership/mothership.sock -uplink-socket $T/run/uplink/uplink.sock -service consoled -user uplink\$" "$T/calls" || fail "enrolled: con-uplink was not started as its own account: $(grep '^uplink' "$T/calls")"
uplink_running || fail "enrolled: con-uplink is not running"
for d in "-o uplink -g console -m 0710 $T/upstate" "-o consoled -g uplink -m 0750 $T/run/mothership" "-o uplink -g console -m 0750 $T/run/uplink"; do
    grep -qx -- "install -d $d" "$T/calls" || fail "not made: install -d $d"
done
grep -qx "files -most 2048 run 64 64 $T/bin/con-uplink .*" "$T/calls" || fail "con-uplink has no limits: $(grep ^files "$T/calls")"
grep -q "^consoled .*-mothership-socket $T/run/mothership/mothership.sock -uplink-user uplink -uplink-state $T/upstate -uplink-status $T/run/uplink/uplink.json -uplink-socket $T/run/uplink/uplink.sock " "$T/calls" || fail "the service is not told of con-uplink's account: $(grep '^consoled .*-listen' "$T/calls")"
grep -qx "files tidy $T/upstate" "$T/calls" || fail "enrolled: con-uplink's directory not put in order"

[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
# Started again (a restart of the service): no second one.
: > "$T/calls"
uplink_env uplink
sleep 0.3
[ "$(grep -c '^uplink' "$T/calls")" = 0 ] || fail "uplink with it running started a second con-uplink"
# After a leave (the file is gone): stopped, and not started again by its loop.
rm -f "$T/state/mothership.json"
uplink_env uplink
sleep 0.5
uplink_running && { fail "after leave: uplink left con-uplink running"; pkill -f "con-uplink -state $T/upstate"; }
# A leave: the mark (the service's, or con-mothership's) has root end the account's processes,
# empty its directories and remove the service's copy; then the mark goes. What could not be
# done is said.
for mark in mothership/leaving uplink.leaving; do
    mkdir -p "$T/run/mothership"
    for f in mothership.json mothership-key.pem mothership-cert.pem mothership-ca.pem mothership-db.json mothership-tags.json mothership-copy.json mothership-restart.json mothership-updates.json update-job.json mothership-policy.json; do echo x > "$T/state/$f"; done
    : > "$T/run/$mark"; echo old > "$T/run/uplink.failed"; : > "$T/calls"
    uplink_env uplink
    [ "$(ls "$T/state" | grep '^mothership\|^update-job')" = mothership-policy.json ] || fail "$mark: left in the state: $(ls "$T/state" | grep ^mothership | tr '\n' ' ')"
    [ "$(grep ^files "$T/calls" | head -3 | tr '\n' ,)" = "files -limit 8 end leave,files -limit 15 empty $T/upstate,files -limit 3 empty $T/run/uplink," ] || fail "$mark: $(grep ^files "$T/calls")"
    [ ! -e "$T/run/$mark" ] && [ ! -e "$T/run/uplink.failed" ] || fail "$mark: the mark stays, or what an earlier one said"
    grep -qx "consoled -state $T/state left" "$T/calls" || fail "$mark: the copy was removed without its lock: $(cat "$T/calls")"
done
# The record that the unit has joined cannot be removed: the link stays down, and a start leaves again.
rm -f "$T/state/mothership.json"; mkdir "$T/state/mothership.json"
: > "$T/run/uplink.leaving"; uplink_env uplink
[ -e "$T/run/uplink.held" ] && [ -e "$T/run/uplink.stays" ] && grep -q "leave again" "$T/run/uplink.failed" || fail "a record that stays: $(ls "$T/run")"
rmdir "$T/state/mothership.json"; echo '{}' > "$T/state/mothership.json"; : > "$T/calls"
uplink_env start; sleep 0.5
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
[ ! -e "$T/state/mothership.json" ] && [ ! -e "$T/run/uplink.stays" ] && ! grep -q '^uplink' "$T/calls" || fail "a start after a leave that could not end: $(ls "$T/run" "$T/state") $(grep '^uplink' "$T/calls")"
rm -f "$T/run/uplink.failed"
: > "$T/run/uplink.leaving"; : > "$T/files-fail"; uplink_env uplink; rm -f "$T/files-fail"
grep -q "x stays" "$T/run/uplink.failed" || fail "a leave that could not remove all does not say so"
rm -f "$T/run/uplink.failed" "$T/state/mothership-policy.json"
# Too much in its directory: tidied, and the link held down until the next start.
echo '{}' > "$T/state/mothership.json"
uplink_env uplink; sleep 0.5; uplink_running || fail "before uplink-clean: con-uplink not started"
uplink_env uplink-clean "9000 KiB in it"; sleep 0.3
grep -qx "files tidy $T/upstate" "$T/calls" && grep -q "9000 KiB" "$T/run/uplink.held" || fail "uplink-clean: $(cat "$T/calls")"
uplink_running && { fail "uplink-clean left con-uplink running"; pkill -f "con-uplink -state $T/upstate"; }
uplink_env uplink; sleep 0.3; uplink_running && fail "held, and started again"
rm -f "$T/run/uplink.held" "$T/state/mothership.json"
# join/leave succeeded: the action says why it did nothing (no card system, no state) but exits 0.
echo ram:requested > "$T/mode"
out=$(PATH="$T/bin:$PATH" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" sh "$script" uplink 2>&1); rc=$?
[ $rc = 0 ] || fail "uplink in RAM exited $rc"
[ -n "$out" ] || fail "uplink in RAM said nothing"
echo card > "$T/mode"
out=$(PATH="$T/bin:$PATH" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATE_DIR="$T/nostate" CON_NG_RUN="$T/run" sh "$script" uplink 2>&1); rc=$?
[ $rc = 0 ] || fail "uplink without the state exited $rc"
[ -n "$out" ] || fail "uplink without the state said nothing"
# After a join: started.
echo '{}' > "$T/state/mothership.json"; : > "$T/calls"
uplink_env uplink
sleep 0.5
grep -q "^uplink -state $T/upstate -status $T/run/uplink/uplink.json -mothership-socket $T/run/mothership/mothership.sock -uplink-socket $T/run/uplink/uplink.sock -service consoled -user uplink\$" "$T/calls" || fail "after join: uplink did not start con-uplink: $(cat "$T/calls")"
# It is not tied to the starting shell's session: started by setsid.
grep -q '^setsid ' "$T/calls" || fail "the loop was not detached with setsid: $(cat "$T/calls")"
# A stop of the service stops it as well.
uplink_env stop
sleep 0.5
uplink_running && { fail "stop left con-uplink running"; pkill -f "con-uplink -state $T/upstate"; }
rm -f "$T/state/mothership.json"
# After a stop, uplink does not start con-uplink (a run that was waiting for the lock while
# the service stopped must not start it after the stop); the next start does.
echo '{}' > "$T/state/mothership.json"
uplink_env uplink; sleep 0.5
uplink_running && fail "after a stop: uplink started con-uplink"
uplink_env start; sleep 0.5
uplink_running || fail "a start after a stop: con-uplink not started"
[ -s "$T/run/console.pid" ] && kill "$(cat "$T/run/console.pid")" 2> /dev/null
uplink_env stop; sleep 0.5
uplink_running && { fail "stop left con-uplink running"; pkill -f "con-uplink -state $T/upstate"; }
rm -f "$T/run/console.stopped" # as a start does, for the runs below

# con-mothership (after a join or a leave) and console-sync (when the enrolment comes or
# goes) may ask at the same moment: one loop and one con-uplink, not two.
: > "$T/calls"
uplink_env uplink & a=$!
uplink_env uplink & b=$!
uplink_env uplink & c=$!
wait $a $b $c
i=0; while ! uplink_running && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
sleep 0.5 # (a second one would come now)
n=$(pgrep -fc "con-uplink -state $T/upstate -status $T/run/uplink/uplink.json .*-user uplink")
[ "$n" = 1 ] || fail "three uplinks at once: $n con-uplinks running, want 1"
# The loop it started does not hold the lock: the next run does not wait for it.
t0=$(date +%s); uplink_env uplink; t1=$(date +%s)
[ $((t1 - t0)) -le 3 ] || fail "uplink waited $((t1 - t0)) s with only the loop running"
uplink_env stop; sleep 0.5
uplink_running && { fail "stop left con-uplink running"; pkill -f "con-uplink -state $T/upstate"; }
rm -f "$T/run/console.stopped"

# The lock (flock on run/uplink.lock): a run waits while another holds it, and goes on at
# once when its holder is gone, however it ended (killed: nothing is left behind).
hold() { # hold SECONDS: hold the lock in the background, as another run would
    (sh -c 'exec 9> "$1"; flock 9; exec sleep "$2"' x "$T/run/uplink.lock" "$1" & echo $! > "$T/held.pid")
    held=$(cat "$T/held.pid")
    i=0; while flock -n "$T/run/uplink.lock" true && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
hold 30
uplink_env uplink & a=$!
sleep 1.5
uplink_running && fail "uplink ran while another held the lock"
kill -KILL "$held" # killed: its lock goes with it
i=0; while kill -0 "$a" 2> /dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
kill -0 "$a" 2> /dev/null && fail "uplink still waiting after the holder was killed"
sleep 0.5
uplink_running || fail "after the holder was killed: con-uplink not started"
# A stop takes the lock too: an uplink that waited for it while the service stopped does
# not start con-uplink after the stop, whichever of the two gets the lock first.
uplink_env stop; sleep 0.5; rm -f "$T/run/console.stopped"
hold 2
uplink_env uplink & a=$!
uplink_env stop & b=$!
sleep 0.5
uplink_env uplink & c=$!
wait $a $b $c; sleep 0.5
uplink_running && { fail "an uplink waiting for the lock started con-uplink after a stop"; pkill -f "con-uplink -state $T/upstate"; }
rm -f "$T/state/mothership.json" "$T/run/console.stopped"
# A file named uplink.pid in the run directory (nothing writes one) does not make a stop
# kill the process it names.
sleep 30 &
other=$!
echo "$other" > "$T/run/uplink.pid"
uplink_env uplink
sleep 0.3
kill -0 "$other" 2> /dev/null || fail "uplink killed the process named in a stray uplink.pid"
kill "$other" 2> /dev/null
rm -f "$T/run/uplink.pid"
pkill -f "$T/bin" 2> /dev/null

# The log card's check (e2fsck) can take many minutes: neither the start nor the ports wait
# for it. The service and inetd run while con-logcard mount goes on, told by the state file
# (-logs-state) that the storage is being checked; when it ends, the file says how.
pkill -f "$T/bin" 2> /dev/null; rm -f "$T/state/mothership.json" "$T/run/console.pid"
printf '#!/bin/sh\necho "consoled $*" >> "%s/calls"\nexit 0\n' "$T" > "$T/bin/consoled"
printf '#!/bin/sh\n[ -f "%s/card-mounted" ]\n' "$T" > "$T/bin/mountpoint"
printf '#!/bin/sh\necho "logcard $*" >> "%s/calls"\nn=0\nwhile [ ! -f "%s/check-done" ] && [ $n -lt 300 ]; do sleep 0.1; n=$((n + 1)); done\n[ -f "%s/check-good" ] && { touch "%s/card-mounted"; echo "the log card is mounted"; exit 0; }\necho "no log card"; exit 1\n' "$T" "$T" "$T" "$T" > "$T/bin/logcard"
lcstate() { cat "$T/run/logcard.state" 2> /dev/null; }
until_state() { i=0; while [ "$(lcstate)" != "$1" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done; [ "$(lcstate)" = "$1" ]; }
for end in mounted none; do
    rm -f "$T/check-done" "$T/check-good" "$T/card-mounted"; : > "$T/calls"
    [ "$end" = mounted ] && touch "$T/check-good"
    t0=$(date +%s); uplink_env start; t1=$(date +%s)
    [ $((t1 - t0)) -lt 10 ] || fail "the start waited for the log card's check ($((t1 - t0)) s)"
    [ "$(lcstate)" = checking ] || fail "during the check, the state file says '$(lcstate)'"
    sleep 0.5
    grep -q -- "^consoled -state .* -listen :443 .*-logs $T/card/con-ng-logs -logs-max [0-9]* -logs-state $T/run/logcard.state" "$T/calls" ||
        fail "during the check: the service does not run, or was not told of it: $(grep -- '-listen' "$T/calls")"
    grep -q '^inetd ' "$T/calls" || fail "during the check: no inetd"
    touch "$T/check-done"; until_state "$end" || fail "the check ended ($end): the state file says '$(lcstate)'"
    sleep 0.2
    grep -q '^logger -t console .*log card' "$T/calls" || fail "the check ended ($end): not logged"
    uplink_env stop
done
# A stop during the check ends con-logcard, and waits until it has ended.
rm -f "$T/check-done" "$T/check-good" "$T/card-mounted"; uplink_env start; sleep 0.3
pgrep -f "$T/bin/logcard mount" > /dev/null || fail "the check does not run in the background"
uplink_env stop
pgrep -f "$T/bin/logcard mount" > /dev/null && { fail "stop left the log card's check running"; pkill -f "$T/bin/logcard mount"; }
[ "$(lcstate)" != checking ] || fail "stopped during the check: the state file still says checking"
pkill -f "$T/bin" 2> /dev/null
# A check that does not end when it is told to (e2fsck in a long journal replay): the stop
# gives up, and the next start's own check waits for it. The first one's end is not the new
# start's: the state stays "checking" until the new one ends, then says how that ended.
printf '#!/bin/sh\necho "logcard $*" >> "%s/calls"\nif mkdir "%s/first" 2> /dev/null; then trap "" TERM; touch "%s/first-runs"; while [ ! -f "%s/first-done" ]; do sleep 0.1; done; touch "%s/first-ended"; echo "stopped, not mounted"; exit 1; fi\nwhile [ ! -f "%s/check-done" ]; do sleep 0.1; done\ntouch "%s/card-mounted"; echo "the log card is mounted"\n' "$T" "$T" "$T" "$T" "$T" "$T" "$T" > "$T/bin/logcard"
rm -f "$T/check-done" "$T/card-mounted"; uplink_env start
i=0; while [ ! -e "$T/first-runs" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
uplink_env stop; uplink_env start
[ "$(lcstate)" = checking ] || fail "started again during a check that goes on: the state says '$(lcstate)'"
touch "$T/first-done"; i=0; while [ ! -e "$T/first-ended" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done; sleep 1
[ "$(lcstate)" = checking ] || fail "the end of an earlier start's check was taken for the new one's: '$(lcstate)'"
touch "$T/check-done"; until_state mounted || fail "the new start's check ended: the state says '$(lcstate)'"
uplink_env stop
pkill -f "$T/bin" 2> /dev/null
# A safe shutdown (con-power) has noted that the service must save something. Its note goes only when the
# service that was told to end said, by its number in RUN/console/ended, that it came through; both boards.
notes() { ls "$T/run/power-due" 2> /dev/null | tr '\n' ' '; }
missed="the last lines of the activity record and of the USB consoles file could not be written, nor those of these port logs, as the log storage is full: 3, NET-A and 12 more"
# stand_in ACTION [FIRST]: the program that stands for the service: ACTION at a TERM; FIRST before it is up.
stand_in() {
    printf '#!/bin/sh\n%s\ntrap "%s" TERM\n: > "%s/up.$$"\nwhile :; do sleep 0.2; done\n' "${2:-}" "$1" "$T" > "$T/bin/con-consoled"
}
# up_with PID: until the stand-in PID answers a TERM as it should (one without that: until it runs).
up_with() {
    i=0
    grep -q up\\. "$T/bin/con-consoled" || { sleep 0.3; return; }
    while [ ! -e "$T/up.$1" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    [ -e "$T/up.$1" ] || fail "the stand-in for the service did not start"
}
for board in con-ng opengear-im42xx; do
    s70=$PWD/br-external/board/$board/rootfs-overlay/etc/init.d/S70console
    board_stop() {
        PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" \
            CON_NG_RECOVERY_STORE="$T/none" CON_NG_KILLALL="$T/bin/killall" CON_NG_STOP_WAIT=3 sh "$s70" stop > /dev/null 2>&1
    }
    for how in ends "ends, some lines not written" "ends, not a line of ours" "ends, with children" "beside another's" "ends without a word" hangs "is not there" "was stopped before" "ends, an earlier one too" "hangs, an earlier one ends" "is not there, an earlier one ended"; do
        rm -rf "${T:?}/run/power-due" "${T:?}/run/console" "${T:?}/run/console.saved"; mkdir -p "$T/run/power-due" "$T/run/console"
        echo x > "$T/run/power-due/service"; echo x > "$T/run/power-due/copy"; want="copy service "
        end="" early=""
        says="echo \$\$ > '$T/run/console/ended'; exit 0"
        case $how in
        ends | "beside another's") end=$says want="copy " ;;
        # A child that has not become another program has its parent's command line: the C service
        # keeps two such (uprun.c), and every service has one for a moment when it starts a program.
        "ends, with children") end=$says want="copy " ;;
        "ends, some lines not written") end="(echo \$\$; echo '$missed') > '$T/run/console/ended'; exit 0" ;;
        "ends, not a line of ours") end="(echo \$\$; echo 'root:x/secret:1') > '$T/run/console/ended'; exit 0" ;;
        "ends without a word") end="exit 0" ;;
        hangs) end=":" ;;
        "was stopped before") end=$says want="copy " ;;
        # One that an earlier stop has left still ends, and writes the mark of its own.
        "ends, an earlier one too") end=$says early=$says ;;
        "hangs, an earlier one ends") end=":"; ( sleep 1.5; echo 1 > "$T/run/console/ended" ) & ;;
        "is not there, an earlier one ended") echo 1 > "$T/run/console/ended" ;;
        esac
        svc="" old="" other=""
        if [ "$how" = "beside another's" ]; then # another state directory's: neither ended nor counted
            printf '#!/bin/sh\nwhile :; do sleep 0.2; done\n' > "$T/bin/con-consoled"
            "$T/bin/con-consoled" -state "$T/other" -ports /dev/ttyM%d -listen :443 -attach-socket x > /dev/null 2>&1 &
            other=$!
            up_with "$other"
        fi
        if [ -n "$early" ]; then
            stand_in "$early"
            "$T/bin/con-consoled" -state "$T/state" -ports /dev/ttyM%d -listen :443 -attach-socket x > /dev/null 2>&1 &
            old=$!
            up_with "$old"
        fi
        if [ -n "$end" ]; then
            stand_in "$end" "$([ "$how" != "ends, with children" ] || echo '( while :; do sleep 0.2; done ) &')"
            "$T/bin/con-consoled" -state "$T/state" -ports /dev/ttyM%d -listen :443 -attach-socket x > /dev/null 2>&1 &
            svc=$!
            up_with "$svc"
        fi
        board_stop
        if [ "$how" = "was stopped before" ]; then echo x > "$T/run/power-due/service"; board_stop; fi
        [ "$(notes)" = "$want" ] || fail "$board: a shutdown, the service $how: still to save: $(notes)"
        said=x; [ "$how" != "ends, some lines not written" ] || said=$missed
        [ ! -e "$T/run/power-due/service" ] || [ "$(cat "$T/run/power-due/service")" = "$said" ] || fail "$board: a shutdown, the service $how: con-hold is to say: $(cat "$T/run/power-due/service")"
        if [ "$how" = "ends, some lines not written" ]; then # and a stop that finds none says the same
            echo x > "$T/run/power-due/service"; kill -9 $svc 2> /dev/null; board_stop
            [ "$(cat "$T/run/power-due/service")" = "$missed" ] || fail "$board: stopped before, some lines not written: con-hold is to say: $(cat "$T/run/power-due/service")"
        fi
        [ -z "$other" ] || kill -0 "$other" 2> /dev/null || fail "$board: a stop ended the service of another state directory"
        [ -z "$svc$old$other" ] || kill -9 $svc $old $other 2> /dev/null
    done
    sh "$s70" nothing > /dev/null 2>&1
    grep -q -- '-ended "$RUN/console/ended"' "$s70" || fail "$board: the service is not told where to say that it has ended"
done
# The SLC's stop gives the service time for its own waits (its logs are closed last): one that needs 12 s
# is waited for.
rm -rf "${T:?}/run/power-due" "${T:?}/run/console" "${T:?}/run/console.saved"; mkdir -p "$T/run/power-due" "$T/run/console"
echo x > "$T/run/power-due/service"
stand_in "sleep 12; echo \$\$ > '$T/run/console/ended'; exit 0"
"$T/bin/con-consoled" -state "$T/state" -ports /dev/ttyM%d -listen :443 -attach-socket x > /dev/null 2>&1 &
svc=$!
up_with "$svc"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CONSOLE_SYNC="$T/bin/sync" \
    CON_NG_RECOVERY_STORE="$T/none" CON_NG_KILLALL="$T/bin/killall" sh "$PWD/br-external/board/con-ng/rootfs-overlay/etc/init.d/S70console" stop > /dev/null 2>&1
[ -z "$(notes)" ] || fail "con-ng: a service that needs 12 s to end was not waited for"
kill -9 "$svc" 2> /dev/null
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
