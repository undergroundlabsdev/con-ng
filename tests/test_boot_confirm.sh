#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the boot confirmation
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/boot-confirm). Run from the
# repository root. The boot record's file, the pid file, /proc, the "is port 22
# listening" test and nc are all stand-ins.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/boot-confirm
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

# nc as BusyBox builds it for this image: HOST PORT and nothing else. It takes no options
# (no -w), and the stand-in refuses them the same way. NC_MODE chooses what the server
# "says".
mkdir -p "$T/bin"
cat > "$T/bin/nc" <<'EOS'
#!/bin/sh
echo "$*" >> "$NC_CALLS"
[ $# -eq 2 ] || { echo "usage: nc HOST PORT" >&2; exit 1; }
[ "$1" = 127.0.0.1 ] && [ "$2" = 22 ] || exit 1
case "$NC_MODE" in
openssh) printf 'SSH-2.0-OpenSSH_10.6\r\n' ;;
dropbear) printf 'SSH-2.0-dropbear_2026.94\r\n' ;;
silent) ;;
http) printf 'HTTP/1.1 400 Bad Request\r\n' ;;
refused) exit 1 ;;
hang) exec sleep 30 ;;
esac
EOS
chmod +x "$T/bin/nc"

W=$T/work
fresh() {      # a running server by default: pid 4242 exists, the port is listening
    mkdir -p "$W"; find "${W:?}" -mindepth 1 -delete
    mkdir -p "$W/proc/4242"; echo 4242 > "$W/sshd.pid"; : > "$W/confirm"
    listening=true wait=1 says=openssh
}
run() {
    out=$(CON_NG_CONFIRM=$W/confirm CON_NG_PIDFILE=$W/sshd.pid CON_NG_PROC=$W/proc CON_NG_CONFIRM_WAIT=$wait \
        CON_NG_LISTENING="$listening" CON_NG_ANSWER_WAIT=1 NC_MODE=$says NC_CALLS=$W/nc-calls PATH=$T/bin:$PATH \
        sh "$script" 2>&1)
    rc=$?
}
expect() {     # expect NAME LINE
    [ "$rc" -eq 0 ] || fail "$1: exit status $rc"
    [ "$out" = "boot-confirm: $2" ] || fail "$1: printed '$out', want 'boot-confirm: $2'"
}
untouched() { [ ! -s "$W/confirm" ] || fail "$1: the confirm file was written: '$(cat "$W/confirm")'"; }

fresh; run; expect "server up" "confirmed"
[ "$(cat "$W/confirm")" = 1 ] || fail "server up: the confirm file holds '$(cat "$W/confirm")', want '1'"
[ "$(cat "$W/nc-calls" 2>/dev/null)" = "127.0.0.1 22" ] || fail "server up: nc was called with '$(cat "$W/nc-calls" 2>/dev/null)', want one call '127.0.0.1 22'"

# The server comes up two seconds later: pid file and port appear together.
fresh; rm -f "$W/sshd.pid"; wait=6; listening="test -f $W/sshd.pid"
( sleep 2; echo 4242 > "$W/sshd.pid" ) &
run; wait
expect "server up after 2 s" "confirmed"
[ "$(cat "$W/confirm")" = 1 ] || fail "late server: confirm file not written"

fresh; rm -f "$W/sshd.pid"; run; expect "no pid file" "not confirmed: sshd not running"; untouched "no pid file"
fresh; echo 999 > "$W/sshd.pid"; run; expect "pid of no process" "not confirmed: sshd not running"; untouched "dead pid"
fresh; echo "42 42" > "$W/sshd.pid"; run; expect "pid file is not a number" "not confirmed: sshd not running"; untouched "bad pid file"
# A pid file that is not a number must not be turned into a path that happens to exist.
fresh; echo . > "$W/sshd.pid"; run; expect "pid file holds a dot" "not confirmed: sshd not running"; untouched "dot pid"
fresh; echo "4242/.." > "$W/sshd.pid"; run; expect "pid file holds a path" "not confirmed: sshd not running"; untouched "path pid"
fresh; : > "$W/sshd.pid"; run; expect "empty pid file" "not confirmed: sshd not running"; untouched "empty pid file"
fresh; listening=false; run; expect "port not listening" "not confirmed: sshd not running"; untouched "not listening"
# The listener is there but a connection gets no SSH greeting: the programs that serve a
# session cannot run, so nobody could log in. That start is not a good one.
fresh; says=silent; run; expect "no greeting" "not confirmed: sshd does not answer"; untouched "no greeting"
fresh; says=http; run; expect "wrong greeting" "not confirmed: sshd does not answer"; untouched "wrong greeting"
fresh; says=refused; run; expect "connection refused" "not confirmed: sshd does not answer"; untouched "refused"
fresh; says=dropbear; run; expect "another SSH server answers" "confirmed"
# The server takes the connection and then says nothing, for ever: this must end by itself.
fresh; says=hang; t0=$(date +%s); run; t1=$(date +%s)
expect "server accepts and stays silent" "not confirmed: sshd does not answer"; untouched "silent server"
[ $((t1 - t0)) -le 12 ] || fail "silent server: took $((t1 - t0)) s with 1 s allowed for each of three tries"

fresh; rm -f "$W/confirm"; run; expect "no boot record" "not confirmed: no boot record"
[ ! -e "$W/confirm" ] || fail "no boot record: the confirm file was created"

fresh; rm -f "$W/confirm"; mkdir "$W/confirm"; run; expect "write fails" "not confirmed: write refused"

# It must not wait longer than it was told to (a boot must not hang on it).
fresh; rm -f "$W/sshd.pid"; wait=2; t0=$(date +%s); run; t1=$(date +%s)
[ $((t1 - t0)) -le 5 ] || fail "waited $((t1 - t0)) s with a limit of 2"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
