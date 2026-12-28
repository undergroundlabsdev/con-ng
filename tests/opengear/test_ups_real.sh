#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-ups and con-ups-tls against NUT's own upsd with its dummy driver, on the build VM, 127.0.0.1
# only. The Go service's is TestRealServer (console/internal/ups/real_test.go).
#
# Usage: test_ups_real.sh HELPERS NUT   (console-c's build folder; where NUT, built with OpenSSL,
#        is installed: sbin/upsd, bin/dummy-ups). In a pid namespace of its own, not as root (upsd
#        changes its user then): unshare -U --map-current-user -pf --mount-proc
set -eu
[ $# = 2 ] || { sed -n '8,10s/^# //p' "$0" >&2; exit 2; }
H=$1 N=$2
W=$(mktemp -d)
pids=
clean() { for p in $pids; do kill -9 "$p" 2>/dev/null || :; done; rm -rf "$W"; }
trap clean EXIT
bad() { echo "FAIL: $1"; cat "$W/out" "$W/upsd" "$W/driver"; exit 1; }
PORT=$((20000 + $(od -An -N2 -tu2 /dev/urandom) % 20000))
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=nas -days 30 -keyout "$W/k" -out "$W/c" 2>/dev/null
cat "$W/c" "$W/k" >"$W/both.pem"
FP=$(openssl x509 -in "$W/c" -outform DER | sha384sum | cut -d' ' -f1)
printf 'ups.status: OL\nbattery.charge: 97\nbattery.runtime: 1820\nups.mfr: ACME\nups.model: "Pow \\"X\\" 1500"\n' >"$W/t.dev"
printf '[rack]\n driver = dummy-ups\n port = %s/t.dev\n mode = dummy-once\n desc = "Rack"\n' "$W" >"$W/ups.conf"
printf '[mon]\n password = "p\\"w\\\\1"\n upsmon secondary\n' >"$W/upsd.users"
printf 'LISTEN 127.0.0.1 %s\nMAXAGE 6\nCERTFILE %s/both.pem\n' "$PORT" "$W" >"$W/upsd.conf"
chmod 600 "$W"/upsd.*
export NUT_CONFPATH="$W" NUT_STATEPATH="$W" NUT_ALTPIDPATH="$W"
"$N/bin/dummy-ups" -a rack -F >"$W/driver" 2>&1 & driver=$!; pids="$pids $driver"
up() { i=0; until "$@" >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || bad "not there: $*"; sleep 0.3; done; }
: >"$W/out"
up test -S "$W/dummy-ups-rack"
"$N/sbin/upsd" -F >"$W/upsd" 2>&1 & pids="$pids $!"
up "$N/bin/upsc" "rack@127.0.0.1:$PORT" ups.status
# PROGRAM WHAT LINK CERT PASSWORD FLAGS WAIT_SECONDS: its lines in out
ask() {
    { printf '0\n127.0.0.1\n%s\nrack\n%s\n%s\nmon\n%s\n%s\ngo\n' "$PORT" "$3" "$4" "$5" "$6"; sleep "$7"; } | "$H/$1" "$2" >"$W/out"
}
says() { grep -qF -- "$1" "$W/out" || bad "not told: $1"; }

ask con-ups-tls test tls "" 'p"w\1' 10 3
says "c 0 $FP "
says "f 0 the server's certificate has not been accepted yet"
echo "ok   the certificate shown, and nothing more without its being accepted"
ask con-ups-tls test tls "$FP" 'p"w\1' 10 3
says "l 0 ok"
says "n 0 rack"
says "$(printf 'a 0 -1\tACME\tPow "X" 1500')"
says "r 0 1 97 1820 OL"
echo "ok   encrypted and logged in"
ask con-ups-tls test tls "$FP" wrong 10 3
says "l 0 not logged in: the server refuses it (ACCESS-DENIED)"
echo "ok   a wrong password"
ask con-ups watch clear "" 'p"w\1' 11 3
says "o 0 1"
says "l 0 not logged in: the server offers encryption now"
says "r 0 1 97 1820 OL"
echo "ok   in clear, without the password where encryption is offered"
kill -STOP "$driver"
ask con-ups watch clear "" "" 00 12
says "(DATA-STALE)"
echo "ok   a driver that hangs"
