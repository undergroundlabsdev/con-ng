#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The web page when the unit's clock jumps, as when the time server first answers after a start with a
# dead clock battery, or an administrator's server is wrong: the image's lighttpd with this tree's
# lighttpd.conf, started and looked after by this tree's S60lighttpd, in front of this tree's
# con-consoled, all ARM under qemu-user, in namespaces of their own (user, mount, network, process), as an
# ordinary user. Their clock is moved by clock-jump.so; the machine's own is never touched.
#
# Checked, for jumps forward and back, small and large: the page goes on answering, in the same lighttpd,
# a connection that was open goes on, and who is logged in stays so. Then: a lighttpd that ends all the same
# is started again within 15 s (with the Crypto page's choice still in force); one stopped on purpose stays stopped, whatever the clock does; and a
# TLS pair made while the clock is at 1970 is valid when it is set.
#
# Usage: test_clock_jump.sh [OUT]   (Buildroot's output tree; default /srv/slc16/out-opengear.) About 3 minutes.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
OUT=${1:-/srv/slc16/out-opengear}
overlay=$repo/br-external/board/opengear-im42xx/rootfs-overlay
S60=${S60:-$overlay/etc/init.d/S60lighttpd}
CONF=${CONF:-$overlay/etc/lighttpd/lighttpd.conf}
if [ -z "${IN_NAMESPACE:-}" ]; then
    export IN_NAMESPACE=1
    if timeout -k 10 900 unshare -Urmnp -f --mount-proc --kill-child sh "$0" "$@"; then echo "PASS: clock jumps"; else echo "FAIL"; exit 1; fi
    exit 0
fi
ulimit -u 6000 2> /dev/null
target=$OUT/target
cc=$(ls "$OUT"/host/bin/arm-buildroot-linux-*-gcc 2> /dev/null | head -n 1)
[ -n "$cc" ] && [ -x "$target/usr/sbin/lighttpd" ] || { echo "FAIL: no compiler or lighttpd in $OUT (make opengear-build)"; exit 1; }
mount -t tmpfs tmpfs /run && ip link set lo up || exit 1
W=/run/w
mkdir -p $W/bin $W/web $W/state $W/logs $W/dev $W/www/static $W/www/templates $W/www/term $W/c || exit 1 # shellcheck disable=SC2174
chmod 0755 $W; chmod 0700 $W/state $W/logs
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
ok() { echo "ok: $*"; }
within() { n=$(($1 * 5)); shift; until "$@"; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.2; done; }

"$cc" -shared -fPIC -o $W/pre.so "$here/clock-jump.c" "$here/qemu-no-vdso.c" || exit 1
make -s -C "$repo/console-c" -j4 WERROR= CFLAGS=-Os CC="$cc" BUILD="$W/c" "$W/c/con-consoled" > $W/make.out 2>&1 || { tail -n 5 $W/make.out; exit 1; }
cp $W/c/con-consoled $W/con-consoled && rm -rf $W/c
cp -r "$repo"/console/internal/web/static/. $W/www/static/
cp "$repo"/console/internal/web/templates/*.html $W/www/templates/
cp -r "$repo"/console/internal/webterm/term/. $W/www/term/
export CLOCK_JUMP=$W/jump JUMP=$W/jump COOKIE=$W/cookie CERT=$W/state/tls-cert.pem
arm="$(command -v qemu-arm) -cpu ti925t -L $target -E LD_PRELOAD=$W/pre.so -E CLOCK_JUMP=$W/jump"
# (S60lighttpd knows its lighttpd by the program's name, which here is qemu-arm's)
printf '#!/bin/sh\nexec %s %s/usr/sbin/lighttpd -m %s/usr/lib/lighttpd "$@"\n' "$arm" "$target" "$target" > $W/bin/qemu-arm
printf '#!/bin/sh\nexec %s %s/con-consoled "$@"\n' "$arm" $W > $W/bin/consoled
printf '#!/bin/sh\nexec %s %s/usr/bin/openssl "$@"\n' "$arm" "$target" > $W/bin/openssl
printf '#!/bin/sh\n[ "$*" = +%%s ] || exec %s "$@"\necho $(($(%s +%%s) + $(cat %s/jump)))\n' "$(command -v date)" "$(command -v date)" $W > $W/bin/date
printf '#!/bin/sh\nshift; echo "$*" >> %s/log\n' $W > $W/bin/logger
printf '#!/bin/sh\nexit 0\n' > $W/bin/chown
printf '#!/bin/sh\nfor d; do :; done\nmkdir -p "$d"\n' > $W/bin/install
chmod +x $W/bin/*
sed -e "s|/run/con-ng/tls/|$W/tls/|g" -e "s|\"/etc/lighttpd/assets\.con\[f\]\"|\"$W/assets.con[f]\"|" \
    -e "s|/usr/share/con-ng/web|$W/www|g" -e "s|/run/con-ng/web/web.sock|$W/web/web.sock|" \
    -e "s|^server.pid-file = .*|server.pid-file = \"$W/lighttpd.pid\"|" \
    -e "s|^server.errorlog-use-syslog = .*|server.errorlog = \"$W/error.log\"|" \
    -e '/^server.username/d' -e '/^server.groupname/d' "$CONF" > $W/lighttpd.conf
s60() {
    PATH=$W/bin:$PATH CON_NG_STATE_DIR=$W/state CON_NG_RUN=$W CON_NG_LIGHTTPD=$W/bin/qemu-arm CON_NG_LIGHTTPD_CONF=$W/lighttpd.conf \
        CON_NG_OPENSSL=$W/bin/openssl CON_NG_CONSOLED=$W/bin/consoled CON_NG_LIGHTTPD_PID=$W/lighttpd.pid sh "$S60" "$@" > $W/s60.out 2>&1
}
pid() { cat $W/lighttpd.pid 2> /dev/null; }
alive() { p=$(pid) && [ -n "$p" ] && kill -0 "$p" 2> /dev/null; }
client() { python3 -I "$here/clock_jump_client.py" "$@" 2>&1 | tail -n 1; }

# jump TEXT SECONDS: the clock, SECONDS off the machine's from now on.
jump() {
    # (On the unit lighttpd runs as its own account and could not read the pair again.)
    mv $W/tls/pem $W/tls/pem.away 2> /dev/null
    old=$(pid)
    said=$(client jump "$2")
    echo "   $1: $said"
    gap=${said#jump: gap }; gap=${gap%%.*}
    case "$gap" in '' | *[!0-9]*) gap=99 ;; esac
    [ "$gap" -lt 3 ] && ok "$1: the page goes on answering" || fail "$1: no answer for $gap s: $said"
    case "$said" in *"kept yes, status 200,"*) ok "$1: an open connection goes on, who is logged in stays so" ;; *) fail "$1: $said" ;; esac
    [ "$(pid)" = "$old" ] && alive && ok "$1: the same lighttpd" || fail "$1: lighttpd was $old, is now $(pid): $(tail -n 4 $W/log)"
    [ -e $W/tls/pem ] && rm -f $W/tls/pem.away || mv $W/tls/pem.away $W/tls/pem
    # (should it have ended: the next jump begins with one that answers)
    began=$(cut -d. -f1 /proc/uptime)
    within 60 answers || fail "$1: no lighttpd again within 60 s"
    away=$(($(cut -d. -f1 /proc/uptime) - began))
    [ $away -lt 2 ] || echo "   $1: another $away s until it answered again"
}
answers() { [ "$(client jump "$(cat $W/jump)" 0.1 | cut -c1-5)" = jump: ]; }

now=$(date +%s)
echo $((-now + 100)) > $W/jump
: > $W/log
echo "== the first start, at 1970"
s60 start
[ "$(cat $W/s60.out | grep -c 'Starting lighttpd: OK')" = 1 ] && ok "lighttpd starts" || { fail "S60lighttpd start: $(cat $W/s60.out)"; exit 1; }
openssl x509 -in "$CERT" -noout -startdate -enddate
if openssl verify -partial_chain -trusted "$CERT" "$CERT" > /dev/null 2>&1; then ok "the TLS pair made at 1970 is valid now"
else fail "the TLS pair made at 1970: $(openssl verify -partial_chain -trusted "$CERT" "$CERT" 2>&1 | tail -n 2)"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -subj /CN=con-ng -keyout $W/state/tls-key.pem -out "$CERT" 2> /dev/null
    s60 restart
fi
printf 'n3w-pass-word\n' | $arm $W/con-consoled -state $W/state -accounts-out $W/state/accounts-out passwd root > /dev/null 2>&1
$arm $W/con-consoled -state $W/state -ports $W/dev/tty%d -first 1 -attach-socket $W/web/attach.sock -pam-socket $W/state/pam.sock \
    -web-socket $W/web/web.sock -web-files $W/www -logs $W/logs > $W/service.log 2>&1 < /dev/null &
within 60 test -S $W/web/web.sock
sleep 1
said=$(client login root n3w-pass-word)
[ -s $W/cookie ] || { fail "$said"; tail -n 5 $W/service.log; exit 1; }

echo "== jumps"
jump "from 1970 to now" 0
jump "31 minutes forward" 1900
jump "2 days forward" 172800
jump "31 minutes back" 170900
jump "2 days back" 0
jump "back to 2006" -630000000

echo "== with AES-128 turned off on the Crypto page"
aes128() { timeout 10 openssl s_client -connect 127.0.0.1:443 -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 < /dev/null 2>&1 | grep -q "Cipher is TLS_AES_128"; }
aes128 && ok "AES-128 is there before" || fail "AES-128 is not there before it is turned off"
echo '{"tls12":false,"tls_groups":["SecP384r1MLKEM1024","P-384"],"tls_ciphers":["AES-256-GCM"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}' > $W/state/crypto.json
s60 restart
within 20 answers && ! aes128 && ok "turned off" || fail "AES-128 still there: $(cat $W/s60.out $W/tls/crypto.conf)"
jump "2 days forward, AES-128 off" $((172800 - 630000000))
aes128 && fail "a jump brings AES-128 back" || ok "a jump does not bring it back"

echo "== ended all the same"
kill -9 "$(pid)"; sleep 0.5
within 15 alive && ok "started again" || fail "a lighttpd that ended is not started again: $(tail -n 3 $W/log)"
within 5 sh -c 'python3 -I "$1" login root x 2>&1 | grep -q "^login"' - "$here/clock_jump_client.py" && ok "it answers" || fail "it does not answer"
aes128 && fail "AES-128 is back after lighttpd was started again" || ok "still without AES-128"
echo "== stopped on purpose"
s60 stop
echo 0 > $W/jump
sleep 13
alive && fail "a lighttpd stopped on purpose came back" || ok "it stays stopped"
[ $failures = 0 ] || { tail -n 12 $W/log; tail -n 12 $W/error.log; echo "$failures failure(s)"; exit 1; }
