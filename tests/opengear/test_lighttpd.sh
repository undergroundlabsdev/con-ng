#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# What lighttpd in the Opengear image does to the web UI's traffic, on the build VM (make
# opengear-lighttpd), before con-consoled has a web side. The image's lighttpd runs under
# qemu-user as an ARM922T (`qemu-arm -cpu ti925t -L TARGET`, qemu-no-vdso.so preloaded), as
# this user, with the overlay's lighttpd.conf where only paths, addresses and ports are
# rewritten (127.0.0.1 and ::1; 8443 for 443, 8080 for 80; the TLS pair, the backend's
# socket, the pid file and the error log in a temporary directory); web_probe.py (the VM's
# Python 3) plays con-consoled on the backend's Unix socket. Each finding is printed as
# "fact NAME: VALUE" (docs/opengear/con-consoled-web-contracts.md §10 records them), and
# these checks fail the test:
#   - the image has lighttpd and mod_openssl, the web files (the repository's, unchanged, with
#     a gzip copy of each under gz/, the static files' version and its etc/lighttpd/assets.conf),
#     and not the package's own S50lighttpd; the configuration passes `lighttpd -tt`;
#   - the TLS pair, made by the image's openssl with S60lighttpd's command, is P-384;
#   - own-errors (backend down), backend-retry (how soon lighttpd uses the backend again once
#     it is there), static-headers (with the static files' version and without: Cache-Control,
#     the gzip copies, ETag 304), redirect-80, proxied-host (with
#     backend-head and backend-body), request-size (64 KiB taken, more refused 413 by
#     lighttpd, nothing of it reaching the backend; bodies passed on as they come,
#     server.stream-request-body = 2, ruling C-31), restore-size (ruling R5: 1100 KiB taken
#     on /api/settings/restore alone, more refused 413), xff, tls-header, unclean-path, upgrade,
#     idle-upgraded, big-answer (a 1 MiB and an 8 MiB answer to a client that reads slowly
#     arrive whole without lighttpd holding them: server.stream-response-body = 2, ruling
#     C-23), upgrade-inbound (what lighttpd holds of a browser's typing that the backend does
#     not read, ruling C-30): web_probe.py;
#   - groups: each configured group connects with `openssl s_client -tls1_3 -groups G` (the
#     VM's openssl), X25519 alone does not, nor TLS_CHACHA20_POLY1305_SHA256, nor TLS 1.2,
#     on IPv4 and IPv6;
#   - h2-off: a client offering ALPN h2 and http/1.1 gets http/1.1 (HTTP/2 is off);
#   - rss: 32 idle TLS connections (server.max-connections) are held and a 33rd is not served
#     (web_probe.py; lighttpd's own memory and VmRSS printed);
#   - crypto-fragment (ruling R4): the image's con-consoled crypto-lighttpd makes the fragment
#     lighttpd.conf includes from a crypto.json (TLS 1.2 as well, P-384 alone); lighttpd -tt
#     takes it (with lighttpd running); started again, lighttpd offers P-384 alone (on TLS 1.3
#     and 1.2, ChaCha20 refused); a fragment with a group OpenSSL lacks is refused by -tt;
#   - ciphers: with AES-128 off in crypto.json no connection has it, on TLS 1.3 and 1.2, IPv4
#     and IPv6, whatever the client offers, a session from before included; with AES-256 off
#     the same for that; a crypto.json without the ciphers (an older version's): both.
#
# Usage: test_lighttpd.sh [OUT]   (OUT is Buildroot's output tree; default /srv/slc16/out-opengear)
# It takes about five minutes, three of them the idle connections' 180 s. Nothing outside its
# temporary directory is changed; the servers listen on loopback only.
set -eu

out=${1:-/srv/slc16/out-opengear}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
overlay=$repo/br-external/board/opengear-im42xx/rootfs-overlay
target=$out/target
QEMU=${QEMU:-qemu-arm}

failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
ok() { echo "ok: $*"; }

target_cc=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && target_cc=$c && break; done
[ -n "$target_cc" ] || { echo "FAIL: no target compiler in $out/host/bin (make opengear-build)"; exit 1; }
for f in usr/sbin/lighttpd usr/lib/lighttpd/mod_openssl.so usr/lib/lighttpd/mod_proxy.so usr/bin/openssl usr/sbin/con-consoled; do
    [ -f "$target/$f" ] || { echo "FAIL: no $target/$f (lighttpd is not in the image: make opengear-build)"; exit 1; }
done
for c in "$QEMU" python3 openssl timeout; do
    command -v "$c" > /dev/null 2>&1 || { echo "FAIL: no $c"; exit 1; }
done
[ -f "$overlay/etc/lighttpd/lighttpd.conf" ] || { echo "FAIL: no lighttpd.conf in the overlay"; exit 1; }

W=$(mktemp -d /tmp/con-ng-lighttpd.XXXXXX)
case "$W" in *[!A-Za-z0-9/._-]*) echo "FAIL: odd temporary directory $W"; exit 1 ;; esac
lpid=""
bpid=""
cleanup() {
    [ -z "$lpid" ] || kill "$lpid" 2> /dev/null || :
    [ -z "$bpid" ] || kill "$bpid" 2> /dev/null || :
    sleep 0.3
    rm -rf "${W:?}"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "== the image"
web=$target/usr/share/con-ng/web
# The files are the repository's, but for its gzip copies (moved to gz/, under the files' own
# names) and templates/assets-version (the static files' version, the build's).
for pair in "console/internal/web/static static" "console/internal/webterm/term term" \
    "console/internal/web/templates templates"; do
    set -- $pair
    if diff -r -x '*.gz' -x assets-version "$repo/$1" "$web/$2" > "$W/diff" 2>&1; then ok "usr/share/con-ng/web/$2 is the repository's $1"
    else fail "usr/share/con-ng/web/$2 is not $1: $(head -5 "$W/diff")"; fi
    [ "$2" = templates ] && continue
    bad=$(cd "$web" && find "$2" -type f | while read -r f; do
        [ -f "gz/$f" ] && [ "$(gzip -dc "gz/$f" | sha256sum)" = "$(sha256sum < "$f")" ] || echo "$f"; done)
    if [ -z "$bad" ]; then ok "usr/share/con-ng/web/gz/$2 holds a gzip copy of each file"
    else fail "no gzip copy, or a wrong one, in gz/ of: $bad"; fi
done
ver=$(cat "$web/templates/assets-version" 2> /dev/null || :)
if printf '%s' "$ver" | grep -qx '[0-9a-f]\{16\}' && grep -qF "\$HTTP[\"querystring\"] == \"v=$ver\"" "$target/etc/lighttpd/assets.conf" &&
    grep -qF '$HTTP["url"] == "/static/term/vendor/xterm.js" {' "$target/etc/lighttpd/assets.conf"; then
    ok "assets-version $ver, and etc/lighttpd/assets.conf keeps a request with it for a year and names each gzip copy"
else fail "assets-version ($ver) or etc/lighttpd/assets.conf is not as the build makes them"; fi
if grep -q X-Con-Ng-Tls "$target/usr/lib/lighttpd/mod_openssl.so"; then ok "mod_openssl has this project's patch"
else fail "mod_openssl.so is without this project's patch (a kept output tree: make lighttpd-dirclean, build again)"; fi
if [ -e "$target/etc/init.d/S50lighttpd" ]; then fail "the package's S50lighttpd is in the image (it would start lighttpd before S60lighttpd)"
else ok "no S50lighttpd: S60lighttpd alone starts lighttpd"; fi

novdso=$W/qemu-no-vdso.so
"$target_cc" -Wall -Wextra -Werror -shared -fPIC -o "$novdso" "$here/qemu-no-vdso.c"
q() { "$QEMU" -cpu ti925t -L "$target" -E LD_PRELOAD="$novdso" "$@"; }

echo "== the TLS pair (the image's openssl, S60lighttpd's command)"
make_pair=$(sed -n "s/^MAKE_PAIR='\(.*\)'$/\1/p" "$overlay/etc/init.d/S60lighttpd")
[ -n "$make_pair" ] || { echo "FAIL: no MAKE_PAIR in S60lighttpd"; exit 1; }
# shellcheck disable=SC2086 # MAKE_PAIR is a list of arguments
if q "$target/usr/bin/openssl" $make_pair -keyout "$W/key.pem" -out "$W/cert.pem" > "$W/openssl.out" 2>&1; then
    ok "openssl $make_pair"
else
    echo "FAIL: the image's openssl did not make the pair: $(cat "$W/openssl.out")"; exit 1
fi
if openssl x509 -in "$W/cert.pem" -noout -text | grep -q 'NIST CURVE: P-384'; then ok "the certificate is P-384"
else fail "the certificate is not P-384: $(openssl x509 -in "$W/cert.pem" -noout -text | grep -i 'curve\|Public-Key')"; fi
(umask 077 && cat "$W/key.pem" "$W/cert.pem" > "$W/pem")

echo "== the configuration"
# Only paths, addresses and ports change; the web files are the target tree's (named in full:
# lighttpd finds no file through qemu's -L).
sed -e "s|/run/con-ng/tls/pem|$W/pem|" -e "s|/run/con-ng/tls/crypto\.con\[f\]|$W/crypto.con[f]|" \
    -e "s|\"/etc/lighttpd/assets\.con\[f\]\"|\"$W/assets.con[f]\"|" \
    -e "s|/usr/share/con-ng/web|$web|g" \
    -e "s|/run/con-ng/web/web.sock|$W/web.sock|" \
    -e "s|^server.pid-file = .*|server.pid-file = \"$W/lighttpd.pid\"|" \
    -e "s|^server.errorlog-use-syslog = .*|server.errorlog = \"$W/error.log\"|" \
    -e 's|"0\.0\.0\.0|"127.0.0.1|g' -e 's|"\[::\]|"[::1]|g' \
    -e 's|:443"|:8443"|g' -e 's|:80"|:8080"|g' -e 's|^server.port = 80$|server.port = 8080|' \
    "$overlay/etc/lighttpd/lighttpd.conf" > "$W/lighttpd.conf"
# The build's assets.conf, its gzip copies' paths made the target tree's.
sed -e "s|/usr/share/con-ng/web|$web|g" "$target/etc/lighttpd/assets.conf" > "$W/assets.conf"
grep -q "$W/pem" "$W/lighttpd.conf" && grep -q "$W/web.sock" "$W/lighttpd.conf" && grep -qF "include \"$W/crypto.con[f]\"" "$W/lighttpd.conf" &&
    grep -qF "include \"$W/assets.con[f]\"" "$W/lighttpd.conf" &&
    grep -q "$W/lighttpd.pid" "$W/lighttpd.conf" && grep -q "$W/error.log" "$W/lighttpd.conf" &&
    ! grep -q '0\.0\.0\.0\|\[::\]\|:443"\|:80"\|server.port = 80$' "$W/lighttpd.conf" ||
    { echo "FAIL: the configuration could not be rewritten for the test:"; cat "$W/lighttpd.conf"; exit 1; }
if q "$target/usr/sbin/lighttpd" -tt -f "$W/lighttpd.conf" > "$W/tt.out" 2>&1; then ok "lighttpd -tt"
else echo "FAIL: lighttpd -tt: $(cat "$W/tt.out")"; exit 1; fi

echo "== lighttpd"
for port in 8443 8080; do
    if python3 -I -c "import socket,sys; socket.create_connection(('127.0.0.1', $port), 1).close()" 2> /dev/null; then
        echo "FAIL: something already listens on 127.0.0.1:$port"; exit 1
    fi
done
# start_lighttpd: lighttpd started, listening on 8443 (else the test ends). Not through q():
# $! must be qemu-arm's own pid (lighttpd's, for the memory probe and the end).
start_lighttpd() {
    "$QEMU" -cpu ti925t -L "$target" -E LD_PRELOAD="$novdso" "$target/usr/sbin/lighttpd" -D -f "$W/lighttpd.conf" \
        > "$W/lighttpd.out" 2>&1 &
    lpid=$!
    i=0
    until python3 -I -c 'import socket,sys; socket.create_connection(("127.0.0.1", 8443), 1).close()' 2> /dev/null; do
        i=$((i + 1))
        if [ $i -ge 60 ] || ! kill -0 "$lpid" 2> /dev/null; then
            echo "FAIL: lighttpd did not listen on 8443: $(cat "$W/lighttpd.out" "$W/error.log" 2> /dev/null)"; exit 1
        fi
        sleep 0.5
    done
}
start_lighttpd
v6=""
if python3 -I -c 'import socket; socket.create_connection(("::1", 8443), 1).close()' 2> /dev/null; then v6="[::1]:8443"
else fail "lighttpd does not listen on [::1]:8443"; fi

P="python3 -I $here/web_probe.py probe"
args="--cert $W/cert.pem --https 127.0.0.1:8443 --http 127.0.0.1:8080 --web $web --pid $lpid --log $W/backend.log"
[ -z "$v6" ] || args="$args --https6 $v6"
# probe NAME: one of web_probe.py's probes; its lines shown, its failures counted.
probe() {
    # shellcheck disable=SC2086 # args is a list of options
    $P "$1" $args > "$W/probe.out" 2>&1 || :
    cat "$W/probe.out"
    n=$(grep -c '^FAIL' "$W/probe.out" || :)
    failures=$((failures + n))
    grep -q "^fact $1: " "$W/probe.out" || fail "$1 printed no fact"
}

probe own-errors

python3 -I "$here/web_probe.py" backend "$W/web.sock" "$W/backend.log" > "$W/backend.out" 2>&1 &
bpid=$!
i=0
while [ ! -S "$W/web.sock" ]; do
    i=$((i + 1))
    [ $i -lt 50 ] || { echo "FAIL: the backend did not start: $(cat "$W/backend.out")"; exit 1; }
    sleep 0.1
done

probe backend-retry

# The idle connections take 180 s: they run beside the other probes.
# shellcheck disable=SC2086 # args is a list of options
$P idle-upgraded $args > "$W/idle.out" 2>&1 &
ipid=$!

for p in static-headers redirect-80 proxied-host request-size restore-size xff tls-header unclean-path upgrade big-answer upgrade-inbound; do probe "$p"; done

echo "== groups"
# hs ADDR ARGS...: "connected GROUP SUITE" or "refused", by the VM's openssl s_client.
hs() {
    a=$1
    shift
    if o=$(timeout 120 openssl s_client -connect "$a" -brief "$@" < /dev/null 2>&1); then
        g=$(printf '%s\n' "$o" | sed -n 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: [^,]*, \([^,]*\),.*/\1/p' | head -n 1)
        s=$(printf '%s\n' "$o" | sed -n 's/^Ciphersuite: //p')
        echo "connected $g $s"
    else
        echo refused
    fi
}
groups=$(sed -n 's/.*"Groups" => "\([^"]*\)".*/\1/p' "$overlay/etc/lighttpd/lighttpd.conf")
[ -n "$groups" ] || fail "no Groups in lighttpd.conf"
summary=""
for g in $(echo "$groups" | tr ':' ' '); do
    r=$(hs 127.0.0.1:8443 -tls1_3 -groups "$g")
    case "$r" in
    "connected $g TLS_AES_256_GCM_SHA384") ok "group $g: $r"; summary="$summary $g yes," ;;
    *) fail "group $g: $r"; summary="$summary $g no ($r)," ;;
    esac
done
for a in 127.0.0.1:8443 ${v6:+"$v6"}; do
    r=$(hs "$a" -tls1_3 -groups X25519)
    [ "$r" = refused ] && ok "$a: X25519 alone refused" || fail "$a: X25519 alone: $r"
    r=$(hs "$a" -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256)
    [ "$r" = refused ] && ok "$a: TLS_CHACHA20_POLY1305_SHA256 refused" || fail "$a: ChaCha20: $r"
    r=$(hs "$a" -tls1_2)
    [ "$r" = refused ] && ok "$a: TLS 1.2 refused" || fail "$a: TLS 1.2: $r"
    r=$(hs "$a" -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256)
    case "$r" in "connected "*" TLS_AES_128_GCM_SHA256") ok "$a: TLS_AES_128_GCM_SHA256 taken" ;; *) fail "$a: TLS_AES_128_GCM_SHA256: $r" ;; esac
done
r=$(hs 127.0.0.1:8443)
echo "fact groups:$summary X25519 alone refused, TLS_CHACHA20_POLY1305_SHA256 refused, TLS 1.2 refused (IPv4${v6:+ and IPv6}); the VM's openssl by default gets: ${r#connected }"

echo "== HTTP/2"
# HTTP/2 is off: a browser offering h2 gets HTTP/1.1, the upgrade path checked above.
o=$(timeout 120 openssl s_client -connect 127.0.0.1:8443 -tls1_3 -alpn h2,http/1.1 < /dev/null 2>&1 || :)
alpn=$(printf '%s\n' "$o" | sed -n 's/^ALPN protocol: //p; s/^\(No ALPN negotiated\)$/\1/p' | head -n 1)
echo "fact h2-off: a client offering ALPN h2,http/1.1 gets: ${alpn:-nothing (no handshake)}"
[ "$alpn" = http/1.1 ] && ok "ALPN h2,http/1.1: http/1.1" || fail "ALPN h2,http/1.1: ${alpn:-no handshake}"

echo "== idle upgraded connections (up to 180 s)"
wait "$ipid" || :
cat "$W/idle.out"
failures=$((failures + $(grep -c '^FAIL' "$W/idle.out" || :)))
grep -q '^fact idle-upgraded: ' "$W/idle.out" || fail "idle-upgraded printed no fact"

echo "== memory"
probe rss

echo "== crypto-fragment (ruling R4)"
mkdir -m 0700 "$W/state"
echo '{"tls12":true,"tls_groups":["P-384"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}' > "$W/state/crypto.json"
if q "$target/usr/sbin/con-consoled" -state "$W/state" crypto-lighttpd "$W/crypto.conf" > "$W/cc.out" 2>&1; then
    ok "con-consoled crypto-lighttpd"
else
    fail "con-consoled crypto-lighttpd: $(cat "$W/cc.out")"
fi
grep -qF '"Groups" => "secp384r1",' "$W/crypto.conf" && grep -qF '"MinProtocol" => "TLSv1.2",' "$W/crypto.conf" ||
    fail "the fragment: $(cat "$W/crypto.conf" 2>&1)"
grep -qi chacha "$W/crypto.conf" && fail "the fragment names ChaCha20"
if q "$target/usr/sbin/lighttpd" -tt -f "$W/lighttpd.conf" > "$W/tt2.out" 2>&1; then ok "lighttpd -tt with the fragment, lighttpd running"
else fail "lighttpd -tt with the fragment: $(cat "$W/tt2.out")"; fi
kill "$lpid" 2> /dev/null
i=0
while kill -0 "$lpid" 2> /dev/null && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
start_lighttpd
r384=$(hs 127.0.0.1:8443 -tls1_3 -groups secp384r1)
[ "$r384" = "connected secp384r1 TLS_AES_256_GCM_SHA384" ] && ok "P-384: $r384" || fail "P-384 after the fragment: $r384"
rx=$(hs 127.0.0.1:8443 -tls1_3 -groups X25519MLKEM768)
[ "$rx" = refused ] && ok "X25519MLKEM768 refused after the fragment" || fail "X25519MLKEM768 after the fragment: $rx"
r12=$(hs 127.0.0.1:8443 -tls1_2)
case "$r12" in "connected "*"ECDHE-ECDSA-AES256-GCM-SHA384") ok "TLS 1.2: $r12" ;; *) fail "TLS 1.2 after the fragment: $r12" ;; esac
rc=$(hs 127.0.0.1:8443 -tls1_2 -cipher ECDHE-ECDSA-CHACHA20-POLY1305)
[ "$rc" = refused ] && ok "TLS 1.2 ChaCha20 refused" || fail "TLS 1.2 ChaCha20: $rc"
rd=$(hs 127.0.0.1:8443)
printf 'ssl.openssl.ssl-conf-cmd := (\n    "Groups" => "nosuchgroup",\n)\n' > "$W/crypto.conf"
if q "$target/usr/sbin/lighttpd" -tt -f "$W/lighttpd.conf" > "$W/tt3.out" 2>&1; then
    fail "lighttpd -tt took a fragment with a group OpenSSL lacks"; rt=taken
else
    ok "lighttpd -tt refuses a fragment with a group OpenSSL lacks"; rt="refused ($(grep -v 'outdated' "$W/tt3.out" | grep -i 'group\|conf' | head -n 1))"
fi
rm -f "$W/crypto.conf"
echo "== ciphers"
# choice CIPHERS: lighttpd started again with the unit's own fragment for this choice (TLS 1.2
# as well); CIPHERS is the JSON member tls_ciphers with its comma, or nothing.
choice() {
    echo "{\"tls12\":true,\"tls_groups\":[\"SecP384r1MLKEM1024\",\"X25519MLKEM768\",\"P-384\"],$1\"ssh_kex\":[\"curve25519-sha256\"],\"ssh_ciphers\":[\"aes256-ctr\"],\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}" > "$W/state/crypto.json"
    q "$target/usr/sbin/con-consoled" -state "$W/state" crypto-lighttpd "$W/crypto.conf" > "$W/cc.out" 2>&1 && [ ! -s "$W/cc.out" ] ||
        fail "ciphers ($1): crypto-lighttpd: $(cat "$W/cc.out")"
    q "$target/usr/sbin/lighttpd" -tt -f "$W/lighttpd.conf" > "$W/tt4.out" 2>&1 || fail "ciphers ($1): lighttpd -tt: $(cat "$W/tt4.out")"
    restart_lighttpd
}
restart_lighttpd() {
    kill "$lpid" 2> /dev/null
    i=0
    while kill -0 "$lpid" 2> /dev/null && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
    start_lighttpd
}
# want WHAT RESULT ARGS...: on IPv4 and IPv6 the suite is RESULT, or "refused".
want() {
    w=$1 e=$2
    shift 2
    for a in 127.0.0.1:8443 ${v6:+"$v6"}; do
        r=$(hs "$a" "$@")
        [ "${r##* }" = "$e" ] && ok "$w, $a: $r" || fail "$w, $a: $r, not $e"
    done
}
s256=TLS_AES_256_GCM_SHA384 s128=TLS_AES_128_GCM_SHA256 e256=ECDHE-ECDSA-AES256-GCM-SHA384 e128=ECDHE-ECDSA-AES128-GCM-SHA256
choice ""
want "no word of the ciphers, 1.3, the client prefers 128" $s256 -tls1_3 -ciphersuites $s128:$s256
want "no word of the ciphers, 1.2, the client prefers 128" $e256 -tls1_2 -cipher $e128:$e256
want "no word of the ciphers, 1.3, 128 alone" $s128 -tls1_3 -ciphersuites $s128
want "no word of the ciphers, 1.2, 128 alone" $e128 -tls1_2 -cipher $e128
probe tls-header-resumed
# Sessions with AES-128 (s_client reads until the tickets have come). session V ARGS...:
# "Reused" or "New", and the suite.
session() {
    v=$1
    shift
    (sleep 3) | timeout 60 openssl s_client -connect 127.0.0.1:8443 -tls1_"$v" "$@" 2> /dev/null |
        sed -n 's/^\(New\|Reused\), TLSv1.*, Cipher is \(.*\)/\1 \2/p' | head -n 1
}
for v in "3 -ciphersuites $s128" "2 -cipher $e128"; do
    # shellcheck disable=SC2086 # v is options
    (sleep 3) | timeout 60 openssl s_client -connect 127.0.0.1:8443 -tls1_$v -sess_out "$W/sess${v%% *}" > /dev/null 2>&1 || :
    [ -s "$W/sess${v%% *}" ] || fail "ciphers: no TLS 1.${v%% *} session kept"
done
r=$(session 3 -ciphersuites $s128 -sess_in "$W/sess3")
[ "$r" = "Reused $s128" ] && ok "the 1.3 session is taken up: $r" || fail "the 1.3 session is not taken up by the lighttpd that gave it: $r"
r=$(session 2 -cipher $e128:$e256 -sess_in "$W/sess2")
[ "$r" = "Reused $e128" ] && ok "the 1.2 session is taken up: $r" || fail "the 1.2 session is not taken up by the lighttpd that gave it: $r"
# With an RSA certificate the TLS 1.2 suites are others.
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=con-ng -keyout "$W/rsa.key" -out "$W/rsa.crt" 2> /dev/null
mv "$W/pem" "$W/pem.ec"
(umask 077 && cat "$W/rsa.key" "$W/rsa.crt" > "$W/pem")
restart_lighttpd
r128=ECDHE-RSA-AES128-GCM-SHA256 r256=ECDHE-RSA-AES256-GCM-SHA384
want "an RSA certificate, 1.2, 128 alone" $r128 -tls1_2 -cipher $r128
choice '"tls_ciphers":["AES-256-GCM"],'
want "AES-128 off, an RSA certificate, 1.2, 128 alone" refused -tls1_2 -cipher $r128
want "AES-128 off, an RSA certificate, 1.2, the client prefers 128" $r256 -tls1_2 -cipher $r128:$r256
mv -f "$W/pem.ec" "$W/pem"
choice '"tls_ciphers":["AES-256-GCM"],'
grep -q 'AES_128\|AES128' "$W/crypto.conf" && fail "ciphers: AES-128 is in the fragment: $(cat "$W/crypto.conf")"
want "AES-128 off, 1.3, the client prefers it" $s256 -tls1_3 -ciphersuites $s128:$s256
want "AES-128 off, 1.3, the client has nothing else" refused -tls1_3 -ciphersuites $s128
want "AES-128 off, 1.2, the client prefers it" $e256 -tls1_2 -cipher $e128:$e256
want "AES-128 off, 1.2, the client has nothing else" refused -tls1_2 -cipher $e128
# (OpenSSL would take a session up without asking whether its cipher is still on: a lighttpd
# started again has new ticket keys, and that is what ends the sessions from before.)
r=$(session 3 -ciphersuites $s128:$s256 -sess_in "$W/sess3")
[ "$r" = "New $s256" ] && ok "AES-128 off, 1.3, a session from before: $r" || fail "AES-128 off, 1.3, a session from before: $r"
r=$(session 2 -cipher $e128:$e256 -sess_in "$W/sess2")
[ "$r" = "New $e256" ] && ok "AES-128 off, 1.2, a session from before: $r" || fail "AES-128 off, 1.2, a session from before: $r"
choice '"tls_ciphers":["AES-128-GCM"],'
want "AES-256 off, 1.3" $s128 -tls1_3 -ciphersuites $s256:$s128
want "AES-256 off, 1.3, the client has nothing else" refused -tls1_3 -ciphersuites $s256
want "AES-256 off, 1.2, the client has nothing else" refused -tls1_2 -cipher $e256
# S60lighttpd's own lines, for a choice that cannot be had at a boot
eval "$(sed -n '/^STRICT=/p; /^strict_tls() {/,/^}/p' "$overlay/etc/init.d/S60lighttpd")"
TLSCONF=$W/crypto.conf
for g in "$STRICT" secp384r1; do
    strict_tls "$g"
    if q "$target/usr/sbin/lighttpd" -tt -f "$W/lighttpd.conf" > "$W/tt5.out" 2>&1; then ok "lighttpd -tt with S60lighttpd's strictest lines ($g)"
    else fail "lighttpd -tt with S60lighttpd's strictest lines ($g): $(cat "$W/tt5.out")"; fi
done
strict_tls "$STRICT"
restart_lighttpd
want "S60lighttpd's strictest, P-384" $s256 -tls1_3 -groups secp384r1
want "S60lighttpd's strictest, 128 alone" refused -tls1_3 -ciphersuites $s128
want "S60lighttpd's strictest, 1.2" refused -tls1_2
want "S60lighttpd's strictest, X25519MLKEM768 alone" refused -tls1_3 -groups X25519MLKEM768
rm -f "$W/crypto.conf"
echo "fact crypto-fragment: crypto-lighttpd of TLS 1.2 and P-384 taken by lighttpd -tt; started again: P-384 ${r384#connected }, X25519MLKEM768 $rx, TLS 1.2 ${r12#connected }, TLS 1.2 ChaCha20 $rc, the VM's openssl by default gets ${rd#connected }; a fragment with Groups nosuchgroup: $rt"

if [ -s "$W/error.log" ]; then
    echo "== lighttpd's error log"
    cat "$W/error.log"
fi
kill -0 "$lpid" 2> /dev/null || fail "lighttpd ended during the test: $(cat "$W/lighttpd.out")"

if [ "$failures" -ne 0 ]; then
    echo "FAIL ($failures)"
    exit 1
fi
echo PASS
