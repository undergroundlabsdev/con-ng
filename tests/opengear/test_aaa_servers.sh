#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-aaa and con-aaa-tls against real servers on the build VM, 127.0.0.1 only: FreeRADIUS
# (RADIUS over UDP, RadSec) and tac_plus-ng (TACACS+, and over TLS 1.3). Neither need be
# installed: unpacked or built in a folder is enough.
#
# Usage: test_aaa_servers.sh HELPERS     (the folder of con-aaa and con-aaa-tls)
#   FREERADIUS   the freeradius program, FR_SHARE its dictionaries' folder, FR_LIB its modules'
#                (LD_LIBRARY_PATH as it needs)
#   TAC_PLUS_NG  the tac_plus-ng program
# A server not given is passed over, and said.
set -eu
helpers=$(cd "${1:?usage: test_aaa_servers.sh HELPERS}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
pids=
trap 'for p in $pids; do kill "$p" 2> /dev/null || true; done; rm -rf "$W"' EXIT
export HELPERS="$helpers" DIR="$W/state"
mkdir "$W/pki" "$W/state"
# a CA, the servers' certificate, the unit's (made by the unit's own request)
ec='-newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -sha384'
# shellcheck disable=SC2086
{
    openssl req -x509 $ec -days 30 -subj /CN=ca -keyout "$W/pki/ca.key" -out "$W/pki/ca.pem"
    openssl req $ec -subj /CN=aaa.test -keyout "$W/pki/s.key" -out "$W/pki/s.csr"
    printf 'subjectAltName=DNS:aaa.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$W/pki/s.ext"
    openssl x509 -req -sha384 -in "$W/pki/s.csr" -CA "$W/pki/ca.pem" -CAkey "$W/pki/ca.key" -days 30 -extfile "$W/pki/s.ext" -out "$W/pki/s.pem"
} 2> /dev/null
python3 -I "$here/aaa-interop/ask.py" request unit.test 127.0.0.1 > "$W/pki/u.csr"
printf 'subjectAltName=DNS:unit.test\nextendedKeyUsage=clientAuth\n' > "$W/pki/u.ext"
openssl x509 -req -sha384 -in "$W/pki/u.csr" -CA "$W/pki/ca.pem" -CAkey "$W/pki/ca.key" -days 30 -extfile "$W/pki/u.ext" -out "$W/pki/u.pem" 2> /dev/null
python3 -I "$here/aaa-interop/ask.py" install "$W/pki/ca.pem" "$W/pki/u.pem"
bad=0
# want KIND NAME MODE TRANSPORT SERVER SECRET SERVER_NAME USER PASSWORD
want() {
    k=$1 name=$2
    shift 2
    r=$(python3 -I "$here/aaa-interop/ask.py" ask "$@")
    case $r in "$k "*) echo "ok   $name: $r" ;; *) echo "FAIL $name: want $k, got $r"; bad=1 ;; esac
}
logins() { # NAME MODE TRANSPORT SERVER SECRET SERVER_NAME
    n=$1
    shift
    want Y "$n: right" "$@" demo 'right pass'
    want N "$n: wrong" "$@" demo 'wrong pass'
    want N "$n: no such user" "$@" nobody 'right pass'
    want N "$n: no password" "$@" demo ''
    want Y "$n: UTF-8, 40 bytes" "$@" "j\u00fcrg" 'long pass long pass long pass long pass '
}

if [ -n "${FREERADIUS:-}" ]; then
    mkdir "$W/fr"
    cat > "$W/fr/radiusd.conf" <<X
prefix = $W/fr
localstatedir = $W/fr
raddbdir = $W/fr
logdir = $W/fr
run_dir = $W/fr
libdir = $FR_LIB
pidfile = $W/fr/pid
correct_escapes = true
max_request_time = 5
security { allow_core_dumps = no
 require_message_authenticator = yes
 limit_proxy_state = auto }
thread pool { start_servers = 1
 max_servers = 4 }
client here { ipaddr = 127.0.0.1
 secret = t0p-secret
 proto = * }
modules { pap { }
 files { filename = $W/fr/users } }
server default {
 listen { type = auth
  ipaddr = 127.0.0.1
  port = 18120 }
 listen { type = auth
  ipaddr = 127.0.0.1
  port = 18121
  proto = tcp
  clients = radsec
  tls { private_key_file = $W/pki/s.key
   certificate_file = $W/pki/s.pem
   ca_file = $W/pki/ca.pem
   tls_min_version = "${FR_TLS:-1.2}"
   tls_max_version = "${FR_TLS:-1.3}"
   cipher_list = "HIGH"
   ecdh_curve = "secp384r1"
   require_client_cert = yes } }
 authorize {
  files
  pap
 }
 authenticate {
  Auth-Type PAP {
   pap
  }
 }
}
clients radsec { client here { ipaddr = 127.0.0.1
  proto = tls
  secret = radsec } }
X
    printf 'demo Cleartext-Password := "right pass"\n Reply-Message := "welcome %%{User-Name}"\n\nj\303\274rg Cleartext-Password := "long pass long pass long pass long pass "\n' > "$W/fr/users"
    "$FREERADIUS" -f -l "$W/fr/log" -d "$W/fr" -D "$FR_SHARE" -x > "$W/fr/out" 2>&1 &
    pids="$pids $!"
    sleep 3
    kill -0 $! 2> /dev/null || { tail -n 20 "$W/fr/log" "$W/fr/out"; echo "FAIL: freeradius did not start"; exit 1; }
    logins "FreeRADIUS, UDP" radius '' 127.0.0.1:18120 t0p-secret ''
    want U "FreeRADIUS, UDP: another secret" radius '' 127.0.0.1:18120 other '' demo 'right pass'
    logins "FreeRADIUS, RadSec" radius tls 127.0.0.1:18121 '' ''
    want Y "FreeRADIUS, RadSec: by name" radius tls 127.0.0.1:18121 '' aaa.test demo 'right pass'
    want U "FreeRADIUS, RadSec: another name" radius tls 127.0.0.1:18121 '' other.test demo 'right pass'
    [ "$bad" = 0 ] || tail -n 60 "$W/fr/log"
else
    echo "-- FREERADIUS not given: passed over"
fi

if [ -n "${TAC_PLUS_NG:-}" ]; then
    cat > "$W/tac.cfg" <<X
id = spawnd {
 background = no
 listen { address = 127.0.0.1 port = 14900 }
 listen { address = 127.0.0.1 port = 14901 tls = yes }
 spawn { instances min = 1 instances max = 1 }
}
id = tac_plus-ng {
 tls cert-file = $W/pki/s.pem
 tls key-file = $W/pki/s.key
 tls ca-file = $W/pki/ca.pem
 device here { address = 127.0.0.1/32 key = "t0p-secret" }
 user demo { password login = clear "right pass" password pap = login profile { script { permit } } }
 user "$(printf 'j\303\274rg')" { password login = clear "long pass long pass long pass long pass " password pap = login profile { script { permit } } }
}
X
    "$TAC_PLUS_NG" -P "$W/tac.cfg" || { echo "FAIL: tac_plus-ng's configuration"; exit 1; }
    "$TAC_PLUS_NG" -f "$W/tac.cfg" > "$W/tac.log" 2>&1 &
    pids="$pids $!"
    sleep 2
    kill -0 $! 2> /dev/null || { cat "$W/tac.log"; echo "FAIL: tac_plus-ng did not start"; exit 1; }
    logins "tac_plus-ng" tacacs '' 127.0.0.1:14900 t0p-secret ''
    want U "tac_plus-ng: another key" tacacs '' 127.0.0.1:14900 other '' demo 'right pass'
    logins "tac_plus-ng, TLS 1.3" tacacs tls 127.0.0.1:14901 '' ''
    want U "tac_plus-ng, TLS 1.3: another name" tacacs tls 127.0.0.1:14901 '' other.test demo 'right pass'
    [ "$bad" = 0 ] || tail -n 60 "$W/tac.log"
else
    echo "-- TAC_PLUS_NG not given: passed over"
fi
[ "$bad" = 0 ] && echo PASS || { echo FAIL; exit 1; }
