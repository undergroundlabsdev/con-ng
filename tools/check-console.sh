#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check the console service on a running SLC16 (slice 2): the web UI and SSH to the device
# ports, through a loopback plug.
#
# Usage: check-console.sh [--port N] UNIT    N: the device port (1-16) with a loopback plug
#                                            in it (default 1); UNIT: the unit's address
#        check-console.sh --judge FILE       judge a saved list of facts
#
# It makes a user for the check (random password, a new key) and removes it at the end.
# Needs on this machine: Go (it builds console/tools/webcheck), openssl, ssh, ssh-keygen.
# Prints "ok K<n>" or "FAIL K<n>: reason" for K1-K17 and exits non-zero if any failed:
#   K1 the service runs as consoled; its state is mounted; SSH listens on 3001-3016
#   K2 TLS 1.3 with AES-GCM; ChaCha20 and TLS 1.2 refused
#   K3 web: log in, type into the port, see it come back through the plug
#   K4 the same port at once by web and by SSH: both see what the SSH user typed
#   K5 SSH to a port: root, an unknown key and forwarding refused; a command gets no shell
#   K6 the unit's own SSH (port 22) still lets root in
#   K7 the service's peak memory stays under 40 MB
#   K8 after a restart of the service: the same certificate, the user still logs in
#   K9 the port's settings changed through the API (115200 8N1, named chk-loop): the plug
#      still echoes, and they are kept across the restart; then put back as they were
#  K10 a user made through the API with a key and one port reaches that port by SSH within
#      seconds, is refused on another, refused once the port is taken away, and once removed
#  K11 the port's SSH moved to TCP 3099 through the API: 3099 reaches the port within
#      seconds and 3000+N is refused; put back, 3000+N reaches it again
#  K12 the network through the API: a new host name, confirmed, is the unit's; eth1 given
#      a test address (192.0.2.1/24) and not confirmed is undone within 150 s; the host
#      name is put back. eth0 is never changed. (Takes about 3 minutes.)
#  K13 the clock is within a minute of this machine's; an alert text set on the port (through
#      the API) seen in the device's output is in the activity record within seconds
#  K14 the superuser: root's password is the kept random one, and a changed one is put back
#      within 10 s; an administrator made through the API (password set by root) logs in on
#      port 22 with a key, is in wheel, and becomes root with doas and that password; an
#      ordinary user is refused on port 22. With the SSH passwords switch on, the
#      administrator also logs in on port 22 with the password and the ordinary user does
#      not; off, neither does. Both users are removed.
#  K15 the login notice: the text the web UI holds (its first line) is what SSH on port 22
#      sends before the login, and the first line of what the console port's getty shows
#  K17 the SSH passwords switch: on, an ordinary user's password reaches a device port; off,
#      passwords are refused on port 22 and on the device port while keys still work; then
#      the switch is put back as it was
#  K16 the certificate: an administrator (K14's) runs doas con-cert show over SSH with no
#      password, as acme.sh's deploy hook does its install
set -eu

usage() { sed -n '3,31p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
facts=$(mktemp)
work=$(mktemp -d)
trap 'rm -f "$facts"; rm -rf "${work:?}"' EXIT

judge() {
    get() { sed -n "s/^$1=//p" "$facts" | head -n 1; }
    failed=0
    ok() { echo "ok $1"; }
    no() { echo "FAIL $1: $2"; failed=1; }
    if [ "$(get k1_user)" = consoled ] && get k1_state | grep -q 'LABEL="con-ng-state"' && [ "$(get k1_ssh_ports)" = 16 ]; then ok K1
    else no K1 "service user '$(get k1_user)', state '$(get k1_state)', $(get k1_ssh_ports) SSH ports listening"; fi
    if get k2_aesgcm | grep -Eqx 'TLS_AES_(128|256)_GCM_SHA(256|384)' && [ "$(get k2_chacha)" = refused ] && [ "$(get k2_tls12)" = refused ]; then ok K2
    else no K2 "TLS 1.3 gave '$(get k2_aesgcm)', ChaCha20 '$(get k2_chacha)', TLS 1.2 '$(get k2_tls12)'"; fi
    case "$(get k3)" in "saw "*) ok K3 ;; *) no K3 "$(get k3)" ;; esac
    case "$(get k4_web)" in "saw "*) [ "$(get k4_ssh)" = seen ] && ok K4 || no K4 "SSH: $(get k4_ssh)" ;; *) no K4 "web: $(get k4_web)" ;; esac
    if [ "$(get k5_root)" = refused ] && [ "$(get k5_badkey)" = refused ] && [ "$(get k5_command)" = attach ] && [ "$(get k5_forward)" = refused ]; then ok K5
    else no K5 "root '$(get k5_root)', unknown key '$(get k5_badkey)', a command '$(get k5_command)', forwarding '$(get k5_forward)'"; fi
    if [ "$(get k6)" = ok ]; then ok K6; else no K6 "root on port 22: '$(get k6)'"; fi
    hwm=$(get k7_hwm)
    case "$hwm" in '' | *[!0-9]*) no K7 "no figure" ;; *) if [ "$hwm" -le 40960 ]; then ok K7; else no K7 "peak $hwm kB"; fi ;; esac
    case "$(get k8)" in "saw "*) ok K8 ;; *) no K8 "$(get k8)" ;; esac
    kept=$(get k9_kept)
    if [ "$(get k9_set)" = "put ok" ] && case "$(get k9_echo)" in "saw "*) true ;; *) false ;; esac &&
        case "$kept" in *'"baud":115200'*'"name":"chk-loop"'*) true ;; *) false ;; esac && [ "$(get k9_restored)" = "put ok" ]; then ok K9
    else no K9 "set '$(get k9_set)', echo '$(get k9_echo)', after the restart '$kept', put back '$(get k9_restored)'"; fi
    if case "$(get k10_made)" in "HTTP 201"*) true ;; *) false ;; esac && [ "$(get k10_in)" = seen ] &&
        [ "$(get k10_other)" = refused ] && [ "$(get k10_taken)" = refused ] && [ "$(get k10_gone)" = refused ]; then ok K10
    else no K10 "made '$(get k10_made)', own port '$(get k10_in)', another port '$(get k10_other)', taken away '$(get k10_taken)', removed '$(get k10_gone)'"; fi
    if [ "$(get k11_set)" = "put ok" ] && [ "$(get k11_moved)" = seen ] && [ "$(get k11_old)" = refused ] && [ "$(get k11_back)" = seen ]; then ok K11
    else no K11 "set '$(get k11_set)', at 3099 '$(get k11_moved)', at the old port '$(get k11_old)', put back '$(get k11_back)'"; fi
    if [ "$(get k12_host)" = set ] && [ "$(get k12_trial)" = on ] && [ "$(get k12_undone)" = yes ] && [ "$(get k12_restored)" = yes ]; then ok K12
    else no K12 "host name '$(get k12_host)', eth1 on trial '$(get k12_trial)', undone '$(get k12_undone)', put back '$(get k12_restored)'"; fi
    off=$(get k13_clock)
    if case "$off" in '' | *[!0-9]*) false ;; *) [ "$off" -le 60 ] ;; esac && [ "$(get k13_alert)" = seen ] && [ "$(get k13_restored)" = "put ok" ]; then ok K13
    else no K13 "clock off by '$off' s, alert '$(get k13_alert)', put back '$(get k13_restored)'"; fi
    if [ "$(get k14_root)" = kept ] && [ "$(get k14_putback)" = "put back" ] && [ "$(get k14_wheel)" = yes ] &&
        [ "$(get k14_doas)" = 0 ] && [ "$(get k14_user22)" = refused ] && [ "$(get k14_gone)" = gone ] &&
        [ "$(get k14_pw22)" = "$(get k14_pw22_want)" ] && [ "$(get k14_userpw22)" = refused ]; then ok K14
    else no K14 "root '$(get k14_root)', changed '$(get k14_putback)', admin in wheel '$(get k14_wheel)', doas gave uid '$(get k14_doas)', a user on port 22 '$(get k14_user22)', admin's password on port 22 '$(get k14_pw22)' (want '$(get k14_pw22_want)'), a user's '$(get k14_userpw22)', removed '$(get k14_gone)'"; fi
    if [ "$(get k15_banner)" = seen ] && [ "$(get k15_issue)" = same ]; then ok K15
    else no K15 "the notice's first line '$(get k15_line)': port 22's banner '$(get k15_banner)', the console's /run/con-ng/issue '$(get k15_issue)'"; fi
    case "$(get k16_show)" in *"days left"*) ok K16 ;; *) no K16 "doas con-cert show: $(get k16_show)" ;; esac
    b=$(get k17_back)
    if [ "$(get k17_port_on)" = "let in" ] && [ "$(get k17_22_off)" = refused ] && [ "$(get k17_port_off)" = refused ] &&
        [ "$(get k17_key_off)" = yes ] && [ "${b%/*}" = "${b#*/}" ]; then ok K17
    else no K17 "switch on, a user's password on the device port '$(get k17_port_on)'; off: port 22 '$(get k17_22_off)', device port '$(get k17_port_off)', a key on port 22 '$(get k17_key_off)'; back (now/before) '$b'"; fi
    return $failed
}

[ $# -ge 1 ] || usage
if [ "$1" = --judge ]; then
    [ $# -eq 2 ] && [ -f "$2" ] || { echo "check-console: --judge needs a file" >&2; exit 2; }
    cat "$2" > "$facts"
    judge
    exit $?
fi
port=1
while [ $# -gt 1 ]; do
    case "$1" in
    --port) [ $# -ge 3 ] || usage; port=$2; shift 2 ;;
    *) usage ;;
    esac
done
[ $# -eq 1 ] || usage
case "$port" in '' | *[!0-9]*) usage ;; esac
[ "$port" -ge 1 ] && [ "$port" -le 16 ] || usage
unit=$1
here=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$here/logs"
kh=$here/logs/known_hosts_unit
opts="-o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$kh"
# shellcheck disable=SC2086,SC2029 # opts is a list of options; the commands run on the unit
asroot() { ssh -i "$HOME/.ssh/id_ed25519" $opts "root@$unit" "$1"; }
fact() { echo "$1=$2" >> "$facts"; }

(cd "$here/console" && GOFIPS140=v1.0.0 go build -o "$work/webcheck" ./tools/webcheck)
user=chk$$
pass=$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
ssh-keygen -q -t ed25519 -N "" -C check -f "$work/key"
ssh-keygen -q -t ed25519 -N "" -C other -f "$work/other"
printf '%s\n' "$pass" | asroot "con-users passwd $user" > /dev/null
asroot "con-users keys $user" < "$work/key.pub" > /dev/null
before=""
cleanup_user() {
    # The port's settings as they were, if the check changed them and did not get to put them back.
    [ -z "$before" ] || web -put "$before" > /dev/null 2>&1 || true
    asroot "con-users deluser ${user}b" > /dev/null 2>&1 || true
    asroot "con-users deluser $user" > /dev/null 2>&1 || true
}
trap 'cleanup_user; rm -f "$facts"; rm -rf "${work:?}"' EXIT
# The service sees a new user at once. Just after an install or a restart it may still be
# starting: wait for its web port.
up() {
    i=0
    while [ $i -lt 60 ] && ! openssl s_client -connect "$unit:443" < /dev/null > /dev/null 2>&1; do sleep 1; i=$((i + 1)); done
}
up
# The served certificate's fingerprint: the first one in the file (an installed certificate
# comes with its chain).
fp=$(asroot "sed -n '1,/END CERTIFICATE/p' /var/lib/con-ng/console/tls-cert.pem | sed 1d\\;\\\$d | base64 -d | sha256sum | cut -d\" \" -f1")

# K1, K6 (this very connection is root on port 22)
fact k6 "$(asroot 'echo ok')"
fact k1_user "$(asroot "ps | awk '/[s]lc-consoled -state/ {print \$2; exit}'")"
# The state: a loop device into partition 5 (the old layout) or partition 2 (the new one).
fact k1_state "$(asroot 'd=$(grep " /var/lib/con-ng " /proc/mounts | cut -d" " -f1); [ -n "$d" ] && blkid "$d"')"
fact k1_ssh_ports "$(asroot 'netstat -ltn | grep -c ":30\(0[1-9]\|1[0-6]\) "')"

# K2
tls() { openssl s_client -connect "$unit:443" "$@" < /dev/null 2>/dev/null | sed -n 's/^.*Cipher is \(TLS_[A-Z0-9_]*\).*/\1/p' | head -n 1; }
fact k2_aesgcm "$(tls -tls1_3)"
c=$(tls -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256); fact k2_chacha "${c:-refused}"
c=$(tls -tls1_2); fact k2_tls12 "${c:-refused}"

# K3: through the plug, what is typed comes back.
web() { WEBCHECK_PASS=$pass "$work/webcheck" -url "https://$unit" -user "$user" -port "$port" -fingerprint "$fp" "$@" 2>&1 | tail -n 1; }
fact k3 "$(web -send "tok-$$-a\\r" -expect "tok-$$-a")"

# K4: a web terminal waits on the port while an SSH user types into it.
web -expect "tok-$$-b" -wait 20s > "$work/k4web" &
webpid=$!
sleep 3
sshport=$((3000 + port))
# shellcheck disable=SC2086
# The input ends 8 s after it starts: the session ends with it (con-attach), and the echo
# must come back before. An SSH login can take over 3 s on the unit (2026-12-03, a K4 that
# failed with the web side seeing the echo).
(printf 'tok-%s-b\r' $$; sleep 8) | ssh -i "$work/key" $opts -p "$sshport" "$user@$unit" > "$work/k4ssh" 2>&1 || true
wait $webpid || true
fact k4_web "$(cat "$work/k4web")"
if grep -q "tok-$$-b" "$work/k4ssh"; then fact k4_ssh seen; else fact k4_ssh "not seen: $(tr -d '\r' < "$work/k4ssh" | tail -c 200 | tr '\n' ' ')"; fi

# K5
# shellcheck disable=SC2086
refused() { if "$@" < /dev/null > "$work/k5" 2>&1; then echo accepted; else grep -q 'Permission denied\|forwarding failed' "$work/k5" && echo refused || echo "error: $(tail -n 1 "$work/k5")"; fi; }
# shellcheck disable=SC2086
fact k5_root "$(refused ssh -i "$HOME/.ssh/id_ed25519" $opts -p "$sshport" "root@$unit" true)"
# shellcheck disable=SC2086
fact k5_badkey "$(refused ssh -i "$work/other" $opts -p "$sshport" "$user@$unit" true)"
# shellcheck disable=SC2086
fact k5_forward "$(refused ssh -i "$work/key" $opts -o ExitOnForwardFailure=yes -R 0:127.0.0.1:22 -p "$sshport" "$user@$unit" true)"
# shellcheck disable=SC2086
out=$( (sleep 2) | ssh -i "$work/key" $opts -p "$sshport" "$user@$unit" id 2>&1 || true)
case "$out" in *uid=*) fact k5_command shell ;; *) fact k5_command attach ;; esac

# K9, first half: the port's settings through the API (an administrator's), at once.
asroot "con-users role $user admin" > /dev/null
shown=$(web -show)
case "$shown" in '{'*) before=$shown ;; *) before="" ;; esac
fact k9_set "$(web -put '{"name":"chk-loop","off":false,"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}}')"
fact k9_echo "$(web -send "tok-$$-d\\r" -expect "tok-$$-d")"

# K7, then K8: the service started again keeps its certificate and its users.
fact k7_hwm "$(asroot "grep VmHWM /proc/\$(ps | awk '/[s]lc-consoled -state .* -listen/ {print \$1; exit}')/status | tr -dc 0-9")"
asroot '/etc/init.d/S70console restart > /dev/null 2>&1'
sleep 2
up
fact k8 "$(web -send "tok-$$-c\\r" -expect "tok-$$-c")"
# K9, second half: kept across the restart; then put back.
fact k9_kept "$(web -show)"
if [ -n "$before" ]; then
    fact k9_restored "$(web -put "$before")"
    before=""
else
    fact k9_restored "the settings before were not read: $shown"
fi

# K10: a user made the Users panel's way. The other port is 2 (3 if the plug is in 2): only
# refusals are looked for there, nothing reaches it.
other=2
[ "$port" = 2 ] && other=3
u2=${user}b
ssh-keygen -q -t ed25519 -N "" -C k10 -f "$work/k10"
fact k10_made "$(web -call "POST /api/users" -body "{\"name\":\"$u2\",\"password\":\"$pass\",\"role\":\"user\",\"ports\":[$port],\"keys\":[\"$(cat "$work/k10.pub")\"]}")"
# shellcheck disable=SC2086
via() { (printf '%s\r' "$2"; sleep 3) | ssh -i "$work/k10" $opts -p "$1" "$u2@$unit" 2>&1 | tr -d '\r' | tail -c 400; }
said() {
    case "$1" in
    *"not allowed on this port"* | *"Permission denied"* | *"no longer use this port"*) echo refused ;;
    *tok-*) echo "reached the port" ;;
    *) echo "unclear: $(echo "$1" | tail -n 2 | tr '\n' ' ')" ;;
    esac
}
seen="" i=0
while [ $i -lt 6 ]; do # the system accounts follow within 2 s; give it up to 30
    said=$(via "$sshport" "tok-$$-e")
    case "$said" in *"tok-$$-e"*) seen=seen; break ;; esac
    sleep 2
    i=$((i + 1))
done
fact k10_in "${seen:-not seen: $(echo "$said" | tail -n 2 | tr '\n' ' ')}"
fact k10_other "$(said "$(via $((3000 + other)) "tok-$$-f")")"
web -call "PUT /api/users/$u2" -body "{\"ports\":[$other]}" > /dev/null
fact k10_taken "$(said "$(via "$sshport" "tok-$$-g")")"
web -call "DELETE /api/users/$u2" > /dev/null
sleep 4
fact k10_gone "$(said "$(via "$sshport" "tok-$$-h")")"

# K11: the port's SSH elsewhere, through its settings; the check user (an administrator)
# may use every port.
# shellcheck disable=SC2086
as_chk() { (printf '%s\r' "$2"; sleep 3) | ssh -i "$work/key" $opts -p "$1" "$user@$unit" 2>&1 | tr -d '\r' | tail -c 400; }
reach() { # reach TCPPORT TOKEN: "seen" once the token comes back through the plug (up to 20 s)
    i=0
    while [ $i -lt 5 ]; do
        r=$(as_chk "$1" "$2")
        case "$r" in *"$2"*) echo seen; return ;; esac
        sleep 2
        i=$((i + 1))
    done
    echo "not seen: $(echo "$r" | tail -n 1)"
}
now=$(web -show)
case "$now" in
'{'*)
    before11=$now
    fact k11_set "$(web -put "$(echo "$now" | sed 's/"ssh_port":[0-9]*/"ssh_port":3099/; s/"ssh_off":true/"ssh_off":false/')")"
    fact k11_moved "$(reach 3099 "tok-$$-i")"
    r=$(as_chk "$sshport" "tok-$$-j")
    case "$r" in *"Connection refused"*) fact k11_old refused ;; *"tok-$$-j"*) fact k11_old "reached the port" ;; *) fact k11_old "unclear: $(echo "$r" | tail -n 1)" ;; esac
    web -put "$before11" > /dev/null
    fact k11_back "$(reach "$sshport" "tok-$$-k")"
    ;;
*) fact k11_set "the settings were not read: $now" ;;
esac

# K12: the network settings. JSON is handled with Python on this machine.
netjson() { web -call "GET /api/network" | sed 's/^HTTP 200 //'; }
# change PYTHON: the wanted settings changed by PYTHON (on d), put through the API; prints the trial's id.
change() {
    body=$(netjson | python3 -c "import json,sys; d=json.load(sys.stdin)['wanted']; d.pop('trial',None); $1; print(json.dumps(d))")
    web -call "PUT /api/network" -body "$body" | sed 's/^HTTP 200 //' | python3 -c "import json,sys; print(json.load(sys.stdin)['trial_id'])" 2> /dev/null
}
until_true() { # until_true SECONDS COMMAND: true once COMMAND (run as root on the unit) is
    i=0
    while [ $i -lt "$1" ]; do asroot "$2" > /dev/null 2>&1 && return 0; sleep 2; i=$((i + 2)); done
    return 1
}
orig_host=$(asroot hostname)
id=$(change "d['hostname']='chk-$$'")
if [ -n "$id" ] && until_true 20 "[ \"\$(hostname)\" = chk-$$ ]"; then
    web -call "POST /api/network/confirm" -body "{\"id\":\"$id\"}" > /dev/null
    if until_true 20 "grep -q chk-$$ /var/lib/con-ng/network.good.json"; then fact k12_host set; else fact k12_host "not confirmed"; fi
else
    fact k12_host "not set: $(asroot hostname)"
fi
id=$(change "d['eth1']={'mode':'static','address':'192.0.2.1/24'}")
if [ -n "$id" ] && until_true 20 "ip addr show eth1 | grep -q 192.0.2.1"; then
    fact k12_trial on
    if until_true 150 "! ip addr show eth1 | grep -q 192.0.2.1 && [ ! -f /run/con-ng/net-trial ]" &&
        netjson | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d['undone'] or d['wanted']['eth1']['mode']=='off' else 1)"; then
        fact k12_undone yes
    else
        fact k12_undone "not undone after 150 s"
    fi
else
    fact k12_trial "not on: $(asroot 'ip addr show eth1' | tr '\n' ' ')"
fi
id=$(change "d['hostname']='$orig_host'")
web -call "POST /api/network/confirm" -body "{\"id\":\"$id\"}" > /dev/null
sleep 3
web -call "POST /api/network/confirm" -body "{\"id\":\"$id\"}" > /dev/null
if until_true 20 "[ \"\$(hostname)\" = $orig_host ] && grep -q '\"$orig_host\"' /var/lib/con-ng/network.good.json"; then
    fact k12_restored yes
else
    fact k12_restored "the host name is $(asroot hostname)"
fi

# K13: the clock, and an alert through the plug.
u=$(asroot 'date +%s')
w=$(date +%s)
d=$((u - w))
fact k13_clock "${d#-}"
now13=$(web -show)
case "$now13" in
'{'*)
    tok="tok-$$-alert"
    web -put "$(echo "$now13" | python3 -c "import json,sys; d=json.load(sys.stdin); d['alerts']=['$tok']; print(json.dumps(d))")" > /dev/null
    sleep 1
    web -send "$tok\\r" -expect "$tok" > /dev/null
    seen="not seen"
    i=0
    while [ $i -lt 10 ]; do
        if web -call "GET /api/audit?q=$tok" | grep -q "ALERT port $port"; then seen=seen; break; fi
        sleep 1
        i=$((i + 1))
    done
    fact k13_alert "$seen"
    fact k13_restored "$(web -put "$now13")"
    ;;
*) fact k13_alert "the settings were not read: $now13" ;;
esac

# K14: the superuser.
rootline='sed -n "s/^root:\([^:]*\):.*/\1/p" /etc/shadow'
fact k14_root "$(asroot "h=\$($rootline); case \"\$h\" in '\$6\$'*) [ \"\$h\" = \"\$(cat /var/lib/con-ng/root.hash)\" ] && echo kept ;; *) echo \"not kept: \${h:-empty}\" ;; esac")"
asroot "printf 'k14-$$-changed\nk14-$$-changed\n' | passwd root > /dev/null 2>&1"
back="not put back"
i=0
while [ $i -lt 10 ]; do
    sleep 1
    if asroot "[ \"\$($rootline)\" = \"\$(cat /var/lib/con-ng/root.hash)\" ]"; then back="put back"; break; fi
    i=$((i + 1))
done
fact k14_putback "$back"
ua=chk14a
uu=chk14u
pa="k14-$$-Pass-word"
ssh-keygen -q -t ed25519 -N "" -C k14 -f "$work/k14"
key=$(cat "$work/k14.pub")
web -call "POST /api/users" -body "{\"name\":\"$ua\",\"password\":\"$pa\",\"role\":\"admin\",\"keys\":[\"$key\"]}" > /dev/null
web -call "POST /api/users" -body "{\"name\":\"$uu\",\"password\":\"$pa\",\"role\":\"user\",\"ports\":[$port],\"keys\":[\"$key\"]}" > /dev/null
asroot "printf '%s\n' '$pa' | con-users passwd $ua > /dev/null"
sleep 4 # console-sync writes the accounts out
on22() { ssh -i "$work/k14" $opts -p 22 "$1@$unit" "$2" 2>&1; }
case " $(on22 $ua 'id -Gn') " in *" wheel "*) fact k14_wheel yes ;; *) fact k14_wheel "no: $(on22 $ua 'id -Gn' | tail -n 1)" ;; esac
fact k14_doas "$( (sleep 3; printf '%s\n' "$pa"; sleep 3) | ssh -tt -i "$work/k14" $opts -p 22 "$ua@$unit" 'doas id -u' 2>&1 | tr -d '\r' | grep -Ex '[0-9]+' | tail -n 1)"
if on22 $uu true > /dev/null; then fact k14_user22 "let in"; else fact k14_user22 refused; fi
# K16: no terminal, no password: as the acme.sh hook runs.
fact k16_show "$(on22 $ua 'doas /usr/sbin/con-cert show' < /dev/null | tr '\n' ' ')"
# Passwords on port 22 (the password given through askpass; no key offered).
printf '#!/bin/sh\necho "%s"\n' "$pa" > "$work/askpass"
chmod 700 "$work/askpass"
# pwlogin USER [PORT]: a password login (no key offered) to port 22 or a device port.
pwlogin() {
    out=$(SSH_ASKPASS="$work/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none setsid -w ssh -o BatchMode=no \
        -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
        $opts -p "${2:-22}" "$1@$unit" true < /dev/null 2>&1) || true # refused is an answer (set -e)
    case "$out" in *"Permission denied"* | *"Connection closed"* | *"Connection refused"*) echo refused ;; *) echo "let in" ;; esac
}
pw22() { pwlogin "$1" 22; }
if [ "$(asroot 'cat /run/con-ng/accounts/ssh-passwords')" = yes ]; then fact k14_pw22_want "let in"; else fact k14_pw22_want refused; fi
fact k14_pw22 "$(pw22 $ua)"
fact k14_userpw22 "$(pw22 $uu)"
# K17: the SSH passwords switch off: passwords refused on port 22 and on a device port, keys
# still taken; then the switch as it was.
asroot "printf '%s\n' '$pa' | con-users passwd $uu > /dev/null"
sleep 4
was=$(asroot 'cat /run/con-ng/accounts/ssh-passwords')
fact k17_port_on "$(pwlogin $uu "$sshport")"
web -call "PUT /api/ssh" -body '{"passwords":false}' > /dev/null
sleep 5
fact k17_22_off "$(pw22 $ua)"
fact k17_port_off "$(pwlogin $uu "$sshport")"
case " $(on22 $ua 'id -Gn') " in *" wheel "*) fact k17_key_off yes ;; *) fact k17_key_off no ;; esac
[ "$was" = yes ] && web -call "PUT /api/ssh" -body '{"passwords":true}' > /dev/null
sleep 4
fact k17_back "$(asroot 'cat /run/con-ng/accounts/ssh-passwords')/$was"
web -call "DELETE /api/users/$ua" > /dev/null
web -call "DELETE /api/users/$uu" > /dev/null
sleep 4
if asroot "grep -q '^$ua:\|^$uu:' /etc/passwd"; then fact k14_gone "still there"; else fact k14_gone gone; fi

# K15: the login notice, as the web UI holds it, sent by port 22 and first in the file the
# console port's getty shows (/run/con-ng/issue, where "\" and "%" are doubled).
line=$(web -call "GET /api/notice" | sed 's/^HTTP 200 //' | python3 -c 'import json,sys
try: print(json.load(sys.stdin)["text"].split("\n")[0])
except Exception: print("")')
fact k15_line "$line"
if [ -n "$line" ] && ssh -i "$HOME/.ssh/id_ed25519" $opts "root@$unit" true 2>&1 | grep -qF "$line"; then fact k15_banner seen; else fact k15_banner "not seen"; fi
if [ -n "$line" ] && [ "$(asroot 'head -n 1 /run/con-ng/issue')" = "$(printf '%s\n' "$line" | sed 's/\\/\\\\/g; s/%/%%/g')" ]; then fact k15_issue same; else fact k15_issue "$(asroot 'head -n 1 /run/con-ng/issue' 2>&1)"; fi

cp "$facts" "$here/logs/check-console-last.txt"
judge
