#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for the judging in tools/check-console.sh. Run from the repository root.
set -u
tool=$PWD/tools/check-console.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$tool" || fail "the tool does not parse"

good() {
    cat > "$T/facts" <<'EOT'
k1_user=consoled
k1_state=LABEL="con-ng-state" TYPE="ext3"
k1_ssh_ports=16
k2_aesgcm=TLS_AES_128_GCM_SHA256
k2_chacha=refused
k2_tls12=refused
k3=saw tok-1 after 120 ms
k4_web=saw tok-2 after 900 ms
k4_ssh=seen
k5_root=refused
k5_badkey=refused
k5_command=attach
k5_forward=refused
k6=ok
k7_hwm=21344
k8=saw tok-3 after 150 ms
k9_set=put ok
k9_echo=saw tok-4 after 90 ms
k9_kept={"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},"name":"chk-loop","off":false}
k9_restored=put ok
k10_made=HTTP 201 {"name":"chk1b"}
k10_in=seen
k10_other=refused
k10_taken=refused
k10_gone=refused
k11_set=put ok
k11_moved=seen
k11_old=refused
k11_back=seen
k12_host=set
k12_trial=on
k12_undone=yes
k12_restored=yes
k13_clock=3
k13_alert=seen
k13_restored=put ok
k14_root=kept
k14_putback=put back
k14_wheel=yes
k14_doas=0
k14_user22=refused
k14_gone=gone
k14_pw22=let in
k14_pw22_want=let in
k14_userpw22=refused
k15_line=NOTICE: a private system.
k15_banner=seen
k15_issue=same
k17_port_on=let in
k17_22_off=refused
k17_port_off=refused
k17_key_off=yes
k17_back=yes/yes
k16_show=con-ng issued by con-ng valid from 2026-12-03 until 2036-12-03 (3652 days left)
EOT
}

good
out=$(sh "$tool" --judge "$T/facts"); rc=$?
[ $rc -eq 0 ] || fail "good list: exit status $rc: $out"
[ "$(echo "$out" | grep -c '^ok K')" = 17 ] || fail "good list: not seventeen ok lines: $out"

# change KEY VALUE CHECK: with that one fact changed (or removed, VALUE "-"), exactly that
# check fails.
change() {
    good
    grep -v "^$1=" "$T/facts" > "$T/f2"
    [ "$2" = - ] || echo "$1=$2" >> "$T/f2"
    out=$(sh "$tool" --judge "$T/f2"); rc=$?
    [ $rc -ne 0 ] || fail "$1=$2: passed"
    [ "$(echo "$out" | grep '^FAIL' | cut -d' ' -f2 | cut -d: -f1 | tr '\n' ' ')" = "$3 " ] ||
        fail "$1=$2: want only $3 to fail, got: $out"
}
change k1_user root K1
change k1_state - K1
change k1_ssh_ports 15 K1
change k2_aesgcm TLS_CHACHA20_POLY1305_SHA256 K2
change k2_chacha TLS_CHACHA20_POLY1305_SHA256 K2
change k2_tls12 TLS_AES_128_GCM_SHA256 K2
change k3 "webcheck: login refused (HTTP 401)" K3
change k4_web - K4
change k4_ssh "not seen" K4
change k5_root accepted K5
change k5_badkey accepted K5
change k5_command shell K5
change k5_forward accepted K5
change k6 - K6
change k7_hwm 41000 K7
change k7_hwm - K7
change k8 "webcheck: the certificate's SHA-256 is 00, not 11" K8
change k9_set "webcheck: put refused (HTTP 403)" K9
change k9_echo "webcheck: \"tok-4\" not seen in 10s" K9
change k9_kept '{"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},"name":"chk-loop","off":false}' K9
change k9_kept '{"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},"name":"","off":false}' K9
change k9_restored - K9
change k10_made "HTTP 403 {}" K10
change k10_in "not seen: Permission denied" K10
change k10_other "reached the port" K10
change k10_taken "reached the port" K10
change k10_gone "reached the port" K10
change k11_set "webcheck: put refused (HTTP 400)" K11
change k11_moved "not seen: Connection refused" K11
change k11_old "reached the port" K11
change k11_back - K11
change k12_host "not set: con-ng" K12
change k12_trial "not on: no address on eth1" K12
change k12_undone "not undone after 150 s" K12
change k12_restored - K12
change k13_clock 75 K13
change k13_clock - K13
change k13_alert "not seen" K13
change k13_restored - K13
change k14_root "not kept: empty" K14
change k14_putback "not put back" K14
change k14_wheel "no: console" K14
change k14_doas 2001 K14
change k14_doas - K14
change k14_user22 "let in" K14
change k14_gone "still there" K14
change k14_pw22 refused K14
change k14_userpw22 "let in" K14
change k14_pw22_want refused K14
change k15_banner "not seen" K15
change k15_issue "" K15
change k16_show "doas: Authentication failed" K16
change k17_port_on refused K17
change k17_22_off "let in" K17
change k17_port_off "let in" K17
change k17_key_off no K17
change k17_back "no/yes" K17

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
