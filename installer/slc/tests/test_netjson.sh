#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The install script's conversion of the stock network settings (network.xml, time.xml,
# services.xml) to con-ng's network.json, each result loaded by con-ng's own loader
# (con-consoled network-files, built from the con-ng submodule; skipped without Go).
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
F=br-external/board/installer/rootfs-overlay/usr/lib/slc-installer/install
sed -n '/^xml()/p; /^netjson()/,/^}/p; /^prefix()/,/^}/p' "$F" > "$T/fn.sh"
consoled=
if command -v go > /dev/null && [ -d ../../console ]; then
    (cd ../../console && go build -o "$T/consoled" ./cmd/con-consoled) || fail "con-consoled does not build"
    consoled=$T/consoled
fi
mkdir -p "$T/w" "$T/state"; chmod 700 "$T/state"
# case SRC1 IP1 MASK1 SRC2 IP2 MASK2 GATEWAY HOSTNAME DNS1 -> the JSON wanted
case_() {
    want=${10}
    printf '<?xml version="1.0"?>\r\n<NETWORK>\r\n  <IFAC>\r\n    <SOURCE>%s</SOURCE>\r\n    <IPADDR>%s</IPADDR>\r\n    <NETMASK>%s</NETMASK>\r\n    <MTU>1500</MTU>\r\n  </IFAC>\r\n  <IFAC>\r\n    <SOURCE>%s</SOURCE>\r\n    <IPADDR>%s</IPADDR>\r\n    <NETMASK>%s</NETMASK>\r\n  </IFAC>\r\n  <GATEWAY>%s</GATEWAY>\r\n  <HOSTNAME>%s</HOSTNAME>\r\n  <DOMAIN>example.net</DOMAIN>\r\n  <DNS1>%s</DNS1><DNS2></DNS2><DNS3></DNS3>\r\n</NETWORK>\r\n' \
        "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" > "$T/w/network.xml"
    got=$(WORK=$T/w sh -c ". $T/fn.sh; netjson")
    [ "$got" = "$want" ] || fail "$*
   got:  $got"
    if [ -n "$consoled" ]; then
        echo "$got" > "$T/n.json"; rm -rf "$T/o"; mkdir "$T/o"
        "$consoled" -state "$T/state" network-files "$T/n.json" "$T/o" 2> "$T/err" || fail "con-ng does not load $got: $(cat "$T/err")"
    fi
}
printf '<TIME><NTP><ENABLED>y</ENABLED><LOCALSERVER>192.0.2.5</LOCALSERVER><LOCALSERVER2></LOCALSERVER2><LOCALSERVER3></LOCALSERVER3><PUBLICSERVER>pool.ntp.org</PUBLICSERVER></NTP></TIME>' > "$T/w/time.xml"
printf '<SERVICES><SYSLOG><SYSSERVER>192.0.2.6</SYSSERVER><SYSSERVER2></SYSSERVER2></SYSLOG></SERVICES>' > "$T/w/services.xml"
tail='"ntp": ["192.0.2.5", "pool.ntp.org"], "syslog": "192.0.2.6", "trial": "stock"}'
case_ static 192.0.2.10 255.255.255.0 off "" "" 192.0.2.1 my-slc 192.0.2.53 \
    '{"hostname": "my-slc", "eth0": {"mode": "static", "address": "192.0.2.10/24", "gateway": "192.0.2.1"}, "eth1": {"mode": "off"}, "dns": ["192.0.2.53"], '"$tail"
case_ dhcp "" "" dhcp "" "" "" slc "" \
    '{"hostname": "slc", "eth0": {"mode": "dhcp"}, "eth1": {"mode": "dhcp"}, "dns": [], '"$tail"
case_ static 192.0.2.10 255.255.254.0 bootp "" "" 192.0.2.1 slc "" \
    '{"hostname": "slc", "eth0": {"mode": "static", "address": "192.0.2.10/23", "gateway": "192.0.2.1"}, "eth1": {"mode": "dhcp"}, "dns": [], '"$tail"
# A socket set static with no usable address is left off; the other stays as it was.
case_ dhcp "" "" static "" "" "" slc "" \
    '{"hostname": "slc", "eth0": {"mode": "dhcp"}, "eth1": {"mode": "off"}, "dns": [], '"$tail"
# Both sockets off (con-ng refuses that: nobody could reach the unit): eth0 by DHCP.
case_ static 192.0.2.10 255.0.255.0 off "" "" "" slc "" \
    '{"hostname": "slc", "eth0": {"mode": "dhcp"}, "eth1": {"mode": "off"}, "dns": [], '"$tail"
case_ off "" "" off "" "" "" slc "" \
    '{"hostname": "slc", "eth0": {"mode": "dhcp"}, "eth1": {"mode": "off"}, "dns": [], '"$tail"
# The gateway goes with the socket that is static.
case_ off "" "" static 198.51.100.7 255.255.255.0 198.51.100.1 slc "" \
    '{"hostname": "slc", "eth0": {"mode": "off"}, "eth1": {"mode": "static", "address": "198.51.100.7/24", "gateway": "198.51.100.1"}, "dns": [], '"$tail"
echo PASS
