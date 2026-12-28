#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-devtls' logins at a real RDP server: FreeRDP's, in a network of its own beside it; logins.py
# plays the service and has the checks. On the build VM only, in networks without a way out, as an
# ordinary user.
#
# Usage: SERVERS=DIR DEVTLS=PROGRAM screen_rdp/logins.sh
#   DIR: Debian's freerdp3-shadow-x11, winpr3-utils, tigervnc-standalone-server (for its X server)
#   and what they need, unpacked there (apt-get download, dpkg -x), several with ':' between them;
#   nothing is installed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
: "${SERVERS:?}" "${DEVTLS:?}"
if [ -z "${IN_NET:-}" ]; then
    IN_NET=1 exec unshare --user --map-root-user --net --mount --pid --fork --kill-child "$0"
fi
W=$(mktemp -d /dev/shm/screen-rdp.XXXXXX)
trap 'rm -rf "${W:?}"' EXIT
trap 'exit 1' INT TERM HUP
mount -t proc proc /proc
ip link set lo up
cp "$DEVTLS" "$W/con-devtls"
mount -t overlay o -o "lowerdir=$(echo "$SERVERS" | sed 's/:/\/usr:/g')/usr:/usr" /usr
mount -t tmpfs tmp /tmp
mkdir -p /tmp/.X11-unix
export HOME="$W" LC_ALL=C.UTF-8

# The devices' network: con-devtls connects to no address of the unit's own.
unshare --net sleep 1000000 &
far=$!
while [ "$(readlink /proc/$far/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.1; done
ip link add u0 type veth peer name d0 netns $far
ip addr add 10.66.1.1/24 dev u0 && ip link set u0 up
nsenter --net=/proc/$far/ns/net sh -c 'ip link set lo up; ip addr add 10.66.1.2/24 dev d0; ip link set d0 up'

{
    winpr-hash3 -u tester -p Rdp-Pass-1 -f sam
    winpr-hash3 -u jörg -d EXAMPLE -p 'pä€😀!' -f sam
} > "$W/sam"
Xtigervnc :1 -SecurityTypes None -nolisten tcp -geometry 800x600 -depth 24 > "$W/x.log" 2>&1 &
while [ ! -e /tmp/.X11-unix/X1 ]; do sleep 0.1; done
export DISPLAY=:1
server() { # PORT SECURITY: each makes a certificate of its own in its folder
    mkdir "$W/$1"
    HOME="$W/$1" XDG_CONFIG_HOME="$W/$1" nsenter --net=/proc/$far/ns/net freerdp-shadow-cli3 "/port:$1" /bind-address:10.66.1.2 "/sec:$2" "/sam-file:$W/sam" \
        /log-level:INFO > "$W/shadow-$1.log" 2>&1 &
}
server 3389 nla
server 3390 tls
server 3391 rdp
server 3392 nla
"$W/con-devtls" -socket "$W/dev.sock" -service-user root 2> "$W/devtls.log" &
for p in 3389 3390 3391 3392; do
    n=0
    until nsenter --net=/proc/$far/ns/net grep -q ":$(printf %04X $p) .* 0A " /proc/net/tcp; do
        n=$((n + 1))
        [ $n -lt 200 ] || { echo "FreeRDP's server does not listen on $p"; cat "$W/shadow-$p.log"; exit 1; }
        sleep 0.1
    done
done
python3 -I "$here/logins.py" "$W/dev.sock" 10.66.1.2 || { for f in "$W"/*.log; do echo "== $f"; tail -n "${LINES_OF:-15}" "$f"; done; exit 1; }
