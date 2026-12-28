#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The locked frame that draws a system's screen (console/internal/webterm/screen), in real
# browsers, with a hostile script in place of the viewer (drive.py has the checks). On the
# build VM only, in a network of its own without a way out; as an ordinary user.
#
# Usage: CHROME=PROGRAM FIREFOX=PROGRAM screen_browser/run.sh
#   ONLY="ATTEMPT...": these alone (hostile.js has their names).
#   DRIVE=ilo4.py: iLO 4's viewer in place of the hostile script, with a hostile device's bytes.
#   A browser that is not given is left out, and said. CHROME_LIB: libraries that it lacks.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NET:-}" ]; then
    IN_NET=1 exec unshare --user --map-root-user --net --mount --pid --fork --kill-child "$0"
fi
W=$(mktemp -d /dev/shm/screen-browser.XXXXXX)
trap 'rm -rf "${W:?}"' EXIT
trap 'exit 1' INT TERM HUP
mount -t proc proc /proc
ip link set lo up
ip link add out0 type bridge && ip addr add 10.66.0.1/24 dev out0 && ip link set out0 up && ip route add default via 10.66.0.2
printf 'nameserver 127.0.0.1\n' > "$W/resolv.conf"
printf 'hosts: files dns\n' > "$W/nsswitch.conf"
mount --bind "$W/resolv.conf" "$(readlink -f /etc/resolv.conf)"
mount --bind "$W/nsswitch.conf" /etc/nsswitch.conf
(cd "$here/../../console" && CGO_ENABLED=0 go build -o "$W/screentest" ./tools/screentest)
export PYTHONDONTWRITEBYTECODE=1
bad=0
for browser in chrome firefox; do
    case $browser in chrome) prog=${CHROME:-} ;; *) prog=${FIREFOX:-} ;; esac
    [ -n "$prog" ] || { echo "SKIP $browser: not given"; continue; }
    mkdir "$W/$browser"
    timeout 900 python3 -I "$here/${DRIVE:-drive.py}" "$browser" "$W/$browser" "$W/screentest" "$here/../../console/internal/webterm/screen/src" "$here" || bad=1
done
exit $bad
