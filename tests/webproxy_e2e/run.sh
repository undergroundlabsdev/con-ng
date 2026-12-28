#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Old devices' web pages through con-ng end to end (e2e.py has the checks): the real service, console-sync's
# own function that keeps con-proxyd and con-proxydial running, their real accounts, made-up devices in a
# network of their own, and a real browser. For the Opengear (MAKE=c) its
# service in C behind its lighttpd (the image's, emulated), with the limits its console-sync gives. This machine's programs, not the unit's. On the build VM only,
# as root in name spaces of its own; nothing listens outside of them. About two minutes for each browser.
#
# Usage: webproxy_e2e/run.sh PROXIES [NAME...]
#   PROXIES            the folder with con-proxyd and con-proxydial (console-c, with build-openssl.sh's library)
#   CHROME, FIREFOX    the browsers' programs (one that is not given is left out, and said)
#   CHROME_LIB         a folder of libraries for Chrome, if the machine lacks some
#   MAKE               go (default) or c
#   OUT                Buildroot's output tree for the Opengear, for its lighttpd (c)
#   SOCKET_S           how long the WebSocket is used (20 s)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
[ $# -ge 1 ] || { echo "usage: webproxy_e2e/run.sh PROXIES [NAME...]" >&2; exit 2; }
proxies=$(cd "$1" && pwd)
shift
W=$(mktemp -d /dev/shm/webproxy-e2e.XXXXXX)
as=
[ "$(id -u)" = 0 ] || as="sudo -n"
trap '$as rm -rf "${W:?}"' EXIT
trap 'exit 1' INT TERM HUP
chmod 755 "$W"
MAKE=${MAKE:-go}
LIGHTTPD=
if [ "$MAKE" = c ]; then
    target=${OUT:-/srv/slc16/out-opengear}/target
    make -s -j3 -C "$repo/console-c" BUILD="$W/c" "$W/c/con-consoled" > "$W/make.log" 2>&1 || { tail -20 "$W/make.log"; exit 1; }
    cp "$W/c/con-consoled" "$W/con-consoled"
    mkdir "$W/web"
    cp -R "$repo/console/internal/web/static" "$repo/console/internal/web/templates" "$repo/console/internal/webterm/term" "$W/web/"
    (cd "$W/web" && find static term -type f | sort | xargs sha256sum | sha256sum | cut -c1-16 > templates/assets-version)
    sh "$here/../guard_browser/lighttpd_conf.sh" "$repo" > "$W/lighttpd.in"
    for cc in "${target%/target}"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$cc" ] && break; done # (lighttpd's libc must not use qemu's vdso)
    "$cc" -shared -fPIC -o "$W/no-vdso.so" "$repo/tests/opengear/qemu-no-vdso.c"
    LIGHTTPD="qemu-arm -cpu ti925t -L $target -E LD_PRELOAD=$W/no-vdso.so $target/usr/sbin/lighttpd -m $target/usr/lib/lighttpd"
else
    (cd "$repo/console" && GOFIPS140=v1.0.0 CGO_ENABLED=0 go build -o "$W/con-consoled" ./cmd/con-consoled)
fi
cp "$proxies/con-proxyd" "$proxies/con-proxydial" "$W/"
bad=0
for browser in chrome firefox; do
    case $browser in chrome) prog=${CHROME:-} ;; *) prog=${FIREFOX:-} ;; esac
    [ -n "$prog" ] || { echo "SKIP $browser: not given"; continue; }
    timeout -k 5 900 $as unshare -pfmn --mount-proc --kill-child env MAKE="$MAKE" LIGHTTPD="$LIGHTTPD" SOCKET_S="${SOCKET_S:-20}" BROWSER_LIB="${CHROME_LIB:-}" \
        python3 -B "$here/e2e.py" "$browser" "$prog" "$W" "$@" || bad=1
done
exit $bad
