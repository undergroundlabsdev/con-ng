#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The login's guard with real browsers and a hostile device on another port of the unit's name
# (guard_browser.py has the checks). On the build VM only, everything on its loopback, as an
# ordinary user; about four minutes for each make and browser.
#
# Usage: guard_browser/run.sh [-old TREE] [MAKE...]    (go c mothership)
#   -old TREE  another checkout, of a version without the guard: the device must first get a
#              working login there, else the test could not see one; and the two versions change
#              places under open pages, as in an update and on the way back.
#   CHROME, FIREFOX   the browsers' programs (one that is not given is left out, and said);
#   CHROME_LIB        a folder of libraries for Chrome, if the machine lacks some;
#   ONLY, SHOTS       steps' names, ";" between them; a folder for their pictures;
#   OUT               Buildroot's output tree for the Opengear, for its lighttpd (c).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
old=
[ "${1:-}" = -old ] && { old=$(cd "$2" && pwd); shift 2; }
[ $# -gt 0 ] || set -- go c mothership
OUT=${OUT:-/srv/slc16/out-opengear}
target=$OUT/target
export PYTHONDONTWRITEBYTECODE=1
if [ -w /dev/shm ]; then W=$(mktemp -d /dev/shm/guard-browser.XXXXXX); else W=$(mktemp -d); fi
trap 'rm -rf "${W:?}"' EXIT
trap 'exit 1' INT TERM HUP

# build TREE TO: what a make's services need of a tree
build() {
    mkdir -p "$2/web" "$W/root/sys/firmware/x15"
    echo 16 > "$W/root/sys/firmware/x15/nports"
    [ -e "$W/root/proc" ] || ln -s /proc "$W/root/proc"
    (cd "$1/console" && env -u GOFIPS140 CGO_ENABLED=0 go build -o "$2/" ./cmd/mothership &&
        env -u GOFIPS140 CGO_ENABLED=0 go build -o "$2/" -ldflags "-X main.sysRoot=$W/root" ./cmd/con-uplink &&
        GOFIPS140=v1.0.0 CGO_ENABLED=0 go build -o "$2/" ./cmd/con-consoled)
    make -s -j4 -C "$1/console-c" BUILD="$2/c" "$2/c/con-consoled" > "$2/make.log" 2>&1 || { tail -20 "$2/make.log"; exit 1; }
    cp "$2/c/con-consoled" "$2/con-consoled-c"
    cp -R "$1/console/internal/web/static" "$1/console/internal/web/templates" "$1/console/internal/webterm/term" "$2/web/"
    (cd "$2/web" && find static term -type f | sort | xargs sha256sum | sha256sum | cut -c1-16 > templates/assets-version)
    sh "$here/lighttpd_conf.sh" "$1" > "$2/lighttpd.conf"
}
build "$repo" "$W/new"
[ -z "$old" ] || build "$old" "$W/old"
for make in "$@"; do
    [ "$make" = c ] || continue
    for cc in "$OUT"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$cc" ] && break; done # (lighttpd's libc must not use qemu's vdso)
    "$cc" -shared -fPIC -o "$W/no-vdso.so" "$repo/tests/opengear/qemu-no-vdso.c"
done
export LIGHTTPD="qemu-arm -cpu ti925t -L $target -E LD_PRELOAD=$W/no-vdso.so $target/usr/sbin/lighttpd -m $target/usr/lib/lighttpd"

bad=0
for make in "$@"; do
    for browser in chrome firefox; do
        case $browser in chrome) prog=${CHROME:-} ;; *) prog=${FIREFOX:-} ;; esac
        [ -n "$prog" ] || { echo "SKIP $make $browser: no $browser given"; continue; }
        timeout 1200 python3 -I "$here/guard_browser.py" "$make" "$browser" "$W/$make-$browser" "$W/new" ${old:+"$W/old"} || {
            bad=1; tail -n 5 "$W/$make-$browser"/*.log 2> /dev/null; }
        rm -rf "${W:?}/$make-$browser"
    done
done
exit $bad
