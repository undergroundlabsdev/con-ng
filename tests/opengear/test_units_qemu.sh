#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# console-c's unit tests on the Opengear's CPU, on the build VM (make opengear-units): every
# tests/test_*.c, cross-built with the image's own compiler (Buildroot's, musl, ARMv4T), runs
# under qemu-user as an ARM922T (`qemu-arm -cpu ti925t`) against the image's libraries.
#
# Usage: test_units_qemu.sh [OUT]   (OUT is Buildroot's output tree; default
#                                     /srv/slc16/out-opengear: its host/bin and target)
#
#   - the test binaries are built from this tree (console-c/, make check-build with CC= the
#     target compiler) into a temporary directory, so the tree and the image are not touched;
#     with SMALL=1, as the image has it: Thumb code in an ARM world;
#   - each is checked to be ARMv4T (Tag_CPU_arch v4T), then run by console-c/tests/run.sh,
#     from console-c/ (the tests find their fixtures in tests/fixtures);
#   - the programs run with qemu-no-vdso.so preloaded (built here with the same compiler):
#     qemu's vDSO cannot return to ARM code on an ARMv4T (see qemu-no-vdso.c).
# T_TIMEOUT (seconds per test, t.h) passes through.
set -eu

out=${1:-/srv/slc16/out-opengear}
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../../console-c" && pwd)
target=$out/target
QEMU=${QEMU:-qemu-arm}
if command -v arm-linux-gnueabi-readelf > /dev/null 2>&1; then READELF=${READELF:-arm-linux-gnueabi-readelf}
else READELF=${READELF:-readelf}; fi

target_cc=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && target_cc=$c && break; done
if [ -z "$target_cc" ]; then
    echo "FAIL: no target compiler in $out/host/bin (build the image: make opengear-build)"
    exit 1
fi
if [ ! -d "$target/lib" ]; then
    echo "FAIL: no target tree in $out (build the image: make opengear-build)"
    exit 1
fi
command -v "$QEMU" > /dev/null 2>&1 || { echo "FAIL: no $QEMU"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "$work" in *[[:space:]]*) echo "FAIL: the temporary directory has a space: $work"; exit 1 ;; esac

novdso=$work/qemu-no-vdso.so
"$target_cc" -Wall -Wextra -Werror -shared -fPIC -o "$novdso" "$here/qemu-no-vdso.c"

echo "== building the tests with ${target_cc##*/}"
make -s -C "$src" BUILD="$work/build" CC="$target_cc" AR="${target_cc%gcc}ar" SMALL=1 check-build

bad=0
for t in "$work"/build/tests/test_*; do
    [ -f "$t" ] && [ -x "$t" ] || continue
    arch=$("$READELF" -A "$t" 2> /dev/null | awk -F': *' '$1 ~ /Tag_CPU_arch$/ { print $2; exit }')
    case "$arch" in
    v4T) ;;
    *) echo "FAIL: ${t##*/} is not ARMv4T (Tag_CPU_arch ${arch:-none})"; bad=1 ;;
    esac
done
[ "$bad" = 0 ] || exit 1

# The programs the tests start themselves (con-askpass, by a stand-in for the SSH client; the
# probe, which is the test itself; con-key): the VM's kernel would run them without the image's
# libraries, and their environment is the service's to choose, so each is a script here.
qemu=$(command -v "$QEMU")
wrap() { printf '#!/bin/sh\nexec %s -cpu ti925t -L %s -E LD_PRELOAD=%s %s "$@"\n' "$qemu" "$target" "$novdso" "$1" > "$2" && chmod 0755 "$2"; }
mv "$work/build/con-askpass" "$work/build/con-askpass.arm"
wrap "$work/build/con-askpass.arm" "$work/build/con-askpass"
wrap "$work/build/tests/test_sysfetch" "$work/build/probe"
wrap "$work/build/tests/test_upsmgr" "$work/build/ups-stub"
mkdir "$work/build/self"
for t in msockd pushkeep web_mship; do wrap "$work/build/tests/test_$t" "$work/build/self/test_$t"; done
mv "$work/build/con-key" "$work/build/con-key.arm"
wrap "$work/build/con-key.arm" "$work/build/con-key"
for p in con-aaa con-aaa-tls con-ups con-ups-tls; do
    mv "$work/build/$p" "$work/build/$p.arm"
    wrap "$work/build/$p.arm" "$work/build/$p"
done

cd "$src"
# QEMU_LD_PREFIX: for the tests that start themselves again as another program (binfmt_misc)
QEMU_LD_PREFIX="$target" T_PROBE="$work/build/probe" T_UPS_STUB="$work/build/ups-stub" T_SELF_DIR="$work/build/self" CON_KEY="$work/build/con-key" CON_AAA="$work/build" T_RUNNER="$QEMU -cpu ti925t -L $target -E LD_PRELOAD=$novdso -E T_QEMU_USER=1" sh tests/run.sh "$work/build/tests"
