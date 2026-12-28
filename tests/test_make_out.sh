#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the Makefile's output trees: the SLC's build output follows the source tree it
# runs in (the build VM's $ROOT/src keeps $ROOT/out, the images installed on the unit; a tree
# $ROOT/src-NAME builds into $ROOT/out-NAME), the download cache stays shared, the Opengear's
# output is $ROOT/out-opengear for the trees src and src-opengear and $ROOT/out-NAME-og for a
# tree src-NAME, and a tree whose SLC output would be an Opengear's (src-opengear, src-NAME-og)
# is refused the SLC's build targets. On copies of the Makefile in a stand-in
# root (make -n: nothing is built). Run from the repository root.
set -u
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

# var TREE NAME: the value of the Makefile's variable NAME in the tree $T/TREE.
var() { make -s --no-print-directory -C "$T/$1" ROOT="$T" --eval "print-var: ; @echo \$($2)" print-var 2>&1; }

for tree in src src-defsys src-opengear src-a1-b src-defsys-og; do
    mkdir -p "$T/$tree/tools"
    cp Makefile versions.env "$T/$tree/"
    cp tools/build-guard.sh "$T/$tree/tools/"
done

[ "$(var src OUT)" = "$T/out" ] || fail "tree src: OUT is '$(var src OUT)', not $T/out"
[ "$(var src-defsys OUT)" = "$T/out-defsys" ] || fail "tree src-defsys: OUT is '$(var src-defsys OUT)', not $T/out-defsys"
[ "$(var src-a1-b OUT)" = "$T/out-a1-b" ] || fail "tree src-a1-b: OUT is '$(var src-a1-b OUT)', not $T/out-a1-b"
for tree in src src-defsys src-opengear; do
    [ "$(var $tree DL)" = "$T/dl" ] || fail "tree $tree: DL is '$(var $tree DL)', not the shared $T/dl"
done
for tree in src src-opengear; do
    [ "$(var $tree OG_OUT)" = "$T/out-opengear" ] || fail "tree $tree: OG_OUT is '$(var $tree OG_OUT)', not $T/out-opengear"
done
for tree in src-defsys src-a1-b; do
    want=$T/out${tree#src}-og
    [ "$(var $tree OG_OUT)" = "$want" ] || fail "tree $tree: OG_OUT is '$(var $tree OG_OUT)', not $want"
    [ "$(var $tree OG_KERNEL_TARBALL)" = "$want/dl/linux-5.3.18-con-ng-og.tar.xz" ] ||
        fail "tree $tree: the kernel tarball is '$(var $tree OG_KERNEL_TARBALL)', not in $want"
    out=$(make -n --no-print-directory -C "$T/$tree" ROOT="$T" opengear-config 2>&1)
    echo "$out" | grep -q "O=$want " || fail "tree $tree: make opengear-config does not build into $want: $out"
done
# Buildroot takes the kernel from the same output tree, whichever that is.
grep -qxF 'BR2_LINUX_KERNEL_CUSTOM_TARBALL_LOCATION="file://$(BASE_DIR)/dl/linux-5.3.18-con-ng-og.tar.xz"' \
    br-external/configs/con_ng_opengear_defconfig || fail "the Opengear's defconfig takes the kernel tarball from a fixed output tree"

# Buildroot's output directory as the build targets give it (O=...), for the trees src and src-defsys.
for tree in src src-defsys; do
    want=$T/out${tree#src}
    out=$(make -n --no-print-directory -C "$T/$tree" ROOT="$T" config 2>&1)
    echo "$out" | grep -q "O=$want " || fail "tree $tree: make config does not build into $want: $out"
    echo "$out" | grep -q "O=$T/out " && [ "$tree" != src ] && fail "tree $tree: make config builds into $T/out"
done

# src-opengear: the SLC's targets that write an output tree are refused, before Buildroot runs.
for target in config config-release build emu-kernel; do
    out=$(make -n --no-print-directory -C "$T/src-opengear" ROOT="$T" TMPDIR="$T/tmp" "$target" 2>&1); code=$?
    [ "$code" != 0 ] || fail "tree src-opengear: make $target was not refused"
    echo "$out" | grep -q "out-opengear" || fail "tree src-opengear: make $target: the refusal does not name out-opengear: $out"
    echo "$out" | grep -q "O=$T/out-opengear " && fail "tree src-opengear: make $target would run Buildroot in the Opengear's output tree"
done
# So is a tree src-NAME-og: its SLC output would be the Opengear's of the tree src-NAME.
make -n --no-print-directory -C "$T/src-defsys-og" ROOT="$T" config > /dev/null 2>&1 &&
    fail "tree src-defsys-og: make config was not refused"
# The other targets of src-opengear still work (unit tests, the Opengear's own build).
make -n --no-print-directory -C "$T/src-opengear" ROOT="$T" opengear-config > /dev/null 2>&1 ||
    fail "tree src-opengear: make opengear-config refused"

if [ "$failures" -gt 0 ]; then
    echo "test_make_out: $failures failure(s)"
    exit 1
fi
echo "test_make_out: all passed"
