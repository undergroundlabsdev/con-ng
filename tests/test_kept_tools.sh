#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of tools/kept-tools.sh (the Makefile's KEPT_TOOLS=yes) with a stand-in for Buildroot
# of a few packages: what makes a new set of tools and what does not, that a set serves
# only the path it was made at, and there gives back the same files, that a changed or damaged one is never used, and
# that old ones go. Run from the repository root.
set -u
T=$(readlink -f "$(mktemp -d)")
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
command -v zstd > /dev/null && command -v rsync > /dev/null || { echo "SKIP: no zstd"; exit 0; }
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

# The source tree: the scripts under test, and a br-external with patches.
mkdir -p "$T/src/tools" "$T/src/br-external/board/b/patches"/{tool,linux,app} "$T/dl"
cp tools/kept-tools.sh tools/kept-tools.mk "$T/src/tools/"
(cd "$T/src/br-external" && echo a > external.mk && echo b > external.desc && echo c > Config.in &&
    echo p1 > board/b/patches/tool/1.patch && echo p2 > board/b/patches/linux/1.patch && echo p3 > board/b/patches/app/1.patch)

# The stand-in Buildroot: host-tool and toolchain are kept, app goes into the image.
mkdir -p "$T/br/support/scripts"
cat > "$T/br/support/scripts/fix-rpath" <<'S'
#!/bin/sh
exit 0
S
chmod +x "$T/br/support/scripts/fix-rpath"
cat > "$T/br/Makefile" <<'S'
UPPERCASE = $(shell echo '$1' | tr a-z- A-Z_)
PACKAGES := app host-tool
HOST_TOOL_VERSION := 1
HOST_TOOL_RAWNAME = tool
HOST_TOOL_WHERE = $(O)/host -j$(JOBS) $(PATH)
HOST_TOOL_OVERRIDE_SRCDIR = $(TOOL_SRC)
HOST_TOOL_PKGDIR = package/tool/
HOST_TOOL_RDEPENDENCIES = $(EXTRA)
TOOLCHAIN_VERSION := 1
TOOLCHAIN_FINAL_RECURSIVE_DEPENDENCIES =
TOOLCHAIN_PKGDIR = toolchain/
APP_VERSION := 1
APP_FINAL_RECURSIVE_DEPENDENCIES = host-tool toolchain
JOBS ?= 4
include $(wildcard $(O)/local.mk)
.PHONY: olddefconfig host-tool toolchain
olddefconfig: ;
host-tool:
	echo host-tool >> $(MADE)
	if [ -n "$(SPOIL)" ]; then echo spoilt >> "$(SPOIL)"; fi
	mkdir -p $(O)/host/lib/go $(O)/host/bin $(O)/build/host-tool-1/src
	printf '#!/bin/sh\necho $(O)/host\n' > $(O)/host/bin/tool && chmod +x $(O)/host/bin/tool
	printf '\000$(O)/host' > $(O)/host/bin/binary
	ln -sfn $(O)/host/bin/tool $(O)/host/bin/link
	ln -sfn tool $(O)/host/bin/relative
	touch $(O)/build/host-tool-1/src/big $(O)/build/host-tool-1/.files-list.txt $(O)/build/host-tool-1/.stamp_installed
toolchain:
	mkdir -p $(O)/host/sysroot $(O)/target/lib $(O)/build/toolchain
	ln -sfn $(O)/host/sysroot $(O)/staging
	echo libc > $(O)/target/lib/libc.so
	touch $(O)/build/toolchain/.stamp_installed
S
export MADE=$T/made BR=$T/br DL=$T/dl KEPT_DIR=$T/kept TMPDIR=$T
: > "$MADE"

new_out() { # new_out NAME: a configured output tree
    mkdir -p "$T/$1"
    printf 'BR2_DEFCONFIG="%s"\nBR2_X=y\nBR2_GLOBAL_PATCH_DIR="$(BR2_EXTERNAL_CON_NG_PATH)/board/b/patches"\n' "$T/$1" > "$T/$1/.config"
}
kt() { "$T/src/tools/kept-tools.sh" "$@"; }
made() { wc -l < "$MADE"; }

new_out one; new_out second-tree
k=$(kt key "$T/one") || fail "no key"
[ "${#k}" = 20 ] || fail "the key is '$k'"
[ "$(kt key "$T/second-tree")" != "$k" ] || fail "another output tree has the same key"
cp -a "$T/src" "$T/src2"
[ "$("$T/src2/tools/kept-tools.sh" key "$T/one")" = "$k" ] || fail "the source tree's path changes the key"
[ "$(PATH=/nowhere:$PATH JOBS=9 kt key "$T/one")" = "$k" ] || fail "the PATH or the number of jobs changes the key"
[ "$(EXTRA=app2 kt key "$T/one")" = "$k" ] || fail "a package that uses a tool changes the key"

mkdir "$T/br/dl"; echo tarball > "$T/br/dl/x.tar"
[ "$(kt key "$T/one")" = "$k" ] || fail "a download in Buildroot's own dl changes the key"

# What makes another set: each change alone, then taken back.
B=$T/src/br-external
changes() { # changes WHAT FILE yes|no
    cp -p "$2" "$T/saved"; echo '# changed' >> "$2"
    [ "$1" != configuration ] || echo BR2_Y=y >> "$2"
    now=$(kt key "$T/one")
    if [ "$3" = yes ]; then [ -n "$now" ] && [ "$now" != "$k" ] || fail "$1: a change gives no new key"
    else [ "$now" = "$k" ] || fail "$1: a change gives a new key"; fi
    cp -p "$T/saved" "$2"
}
changes "Buildroot's tree" "$T/br/support/scripts/fix-rpath" yes
changes configuration "$T/one/.config" yes
changes "a tool's patch" "$B/board/b/patches/tool/1.patch" yes
changes "the kernel's patch (headers)" "$B/board/b/patches/linux/1.patch" yes
changes "external.mk" "$B/external.mk" yes
changes "Config.in" "$B/Config.in" yes
changes "the script" "$T/src/tools/kept-tools.sh" yes
changes "a patch of the image alone" "$B/board/b/patches/app/1.patch" no
mkdir "$T/bin"; printf '#!/bin/sh\necho "gcc 99"\n' > "$T/bin/gcc"; chmod +x "$T/bin/gcc"
now=$(PATH=$T/bin:$PATH kt key "$T/one"); [ -n "$now" ] && [ "$now" != "$k" ] || fail "another compiler gives no new key"
echo 'HOST_TOOL_VERSION := 2' > "$T/one/local.mk"
[ "$(kt key "$T/one")" != "$k" ] || fail "a tool's variable changed and the key did not"
rm "$T/one/local.mk"
TOOL_SRC=/somewhere kt key "$T/one" > /dev/null 2>&1 && fail "a tool from an override directory was accepted"
[ "$(kt key "$T/one")" = "$k" ] || fail "the changes were not taken back"

# The first use makes the set in the tree itself; a new tree at that path has the same files.
list() { (cd "$T/one" && find host target staging build \( -path '*/src*' -o -name go-cache \) -prune -o ! -type d -printf '%p %m %T@ %l ' -exec sh -c 'test -L "$1" || cksum < "$1"; echo' - {} \; | sort); }
kt use "$T/one" > "$T/log" 2>&1 || fail "first use: $(cat "$T/log")"
[ -f "$T/one/build/host-tool-1/src/big" ] || fail "the tools were not made in the tree itself"
list > "$T/before"
rm -rf "${T:?}/one"; new_out one
kt use "$T/one" > "$T/log" 2>&1 || fail "second use: $(cat "$T/log")"
list > "$T/after"
[ "$(made)" = 1 ] || fail "the tools were made $(made) times"
[ -s "$T/before" ] && cmp "$T/before" "$T/after" || fail "the kept tools are not the ones that were made"
[ "$("$T/one/host/bin/tool")" = "$T/one/host" ] || fail "the tool does not run"
[ -f "$T/one/build/host-tool-1/.stamp_installed" ] && [ -f "$T/one/build/toolchain/.stamp_installed" ] || fail "no stamps"
[ ! -e "$T/one/build/host-tool-1/src" ] || fail "sources were kept"
[ "$(cat "$T/one/.con-ng-kept-tools")" = "$k" ] || fail "not marked"
[ ! -e "$T/one/.kept-tools-new" ] || fail "left-over files"
[ "$(readlink "$T/one/host/share/go-cache")" != "" ] || fail "no shared Go cache"
mkdir -p "$T/one/images"; kt note "$T/one" > /dev/null; [ "$(cat "$T/one/images/kept-tools")" = "$k" ] || fail "the images are not marked"

# Inputs changed while the tools are made: nothing is kept, nothing is left.
new_out race; echo BR2_R=y >> "$T/race/.config"
SPOIL=$B/external.mk kt use "$T/race" > "$T/log" 2>&1 && fail "tools made while their inputs changed were kept"
echo a > "$B/external.mk"
[ "$(ls "$T"/kept/*.tar.zst | wc -l)" = 1 ] || fail "left after a refusal: $(ls "$T/kept")"

# A tree that has them: used again as it is; refused once its inputs changed.
kt use "$T/one" > /dev/null 2>&1 || fail "a tree that has the tools was refused"
echo more >> "$B/external.mk"
kt use "$T/one" > "$T/log" 2>&1 && fail "a tree with old tools was accepted"
grep -q "has changed" "$T/log" || fail "no reason given: $(cat "$T/log")"
echo a > "$B/external.mk"

# A full build's own tools are left alone.
mkdir -p "$T/full/build/x" "$T/full/host"; new_out full; touch "$T/full/build/x/.stamp_built" "$T/full/host/own"
kt use "$T/full" > /dev/null 2>&1 || fail "a full build's tree was refused"
[ -f "$T/full/host/own" ] && [ ! -f "$T/full/.con-ng-kept-tools" ] || fail "a full build's tools were replaced"

# Damaged, or not made of what its name says: refused.
rm -rf "${T:?}/one"; new_out one; mkdir "$T/one/images"
cp "$T/kept/$k.tar.zst" "$T/good"; echo x >> "$T/kept/$k.tar.zst"
kt use "$T/one" > "$T/log" 2>&1 && fail "a damaged set was used"
grep -q damaged "$T/log" || fail "damaged: $(cat "$T/log")"
cp "$T/good" "$T/kept/$k.tar.zst"; cp "$T/kept/$k.inputs" "$T/inputs"; echo x >> "$T/kept/$k.inputs"
kt use "$T/one" > "$T/log" 2>&1 && fail "a set with other inputs was used"
cp "$T/inputs" "$T/kept/$k.inputs"
[ ! -e "$T/one/host" ] || fail "a refused set left files"

# Old sets go: with KEPT_MAX=2, the one not used the longest.
for v in 1 2; do
    new_out "v$v"; echo "BR2_V=$v" >> "$T/v$v/.config"
    KEPT_MAX=2 kt use "$T/v$v" > "$T/log" 2>&1 || fail "v$v: $(cat "$T/log")"
    sleep 0.1
done
[ "$(ls "$T"/kept/*.tar.zst | wc -l)" = 2 ] || fail "$(ls "$T"/kept/*.tar.zst | wc -l) sets are kept, not 2"
[ ! -e "$T/kept/$k.tar.zst" ] && [ ! -e "$T/kept/$k.inputs" ] || fail "the oldest set is still there"

# The tests on the VM share one Go cache between this project's patched Go and the plain one.
# Go tells compilers of the same release apart by their version alone: right only as long as
# our patches change no program of Go's own (src/cmd).
grep -l '^+++ [^ ]*src/cmd/' br-external/board/*/patches/go-src/*.patch 2> /dev/null && fail "a Go patch changes src/cmd: give that Go its own GOCACHE"

if [ "$failures" -gt 0 ]; then echo "test_kept_tools: $failures failure(s)"; exit 1; fi
echo "test_kept_tools: all passed"
