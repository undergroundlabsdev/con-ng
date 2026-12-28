#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Keep the finished host tools and toolchain of a build, and start a new output tree with them,
# so that a clean build compiles only what goes into the image.
#
#   kept-tools.sh use OUT    start the new, configured output tree OUT with the kept tools of
#                            its configuration; makes them first if there are none
#   kept-tools.sh key OUT    print the name (a hash) of the tools OUT's configuration needs
#   kept-tools.sh inputs OUT print all that goes into that hash
#   kept-tools.sh note OUT   after a build: mark the images made with kept tools
#   kept-tools.sh list       what is kept, and how large it is
#
# Called by the Makefile (KEPT_TOOLS=yes), which sets: BR (Buildroot's tree), DL (the download
# cache), KEPT_DIR (where the tools are kept), KEPT_MAX (how many sets), TMPDIR.
#
# A set is KEPT_DIR/KEY.tar.zst: the host directory (with the toolchain and its sysroot), the
# first files of the target directory (skeleton, C library) and the stamps by which Buildroot
# knows these packages as done; no sources. KEY is a hash of the text `inputs` prints, and that
# text is kept beside it and compared whole before each use. In it: every file of Buildroot's
# tree, the whole configuration, the values of all variables of the packages concerned as
# Buildroot has them, their patches (for the kernel headers the kernel's too), this tree's
# external.mk and Config.in, this script, the machine's compiler, libraries and CPU, and the path
# of the output tree. So a change makes a new set; none is ever changed.
#
# A set serves one path only, the output tree it was made in: gcc moved elsewhere looks for its
# own headers before the C library's (the other way round at its first place), and three programs
# of the Opengear's image came out different (2026-12-25; Buildroot's relocatable SDK moves gcc
# in the same way). At the same path nothing in it needs a change.
set -euo pipefail
umask 022
export LC_ALL=C

die() { echo "kept-tools: $*" >&2; exit 1; }
say() { echo "kept-tools: $*"; }

self=$(readlink -f "$0")
repo=$(dirname "$(dirname "$self")")
: "${KEPT_DIR:?}"
KEPT_MAX=${KEPT_MAX:-6}
case "$KEPT_DIR" in /?*) ;; *) die "KEPT_DIR must be an absolute path: '$KEPT_DIR'" ;; esac

br_make() { # br_make OUT ARGS...
    local o=$1; shift
    env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make --no-print-directory -C "$BR" O="$o" \
        BR2_EXTERNAL="$repo/br-external" BR2_DL_DIR="$DL" "$@"
}

# What Buildroot says (kept-tools.mk), once per run, in $work/facts.
facts() {
    [ -s "$work/facts" ] && return
    br_make "$out" -s --eval="include $repo/tools/kept-tools.mk" con-ng-kept > "$work/facts.new"
    grep -q '^KEPT toolchain$' "$work/facts.new" && grep -q '^VAR ' "$work/facts.new" ||
        die "Buildroot named no toolchain for $out"
    # Somebody's own source directory (local.mk) for one of these: its content is not in the hash.
    if grep -q '^VAR [A-Z0-9_]*_OVERRIDE_SRCDIR=.' "$work/facts.new"; then
        die "a tool is built from an override source directory: build without kept tools"
    fi
    mv "$work/facts.new" "$work/facts"
}

# The source tree's path, the caller's PATH and the number of jobs are not inputs; the output
# tree's is one, once, at the top.
neutral() {
    python3 -I -c '
import re, sys
pairs = [(v, n) for n, v in (a.split("=", 1) for a in sys.argv[1:]) if v]
pairs.sort(key=lambda p: -len(p[0]))
text = sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
for v, n in pairs:
    text = text.replace(v, "@" + n + "@")
text = re.sub(r"(?<=\s)-j ?[0-9]+", "-jN", text)
sys.stdout.buffer.write(text.encode("utf-8", "surrogateescape"))
' "PATH=$PATH" "OUT=$out" "EXTERNAL=$repo/br-external" "BR=$BR" "DL=$DL"
}

hash_files() { # hash_files DIR: every file and link below it, by name and content
    # Not ./dl and ./output, Buildroot's own places when it is run without this Makefile's:
    # downloads are checked against their hashes, and ours are in DL.
    (cd "$1" && find . \( -name __pycache__ -o -name .git -o -path ./dl -o -path ./output \) -prune -o -type f -print0 | sort -z | xargs -0 -r sha256sum &&
        find . \( -name __pycache__ -o -name .git -o -path ./dl -o -path ./output \) -prune -o -type l -printf 'link %p -> %l\n' | sort)
}

machine() {
    local p
    uname -m
    grep -m1 '^model name' /proc/cpuinfo || true
    grep -m1 '^flags' /proc/cpuinfo || true
    for p in gcc g++ ld as make cmake ninja perl python3 bison flex m4 gawk sed tar file rsync patch; do
        printf '%s: ' "$p"
        if command -v "$p" > /dev/null; then { "$p" --version 2>&1 || true; } | sed -n '/./{p;q}'; else echo none; fi
    done
    getconf GNU_LIBC_VERSION || true
    # Every development package: a tool's configure script takes what it finds.
    if command -v dpkg-query > /dev/null; then
        dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${Version}\n' |
            grep -E '^ii +([^ ]*-dev|gcc[^ ]*|g\+\+[^ ]*|cpp[^ ]*|binutils[^ ]*|libc6|libstdc\+\+6|libgcc-s1|make|cmake|perl|python3) ' | sort
    fi
}

inputs() {
    facts
    echo "== output tree"; echo "$out"
    echo "== scripts"; sha256sum < "$self"; sha256sum < "$repo/tools/kept-tools.mk"
    echo "== buildroot"; hash_files "$BR" | sha256sum
    echo "== config"; grep -v -e '^#' -e '^$' "$out/.config" | grep -v '^BR2_DEFCONFIG=' | neutral
    echo "== files the configuration names (not those of packages of the image alone)"
    grep -v -e '^#' -e '^BR2_ROOTFS_' -e '^BR2_PACKAGE_BUSYBOX_' -e '^BR2_LINUX_KERNEL_' -e '^BR2_GLOBAL_PATCH_DIR=' \
        -e '^BR2_EXTERNAL' -e '^BR2_DEFCONFIG=' "$out/.config" | { grep -o '\$(BR2_EXTERNAL_CON_NG_PATH)/[^" ]*' || true; } |
        sort -u | while IFS= read -r f; do
            f=${f#*)/}
            if [ -d "$repo/br-external/$f" ]; then hash_files "$repo/br-external/$f"; else (cd "$repo/br-external" && sha256sum "$f"); fi
        done
    echo "== br-external"; (cd "$repo/br-external" && sha256sum external.mk external.desc Config.in)
    # A package of br-external that is a tool or part of the toolchain: all its files.
    sed -n 's/^PKGDIR //p' "$work/facts" | sort -u | while IFS= read -r d; do
        case "$d" in "$repo/br-external"/*) echo "package ${d#"$repo"/}"; hash_files "$d" ;; esac
    done
    # Patches and hashes: all, except of packages of the image alone. The kernel's patches go
    # into the kernel headers too.
    echo "== patches"
    local d p
    for d in $(sed -n 's/^BR2_GLOBAL_PATCH_DIR="\(.*\)"$/\1/p' "$out/.config"); do
        case "$d" in '$(BR2_EXTERNAL_CON_NG_PATH)'/*) d=$repo/br-external/${d#*)/} ;; *) die "a patch directory outside br-external: $d" ;; esac
        for p in "$d"/*; do
            [ -e "$p" ] || continue
            if [ "${p##*/}" != linux ] && grep -qxF "IMAGE ${p##*/}" "$work/facts" && ! grep -qxF "KEPT host-${p##*/}" "$work/facts"; then
                continue
            fi
            echo "${p#"$repo"/}"
            if [ -d "$p" ]; then hash_files "$p"; else sha256sum < "$p"; fi
        done
    done
    echo "== machine"; machine
    echo "== packages"; grep -e '^KEPT ' -e '^VAR ' "$work/facts" | neutral
}

make_key() {
    inputs > "$work/inputs"
    # (A function's failure inside a list would not stop the script: look at the end.)
    grep -q '^VAR .*' "$work/inputs" || die "could not list the inputs"
    key=$(sha256sum < "$work/inputs" | cut -c1-20)
    go_key=$(sed '/^== output tree$/,+1d' "$work/inputs" | sha256sum | cut -c1-20)
}

kept_names() { sed -n 's/^KEPT //p' "$work/facts"; }
has_stamps() { compgen -G "$1/build/*/.stamp_*" > /dev/null; }

# Make the tools in the new output tree OUT itself, as a full build would, and keep a copy
# before anything of the image is built.
build_set() {
    local new=$KEPT_DIR/new-$key made=$key
    say "no kept tools $key for $out: making them (once; this takes minutes)"
    # shellcheck disable=SC2046 # a list of package names
    br_make "$out" $(kept_names)
    # The stamps and file lists of the packages, without their sources.
    (cd "$out" && find build -mindepth 2 -maxdepth 2 -type f \( -name '.stamp_*' -o -name '.files-list*' \
        -o -name .applied_patches_list \) -print0 > "$work/stamps")
    grep -qz '/\.stamp_installed$' "$work/stamps" || die "no stamps in $out"
    (cd "$out" && { printf 'host\0target\0'; if [ -L staging ]; then printf 'staging\0'; fi; cat "$work/stamps"; } |
        tar --null --format=posix --exclude=host/share/go-cache -T - -cf -) | zstd -q -T0 -6 -o "$new.tar.zst"
    # The inputs once more: nothing may have changed meanwhile.
    rm -f "$work/facts"; make_key
    [ "$made" = "$key" ] || die "the inputs changed while the tools were being made; remove $out and build again"
    cp "$work/inputs" "$new.inputs"
    sha256sum < "$new.tar.zst" > "$new.sha256"
    mv "$new.inputs" "$KEPT_DIR/$key.inputs"
    mv "$new.sha256" "$KEPT_DIR/$key.sha256"
    mv "$new.tar.zst" "$KEPT_DIR/$key.tar.zst" # last: a set is there when this is
    say "kept $key ($(du -h "$KEPT_DIR/$key.tar.zst" | cut -f1))"
}

# The least recently used sets beyond KEPT_MAX go, and Go caches likewise.
prune() {
    # shellcheck disable=SC2012 # names of our own making
    ls -t "$KEPT_DIR"/*.tar.zst | tail -n +$((KEPT_MAX + 1)) | while IFS= read -r f; do
        f=${f%.tar.zst}
        say "removing ${f##*/}, not used lately"
        rm -f "$f.tar.zst" "$f.inputs" "$f.sha256"
    done
    # shellcheck disable=SC2012
    { ls -dt "$KEPT_DIR"/go-cache-* 2> /dev/null || true; } | tail -n +$((KEPT_MAX + 1)) | while IFS= read -r f; do
        rm -rf "$f"
    done
}

unpack_set() {
    local new=$out/.kept-tools-new d
    cmp -s "$work/inputs" "$KEPT_DIR/$key.inputs" || die "$KEPT_DIR/$key.inputs is not what $key was made of; remove that set"
    [ "$(sha256sum < "$KEPT_DIR/$key.tar.zst")" = "$(cat "$KEPT_DIR/$key.sha256")" ] || die "$KEPT_DIR/$key.tar.zst is damaged; remove that set"
    rm -rf "$new"; mkdir "$new"
    zstd -q -dc "$KEPT_DIR/$key.tar.zst" | tar -C "$new" -xf -
    rm -rf "$out/host" "$out/target"
    mv "$new/host" "$new/target" "$out/"
    if [ -L "$new/staging" ]; then rm -f "$out/staging"; mv "$new/staging" "$out/"; fi
    # The mark, then the stamps: cut off before the last one, Buildroot builds what is missing.
    echo "$key" > "$marker"
    mkdir -p "$out/build"
    for d in "$new"/build/*; do rm -rf "$out/build/${d##*/}"; mv "$d" "$out/build/"; done
    rm -rf "$new"
    touch "$KEPT_DIR/$key.tar.zst"
}

# One Go cache for all trees with the same Go (patches included): Go's cache is made for use by
# several builds at once.
share_go_cache() {
    [ -d "$out/host/lib/go" ] || return 0
    local c=$KEPT_DIR/go-cache-$go_key
    mkdir -p "$c" "$out/host/share"; touch "$c"
    rm -rf "$out/host/share/go-cache"
    ln -s "$c" "$out/host/share/go-cache"
}

cmd=${1:-}
case "$cmd" in
list)
    [ -d "$KEPT_DIR" ] || { say "nothing kept in $KEPT_DIR"; exit 0; }
    du -shc "$KEPT_DIR"/* 2> /dev/null || true
    exit 0 ;;
note)
    n=${2:?}
    if [ -f "$n/.con-ng-kept-tools" ]; then
        cp "$n/.con-ng-kept-tools" "$n/images/kept-tools"
        say "these images were built with kept tools: to install or publish, build in a new output tree without KEPT_TOOLS"
    fi
    exit 0 ;;
use | key | inputs) ;;
*) sed -n '3,/^set /p' "$0" | sed -e '/^set /d' -e 's/^# \{0,1\}//' >&2; exit 2 ;;
esac

out=$(readlink -f "${2:?usage: kept-tools.sh $cmd OUT}")
: "${BR:?}" "${DL:?}"
BR=$(readlink -f "$BR"); DL=$(readlink -f "$DL")
[ -f "$out/.config" ] || die "$out is not configured"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$cmd" in
inputs) inputs; exit 0 ;;
key) make_key; echo "$key"; exit 0 ;;
esac

marker=$out/.con-ng-kept-tools
if has_stamps "$out" && [ ! -f "$marker" ]; then
    say "$out has tools of its own (a full build): used as they are"
    exit 0
fi
make_key
if has_stamps "$out"; then
    [ "$(cat "$marker")" = "$key" ] || die "what the tools of $out are made of has changed ($(cat "$marker"), now $key); remove $out and rebuild"
    say "$out has the kept tools $key"
    exit 0
fi
mkdir -p "$KEPT_DIR"
exec 9> "$KEPT_DIR/lock"
flock 9 # one at a time: made once, and none removed while it is read
rm -f "$KEPT_DIR"/new-* # left by a run that was cut off
trap 'rm -rf "$work"; rm -f "$KEPT_DIR"/new-*' EXIT
if [ ! -f "$KEPT_DIR/$key.tar.zst" ]; then build_set; else unpack_set; fi
echo "$key" > "$marker"
share_go_cache
prune
say "$out starts with the kept tools $key"
