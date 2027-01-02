#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tie a Buildroot output tree to the inputs it was built from.
#
# Buildroot does not notice when the pinned versions change, and notices kernel
# configuration or patch changes only by file timestamp, which a deploy from git does
# not preserve. Without this guard a stale output tree can pass every artifact check.
#
# Usage: build-guard.sh [--record] OUT_DIR [REPO_DIR]
#
#   build-guard.sh OUT_DIR          print the state of OUT_DIR against the current inputs:
#       fresh           nothing built there yet
#       ok              built from the current inputs
#       kernel-changed  the kernel fragment, a kernel patch, a kernel line of the defconfig,
#                       a file of the kernel source overlay or external.mk changed: the
#                       kernel tree must be cleaned and rebuilt
#     Exits 1 with a message if the pinned versions changed, if a Buildroot setting other
#     than the kernel's changed (Buildroot does not redo packages it has already
#     installed, so the root filesystem would keep its old content), if one of the other
#     things that decide the root filesystem changed (this tree's own packages, the
#     BusyBox fragment and patches, the post-build scripts, or which files the overlay has), or if the
#     tree has a build but no record: in each case the output tree must be removed and
#     rebuilt.
#   build-guard.sh --record OUT_DIR   record the current inputs as what OUT_DIR is built from.
#
# The board and defconfig are the SLC's unless CON_NG_BOARD (a directory name under
# br-external/board) and CON_NG_DEFCONFIG (a file name under br-external/configs) name
# others: the Opengear's build sets opengear-im42xx and con_ng_opengear_defconfig.
set -eu

record=no
if [ "${1:-}" = --record ]; then record=yes; shift; fi
out=${1:?usage: build-guard.sh [--record] OUT_DIR [REPO_DIR]}
repo=${2:-$(cd "$(dirname "$0")/.." && pwd)}

board=$repo/br-external/board/${CON_NG_BOARD:-con-ng}
defconfig=$repo/br-external/configs/${CON_NG_DEFCONFIG:-con_ng_defconfig}
pins_stamp=$out/.con-ng-pins
kernel_stamp=$out/.con-ng-kernel-inputs
config_stamp=$out/.con-ng-config
rootfs_stamp=$out/.con-ng-rootfs-inputs

pins_now=$(sha256sum < "$repo/versions.env" | cut -d' ' -f1)
# Buildroot settings other than the kernel's. Comments and blank lines do not count.
config_now=$(grep -v -e '^BR2_LINUX_KERNEL' -e '^#' -e '^[[:space:]]*$' "$defconfig" | sha256sum | cut -d' ' -f1)
# File names are part of the hash, so renaming or reordering patches counts as a change.
kernel_now=$(
    {
        cat "$board/linux.fragment"
        # A board's own base configuration, if it has one.
        [ ! -f "$board/linux.defconfig" ] || cat "$board/linux.defconfig"
        grep '^BR2_LINUX_KERNEL' "$defconfig" || true
        for p in "$board"/patches/linux/*; do
            [ -f "$p" ] || continue
            echo "== $(basename "$p")"
            cat "$p"
        done
        # Source files copied into the kernel tree, and external.mk, which copies them.
        if [ -d "$board/linux-overlay" ]; then
            (cd "$board/linux-overlay" && find . -type f | LC_ALL=C sort) | while IFS= read -r f; do
                echo "== overlay ${f#./}"
                cat "$board/linux-overlay/$f"
            done
        fi
        if [ -f "$repo/br-external/external.mk" ]; then
            echo "== external.mk"
            cat "$repo/br-external/external.mk"
        fi
    } | sha256sum | cut -d' ' -f1
)

# The packages of this tree that the defconfig enables, as " name name ... ": a package
# counts when the symbol its Config.in defines first is set to y in the defconfig, or when
# it has no such symbol (to be safe). None of these packages selects another.
pkgdir=$repo/br-external/package
enabled=" "
for p in "$pkgdir"/*/; do
    [ -d "$p" ] || continue
    p=${p%/}
    sym=$(awk '$1 == "config" { print $2; exit }' "$p/Config.in" 2> /dev/null || true)
    if [ -z "$sym" ] || grep -qx "$sym=y" "$defconfig"; then enabled="$enabled${p##*/} "; fi
done
is_enabled() { case "$enabled" in *" $1 "*) return 0 ;; esac; return 1; }

# What else decides the root filesystem without Buildroot noticing a change: the packages
# of this tree the defconfig enables (every file, by name and content), br-external's
# Config.in (less the lines that bring in the other packages: a package another board
# enables changes nothing here), the BusyBox fragment, the packages' patches (but
# the kernel's), the post-build scripts, and the names of the overlay's files. An overlay file's content is copied again at every build, so only
# its name counts: a file removed from the overlay would otherwise stay in an output tree
# that already has it. (For a defconfig that enables all of this tree's packages, as the
# SLC's did when this was written, this is the same text as before the packages were
# counted one by one, so the hash recorded in an output tree stays valid.)
rootfs_now=$(
    {
        if [ -d "$pkgdir" ]; then
            find "$pkgdir" -type f | LC_ALL=C sort | while IFS= read -r f; do
                p=${f#"$pkgdir"/}; p=${p%%/*}
                is_enabled "$p" || continue
                echo "== ${f#"$repo"/}"
                cat "$f"
            done
        fi
        if [ -f "$repo/br-external/Config.in" ]; then
            echo "== br-external/Config.in"
            while IFS= read -r line || [ -n "$line" ]; do
                case "$line" in
                'source "$BR2_EXTERNAL_CON_NG_PATH/package/'*'/Config.in"')
                    p=${line#*/package/}; p=${p%%/*}
                    is_enabled "$p" || continue ;;
                esac
                printf '%s\n' "$line"
            done < "$repo/br-external/Config.in"
        fi
        for f in "$board/busybox.fragment" "$board/post-build.sh" "$board"/post-build.d/* "$board"/patches/*/*; do
            [ -f "$f" ] || continue
            case "$f" in "$board"/patches/linux/*) continue ;; esac # kernel_now has them
            echo "== ${f#"$repo"/}"
            cat "$f"
        done
        if [ -d "$board/rootfs-overlay" ]; then
            (cd "$board/rootfs-overlay" && find . ! -type d | LC_ALL=C sort) | sed 's/^/== overlay name /'
        fi
        # What a board takes from another one's folder: its overlay, and the post-build script its own calls.
        for d in $(sed -n 's/^BR2_ROOTFS_OVERLAY="\(.*\)"$/\1/p' "$defconfig" | sed 's/\$(BR2_EXTERNAL_CON_NG_PATH)/@/g'); do
            d=$repo/br-external/${d#@/}
            [ -d "$d" ] && [ "$d" != "$board/rootfs-overlay" ] || continue
            (cd "$d" && find . ! -type d | LC_ALL=C sort) | sed "s|^|== overlay name ${d#"$repo"/} |"
            for f in "${d%/*}/post-build.sh" "${d%/*}"/post-build.d/*; do
                [ ! -f "$f" ] || { echo "== ${f#"$repo"/}"; cat "$f"; }
            done
        done
    } | sha256sum | cut -d' ' -f1
)

if [ "$record" = yes ]; then
    mkdir -p "$out"
    echo "$pins_now" > "$pins_stamp"
    echo "$kernel_now" > "$kernel_stamp"
    echo "$config_now" > "$config_stamp"
    echo "$rootfs_now" > "$rootfs_stamp"
    exit 0
fi

if [ ! -f "$pins_stamp" ] || [ ! -f "$kernel_stamp" ] || [ ! -f "$config_stamp" ]; then
    # Buildroot leaves a .stamp_* file in each package's build directory as it works.
    # (A tree that has only been configured has build/buildroot-config and no stamps.)
    if ls "$out"/build/*/.stamp_* > /dev/null 2>&1; then
        echo "build-guard: $out holds a build with no record of its inputs; remove $out and rebuild" >&2
        exit 1
    fi
    echo fresh
    exit 0
fi

if [ "$(cat "$pins_stamp")" != "$pins_now" ]; then
    echo "build-guard: versions.env changed since $out was built; remove $out and rebuild" >&2
    exit 1
fi

if [ "$(cat "$config_stamp")" != "$config_now" ]; then
    echo "build-guard: $defconfig changed (other than its kernel lines) since $out was built;" >&2
    echo "build-guard: Buildroot does not redo packages it has already installed: remove $out and rebuild" >&2
    exit 1
fi

if [ "$(cat "$rootfs_stamp" 2>/dev/null)" != "$rootfs_now" ]; then
    echo "build-guard: this tree's packages, BusyBox's fragment, a patch, the post-build script or the list of" >&2
    echo "build-guard: overlay files changed since $out was built, and Buildroot does not redo what it" >&2
    echo "build-guard: has already installed: remove $out and rebuild" >&2
    exit 1
fi

if [ "$(cat "$kernel_stamp")" != "$kernel_now" ]; then
    echo kernel-changed
else
    echo ok
fi
