#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/build-guard.sh. Run from the repository root.
set -eu
guard=$PWD/tools/build-guard.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
repo=$work/repo
out=$work/out
board=$repo/br-external/board/con-ng
mkdir -p "$repo/br-external/configs" "$board/patches/linux"
printf 'LINUX_VERSION=1.2.3\n' > "$repo/versions.env"
printf 'BR2_LINUX_KERNEL=y\nBR2_PACKAGE_DROPBEAR=y\n' > "$repo/br-external/configs/con_ng_defconfig"
printf 'CONFIG_A=y\n' > "$board/linux.fragment"
printf 'patch one\n' > "$board/patches/linux/0001-a.patch"

fail() { echo "FAIL: $1"; exit 1; }
state() { "$guard" "$out" "$repo" 2>/dev/null; }
record() { "$guard" --record "$out" "$repo"; }
expect() { got=$(state) || fail "$2: guard exited non-zero"; [ "$got" = "$1" ] || fail "$2: got '$got', want '$1'"; }

# 1. No output tree, or an empty one: nothing to guard.
expect fresh "missing output dir"
mkdir -p "$out"
expect fresh "empty output dir"

# 2. A tree that has only been configured (Buildroot creates build/buildroot-config
#    then) is still fresh: nothing has been built in it.
mkdir -p "$out/build/buildroot-config"
: > "$out/.config"
expect fresh "configured but not built"

# 3. An output tree with built packages but no record cannot be trusted.
mkdir -p "$out/build/busybox-1.0"
: > "$out/build/busybox-1.0/.stamp_built"
if state >/dev/null; then fail "unrecorded output tree accepted"; fi

# 3. After recording, unchanged inputs are ok.
record
expect ok "just recorded"

# 4. Kernel inputs: fragment, patches (added or edited), and kernel lines of the defconfig.
echo 'CONFIG_B=y' >> "$board/linux.fragment"
expect kernel-changed "fragment edited"
record; expect ok "recorded after fragment edit"
printf 'patch two\n' > "$board/patches/linux/0002-b.patch"
expect kernel-changed "patch added"
record
printf 'patch two, revised\n' > "$board/patches/linux/0002-b.patch"
expect kernel-changed "patch edited"
record
echo 'BR2_LINUX_KERNEL_DEFCONFIG="other"' >> "$repo/br-external/configs/con_ng_defconfig"
expect kernel-changed "kernel line added to defconfig"
record

# 5. A comment or blank line in the defconfig changes nothing.
printf '\n# a remark\n' >> "$repo/br-external/configs/con_ng_defconfig"
expect ok "comment added to defconfig"

# 6. The kernel source overlay (files copied into the kernel tree) and external.mk (which
#    does the copying) are kernel inputs too: added, edited or renamed files all count.
overlay=$board/linux-overlay/arch/mips/alchemy
mkdir -p "$overlay"
printf 'int board;\n' > "$overlay/board-x15.c"
expect kernel-changed "overlay file added"
record; expect ok "recorded after overlay file added"
printf '/* more */\n' >> "$overlay/board-x15.c"
expect kernel-changed "overlay file edited"
record
mv "$overlay/board-x15.c" "$overlay/board-x16.c"
expect kernel-changed "overlay file renamed"
record
printf '# hook\n' >> "$repo/br-external/external.mk"
expect kernel-changed "external.mk edited"
record; expect ok "recorded after external.mk edit"

# 7. Any other defconfig line (a package, a system setting): Buildroot does not redo the
#    packages already installed, so the root filesystem would silently keep its old
#    content. Refuse, like changed pins.
cp "$repo/br-external/configs/con_ng_defconfig" "$work/defconfig.saved"
echo 'BR2_SYSTEM_DHCP="eth0"' >> "$repo/br-external/configs/con_ng_defconfig"
if msg=$("$guard" "$out" "$repo" 2>&1); then fail "changed Buildroot configuration accepted"; fi
echo "$msg" | grep -q 'con_ng_defconfig' || fail "refusal does not mention the defconfig: $msg"
echo "$msg" | grep -q "$out" || fail "refusal does not name the output tree: $msg"
cp "$work/defconfig.saved" "$repo/br-external/configs/con_ng_defconfig"
expect ok "defconfig restored"

# 7b. What else decides the root filesystem's content without Buildroot noticing: this
#     tree's own packages (recipe, configuration files, patches), the BusyBox fragment, the
#     post-build script, and which files the root filesystem overlay has (a file removed from
#     the overlay stays in an output tree that already has it). A changed overlay file is
#     copied again at every build, so its content does not count.
refused() { if state > /dev/null; then fail "$1: accepted"; fi
            "$guard" "$out" "$repo" 2>&1 | grep -q 'remove .* and rebuild' || fail "$1: no advice to remove the tree"; }
record; expect ok "before the package cases"
mkdir -p "$repo/br-external/package/demo" "$board/rootfs-overlay/etc"
printf 'DEMO_VERSION = 1\n' > "$repo/br-external/package/demo/demo.mk"
refused "package added"
record; expect ok "recorded with the package"
printf 'Port 22\n' > "$repo/br-external/package/demo/demo.conf"
refused "package file added"
record
printf 'Port 2222\n' > "$repo/br-external/package/demo/demo.conf"
refused "package file edited"
record
mv "$repo/br-external/package/demo/demo.conf" "$repo/br-external/package/demo/other.conf"
refused "package file renamed"
record
printf 'CONFIG_X=y\n' > "$board/busybox.fragment"
refused "BusyBox fragment added"
record
printf '# CONFIG_X is not set\n' > "$board/busybox.fragment"
refused "BusyBox fragment edited"
record
printf '#!/bin/sh\n' > "$board/post-build.sh"
refused "post-build script added"
record
printf 'one\n' > "$board/rootfs-overlay/etc/one"; printf 'two\n' > "$board/rootfs-overlay/etc/two"
refused "overlay file added"
record; expect ok "recorded with two overlay files"
printf 'one, edited\n' > "$board/rootfs-overlay/etc/one"
expect ok "overlay file edited (it is copied again at every build)"
rm "$board/rootfs-overlay/etc/two"
refused "overlay file removed"
record; expect ok "recorded after the overlay file was removed"

# 8. Changed pins: refuse, and say what to do.
printf 'LINUX_VERSION=1.2.4\n' > "$repo/versions.env"
if msg=$("$guard" "$out" "$repo" 2>&1); then fail "changed pins accepted"; fi
echo "$msg" | grep -q 'versions.env' || fail "refusal does not mention versions.env: $msg"
echo "$msg" | grep -q "$out" || fail "refusal does not name the output tree: $msg"

echo PASS
