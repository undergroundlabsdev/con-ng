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
mkdir "$board/patches/busybox"; printf 'a patch\n' > "$board/patches/busybox/0100-a.patch"
refused "BusyBox patch added"
record
mkdir "$board/patches/musl"; printf 'a patch\n' > "$board/patches/musl/0100-a.patch"
refused "a package's patch added"
record
printf '#!/bin/sh\n' > "$board/post-build.sh"
refused "post-build script added"
record
mkdir "$board/post-build.d"
printf 'rm a\n' > "$board/post-build.d/10-a.sh"
refused "post-build.d script added"
record
printf 'rm b\n' > "$board/post-build.d/10-a.sh"
refused "post-build.d script edited"
record; expect ok "recorded with a post-build.d script"
printf 'one\n' > "$board/rootfs-overlay/etc/one"; printf 'two\n' > "$board/rootfs-overlay/etc/two"
refused "overlay file added"
record; expect ok "recorded with two overlay files"
printf 'one, edited\n' > "$board/rootfs-overlay/etc/one"
expect ok "overlay file edited (it is copied again at every build)"
rm "$board/rootfs-overlay/etc/two"
refused "overlay file removed"
record; expect ok "recorded after the overlay file was removed"

# 7c. Another board and defconfig (CON_NG_BOARD, CON_NG_DEFCONFIG: the Opengear's): its own
#     files are the inputs, and the SLC's are not.
og=$repo/br-external/board/og
mkdir -p "$og/patches/linux"
printf 'BR2_LINUX_KERNEL=y\nBR2_arm=y\n' > "$repo/br-external/configs/og_defconfig"
printf 'CONFIG_OG=y\n' > "$og/linux.fragment"
ogout=$work/ogout
ogstate() { CON_NG_BOARD=og CON_NG_DEFCONFIG=og_defconfig "$guard" "$ogout" "$repo" 2>/dev/null; }
ogexpect() { got=$(ogstate) || fail "$2: guard exited non-zero"; [ "$got" = "$1" ] || fail "$2: got '$got', want '$1'"; }
mkdir -p "$ogout/build/linux-custom"; : > "$ogout/build/linux-custom/.stamp_built"
CON_NG_BOARD=og CON_NG_DEFCONFIG=og_defconfig "$guard" --record "$ogout" "$repo"
ogexpect ok "other board: just recorded"
echo 'CONFIG_SLC=y' >> "$board/linux.fragment"
ogexpect ok "other board: the SLC's fragment is not its input"
expect kernel-changed "the SLC's fragment is still the SLC's input"
record
echo 'CONFIG_OG2=y' >> "$og/linux.fragment"
ogexpect kernel-changed "other board: its own fragment"
CON_NG_BOARD=og CON_NG_DEFCONFIG=og_defconfig "$guard" --record "$ogout" "$repo"
echo 'BR2_PACKAGE_X=y' >> "$repo/br-external/configs/og_defconfig"
if ogstate > /dev/null; then fail "other board: its changed defconfig accepted"; fi
expect ok "the SLC's guard ignores the other defconfig"

# 7c2. A board that builds on another one's overlay (the ACM7000 on the SLC's), with a base configuration of its own:
#      a file gone from either overlay, the other's post-build script and the configuration count.
acm=$repo/br-external/board/acm
mkdir -p "$acm/rootfs-overlay/etc"
printf 'CONFIG_ACM=y\n' > "$acm/linux.fragment"; printf 'CONFIG_BASE=y\n' > "$acm/linux.defconfig"
p='$(BR2_EXTERNAL_CON_NG_PATH)/board'
printf 'BR2_LINUX_KERNEL=y\nBR2_ROOTFS_OVERLAY="%s/con-ng/rootfs-overlay %s/acm/rootfs-overlay"\n' "$p" "$p" > "$repo/br-external/configs/acm_defconfig"
acmguard() { CON_NG_BOARD=acm CON_NG_DEFCONFIG=acm_defconfig "$guard" "$@" 2>/dev/null; }
acmout=$work/acmout; mkdir -p "$acmout/build/linux-custom"; : > "$acmout/build/linux-custom/.stamp_built"
printf 'x\n' > "$board/rootfs-overlay/etc/shared"
acmguard --record "$acmout" "$repo"
[ "$(acmguard "$acmout" "$repo")" = ok ] || fail "two overlays: just recorded"
rm "$board/rootfs-overlay/etc/shared"
if acmguard "$acmout" "$repo" > /dev/null; then fail "two overlays: a file gone from the other board's is not seen"; fi
acmguard --record "$acmout" "$repo"
printf '# more\n' >> "$board/post-build.sh"
if acmguard "$acmout" "$repo" > /dev/null; then fail "two overlays: the other board's post-build script is not seen"; fi
acmguard --record "$acmout" "$repo"
printf 'CONFIG_BASE=m\n' > "$acm/linux.defconfig"
[ "$(acmguard "$acmout" "$repo")" = kernel-changed ] || fail "the board's own base configuration is not seen"
record; expect ok "after the board with two overlays"

# 7d. Packages count only for the board whose defconfig enables them: a package only the
#     other board enables (its files and its line in Config.in) does not touch the SLC's
#     record, and the other way round. One with no symbol of its own counts for both.
ogrecord() { CON_NG_BOARD=og CON_NG_DEFCONFIG=og_defconfig "$guard" --record "$ogout" "$repo"; }
ogrefused() { if ogstate > /dev/null; then fail "$1: accepted"; fi; }
printf 'menu "x"\n' > "$repo/br-external/Config.in"
record; ogrecord; expect ok "7d start"; ogexpect ok "7d start (other board)"
mkdir -p "$repo/br-external/package/ogonly"
printf 'config BR2_PACKAGE_OGONLY\n\tbool "ogonly"\n' > "$repo/br-external/package/ogonly/Config.in"
printf 'OGONLY_VERSION = 1\n' > "$repo/br-external/package/ogonly/ogonly.mk"
printf 'source "$BR2_EXTERNAL_CON_NG_PATH/package/ogonly/Config.in"\n' >> "$repo/br-external/Config.in"
echo 'BR2_PACKAGE_OGONLY=y' >> "$repo/br-external/configs/og_defconfig"
expect ok "a package only the other board enables leaves the SLC's record alone"
ogrefused "the other board enables a new package"
ogrecord; ogexpect ok "other board recorded with its package"
printf 'OGONLY_VERSION = 2\n' > "$repo/br-external/package/ogonly/ogonly.mk"
expect ok "the other board's package edited: the SLC's record stands"
ogrefused "the other board's own package edited"
ogrecord
mkdir -p "$repo/br-external/package/slconly"
printf 'config BR2_PACKAGE_SLCONLY\n\tbool "slconly"\n' > "$repo/br-external/package/slconly/Config.in"
printf 'source "$BR2_EXTERNAL_CON_NG_PATH/package/slconly/Config.in"\n' >> "$repo/br-external/Config.in"
ogexpect ok "a package not enabled by the other board leaves its record alone"
expect ok "nor the SLC's, while its defconfig does not enable it"
echo 'BR2_PACKAGE_SLCONLY=y' >> "$repo/br-external/configs/con_ng_defconfig"
refused "the SLC enables the new package"
record; expect ok "recorded with the SLC's new package"
printf 'SLCONLY_VERSION = 1\n' > "$repo/br-external/package/slconly/slconly.mk"
refused "the SLC's own package edited"
ogexpect ok "the SLC's package edited: the other board's record stands"
record
printf '# a remark\n' >> "$repo/br-external/Config.in"
refused "a line of Config.in that is no package's"
ogrefused "a line of Config.in that is no package's (other board)"
record; ogrecord
printf 'DEMO_VERSION = 2\n' > "$repo/br-external/package/demo/demo.mk"
refused "a package with no symbol of its own counts for the SLC"
ogrefused "a package with no symbol of its own counts for the other board"
record; ogrecord

# 8. Changed pins: refuse, and say what to do.
printf 'LINUX_VERSION=1.2.4\n' > "$repo/versions.env"
if msg=$("$guard" "$out" "$repo" 2>&1); then fail "changed pins accepted"; fi
echo "$msg" | grep -q 'versions.env' || fail "refusal does not mention versions.env: $msg"
echo "$msg" | grep -q "$out" || fail "refusal does not name the output tree: $msg"

echo PASS
