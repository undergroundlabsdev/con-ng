#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copies of the built images that the emulation checks (A15, A17, A32) can log in to.
#
# Usage: emu-login-images.sh IMAGES_DIR WORK_DIR HOST_BIN [--broken]
#
# HOST_BIN is the build's host tools (OUT/host/bin): unsquashfs, mksquashfs, fakeroot.
#
# The real images let nobody in at the console as root (owner, 2026-12-03: /etc/securetty
# names no terminal, root takes no password, and on the card root's password is random).
# The emulation checks drive the console, so they boot copies with one more account: emu,
# uid 0, no password (so its PAM login takes an empty one: nullok), allowed on ttyS1 only.
# Nothing else differs. The copies are
# WORK_DIR/emu-rootfs.cpio (the RAM system: the image with a second archive after it, whose
# files the kernel lays over the first's) and WORK_DIR/emu-rootfs.squashfs (the card's
# system). Checks A12 and A27 look at the real images.
#
# A SquashFS image cannot be changed in place: the card's system is unpacked, the files are
# edited (including the base accounts the console service adds its users to) and the tree
# is packed again, with the real image's compression and block size. All three steps run in
# one fakeroot session (the build's own fakeroot), so that every owner, mode and device
# node of the image is in the copy: afterwards the two images' listings are compared, and
# anything but the files changed here is an error.
#
# --broken: also WORK_DIR/emu-broken.squashfs, the same copy with its BusyBox (init, shell
# and tools in one) replaced by a text file: whole, with the marker, and unusable (A17).
set -eu
images=${1:?images dir} work=${2:?work dir} host=${3:?host tools dir}
broken=no
[ "${4:-}" != --broken ] || broken=yes
for tool in unsquashfs mksquashfs fakeroot; do
    [ -x "$host/$tool" ] || { echo "emu-login-images: no $host/$tool" >&2; exit 1; }
done
real=$images/rootfs.squashfs
[ -f "$real" ] || { echo "emu-login-images: no $real" >&2; exit 1; }
mkdir -p "$work"
# Under the work directory: the unpacked system is some 40 MB, and the build VM's /tmp is
# a small RAM disk.
t=$(mktemp -d "$work/emu-login.XXXXXX")
trap 'chmod -R u+rwX "$t" 2> /dev/null; rm -rf "$t"' EXIT
emu_pw='emu:x:0:0:emulation checks only:/root:/bin/sh'
emu_sh='emu:::0:99999:7:::' # no last-change day: PAM would take 0 for "change it now"

# The RAM system.
mkdir -p "$t/c/etc/accounts" "$t/c/usr/share/con-ng/accounts-base"
for f in passwd shadow; do
    cpio -i --quiet --to-stdout "etc/accounts/$f" < "$images/rootfs.cpio" > "$t/c/etc/accounts/$f"
    [ -s "$t/c/etc/accounts/$f" ] || { echo "emu-login-images: no etc/accounts/$f in the cpio" >&2; exit 1; }
done
echo "$emu_pw" >> "$t/c/etc/accounts/passwd"
echo "$emu_sh" >> "$t/c/etc/accounts/shadow"
echo ttyS1 > "$t/c/etc/securetty"
mkdir -p "$t/c/etc/pam.d"
cpio -i --quiet --to-stdout etc/pam.d/login < "$images/rootfs.cpio" | sed 's/^\(auth *required *pam_unix.so\)$/\1 nullok/' > "$t/c/etc/pam.d/login"
grep -q 'pam_unix.so nullok' "$t/c/etc/pam.d/login" || { echo "emu-login-images: no pam_unix line in etc/pam.d/login" >&2; exit 1; }
chmod 0644 "$t/c/etc/accounts/passwd" "$t/c/etc/securetty" "$t/c/etc/pam.d/login"
chmod 0600 "$t/c/etc/accounts/shadow"
# In place of the FPGA design file the image carries: a made-up one (an archive appended
# later replaces a file, it cannot remove one), so that the emulated RAM system's loader
# says "not the known design file" and nothing tries to load the real design. Its
# directory goes into the archive too: a public release's image has none, and the kernel
# does not make the directories an archive's file needs.
mkdir -p "$t/c/usr/share/con-ng/fpga"
chmod 0755 "$t/c/usr/share/con-ng/fpga"
echo "not the design (emulation)" > "$t/c/usr/share/con-ng/fpga/multi1_rev1.jam"
chmod 0644 "$t/c/usr/share/con-ng/fpga/multi1_rev1.jam"
(cd "$t/c" && printf '%s\n' etc/securetty etc/pam.d/login etc/accounts/passwd etc/accounts/shadow \
    usr/share/con-ng/fpga usr/share/con-ng/fpga/multi1_rev1.jam |
    cpio -o --quiet -H newc --owner 0:0) > "$t/extra.cpio"
cat "$images/rootfs.cpio" "$t/extra.cpio" > "$work/emu-rootfs.cpio"

# The card's system. The real image's own compression and block size.
info=$("$host/unsquashfs" -s "$real" 2> /dev/null)
comp=$(echo "$info" | sed -n 's/^Compression  *\([a-z0-9]*\).*/\1/p')
bs=$(echo "$info" | sed -n 's/^Block size  *\([0-9]*\).*/\1/p')
[ -n "$comp" ] && [ -n "$bs" ] || { echo "emu-login-images: cannot read the compression and block size of $real" >&2; exit 1; }
jam=usr/share/con-ng/fpga/multi1_rev1.jam
cat > "$t/edit.sh" << 'EDIT'
# Runs under fakeroot. Files are changed in place (same file, so its owner and mode stay
# as the image has them); nothing is made new.
set -eu
host=$1 real=$2 t=$3 out=$4 comp=$5 bs=$6 emu_pw=$7 emu_sh=$8 jam=$9
shift 9
broken=$1 brokenout=$2
sys=$t/sys
"$host/unsquashfs" -q -n -d "$sys" "$real" > "$t/unsquashfs.log" 2>&1 ||
    { echo "emu-login-images: unsquashfs failed: $(tail -3 "$t/unsquashfs.log")" >&2; exit 1; }
for d in etc/accounts usr/share/con-ng/accounts-base; do
    for f in passwd shadow; do
        [ -s "$sys/$d/$f" ] && [ ! -L "$sys/$d/$f" ] || { echo "emu-login-images: no $d/$f in the system image" >&2; exit 1; }
    done
    echo "$emu_pw" >> "$sys/$d/passwd"
    echo "$emu_sh" >> "$sys/$d/shadow"
done
for f in etc/securetty etc/pam.d/login; do
    [ -f "$sys/$f" ] && [ ! -L "$sys/$f" ] || { echo "emu-login-images: no $f in the system image" >&2; exit 1; }
    cat "$t/c/$f" > "$sys/$f"
done
# Without the FPGA design file a development build's image carries: the emulated checks see
# the loader look for it on the card's settings, as a released system does.
rm -f "$sys/$jam"
pack() {
    rm -f "$1"
    "$host/mksquashfs" "$sys" "$1" -noappend -no-progress -comp "$comp" -b "$bs" > "$t/mksquashfs.log" 2>&1 ||
        { echo "emu-login-images: mksquashfs failed: $(tail -3 "$t/mksquashfs.log")" >&2; exit 1; }
}
pack "$out"
if [ "$broken" = yes ]; then
    [ -f "$sys/bin/busybox" ] && [ ! -L "$sys/bin/busybox" ] || { echo "emu-login-images: no bin/busybox in the system image" >&2; exit 1; }
    printf 'not a program\n' > "$sys/bin/busybox"
    pack "$brokenout"
fi
EDIT
"$host/fakeroot" -- sh "$t/edit.sh" "$host" "$real" "$t" "$work/emu-rootfs.squashfs" "$comp" "$bs" "$emu_pw" "$emu_sh" "$jam" \
    "$broken" "$work/emu-broken.squashfs"

# What came out. Each line of a listing without its size and time: type and mode, owner and
# group (numbers), a device's numbers, the path (a link's target).
listing() {
    "$host/unsquashfs" -lln "$1" 2> /dev/null | awk '$1 ~ /^[-dlcbps]/ && $2 ~ /^[0-9]+\/[0-9]+$/ {
        for (i = 3; i <= NF; i++) if ($i ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) break
        line = $1 " " $2
        if ($1 ~ /^[cb]/) for (j = 3; j < i; j++) line = line " " $j
        for (j = i + 2; j <= NF; j++) line = line " " $j
        print line
    }'
}
check_copy() { # check_copy IMAGE NAME
    [ -s "$1" ] && [ $(($(wc -c < "$1") % 512)) -eq 0 ] ||
        { echo "emu-login-images: $2 is missing or not a whole number of sectors" >&2; exit 1; }
    "$host/unsquashfs" -cat "$1" etc/accounts/shadow 2> /dev/null | grep -q '^emu::' ||
        { echo "emu-login-images: $2 has no emu login" >&2; exit 1; }
    "$host/unsquashfs" -cat "$1" usr/share/con-ng/accounts-base/shadow 2> /dev/null | grep -q '^emu::' ||
        { echo "emu-login-images: $2's base accounts have no emu login" >&2; exit 1; }
    "$host/unsquashfs" -cat "$1" etc/securetty 2> /dev/null | grep -qx ttyS1 ||
        { echo "emu-login-images: $2's securetty was not replaced" >&2; exit 1; }
    "$host/unsquashfs" -cat "$1" etc/pam.d/login 2> /dev/null | grep -q 'pam_unix.so nullok' ||
        { echo "emu-login-images: $2's login does not take the empty password" >&2; exit 1; }
    listing "$1" > "$t/copy.list"
    [ "$(wc -l < "$t/real.list")" -gt 100 ] || { echo "emu-login-images: $real could not be listed" >&2; exit 1; }
    if ! cmp -s "$t/real.list" "$t/copy.list"; then
        echo "emu-login-images: $2 differs from the real image in owners, modes, devices or names:" >&2
        diff "$t/real.list" "$t/copy.list" | head -5 >&2
        exit 1
    fi
}
# The real image's listing, without the design file (the copies have none).
listing "$real" | grep -v " squashfs-root/$jam\$" > "$t/real.list"
check_copy "$work/emu-rootfs.squashfs" "the copy"
if [ "$broken" = yes ]; then
    check_copy "$work/emu-broken.squashfs" "the broken copy"
    [ "$("$host/unsquashfs" -cat "$work/emu-broken.squashfs" bin/busybox 2> /dev/null)" = "not a program" ] ||
        { echo "emu-login-images: the broken copy's BusyBox was not replaced" >&2; exit 1; }
fi
