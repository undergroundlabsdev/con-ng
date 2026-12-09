#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copies of the built images that the emulation checks (A15, A17) can log in to.
#
# Usage: emu-login-images.sh IMAGES_DIR WORK_DIR DEBUGFS
#
# The real images let nobody in at the console as root (owner, 2026-12-03: /etc/securetty
# names no terminal, root takes no password, and on the card root's password is random).
# The emulation checks drive the console, so they boot copies with one more account: emu,
# uid 0, no password (so its PAM login takes an empty one: nullok), allowed on ttyS1 only.
# Nothing else differs. The copies are
# WORK_DIR/emu-rootfs.cpio (the RAM system: the image with a second archive after it, whose
# files the kernel lays over the first's) and WORK_DIR/emu-rootfs.ext2 (the card's, edited
# with debugfs, including the base accounts the console service adds its users to). Checks
# A12 and A27 look at the real images.
set -eu
images=${1:?images dir} work=${2:?work dir} debugfs=${3:?debugfs}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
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
# says "not the known design file" and nothing tries to load the real design.
mkdir -p "$t/c/usr/share/con-ng/fpga"
echo "not the design (emulation)" > "$t/c/usr/share/con-ng/fpga/multi1_rev1.jam"
chmod 0644 "$t/c/usr/share/con-ng/fpga/multi1_rev1.jam"
(cd "$t/c" && printf '%s\n' etc/securetty etc/pam.d/login etc/accounts/passwd etc/accounts/shadow usr/share/con-ng/fpga/multi1_rev1.jam |
    cpio -o --quiet -H newc --owner 0:0) > "$t/extra.cpio"
cat "$images/rootfs.cpio" "$t/extra.cpio" > "$work/emu-rootfs.cpio"

# The card's.
cp "$images/rootfs.ext2" "$work/emu-rootfs.ext2"
put() { # put LOCAL PATH MODE
    printf 'rm %s\nwrite %s %s\nsif %s uid 0\nsif %s gid 0\nsif %s mode %s\n' "$2" "$1" "$2" "$2" "$2" "$2" "$3"
}
for d in /etc/accounts /usr/share/con-ng/accounts-base; do
    for f in passwd shadow; do
        "$debugfs" -R "cat $d/$f" "$work/emu-rootfs.ext2" 2> /dev/null > "$t/$f"
        [ -s "$t/$f" ] || { echo "emu-login-images: no $d/$f in the ext2" >&2; exit 1; }
    done
    echo "$emu_pw" >> "$t/passwd"
    echo "$emu_sh" >> "$t/shadow"
    { put "$t/passwd" "$d/passwd" 0100644; put "$t/shadow" "$d/shadow" 0100600; } > "$t/cmds"
    "$debugfs" -w -f "$t/cmds" "$work/emu-rootfs.ext2" > /dev/null 2>&1
done
{ put "$t/c/etc/securetty" /etc/securetty 0100644; put "$t/c/etc/pam.d/login" /etc/pam.d/login 0100644; } > "$t/cmds"
"$debugfs" -w -f "$t/cmds" "$work/emu-rootfs.ext2" > /dev/null 2>&1
"$debugfs" -R "cat /etc/accounts/shadow" "$work/emu-rootfs.ext2" 2> /dev/null | grep -q '^emu::' ||
    { echo "emu-login-images: the ext2 copy has no emu login" >&2; exit 1; }
"$debugfs" -R "cat /etc/securetty" "$work/emu-rootfs.ext2" 2> /dev/null | grep -qx ttyS1 ||
    { echo "emu-login-images: the ext2 copy's securetty was not replaced" >&2; exit 1; }
# Without the FPGA design file the image carries: the emulated checks see the loader look
# for it on the card (partition 2, then 1), as a card without it in the system would.
"$debugfs" -w -R "rm /usr/share/con-ng/fpga/multi1_rev1.jam" "$work/emu-rootfs.ext2" > /dev/null 2>&1
"$debugfs" -R "stat /usr/share/con-ng/fpga/multi1_rev1.jam" "$work/emu-rootfs.ext2" 2>&1 | grep -q 'File not found' ||
    { echo "emu-login-images: the ext2 copy still has the FPGA design file" >&2; exit 1; }
