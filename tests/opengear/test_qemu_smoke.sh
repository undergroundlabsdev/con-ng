#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear image's smoke test, on the build VM (make opengear-smoke): its programs run
# under qemu-user as an ARM922T (`qemu-arm -cpu ti925t`, an ARMv4T), and no ELF file in it
# is built for a newer architecture.
#
# Usage: test_qemu_smoke.sh OUT    (OUT is Buildroot's output tree, /srv/slc16/out-opengear)
#
#   - the kernel image (images/zImage) is there, and its configuration has every line of
#     linux.fragment and no root filesystem built in (image.bin carries it beside the
#     kernel: make opengear-imagebin checks that);
#   - busybox runs, has inetd, udhcpc, udhcpd and ntpd, reads the clock (date), and gives a
#     file's link count (stat -c %h, which S70console's chown loop asks);
#   - openssl is OpenSSL 3 and makes an ML-KEM-1024 key; sshd is OpenSSH;
#   - every ELF file in the target tree (usr/libexec's sshd-session and sshd-auth, the
#     kernel's modules, all of it) has Tag_CPU_arch v4T or v4: one built for v5 or newer
#     fails the test, by name.
# The ELF check is tried first on two objects made here (armv4t, armv5te) with the VM's ARM
# cross compiler, so a check that cannot tell them apart fails too.
#
# The programs run with qemu-no-vdso.so preloaded (built here with the image's compiler):
# qemu's own vDSO cannot return to ARM code on an ARMv4T, and the unit's kernel has none
# (see qemu-no-vdso.c). Other qemu tests of this image need the same.
set -eu

out=${1:?usage: test_qemu_smoke.sh OUT}
here=$(cd "$(dirname "$0")" && pwd)
fragment=$here/../../br-external/board/opengear-im42xx/linux.fragment
target=$out/target
QEMU=${QEMU:-qemu-arm}
CROSS_CC=${CROSS_CC:-arm-linux-gnueabi-gcc}
if command -v arm-linux-gnueabi-readelf > /dev/null 2>&1; then READELF=${READELF:-arm-linux-gnueabi-readelf}
else READELF=${READELF:-readelf}; fi

failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
ok() { echo "ok: $*"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# check_elfs DIR...: print "FILE: Tag_CPU_arch X" for each ELF file under the DIRs that is
# not v4T or v4 (or has no tag); exit 1 if there was one.
check_elfs() {
    bad=0
    for d in "$@"; do
        [ -d "$d" ] || continue
        # Regular files only: a link names a file that is checked under its own name.
        find "$d" -type f | LC_ALL=C sort > "$work/files"
        while IFS= read -r f; do
            [ "$(head -c 4 "$f" | od -An -c | tr -d ' ')" = '177ELF' ] || continue
            arch=$("$READELF" -A "$f" 2> /dev/null | awk -F': *' '$1 ~ /Tag_CPU_arch$/ { print $2; exit }')
            case "$arch" in
            v4T | v4) ;;
            '') echo "$f: no Tag_CPU_arch"; bad=1 ;;
            *) echo "$f: Tag_CPU_arch $arch"; bad=1 ;;
            esac
        done < "$work/files"
    done
    return "$bad"
}

# 1. The checker itself: an armv4t object passes, an armv5te one is named.
if command -v "$CROSS_CC" > /dev/null 2>&1; then
    mkdir -p "$work/self/lib"
    echo 'int f(int a, int b) { return a / b + a * b; }' > "$work/f.c"
    "$CROSS_CC" -march=armv4t -marm -c -o "$work/self/lib/v4t.o" "$work/f.c"
    "$CROSS_CC" -march=armv5te -marm -c -o "$work/self/lib/v5te.o" "$work/f.c"
    printf 'not an ELF file\n' > "$work/self/lib/text"
    if msg=$(check_elfs "$work/self"); then
        fail "the ELF check passed an armv5te object"
    else
        case "$msg" in
        *"/v4t.o"*) fail "the ELF check named the armv4t object: $msg" ;;
        *"/v5te.o: Tag_CPU_arch v5TE"*) ok "the ELF check names an armv5te object" ;;
        *) fail "the ELF check did not name the armv5te object: $msg" ;;
        esac
    fi
else
    fail "no $CROSS_CC to check the ELF check with"
fi

# 2. The image is there.
if [ ! -d "$target" ] || [ ! -x "$target/bin/busybox" ]; then
    fail "no target tree with bin/busybox in $out (build it: make opengear-build)"
    echo "FAIL ($failures)"
    exit 1
fi
if [ -s "$out/images/zImage" ]; then ok "images/zImage, $(wc -c < "$out/images/zImage") bytes"
else fail "no images/zImage"; fi

# 3. The kernel's configuration: the fragment's lines all made it (Kconfig drops an option
#    whose dependencies are missing without a word), and the root filesystem is built in.
kconfig=$out/build/linux-custom/.config
if [ ! -f "$kconfig" ]; then
    fail "no kernel configuration at $kconfig"
else
    missing=0
    while IFS= read -r line; do
        case "$line" in
        CONFIG_*=*)
            grep -qxF -- "$line" "$kconfig" || { fail "kernel configuration lacks '$line' (got: $(grep "^${line%%=*}=" "$kconfig" || echo 'not set'))"; missing=1; } ;;
        '# CONFIG_'*' is not set')
            opt=${line#\# }; opt=${opt%% *}
            if grep -q "^$opt=" "$kconfig"; then fail "kernel configuration sets $opt, which the fragment unsets"; missing=1; fi ;;
        esac
    done < "$fragment"
    [ "$missing" = 0 ] && ok "every line of linux.fragment is in the kernel configuration"
    if grep -q '^CONFIG_INITRAMFS_SOURCE=""' "$kconfig"; then ok "no root filesystem built into the kernel (image.bin has it)"
    else fail "the kernel has a built-in initramfs ($(grep '^CONFIG_INITRAMFS_SOURCE' "$kconfig" || echo none)): over gofsk's 2 MiB"; fi
fi

# 3a. The flash (patch 0014), as built: the board's own map of exactly 0xfe0000 bytes (not
#     physmap, whose power-of-two map cut the image partition to 0x5c0000 on the unit), the
#     partition table, and the self-check that makes a misdescribed con-ng partition read only.
#     Its behaviour on the chip can only be seen on the unit (the ALERT lines in dmesg).
board=$out/build/linux-custom/arch/arm/mach-ks8695/board-og.c
vml=$out/build/linux-custom/vmlinux
if [ -f "$board" ] && grep -q '^#define OG_IM42XX_FLASH_SIZE	0x00fe0000$' "$board" &&
    grep -q '\.size		= OG_IM42XX_FLASH_SIZE,' "$board" && grep -q '\.size		= 0x00d40000,' "$board" && grep -A2 '"con-ng-key",' "$board" | tr -d '\t\n' | grep -q '= 0x00f80000,\.size= SZ_256K,' &&
    grep -A2 '"con-ng-bootrec",' "$board" | tr -d '\t\n' | grep -q '= 0x00fc0000,\.size= SZ_128K,' &&
    ! grep -q 'physmap-flash' "$board"; then
    ok "the flash map is the board's, 0xfe0000 bytes; the image partition 0xd40000, the key's and the boot record's behind it"
else
    fail "board-og.c: not the board's 0xfe0000 map with the 0xd40000 image partition, con-ng-key and con-ng-bootrec"
fi
if [ -f "$vml" ] && strings "$vml" | grep -q "og: ALERT: the flash partition %s is %llx bytes in blocks of %x, not %llx in blocks of 20000: it is read only" &&
    strings "$vml" | grep -q "a map of %lx bytes"; then
    ok "vmlinux has the flash self-check (a con-ng partition of the wrong size made read only)"
else
    fail "vmlinux lacks the flash self-check's messages"
fi
if grep -q '^CONFIG_MTD_COMPLEX_MAPPINGS=y$' "$kconfig" && grep -q '^	map->read = og_im42xx_flash_read;$' "$board" &&
    grep -q ' og_im42xx_flash_read$' "$out/build/linux-custom/System.map"; then
    ok "the flash map reads through the board's function (stock's throw-away reads first)"
else
    fail "the flash map does not use the board's access functions"
fi
# The flash driver's give-up limits (the first write on the unit ran into the chip's own).
if v=$(sh "$here/test_flash_limits.sh" "$out/build/linux-custom" 2>&1) && strings "$vml" | grep -q "og: flash limits used: word %d us"; then
    ok "a flash chip that is ready late is waited for, one that never is is given up (the driver's own loop)"
else
    fail "the flash driver's limits: $(echo "$v" | grep -v '^ok\|^og:')"
fi

# 4. Programs, as an ARM922T, with qemu's vDSO hidden (qemu-no-vdso.c).
target_cc=
for c in "$out"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && target_cc=$c && break; done
novdso=$work/qemu-no-vdso.so
if [ -z "$target_cc" ]; then
    fail "no target compiler in $out/host/bin for qemu-no-vdso.so"
elif ! "$target_cc" -Wall -Wextra -Werror -shared -fPIC -o "$novdso" "$here/qemu-no-vdso.c"; then
    fail "qemu-no-vdso.so did not build"
fi
run() { "$QEMU" -cpu ti925t -L "$target" -E LD_PRELOAD="$novdso" "$@"; }
if run "$target/bin/busybox" true; then ok "busybox true"; else fail "busybox true exited $?"; fi
v=$(run "$target/bin/busybox" date -u +%Y 2>&1 || true)
case "$v" in 20[0-9][0-9]) ok "busybox date (the clock): $v" ;; *) fail "busybox date: $v" ;; esac
applets=$(run "$target/bin/busybox" --list 2>&1 || true)
for a in inetd udhcpc udhcpd ntpd flash_eraseall cpio od tftp wget mountpoint setsid tee dmesg dd flock seedrng nice readlink stat df tar sha256sum su setuidgid sync touch; do
    if echo "$applets" | grep -qx "$a"; then ok "busybox has $a"; else fail "busybox has no $a"; fi
done
# The 28F128J3A's unlock clears every block's lock bit, U-Boot's too (busybox.fragment).
for a in flash_unlock flash_lock; do
    if echo "$applets" | grep -qx "$a"; then fail "busybox has $a"; else ok "busybox has no $a"; fi
done
# The internal drive (con-usb): its tools, and that they agree with the features asked for.
for p in mke2fs e2fsck tune2fs e2label partprobe con-usb con-second; do
    f=""
    for d in sbin usr/sbin; do [ ! -x "$target/$d/$p" ] || f=$target/$d/$p; done
    [ -n "$f" ] && ok "the image has $p" || fail "the image has no $p"
done
features=$(sed -n 's/^FEATURES=//p' "$target/usr/sbin/con-usb" | tr -d '"')
truncate -s 64M "$work/ext4"
export MKE2FS_CONFIG="$target/etc/mke2fs.conf"
if run "$target/$(cd "$target" && ls sbin/mke2fs usr/sbin/mke2fs 2> /dev/null | head -n 1)" \
    -q -F -t ext4 -O "$features" -b 4096 -I 256 -L con-ng-logs "$work/ext4" > "$work/mke2fs.out" 2>&1 &&
    v=$(run "$target/$(cd "$target" && ls sbin/tune2fs usr/sbin/tune2fs 2> /dev/null | head -n 1)" -l "$work/ext4" 2>&1); then
    case "$v" in
    *orphan_file* | *metadata_csum_seed* | *64bit*) fail "mke2fs: features the kernel may not know: $(echo "$v" | grep '^Filesystem features')" ;;
    *has_journal*) ok "mke2fs: $(echo "$v" | grep '^Filesystem features')" ;;
    *) fail "mke2fs: no journal: $v" ;;
    esac
else
    fail "mke2fs -O $features: $(cat "$work/mke2fs.out")"
fi
: > "$work/one"; : > "$work/two"; ln "$work/two" "$work/two-b"
v=$(run "$target/bin/busybox" stat -c %h "$work/one" "$work/two" 2>&1 | tr '\n' ' ' || true)
if [ "$v" = "1 2 " ]; then ok "busybox stat -c %h (link counts 1 and 2)"; else fail "busybox stat -c %h: $v"; fi
v=$(run "$target/usr/bin/openssl" version 2>&1 || true)
case "$v" in "OpenSSL 3."*) ok "openssl version: $v" ;; *) fail "openssl version: $v" ;; esac
strings "$target/usr/sbin/sshd" | grep -q 'no place left' && ok "sshd has our patch 0002" || fail "sshd is without our patch 0002 (a newcomer gets a place)"
v=$(run "$target/usr/sbin/sshd" -V 2>&1 || true)
case "$v" in *OpenSSH_*) ok "sshd -V: $v" ;; *) fail "sshd -V: $v" ;; esac
if msg=$(run "$target/usr/bin/openssl" genpkey -algorithm ML-KEM-1024 -out "$work/mlkem.pem" 2>&1) &&
        grep -q 'BEGIN PRIVATE[ ]KEY' "$work/mlkem.pem"; then
    ok "openssl genpkey -algorithm ML-KEM-1024"
else
    fail "openssl genpkey -algorithm ML-KEM-1024: $msg"
fi

# The small programs beside the service, some of them a process for each session, are without
# its code (con-attach was linked with all of it, which took as much RAM as the service again).
b=$(wc -c < "$target/usr/sbin/con-consoled")
for p in usr/bin/con-attach usr/sbin/con-second usr/libexec/con-ng/con-askpass usr/lib/con-ng/con-aaa usr/lib/con-ng/con-aaa-tls usr/lib/con-ng/con-ups usr/lib/con-ng/con-ups-tls usr/sbin/con-ups; do
    a=$(wc -c < "$target/$p" || echo "$b")
    if [ $((a * 4)) -lt "$b" ]; then ok "$p ($a bytes) does not carry the service ($b)"
    else fail "$p is $a bytes, con-consoled $b: the service's code is in both"; fi
done

# LLDP and CDP: con-announce (12 KiB or so) runs once a minute: small, with its account, and in
# place of the Go program, which is a hundred times its size. (The accounts are only in the finished
# image: the target tree has none of ours.)
a=$(wc -c < "$target/usr/libexec/con-ng/con-announce" || echo 99999)
if [ "$a" -lt 24576 ]; then ok "con-announce: $a bytes"; else fail "con-announce: $a bytes"; fi
grep -aq '^con-neigh:x:105:105:' "$target/../images/rootfs.cpio" && [ -x "$target/usr/sbin/con-net" ] && [ -f "$target/usr/lib/con-ng/announce" ] &&
    [ -f "$target/usr/share/con-ng/web/static/neighbours.js" ] && ok "its account, script, command and page" ||
    fail "con-announce's account, script, command or page is not there"
if find "$target" -name 'con-neighbours*' | grep -q .; then fail "con-neighbours beside con-announce"; else ok "no con-neighbours"; fi

# 4a. The defined systems' programs (the SLC's checks A45, A46, A49 and A50): in
#     /usr/libexec/con-ng and nowhere in the PATH; the client is OpenSSH 10.6p2 with the retired
#     algorithms old devices need, and takes every command line the console service gives it
#     (tests/outbound-ssh-argv.txt) without a word; ssh-keygen makes a P-384 key; the unit's own
#     SSH server is the other build and has none of the retired algorithms.
ob=$target/usr/libexec/con-ng
# ssh asks for the account it runs as: a root with this one in it (the image's accounts are
# made at the unit's start), else the image's own libraries.
mkdir -p "$work/root/etc"
for d in lib usr; do ln -s "$target/$d" "$work/root/$d"; done
echo "smoke:x:$(id -u):$(id -g)::/:/bin/sh" > "$work/root/etc/passwd"
runu() { "$QEMU" -cpu ti925t -L "$work/root" -E LD_PRELOAD="$novdso" "$@"; }
for p in ssh ssh-keygen con-askpass; do
    if [ -x "$ob/$p" ]; then ok "/usr/libexec/con-ng/$p"; else fail "no /usr/libexec/con-ng/$p"; fi
done
found=
for d in bin sbin usr/bin usr/sbin; do
    for p in ssh con-askpass; do [ ! -e "$target/$d/$p" ] || found="$found $d/$p"; done
done
if [ -z "$found" ]; then ok "the outbound client is not in the PATH"; else fail "in the PATH:$found"; fi
v=$(runu "$ob/ssh" -V 2>&1 || true)
case "$v" in "OpenSSH_10.6p2, OpenSSL 3."*) ok "the outbound client: $v" ;; *) fail "the outbound client: $v" ;; esac
miss=
for a in kex:diffie-hellman-group1-sha1 kex:diffie-hellman-group14-sha1 kex:diffie-hellman-group-exchange-sha1 \
    cipher:aes128-cbc cipher:aes256-cbc cipher:3des-cbc mac:hmac-sha1 mac:hmac-sha1-96 mac:hmac-md5 \
    key:ssh-rsa kex:mlkem768x25519-sha256 cipher:aes256-gcm@openssh.com; do
    runu "$ob/ssh" -Q "${a%%:*}" 2> /dev/null | grep -qxF "${a#*:}" || miss="$miss $a"
done
if [ -z "$miss" ]; then ok "the outbound client has the old devices' algorithms"; else fail "the outbound client lacks$miss"; fi
mkdir -p "$work/ob"
: > "$work/ob/101-1.key"
: > "$work/ob/102-1.key"
n=0
bad=0
while IFS= read -r line; do
    case "$line" in '' | '#'*) continue ;; esac
    n=$((n + 1))
    line=$(echo "$line" | sed "s|/run/con-ng/console/systems|$work/ob|g")
    rc=0
    # shellcheck disable=SC2086  # one argument a word, as the file holds them
    err=$(runu "$ob/ssh" -G $line 2>&1 > /dev/null < /dev/null) || rc=$?
    if [ "$rc" != 0 ] || [ -n "$err" ]; then bad=1; fail "the outbound client, command line $n: exit $rc, '$err'"; fi
done < "$here/../outbound-ssh-argv.txt"
if [ "$n" -lt 6 ]; then fail "only $n command lines in outbound-ssh-argv.txt"
elif [ "$bad" = 0 ]; then ok "the outbound client takes the console service's $n command lines"; fi
if msg=$(runu "$ob/ssh-keygen" -q -t ecdsa -b 384 -m PKCS8 -N "" -C "" -f "$work/ob/k" 2>&1 < /dev/null) &&
        grep -q '^ecdsa-sha2-nistp384 ' "$work/ob/k.pub" && grep -q 'BEGIN PRIVATE[ ]KEY' "$work/ob/k"; then
    ok "the outbound ssh-keygen makes a P-384 key"
else
    fail "the outbound ssh-keygen: $msg"
fi
if strings "$target/usr/sbin/sshd" "$target/usr/libexec/sshd-session" "$target/usr/libexec/sshd-auth" |
        grep -q 'diffie-hellman-group1-sha1'; then
    fail "the unit's own SSH server has the retired algorithms"
else
    ok "the unit's own SSH server has none of the retired algorithms"
fi

# 4b. What post-build.d takes out of the image: a file here for each of its scripts, with the
#     functions and variables above.
for f in "$here"/smoke.d/*.sh; do
    # shellcheck source=/dev/null
    if [ -f "$f" ]; then . "$f"; fi
done

# 5. ARMv4T only, in the whole target tree.
if msg=$(check_elfs "$target"); then
    n=$(find "$target" -type f | while IFS= read -r f; do
            [ "$(head -c 4 "$f" | od -An -c | tr -d ' ')" = '177ELF' ] && echo x; done | wc -l)
    ok "all $n ELF files in the target tree are ARMv4T (or v4)"
else
    printf '%s\n' "$msg" > "$work/bad"
    while IFS= read -r l; do fail "not ARMv4T: $l"; done < "$work/bad"
fi

if [ "$failures" -ne 0 ]; then
    echo "FAIL ($failures)"
    exit 1
fi
echo PASS
