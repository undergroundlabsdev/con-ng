#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check the build output against what the SLC16 hardware and its U-Boot can accept.
# Runs on the build VM.
#
# Usage: tests/test_artifacts.sh OUT_DIR      (OUT_DIR is the Buildroot output directory)
# Prints "ok A<n>" or "FAIL A<n>: <reason>" for each of checks A1-A18; exits non-zero if any failed.
set -u

out=${1:?usage: test_artifacts.sh OUT_DIR}
repo=$(cd "$(dirname "$0")/.." && pwd)
images=$out/images
target=$out/target
ext=$repo/br-external
. "$repo/versions.env"

MAX_UIMAGE=16777216      # a kernel partition (3 or 6) of the card's layout of 2026-12-04: 32768 sectors
# The unpacked kernel must fit that partition as an uncompressed uImage (64-byte header),
# the format the unit starts. (The gzip uImage is no longer one the stock U-Boot can start
# once the kernel unpacks to more than its 8 MiB buffer: handoff 003, finding 9.)
MAX_UNPACKED=16777152
MAX_ROOTFS=67088384      # a root filesystem partition (1 or 5) less its last 4 KiB, the ram-once mark's

failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }
size_of() { stat -c %s "$1" 2>/dev/null || echo 0; }


# A1: a build with temp files on the small RAM disk must refuse to start.
log=$(timeout 30 env TMPDIR=/tmp env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make -C "$repo" build 2>&1)
rc=$?
if [ $rc -ne 0 ] && echo "$log" | grep -q 'TMPDIR must be under /srv/slc16'; then ok A1
else fail A1 "TMPDIR=/tmp make build: exit $rc, expected refusal message"; fi

# A2: a build without enough free disk must refuse to start.
log=$(timeout 30 env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make -C "$repo" build MIN_FREE_GB=999999 2>&1)
rc=$?
if [ $rc -ne 0 ] && echo "$log" | grep -q 'need 999999 GB free on /srv'; then ok A2
else fail A2 "make build MIN_FREE_GB=999999: exit $rc, expected refusal message"; fi

# A3: sources are pinned by hash and the configuration matches versions.env. These are
# read from the configuration Buildroot actually used ($out/.config), not the defconfig:
# Buildroot silently drops a defconfig line it does not recognise.
brconfig=$out/.config
a3=
grep -qs "sha256  *$LINUX_SHA256  *linux-$LINUX_VERSION.tar.xz" "$ext/board/con-ng/patches/linux/linux.hash" ||
    a3="$a3 linux.hash lacks the pinned hash;"
grep -qs "^BR2_LINUX_KERNEL_CUSTOM_TARBALL_LOCATION=.*linux-$LINUX_VERSION.tar.xz" "$brconfig" ||
    a3="$a3 the build does not use linux-$LINUX_VERSION;"
grep -qsx 'BR2_DOWNLOAD_FORCE_CHECK_HASHES=y' "$brconfig" || a3="$a3 hash checking is not forced;"
# Buildroot records the external tree's path, and the patch directory relative to it.
grep -qsx "BR2_EXTERNAL_CON_NG_PATH=\"$ext\"" "$brconfig" ||
    a3="$a3 the build does not use this tree's br-external;"
grep -qsxF 'BR2_GLOBAL_PATCH_DIR="$(BR2_EXTERNAL_CON_NG_PATH)/board/con-ng/patches"' "$brconfig" ||
    a3="$a3 the build does not use this tree's patch and hash directory;"
# Toolchain kernel headers: the kernel's own series, or the bundled series versions.env names.
if [ "$TOOLCHAIN_HEADERS" = as-kernel ]; then
    want_headers=BR2_KERNEL_HEADERS_AS_KERNEL=y
else
    want_headers=BR2_KERNEL_HEADERS_$(echo "$TOOLCHAIN_HEADERS" | tr . _)=y
fi
grep -qsx "$want_headers" "$brconfig" || a3="$a3 the build lacks $want_headers;"
if [ -z "$a3" ]; then ok A3; else fail A3 "$a3"; fi

# A4: both image formats fit the kernel partition.
a4=
for f in uImage uImage-uncompressed; do
    s=$(size_of "$images/$f")
    if [ "$s" -le 0 ] || [ "$s" -gt $MAX_UIMAGE ]; then a4="$a4 $f is $s bytes, must be 1..$MAX_UIMAGE;"; fi
done
if [ -z "$a4" ]; then ok A4; else fail A4 "$a4"; fi

# A5: the image is what U-Boot expects, and unpacks within its buffer.
info=$(python3 -I "$repo/tools/uimage_info.py" "$images/uImage" 2>&1)
field() { echo "$info" | sed -n "s/^$1=//p"; }
a5=
for want in os=linux arch=mips type=kernel comp=gzip load=0x80100000 name=con-ng; do
    echo "$info" | grep -qx "$want" || a5="$a5 want $want;"
done
unpacked=$(field unpacked_size)
if [ -z "$unpacked" ] || [ "$unpacked" -gt $MAX_UNPACKED ]; then a5="$a5 unpacked size '${unpacked:-unknown}' exceeds $MAX_UNPACKED;"; fi
# The uncompressed variant: same kernel, same addresses, no compression.
info_raw=$(python3 -I "$repo/tools/uimage_info.py" "$images/uImage-uncompressed" 2>&1)
for want in os=linux arch=mips type=kernel comp=none load=0x80100000 name=con-ng "entry=$(field entry)" "size=$unpacked"; do
    echo "$info_raw" | grep -qx "$want" || a5="$a5 uncompressed image: want $want;"
done
if [ -z "$a5" ]; then ok A5; else fail A5 "$a5 ($(echo "$info" | head -1))"; fi

# A6: U-Boot unpacks the kernel where it was linked to run, and jumps to its real entry
# point inside the unpacked image. (A kernel option can move the link address: enabling
# crash dumps once moved it to 0x84000000 while the header still said 0x80100000.)
a6=
elf_entry=$(readelf -h "$images/vmlinux" 2>/dev/null | awk '/Entry point address/ { print $NF }')
elf_load=$(readelf -lW "$images/vmlinux" 2>/dev/null | awk '$1 == "LOAD" { print $3; exit }')
hdr_load=$(field load)
hdr_entry=$(field entry)
if [ -z "$elf_entry" ] || [ -z "$elf_load" ] || [ -z "$hdr_load" ] || [ -z "$hdr_entry" ]; then
    a6=" could not read addresses (vmlinux load '$elf_load' entry '$elf_entry', uImage load '$hdr_load' entry '$hdr_entry');"
else
    [ "$(printf '0x%08x' "$elf_load")" = "$hdr_load" ] ||
        a6="$a6 vmlinux is linked at $elf_load but the uImage loads it at $hdr_load;"
    [ "$(printf '0x%08x' "$elf_entry")" = "$hdr_entry" ] ||
        a6="$a6 uImage entry $hdr_entry differs from vmlinux entry $elf_entry;"
    if [ $((hdr_entry)) -lt $((hdr_load)) ] || [ $((hdr_entry)) -ge $((hdr_load + ${unpacked:-0})) ]; then
        a6="$a6 entry $hdr_entry is outside the unpacked image at $hdr_load (+${unpacked:-0} bytes);"
    fi
fi
# Both images must carry exactly this vmlinux, not one left over from an earlier build.
a6tmp=$(mktemp -d)
if mipsel-linux-gnu-objcopy -O binary "$images/vmlinux" "$a6tmp/want.bin" 2>/dev/null; then
    tail -c +65 "$images/uImage" 2>/dev/null | gunzip > "$a6tmp/gz.bin" 2>/dev/null
    cmp -s "$a6tmp/want.bin" "$a6tmp/gz.bin" || a6="$a6 the uImage payload is not this vmlinux;"
    tail -c +65 "$images/uImage-uncompressed" 2>/dev/null | cmp -s "$a6tmp/want.bin" - ||
        a6="$a6 the uncompressed uImage payload is not this vmlinux;"
else
    a6="$a6 could not convert vmlinux to a binary for comparison;"
fi
rm -rf "$a6tmp"
if [ -z "$a6" ]; then ok A6; else fail A6 "$a6"; fi

# A7: the kernel is configured for the Au1500 and built as 32-bit little-endian MIPS.
kconfig=$(ls -d "$out"/build/linux-custom/.config 2>/dev/null | head -1)
a7=
for want in CONFIG_MIPS_ALCHEMY=y CONFIG_CPU_LITTLE_ENDIAN=y CONFIG_CPU_MIPS32_R1=y CONFIG_BLK_DEV_INITRD=y CONFIG_KEXEC=y; do
    grep -qsx "$want" "${kconfig:-/nonexistent}" || a7="$a7 want $want;"
done
# What the SLC16 cannot work without. Trimming the kernel for size can switch one of
# these off as a side effect (turning off PCI once took the Ethernet driver with it).
for want in CONFIG_MIPS_AU1X00_ENET=y CONFIG_PATA_PLATFORM=y CONFIG_BLK_DEV_SD=y \
        CONFIG_SERIAL_8250_CONSOLE=y CONFIG_I2C_GPIO=y CONFIG_RTC_DRV_MAX6900=y \
        CONFIG_SENSORS_AD7414=y CONFIG_EEPROM_AT24=y \
        CONFIG_TMPFS=y CONFIG_DEVTMPFS=y CONFIG_MODULES=y CONFIG_INITRAMFS_COMPRESSION_XZ=y; do
    grep -qsx "$want" "${kconfig:-/nonexistent}" || a7="$a7 want $want;"
done
# Every partition of the card is ext2; either driver mounts it.
grep -qsx -e 'CONFIG_EXT4_FS=y' -e 'CONFIG_EXT2_FS=y' "${kconfig:-/nonexistent}" || a7="$a7 want CONFIG_EXT4_FS=y or CONFIG_EXT2_FS=y;"
# A panic must end in a restart, or the boot loader's fallback needs a person at the unit.
grep -qsx 'CONFIG_PANIC_TIMEOUT=10' "${kconfig:-/nonexistent}" || a7="$a7 want CONFIG_PANIC_TIMEOUT=10;"
# The SSH server's sandbox for the part that talks to the network before login.
grep -qsx 'CONFIG_SECCOMP_FILTER=y' "${kconfig:-/nonexistent}" || a7="$a7 want CONFIG_SECCOMP_FILTER=y;"
# What must stay out (phase 2): the NOR flash is not exposed at all, so nothing can write it;
# no /dev/i2c-N, so the EEPROMs are reached only through their drivers; and the on-chip
# counter must not take the name rtc0 from the MAX6900.
for bad in CONFIG_MTD=y CONFIG_I2C_CHARDEV=y CONFIG_RTC_DRV_AU1XXX=y; do
    grep -qsx "$bad" "${kconfig:-/nonexistent}" && a7="$a7 $bad is on;"
done
# What the console and the first program need. SERIAL_8250_RT288X is the register access the
# Alchemy UARTs use: without it there is no ttyS1 at all. /init is a shell script.
for want in CONFIG_SERIAL_8250_RT288X=y CONFIG_BINFMT_SCRIPT=y CONFIG_BINFMT_ELF=y; do
    grep -qsx "$want" "${kconfig:-/nonexistent}" || a7="$a7 want $want;"
done
# Wanted by the owner (2026-12-02), as long as the image stays inside the limits above.
grep -qsx 'CONFIG_IPV6=y' "${kconfig:-/nonexistent}" || a7="$a7 want CONFIG_IPV6=y;"
# The board is the Lantronix X15, not the Alchemy development boards the base configuration
# defaults to. The early console and timestamps make a first boot readable.
for want in CONFIG_MIPS_X15=y CONFIG_EARLY_PRINTK=y CONFIG_PRINTK_TIME=y; do
    grep -qsx "$want" "${kconfig:-/nonexistent}" || a7="$a7 want $want;"
done
grep -qsx 'CONFIG_MIPS_DB1XXX=y' "${kconfig:-/nonexistent}" && a7="$a7 CONFIG_MIPS_DB1XXX is on;"
grep -qsx 'CONFIG_NETFILTER=y' "${kconfig:-/nonexistent}" && a7="$a7 CONFIG_NETFILTER is on (no firewall wanted);"
hdr=$(readelf -h "$images/vmlinux" 2>/dev/null)
echo "$hdr" | grep -q 'Class: *ELF32' || a7="$a7 vmlinux is not ELF32;"
echo "$hdr" | grep -q 'little endian' || a7="$a7 vmlinux is not little endian;"
echo "$hdr" | grep -q 'Machine: *MIPS' || a7="$a7 vmlinux is not MIPS;"
if [ -z "$a7" ]; then ok A7; else fail A7 "$a7"; fi

# A8: userland is MIPS32 release 1, soft-float, musl: every program and shared library in
# the root filesystem, not only BusyBox. Reports the first file that is not.
bb=$target/bin/busybox
a8=
a8n=0
a8list=$(mktemp)
find "$target" -type f 2>/dev/null > "$a8list"
while IFS= read -r f; do
    hdr=$(readelf -h "$f" 2>/dev/null) || continue          # not an ELF file
    echo "$hdr" | grep -Eq 'Type: +(EXEC|DYN)' || continue   # kernel modules are checked by the kernel build
    a8n=$((a8n + 1))
    flags=$(echo "$hdr" | grep Flags)
    rel=${f#"$target"/}
    if ! echo "$flags" | grep -q 'mips32'; then a8=" $rel is not mips32 ($flags);"; break; fi
    if echo "$flags" | grep -q 'mips32r'; then a8=" $rel targets a later MIPS32 release ($flags);"; break; fi
    if ! readelf -A "$f" 2>/dev/null | grep -Eq 'Tag_GNU_MIPS_ABI_FP: Soft float|FP ABI: Soft float'; then
        a8=" $rel is not soft-float;"; break
    fi
done < "$a8list"
rm -f "$a8list"
[ "$a8n" -gt 0 ] || a8="$a8 no programs found in the root filesystem;"
[ -e "$target/lib/ld-musl-mipsel-sf.so.1" ] || a8="$a8 musl soft-float loader missing;"
if [ -z "$a8" ]; then ok A8; else fail A8 "$a8"; fi

# A9: a userland binary really runs on a MIPS32R1 CPU with no FPU (QEMU's 4Kc).
got=$(timeout 30 qemu-mipsel -cpu 4Kc -L "$target" "$bb" echo con-ng-ok 2>&1)
if [ "$got" = con-ng-ok ]; then ok A9; else fail A9 "busybox under qemu 4Kc said: $got"; fi

# A10: the root filesystem fits partition 5, refuses password logins, has the console,
# and carries the phase 2 starting kit.
a10=
s=$(size_of "$images/rootfs.ext2")
if [ "$s" -le 0 ] || [ "$s" -gt $MAX_ROOTFS ]; then a10="$a10 rootfs.ext2 is $s bytes, must be 1..$MAX_ROOTFS;"; fi
# ...and is not nearly full: the image's size is a build setting, and the build simply
# fails once the content no longer fits. Less than 2 MB free is the time to raise it.
fsstats=$("$out/host/sbin/debugfs" -R stats "$images/rootfs.ext2" 2>/dev/null)
free_kb=$(echo "$fsstats" | awk -F: '/^Free blocks:/ {f=$2} /^Block size:/ {b=$2} END {if (f != "" && b != "") print int(f * b / 1024)}')
if [ -z "$free_kb" ] || [ "$free_kb" -lt 2048 ]; then a10="$a10 rootfs.ext2 has '${free_kb}' kB free, want at least 2048 (raise BR2_TARGET_ROOTFS_EXT2_SIZE);"; fi
# The SSH server is OpenSSH built without OpenSSL (package openssh-lean), not Dropbear, with
# this configuration and nothing else: keys (and the administrators' passwords when the
# switch is on, through the included line console-sync writes), Ed25519 only, AES-256-CTR with
# HMAC-SHA2-256 (no ChaCha20: owner's decision), no forwarding, one session.
files=$(cpio -t --quiet < "$images/rootfs.cpio" 2>/dev/null)
echo "$files" | grep -Eq '(^|/)dropbear' && a10="$a10 dropbear is in the root filesystem;"
for f in usr/sbin/sshd usr/libexec/sshd-session usr/libexec/sshd-auth usr/bin/ssh-keygen etc/init.d/S50sshd; do
    echo "$files" | grep -qx "$f" || a10="$a10 $f is missing;"
done
sshd_config=$(cpio -i --quiet --to-stdout etc/ssh/sshd_config < "$images/rootfs.cpio" 2>/dev/null)
while IFS= read -r line; do
    echo "$sshd_config" | grep -qxF "$line" || a10="$a10 sshd_config lacks '$line';"
done <<EOT
Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /var/run/sshd.pid
PermitRootLogin prohibit-password
Include /run/con-ng/sshd-passwords.conf
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
PubkeyAcceptedAlgorithms ssh-ed25519
HostKeyAlgorithms ssh-ed25519
Include /run/con-ng/sshd-crypto.conf
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256
Ciphers aes256-ctr
MACs hmac-sha2-256-etm@openssh.com
DisableForwarding yes
PermitTunnel no
MaxSessions 1
AllowGroups root wheel
Banner /run/con-ng/notice
PrintMotd no
EOT
# Two Includes only: the lines console-sync writes from the SSH passwords switch and from
# the Crypto panel's choice, the latter before the algorithms' own lines (the first wins).
echo "$sshd_config" | grep -i '^[[:space:]]*Include' | grep -vxF -e 'Include /run/con-ng/sshd-passwords.conf' -e 'Include /run/con-ng/sshd-crypto.conf' | grep -q . &&
    a10="$a10 sshd_config has another Include;"
for c in "$sshd_config" "$(cpio -i --quiet --to-stdout etc/ssh/sshd_config_ports < "$images/rootfs.cpio" 2>/dev/null)"; do
    inc=$(echo "$c" | grep -n '^Include /run/con-ng/sshd-crypto.conf$' | cut -d: -f1)
    kex=$(echo "$c" | grep -n '^KexAlgorithms' | cut -d: -f1)
    [ -n "$inc" ] && [ -n "$kex" ] && [ "$inc" -lt "$kex" ] || a10="$a10 an SSH config does not include the crypto lines before its own;"
done
echo "$sshd_config" | grep -qi 'chacha' && a10="$a10 sshd_config mentions chacha;"
# Development access: one Ed25519 public key for root, without a comment, in a private file
# (not in a public release: check A33).
# The public tree has no key: then there is none to check.
ak=$out/target/root/.ssh/authorized_keys
if ! grep -q '^BR2_CON_NG_PUBLIC_RELEASE=y' "$out/.config" 2>/dev/null && [ -f "$ext/board/con-ng/rootfs-overlay/root/.ssh/authorized_keys" ]; then
    if [ "$(wc -l < "$ak" 2>/dev/null)" != 1 ] || [ "$(awk '{print NF, $1}' "$ak" 2>/dev/null)" != "2 ssh-ed25519" ]; then
        a10="$a10 /root/.ssh/authorized_keys is not one ssh-ed25519 key of two fields;"
    fi
    [ "$(stat -c %a "$ak" 2>/dev/null)" = 600 ] || a10="$a10 authorized_keys is not mode 600;"
fi
[ "$(stat -c %a "$out/target/root/.ssh" 2>/dev/null)" = 700 ] || a10="$a10 /root/.ssh is not mode 700;"
inittab=$(cpio -i --quiet --to-stdout etc/inittab < "$images/rootfs.cpio" 2>/dev/null)
echo "$inittab" | grep -E 'getty' | grep 'ttyS1' | grep -q '9600' || a10="$a10 no getty on ttyS1 at 9600;"
# What phase 2 starts from: the network port comes up by DHCP, and kexec can start a test
# kernel fetched over the network, without another write to the card.
ifaces=$(cpio -i --quiet --to-stdout etc/network/interfaces < "$images/rootfs.cpio" 2>/dev/null)
echo "$ifaces" | grep -qx 'iface eth0 inet dhcp' || a10="$a10 eth0 is not set up for DHCP;"
# ...and at boot, since phase 2: the driver has run on this board since phase 1.
echo "$ifaces" | grep -Eq '^auto .*eth0' || a10="$a10 eth0 does not come up at boot (no auto eth0);"
cpio -t --quiet < "$images/rootfs.cpio" 2>/dev/null | grep -qx 'usr/sbin/kexec' || a10="$a10 kexec is not in the root filesystem;"
# Phase 2: the first program is this tree's /init, which protects bank 1 and chooses the
# root filesystem; the marker that makes a root filesystem "ours" is in every image; the
# tools /init needs are there, and the I2C tools are not.
got=$(cpio -i --quiet --to-stdout init < "$images/rootfs.cpio" 2>/dev/null | sha256sum)
[ "$got" = "$(sha256sum < "$repo/br-external/board/con-ng/rootfs-overlay/init")" ] || a10="$a10 /init is not this tree's;"
[ -x "$out/target/init" ] || a10="$a10 /init is not executable;"
echo "$files" | grep -qx 'usr/lib/con-ng/choose-root' || a10="$a10 choose-root is missing;"
# The updater, and the confirmation of a good boot with its start script.
for f in usr/sbin/con-update usr/lib/con-ng/boot-confirm etc/init.d/S99bootconfirm usr/lib/con-ng/ram-once; do
    [ -x "$out/target/$f" ] || a10="$a10 $f is missing or not executable;"
done
# What kexec is given in place of a device tree (tools/slc-push.sh).
[ -s "$out/target/usr/lib/con-ng/kexec-empty.dtb" ] || a10="$a10 kexec-empty.dtb is missing;"
[ -s "$out/target/etc/con-ng-root" ] || a10="$a10 /etc/con-ng-root is missing or empty;"
# ...and every tool con-update calls (it once relied on stat, which this BusyBox lacks).
for a in blockdev switch_root sha256sum hexdump cmp mktemp mkfifo tee head tail wc cut dd sed grep sync mount umount chroot nc; do
    echo "$files" | grep -Eq "(^|/)$a\$" || a10="$a10 the root filesystem lacks $a;"
done
echo "$files" | grep -Eq '(^|/)i2c(get|set|dump|detect|transfer)$' && a10="$a10 an I2C tool is in the root filesystem;"
if [ -z "$a10" ]; then ok A10; else fail A10 "$a10"; fi

# A11: the output tree was built from this deployed tree: same pins and kernel inputs,
# the pinned kernel version, and the same commit.
a11=
state=$("$repo/tools/build-guard.sh" "$out" 2>&1) || state="refused: $state"
[ "$state" = ok ] || a11="$a11 build inputs are '$state', want 'ok';"
release=$(cat "$out/build/linux-custom/include/config/kernel.release" 2>/dev/null)
case "$release" in
"$LINUX_VERSION"*) ;;
*) a11="$a11 built kernel is '${release:-unknown}', pinned is $LINUX_VERSION;" ;;
esac
if [ -f "$repo/.deployed-commit" ]; then
    [ "$(cat "$images/deployed-commit" 2>/dev/null)" = "$(cat "$repo/.deployed-commit")" ] ||
        a11="$a11 images were made from commit '$(cat "$images/deployed-commit" 2>/dev/null)', deployed is $(cat "$repo/.deployed-commit");"
fi
if [ -z "$a11" ]; then ok A11; else fail A11 "$a11"; fi

# A12: the kernel carries the root filesystem (phase 1 boots to a shell from it), it is the
# very one the checks above inspected, and it lets root log in on the serial console.
a12=
if ! xz -dc "$out/build/linux-custom/usr/initramfs_inc_data" 2>/dev/null | cmp -s - "$images/rootfs.cpio"; then
    a12="$a12 the root filesystem inside the kernel is not images/rootfs.cpio;"
fi
listing=$(cpio -tv --quiet < "$images/rootfs.cpio" 2>/dev/null)
for f in bin/busybox etc/inittab etc/ssh/sshd_config; do
    echo "$listing" | grep -q " $f\$" || a12="$a12 root filesystem lacks $f;"
done
echo "$listing" | grep -Eq '^-..x.* init$' || a12="$a12 /init is missing or not executable;"
echo "$listing" | grep -Eq '^c.* 5, +1 .* dev/console$' || a12="$a12 /dev/console is not in the root filesystem;"
# Root at the console: until 2026-12-03 root had no password and logged in there; since the
# owner's decision it never logs in at a terminal (check A27).
if [ -z "$a12" ]; then ok A12; else fail A12 "$a12"; fi

# A13: this tree's kernel source overlay is in the kernel that was built, file for file.
overlay=$ext/board/con-ng/linux-overlay
a13=
n=0
for f in $(cd "$overlay" 2>/dev/null && find . -type f | LC_ALL=C sort); do
    n=$((n + 1))
    if [ ! -f "$out/build/linux-custom/$f" ]; then a13="${f#./} is missing from the kernel tree;"; break; fi
    if ! cmp -s "$overlay/$f" "$out/build/linux-custom/$f"; then a13="${f#./} differs in the kernel tree;"; break; fi
done
[ "$n" -gt 0 ] || a13="the kernel source overlay is empty;"
if [ -z "$a13" ]; then ok A13; else fail A13 "$a13"; fi

# A14: the kernel image is the X15 kernel: it carries the board's messages and the console
# the board gives it.
a14=
for s in 'Lantronix X15 board' 'X15: firmware command line: ' 'X15: firmware env: ' 'X15: clocks: ' \
        'X15: TLB: replacing the ' 'console=ttyS1,9600' 'X15: kexec: ' \
        'boot count cleared' 'next start: bank ' 'x15-bootrec' 'X15: second port address from eth1addr='; do
    grep -qaF "$s" "$images/vmlinux.bin" 2>/dev/null || a14="$a14 vmlinux.bin lacks '$s';"
done
if [ -z "$a14" ]; then ok A14; else fail A14 "$a14"; fi

# A15: this build's root filesystem boots to a root shell on ttyS1 (as emu, uid 0, which only
# the copy booted here has: tools/emu-login-images.sh). QEMU has no Au1500, so
# this uses a second kernel, built for QEMU's Malta board (make emu-kernel), on an emulated
# MIPS32 release 1 CPU with no FPU. Every boot-log check must pass except the three that
# need the real board: U-Boot's line (B1) and the two X15 board messages (B3, B4).
emu=/srv/slc16/emu/linux-$LINUX_VERSION
a15=
if [ ! -f "$emu/vmlinux" ]; then
    a15=" no emulation kernel at $emu/vmlinux (run: make emu-kernel);"
else
    emu_release=$(cat "$emu/include/config/kernel.release" 2>/dev/null)
    emu_log=$out/emu-boot.log
    # A copy with an emu console login: the image lets root in nowhere (check A27).
    mkdir -p "$out/emu-login"
    if sh "$repo/tools/emu-login-images.sh" "$images" "$out/emu-login" "$out/host/sbin/debugfs" > "$out/emu-login/make.log" 2>&1 &&
            python3 -I "$repo/tools/emu-boot.py" "$emu/vmlinux" "$out/emu-login/emu-rootfs.cpio" "$emu_log" --user emu > /dev/null 2>&1; then
        failing=$(python3 -I "$repo/tools/check-boot-log.py" "$emu_log" "$emu_release" |
            sed -n 's/^FAIL \(B[0-9]*\):.*/\1/p' | tr '\n' ' ')
        [ "$failing" = "B1 B3 B4 " ] ||
            a15=" in emulation these boot checks failed: ${failing:-none }(exactly B1 B3 B4 are expected); log: $emu_log;"
        # With no disk attached, /init must say so and stay in RAM.
        grep -aq 'init: root filesystem: ram:no-card' "$emu_log" ||
            a15="$a15 /init did not report 'ram:no-card' with no disk; log: $emu_log;"
    else
        a15=" the root filesystem did not give a root shell in emulation; log: $emu_log;"
    fi
fi
if [ -z "$a15" ]; then ok A15; else fail A15 "$a15"; fi

# A16: the kernel's own TLB clean-up, taken from the kernel that was built and run on a
# simulated Au1500 TLB holding what U-Boot leaves on the SLC16 (recorded on the hardware),
# finishes without a machine check once the X15 board code has rewritten the TLB; and
# without that it stops as the first boot on the hardware did.
a16_log=$out/tlb-uniquify-sim.log
if (cd "$repo" && sh tests/test_tlb_uniquify_sim.sh "$out/build/linux-custom") > "$a16_log" 2>&1; then
    ok A16
else
    fail A16 "$(grep -m1 -E 'FAIL|test_tlb_uniquify_sim|error' "$a16_log" || echo 'the simulation did not run'); log: $a16_log"
fi

# A17: the whole userland on an emulated card with the real card's partition layout: stay in
# RAM beside a vendor-like system, keep bank 1 read-only, install the root filesystem and the
# kernel with con-update, log in over SSH, restart into the installed system, and come up
# in RAM again when asked (tests/emu_card_scenario.sh).
a17=
if [ ! -f "$emu/vmlinux" ]; then
    a17=" no emulation kernel at $emu/vmlinux (run: make emu-kernel);"
else
    scen_log=$out/emu-card-scenario.log
    if sh "$repo/tests/emu_card_scenario.sh" "$out" "$emu/vmlinux" "$out/emu-card" > "$scen_log" 2>&1 &&
            [ "$(tail -1 "$scen_log")" = "scenario ok" ]; then
        :
    else
        a17=" $(tail -2 "$scen_log" | tr '\n' ' '); log: $scen_log;"
    fi
fi
if [ -z "$a17" ]; then ok A17; else fail A17 "$a17"; fi

# A18: the OpenSSH source is the one Buildroot pins (same tarball, same hash), and the
# server that was built is that version, without OpenSSL.
a18=
br_hash=$(grep -F "openssh-10.6p2.tar.gz" /srv/slc16/buildroot-"$BUILDROOT_VERSION"/package/openssh/openssh.hash 2>/dev/null)
our_hash=$(grep -F "openssh-10.6p2.tar.gz" "$repo/br-external/package/openssh-lean/openssh-lean.hash" 2>/dev/null)
[ -n "$br_hash" ] && [ "$br_hash" = "$our_hash" ] || a18="$a18 openssh-lean.hash does not carry Buildroot's hash line for openssh-10.6p2.tar.gz;"
sshd_strings=$(strings "$out/target/usr/sbin/sshd" 2>/dev/null)
echo "$sshd_strings" | grep -q 'OpenSSH_10\.6p2' || a18="$a18 sshd is not OpenSSH_10.6p2;"
# Its version text says so, and none of its programs loads a crypto or compression library.
echo "$sshd_strings" | grep -q 'without OpenSSL' || a18="$a18 sshd does not say 'without OpenSSL';"
for f in usr/sbin/sshd usr/libexec/sshd-session usr/libexec/sshd-auth usr/bin/ssh-keygen; do
    readelf -d "$out/target/$f" 2>/dev/null | grep NEEDED | grep -Eq 'libcrypto|libssl|libz' &&
        a18="$a18 $f loads a crypto or compression library;"
done
if [ -z "$a18" ]; then ok A18; else fail A18 "$a18"; fi

# A19: the FPGA loader is in the root filesystem as one static MIPS program that runs on
# this CPU and knows its commands, and the kernel has what it needs: its own JTAG driver
# for the chip's lines, which also keeps the FPGA's state. There is no /dev/mem.
a19=
fpga=$target/usr/sbin/slc-fpga
if [ ! -x "$fpga" ]; then
    a19=" no usr/sbin/slc-fpga;"
else
    readelf -h "$fpga" 2>/dev/null | grep -q 'Machine:.*MIPS' || a19="$a19 not a MIPS program;"
    readelf -h "$fpga" 2>/dev/null | grep -q "Data:.*little endian" || a19="$a19 not little-endian;"
    readelf -l "$fpga" 2>/dev/null | grep -q 'INTERP\|DYNAMIC' && a19="$a19 not statically linked;"
    rc=0; timeout 30 qemu-mipsel -cpu 4Kc "$fpga" > /dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || a19="$a19 without a command it exits $rc, not 2;"
    rc=0; got=$(timeout 30 qemu-mipsel -cpu 4Kc "$fpga" load /nonexistent 2>&1) || rc=$?
    [ "$rc" = 1 ] && [ "$got" = "slc-fpga: cannot read /nonexistent" ] ||
        a19="$a19 'load /nonexistent' exits $rc and says: $got;"
fi
grep -qsx "CONFIG_DEVMEM=y" "${kconfig:-/nonexistent}" && a19="$a19 /dev/mem is in the kernel;"
# The JTAG lines belong to the kernel's X15 JTAG driver.
ktree=$(dirname "${kconfig:-/nonexistent/.config}")
[ -f "$ktree/arch/mips/alchemy/x15-jtag.o" ] || a19="$a19 the kernel was built without x15-jtag.c;"
grep -qs ' x15_jtag_run$' "$ktree/System.map" || a19="$a19 x15_jtag_run is not in the kernel;"
grep -qs ' dev_attr_fpga_online$' "$ktree/System.map" || a19="$a19 the kernel does not keep the FPGA state (fpga_online);"
if [ -z "$a19" ]; then ok A19; else fail A19 "$a19"; fi

# A20: the serial driver for the FPGA's 16 ports is built into the kernel (ttyM0-ttyM15).
a20=
[ -f "$ktree/arch/mips/alchemy/x15-serial.o" ] || a20="$a20 the kernel was built without x15-serial.c;"
grep -qs ' x15_serial_service$' "$ktree/System.map" || a20="$a20 x15_serial_service is not in the kernel;"
grep -qsx "CONFIG_SERIAL_CORE=y" "${kconfig:-/nonexistent}" || a20="$a20 want CONFIG_SERIAL_CORE=y;"
# ...and the port test program is in the image: static, runs on this CPU, knows its usage.
pt=$target/usr/sbin/slc-porttest
if [ ! -x "$pt" ]; then
    a20="$a20 no usr/sbin/slc-porttest;"
else
    readelf -l "$pt" 2>/dev/null | grep -q 'INTERP\|DYNAMIC' && a20="$a20 slc-porttest is not statically linked;"
    rc=0; timeout 30 qemu-mipsel -cpu 4Kc "$pt" > /dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || a20="$a20 slc-porttest without arguments exits $rc, not 2;"
    rc=0; got=$(timeout 30 qemu-mipsel -cpu 4Kc "$pt" -n 10 /nonexistent 2>&1 | tail -n 1) || rc=$?
    [ "$got" = FAIL ] || a20="$a20 slc-porttest on a missing device says: $got;"
fi
if [ -z "$a20" ]; then ok A20; else fail A20 "$a20"; fi

# A21: the console service is in the card's root filesystem: two static MIPS32 programs that
# run on this CPU, built for soft float in FIPS 140 mode with the certified module (v1.0.0),
# and they are not in the kernel's copy of the system (no room there).
a21=
ext2=$images/rootfs.ext2
in_ext2() { "$out/host/sbin/debugfs" -R "stat $1" "$ext2" 2>/dev/null | grep -q '^Inode:'; }
for p in usr/sbin/con-consoled usr/bin/con-attach; do
    f=$target/$p
    if [ ! -x "$f" ]; then a21="$a21 no $p;"; continue; fi
    readelf -h "$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a21="$a21 $p is not a MIPS program;"
    readelf -h "$f" 2>/dev/null | grep -q 'Data:.*little endian' || a21="$a21 $p is not little-endian;"
    readelf -l "$f" 2>/dev/null | grep -q 'INTERP\|DYNAMIC' && a21="$a21 $p is not statically linked;"
    info=$("$out/host/bin/go" version -m "$f" 2>/dev/null)
    for want in 'GOARCH=mipsle' 'GOMIPS=softfloat' 'GOFIPS140=v1.0.0' 'CGO_ENABLED=0'; do
        echo "$info" | grep -q "build[[:space:]]*$want" || a21="$a21 $p was not built with $want;"
    done
    echo "$info" | grep -q 'DefaultGODEBUG=.*fips140=on' || a21="$a21 $p is not in FIPS 140 mode;"
    in_ext2 "/$p" || a21="$a21 $p is not in rootfs.ext2;"
    echo "$files" | grep -qx "$p" && a21="$a21 $p is in the kernel's copy;"
done
for p in usr/sbin/con-consoled usr/bin/con-attach; do
    rc=0; timeout 60 qemu-mipsel -cpu 4Kc "$target/$p" > /dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || a21="$a21 $p without arguments exits $rc under qemu-mipsel -cpu 4Kc, not 2;"
done
[ -x "$target/usr/sbin/con-users" ] || a21="$a21 no usr/sbin/con-users;"
[ -x "$target/etc/init.d/S70console" ] || a21="$a21 no etc/init.d/S70console;"
[ -x "$target/usr/lib/con-ng/console-state" ] || a21="$a21 no usr/lib/con-ng/console-state;"
in_ext2 /var/lib/con-ng || a21="$a21 no /var/lib/con-ng (the state's mount point);"
if [ -z "$a21" ]; then ok A21; else fail A21 "$a21"; fi

# A22: SSH to the device ports: inetd gives TCP 3001 to 3016 each an SSH server, through the
# gate that holds them to 32 connections at once, that takes keys only from the group
# console within 15 s and runs con-attach and nothing else, with the crypto of the unit's
# own SSH server (no ChaCha20).
a22=
inetd_conf=$(cat "$target/etc/inetd.conf" 2>/dev/null)
n=1
while [ $n -le 16 ]; do
    want=$(printf '%d\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate %d' $((3000 + n)) "$n")
    echo "$inetd_conf" | grep -qxF "$want" || a22="$a22 inetd.conf lacks port $((3000 + n));"
    n=$((n + 1))
done
[ "$(echo "$inetd_conf" | grep -vc '^#')" = 16 ] || a22="$a22 inetd.conf has other services;"
[ -x "$target/usr/lib/con-ng/ssh-gate" ] || a22="$a22 no ssh-gate;"
[ -x "$target/usr/lib/con-ng/console-sync" ] || a22="$a22 no console-sync (the users would not reach SSH);"
[ -x "$target/usr/sbin/con-net" ] || a22="$a22 no con-net;"
grep -q 'exec "$sshd" -i -f /etc/ssh/sshd_config_ports -o "$pw" -o "ForceCommand /usr/bin/con-attach $port"' "$target/usr/lib/con-ng/ssh-gate" 2>/dev/null || a22="$a22 ssh-gate does not start the ports' sshd on its device port, with the passwords switch;"
pc=$(cat "$target/etc/ssh/sshd_config_ports" 2>/dev/null)
while IFS= read -r line; do
    echo "$pc" | grep -qxF "$line" || a22="$a22 sshd_config_ports lacks '$line';"
done <<EOT
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile /run/con-ng/accounts/keys/%u
AllowGroups console
PermitRootLogin no
PasswordAuthentication yes
PermitEmptyPasswords no
KbdInteractiveAuthentication no
PubkeyAcceptedAlgorithms ssh-ed25519
Ciphers aes256-ctr
MACs hmac-sha2-256-etm@openssh.com
DisableForwarding yes
PermitTunnel no
PermitUserRC no
ForceCommand /usr/bin/con-attach -ssh
LoginGraceTime 15
Banner /run/con-ng/notice
PrintMotd no
EOT
echo "$pc" | grep -qi 'chacha' && a22="$a22 sshd_config_ports mentions chacha;"
echo "$pc" | grep -i '^[[:space:]]*Include' | grep -vqxF 'Include /run/con-ng/sshd-crypto.conf' && a22="$a22 sshd_config_ports has an Include other than the crypto lines;"
if [ -z "$a22" ]; then ok A22; else fail A22 "$a22"; fi

# A23: the account files are links into /etc/accounts (in both images), where the console
# service's users are laid over them at start; the unit's own accounts are kept in
# /usr/share/con-ng/accounts-base; the service's account can open the ports (group dialout).
a23=
cpio_list=$(cpio -tv --quiet < "$images/rootfs.cpio" 2>/dev/null)
for f in passwd group shadow; do
    echo "$cpio_list" | grep -q " etc/$f -> accounts/$f\$" || a23="$a23 the kernel's copy: etc/$f is not a link to accounts/$f;"
    "$out/host/sbin/debugfs" -R "stat /etc/$f" "$ext2" 2>/dev/null | grep -q "link dest: \"accounts/$f\"" ||
        a23="$a23 rootfs.ext2: /etc/$f is not a link to accounts/$f;"
    in_ext2 "/usr/share/con-ng/accounts-base/$f" || a23="$a23 no accounts-base/$f;"
done
grp=$("$out/host/sbin/debugfs" -R "cat /etc/accounts/group" "$ext2" 2>/dev/null)
echo "$grp" | grep -Eq '^dialout:x:18:(.*,)?consoled(,|$)' || a23="$a23 consoled is not in group dialout;"
echo "$grp" | grep -q '^console:x:' || a23="$a23 no group console;"
"$out/host/sbin/debugfs" -R "cat /etc/accounts/passwd" "$ext2" 2>/dev/null | grep -q '^consoled:x:[0-9]*:[0-9]*:.*:/bin/false$' ||
    a23="$a23 no locked account consoled;"
if [ -z "$a23" ]; then ok A23; else fail A23 "$a23"; fi

# A24: the kernel has the loop device the state filesystem is reached through.
a24=
grep -qsx "CONFIG_BLK_DEV_LOOP=y" "${kconfig:-/nonexistent}" || a24="$a24 want CONFIG_BLK_DEV_LOOP=y;"
if [ -z "$a24" ]; then ok A24; else fail A24 "$a24"; fi

# A25: the system's own upkeep: e2fsck (the state filesystem and the log card are checked
# before they are mounted) and ntpd (the clock) in the card's root filesystem; e2fsprogs and
# the libraries it brings are not in the kernel's copy (no room there); con-reset is there.
a25=
efsck=
for p in /sbin/e2fsck /usr/sbin/e2fsck; do in_ext2 "$p" && efsck=$p; done
[ -n "$efsck" ] || a25="$a25 no e2fsck in rootfs.ext2;"
for f in e2fsck mke2fs libext2fs.so; do
    echo "$cpio_list" | grep -q "/$f" || a25="$a25 the kernel's copy (the rescue system) has no $f;"
done
in_ext2 /usr/sbin/ntpd || in_ext2 /sbin/ntpd || a25="$a25 no ntpd;"
[ -x "$target/usr/sbin/con-reset" ] || a25="$a25 no con-reset;"
[ -x "$target/usr/sbin/con-logcard" ] || a25="$a25 no con-logcard;"
if [ -z "$a25" ]; then ok A25; else fail A25 "$a25"; fi

# A26: the PC-card slot: PCI in the kernel; the PC-card drivers (yenta_socket, pata_pcmcia)
# as modules on the card's root filesystem, not in the kernel's copy.
a26=
grep -qsx "CONFIG_PCI=y" "${kconfig:-/nonexistent}" || a26="$a26 want CONFIG_PCI=y;"
for m in yenta_socket.ko pata_pcmcia.ko pcmcia.ko pcmcia_core.ko; do
    find "$target/lib/modules" -name "$m" 2>/dev/null | grep -q . || a26="$a26 no $m in the root filesystem;"
done
echo "$cpio_list" | grep -q 'lib/modules' && a26="$a26 the kernel's copy has modules;"
# The bridge's setup (both sockets' interrupts tied) runs from the board, not as a PCI fixup:
# fixups need CONFIG_PCI_QUIRKS, which is off.
grep -q ' x15_ti1520_init$' "$ktree/System.map" 2>/dev/null || a26="$a26 the kernel does not set up the PCI1520;"
if [ -z "$a26" ]; then ok A26; else fail A26 "$a26"; fi

# A37: the Au1500's own USB host (handoff 007: every X15 has it; the USB models 49-97 bring it
# out to a socket): Linux's Alchemy code registers it (ohci-platform), and its drivers and USB
# storage are modules on the card's root filesystem, as the PC-card drivers are; none in the
# kernel image.
a37=
for c in CONFIG_USB_SUPPORT=y CONFIG_USB=m CONFIG_USB_OHCI_HCD=m CONFIG_USB_OHCI_HCD_PLATFORM=m CONFIG_USB_STORAGE=m; do
    grep -qsx "$c" "${kconfig:-/nonexistent}" || a37="$a37 want $c;"
done
for m in usbcore.ko ohci-hcd.ko ohci-platform.ko usb-storage.ko; do
    find "$target/lib/modules" -name "$m" 2>/dev/null | grep -q . || a37="$a37 no $m in the root filesystem;"
done
if [ -z "$a37" ]; then ok A37; else fail A37 "$a37"; fi

# A38: this tree's own packages were built from this tree's sources. Buildroot copies a local
# package's sources once and does not notice later changes (test7 went out with the web
# service of test6's build: no logo). The copy in each package's build directory must equal
# the source tree, file for file (files the build made beside them aside).
a38=
src=$(cd "$(dirname "$0")/.." && pwd)
for pkg in con-ng-console:console con-ng-fpga:br-external/package/con-ng-fpga/src \
    con-ng-pam:br-external/package/con-ng-pam/src con-ng-porttest:br-external/package/con-ng-porttest/src; do
    name=${pkg%%:*} dir=$src/${pkg#*:}
    built=$(ls -d "$out/build/$name"-* 2>/dev/null | head -1)
    [ -n "$built" ] || { a38="$a38 $name not built;"; continue; }
    d=$(diff -rq "$dir" "$built" 2>/dev/null | grep -v "^Only in $built" | head -3 | tr '\n' ' ')
    [ -z "$d" ] || a38="$a38 $name was built from other sources: $d;"
done
if [ -z "$a38" ]; then ok A38; else fail A38 "$a38"; fi

# A27: the superuser: doas in the card's root filesystem, setuid root, letting the group
# wheel (the administrators) become root, and its config root's and written by root alone;
# neither in the kernel's copy (the rescue system has no users). The unit's own SSH (port
# 22) takes root and wheel, with keys only, the administrators' keys from the accounts.
a27=
stat_of() { "$out/host/sbin/debugfs" -R "stat $1" "$ext2" 2>/dev/null; }
stat_of /usr/bin/doas | grep -Eq 'Mode: +04755' || a27="$a27 /usr/bin/doas is not setuid 4755;"
stat_of /usr/bin/doas | grep -Eq 'User: +0 +Group: +0' || a27="$a27 /usr/bin/doas is not root's;"
stat_of /etc/doas.conf | grep -Eq 'Mode: +0[0-7][04][04]' || a27="$a27 /etc/doas.conf can be written by others;"
stat_of /etc/doas.conf | grep -Eq 'User: +0 +Group: +0' || a27="$a27 /etc/doas.conf is not root's;"
"$out/host/sbin/debugfs" -R "cat /etc/doas.conf" "$ext2" 2>/dev/null | grep -qx 'permit :wheel' ||
    a27="$a27 doas.conf does not let wheel become root;"
echo "$cpio_list" | grep -q '/usr/bin/doas$' && a27="$a27 the kernel's copy has doas;"
sshd22=$("$out/host/sbin/debugfs" -R "cat /etc/ssh/sshd_config" "$ext2" 2>/dev/null)
echo "$sshd22" | grep -qx 'AllowGroups root wheel' || a27="$a27 port 22 does not take wheel;"
echo "$sshd22" | grep -qx 'PasswordAuthentication no' || a27="$a27 port 22 takes passwords without the switch;"
echo "$sshd22" | grep -qx 'PermitRootLogin prohibit-password' || a27="$a27 root may use a password on port 22;"
echo "$sshd22" | grep -q '^AuthorizedKeysFile .*/run/con-ng/accounts/keys/%u' || a27="$a27 port 22 has no administrators' keys;"
# Root never logs in at the unit's console port (owner, 2026-12-03): /etc/securetty names
# no terminal (BusyBox login takes a missing or empty one as "every terminal"), in both
# images. Both images' own accounts (in force until the users are written out at start, or
# if the state cannot be reached) take no password for root.
for img in ext2 cpio; do
    if [ $img = ext2 ]; then
        st=$("$out/host/sbin/debugfs" -R "cat /etc/securetty" "$ext2" 2>/dev/null)
        sh_=$("$out/host/sbin/debugfs" -R "cat /etc/accounts/shadow" "$ext2" 2>/dev/null)
    else
        st=$(cpio -i --quiet --to-stdout etc/securetty < "$images/rootfs.cpio" 2>/dev/null)
        sh_=$(cpio -i --quiet --to-stdout etc/accounts/shadow < "$images/rootfs.cpio" 2>/dev/null)
    fi
    words=$(echo "$st" | grep -v '^[[:space:]]*#' | grep -c '[^[:space:]]')
    [ "$words" -ge 1 ] || a27="$a27 $img: /etc/securetty is missing or empty (root may log in anywhere);"
    echo "$st" | grep -v '^[[:space:]]*#' | grep -Eq 'tty|console' && a27="$a27 $img: /etc/securetty names a terminal;"
    echo "$sh_" | grep -q '^root:\*:' || a27="$a27 $img: its own shadow lets root in without a password;"
done
"$out/host/sbin/debugfs" -R "cat /usr/lib/con-ng/ports-shell" "$ext2" 2>/dev/null | grep -q 'con-attach' ||
    a27="$a27 no ports-shell;"
if [ -z "$a27" ]; then ok A27; else fail A27 "$a27"; fi

# A28: the front panel: its driver is in the kernel (/dev/x15-panel), and the program that
# drives it is the console service's (con-consoled panel, started by S70console).
a28=
smap=$ktree/System.map
grep -q ' x15_panel_probe$' "$smap" 2>/dev/null || a28="$a28 the kernel has no front panel driver;"
grep -q ' x15_panel_init$' "$smap" 2>/dev/null || a28="$a28 the kernel has no front panel core;"
"$out/host/sbin/debugfs" -R "cat /etc/init.d/S70console" "$ext2" 2>/dev/null | grep -q -- '-panel-dev .* panel' ||
    a28="$a28 S70console does not start the panel;"
if [ -z "$a28" ]; then ok A28; else fail A28 "$a28"; fi

# A29: the login notice and the prompt (owner, 2026-12-03): the console port's login prints
# the notice root keeps (/etc/motd links to it; SSH sends it as its Banner, checked in A10
# and A22), and a login shell's prompt names the unit.
a29=
[ "$(readlink "$target/etc/motd" 2>/dev/null)" = /run/con-ng/notice ] || a29="$a29 /etc/motd is not a link to /run/con-ng/notice;"
grep -qF "PS1='\\u@\\h:\\w\\$ '" "$target/etc/profile.d/prompt.sh" 2>/dev/null || a29="$a29 the prompt does not name the host;"
grep -q 'login_notice' "$target/usr/lib/con-ng/console-sync" 2>/dev/null || a29="$a29 console-sync does not copy the notice;"
if [ -z "$a29" ]; then ok A29; else fail A29 "$a29"; fi

# A30: the web UI's certificate from acme.sh on another machine (owner, 2026-12-03):
# con-cert, administrators may run its install and show without a password (doas), and
# the deploy hook kept on the unit for reference.
a30=
[ -x "$target/usr/sbin/con-cert" ] || a30="$a30 no con-cert;"
[ -s "$target/usr/share/con-ng/acme/conng.sh" ] || a30="$a30 no copy of the acme.sh hook;"
dc=$("$out/host/sbin/debugfs" -R "cat /etc/doas.conf" "$ext2" 2>/dev/null)
for l in 'permit nopass :wheel cmd /usr/sbin/con-cert args install' 'permit nopass :wheel cmd /usr/sbin/con-cert args show'; do
    echo "$dc" | grep -qxF "$l" || a30="$a30 doas.conf lacks '$l';"
done
echo "$dc" | grep -v '^#' | grep 'nopass' | grep -vq 'cmd /usr/sbin/\(con\|slc\)-cert args \(install\|show\)$' && a30="$a30 doas.conf takes no password for something else;"
if [ -z "$a30" ]; then ok A30; else fail A30 "$a30"; fi

# A34: the Crypto panel's choice reaches the SSH servers (console-sync) and con-crypto puts
# the defaults back from the serial console (owner, 2026-12-04).
a34=
[ -x "$target/usr/sbin/con-crypto" ] || a34="$a34 no con-crypto;"
grep -q '^    ssh_crypto$' "$target/usr/lib/con-ng/console-sync" 2>/dev/null || a34="$a34 console-sync does not write the SSH crypto lines;"
if [ -z "$a34" ]; then ok A34; else fail A34 "$a34"; fi

# A35: SSH's passwords through PAM (owner, 2026-12-04: TACACS+/RADIUS for SSH too): the
# module where libpam looks for modules (compiled into it), a pam.d/sshd that uses it
# alone; and PAM files for the two other programs that use PAM once it is built in, doas
# and the serial console's login, with the unit's own passwords (pam_unix), which is there.
a35=
mdir=$(strings "$target"/usr/lib/libpam.so* 2>/dev/null | grep -m1 '^/.*/security/$')
[ -n "$mdir" ] || a35="$a35 libpam's module directory not found;"
for m in pam_slc.so pam_unix.so pam_securetty.so; do
    [ -f "$target${mdir:-/usr/lib/security/}$m" ] || a35="$a35 no $m in ${mdir:-?};"
done
pd=$(cat "$target/etc/pam.d/sshd" 2>/dev/null)
for l in 'auth     required pam_slc.so' 'account  required pam_slc.so' 'session  required pam_slc.so' 'password required pam_slc.so'; do
    echo "$pd" | grep -qxF "$l" || a35="$a35 pam.d/sshd lacks '$l';"
done
echo "$pd" | grep -v '^#' | grep -v 'pam_slc.so' | grep -q . && a35="$a35 pam.d/sshd uses another module;"
for f in doas login; do
    pf=$(cat "$target/etc/pam.d/$f" 2>/dev/null)
    for t in auth account session; do
        echo "$pf" | grep -Eq "^$t +required +pam_unix.so" || a35="$a35 pam.d/$f lacks '$t required pam_unix.so';"
    done
    echo "$pf" | grep -v '^#' | grep -v 'pam_unix.so' | grep -v '^auth *required *pam_securetty.so$' | grep -q . && a35="$a35 pam.d/$f uses another module;"
    echo "$pf" | grep -q 'nullok' && a35="$a35 pam.d/$f takes empty passwords (nullok);"
done
# BusyBox login leaves /etc/securetty to PAM once PAM is built in: pam_securetty, first.
[ "$(grep -v '^#' "$target/etc/pam.d/login" 2>/dev/null | head -1 | tr -s ' ')" = "auth required pam_securetty.so" ] ||
    a35="$a35 pam.d/login does not check /etc/securetty first (root at the console port);"
grep -qxF 'UsePAM yes' "$target/etc/ssh/sshd_config_ports" 2>/dev/null || a35="$a35 the device ports' SSH does not use PAM;"
if [ -z "$a35" ]; then ok A35; else fail A35 "$a35"; fi

# A36: the old name is gone (owner, 2026-12-05: slc16 became slc-ng, since con-ng). Nothing in the system,
# its copy in the kernel or the kernel names slc16, but the four names kept for cards
# installed before the rename: the old system marker, the old state and log card labels, the
# log card's old settings folder.
a36=
for f in "$images/rootfs.ext2" "$images/rootfs.cpio" "$images/vmlinux"; do
    left=$(grep -a -o 'slc16[A-Za-z0-9_.-]*' "$f" 2>/dev/null | sort -u | grep -v -x 'slc16-root\|slc16-state\|slc16-logs\|slc16-settings' | head -5 | tr '\n' ' ')
    [ -z "$left" ] || a36="$a36 $(basename "$f") names: $left;"
done
if [ -z "$a36" ]; then ok A36; else fail A36 "$a36"; fi

# A39: the second rename (owner, 2026-12-06: slc-ng became con-ng). No slc-ng in the system,
# its copy in the kernel or the kernel, but the names kept for what was installed as slc-ng
# (to 0.1.0-test10): the marker, the state and log card labels, the log card's settings
# folder. What was installed keeps working: the old markers beside the new one (an older
# system's update takes this one by them), the old commands as links to the new ones, and
# the acme.sh hook already copied to people's machines (it runs slc-cert) still allowed.
a39=
for f in "$images/rootfs.ext2" "$images/rootfs.cpio" "$images/vmlinux"; do
    left=$(grep -a -o 'slc-ng[A-Za-z0-9_.-]*' "$f" 2>/dev/null | sort -u | grep -v -x 'slc-ng-root\|slc-ng-state\|slc-ng-logs\|slc-ng-settings' | head -5 | tr '\n' ' ')
    [ -z "$left" ] || a39="$a39 $(basename "$f") names: $left;"
done
for m in slc-ng-root slc16-root; do
    cmp -s "$target/etc/con-ng-root" "$target/etc/$m" || a39="$a39 /etc/$m is not the marker's copy;"
done
for c in update net users cert crypto logcard reset settings consoled; do
    [ "$(readlink "$target/usr/sbin/slc-$c" 2>/dev/null)" = "con-$c" ] || a39="$a39 /usr/sbin/slc-$c is not a link to con-$c;"
done
[ "$(readlink "$target/usr/bin/slc-attach" 2>/dev/null)" = con-attach ] || a39="$a39 /usr/bin/slc-attach is not a link to con-attach;"
for a in install show; do
    grep -qx "permit nopass :wheel cmd /usr/sbin/slc-cert args $a" "$target/etc/doas.conf" 2>/dev/null || a39="$a39 doas.conf does not allow the old hook's slc-cert $a;"
done
if [ -z "$a39" ]; then ok A39; else fail A39 "$a39"; fi

# A40: the accounts' numbers are those every installed unit has (its files on the state and
# the log card are owned by them): sshd 100, group sshd 101; consoled 101, group console 102.
# Left to Buildroot they follow the packages' order (0.1.0-test11's first build swapped them).
a40=
pw=$("$out/host/sbin/debugfs" -R "cat /usr/share/con-ng/accounts-base/passwd" "$ext2" 2>/dev/null)
gr=$("$out/host/sbin/debugfs" -R "cat /usr/share/con-ng/accounts-base/group" "$ext2" 2>/dev/null)
for u in sshd:100:101 consoled:101:102; do
    echo "$pw" | cut -d: -f1,3,4 | grep -qx "$u" || a40="$a40 passwd: want $u, have $(echo "$pw" | grep "^${u%%:*}:" | cut -d: -f1,3,4);"
done
for g in sshd:101 console:102; do
    echo "$gr" | cut -d: -f1,3 | grep -qx "$g" || a40="$a40 group: want $g, have $(echo "$gr" | grep "^${g%%:*}:" | cut -d: -f1,3);"
done
if [ -z "$a40" ]; then ok A40; else fail A40 "$a40"; fi

# A41: the unit's link to mothership. con-uplink is a static MIPS32 program built WITHOUT Go's
# FIPS mode (GOFIPS140 off, which Go does not record; fips140=off in its default GODEBUG: the frozen FIPS module has no
# ML-DSA), beside con-consoled, which stays in FIPS mode with the certified module. The Go
# that built them has the patch that lets Config.CipherSuites choose the TLS 1.3 suites
# (the link's only suite is AES-256-GCM). con-mothership is there for administrators.
a41=
f=$target/usr/bin/con-uplink
if [ ! -x "$f" ]; then
    a41="$a41 no usr/bin/con-uplink;"
else
    readelf -h "$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a41="$a41 con-uplink is not a MIPS program;"
    readelf -l "$f" 2>/dev/null | grep -q 'INTERP\|DYNAMIC' && a41="$a41 con-uplink is not statically linked;"
    info=$("$out/host/bin/go" version -m "$f" 2>/dev/null)
    for want in 'GOARCH=mipsle' 'GOMIPS=softfloat' 'CGO_ENABLED=0'; do
        echo "$info" | grep -q "build[[:space:]]*$want" || a41="$a41 con-uplink was not built with $want;"
    done
    # Go records no GOFIPS140 setting when it is off (the default): refuse any other value.
    echo "$info" | grep -E "build[[:space:]]*GOFIPS140=" | grep -qv 'GOFIPS140=off' && a41="$a41 con-uplink was built with a GOFIPS140 other than off;"
    echo "$info" | grep -q 'DefaultGODEBUG=.*fips140=off' || a41="$a41 con-uplink does not have fips140=off in its default GODEBUG;"
    in_ext2 /usr/bin/con-uplink || a41="$a41 con-uplink is not in rootfs.ext2;"
    echo "$files" | grep -qx usr/bin/con-uplink && a41="$a41 con-uplink is in the kernel's copy;"
fi
"$out/host/bin/go" version -m "$target/usr/sbin/con-consoled" 2>/dev/null | grep -q "build[[:space:]]*GOFIPS140=v1.0.0" ||
    a41="$a41 con-consoled was not built with GOFIPS140=v1.0.0;"
goroot=$("$out/host/bin/go" env GOROOT 2>/dev/null)
grep -q 'tls13CipherSuites' "$goroot/src/crypto/tls/common.go" 2>/dev/null ||
    a41="$a41 the host Go's crypto/tls lacks tls13CipherSuites (the TLS 1.3 suites from Config.CipherSuites);"
[ -x "$target/usr/sbin/con-mothership" ] || a41="$a41 no usr/sbin/con-mothership;"
if [ -z "$a41" ]; then ok A41; else fail A41 "$a41"; fi

# A42: ifup's DHCP client keeps its lease at shutdown (no -R in the options BusyBox was built
# with): given back, a server that hands addresses out in turn gives the unit a new address
# at every start.
a42=
opts=$(strings "$target/bin/busybox" 2>/dev/null | grep -- '-t1 -A3 -b' | head -n 1)
[ -n "$opts" ] || a42="$a42 the DHCP client's options are not in /bin/busybox;"
case " $opts " in *' -R '*) a42="$a42 ifup's DHCP client gives its lease back at exit ($opts);" ;; esac
if [ -z "$a42" ]; then ok A42; else fail A42 "$a42"; fi

# A31: the kernel's protections for root's helpers working in the service's directory (no
# hard link to a file one may not write, no pipes or links in sticky directories), set at
# start (S02sysctl), and root's copy of the notice made by the program (notice-copy).
a31=
for k in protected_hardlinks protected_symlinks protected_fifos protected_regular; do
    grep -qx "fs.$k = 1" "$target/etc/sysctl.d/10-con-ng.conf" 2>/dev/null || a31="$a31 fs.$k is not set;"
done
[ -x "$target/etc/init.d/S02sysctl" ] || a31="$a31 nothing applies /etc/sysctl.d;"
grep -q 'notice-copy' "$target/usr/lib/con-ng/console-sync" 2>/dev/null || a31="$a31 console-sync copies the notice itself;"
# The copy in RAM starts the network from the good settings' kept files (S39ramnet).
echo "$cpio_list" | grep -q 'etc/init.d/S39ramnet$' || a31="$a31 the kernel's copy has no S39ramnet (an install from RAM would take a DHCP address);"
if [ -z "$a31" ]; then ok A31; else fail A31 "$a31"; fi

# A32: the card layout of 2026-12-04 in emulation: a card made by tools/make-card.sh starts
# from bank 2 and from bank 1, each from its own root partition, with the state and the
# FPGA design file on partition 2 and one host key; bank 1 is written from bank 2 and the
# running bank is refused (tests/emu_newcard_scenario.sh).
a32=
if [ ! -f "$emu/vmlinux" ]; then
    a32=" no emulation kernel at $emu/vmlinux (run: make emu-kernel);"
else
    scen_log=$out/emu-newcard-scenario.log
    if sh "$repo/tests/emu_newcard_scenario.sh" "$out" "$emu/vmlinux" "$out/emu-newcard" > "$scen_log" 2>&1 &&
            [ "$(tail -1 "$scen_log")" = "scenario ok" ]; then
        :
    else
        a32=" $(tail -2 "$scen_log" | tr '\n' ' '); log: $scen_log;"
    fi
fi
if [ -z "$a32" ]; then ok A32; else fail A32 "$a32"; fi

# A33: the FPGA design file is in the card's root filesystem (in the repository, owner's
# decision 2026-12-04), the known one, and in the kernel's copy too (the ports in RAM).
# A public release (BR2_CON_NG_PUBLIC_RELEASE) is the other way round: Lantronix's design
# is in none of its images (its directory is, for the installer), nor the development key,
# nor the builder's names or site addresses, and the kernel was built as con-ng@build.
# The names and addresses are the extended regular expressions, one a line, of the file
# CON_NG_IMAGE_FORBIDDEN (kept outside the repository; without it they are not checked).
a33=
jam=$target/usr/share/con-ng/fpga/multi1_rev1.jam
if grep -q '^BR2_CON_NG_PUBLIC_RELEASE=y' "$out/.config" 2>/dev/null; then
    [ -e "$jam" ] && a33="$a33 a public release carries the stock FPGA design file;"
    [ -d "${jam%/*}" ] || a33="$a33 no ${jam#"$target"} directory for the installer to put the design file in;"
    echo "$cpio_list" | grep -q 'multi1_rev1.jam$' && a33="$a33 the kernel's copy carries the stock FPGA design file;"
    [ -e "$target/root/.ssh/authorized_keys" ] && a33="$a33 a public release carries the development key;"
    names=${CON_NG_IMAGE_FORBIDDEN:-}
    if [ -n "$names" ] && [ ! -r "$names" ]; then a33="$a33 CON_NG_IMAGE_FORBIDDEN is set but cannot be read;"; names=; fi
    [ -n "$names" ] || echo "note A33: CON_NG_IMAGE_FORBIDDEN not set: the images were not checked for site names"
    for f in "$images/rootfs.ext2" "$images/rootfs.cpio" "$images/vmlinux"; do
        # The design's data after its header (the loader holds the header alone, to find it).
        grep -a -z -q -P 'BOOLEAN A42\[\d+\] = @\r?\n[!-~]{32}' "$f" && a33="$a33 $(basename "$f") holds an FPGA design;"
        # Which pattern matched is not printed: the list is private.
        [ -n "$names" ] && grep -a -q -i -E -f "$names" "$f" &&
            a33="$a33 $(basename "$f") holds a name or address of CON_NG_IMAGE_FORBIDDEN;"
    done
    strings -n 8 "$images/vmlinux" 2>/dev/null | grep -q '^Linux version .*(con-ng@build)' ||
        a33="$a33 the kernel does not say it was built as con-ng@build;"
else
    [ "$(sha256sum < "$jam" 2>/dev/null | cut -d' ' -f1)" = 03dc85e35830ea710ad6d3bb68f50626be62dcb2338ae53cf349303a084c23fd ] ||
        a33="$a33 /usr/share/con-ng/fpga/multi1_rev1.jam is missing or not the known design file;"
    echo "$cpio_list" | grep -q 'usr/share/con-ng/fpga/multi1_rev1.jam$' || a33="$a33 the kernel's copy has no design file (the ports would not work in RAM);"
fi
if [ -z "$a33" ]; then ok A33; else fail A33 "$a33"; fi

exit $failed
