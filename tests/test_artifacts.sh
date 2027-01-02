#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check the build output against what the SLC16 hardware and its U-Boot can accept.
# Runs on the build VM.
#
# Usage: tests/test_artifacts.sh OUT_DIR      (OUT_DIR is the Buildroot output directory)
# Prints "ok A<n>" or "FAIL A<n>: <reason>" for each of checks A1-A62; exits non-zero if any failed.
#
# The system image (images/rootfs.squashfs) is read in two ways. It is unpacked once, with
# the build's own unsquashfs, for the checks that read a file's content; unpacking is done
# as an ordinary user, so the unpacked files are this user's and device nodes are missing.
# Owners, modes and what is in the image at all are therefore taken from its listing
# (unsquashfs -lln: numeric owners), never from the unpacked tree.
set -u

out=${1:?usage: test_artifacts.sh OUT_DIR}
repo=$(cd "$(dirname "$0")/.." && pwd)
images=$out/images
target=$out/target
ext=$repo/br-external
# The ACM7004-2's output has checks of its own.
if [ -e "$images/acm7000-flash.img" ]; then exec sh "$repo/tests/test_artifacts_acm.sh" "$out"; fi
. "$repo/versions.env"

MAX_UIMAGE=16777216      # a kernel partition (3 or 6) of the card's layout of 2026-12-04: 32768 sectors
# The unpacked kernel must fit that partition as an uncompressed uImage (64-byte header),
# the format the unit starts. (The gzip uImage is no longer one the stock U-Boot can start
# once the kernel unpacks to more than its 8 MiB buffer: handoff 003, finding 9.)
MAX_UNPACKED=16777152
# The system image: at most 40 MiB, its room on the first card layout (the settings live
# after it in partition 5), so that it fits every layout. (The layouts of 2026-12-04 hold
# 67,088,384 bytes: a system partition, 1 or 5, less its last 4 KiB, the ram-once mark's.)
MAX_ROOTFS=41943040

failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }
size_of() { stat -c %s "$1" 2>/dev/null || echo 0; }

# The system image, unpacked (under the output tree: the VM's /tmp is a small RAM disk) and
# listed. A10 checks that both worked and that the unpacked tree is whole.
sysimg=$images/rootfs.squashfs
unsquashfs=$out/host/bin/unsquashfs
systmp=$(mktemp -d "$out/system-image.XXXXXX") || { echo "FAIL: no temporary directory under $out"; exit 1; }
trap 'chmod -R u+rwX "$systmp" 2>/dev/null; rm -rf "$systmp"' EXIT
sys=$systmp/root
# Its exit status is not used: it is 2 for the device nodes and owners an ordinary user
# cannot make. Every file is made readable for the greps (modes are read from the listing).
"$unsquashfs" -q -n -d "$sys" "$sysimg" > "$out/system-image-unpack.log" 2>&1
chmod -R u+rwX "$sys" 2>/dev/null
# One line a file: "TYPE-AND-MODE UID/GID PATH" (a link's " -> TARGET" after it), the path
# as on the unit; the image's root directory is "/".
syslist=$("$unsquashfs" -lln "$sysimg" 2>/dev/null | awk '$1 ~ /^[-dlcbps]/ && $2 ~ /^[0-9]+\/[0-9]+$/ {
    for (i = 3; i <= NF; i++) if ($i ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) break
    path = $(i + 2); sub(/^squashfs-root/, "", path); if (path == "") path = "/"
    line = $1 " " $2 " " path
    for (j = i + 3; j <= NF; j++) line = line " " $j
    print line
}')
# in_system PATH: the image has it. sys_stat PATH: its "TYPE-AND-MODE UID/GID".
in_system() { echo "$syslist" | awk -v p="$1" '$3 == p { found = 1 } END { exit !found }'; }
sys_stat() { echo "$syslist" | awk -v p="$1" '$3 == p { print $1, $2; exit }'; }
# sys_prog NAME: a program of that name in one of the image's program directories.
sys_prog() { in_system "/sbin/$1" || in_system "/usr/sbin/$1" || in_system "/bin/$1" || in_system "/usr/bin/$1"; }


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
# The card's filesystems, both in the kernel image (/init mounts the system from the copy in
# RAM, which has no modules): the system is a SquashFS image, the settings ext4. The ext4
# driver also mounts ext2 (a system or settings of before, the vendor's partitions): there
# is no separate ext2 driver. (A43 has the rest: the compression, the modules.)
for want in CONFIG_EXT4_FS=y CONFIG_SQUASHFS=y; do
    grep -qsx "$want" "${kconfig:-/nonexistent}" || a7="$a7 want $want;"
done
grep -qs '^CONFIG_EXT2_FS=' "${kconfig:-/nonexistent}" && a7="$a7 the ext2 driver is configured (ext4 is to mount ext2);"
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

# A10: the system image is a SquashFS image that fits every card layout and can be written
# by con-update (whole sectors), it refuses password logins, has the console, and carries
# the phase 2 starting kit.
a10=
s=$(size_of "$sysimg")
if [ "$s" -le 0 ] || [ "$s" -gt $MAX_ROOTFS ]; then a10="$a10 rootfs.squashfs is $s bytes, must be 1..$MAX_ROOTFS;"; fi
[ "$(head -c 4 "$sysimg" 2>/dev/null | tr -d '\000')" = hsqs ] || a10="$a10 rootfs.squashfs does not start with hsqs (not a SquashFS image);"
# con-update refuses an image that is not a whole number of sectors (the build pads it:
# BR2_TARGET_ROOTFS_SQUASHFS_PAD).
[ $((s % 512)) -eq 0 ] || a10="$a10 rootfs.squashfs is $s bytes, not a whole number of 512-byte sectors;"
# It reads logins encrypted with the unit's master key, and an updater can tell before it can be
# mounted (key-form): the file in it, and the same word in the last 4096 bytes.
for f in /usr/lib/con-ng/reads-sealed-1 /usr/lib/con-ng/key-form /usr/sbin/con-key; do
    in_system "$f" || a10="$a10 rootfs.squashfs has no $f;"
done
tail -c 4096 "$sysimg" | tr -d '\000' | grep -qx reads-sealed-1 || a10="$a10 rootfs.squashfs does not say at its end that it reads encrypted logins;"
# What the kernel unpacks and the design names: zstd, 128 KiB blocks.
sqinfo=$("$unsquashfs" -s "$sysimg" 2>/dev/null)
echo "$sqinfo" | grep -q '^Compression  *zstd' || a10="$a10 rootfs.squashfs is not compressed with zstd;"
echo "$sqinfo" | grep -q '^Block size  *131072' || a10="$a10 rootfs.squashfs does not have 128 KiB blocks;"
# The checks below read the unpacked image: it must be whole (every file, directory and
# link of the listing; devices cannot be unpacked by an ordinary user).
for kind in f:- d:d l:l; do
    want_n=$(echo "$syslist" | grep -c "^${kind#*:}")
    got_n=$(find "$sys" -type "${kind%%:*}" 2>/dev/null | wc -l)
    [ "$want_n" -gt 0 ] && [ "$want_n" = "$got_n" ] ||
        a10="$a10 the unpacked image has $got_n entries of type ${kind%%:*}, its listing $want_n (log: $out/system-image-unpack.log);"
done
# The marker that makes a system "ours" is in the image, the one of this build.
in_system /etc/con-ng-root && [ -s "$sys/etc/con-ng-root" ] && cmp -s "$sys/etc/con-ng-root" "$target/etc/con-ng-root" ||
    a10="$a10 rootfs.squashfs has no /etc/con-ng-root, or not this build's;"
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
MaxStartups 30
PerSourceMaxStartups 4
PerSourceNetBlockSize 32:64
LoginGraceTime 120
AllowGroups root wheel recovery
Banner /run/con-ng/notice
PrintMotd no
Subsystem sftp internal-sftp -u 0002 -P mkdir,rmdir,symlink,hardlink,posix-rename,rename
Include /run/con-ng/sshd-recovery.conf
EOT
# Three Includes only: the lines console-sync writes from the SSH passwords switch and from
# the Crypto panel's choice, the latter before the algorithms' own lines (the first wins), and
# the recovery account's Match block, which is the last line.
echo "$sshd_config" | grep -i '^[[:space:]]*Include' | grep -vxF -e 'Include /run/con-ng/sshd-passwords.conf' -e 'Include /run/con-ng/sshd-crypto.conf' -e 'Include /run/con-ng/sshd-recovery.conf' | grep -q . &&
    a10="$a10 sshd_config has another Include;"
[ "$(echo "$sshd_config" | grep -v '^[[:space:]]*\(#\|$\)' | tail -n 1)" = "Include /run/con-ng/sshd-recovery.conf" ] ||
    a10="$a10 sshd_config's recovery Include is not last;"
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
for f in usr/sbin/con-update usr/lib/con-ng/boot-confirm etc/init.d/S99bootconfirm usr/lib/con-ng/ram-once \
    usr/lib/con-ng/con-answers usr/lib/con-ng/con-bootnote usr/sbin/con-power; do
    [ -x "$out/target/$f" ] || a10="$a10 $f is missing or not executable;"
done
[ -s "$out/target/usr/lib/con-ng/start-watch" ] || a10="$a10 usr/lib/con-ng/start-watch is missing;"
# What kexec is given in place of a device tree (tools/slc-push.sh).
[ -s "$out/target/usr/lib/con-ng/kexec-empty.dtb" ] || a10="$a10 kexec-empty.dtb is missing;"
[ -s "$out/target/etc/con-ng-root" ] || a10="$a10 /etc/con-ng-root is missing or empty;"
[ "$(cut -d ' ' -f 1 "$out/target/etc/con-ng-root")" = "$(cat "$repo/VERSION")" ] || a10="$a10 /etc/con-ng-root does not start with the version in the file VERSION;"
# ...and every tool con-update calls (it once relied on stat, which this BusyBox lacks).
for a in blockdev switch_root sha256sum hexdump cmp mktemp mkfifo tee head tail wc cut dd sed grep sync mount umount chroot mountpoint nice; do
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
        'boot count cleared' 'next start: bank ' 'x15-bootrec' 'x15-keyflash: nothing written: ' 'X15: second port address from eth1addr='; do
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
    if sh "$repo/tools/emu-login-images.sh" "$images" "$out/emu-login" "$out/host/bin" > "$out/emu-login/make.log" 2>&1 &&
            python3 -I "$repo/tools/emu-boot.py" "$emu/vmlinux" "$out/emu-login/emu-rootfs.cpio" "$emu_log" --user emu > /dev/null 2>&1; then
        failing=$(python3 -I "$repo/tools/check-boot-log.py" "$emu_log" "$emu_release" |
            sed -n 's/^FAIL \(B[0-9]*\):.*/\1/p' | tr '\n' ' ')
        [ "$failing" = "B1 B3 B4 " ] ||
            a15=" in emulation these boot checks failed: ${failing:-none }(exactly B1 B3 B4 are expected); log: $emu_log;"
        # With no disk attached, /init must say so and stay in RAM.
        grep -aq 'init: root filesystem: ram:no-card' "$emu_log" ||
            a15="$a15 /init did not report 'ram:no-card' with no disk; log: $emu_log;"
    else
        a15=" the root filesystem did not give a root shell in emulation; logs: $emu_log, $out/emu-login/make.log;"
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

# A17: the whole userland on an emulated card with the real card's first partition layout:
# stay in RAM beside a vendor-like system, keep bank 1 read-only, install the system (the
# SquashFS image) and the kernel with con-update, log in over SSH, restart into the
# installed system, and come up in RAM again when asked, with the host key of the settings
# (tests/emu_card_scenario.sh).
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
# (printf, not echo: sh's echo ends at a \c, and the program has one since 2026-12-25)
printf '%s\n' "$sshd_strings" | grep -q 'OpenSSH_10\.6p2' || a18="$a18 sshd is not OpenSSH_10.6p2;"
printf '%s\n' "$sshd_strings" | grep -q 'no place left' || a18="$a18 sshd is without our patch 0002 (a newcomer gets a place);"
# Its version text says so, and none of its programs loads a crypto or compression library.
printf '%s\n' "$sshd_strings" | grep -q 'without OpenSSL' || a18="$a18 sshd does not say 'without OpenSSL';"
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

# A21: the console service is in the system image: two static MIPS32 programs that
# run on this CPU, built for soft float in FIPS 140 mode with the certified module (v1.0.0),
# and they are not in the kernel's copy of the system (no room there).
a21=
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
    # The web UI's switch for AES-128 does nothing with a Go that lacks this function (patch
    # go-src/0003): it must be in the program itself.
    [ "$p" != usr/sbin/con-consoled ] || grep -qF 'crypto/tls.(*Config).tls13CipherSuites' "$f" ||
        a21="$a21 $p was built with a Go that ignores the TLS 1.3 ciphers chosen (AES-128 cannot be turned off);"
    in_system "/$p" || a21="$a21 $p is not in rootfs.squashfs;"
    echo "$files" | grep -qx "$p" && a21="$a21 $p is in the kernel's copy;"
done
for p in usr/sbin/con-consoled usr/bin/con-attach; do
    rc=0; timeout 60 qemu-mipsel -cpu 4Kc "$target/$p" > /dev/null 2>&1 || rc=$?
    [ "$rc" = 2 ] || a21="$a21 $p without arguments exits $rc under qemu-mipsel -cpu 4Kc, not 2;"
done
[ -x "$target/usr/sbin/con-users" ] || a21="$a21 no usr/sbin/con-users;"
[ -x "$target/etc/init.d/S70console" ] || a21="$a21 no etc/init.d/S70console;"
[ -x "$target/usr/lib/con-ng/console-state" ] || a21="$a21 no usr/lib/con-ng/console-state;"
[ "$(sys_stat /var/lib/con-ng | cut -c1)" = d ] || a21="$a21 no /var/lib/con-ng (the settings' mount point: the image cannot be written);"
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
[ "$(sys_stat /usr/lib/con-ng/sshd-key)" = "-rwxr-xr-x 0/0" ] || a22="$a22 no sshd-key (which host key the ports' sshd gets), or not root's 0755;"
grep -q 'exec "$sshd" -i -f /etc/ssh/sshd_config_ports ${key:+-h "$key"} -o "$pw" -o "ForceCommand /usr/bin/con-attach -no-leave $port"' "$target/usr/lib/con-ng/ssh-gate" 2>/dev/null || a22="$a22 ssh-gate does not start the ports' sshd on its device port, with the unit's host key and the passwords switch;"
pc=$(cat "$target/etc/ssh/sshd_config_ports" 2>/dev/null)
while IFS= read -r line; do
    echo "$pc" | grep -qxF "$line" || a22="$a22 sshd_config_ports lacks '$line';"
done <<EOT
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
ForceCommand /usr/bin/con-attach -no-leave -ssh
LoginGraceTime 120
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
    [ "$(echo "$syslist" | awk -v p="/etc/$f" '$3 == p { print $1, $4, $5 }' | cut -c1,11-)" = "l -> accounts/$f" ] ||
        a23="$a23 rootfs.squashfs: /etc/$f is not a link to accounts/$f;"
    in_system "/usr/share/con-ng/accounts-base/$f" || a23="$a23 no accounts-base/$f;"
done
grp=$(cat "$sys/etc/accounts/group" 2>/dev/null)
echo "$grp" | grep -Eq '^dialout:x:18:(.*,)?consoled(,|$)' || a23="$a23 consoled is not in group dialout;"
echo "$grp" | grep -q '^console:x:' || a23="$a23 no group console;"
grep -qs '^consoled:x:[0-9]*:[0-9]*:.*:/bin/false$' "$sys/etc/accounts/passwd" ||
    a23="$a23 no locked account consoled;"
# No user may have the name of one of the unit's own accounts (Go's list and C's).
sh "$(dirname "$0")/test_reserved_names.sh" "$sys/usr/share/con-ng/accounts-base/passwd" > "$systmp/a23.names" 2>&1 ||
    a23="$a23 $(grep '^FAIL' "$systmp/a23.names" | tr '\n' ' ')"
if [ -z "$a23" ]; then ok A23; else fail A23 "$a23"; fi

# A24: the kernel has the loop device the state filesystem is reached through.
a24=
grep -qsx "CONFIG_BLK_DEV_LOOP=y" "${kconfig:-/nonexistent}" || a24="$a24 want CONFIG_BLK_DEV_LOOP=y;"
if [ -z "$a24" ]; then ok A24; else fail A24 "$a24"; fi

# A25: the system's own upkeep, in the system image: the tools for the filesystems the unit
# handles (owner, 2026-12-09): e2fsprogs for the settings and the log card (e2fsck: checked
# before they are mounted; mke2fs; tune2fs: the settings' journal; debugfs: con-reset reads
# the FPGA design file out of settings that no longer mount), dosfstools for FAT,
# exfatprogs for exFAT, and none for NTFS (mounted, never made or repaired here); ntpd (the
# clock). e2fsprogs and its libraries are in the kernel's copy too (the rescue system
# repairs the card); con-reset is there.
a25=
for t in e2fsck mke2fs tune2fs debugfs mkfs.fat fsck.fat mkfs.exfat fsck.exfat; do
    sys_prog "$t" || a25="$a25 no $t in rootfs.squashfs;"
done
left=$(echo "$syslist" | grep -E '/(mkfs\.ntfs|mkntfs|ntfsfix|ntfsresize|ntfs-3g)( -> .*)?$' | cut -d' ' -f3 | tr '\n' ' ')
[ -z "$left" ] || a25="$a25 a tool for NTFS is in rootfs.squashfs: $left;"
for f in e2fsck mke2fs libext2fs.so; do
    echo "$cpio_list" | grep -q "/$f" || a25="$a25 the kernel's copy (the rescue system) has no $f;"
done
sys_prog ntpd || a25="$a25 no ntpd;"
[ -x "$target/usr/sbin/con-reset" ] || a25="$a25 no con-reset;"
[ -x "$target/usr/sbin/con-logcard" ] || a25="$a25 no con-logcard;"
if [ -z "$a25" ]; then ok A25; else fail A25 "$a25"; fi

# A26: the PC-card slot: PCI in the kernel; the PC-card drivers (yenta_socket, pata_pcmcia)
# as modules in the system image, not in the kernel's copy.
a26=
grep -qsx "CONFIG_PCI=y" "${kconfig:-/nonexistent}" || a26="$a26 want CONFIG_PCI=y;"
for m in yenta_socket.ko pata_pcmcia.ko pcmcia.ko pcmcia_core.ko; do
    find "$target/lib/modules" -name "$m" 2>/dev/null | grep -q . || a26="$a26 no $m in the root filesystem;"
done
# (but for bonding: joined sockets are joined in the copy in RAM too, S39ramnet)
echo "$cpio_list" | grep 'lib/modules.*\.ko' | grep -qv '/bonding\.ko' && a26="$a26 the kernel's copy has modules;"
echo "$cpio_list" | grep -q 'lib/modules/.*/bonding\.ko' && echo "$cpio_list" | grep -q 'lib/modules/.*/modules\.dep$' || a26="$a26 the kernel's copy cannot join the network sockets (bonding.ko, modules.dep);"
find "$target/lib/modules" -name 'bonding.ko*' 2>/dev/null | grep -q . || a26="$a26 no bonding.ko in the root filesystem;"
# The bridge's setup (both sockets' interrupts tied) runs from the board, not as a PCI fixup:
# fixups need CONFIG_PCI_QUIRKS, which is off.
grep -q ' x15_ti1520_init$' "$ktree/System.map" 2>/dev/null || a26="$a26 the kernel does not set up the PCI1520;"
if [ -z "$a26" ]; then ok A26; else fail A26 "$a26"; fi

# A37: the Au1500's own USB host (handoff 007: every X15 has it; the USB models 49-97 bring it
# out to a socket): Linux's Alchemy code registers it (ohci-platform), and its drivers and USB
# storage are modules in the system image, as the PC-card drivers are; none in the
# kernel image.
a37=
for c in CONFIG_USB_SUPPORT=y CONFIG_USB=m CONFIG_USB_OHCI_HCD=m CONFIG_USB_OHCI_HCD_PLATFORM=m CONFIG_USB_STORAGE=m; do
    grep -qsx "$c" "${kconfig:-/nonexistent}" || a37="$a37 want $c;"
done
for m in usbcore.ko ohci-hcd.ko ohci-platform.ko usb-storage.ko; do
    find "$target/lib/modules" -name "$m" 2>/dev/null | grep -q . || a37="$a37 no $m in the root filesystem;"
done
if [ -z "$a37" ]; then ok A37; else fail A37 "$a37"; fi

# A43: the filesystems (owner, 2026-12-09). In the kernel image: SquashFS, unpacking zstd
# (what the system image is made with), and ext4, which also mounts ext2; neither is a
# module (A7), so no ext4.ko or jbd2.ko is wanted. As modules in the system image, with the
# aliases mount finds them by: FAT (vfat, msdos), exFAT, NTFS (ntfs3). No network
# filesystem. A26 has it that the kernel's copy of the system holds no modules.
a43=
for c in CONFIG_EXT4_FS=y CONFIG_EXT4_USE_FOR_EXT2=y CONFIG_SQUASHFS=y CONFIG_SQUASHFS_ZSTD=y \
        CONFIG_VFAT_FS=m CONFIG_MSDOS_FS=m CONFIG_EXFAT_FS=m CONFIG_NTFS3_FS=m; do
    grep -qsx "$c" "${kconfig:-/nonexistent}" || a43="$a43 want $c;"
done
for m in fat.ko vfat.ko msdos.ko exfat.ko ntfs3.ko; do
    find "$target/lib/modules" -name "$m" 2>/dev/null | grep -q . || a43="$a43 no $m in the root filesystem;"
    echo "$syslist" | grep -q "^-[^ ]* 0/0 /lib/modules/.*/$m\$" || echo "$syslist" | grep -q "^-[^ ]* 0/0 /usr/lib/modules/.*/$m\$" ||
        a43="$a43 no $m (root's) in rootfs.squashfs;"
done
for m in ext4.ko jbd2.ko squashfs.ko; do
    find "$target/lib/modules" -name "$m" 2>/dev/null | grep -q . && a43="$a43 $m is a module (it must be in the kernel image);"
done
for a in fs-vfat fs-msdos fs-exfat fs-ntfs3; do
    grep -qs "^alias $a " "$target"/lib/modules/*/modules.alias || a43="$a43 no alias $a (mount -t would not load it);"
done
# Built in, and really in the kernel that was built.
for sym in squashfs_fill_super ext4_fill_super; do
    grep -qs " $sym\$" "$ktree/System.map" || a43="$a43 $sym is not in the kernel;"
done
grep -qsE '^CONFIG_(NFS_FS|CIFS|NETWORK_FILESYSTEMS)=' "${kconfig:-/nonexistent}" && a43="$a43 a network filesystem is configured;"
find "$target/lib/modules" \( -name 'nfs*.ko' -o -name 'sunrpc.ko' \) 2>/dev/null | grep -q . && a43="$a43 NFS modules in the root filesystem;"
if [ -z "$a43" ]; then ok A43; else fail A43 "$a43"; fi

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

# A27: the superuser: doas in the system image, setuid root, letting the group
# wheel (the administrators) become root, and its config root's and written by root alone;
# neither in the kernel's copy (the rescue system has no users). The unit's own SSH (port
# 22) takes root and wheel, with keys only, the administrators' keys from the accounts.
# (Modes and owners are the image's listing's: see the top.)
a27=
[ "$(sys_stat /usr/bin/doas | cut -d' ' -f1)" = "-rwsr-xr-x" ] || a27="$a27 /usr/bin/doas is not setuid 4755 (it is '$(sys_stat /usr/bin/doas)');"
[ "$(sys_stat /usr/bin/doas | cut -d' ' -f2)" = "0/0" ] || a27="$a27 /usr/bin/doas is not root's;"
sys_stat /etc/doas.conf | cut -d' ' -f1 | grep -Eq '^-[-r][-w][-x](---|r--)(---|r--)$' || a27="$a27 /etc/doas.conf can be written by others (it is '$(sys_stat /etc/doas.conf)');"
[ "$(sys_stat /etc/doas.conf | cut -d' ' -f2)" = "0/0" ] || a27="$a27 /etc/doas.conf is not root's;"
grep -qsx 'permit :wheel' "$sys/etc/doas.conf" ||
    a27="$a27 doas.conf does not let wheel become root;"
echo "$cpio_list" | grep -q '/usr/bin/doas$' && a27="$a27 the kernel's copy has doas;"
sshd22=$(cat "$sys/etc/ssh/sshd_config" 2>/dev/null)
echo "$sshd22" | grep -qx 'AllowGroups root wheel recovery' || a27="$a27 port 22 does not take wheel;"
echo "$sshd22" | grep -qx 'PasswordAuthentication no' || a27="$a27 port 22 takes passwords without the switch;"
echo "$sshd22" | grep -qx 'PermitRootLogin prohibit-password' || a27="$a27 root may use a password on port 22;"
echo "$sshd22" | grep -q '^AuthorizedKeysFile .*/run/con-ng/accounts/keys/%u' || a27="$a27 port 22 has no administrators' keys;"
# Root never logs in at the unit's console port (owner, 2026-12-03): /etc/securetty names
# no terminal (BusyBox login takes a missing or empty one as "every terminal"), in both
# images. Both images' own accounts (in force until the users are written out at start, or
# if the state cannot be reached) take no password for root.
for img in squashfs cpio; do
    if [ $img = squashfs ]; then
        st=$(cat "$sys/etc/securetty" 2>/dev/null)
        sh_=$(cat "$sys/etc/accounts/shadow" 2>/dev/null)
    else
        st=$(cpio -i --quiet --to-stdout etc/securetty < "$images/rootfs.cpio" 2>/dev/null)
        sh_=$(cpio -i --quiet --to-stdout etc/accounts/shadow < "$images/rootfs.cpio" 2>/dev/null)
    fi
    words=$(echo "$st" | grep -v '^[[:space:]]*#' | grep -c '[^[:space:]]')
    [ "$words" -ge 1 ] || a27="$a27 $img: /etc/securetty is missing or empty (root may log in anywhere);"
    echo "$st" | grep -v '^[[:space:]]*#' | grep -Eq 'tty|console' && a27="$a27 $img: /etc/securetty names a terminal;"
    echo "$sh_" | grep -q '^root:\*:' || a27="$a27 $img: its own shadow lets root in without a password;"
done
grep -qs 'con-attach' "$sys/usr/lib/con-ng/ports-shell" && [ "$(sys_stat /usr/lib/con-ng/ports-shell | cut -c1,4)" = "-x" ] ||
    a27="$a27 no ports-shell (or not a program);"
if [ -z "$a27" ]; then ok A27; else fail A27 "$a27"; fi

# A28: the front panel: its driver is in the kernel (/dev/x15-panel), and the program that
# drives it is the console service's (con-consoled panel, started by S70console).
a28=
smap=$ktree/System.map
grep -q ' x15_panel_probe$' "$smap" 2>/dev/null || a28="$a28 the kernel has no front panel driver;"
grep -q ' x15_panel_init$' "$smap" 2>/dev/null || a28="$a28 the kernel has no front panel core;"
grep -qs -- '-panel-dev .* panel' "$sys/etc/init.d/S70console" ||
    a28="$a28 S70console does not start the panel;"
if [ -z "$a28" ]; then ok A28; else fail A28 "$a28"; fi

# A29: the login notice and the prompt (owner, 2026-12-03): the console port's getty shows
# the notice before its prompt (console-sync's copy, /run/con-ng/issue, in place of
# /etc/issue, whose "con-ng" would double the prompt's host name) and nothing shows it again
# after the login; SSH sends it as its Banner (checked in A10 and A22); a login shell's
# prompt names the unit.
a29=
echo "$inittab" | grep -E '^ttyS1:.*getty .*-f /run/con-ng/issue ' > /dev/null || a29="$a29 the console's getty does not show /run/con-ng/issue;"
[ -e "$target/etc/motd" ] || [ -L "$target/etc/motd" ] && a29="$a29 /etc/motd would show the notice a second time;"
grep -qF "PS1='\\u@\\h:\\w\\$ '" "$target/etc/profile.d/prompt.sh" 2>/dev/null || a29="$a29 the prompt does not name the host;"
[ -x "$target/usr/sbin/con-help" ] && grep -qF 'Commands: con-help' "$target/etc/profile.d/prompt.sh" 2>/dev/null || a29="$a29 con-help, or the login's line about it, is not there;"
grep -q 'login_notice' "$target/usr/lib/con-ng/console-sync" 2>/dev/null || a29="$a29 console-sync does not copy the notice;"
if [ -z "$a29" ]; then ok A29; else fail A29 "$a29"; fi

# A30: the web UI's certificate from acme.sh on another machine (owner, 2026-12-03):
# con-cert, administrators may run its install and show without a password (doas), and
# the deploy hook kept on the unit for reference.
a30=
[ -x "$target/usr/sbin/con-cert" ] || a30="$a30 no con-cert;"
[ -s "$target/usr/share/con-ng/acme/conng.sh" ] || a30="$a30 no copy of the acme.sh hook;"
dc=$(cat "$sys/etc/doas.conf" 2>/dev/null)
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

# A59: the safe shutdown: init becomes con-hold (inittab's ::restart:), and halt and poweroff
# are con-power.
a59=""
[ "$(echo "$inittab" | grep '^::restart:')" = '::restart:/usr/sbin/con-hold' ] || a59="$a59 inittab: no ::restart:/usr/sbin/con-hold;"
for f in con-hold con-power con-ups; do [ -x "$target/usr/sbin/$f" ] || a59="$a59 no $f;"; done
for l in halt poweroff; do [ "$(readlink "$target/sbin/$l")" = /usr/sbin/con-power ] || a59="$a59 $l is not con-power;"; done
# con-announce, which sends for it on a unit with too little memory: of the image's C library,
# and it takes no wrong options either.
f=$target/usr/libexec/con-ng/con-announce
if [ ! -x "$f" ]; then
    a59="$a59 no usr/libexec/con-ng/con-announce;"
else
    readelf -h "$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a59="$a59 con-announce is not a MIPS program;"
    in_system /usr/libexec/con-ng/con-announce || a59="$a59 con-announce not in rootfs.squashfs;"
    echo "$files" | grep -q 'con-announce$' && a59="$a59 con-announce in the kernel's copy;"
    rc=0; timeout 60 qemu-mipsel -cpu 4Kc -L "$target" "$f" -lldp eth0 2> /dev/null || rc=$?
    [ "$rc" = 2 ] || a59="$a59 con-announce without an account exits $rc, not 2;"
fi
if [ -z "$a59" ]; then ok A59; else fail A59 "$a59"; fi

# A35: SSH's passwords through PAM (owner, 2026-12-04: TACACS+/RADIUS for SSH too): the
# module where libpam looks for modules (compiled into it), a pam.d/sshd that uses it
# alone; and PAM files for the two other programs that use PAM once it is built in, doas
# and the serial console's login, with the unit's own passwords (pam_unix), which is there.
a35=
mdir=$(strings "$target"/usr/lib/libpam.so* 2>/dev/null | grep -m1 '^/.*/security/$')
[ -n "$mdir" ] || a35="$a35 libpam's module directory not found;"
for m in pam_slc.so pam_con_console.so pam_unix.so pam_securetty.so; do
    [ -f "$target${mdir:-/usr/lib/security/}$m" ] || a35="$a35 no $m in ${mdir:-?};"
done
pd=$(cat "$target/etc/pam.d/sshd" 2>/dev/null)
for l in 'auth     required pam_slc.so' 'account  required pam_slc.so recovery=/run/con-ng/recovery.ssh-gate' 'session  required pam_slc.so' 'password required pam_slc.so'; do
    echo "$pd" | grep -qxF "$l" || a35="$a35 pam.d/sshd lacks '$l';"
done
echo "$pd" | grep -v '^#' | grep -v 'pam_slc.so' | grep -q . && a35="$a35 pam.d/sshd uses another module;"
for f in doas login; do
    pf=$(cat "$target/etc/pam.d/$f" 2>/dev/null)
    for t in auth account session; do
        echo "$pf" | grep -Eq "^$t +required +pam_unix.so" || a35="$a35 pam.d/$f lacks '$t required pam_unix.so';"
    done
    echo "$pf" | grep -v '^#' | grep -v 'pam_unix.so' | grep -v '^auth *required *pam_securetty.so$' | grep -Ev '^(auth|session) +optional +pam_con_console.so$' | grep -q . && a35="$a35 pam.d/$f uses another module;"
    echo "$pf" | grep -q 'nullok' && a35="$a35 pam.d/$f takes empty passwords (nullok);"
done
# BusyBox login leaves /etc/securetty to PAM once PAM is built in: pam_securetty, first.
[ "$(grep -v '^#' "$target/etc/pam.d/login" 2>/dev/null | head -1 | tr -s ' ')" = "auth required pam_securetty.so" ] ||
    a35="$a35 pam.d/login does not check /etc/securetty first (root at the console port);"
# ... and stays while the shell runs, or no logout reaches the activity record.
cat "$out"/build/busybox-*/.config 2>/dev/null | grep -qx 'CONFIG_LOGIN_SESSION_AS_CHILD=y' ||
    a35="$a35 BusyBox login was built without LOGIN_SESSION_AS_CHILD;"
# BusyBox has the clock nobody sets (udhcpd's leases), and the log daemons' stop holds for one that died.
cat "$out"/build/busybox-*/.config 2>/dev/null | grep -qx 'CONFIG_MONOTONIC_SYSCALL=y' ||
    a35="$a35 BusyBox was built without MONOTONIC_SYSCALL;"
[ ! -e "$target/etc/init.d/S01seedrng" ] || a35="$a35 S01seedrng is there: its folder is read-only;"
for f in S01syslogd S02klogd; do
    [ "$(grep -c 'rm -f "$PIDFILE"' "$target/etc/init.d/$f" 2>/dev/null)" = 2 ] || a35="$a35 $f stop leaves the pid file of one that has died (logger-stop.sh);"
done
# No login waits for a syslogd that hangs (musl's patch), and console-sync starts another one.
grep -qs '0100-syslog-does-not-wait-for-ever.patch' "$out"/build/musl-*/.applied_patches_list || a35="$a35 the C library waits for a syslogd that hangs;"
[ -x "$target/usr/libexec/con-ng/log-ask" ] && [ -s "$target/usr/lib/con-ng/syslogd-watch" ] ||
    a35="$a35 no log-ask or syslogd-watch: a syslogd that hangs stays;"
grep -qxF 'UsePAM yes' "$target/etc/ssh/sshd_config_ports" 2>/dev/null || a35="$a35 the device ports' SSH does not use PAM;"
if [ -z "$a35" ]; then ok A35; else fail A35 "$a35"; fi

# A36: the old name is gone (owner, 2026-12-05: slc16 became slc-ng, since con-ng). Nothing in the system,
# its copy in the kernel or the kernel names slc16, but the four names kept for cards
# installed before the rename: the old system marker, the old state and log card labels, the
# log card's old settings folder.
# The system image is compressed, which would hide a name from a grep over the image: its
# unpacked files are read instead, every one, and its listing (the files' own names).
# sys_names PATTERN: what matches in the system image, one a line.
sys_names() {
    { grep -r -D skip -a -o -h "$1" "$sys" 2>/dev/null; echo "$syslist" | grep -o "$1"; } | sort -u
}
a36=
left=$(sys_names 'slc16[A-Za-z0-9_.-]*' | grep -v -x 'slc16-root\|slc16-state\|slc16-logs\|slc16-settings' | head -5 | tr '\n' ' ')
[ -z "$left" ] || a36="$a36 rootfs.squashfs names: $left;"
for f in "$images/rootfs.cpio" "$images/vmlinux"; do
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
left=$(sys_names 'slc-ng[A-Za-z0-9_.-]*' | grep -v -x 'slc-ng-root\|slc-ng-state\|slc-ng-logs\|slc-ng-settings' | head -5 | tr '\n' ' ')
[ -z "$left" ] || a39="$a39 rootfs.squashfs names: $left;"
for f in "$images/rootfs.cpio" "$images/vmlinux"; do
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
# the log card are owned by them): sshd 100, group sshd 101; consoled 101, group console 102; uplink 104; con-neigh 105;
# condev 107; conproxy 108; condial 109.
# Left to Buildroot they follow the packages' order (0.1.0-test11's first build swapped them).
a40=
pw=$(cat "$sys/usr/share/con-ng/accounts-base/passwd" 2>/dev/null)
gr=$(cat "$sys/usr/share/con-ng/accounts-base/group" 2>/dev/null)
for u in sshd:100:101 consoled:101:102 uplink:104:104 con-neigh:105:105 condev:107:107 conproxy:108:108 condial:109:109; do
    echo "$pw" | cut -d: -f1,3,4 | grep -qx "$u" || a40="$a40 passwd: want $u, have $(echo "$pw" | grep "^${u%%:*}:" | cut -d: -f1,3,4);"
done
for g in sshd:101 console:102 uplink:104 con-neigh:105 condev:107 conproxy:108 condial:109; do
    echo "$gr" | cut -d: -f1,3 | grep -qx "$g" || a40="$a40 group: want $g, have $(echo "$gr" | grep "^${g%%:*}:" | cut -d: -f1,3);"
done
# con-uplink's account is in no other group, nor are con-neighbours', con-devtls', con-proxyd's and con-proxydial's.
for u in uplink con-neigh condev conproxy condial; do
    echo "$gr" | cut -d: -f4 | tr , '\n' | grep -qx $u && a40="$a40 $u is a member of another group;"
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
    in_system /usr/bin/con-uplink || a41="$a41 con-uplink is not in rootfs.squashfs;"
    echo "$files" | grep -qx usr/bin/con-uplink && a41="$a41 con-uplink is in the kernel's copy;"
fi
"$out/host/bin/go" version -m "$target/usr/sbin/con-consoled" 2>/dev/null | grep -q "build[[:space:]]*GOFIPS140=v1.0.0" ||
    a41="$a41 con-consoled was not built with GOFIPS140=v1.0.0;"
goroot=$("$out/host/bin/go" env GOROOT 2>/dev/null)
grep -q 'tls13CipherSuites' "$goroot/src/crypto/tls/common.go" 2>/dev/null ||
    a41="$a41 the host Go's crypto/tls lacks tls13CipherSuites (the TLS 1.3 suites from Config.CipherSuites);"
[ -x "$target/usr/sbin/con-mothership" ] || a41="$a41 no usr/sbin/con-mothership;"
# uplink-files, by which con-uplink is started and its directory worked in.
in_system /usr/lib/con-ng/uplink-files || a41="$a41 uplink-files is not in rootfs.squashfs;"
rc=0; got=$(timeout 60 qemu-mipsel -cpu 4Kc -L "$target" "$target/usr/lib/con-ng/uplink-files" 2>&1) || rc=$?
[ "$rc" = 2 ] && echo "$got" | grep -q '^usage: uplink-files .* serve DATA PROCS' || a41="$a41 uplink-files exits $rc and says '$got' under qemu-mipsel;"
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
# from bank 2 and from bank 1, each from its own system partition (SquashFS, never written),
# with the settings (ext4 with a journal) on partition 2 and on them the FPGA design file
# and the one host key; bank 1 is written from bank 2 and the running bank is refused
# (tests/emu_newcard_scenario.sh).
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

# A33: the FPGA design file is in a development build's system image (in the repository,
# owner's decision 2026-12-04), the known one, and in the kernel's copy too (the ports in
# RAM). A public release (BR2_CON_NG_PUBLIC_RELEASE) is the other way round: Lantronix's
# design is in none of its images (the installer puts the unit's own copy on the settings,
# never into a system image), nor the development key, nor the builder's names or site
# addresses, and the kernel was built as con-ng@build. The system image is compressed, so
# its unpacked files and its listing are searched, not the image.
# The names and addresses are the extended regular expressions, one a line, of the file
# CON_NG_IMAGE_FORBIDDEN (kept outside the repository; without it they are not checked).
a33=
jam=$target/usr/share/con-ng/fpga/multi1_rev1.jam
if grep -q '^BR2_CON_NG_PUBLIC_RELEASE=y' "$out/.config" 2>/dev/null; then
    # Neither revision of the design (rev1, and rev0 for the boards that take it).
    for rev in 1 0; do
        [ -e "${jam%/*}/multi1_rev$rev.jam" ] && a33="$a33 a public release carries the stock FPGA design file (rev$rev);"
        in_system "/usr/share/con-ng/fpga/multi1_rev$rev.jam" && a33="$a33 rootfs.squashfs carries the stock FPGA design file (rev$rev);"
        echo "$cpio_list" | grep -q "multi1_rev$rev.jam\$" && a33="$a33 the kernel's copy carries the stock FPGA design file (rev$rev);"
    done
    in_system /root/.ssh/authorized_keys && a33="$a33 rootfs.squashfs carries the development key;"
    [ -e "$target/root/.ssh/authorized_keys" ] && a33="$a33 a public release carries the development key;"
    names=${CON_NG_IMAGE_FORBIDDEN:-}
    if [ -n "$names" ] && [ ! -r "$names" ]; then a33="$a33 CON_NG_IMAGE_FORBIDDEN is set but cannot be read;"; names=; fi
    [ -n "$names" ] || echo "note A33: CON_NG_IMAGE_FORBIDDEN not set: the images were not checked for site names"
    # The design's data after its header (the loader holds the header alone, to find it).
    design='BOOLEAN A42\[\d+\] = @\r?\n[!-~]{32}'
    hit=$(grep -r -D skip -a -z -l -P "$design" "$sys" 2>/dev/null | head -1)
    [ -z "$hit" ] || a33="$a33 rootfs.squashfs holds an FPGA design (${hit#"$sys"});"
    # Which pattern matched is not printed, nor the file: the list is private.
    if [ -n "$names" ]; then
        { grep -r -D skip -a -q -i -E -f "$names" "$sys" 2>/dev/null || echo "$syslist" | grep -q -i -E -f "$names"; } &&
            a33="$a33 rootfs.squashfs holds a name or address of CON_NG_IMAGE_FORBIDDEN;"
    fi
    for f in "$images/rootfs.cpio" "$images/vmlinux"; do
        grep -a -z -q -P "$design" "$f" && a33="$a33 $(basename "$f") holds an FPGA design;"
        # Which pattern matched is not printed: the list is private.
        [ -n "$names" ] && grep -a -q -i -E -f "$names" "$f" &&
            a33="$a33 $(basename "$f") holds a name or address of CON_NG_IMAGE_FORBIDDEN;"
    done
    strings -n 8 "$images/vmlinux" 2>/dev/null | grep -q '^Linux version .*(con-ng@build)' ||
        a33="$a33 the kernel does not say it was built as con-ng@build;"
else
    [ "$(sha256sum < "$sys/usr/share/con-ng/fpga/multi1_rev1.jam" 2>/dev/null | cut -d' ' -f1)" = 03dc85e35830ea710ad6d3bb68f50626be62dcb2338ae53cf349303a084c23fd ] ||
        a33="$a33 /usr/share/con-ng/fpga/multi1_rev1.jam is missing from rootfs.squashfs or not the known design file;"
    echo "$cpio_list" | grep -q 'usr/share/con-ng/fpga/multi1_rev1.jam$' || a33="$a33 the kernel's copy has no design file (the ports would not work in RAM);"
fi
if [ -z "$a33" ]; then ok A33; else fail A33 "$a33"; fi

# A44: the updater is beside the images (post-image.sh), the very one in the system image: a
# release publishes it for units whose own con-update cannot take a SquashFS image
# (installer/slc/tools/make-release.sh takes images/con-update).
a44=
if [ ! -f "$images/con-update" ]; then
    a44=" no images/con-update;"
else
    [ "$(stat -c %a "$images/con-update" 2>/dev/null)" = 755 ] || a44="$a44 images/con-update is not mode 755;"
    [ -s "$sys/usr/sbin/con-update" ] && cmp -s "$images/con-update" "$sys/usr/sbin/con-update" ||
        a44="$a44 images/con-update is not the con-update of rootfs.squashfs;"
    cmp -s "$images/con-update" "$repo/br-external/board/con-ng/rootfs-overlay/usr/sbin/con-update" ||
        a44="$a44 images/con-update is not this tree's;"
    [ "$(sys_stat /usr/sbin/con-update)" = "-rwxr-xr-x 0/0" ] || a44="$a44 /usr/sbin/con-update in rootfs.squashfs is '$(sys_stat /usr/sbin/con-update)', not root's program;"
fi
if [ -z "$a44" ]; then ok A44; else fail A44 "$a44"; fi

# A45 (outbound-ssh-present): the outbound SSH client for the defined systems (package
# openssh-outbound): ssh and ssh-keygen (the key store's, ruling E-29) in the system image as
# root's programs, mode 0755, outside the PATH (/usr/libexec/con-ng), OpenSSH 10.6p2 from
# Buildroot's tarball with both floor patches applied, linked with OpenSSL's libcrypto,
# which the image carries; each recorded by Buildroot as openssh-outbound's (its
# packages-file-list). No ssh in a program directory (the /usr/bin/ssh-keygen there is
# openssh-lean's, the unit's own sshd's: another build, which the key store never runs), no
# openssl program, and no ssh-keyscan anywhere (host keys are fetched with ssh itself, ruling
# E-18). ssh-keygen carries no version string: its build is told by the file list, and what it
# makes by A51.
a45=
br_hash=$(grep -F "openssh-10.6p2.tar.gz" /srv/slc16/buildroot-"$BUILDROOT_VERSION"/package/openssh/openssh.hash 2>/dev/null)
ob_hash=$(grep -F "openssh-10.6p2.tar.gz" "$repo/br-external/package/openssh-outbound/openssh-outbound.hash" 2>/dev/null)
[ -n "$br_hash" ] && [ "$br_hash" = "$ob_hash" ] || a45="$a45 openssh-outbound.hash does not carry Buildroot's hash line for openssh-10.6p2.tar.gz;"
sys_prog ssh && a45="$a45 ssh is in a program directory (it must stay out of the PATH);"
for p in ssh ssh-keygen; do
    f=/usr/libexec/con-ng/$p
    [ "$(sys_stat "$f")" = "-rwxr-xr-x 0/0" ] || a45="$a45 $f in rootfs.squashfs is '$(sys_stat "$f")', not root's program (-rwxr-xr-x 0/0);"
    grep -qx "openssh-outbound,.$f" "$out/build/packages-file-list.txt" 2>/dev/null || a45="$a45 $f is not recorded as openssh-outbound's;"
    readelf -d "$target$f" 2>/dev/null | grep NEEDED | grep -q 'libcrypto' || a45="$a45 $f is not linked with libcrypto;"
    readelf -d "$target$f" 2>/dev/null | grep NEEDED | grep -q 'libssl' && a45="$a45 $f loads libssl (it needs libcrypto only);"
done
for f in /usr/libexec/con-ng/ssh-keyscan /usr/bin/ssh-keyscan /usr/sbin/ssh-keyscan /bin/ssh-keyscan; do
    in_system "$f" && a45="$a45 rootfs.squashfs has $f;"
done
strings "$target/usr/libexec/con-ng/ssh" 2>/dev/null | grep -q 'OpenSSH_10\.6p2' || a45="$a45 /usr/libexec/con-ng/ssh is not OpenSSH_10.6p2;"
in_system /usr/lib/libcrypto.so.3 || in_system /lib/libcrypto.so.3 || a45="$a45 rootfs.squashfs has no libcrypto.so.3;"
sys_prog openssl && a45="$a45 rootfs.squashfs has an openssl program;"
applied=$(cat "$out"/build/openssh-outbound-10.6p2/.applied_patches_list 2>/dev/null)
for patch in 0001-sshkey-accept-RSA-keys-from-512-bits.patch 0002-dh-accept-group-exchange-groups-from-1024-bits.patch; do
    echo "$applied" | grep -q "/$patch\$" || a45="$a45 $patch was not applied;"
done
grep -qx "#define DH_GRP_MIN	1024" "$out/build/openssh-outbound-10.6p2/dh.h" 2>/dev/null || a45="$a45 the client was not built with DH_GRP_MIN 1024;"
grep -qx "#define SSH_RSA_MINIMUM_MODULUS_SIZE	512" "$out/build/openssh-outbound-10.6p2/sshkey.h" 2>/dev/null ||
    a45="$a45 the client was not built with SSH_RSA_MINIMUM_MODULUS_SIZE 512;"
if [ -z "$a45" ]; then ok A45; else fail A45 "$a45"; fi

# A46 (outbound-ssh-algorithms): the client runs on this CPU (qemu-mipsel -cpu 4Kc) and
# offers every retired algorithm the console service's catalogue may ask for (ssh -Q), RSA
# keys from 512 bits (the default RequiredRSASize follows the patched floor: ssh -G).
# ChaCha20 stays in OpenSSH's own list (the console service never asks for
# it); the list is printed as a note. ssh looks its user up before anything else: qemu is
# given a root with the image's libraries and a passwd naming this user.
a46=
qroot=$systmp/qemu-root
mkdir -p "$qroot/etc"
ln -s "$target/lib" "$qroot/lib"
ln -s "$target/usr" "$qroot/usr"
echo "$(id -un):x:$(id -u):$(id -g)::/nonexistent:/bin/sh" > "$qroot/etc/passwd"
echo "$(id -gn):x:$(id -g):" > "$qroot/etc/group"
ossh() { timeout 60 qemu-mipsel -cpu 4Kc -L "$qroot" "$target/usr/libexec/con-ng/ssh" "$@" 2>&1; }
v=$(ossh -V)
case "$v" in OpenSSH_10.6p2*OpenSSL*) ;; *) a46="$a46 ssh -V says '$v', not OpenSSH_10.6p2 with OpenSSL;" ;; esac
for q in kex:"diffie-hellman-group-exchange-sha256 diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1" \
    key:"ssh-rsa" cipher:"aes128-cbc aes192-cbc aes256-cbc 3des-cbc" mac:"hmac-sha1 hmac-sha1-96 hmac-md5"; do
    list=$(ossh -Q "${q%%:*}")
    for name in ${q#*:}; do
        echo "$list" | grep -qx "$name" || a46="$a46 ssh -Q ${q%%:*} lacks $name;"
    done
done
echo "note A46: ssh -Q cipher: $(ossh -Q cipher | tr '\n' ' ')"
ossh -G -F /dev/null -o BatchMode=yes example.invalid | grep -qx 'requiredrsasize 512' ||
    a46="$a46 ssh -G does not give requiredrsasize 512 (the RSA floor patch);"
if [ -z "$a46" ]; then ok A46; else fail A46 "$a46"; fi

# A47 (rescue-copy-without-client): the kernel's copy of the system (the rescue system) has
# none of the programs (ssh, ssh-keygen), nor the askpass helper, nor their directory
# (CON_NG_CPIO_WITHOUT_CONSOLE in external.mk).
a47=
for f in usr/libexec/con-ng/ssh usr/libexec/con-ng/ssh-keygen usr/libexec/con-ng/ssh-keyscan usr/libexec/con-ng/con-askpass usr/libexec/con-ng; do
    echo "$files" | grep -qx "$f" && a47="$a47 the kernel's copy has $f;"
done
[ -n "$files" ] || a47="$a47 the kernel's copy could not be listed;"
if [ -z "$a47" ]; then ok A47; else fail A47 "$a47"; fi

# A48 (rescue-copy-libraries): every program and library of the kernel's copy of the system
# (the rescue system) finds what it needs in that copy: its interpreter, and each NEEDED
# library in musl's directories (/lib, /usr/local/lib, /usr/lib; the image has no path
# file), read with the build's own readelf. The copy is unpacked from images/rootfs.cpio
# (as an ordinary user: device nodes are not made, nothing here needs them). Links are
# followed inside the copy, an absolute one too. What external.mk takes out of the copy
# (CON_NG_CPIO_WITHOUT_CONSOLE: OpenSSL's libraries, zlib, pam_timestamp...) is checked here.
a48=
xreadelf=$out/host/bin/mipsel-linux-readelf
rescue=$systmp/rescue
mkdir -p "$rescue"
(cd "$rescue" && cpio -idm --quiet --no-absolute-filenames < "$images/rootfs.cpio") > /dev/null 2>&1
# in_rescue PATH: PATH (absolute, as on the unit) is a file of the copy, links followed
# within it (at most 16).
in_rescue() {
    p=$1 i=0
    while [ $i -lt 16 ]; do
        if [ -L "$rescue$p" ]; then
            l=$(readlink "$rescue$p")
            case "$l" in /*) p=$l ;; *) p=${p%/*}/$l ;; esac
            i=$((i + 1))
        else
            [ -f "$rescue$p" ]
            return
        fi
    done
    return 1
}
if [ ! -x "$xreadelf" ]; then
    a48=" no $xreadelf;"
elif [ ! -x "$rescue/init" ] && [ ! -L "$rescue/init" ]; then
    a48=" images/rootfs.cpio could not be unpacked;"
else
    a48n=0
    a48list=$systmp/rescue-files
    (cd "$rescue" && find . -type f) > "$a48list"
    while IFS= read -r f; do
        f=${f#.}
        hdr=$("$xreadelf" -h "$rescue$f" 2>/dev/null) || continue
        echo "$hdr" | grep -Eq 'Type: +(EXEC|DYN)' || continue
        a48n=$((a48n + 1))
        interp=$("$xreadelf" -lW "$rescue$f" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p')
        [ -z "$interp" ] || in_rescue "$interp" || a48="$a48 $f: no interpreter $interp;"
        for lib in $("$xreadelf" -dW "$rescue$f" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p'); do
            in_rescue "/lib/$lib" || in_rescue "/usr/local/lib/$lib" || in_rescue "/usr/lib/$lib" ||
                a48="$a48 $f needs $lib, not in the copy;"
        done
    done < "$a48list"
    [ "$a48n" -gt 20 ] || a48="$a48 only $a48n programs and libraries found in the copy;"
fi
if [ -z "$a48" ]; then ok A48; else fail A48 "$a48"; fi

# A49 (askpass-present): the askpass helper of the defined systems (con-askpass, package
# con-ng-console) is in the system image beside the outbound client, outside the PATH, as
# root's program, mode 0755: a static MIPS32 program for soft float that runs on this CPU,
# where, not given its socket, it prints nothing on its standard output and exits 1 (a
# cancelled prompt to OpenSSH).
a49=
f=usr/libexec/con-ng/con-askpass
[ "$(sys_stat "/$f")" = "-rwxr-xr-x 0/0" ] || a49="$a49 /$f in rootfs.squashfs is '$(sys_stat "/$f")', not root's program (-rwxr-xr-x 0/0);"
sys_prog con-askpass && a49="$a49 con-askpass is in a program directory (it must stay out of the PATH);"
if [ -x "$target/$f" ]; then
    readelf -h "$target/$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a49="$a49 $f is not a MIPS program;"
    readelf -l "$target/$f" 2>/dev/null | grep -q 'INTERP\|DYNAMIC' && a49="$a49 $f is not statically linked;"
    info=$("$out/host/bin/go" version -m "$target/$f" 2>/dev/null)
    for want in 'GOARCH=mipsle' 'GOMIPS=softfloat' 'CGO_ENABLED=0'; do
        echo "$info" | grep -q "build[[:space:]]*$want" || a49="$a49 $f was not built with $want;"
    done
    rc=0
    got=$(env -i timeout 60 qemu-mipsel -cpu 4Kc "$target/$f" 2> /dev/null) || rc=$?
    [ "$rc" = 1 ] && [ -z "$got" ] || a49="$a49 $f without its socket exits $rc and prints '$got' under qemu-mipsel -cpu 4Kc, not 1 and nothing;"
else
    a49="$a49 no $f;"
fi
if [ -z "$a49" ]; then ok A49; else fail A49 "$a49"; fi

# A50 (outbound-ssh-options): the image's own client takes every option the console service
# gives it, without a word: each command line of tests/outbound-ssh-argv.txt (the connection's
# and the host-key fetch's, the defaults and every retired choice, as console/internal/sysport
# makes them: its test TestImageCheckArgv keeps the file in step) given to ssh -G under
# qemu-mipsel -cpu 4Kc (with A46's root) exits 0 and writes nothing on its standard error.
# (An option the build lacks, "Unsupported option", is only a warning to ssh: so any word fails.)
a50=
argvs=$repo/tests/outbound-ssh-argv.txt
n50=0
if [ ! -s "$argvs" ]; then
    a50=" no $argvs;"
else
    # The run-time folder of the file's command lines: a folder here, with the key files a
    # running client would have (ssh -G says when an identity file is missing).
    run50=$systmp/a50-run
    mkdir -p "$run50"
    : > "$run50/101-1.key"
    : > "$run50/102-1.key"
    while IFS= read -r line; do
        case "$line" in '' | '#'*) continue ;; esac
        line=$(echo "$line" | sed "s|/run/con-ng/console/systems|$run50|g")
        n50=$((n50 + 1))
        rc=0
        # shellcheck disable=SC2086  # one argument a word, as the file holds them
        err=$(timeout 60 qemu-mipsel -cpu 4Kc -L "$qroot" "$target/usr/libexec/con-ng/ssh" -G $line 2>&1 > /dev/null) || rc=$?
        [ "$rc" = 0 ] && [ -z "$err" ] || a50="$a50 command line $n50: exit $rc, '$(echo "$err" | head -2 | tr '\n' ' ')';"
    done < "$argvs"
    [ "$n50" -ge 6 ] || a50="$a50 only $n50 command lines in $argvs;"
fi
if [ -z "$a50" ]; then ok A50; else fail A50 "$a50"; fi

# A51 (key-store-keygen): the image's own ssh-keygen (under qemu-mipsel -cpu 4Kc, with A46's
# root) makes keys with the key store's command lines (tests/outbound-keygen-argv.txt, which
# console/internal/systems' TestImageCheckKeygenArgv keeps in step): an ECDSA P-384 and an
# RSA 2048 key, each into a folder here; it exits 0 and writes a PKCS#8 private file and a
# .pub line, which the key store's own check (systems.CheckMadeKey, run by
# console/tools/keycheck, built with the build's Go for this machine) accepts: the private
# half read as the service reads it, its public half the .pub line's key, of the type and
# size asked for.
a51=
kargv=$repo/tests/outbound-keygen-argv.txt
run51=$systmp/a51-run
mkdir -p "$run51" && chmod 700 "$run51"
keycheck=$systmp/keycheck
if ! (cd "$repo/console" && env -u GOFLAGS GOTOOLCHAIN=local GOFLAGS=-mod=vendor CGO_ENABLED=0 GOCACHE="$systmp/gocache" \
    GOPATH="$systmp/gopath" "$out/host/bin/go" build -o "$keycheck" ./tools/keycheck) > "$systmp/keycheck.log" 2>&1; then
    a51="$a51 console/tools/keycheck could not be built: $(tail -2 "$systmp/keycheck.log" | tr '\n' ' ');"
fi
for typ in ecdsa-p384 rsa-2048; do
    line=$(grep "^$typ	" "$kargv" 2>/dev/null | cut -f2- | sed "s|/run/con-ng/console/systems|$run51|g")
    [ -n "$line" ] || { a51="$a51 no $typ line in $kargv;"; continue; }
    rm -f "$run51/keygen-1" "$run51/keygen-1.pub"
    # The file's arguments are shell-quoted (the empty passphrase and comment): read as the
    # shell reads them, no command run.
    eval "set -- $line"
    rc=0
    err=$(timeout 900 qemu-mipsel -cpu 4Kc -L "$qroot" "$target/usr/libexec/con-ng/ssh-keygen" "$@" 2>&1 < /dev/null) || rc=$?
    [ "$rc" = 0 ] || { a51="$a51 $typ: exit $rc, '$(echo "$err" | head -2 | tr '\n' ' ')';"; continue; }
    [ "$(head -1 "$run51/keygen-1" 2>/dev/null)" = "-----BEGIN PRIVATE"" KEY-----" ] ||
        a51="$a51 $typ: the private file is not PKCS#8 ('$(head -1 "$run51/keygen-1" 2>/dev/null)');"
    [ -s "$run51/keygen-1.pub" ] || a51="$a51 $typ: no .pub line;"
    if [ -x "$keycheck" ]; then
        why=$("$keycheck" "$typ" "$run51/keygen-1" "$run51/keygen-1.pub" 2>&1) || a51="$a51 $typ: $why;"
        echo "note A51: $typ: $why"
    fi
done
if [ -z "$a51" ]; then ok A51; else fail A51 "$a51"; fi

# A52 (recovery store): what the recovery TFTP, scp and sftp store needs is in the system
# image. The device account's shell is one static MIPS32 program, root's, that runs on this
# CPU and refuses a call that is not scp; con-tftp is there; sshd serves sftp itself (no
# folders, links or renames) and
# includes the account's Match block last (A10 reads the kernel's copy, this the system
# image's); and the programs console-sync makes, checks, resizes, mounts and looks at the
# store with. The root filesystem has NO /bin/con-recovery-shell: the account's shell is at
# that path only inside the store's chroot, so the account fails closed outside it.
a52=
rs=usr/libexec/con-ng/con-recovery-shell
if [ ! -x "$target/$rs" ]; then
    a52=" no $rs;"
else
    readelf -h "$target/$rs" 2>/dev/null | grep -q 'Machine:.*MIPS' || a52="$a52 $rs is not a MIPS program;"
    readelf -l "$target/$rs" 2>/dev/null | grep -q 'INTERP\|DYNAMIC' && a52="$a52 $rs is not statically linked;"
    rc=0; got=$(timeout 60 qemu-mipsel -cpu 4Kc "$target/$rs" 2>&1) || rc=$?
    [ "$rc" = 1 ] && echo "$got" | grep -q 'only takes scp and sftp' ||
        a52="$a52 $rs without arguments exits $rc and says: $got;"
    [ "$(sys_stat "/$rs")" = "-rwxr-xr-x 0/0" ] || a52="$a52 /$rs in rootfs.squashfs is '$(sys_stat "/$rs")', not root's 0755;"
fi
in_system /bin/con-recovery-shell || [ -e "$target/bin/con-recovery-shell" ] || [ -L "$target/bin/con-recovery-shell" ] &&
    a52="$a52 the root filesystem has /bin/con-recovery-shell (the account would work outside its chroot);"
[ "$(sys_stat /usr/sbin/con-tftp)" = "-rwxr-xr-x 0/0" ] || a52="$a52 /usr/sbin/con-tftp is '$(sys_stat /usr/sbin/con-tftp)', not root's 0755;"
grep -qsxF 'Subsystem sftp internal-sftp -u 0002 -P mkdir,rmdir,symlink,hardlink,posix-rename,rename' "$sys/etc/ssh/sshd_config" ||
    a52="$a52 sshd_config has no internal sftp that refuses folders, links and renames;"
[ "$(grep -v '^[[:space:]]*\(#\|$\)' "$sys/etc/ssh/sshd_config" 2>/dev/null | tail -n 1)" = "Include /run/con-ng/sshd-recovery.conf" ] ||
    a52="$a52 sshd_config's recovery Include is not last;"
for t in resize2fs mke2fs e2fsck losetup stat truncate; do
    sys_prog "$t" || a52="$a52 no $t in rootfs.squashfs;"
done
if [ -z "$a52" ]; then ok A52; else fail A52 "$a52"; fi

# A53 (con-panel-present): what the front panel is allowed (owner, 2026-12-22) is set from the
# unit with con-panel (doas con-panel): in the system image, root's, executable, written by
# root alone. (Modes and owners are the image's listing's: see the top.)
a53=
f=/usr/sbin/con-panel
sys_stat "$f" | cut -d' ' -f1 | grep -Eq '^-[-r][-w]x[-r]-[-x][-r]-[-x]$' ||
    a53="$a53 $f in rootfs.squashfs is '$(sys_stat "$f")', not an executable only root may write;"
[ "$(sys_stat "$f" | cut -d' ' -f2)" = "0/0" ] || a53="$a53 $f is not root's;"
grep -q 'panel-settings' "$sys$f" 2>/dev/null || a53="$a53 $f does not run con-consoled panel-settings;"
if [ -z "$a53" ]; then ok A53; else fail A53 "$a53"; fi

# A54 (kernel audit 2026-12-23): the kernel has drivers for the
# SLC16's own hardware only, and none of what the audit took out comes back unnoticed.
# - Its configuration is db1xxx_defconfig and this board's fragment alone: no fragment or
#   kernel patch of another board (the Opengear's are in board/opengear-im42xx).
# - No driver of the Opengear IM4248's hardware (KS8695 SoC, Ethernet, UART and watchdog,
#   the Exar PCI UARTs, the SL811HS USB host, the M41T11 clock) and no PCI serial card. The
#   clocks are the SLC boards' two (owner, 2026-12-23): the MAX6900 (original boards) and
#   the DS1337 (model 97), by rtc-ds1307; the board code registers one of them, never an
#   M41T11 (also an rtc-ds1307 chip). The Au1500's own counter stays off (A7).
# - No screen, keyboard, mouse or HID, no radio, sound or video.
# - USB serial adapters (owner, 2026-12-24): exactly CDC-ACM, CP210x, FTDI, Prolific and CH34x,
#   as modules in the system image, with no generic driver and no console on them.
# - No in-kernel crypto or keyrings (nothing in the kernel uses them).
# - The hardening the audit set: heap randomised, no TIOCSTI, no GPIO character device, no
#   SysRq from a break on the console line, SYN cookies on; an oops panics (and the panic
#   restarts after 10 s, A7), the slab free lists hardened and shuffled, user copies checked
#   (owner, 2026-12-23). Swap, allocator debugging, PCI quirks and a gzip initramfs are off.
# - The software watchdog (the X15 has no watchdog timer): softdog, not to be disarmed,
#   started at boot with 300 s by the kernel's own command line (board-x15.c), taken over by
#   S98watchdog with 120 s (root's, in the system image and in the kernel's copy); a soft
#   lockup panics.
# - What the board's programs read through drivers: /dev/rtc0 and the clock set at boot
#   (hwclock, console-sync), the I/O board's EEPROM as a file (fpga-load: at24 and nvmem).
# - The character sets FAT and exFAT mount with are modules in the system image (a FAT
#   card with no cp437 or iso8859-1 table does not mount), and no others.
a54=
grep -qsx 'BR2_LINUX_KERNEL_DEFCONFIG="db1xxx"' "$brconfig" || a54="$a54 the kernel's base is not db1xxx_defconfig;"
grep -qsxF 'BR2_LINUX_KERNEL_CONFIG_FRAGMENT_FILES="$(BR2_EXTERNAL_CON_NG_PATH)/board/con-ng/linux.fragment"' "$brconfig" ||
    a54="$a54 the kernel's fragments are not board/con-ng/linux.fragment alone;"
for p in "$ext"/board/con-ng/patches/linux/*.patch; do
    case "${p##*/}" in
    0001-net-amd-allow-MIPS_AU1X00_ENET-without-PCI.patch | 0002-MIPS-Alchemy-add-the-Lantronix-X15-board.patch | \
        0003-USB-serial-close-waits-a-second.patch | 0004-pcmcia-yenta-second-slot-not-mapped-yet.patch) ;;
    *) a54="$a54 kernel patch ${p##*/} is not one of the SLC's;" ;;
    esac
done
for bad in ARCH_KS8695 ARM_KS8695_ETHER SERIAL_KS8695 KS8695_WATCHDOG SERIAL_8250_EXAR SERIAL_8250_PCI \
        SERIAL_8250_PERICOM USB_SL811_HCD RTC_DRV_M41T80 RTC_DRV_AU1XXX SWAP SLUB_DEBUG PCI_QUIRKS RD_GZIP \
        INPUT VT HID USB_HID WIRELESS WLAN CFG80211 BT SOUND FB DRM \
        CRYPTO KEYS COMPAT_BRK LEGACY_TIOCSTI GPIO_CDEV MAGIC_SYSRQ_SERIAL; do
    grep -qsE "^CONFIG_$bad=[ym]\$" "${kconfig:-/nonexistent}" && a54="$a54 CONFIG_$bad is on;"
done
usbser=$(grep -sE '^CONFIG_USB_(ACM|SERIAL)[A-Z0-9_]*=' "${kconfig:-/nonexistent}" | LC_ALL=C sort | tr '\n' ' ')
[ "$usbser" = "CONFIG_USB_ACM=m CONFIG_USB_SERIAL=m CONFIG_USB_SERIAL_CH341=m CONFIG_USB_SERIAL_CP210X=m CONFIG_USB_SERIAL_FTDI_SIO=m CONFIG_USB_SERIAL_PL2303=m " ] ||
    a54="$a54 the USB serial drivers are '$usbser', want CDC-ACM, CP210x, FTDI, Prolific and CH34x alone, as modules;"
usbser=$(find "$sys/lib/modules" \( -path '*/usb/serial/*' -o -path '*/usb/class/*' \) -name '*.ko*' 2>/dev/null | sed 's|.*/||; s|\.ko.*||' | LC_ALL=C sort | tr '\n' ' ')
[ "$usbser" = "cdc-acm ch341 cp210x ftdi_sio pl2303 usbserial " ] || a54="$a54 the USB serial modules in the system image are '$usbser';"
[ "$(sys_stat /usr/lib/con-ng/usb-serial | cut -d' ' -f2)" = "0/0" ] || a54="$a54 usb-serial, which loads them, is not in the system image as root's;"
rtcs=$(grep -sE '^CONFIG_RTC_DRV_[A-Z0-9_]+=[ym]$' "${kconfig:-/nonexistent}" | tr '\n' ' ')
[ "$rtcs" = "CONFIG_RTC_DRV_DS1307=y CONFIG_RTC_DRV_MAX6900=y " ] ||
    a54="$a54 the clock drivers are '$rtcs', want the DS1307 family's and the MAX6900's alone;"
grep -qi 'm41t' "$ext/board/con-ng/linux-overlay/arch/mips/alchemy/x15-devices.c" && a54="$a54 the board code names an M41T clock;"
for want in CONFIG_SYN_COOKIES=y CONFIG_RTC_HCTOSYS=y CONFIG_RTC_INTF_DEV=y CONFIG_NVMEM_SYSFS=y \
        CONFIG_PANIC_ON_OOPS=y CONFIG_SLAB_FREELIST_HARDENED=y CONFIG_SLAB_FREELIST_RANDOM=y \
        CONFIG_HARDENED_USERCOPY=y CONFIG_SOFT_WATCHDOG=y CONFIG_WATCHDOG_NOWAYOUT=y \
        CONFIG_SOFTLOCKUP_DETECTOR=y CONFIG_BOOTPARAM_SOFTLOCKUP_PANIC=y \
        CONFIG_BONDING=m CONFIG_NLS_CODEPAGE_437=m CONFIG_NLS_ISO8859_1=m CONFIG_NLS_UTF8=m; do
    grep -qsx "$want" "${kconfig:-/nonexistent}" || a54="$a54 want $want;"
done
grep -qsx 'CONFIG_FAT_DEFAULT_CODEPAGE=437' "${kconfig:-/nonexistent}" &&
    grep -qsx 'CONFIG_FAT_DEFAULT_IOCHARSET="iso8859-1"' "${kconfig:-/nonexistent}" ||
    a54="$a54 FAT's default character sets are not cp437 and iso8859-1 (the tables built);"
for m in nls_cp437.ko nls_iso8859-1.ko nls_utf8.ko; do
    find "$target/lib/modules" -name "$m" 2>/dev/null | grep -q . || a54="$a54 no $m in the root filesystem;"
done
other=$(find "$target/lib/modules" -name 'nls_*.ko' ! -name nls_base.ko ! -name nls_cp437.ko ! -name nls_iso8859-1.ko \
    ! -name nls_utf8.ko 2>/dev/null | head -3)
[ -z "$other" ] || a54="$a54 other character set modules: $other;"
[ "$(sys_stat /etc/init.d/S98watchdog)" = "-rwxr-xr-x 0/0" ] ||
    a54="$a54 /etc/init.d/S98watchdog in rootfs.squashfs is '$(sys_stat /etc/init.d/S98watchdog)', not root's 0755;"
grep -q -- '-T 120 -t 10' "$sys/etc/init.d/S98watchdog" 2>/dev/null || a54="$a54 S98watchdog does not arm a 120 s watchdog fed every 10 s;"
echo "$cpio_list" | grep -q 'etc/init.d/S98watchdog$' || a54="$a54 the kernel's copy has no S98watchdog;"
grep -qa 'softdog.soft_active_on_boot=1 softdog.soft_margin=300' "$images/vmlinux.bin" ||
    a54="$a54 the kernel does not start softdog at boot (no softdog.soft_active_on_boot=1 softdog.soft_margin=300);"
sys_prog watchdog || a54="$a54 no watchdog program in rootfs.squashfs;"
if [ -z "$a54" ]; then ok A54; else fail A54 "$a54"; fi

# A55 (fstrim-present): console-sync gives the space of deleted files back with fstrim (the
# recovery store, the log card, the settings partition): BusyBox's applet is in the system image.
if sys_prog fstrim; then ok A55; else fail A55 "no fstrim in rootfs.squashfs"; fi

# A56 (power supplies): con-supply is in the system image, root's, for everyone to run, and
# runs con-consoled supply, which the image's con-consoled knows (under qemu-mipsel it finds no
# files of the kernel's and says so, exit 3); the kernel has the supplies' files (x15-info.c).
a56=
f=/usr/sbin/con-supply
[ "$(sys_stat "$f")" = "-rwxr-xr-x 0/0" ] || a56="$a56 $f in rootfs.squashfs is '$(sys_stat "$f")', not root's 0755;"
grep -q '^exec /usr/sbin/con-consoled supply ' "$sys$f" 2>/dev/null || a56="$a56 $f does not run con-consoled supply;"
for s in supplies supply_a_failed supply_b_failed; do
    grep -qaw "$s" "$images/vmlinux.bin" || a56="$a56 no $s in the kernel;"
done
rc=0; got=$(timeout 60 qemu-mipsel -cpu 4Kc "$target/usr/sbin/con-consoled" supply 2>&1) || rc=$?
[ "$rc" = 3 ] && [ "$got" = "power supplies: not known on this unit" ] ||
    a56="$a56 con-consoled supply exits $rc and says '$got' under qemu-mipsel -cpu 4Kc;"
if [ -z "$a56" ]; then ok A56; else fail A56 "$a56"; fi

# A57 (udhcpd-present): eth1's DHCP server (console-sync runs it, only when one is set):
# BusyBox's applet is in the system image, and nothing starts it by itself.
a57=
sys_prog udhcpd || a57="no udhcpd in rootfs.squashfs;"
in_system /etc/init.d/S80dhcp-server && a57="$a57 a start script for a DHCP server;"
if [ -z "$a57" ]; then ok A57; else fail A57 "$a57"; fi

# A58: SSH to a device port and to a defined system, in emulation: inetd, ssh-gate and the
# image's own sshd, on a card whose system is a SquashFS image and whose host key is on the
# settings alone (from 2026-12-09 to 2026-12-23 every port's SSH closed at once there, for
# want of a key, and no check tried it) (tests/emu_portssh_scenario.sh).
a58=
if [ ! -f "$emu/vmlinux" ]; then
    a58=" no emulation kernel at $emu/vmlinux (run: make emu-kernel);"
else
    scen_log=$out/emu-portssh-scenario.log
    if sh "$repo/tests/emu_portssh_scenario.sh" "$out" "$emu/vmlinux" "$out/emu-portssh" > "$scen_log" 2>&1 &&
            [ "$(tail -1 "$scen_log")" = "scenario ok" ]; then
        :
    else
        a58=" $(tail -2 "$scen_log" | tr '\n' ' '); log: $scen_log;"
    fi
fi
if [ -z "$a58" ]; then ok A58; else fail A58 "$a58"; fi

# A59: con-neighbours (LLDP and CDP): a static MIPS program in the system image, not in the
# kernel's copy; with this machine's memory it would run, and it takes no wrong options.
a59=
f=$target/usr/libexec/con-ng/con-neighbours
if [ ! -x "$f" ]; then
    a59=" no usr/libexec/con-ng/con-neighbours;"
else
    readelf -h "$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a59="$a59 not a MIPS program;"
    readelf -l "$f" 2>/dev/null | grep -q 'INTERP\|DYNAMIC' && a59="$a59 not statically linked;"
    in_system /usr/libexec/con-ng/con-neighbours || a59="$a59 not in rootfs.squashfs;"
    echo "$files" | grep -q 'con-neighbours$' && a59="$a59 in the kernel's copy;"
    timeout 60 qemu-mipsel -cpu 4Kc "$f" memory || a59="$a59 'memory' exits $? under qemu-mipsel;"
    rc=0; timeout 60 qemu-mipsel -cpu 4Kc "$f" -listen eth0 2> /dev/null || rc=$?
    [ "$rc" = 2 ] || a59="$a59 without an account it exits $rc, not 2;"
fi
if [ -z "$a59" ]; then ok A59; else fail A59 "$a59"; fi

# A60: con-proxyd and con-proxydial (systems reached through a port of the unit) are both in the system
# image or both not (PROXY= at the build; with PROXY=1 here they must be there), never in the kernel's copy; con-proxydial has its OpenSSL
# inside, and the image's own library no SSL 3.
a60=
there=0
for p in con-proxyd con-proxydial; do
    f=$target/usr/libexec/con-ng/$p
    echo "$files" | grep -q "$p\$" && a60="$a60 $p is in the kernel's copy;"
    in_system "/usr/libexec/con-ng/$p" || continue
    there=$((there + 1))
    readelf -h "$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a60="$a60 $p is not a MIPS program;"
    rc=0; said=$(timeout 60 qemu-mipsel -cpu 4Kc -L "$target" "$f" 2>&1) || rc=$?
    { [ "$rc" = 2 ] && echo "$said" | grep -q "^usage: $p "; } || a60="$a60 $p without options exits $rc and says '$said';"
done
case $there in
0) [ -z "${PROXY:-}" ] || a60="$a60 PROXY=$PROXY, and the programs are not there;" ;;
2) readelf -d "$target/usr/libexec/con-ng/con-proxydial" | grep -q 'NEEDED.*lib\(ssl\|crypto\)' && a60="$a60 con-proxydial uses the image's OpenSSL;" ;;
*) a60="$a60 one of the two programs alone;" ;;
esac
readelf -Ws "$target/usr/lib/libssl.so.3" 2>/dev/null | grep -q ' SSLv3_client_method' && a60="$a60 the image's libssl has SSL 3;"
if [ -z "$a60" ]; then ok A60; else fail A60 "$a60"; fi

# A61: con-devtls (the systems' screens) is in the system image if and only if the web UI has a viewer
# (SCREENS= at the build), and never in the kernel's copy; it starts with the image's libraries.
a61=
f=$target/usr/libexec/con-ng/con-devtls
echo "$files" | grep -q 'con-devtls$' && a61="$a61 in the kernel's copy;"
if "$out/host/bin/go" version -m "$target/usr/sbin/con-consoled" 2>/dev/null | grep -q 'build[[:space:]]*-tags=.*screen_'; then
    in_system /usr/libexec/con-ng/con-devtls || a61="$a61 a viewer, but no con-devtls in rootfs.squashfs;"
    readelf -h "$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a61="$a61 not a MIPS program;"
    rc=0; said=$(timeout 60 qemu-mipsel -cpu 4Kc -L "$target" "$f" 2>&1) || rc=$?
    [ "$rc" = 2 ] && echo "$said" | grep -q '^usage: con-devtls ' || a61="$a61 without options it exits $rc and says '$said';"
else
    in_system /usr/libexec/con-ng/con-devtls && a61="$a61 con-devtls without a viewer;"
fi
if [ -z "$a61" ]; then ok A61; else fail A61 "$a61"; fi

# A62: con-aaa-tls (the questions to an LDAP directory) is in the system image if and only if con-consoled
# was built to use it (LDAP= at the build), and never in the kernel's copy. It links nothing but what the
# image has, and no LDAP library; it knows the command, and the kernel has the filter it shuts itself in with.
a62=
f=$target/usr/lib/con-ng/con-aaa-tls
echo "$files" | grep -q 'con-aaa-tls$\|con-ldap$' && a62="$a62 in the kernel's copy;"
echo "$syslist" | grep -q '/libldap\|/liblber' && a62="$a62 an LDAP library in rootfs.squashfs;"
if "$out/host/bin/go" version -m "$target/usr/sbin/con-consoled" 2>/dev/null | grep -Eq 'build[[:space:]]*-tags=(.*,)?ldap(,|$)'; then
    in_system /usr/sbin/con-ldap || a62="$a62 LDAP, but no con-ldap;"
    in_system /usr/lib/con-ng/con-aaa-tls || a62="$a62 LDAP, but no con-aaa-tls in rootfs.squashfs;"
    readelf -h "$f" 2>/dev/null | grep -q 'Machine:.*MIPS' || a62="$a62 not a MIPS program;"
    for lib in $(readelf -dW "$f" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p'); do
        case $lib in libssl.so.* | libcrypto.so.* | libc.so* | libatomic.so.* | libgcc_s.so.* | ld*.so*) ;; *) a62="$a62 it needs $lib;" ;; esac
        in_system "/usr/lib/$lib" || in_system "/lib/$lib" || a62="$a62 the image has no $lib;"
    done
    rc=0; said=$(echo x | timeout 60 qemu-mipsel -cpu 4Kc -L "$target" "$f" ldap-login 2>&1) || rc=$?
    [ "$rc" = 1 ] || a62="$a62 with a damaged question for ldap-login it exits $rc, not 1: $said;"
    grep -qsx 'CONFIG_SECCOMP_FILTER=y' "${kconfig:-/nonexistent}" || a62="$a62 the kernel has no CONFIG_SECCOMP_FILTER;"
else
    in_system /usr/lib/con-ng/con-aaa-tls && a62="$a62 con-aaa-tls without LDAP in con-consoled;"
    in_system /usr/sbin/con-ldap && a62="$a62 con-ldap without LDAP in con-consoled;"
fi
if [ -z "$a62" ]; then ok A62; else fail A62 "$a62"; fi

exit $failed
