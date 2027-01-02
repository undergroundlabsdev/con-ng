#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check the build output for the Opengear ACM7004-2 (make acm7000-build) against what its boot loader and the
# features need. Runs on the build VM; test_artifacts.sh starts it when its OUT_DIR holds this board's image.
#
# Usage: tests/test_artifacts_acm.sh OUT_DIR      (only read)
# Prints "ok M<n>" or "FAIL M<n>: <reason>" for each of checks M1-M4; exits non-zero if any failed.
#
# Programs, modules and overlays are looked for in the system for the flash (rootfs.squashfs), unpacked; the image
# for RAM is made from the same tree.
set -u
out=${1:?usage: test_artifacts_acm.sh OUT_DIR}
repo=$(cd "$(dirname "$0")/.." && pwd)
images=$out/images
boards=$repo/br-external/board
failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1:$2"; failed=1; }
tmp=$(mktemp -d "${TMPDIR:-/srv/slc16/tmp}/acm-artifacts.XXXXXX") || { echo "FAIL: no temporary directory"; exit 1; }
trap 'chmod -R u+rwX "$tmp"; rm -rf "$tmp"' EXIT
sys=$tmp/root
# (its exit status is 2 for the device nodes and owners that an ordinary user cannot make)
"$out/host/bin/unsquashfs" -q -n -d "$sys" "$images/rootfs.squashfs" > "$tmp/log" 2>&1
chmod -R u+rwX "$sys"
list=$("$out/host/bin/unsquashfs" -lln "$images/rootfs.squashfs" 2> /dev/null)

# M1: the files of the kit, whole, and what the flash image says of itself.
m=
for f in acm7000-ram.img acm7000-flash.img; do
    want=$(sed -n "s/^\([0-9a-f]\{64\}\)  $f\$/\1/p" "$images/acm7000.sha256")
    [ -n "$want" ] && [ "$(sha256sum < "$images/$f" | cut -d' ' -f1)" = "$want" ] || m="$m $f is not what acm7000.sha256 says;"
    [ "$(head -c 4 "$images/$f" | od -An -tx1 | tr -d ' ')" = 453dcd28 ] || m="$m $f does not begin as the boot loader wants it;"
done
text=$(tail -c +513 "$images/acm7000-flash.img" | head -c 512 | tr -d '\000')
size=$(stat -c %s "$images/acm7000-flash.img")
[ "$(echo "$text" | head -n 1)" = "con-ng ACM7000 flash image 1" ] || m="$m acm7000-flash.img does not say what it is;"
for l in "version $(cat "$sys/etc/con-ng-root")" "size $size" reads-sealed-1 joins-1; do
    echo "$text" | grep -qxF "$l" || m="$m acm7000-flash.img does not say '$l';"
done
[ "$size" -le "$(sed -n 's/^MAXBYTES=//p' "$boards/opengear-acm7000/rootfs-overlay/usr/sbin/con-update")" ] || m="$m acm7000-flash.img is too long for con-update: $size bytes;"
# (the boot loader copies 3 MB, and the small file system of a start from the flash comes behind the kernel)
[ "$(stat -c %s "$images/zImage")" -lt 3000000 ] || m="$m the kernel is too long for the boot loader;"
[ -x "$sys/usr/lib/con-ng/con-ubi" ] && ! grep -qa 'ld-musl' "$sys/usr/lib/con-ng/con-ubi" || m="$m con-ubi is not there, or not static;"
sh -n "$boards/opengear-acm7000/install/con-ng-flash" || m="$m con-ng-flash does not parse;"
if [ -z "$m" ]; then ok M1; else fail M1 "$m"; fi

# M2: the programs.
m=
for p in usr/sbin/sshd usr/libexec/con-ng/ssh usr/libexec/con-ng/ssh-keygen usr/libexec/con-ng/con-askpass usr/libexec/con-ng/con-neighbours \
    usr/libexec/con-ng/con-announce usr/libexec/con-ng/con-recovery-shell usr/lib/con-ng/con-aaa-tls usr/lib/con-ng/con-answers usr/lib/con-ng/uplink-files \
    usr/bin/con-attach usr/bin/con-uplink usr/sbin/con-consoled \
    sbin/modprobe sbin/rmmod bin/ping6 sbin/udhcpc usr/sbin/udhcpd usr/sbin/ntpd usr/bin/flock sbin/fstrim sbin/watchdog; do
    [ -x "$sys/$p" ] || [ -L "$sys/$p" ] || m="$m no $p;"
done
for p in e2fsck mke2fs tune2fs e2label mkfs.fat fsck.fat mkfs.exfat fsck.exfat tcpdump ethtool; do
    for d in sbin usr/sbin bin usr/bin none; do [ ! -x "$sys/$d/$p" ] || break; done
    [ $d != none ] || m="$m no $p;"
done
echo "$list" | grep -q '^-rwsr-xr-x 0/0 .*squashfs-root/usr/bin/doas$' || m="$m doas is not there, root's and setuid;"
if [ -z "$m" ]; then ok M2; else fail M2 "$m"; fi

# M3: the kernel's modules: bonding; USB serial adapters; USB drives and their file systems; the processor's cipher engine.
m=
for k in bonding usbserial cdc-acm cp210x ftdi_sio pl2303 ch341 usb-storage sd_mod scsi_mod ext4 jbd2 vfat exfat ntfs3 \
    nls_cp437 nls_iso8859-1 nls_utf8 marvell-cesa nf_tables; do
    [ -n "$(find "$sys/lib/modules" -name "$k.ko*")" ] || m="$m no $k;"
done
[ -n "$(find "$sys/lib/modules" -name modules.dep)" ] || m="$m no modules.dep;"
if [ -z "$m" ]; then ok M3; else fail M3 "$m"; fi

# M4: the two overlays: the SLC's files, this board's over them, and nothing of the SLC's card, FPGA and boot loader.
m=
over=$boards/opengear-acm7000/rootfs-overlay
for o in "$boards/con-ng/rootfs-overlay" "$over"; do
    for f in $(cd "$o" && find . -type f); do
        f=${f#./}
        case "$f" in
        etc/init.d/S39ramnet | etc/init.d/S60fpga | usr/share/con-ng/fpga/* | usr/lib/con-ng/card-layout | usr/lib/con-ng/choose-root | \
            usr/lib/con-ng/fpga-load | usr/lib/con-ng/kexec-empty.dtb | usr/lib/con-ng/ram-once)
            [ ! -e "$sys/$f" ] || m="$m $f is the SLC's;"
            continue ;;
        esac
        [ "$o" = "$over" ] || [ ! -e "$over/$f" ] || continue
        cmp -s "$o/$f" "$sys/$f" || m="$m $f is not this source's;"
    done
done
if [ -z "$m" ]; then ok M4; else fail M4 "$m"; fi
exit $failed
