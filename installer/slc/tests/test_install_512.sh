#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The install script on a stock 512 MB dual-bank card image (Lantronix 6.1.0.0, from the
# archive: not in this repository; skipped without it), on a card a little larger than the
# image (cards of one size differ): con-ng's 512 MB table (the banks as on 256 MB, the
# settings area larger), each bank's kernel and system image exactly as released, the FPGA
# design file on the settings (which have a journal) and in no bank, the network settings, and
# a card it does not know refused with nothing changed.
set -u
# unpack IMAGE: an archive image's bytes, from IMAGE.gz or IMAGE unpacked (either may be there)
unpack() { if [ -s "$1.gz" ]; then zcat "$1.gz"; else cat "$1"; fi; }
have() { [ -s "$1.gz" ] || [ -s "$1" ]; }
cd "$(dirname "$0")/.."
ARCHIVE=${SLC_ARCHIVE:-/nonexistent-stock-archive}
IMG=$ARCHIVE/image/512M/image512dbOLD.bin-6.1.0.0
have "$IMG" || { echo "SKIP (no $IMG)"; exit 0; }
export PATH=/sbin:/usr/sbin:$PATH
for t in sfdisk debugfs mke2fs e2fsck; do command -v $t > /dev/null || { echo "SKIP (no $t)"; exit 0; }; done
T=$(mktemp -d "${TMPDIR:-/tmp}"/slci512.XXXX); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
script=$PWD/br-external/board/installer/rootfs-overlay/usr/lib/slc-installer/install
cc -O2 -o "$T/slc-verify" src/slc-verify.c third_party/monocypher/monocypher.c third_party/monocypher/monocypher-ed25519.c -Ithird_party/monocypher
openssl genpkey -algorithm ed25519 -out "$T/key.pem"
openssl pkey -in "$T/key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n' > "$T/pub"
mkdir -p "$T/tree/usr/share/con-ng/fpga" "$T/images"; echo con-ng > "$T/tree/etc-marker"
# sysimage FILE: a small system image. A real SquashFS image where mksquashfs is here; else a
# stand-in with SquashFS's magic and whole sectors (4 KiB, as the build pads it): the installer
# never mounts the image, it writes it and hashes it.
sysimage() {
    mk=$(command -v mksquashfs || true)
    if [ -n "$mk" ]; then
        "$mk" "$T/tree" "$1" -noappend -all-root -quiet > /dev/null 2>&1 || fail "mksquashfs"
        truncate -s $((($(wc -c < "$1") + 4095) / 4096 * 4096)) "$1"
    else
        { printf hsqs; head -c $((300 * 4096 - 4)) /dev/urandom; } > "$1"
    fi
    [ "$(head -c 4 "$1")" = hsqs ] || fail "test setup: the system image"
}
sysimage "$T/images/rootfs.squashfs"
printf '#!/bin/sh\n' > "$T/images/con-update"
python3 -c 'import sys,os; h=bytearray(64); h[0:4]=bytes.fromhex("27051956"); open(sys.argv[1],"wb").write(bytes(h)+os.urandom(300000))' "$T/images/uImage-uncompressed"
echo 0123456789abcdef0123456789abcdef01234567 > "$T/images/deployed-commit"
sh tools/make-release.sh 0.0.1-t "$T/images" "$T/rel" "$T/key.pem" > /dev/null || fail "make-release"
mkdir -p "$T/src/latest" "$T/src/releases"; cp -r "$T/rel/0.0.1-t" "$T/src/releases/"
cp "$T/rel/0.0.1-t/manifest" "$T/rel/0.0.1-t/manifest.sig" "$T/src/latest/"
unpack "$IMG" > "$T/card.img"; truncate -s $((1001952 * 512)) "$T/card.img"   # a card 1008 sectors larger
echo "system type : Lantronix X15 (SLC)" > "$T/cpuinfo"; echo "MemTotal: 126000 kB" > "$T/meminfo"
echo "x15.bank=2 console=ttyS1,9600" > "$T/cmdline"
run() {
    rm -rf "$T/work"
    PATH="$T:$PATH" SLCI_DISK="$T/card.img" SLCI_PANEL="$T/panel" SLCI_WORK="$T/work" SLCI_SOURCE_DIR="$T/src" \
    SLCI_PUBKEY="$T/pub" SLCI_CMDLINE="$T/cmdline" SLCI_CPUINFO="$T/cpuinfo" SLCI_MEMINFO="$T/meminfo" \
    SLCI_SKIP_NET=yes SLCI_NO_WAIT=1 SLCI_SETTLE=0 SLCI_RESTART=true sh "$script" > "$T/out" 2>&1
}
run; grep -q "installed" "$T/out" || fail "install: $(tail -5 "$T/out")"
got=$(sfdisk -d "$T/card.img" 2> /dev/null | sed -n 's/^[^ ]*\([0-9]\) : start= *\([0-9]*\), size= *\([0-9]*\), type=\([0-9a-f]*\).*/\1 \2 \3 \4/p' | tr '\n' ';')
[ "$got" = "1 32 131040 83;2 131072 661504 83;3 792576 32768 83;4 825344 175600 5;5 825376 131040 83;6 956448 32768 83;" ] || fail "table: $got"
k=$(sed -n 's/^kernel [^ ]* \([0-9]*\) \([0-9a-f]*\)$/\1 \2/p' "$T/src/latest/manifest"); set -- $k
for s in 792576 956448; do
    [ "$(dd if="$T/card.img" bs=512 skip=$s count=$((($1 + 511) / 512)) 2> /dev/null | head -c "$1" | sha256sum | cut -d' ' -f1)" = "$2" ] || fail "kernel at $s"
done
y=$(sed -n 's/^system [^ ]* \([0-9]*\) \([0-9a-f]*\)$/\1 \2/p' "$T/src/latest/manifest"); set -- $y
[ $# = 2 ] || fail "test setup: the manifest's system line"
for o in 32 825376; do
    [ "$(dd if="$T/card.img" bs=512 skip=$o count=$(($1 / 512)) 2> /dev/null | sha256sum | cut -d' ' -f1)" = "$2" ] || fail "system at $o is not the released image"
done
jam=03dc85e35830ea710ad6d3bb68f50626be62dcb2338ae53cf349303a084c23fd
# The FPGA design file is in no bank.
for o in 32 825376; do
    rm -f "$T/j"
    debugfs -R "dump /usr/share/con-ng/fpga/multi1_rev1.jam $T/j" "$T/card.img?offset=$((o * 512))" > /dev/null 2>&1
    [ -s "$T/j" ] && fail "the FPGA file is in the bank at $o"
done
st="$T/card.img?offset=$((131072 * 512))"
debugfs -R stats "$st" 2> /dev/null | grep -q "volume name: *con-ng-state" || fail "state label"
[ "$(debugfs -R stats "$st" 2> /dev/null | sed -n 's/^Block count: *//p')" -ge 330000 ] || fail "the state does not fill partition 2"
case " $(debugfs -R stats "$st" 2> /dev/null | sed -n 's/^Filesystem features: *//p') " in
*" extent "*|*" 64bit "*|*" metadata_csum "*) fail "the state is more than ext2 with a journal" ;;
*" has_journal "*) ;;
*) fail "the state has no journal" ;;
esac
debugfs -R "dump /fpga/multi1_rev1.jam $T/j" "$st" > /dev/null 2>&1; [ "$(sha256sum < "$T/j" | cut -d' ' -f1)" = "$jam" ] || fail "FPGA file on the state"
# 6.x ships no rev0 design: none put on the card, and the install goes on.
debugfs -R "stat /fpga/multi1_rev0.jam" "$st" 2>/dev/null | grep -q "Inode:" && fail "a rev0 design appeared from a 6.1 card"
debugfs -R "cat /import/network.json" "$st" 2> /dev/null | grep -q '"trial": "stock"' || fail "no network settings"
e2fsck -fn "$st" > /dev/null 2>&1 || fail "the state does not check clean"
# A card of no known layout (the stock 512 MB table with partition 6 moved): refused, unchanged.
unpack "$IMG" > "$T/card.img"; truncate -s $((1001952 * 512)) "$T/card.img"
printf 'label: dos\nunit: sectors\n1 : start=63, size=282177, type=83\n2 : start=282240, size=383040, type=83\n3 : start=665280, size=26208, type=83\n4 : start=691488, size=309456, type=5\n5 : start=691551, size=282177, type=83\n6 : start=973791, size=27000, type=83\n' |
    sfdisk --quiet --no-reread --no-tell-kernel "$T/card.img" > /dev/null 2>&1
before=$(sha256sum < "$T/card.img"); run
[ "$(sha256sum < "$T/card.img")" = "$before" ] || fail "an unknown card was changed"
grep -q STOP "$T/out" || fail "an unknown card: $(tail -3 "$T/out")"
# A stock 256 MB image written to a 512 MB card (as the 5.4 test does): con-ng's 256 MB
# layout, the rest of the card unused.
IMG256=$ARCHIVE/image/256M/image256db.bin-5.4
if have "$IMG256"; then
    unpack "$IMG256" > "$T/card.img"; truncate -s $((1001952 * 512)) "$T/card.img"
    run; grep -q "installed" "$T/out" || fail "256 MB image on a 512 MB card: $(tail -3 "$T/out")"
    got=$(sfdisk -d "$T/card.img" 2> /dev/null | sed -n 's/^[^ ]*\([0-9]\) : start= *\([0-9]*\), size= *\([0-9]*\), type=\([0-9a-f]*\).*/\1 \2 \3 \4/p' | tr '\n' ';')
    [ "$got" = "1 32 131040 83;2 131072 163840 83;3 294912 32768 83;4 327680 174080 5;5 327712 131040 83;6 458784 32768 83;" ] ||
        fail "256 MB image on a 512 MB card: table $got"
fi
echo PASS
