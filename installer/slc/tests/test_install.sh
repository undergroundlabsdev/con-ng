#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The install script on a stock 256 MB dual-bank card image (Lantronix 5.5e, from the
# archive: not in this repository; skipped without it), with a release signed by a test key:
#   - it refuses, changing nothing on the card, a release with a bad signature, a manifest of
#     another format (1 and 3), a system image too large for its partition, a damaged, a
#     changed and a short download, a compressed kernel, and a card that is not stock;
#   - it installs: con-ng's partition table, each bank's kernel and system image exactly as
#     released (SquashFS, written raw: nothing is put into it), the stock FPGA design files on
#     the state only, the state with a journal, the stock network settings as
#     import/network.json on it, and the state checks clean.
set -u
# unpack IMAGE: an archive image's bytes, from IMAGE.gz or IMAGE unpacked (either may be there)
unpack() { if [ -s "$1.gz" ]; then zcat "$1.gz"; else cat "$1"; fi; }
have() { [ -s "$1.gz" ] || [ -s "$1" ]; }
cd "$(dirname "$0")/.."
ARCHIVE=${SLC_ARCHIVE:-/nonexistent-stock-archive}
IMG=$ARCHIVE/image/256M/image256db.bin-5.5e
have "$IMG" || { echo "SKIP (no $IMG)"; exit 0; }
export PATH=/sbin:/usr/sbin:$PATH
for t in sfdisk debugfs mke2fs e2fsck; do command -v $t > /dev/null || { echo "SKIP (no $t)"; exit 0; }; done
T=$(mktemp -d "${TMPDIR:-/tmp}"/slci-test.XXXX); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
script=$PWD/br-external/board/installer/rootfs-overlay/usr/lib/slc-installer/install
cc -O2 -o "$T/slc-verify" src/slc-verify.c third_party/monocypher/monocypher.c third_party/monocypher/monocypher-ed25519.c -Ithird_party/monocypher
openssl genpkey -algorithm ed25519 -out "$T/key.pem"
openssl pkey -in "$T/key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n' > "$T/pub"

# A release: a small system image, a kernel blob, con-update.
mkdir -p "$T/tree/usr/share/con-ng/fpga" "$T/images"
echo con-ng > "$T/tree/etc-marker"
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
# uimage FILE COMP: a legacy uImage header (magic 27051956, compression byte 31) and a body
uimage() { python3 -c 'import sys,os; h=bytearray(64); h[0:4]=bytes.fromhex("27051956"); h[31]=int(sys.argv[2]); open(sys.argv[1],"wb").write(bytes(h)+os.urandom(300000))' "$1" "$2"; }
uimage "$T/images/uImage-uncompressed" 0
echo 0123456789abcdef0123456789abcdef01234567 > "$T/images/deployed-commit"
sh tools/make-release.sh 0.0.1-t "$T/images" "$T/rel" "$T/key.pem" > /dev/null || fail "make-release"
mkdir -p "$T/src/latest" "$T/src/releases"
cp -r "$T/rel/0.0.1-t" "$T/src/releases/"; cp "$T/rel/0.0.1-t/manifest" "$T/rel/0.0.1-t/manifest.sig" "$T/src/latest/"

unpack "$IMG" > "$T/card.img"
before=$(sha256sum < "$T/card.img")
echo "system type : Alchemy Lantronix X15" > "$T/cpuinfo"; echo "MemTotal: 126000 kB" > "$T/meminfo"
# The boot line the installer gets: the X15 kernel turns the loader's root= into x15.bank=N.
# The installer runs from bank 2, so the stock firmware ran on bank 1: its settings count.
echo "x15.bank=2 console=ttyS1,9600 ethaddr=02:00:00:00:00:01" > "$T/cmdline"
www="$T/card.img?offset=$((143360 * 512))"
debugfs -R "dump /1/xml/network.xml $T/net1.xml" "$www" > /dev/null 2>&1
sed 's|<HOSTNAME>[^<]*</HOSTNAME>|<HOSTNAME>bank-one</HOSTNAME>|' "$T/net1.xml" > "$T/net1b.xml"
debugfs -w -R "rm /1/xml/network.xml" "$www" > /dev/null 2>&1; debugfs -w -R "write $T/net1b.xml /1/xml/network.xml" "$www" > /dev/null 2>&1
debugfs -R "cat /1/xml/network.xml" "$www" 2> /dev/null | grep -q bank-one || fail "test setup: bank 1's settings"
before=$(sha256sum < "$T/card.img")
# SLCI_BUSYBOX=1 (or a host BusyBox found): the shell tools are BusyBox's, as on the unit;
# sfdisk and e2fsprogs stay the host's (the installer carries the real ones).
TOOLS=$T SH=sh
if command -v busybox > /dev/null && [ "${SLCI_BUSYBOX:-1}" = 1 ]; then
    mkdir -p "$T/bb"
    for a in sh awk sed tr head tail cut wc dd grep sha256sum cat cp mv rm mkdir sleep printf echo ls tee sort uniq od env; do
        ln -s "$(command -v busybox)" "$T/bb/$a"
    done
    TOOLS=$T/bb:$T SH=$T/bb/sh
fi
run() {
    : > "$T/restarts"; rm -rf "$T/work"
    PATH="$TOOLS:$PATH" SLCI_DISK="$T/card.img" SLCI_PANEL="$T/panel" SLCI_WORK="$T/work" SLCI_SOURCE_DIR="$T/src" \
    SLCI_PUBKEY="$T/pub" SLCI_CMDLINE="$T/cmdline" SLCI_CPUINFO="$T/cpuinfo" SLCI_MEMINFO="$T/meminfo" \
    SLCI_SKIP_NET=yes SLCI_NO_WAIT=1 SLCI_SETTLE=0 SLCI_RESTART="echo restart >> $T/restarts" "$SH" "$script" > "$T/out" 2>&1
}
unchanged() { [ "$(sha256sum < "$T/card.img")" = "$before" ] || fail "$1: the card was changed"; }

# Refusals: nothing changed.
cp "$T/src/latest/manifest.sig" "$T/good.sig"; sed 's/^./0/' "$T/good.sig" > "$T/src/latest/manifest.sig"
cmp -s "$T/good.sig" "$T/src/latest/manifest.sig" && sed 's/^./1/' "$T/good.sig" > "$T/src/latest/manifest.sig"
run; unchanged "bad signature"; grep -q "bad signature" "$T/out" || fail "bad signature: $(tail -3 "$T/out")"
[ -s "$T/restarts" ] || fail "bad signature: no restart"
cp "$T/good.sig" "$T/src/latest/manifest.sig"
# A manifest of another format, signed with the right key: the installer of this format
# reads neither the one before (1: the system as an xz file) nor one after.
cp "$T/src/latest/manifest" "$T/good.manifest"
sign() { openssl pkeyutl -sign -inkey "$T/key.pem" -rawin -in "$1" | od -An -tx1 | tr -d ' \n' > "$1.sig"; }
latest() { cp "$1" "$T/src/latest/manifest"; sign "$T/src/latest/manifest"; }   # a manifest, signed
k=$(sed -n 's/^kernel //p' "$T/good.manifest"); y=$(sed -n 's/^system //p' "$T/good.manifest")
set -- $y; S_NAME=$1 S_SIZE=$2 S_SHA=$3
printf 'con-ng-release 1\nversion 0.0.1-t\ncommit 0123456789abcdef0123456789abcdef01234567\nkernel %s\nrootfs con-ng-0.0.1-t-rootfs.ext2.xz 1000 %s 4194304 %s\n' "$k" "$S_SHA" "$S_SHA" > "$T/m1"
# The message names both formats and does not guess which side is the newer (format 1 is
# OLDER than this installer: "newer installer?" sent the reader the wrong way).
latest "$T/m1"; run; unchanged "format 1"; grep -q "STOP: release format 1" "$T/out" || fail "format 1: $(tail -3 "$T/out")"
grep -q "this installer installs release format 2; the release is format 1" "$T/out" || fail "format 1: the two formats are not named: $(tail -3 "$T/out")"
grep -qi "newer" "$T/out" && fail "format 1: the message guesses which is newer: $(tail -3 "$T/out")"
[ -s "$T/restarts" ] || fail "format 1: no restart"
sed '1s/.*/con-ng-release 3/' "$T/good.manifest" > "$T/m3"
latest "$T/m3"; run; unchanged "format 3"; grep -q "STOP: release format 3" "$T/out" || fail "format 3: $(tail -3 "$T/out")"
grep -q "this installer installs release format 2; the release is format 3" "$T/out" || fail "format 3: the two formats are not named: $(tail -3 "$T/out")"
grep -qi "newer" "$T/out" && fail "format 3: the message guesses which is newer"
# A first line that is no format line at all.
sed '1s/.*/something else/' "$T/good.manifest" > "$T/mx"
latest "$T/mx"; run; unchanged "no format line"; grep -q "STOP: unknown release" "$T/out" || fail "no format line: $(tail -3 "$T/out")"
[ "$(tail -c 100 "$T/panel" | wc -l)" -le 1 ] || fail "no format line: the panel got more than two lines"
# What mke2fs makes is known before the first write (review I4): a small filesystem is made
# in the work directory with the real one's options, and its features must be ext2's and
# has_journal, no more and no less. (Before, a mke2fs without journal support was found
# out after the partition table and bank 1 were written: a card half written.)
cp "$T/good.manifest" "$T/src/latest/manifest"; cp "$T/good.sig" "$T/src/latest/manifest.sig"
realmke2fs=$(command -v mke2fs); mkdir -p "$T/fake"; keeptools=$TOOLS; TOOLS=$T/fake:$TOOLS
# -j taken and no journal made, as BusyBox's mke2fs does.
printf '#!/bin/sh
for a in "$@"; do shift; [ "$a" = -j ] || set -- "$@" "$a"; done
exec %s "$@"
' "$realmke2fs" > "$T/fake/mke2fs"; chmod +x "$T/fake/mke2fs"
run; unchanged "mke2fs makes no journal"; grep -q "STOP: .*mke2fs" "$T/out" && grep -q "no journal" "$T/out" || fail "mke2fs makes no journal: $(tail -3 "$T/out")"
[ -s "$T/restarts" ] || fail "mke2fs makes no journal: no restart"
# A feature more than ext2's and the journal (a mke2fs.conf with other defaults): a system
# of before could not mount such settings.
printf '#!/bin/sh
exec %s -O extent "$@"
' "$realmke2fs" > "$T/fake/mke2fs"
run; unchanged "mke2fs adds a feature"; grep -q "STOP: .*mke2fs" "$T/out" && grep -q "extent" "$T/out" || fail "mke2fs adds a feature: $(tail -3 "$T/out")"
# No mke2fs that works at all.
printf '#!/bin/sh
exit 1
' > "$T/fake/mke2fs"
run; unchanged "mke2fs fails"; grep -q "STOP: .*mke2fs" "$T/out" || fail "mke2fs fails: $(tail -3 "$T/out")"
rm -f "$T/fake/mke2fs"; TOOLS=$keeptools
# A system image one byte larger than partition 1 less its last 4096 bytes (con-ng's one-shot
# mark): refused by the manifest's size, before the download.
room=$((131040 * 512 - 4096))
sed "s/^system .*/system $S_NAME $((room + 1)) $S_SHA/" "$T/good.manifest" > "$T/mbig"
latest "$T/mbig"; run; unchanged "system too large"; grep -q "STOP: system too big" "$T/out" || fail "system too large: $(tail -3 "$T/out")"
# A manifest with no system line.
grep -v '^system ' "$T/good.manifest" > "$T/mnone"
latest "$T/mnone"; run; unchanged "no system line"; grep -q "STOP" "$T/out" || fail "no system line: $(tail -3 "$T/out")"
grep -q "installed" "$T/out" && fail "no system line: installed"
cp "$T/good.manifest" "$T/src/latest/manifest"; cp "$T/good.sig" "$T/src/latest/manifest.sig"
# The download: a byte more, a byte changed (a wrong hash at the right size), and cut short.
f=$T/src/releases/0.0.1-t/$S_NAME; cp "$f" "$T/good.sqfs"
printf 'x' >> "$f"
run; unchanged "damaged image"; grep -q "download damaged" "$T/out" || fail "damaged image: $(tail -3 "$T/out")"
python3 -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[5000]^=1; open(sys.argv[2],"wb").write(bytes(b))' "$T/good.sqfs" "$f"
[ "$(wc -c < "$f")" = "$S_SIZE" ] || fail "test setup: the changed image"
run; unchanged "wrong hash"; grep -q "download damaged.*checksum" "$T/out" || fail "wrong hash: $(tail -3 "$T/out")"
head -c $((S_SIZE - 4096)) "$T/good.sqfs" > "$f"
run; unchanged "short download"; grep -q "download damaged" "$T/out" || fail "short download: $(tail -3 "$T/out")"
[ -s "$T/restarts" ] || fail "short download: no restart"
# Not a SquashFS image, though the manifest's size and hash are its own.
{ printf 'ext2'; tail -c +5 "$T/good.sqfs"; } > "$f"
sed "s/^system .*/system $S_NAME $S_SIZE $(sha256sum < "$f" | cut -d' ' -f1)/" "$T/good.manifest" > "$T/mext"
latest "$T/mext"; run; unchanged "not SquashFS"; grep -q "STOP: bad system image" "$T/out" || fail "not SquashFS: $(tail -3 "$T/out")"
cp "$T/good.sqfs" "$f"; cp "$T/good.manifest" "$T/src/latest/manifest"; cp "$T/good.sig" "$T/src/latest/manifest.sig"
# A release whose kernel is compressed (the SLC's U-Boot cannot unpack con-ng's): refused.
cp "$T/src/latest/manifest.sig" "$T/good.sig2"
mkdir -p "$T/gzimg"; cp "$T/images/rootfs.squashfs" "$T/images/con-update" "$T/images/deployed-commit" "$T/gzimg/"
uimage "$T/gzimg/uImage-uncompressed" 0
sh tools/make-release.sh 0.0.2-gz "$T/gzimg" "$T/rel" "$T/key.pem" > /dev/null || fail "make-release (gz)"
kf=$T/rel/0.0.2-gz/con-ng-0.0.2-gz-uImage
python3 -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[31]=1; open(sys.argv[1],"wb").write(bytes(b))' "$kf"
ks=$(sha256sum < "$kf" | cut -d' ' -f1); kz=$(wc -c < "$kf")
sed -i "s/^kernel .*/kernel con-ng-0.0.2-gz-uImage $kz $ks/" "$T/rel/0.0.2-gz/manifest"
openssl pkeyutl -sign -inkey "$T/key.pem" -rawin -in "$T/rel/0.0.2-gz/manifest" | od -An -tx1 | tr -d ' \n' > "$T/rel/0.0.2-gz/manifest.sig"
cp -r "$T/rel/0.0.2-gz" "$T/src/releases/"; cp "$T/rel/0.0.2-gz/manifest" "$T/rel/0.0.2-gz/manifest.sig" "$T/src/latest/"
run; unchanged "compressed kernel"; grep -q "STOP: kernel not bootable" "$T/out" || fail "compressed kernel: $(tail -3 "$T/out")"
cp "$T/good.manifest" "$T/src/latest/manifest"; cp "$T/good.sig2" "$T/src/latest/manifest.sig"
cp "$T/card.img" "$T/stock.img"; truncate -s 100M "$T/card.img"; before2=$(sha256sum < "$T/card.img")
run; [ "$(sha256sum < "$T/card.img")" = "$before2" ] || fail "a smaller card was changed"
grep -q "STOP" "$T/out" || fail "a smaller card: $(tail -3 "$T/out")"
mv "$T/stock.img" "$T/card.img"

# The install.
run; grep -q "installed" "$T/out" || fail "install: $(tail -5 "$T/out")"
[ "$(sfdisk -d "$T/card.img" 2> /dev/null | grep -c 'start=')" = 6 ] || fail "partition table"
sfdisk -d "$T/card.img" | grep -q "card.img1 : start= *32, size= *131040" || fail "partition 1: $(sfdisk -d "$T/card.img" | grep img1)"
k=$(sed -n 's/^kernel [^ ]* \([0-9]*\) \([0-9a-f]*\)$/\1 \2/p' "$T/src/latest/manifest")
set -- $k
for s in 294912 458784; do
    [ "$(dd if="$T/card.img" bs=512 skip=$s count=$((($1 + 511) / 512)) 2> /dev/null | head -c "$1" | sha256sum | cut -d' ' -f1)" = "$2" ] || fail "kernel at $s"
done
# Each bank holds exactly the released image: the first SIZE bytes of its system partition.
grep -q "^update con-ng-0.0.1-t-con-update " "$T/src/latest/manifest" || fail "test setup: no update line (the installer must not mind it)"
for o in 32 327712; do
    [ "$(dd if="$T/card.img" bs=512 skip=$o count=$((S_SIZE / 512)) 2> /dev/null | sha256sum | cut -d' ' -f1)" = "$S_SHA" ] || fail "system at $o is not the released image"
    [ "$(dd if="$T/card.img" bs=512 skip=$o count=1 2> /dev/null | head -c 4)" = hsqs ] || fail "system at $o is not SquashFS"
done
# The FPGA design files are in no bank (nothing is written into a system image): no ext2
# there for debugfs to read, and none of the installer's steps names one.
jam=03dc85e35830ea710ad6d3bb68f50626be62dcb2338ae53cf349303a084c23fd
jam0=597264c4bb7d68fbc23cff15fa34ea655d40400a667975554a9afc70d0b89a80
for o in 32 327712; do
    for n in multi1_rev1.jam multi1_rev0.jam; do
        rm -f "$T/j"
        debugfs -R "dump /usr/share/con-ng/fpga/$n $T/j" "$T/card.img?offset=$((o * 512))" > /dev/null 2>&1
        [ -s "$T/j" ] && fail "$n is in the bank at $o"
    done
done
grep -qi "bank [12] FPGA" "$T/out" "$T/panel" 2> /dev/null && fail "the installer still speaks of an FPGA file in a bank"
st="$T/card.img?offset=$((131072 * 512))"
debugfs -R stats "$st" 2> /dev/null | grep -q "volume name: *con-ng-state" || fail "state label"
# The state has a journal, and beside it ext2's features only (a system of before mounts it).
feat=$(debugfs -R stats "$st" 2> /dev/null | sed -n 's/^Filesystem features: *//p')
case " $feat " in *" has_journal "*) ;; *) fail "the state has no journal: $feat" ;; esac
for x in extent extents 64bit flex_bg huge_file metadata_csum dir_nlink extra_isize uninit_bg orphan_file; do
    case " $feat " in *" $x "*) fail "the state has $x: $feat" ;; esac
done
debugfs -R stats "$st" 2> /dev/null | grep -q "^Journal inode: *8" || fail "the state's journal inode"
debugfs -R "dump /fpga/multi1_rev1.jam $T/j" "$st" > /dev/null 2>&1; [ "$(sha256sum < "$T/j" | cut -d' ' -f1)" = "$jam" ] || fail "FPGA file on the state"
debugfs -R "dump /fpga/multi1_rev0.jam $T/j0" "$st" > /dev/null 2>&1; [ "$(sha256sum < "$T/j0" | cut -d' ' -f1)" = "$jam0" ] || fail "rev0 design on the state"
debugfs -R "cat /import/network.json" "$st" 2> /dev/null > "$T/net.json"
grep -q '"hostname": "bank-one"' "$T/net.json" || fail "not the running stock bank's settings: $(cat "$T/net.json")"
grep -q '"eth0": {"mode": "' "$T/net.json" && grep -q '"trial": "stock"' "$T/net.json" || fail "network settings: $(cat "$T/net.json")"
python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$T/net.json" || fail "network.json is not JSON: $(cat "$T/net.json")"
e2fsck -fn "$st" > /dev/null 2>&1 || fail "the state does not check clean"
grep -q "DO NOT POWER OFF" "$T/panel" 2> /dev/null || true
echo PASS
