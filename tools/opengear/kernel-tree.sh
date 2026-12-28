#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Make the Opengear IM42xx kernel source tarball from public sources.
#
# Usage: kernel-tree.sh DL-DIR OUT-TARBALL
#
# The tree is SUSE's SLE 15 SP3 kernel 5.3.18 (the last kernel line with KS8695 support),
# from SUSE's public source RPM, with our patches on top:
#   1. DL-DIR/kernel-source-5.3.18-150300.59.106.1.src.rpm is fetched from SUSE if it is
#      not there (a download is kept only once its SHA-256 matches), and its SHA-256 is
#      checked;
#   2. linux-5.3.tar.xz from the RPM is patched with SUSE's series.conf, through SUSE's
#      `guards` with no symbols (58,373 patches, `patch -F0`, as SUSE's apply-patches);
#   3. then br-external/board/opengear-im42xx/linux-patches/*.patch in order (`-F2`);
#   4. the tree, as linux-5.3.18-con-ng-og/, is packed reproducibly: the same inputs give
#      the same bytes (sorted names, fixed mtime and owners, single-threaded xz).
# The first patch that does not apply stops the run. The work is done in
# OUT-TARBALL.work, which must not exist (an existing one is refused, never reused) and
# is removed at the end; OUT-TARBALL appears only when complete.
# Exit status: 0 done, 1 failed, 2 usage.
set -eu
umask 022
export LC_ALL=C

RPM=kernel-source-5.3.18-150300.59.106.1.src.rpm
URL=https://download.opensuse.org/update/leap/15.3/sle/src/$RPM
SHA256=a6d37cdbf70dd15fd8ad7beb448efa69538a56197480ab354da24b4b40014a96
SERIES_COUNT=58373
NAME=linux-5.3.18-con-ng-og
MTIME=@1670889600

[ $# -eq 2 ] || { echo "usage: $0 DL-DIR OUT-TARBALL" >&2; exit 2; }
dl=$1 out=$2
# Absolute, as the script changes directory before it writes the tarball.
case $dl in /*) ;; *) dl=$PWD/$dl ;; esac
case $out in /*) ;; *) out=$PWD/$out ;; esac
here=$(cd "$(dirname "$0")" && pwd)
patches=$(cd "$here/../.." && pwd)/br-external/board/opengear-im42xx/linux-patches
work=$out.work

die() { echo "kernel-tree: $*" >&2; exit 1; }

part= owned=
cleanup() {
    [ -z "$part" ] || rm -f "$part"
    [ -z "$owned" ] || rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

sha256() { sha256sum "$1" | cut -d' ' -f1; }

[ ! -e "$work" ] || die "the work directory $work exists (from an earlier run?): remove it first"
ls "$patches"/*.patch > /dev/null 2>&1 || die "no patches in $patches"

# 1. The source RPM.
if [ ! -e "$dl/$RPM" ]; then
    mkdir -p "$dl"
    part=$dl/.$RPM.part.$$
    echo "kernel-tree: fetching $URL"
    if command -v curl > /dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$part" "$URL" || die "could not fetch $URL"
    elif command -v wget > /dev/null 2>&1; then
        wget -q -O "$part" "$URL" || die "could not fetch $URL"
    else
        die "neither curl nor wget is installed"
    fi
    got=$(sha256 "$part")
    [ "$got" = "$SHA256" ] || die "the download from $URL has SHA-256 $got, expected $SHA256 (not kept)"
    mv "$part" "$dl/$RPM"
    part=
fi
got=$(sha256 "$dl/$RPM")
[ "$got" = "$SHA256" ] || die "$dl/$RPM has SHA-256 $got, expected $SHA256: remove it to fetch it again"

mkdir -p "$(dirname "$out")"
mkdir "$work" 2> /dev/null || die "could not make the work directory $work"
owned=1

# 2. Unpack the RPM, the kernel and SUSE's patches.
echo "kernel-tree: unpacking $RPM"
python3 -I "$here/rpm-payload.py" "$dl/$RPM" > "$work/payload"
case $(od -An -tx1 -N6 "$work/payload" | tr -d ' \n') in
1f8b*) gzip -dc "$work/payload" > "$work/payload.cpio" ;;
fd377a585a00) xz -dc "$work/payload" > "$work/payload.cpio" ;;
*) die "unknown payload compression in $RPM" ;;
esac
mkdir "$work/srpm"
(cd "$work/srpm" && cpio -idm --quiet --no-absolute-filenames < "$work/payload.cpio")
rm -f "$work/payload" "$work/payload.cpio"
for f in guards series.conf linux-5.3.tar.xz; do
    [ -f "$work/srpm/$f" ] || die "$RPM has no $f"
done

mkdir "$work/unpack" "$work/patches"
tar --no-same-permissions -C "$work/unpack" -xJf "$work/srpm/linux-5.3.tar.xz"
[ -d "$work/unpack/linux-5.3" ] || die "linux-5.3.tar.xz has no linux-5.3/"
mv "$work/unpack/linux-5.3" "$work/$NAME"
for a in "$work"/srpm/patches.*.tar.bz2; do
    tar --no-same-permissions -C "$work/patches" -xjf "$a"
done

# 3. SUSE's series, as their apply-patches does it with no symbols.
perl "$work/srpm/guards" < "$work/srpm/series.conf" > "$work/series" 2> "$work/guards.err" ||
    die "guards failed: $(cat "$work/guards.err")"
n=$(wc -l < "$work/series")
[ "$n" -eq "$SERIES_COUNT" ] || die "series.conf selects $n patches, expected $SERIES_COUNT"
echo "kernel-tree: applying SUSE's $n patches"
cd "$work/$NAME"
i=0
while IFS= read -r p; do
    i=$((i + 1))
    patch -s -N -p1 -F0 -E --no-backup-if-mismatch -i "$work/patches/$p" < /dev/null ||
        die "SUSE patch $i of $n does not apply: $p"
    [ $((i % 5000)) -ne 0 ] || echo "kernel-tree: $i of $n"
done < "$work/series"

# 4. Ours.
for p in "$patches"/*.patch; do
    echo "kernel-tree: applying $(basename "$p")"
    patch -s -N -p1 -F2 -E --no-backup-if-mismatch -i "$p" < /dev/null || die "$(basename "$p") does not apply"
done

# 5. A reproducible tarball.
cd "$work"
echo "kernel-tree: packing $NAME"
tar --format=gnu --sort=name --mtime="$MTIME" --owner=0 --group=0 --numeric-owner \
    -cf "$work/tree.tar" "$NAME"
xz -T1 -c "$work/tree.tar" > "$work/tree.tar.xz"
mv "$work/tree.tar.xz" "$out"
echo "kernel-tree: $out"
echo "sha256  $(sha256 "$out")  $(basename "$out")"
