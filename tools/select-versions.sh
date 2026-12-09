#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Choose and pin the kernel and Buildroot versions. Runs on the build VM.
#
# Kernel: the newest kernel.org longterm release (not end-of-life) whose source tree
# passes check-kernel-support.sh.
# Buildroot: the newest release of the series named in BUILDROOT_SERIES (such as 2026.08).
# If that is unset or "lts": of the series buildroot.org lists as "Long-term support".
# Toolchain kernel headers: the kernel's own series if that Buildroot knows it, otherwise
# the newest header series Buildroot bundles that is not newer than the kernel.
#
# A tarball's SHA-256 is pinned only after the publisher's PGP signature on the checksum
# file has been verified against the keys in keys/ (see keys/README.md).
#
# Writes $CON_NG_ROOT/versions.env (default /srv/slc16/versions.env) and a support report
# per kernel tried in $CON_NG_ROOT/log/.
set -eu

ROOT=${CON_NG_ROOT:-/srv/slc16}
DL=$ROOT/dl
TMP=$ROOT/tmp
LOG=$ROOT/log
here=$(cd "$(dirname "$0")" && pwd)
keys=$here/../keys
. "$keys/fingerprints.env"
. "$here/lib-versions.sh"
mkdir -p "$DL" "$TMP" "$LOG"

die() { echo "select-versions: $*" >&2; exit 1; }

fetch() { # URL DEST: download unless already present
    [ -s "$2" ] && return 0
    wget -q -T 60 -O "$2.part" "$1" || { rm -f "$2.part"; die "download failed: $1"; }
    mv "$2.part" "$2"
}

sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

# Print the signed text of a checksum file fetched from URL, or fail.
signed_text() { # URL KEY_FILE FINGERPRINT
    f=$TMP/signed.$$
    wget -q -T 30 -O "$f" "$1" || { rm -f "$f"; die "download failed: $1"; }
    if ! "$here/verify-signed.sh" "$f" "$2" "$3"; then
        rm -f "$f"
        die "signature check failed for $1"
    fi
    rm -f "$f"
}

# ---- kernel ------------------------------------------------------------------
candidates=$(wget -q -T 30 -O - https://www.kernel.org/releases.json | python3 -I -c '
import json, sys
releases = json.load(sys.stdin)["releases"]
versions = [r["version"] for r in releases if r["moniker"] == "longterm" and not r.get("iseol")]
versions.sort(key=lambda v: [int(x) for x in v.split(".")], reverse=True)
print("\n".join(versions))') || die "could not read kernel.org releases"
[ -n "$candidates" ] || die "kernel.org lists no supported longterm kernels"

linux_version=
for v in $candidates; do
    check_version "$v"
    base=https://cdn.kernel.org/pub/linux/kernel/v${v%%.*}.x
    tarball=linux-$v.tar.xz
    echo "kernel candidate $v"
    sums=$(signed_text "$base/sha256sums.asc" "$keys/kernel-org-autosigner.asc" "$KERNEL_ORG_FPR")
    want=$(echo "$sums" | awk -v f="$tarball" '$2 == f { print $1 }')
    [ -n "$want" ] || die "no signed checksum for $tarball"
    fetch "$base/$tarball" "$DL/$tarball"
    have=$(sha256_of "$DL/$tarball")
    [ "$want" = "$have" ] || die "checksum mismatch for $tarball (signed $want, downloaded $have)"

    rm -rf "$TMP/linux-$v"
    tar -C "$TMP" -xf "$DL/$tarball"
    report=$LOG/kernel-support-$v.txt
    if "$here/check-kernel-support.sh" "$TMP/linux-$v" > "$report"; then
        ok=yes
    else
        ok=no
    fi
    rm -rf "$TMP/linux-$v"
    sed "s/^/  /" "$report"
    if [ "$ok" = yes ]; then
        linux_version=$v
        linux_url=$base/$tarball
        linux_sha256=$have
        break
    fi
    echo "kernel $v lacks required support, trying the next longterm release"
done
[ -n "$linux_version" ] || die "no supported longterm kernel passes check-kernel-support.sh"
linux_series=$(echo "$linux_version" | cut -d. -f1,2)

# ---- Buildroot ---------------------------------------------------------------
br_base=https://buildroot.org/downloads
# The download page has a table with one row per supported series, such as
# "Long-term support | 2025.02.x | March 2028 | ..." and "Stable | 2026.08.x | December 2026 | ...".
br_page=$(wget -q -T 30 -O - https://buildroot.org/download.html |
    sed 's/<[^>]*>/ /g' | tr -s ' \t\n' ' ') || die "could not read buildroot.org's download page"
series=${BUILDROOT_SERIES:-lts}
if [ "$series" = lts ]; then
    series=$(echo "$br_page" | grep -oE 'Long-term support 20[0-9]{2}\.[0-9]{2}\.x' | head -1 |
        grep -oE '20[0-9]{2}\.[0-9]{2}') || die "could not find the long-term support series on buildroot.org"
fi
check_series "$series"
# Say what buildroot.org lists for that series today. A series that is not listed gets no
# more fixes. This is information for whoever runs the tool; it does not stop the pin.
status=$(echo "$br_page" |
    grep -oE "(Candidate|Stable|Old stable|Long-term support) ${series%.*}\\.${series#*.}\\.x [A-Z][a-z]+ 20[0-9]{2}" |
    head -1) || true
if [ -n "$status" ]; then
    label=${status%% 20[0-9][0-9].*}
    eol=${status##*.x }
    echo "Buildroot series $series on buildroot.org: $label, end of life $eol"
else
    echo "WARNING: Buildroot series $series is not on buildroot.org's list of supported series:" >&2
    echo "         it gets no more fixes (or the download page changed)." >&2
fi

buildroot_version=$(wget -q -T 30 -O - "$br_base/" |
    grep -oE "buildroot-${series%.*}\\.${series#*.}(\.[0-9]+)?\.tar\.xz\"" |
    sed 's/^buildroot-//; s/\.tar\.xz"$//' | sort -uV | tail -1)
[ -n "$buildroot_version" ] || die "no Buildroot $series release found"
check_version "$buildroot_version"
echo "Buildroot series $series, newest release $buildroot_version"

tarball=buildroot-$buildroot_version.tar.xz
sums=$(signed_text "$br_base/$tarball.sign" "$keys/buildroot-release.asc" "$BUILDROOT_FPR")
want=$(echo "$sums" | awk -v f="$tarball" '$1 == "SHA256:" && $3 == f { print $2 }')
[ -n "$want" ] || die "no signed checksum for $tarball"
fetch "$br_base/$tarball" "$DL/$tarball"
buildroot_sha256=$(sha256_of "$DL/$tarball")
[ "$want" = "$buildroot_sha256" ] || die "checksum mismatch for $tarball (signed $want, downloaded $buildroot_sha256)"
buildroot_url=$br_base/$tarball

"$here/unpack-tarball.sh" "$DL/$tarball" "$ROOT" "buildroot-$buildroot_version"
headers_cfg=$ROOT/buildroot-$buildroot_version/package/linux-headers/Config.in.host
if grep -qs "config BR2_PACKAGE_HOST_LINUX_HEADERS_CUSTOM_$(echo "$linux_series" | tr . _)\$" "$headers_cfg"; then
    headers=as-kernel
else
    # Headers older than the running kernel are fine; newer ones are not.
    headers=
    for s in $(grep -oE 'config BR2_KERNEL_HEADERS_[0-9]+_[0-9]+$' "$headers_cfg" |
            sed 's/.*HEADERS_//; s/_/./' | sort -rV); do
        if version_le "$s" "$linux_series"; then headers=$s; break; fi
    done
    [ -n "$headers" ] || die "Buildroot $buildroot_version bundles no kernel headers usable with $linux_series"
fi

# ---- result ------------------------------------------------------------------
cat > "$ROOT/versions.env" <<EOF
# Pinned by tools/select-versions.sh on $(date -u +%Y-%m-%d). Do not edit by hand.
# Hashes were taken from checksum files whose PGP signatures were verified (keys/).
LINUX_VERSION=$linux_version
LINUX_SERIES=$linux_series
LINUX_URL=$linux_url
LINUX_SHA256=$linux_sha256
BUILDROOT_VERSION=$buildroot_version
BUILDROOT_URL=$buildroot_url
BUILDROOT_SHA256=$buildroot_sha256
TOOLCHAIN_HEADERS=$headers
EOF
echo "wrote $ROOT/versions.env:"
cat "$ROOT/versions.env"
