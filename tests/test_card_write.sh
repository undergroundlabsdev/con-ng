#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/card-write.sh. Run from the repository root.
# Nothing real is written: a fake /sys tree, a fake mounts file and a plain file standing
# in for the card's partition 6.
set -eu
tool=$PWD/tools/card-write.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $1"; exit 1; }

sys=$work/sys
mounts=$work/mounts
part=$work/sdz6

# The original card: 501,760 sectors, and each partition's start and size in sectors.
make_sys() {
    rm -rf "$sys"
    mkdir -p "$sys/class/block/sdz"
    echo 501760 > "$sys/class/block/sdz/size"
    while read -r n start size; do
        mkdir -p "$sys/class/block/sdz$n"
        echo "$start" > "$sys/class/block/sdz$n/start"
        echo "$size" > "$sys/class/block/sdz$n/size"
    done <<EOF
1 32 143328
2 143360 184320
3 327680 14336
5 342048 143328
6 485408 16352
EOF
}

# make_image FILE LOAD_HEX TOTAL_BYTES [corrupt]: a valid uncompressed MIPS kernel uImage
# of TOTAL_BYTES (header included); "corrupt" breaks the magic number. ARCH_ID and TYPE_ID
# in the environment change the header's architecture (5 = MIPS) and type (2 = kernel).
make_image() {
    python3 - "$1" "$2" "$3" "${4:-}" <<'PY'
import os, struct, sys, zlib
path, load, total, corrupt = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3]), sys.argv[4]
arch, kind = int(os.environ.get("ARCH_ID", "5")), int(os.environ.get("TYPE_ID", "2"))
payload = bytes(range(256)) * ((total - 64) // 256) + bytes((total - 64) % 256)
def header(hcrc):
    return struct.pack(">IIIIIIIBBBB32s", 0x27051956, hcrc, 1796000000, len(payload), load, load,
                       zlib.crc32(payload) & 0xFFFFFFFF, 5, arch, kind, 0, b"con-ng")
data = bytearray(header(zlib.crc32(header(0)) & 0xFFFFFFFF) + payload)
if corrupt:
    data[0] ^= 0xFF
open(path, "wb").write(data)
PY
}

run() { CON_NG_SYSFS=$sys CON_NG_MOUNTS=$mounts "$tool" "$@"; }
sum() { sha256sum "$1" | cut -d' ' -f1; }
reset() { make_sys; : > "$mounts"; rm -f "$part"; truncate -s 8372224 "$part"; }

# refused NAME [ARGS...]: the tool must exit non-zero and leave the partition untouched.
refused() {
    name=$1; shift
    before=$(sum "$part")
    if run "$@" > "$work/out" 2>&1 < /dev/null; then fail "$name: was accepted"; fi
    [ "$(sum "$part")" = "$before" ] || fail "$name: the partition was changed"
    grep -q 'nothing was written' "$work/out" || fail "$name: does not say that nothing was written: $(cat "$work/out")"
}

good=$work/uImage
make_image "$good" 80100000 4160

# 1. Everything valid.
reset
run --yes "$good" "$part" > "$work/out" 2>&1 || fail "valid write refused: $(cat "$work/out")"
grep -q 'written and verified' "$work/out" || fail "no 'written and verified' line: $(cat "$work/out")"
cmp -s -n 4160 "$good" "$part" || fail "the partition does not start with the image"
[ "$(stat -c %s "$part")" = 8372224 ] || fail "the partition file changed size"

# 2. A different card or disk in the reader.
reset; echo 1957888 > "$sys/class/block/sdz/size"
refused "1 GB card" --yes "$good" "$part"
reset; echo 485409 > "$sys/class/block/sdz6/start"
refused "partition 6 elsewhere" --yes "$good" "$part"
reset; echo 14337 > "$sys/class/block/sdz3/size"
refused "partition 3 of another size" --yes "$good" "$part"
reset; rm -rf "$sys/class/block/sdz5"
refused "partition 5 missing" --yes "$good" "$part"
reset; echo 33 > "$sys/class/block/sdz1/start"
refused "partition 1 elsewhere" --yes "$good" "$part"
reset; echo 184321 > "$sys/class/block/sdz2/size"
refused "partition 2 of another size" --yes "$good" "$part"

# 3. Only partition 6 may be the target.
reset; truncate -s 73383936 "$work/sdz5"
before=$(sum "$work/sdz5")
if run --yes "$good" "$work/sdz5" > "$work/out" 2>&1; then fail "partition 5 accepted as the target"; fi
[ "$(sum "$work/sdz5")" = "$before" ] || fail "partition 5 was changed"
reset
refused "target that does not exist" --yes "$good" "$work/sdy6"

# 4. Something on the card is mounted.
reset; echo "/dev/sdz2 /media/card vfat rw 0 0" > "$mounts"
refused "partition 2 mounted" --yes "$good" "$part"
reset; echo "/dev/sdy2 /media/other vfat rw 0 0" > "$mounts"
run --yes "$good" "$part" > /dev/null 2>&1 || fail "another disk's mount blocked the write"

# 5. The image.
reset; make_image "$work/big" 80100000 8372225
refused "image one byte too large" --yes "$work/big" "$part"
reset; make_image "$work/full" 80100000 8372224
run --yes "$work/full" "$part" > /dev/null 2>&1 || fail "an image that exactly fills the partition was refused"
cmp -s "$work/full" "$part" || fail "full-size image not written whole"
reset; make_image "$work/badmagic" 80100000 4160 corrupt
refused "corrupted magic" --yes "$work/badmagic" "$part"
reset; make_image "$work/wrongload" 84000000 4160
refused "wrong load address" --yes "$work/wrongload" "$part"
reset; ARCH_ID=2 make_image "$work/arm" 80100000 4160
refused "image for another architecture" --yes "$work/arm" "$part"
reset; TYPE_ID=3 make_image "$work/ramdisk" 80100000 4160
refused "image that is not a kernel" --yes "$work/ramdisk" "$part"
reset
refused "missing image" --yes "$work/no-such-image" "$part"

# 6. The question before writing.
reset
before=$(sum "$part")
if echo n | run "$good" "$part" > "$work/out" 2>&1; then fail "answer 'n' was accepted"; fi
[ "$(sum "$part")" = "$before" ] || fail "answer 'n': the partition was changed"
reset
before=$(sum "$part")
if run "$good" "$part" > "$work/out" 2>&1 < /dev/null; then fail "no answer was accepted"; fi
[ "$(sum "$part")" = "$before" ] || fail "no answer: the partition was changed"
reset
echo y | run "$good" "$part" > "$work/out" 2>&1 || fail "answer 'y' refused: $(cat "$work/out")"
cmp -s -n 4160 "$good" "$part" || fail "answer 'y': image not written"

# 7. "written and verified" is only said when the card really holds the image. A stand-in
#    for dd, first in PATH, plays a bad card: one that stores a wrong byte, and one that
#    fails outright.
realdd=$(command -v dd)
shim=$work/shim
mkdir -p "$shim"
{
    echo '#!/bin/sh'
    echo '# Write as asked, then spoil one byte of what was written.'
    echo "\"$realdd\" \"\$@\" || exit 1"
    echo 'for a in "$@"; do case "$a" in of=*) target=${a#of=} ;; esac; done'
    echo "printf '\\377' | \"$realdd\" of=\"\$target\" bs=1 seek=100 conv=notrunc status=none"
} > "$shim/dd"
chmod +x "$shim/dd"
reset
if PATH="$shim:$PATH" run --yes "$good" "$part" > "$work/out" 2>&1; then fail "a write that read back wrong was reported as success"; fi
grep -q 'VERIFY FAILED' "$work/out" || fail "bad read-back: no VERIFY FAILED: $(cat "$work/out")"
if grep -q 'written and verified' "$work/out"; then fail "bad read-back: still says 'written and verified'"; fi

printf '#!/bin/sh\nexit 1\n' > "$shim/dd"
reset
if PATH="$shim:$PATH" run --yes "$good" "$part" > "$work/out" 2>&1; then fail "a failed write was reported as success"; fi
grep -q 'WRITE FAILED' "$work/out" || fail "failed write: no WRITE FAILED: $(cat "$work/out")"
if grep -q 'written and verified' "$work/out"; then fail "failed write: still says 'written and verified'"; fi

echo PASS
