#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/opengear/rpm-payload.py and tools/opengear/kernel-tree.sh. Run from the
# repository root. No network: the RPM is a tiny one made here, and curl/wget are stubs.
set -eu
top=$PWD
payload_tool=$top/tools/opengear/rpm-payload.py
tree_tool=$top/tools/opengear/kernel-tree.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $1"; exit 1; }

# A tiny RPM: a lead, a signature header (padded to 8 bytes), a main header and a gzip
# payload of a newc cpio holding one file. The payload is also written on its own, to
# compare with what the tool writes.
python3 -I - "$work" <<'PY'
import gzip, struct, sys
w = sys.argv[1]

def cpio_entry(name, data, mode):
    name = name.encode() + b'\0'
    fields = [0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
    hdr = b'070701' + b''.join(b'%08X' % v for v in fields) + name
    hdr += b'\0' * ((4 - len(hdr) % 4) % 4)
    return hdr + data + b'\0' * ((4 - len(data) % 4) % 4)

cpio = cpio_entry('hello.txt', b'hello from a tiny rpm\n', 0o100644)
cpio += cpio_entry('TRAILER!!!', b'', 0)
payload = gzip.compress(cpio, mtime=0)

def header(store):
    # One index entry (tag, type, offset, count) and a store of the given bytes.
    index = struct.pack('>iiii', 1000, 7, 0, len(store))
    return b'\x8e\xad\xe8\x01' + b'\0' * 4 + struct.pack('>II', 1, len(store)) + index + store

lead = b'\xed\xab\xee\xdb' + bytes([3, 0]) + struct.pack('>hh', 1, 1)
lead += b'tiny-1.0-1'.ljust(66, b'\0') + struct.pack('>hh', 5, 0) + b'\0' * 16
assert len(lead) == 96
sig = header(b'12345')          # 16 + 16 + 5 = 37 bytes: 3 bytes of padding follow
sig += b'\0' * ((8 - len(sig) % 8) % 8)
main = header(b'abc')           # the main header is not padded
open(w + '/tiny.rpm', 'wb').write(lead + sig + main + payload)
open(w + '/tiny.payload', 'wb').write(payload)
open(w + '/badlead.rpm', 'wb').write(b'\xde\xad\xbe\xef' + lead[4:] + sig + main + payload)
open(w + '/badheader.rpm', 'wb').write(lead + b'\x00\x01\x02\x03' + sig[4:] + main + payload)
open(w + '/short.rpm', 'wb').write(lead + sig[:20])
PY

# 1. The payload is written exactly: lead, padded signature header and main header skipped.
python3 -I "$payload_tool" "$work/tiny.rpm" > "$work/out.payload" || fail "good rpm rejected"
cmp -s "$work/out.payload" "$work/tiny.payload" || fail "payload differs"
gzip -dc "$work/out.payload" | grep -aq 'hello from a tiny rpm' || fail "payload does not hold the file"

# 2. A wrong lead magic exits 1 with "not an rpm" and writes nothing to stdout.
rc=0
python3 -I "$payload_tool" "$work/badlead.rpm" > "$work/out" 2> "$work/err" || rc=$?
[ "$rc" = 1 ] || fail "bad lead: exit $rc, expected 1"
grep -q 'not an rpm' "$work/err" || fail "bad lead: no 'not an rpm' message: $(cat "$work/err")"
[ ! -s "$work/out" ] || fail "bad lead: wrote to stdout"

# 3. A wrong header magic and a truncated file also exit 1.
for f in badheader short; do
    rc=0
    python3 -I "$payload_tool" "$work/$f.rpm" > "$work/out" 2> "$work/err" || rc=$?
    [ "$rc" = 1 ] || fail "$f: exit $rc, expected 1"
    [ ! -s "$work/out" ] || fail "$f: wrote to stdout"
done

# kernel-tree.sh: curl and wget stubs that "download" the tiny RPM (whose SHA-256 is not
# SUSE's) and record what they were asked for.
mkdir -p "$work/bin"
for t in curl wget; do
    cat > "$work/bin/$t" <<EOF
#!/bin/sh
echo "$t \$*" >> "$work/fetch.log"
out=
while [ \$# -gt 0 ]; do
    case "\$1" in -o | -O) out=\$2; shift ;; esac
    shift
done
[ -n "\$out" ] || exit 9
cp "$work/tiny.rpm" "\$out"
EOF
    chmod +x "$work/bin/$t"
done
rpm=kernel-source-5.3.18-150300.59.106.1.src.rpm

# 4. An empty DL-DIR: the RPM is fetched from SUSE's URL, its SHA-256 is wrong, the run
#    exits 1 and writes nothing (no tarball, no work directory, no download kept).
mkdir -p "$work/dl1" "$work/out1"
rc=0
PATH=$work/bin:$PATH sh "$tree_tool" "$work/dl1" "$work/out1/linux-5.3.18-con-ng-og.tar.xz" \
    > "$work/log" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "wrong SHA-256 (fetched): exit $rc, expected 1: $(cat "$work/log")"
grep -q "https://download.opensuse.org/update/leap/15.3/sle/src/$rpm" "$work/fetch.log" ||
    fail "not fetched from SUSE's URL: $(cat "$work/fetch.log" 2>/dev/null)"
grep -qi 'sha-256' "$work/log" || fail "no SHA-256 message: $(cat "$work/log")"
[ -z "$(ls -A "$work/dl1")" ] || fail "download kept in DL-DIR: $(ls -A "$work/dl1")"
[ -z "$(ls -A "$work/out1")" ] || fail "output written: $(ls -A "$work/out1")"

# 5. A DL-DIR holding an RPM with the wrong SHA-256: refused without fetching, nothing written.
mkdir -p "$work/dl2" "$work/out2"
cp "$work/tiny.rpm" "$work/dl2/$rpm"
rm -f "$work/fetch.log"
rc=0
PATH=$work/bin:$PATH sh "$tree_tool" "$work/dl2" "$work/out2/linux-5.3.18-con-ng-og.tar.xz" \
    > "$work/log" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "wrong SHA-256 (cached): exit $rc, expected 1: $(cat "$work/log")"
[ ! -e "$work/fetch.log" ] || fail "fetched although the RPM was in DL-DIR"
[ "$(ls -A "$work/dl2")" = "$rpm" ] || fail "DL-DIR changed: $(ls -A "$work/dl2")"
[ -z "$(ls -A "$work/out2")" ] || fail "output written: $(ls -A "$work/out2")"

# 6. A work directory left by an earlier run is refused, and left alone.
mkdir -p "$work/out3/linux-5.3.18-con-ng-og.tar.xz.work"
rc=0
PATH=$work/bin:$PATH sh "$tree_tool" "$work/dl2" "$work/out3/linux-5.3.18-con-ng-og.tar.xz" \
    > "$work/log" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "existing work directory: exit $rc, expected 1"
grep -q 'work directory' "$work/log" || fail "no work directory message: $(cat "$work/log")"
[ -d "$work/out3/linux-5.3.18-con-ng-og.tar.xz.work" ] || fail "existing work directory removed"
[ "$(ls -A "$work/out3")" = linux-5.3.18-con-ng-og.tar.xz.work ] || fail "output written: $(ls -A "$work/out3")"

# 7. Wrong usage exits 2.
rc=0
sh "$tree_tool" "$work/dl2" > /dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "usage: exit $rc, expected 2"

# 8. The kernel and its headers are the same file: a clean build stops if one hash is an older one's.
p=br-external/board/opengear-im42xx/patches
[ "$(grep '^sha256' $p/linux/linux.hash)" = "$(grep '^sha256' $p/linux-headers/linux-headers.hash)" ] || fail "linux.hash and linux-headers.hash differ"

echo PASS
