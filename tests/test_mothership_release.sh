#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of installer/mothership/tools/make-release.sh: the package, the manifest, the
# signature, the refusals (with nothing left behind), and byte-identical repeated runs.
# Run from the repository root.
set -u
tool=$PWD/installer/mothership/tools/make-release.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
[ -f "$tool" ] || { echo "FAIL: no $tool"; exit 1; }
sh -n "$tool" || fail "the tool does not parse"
V=0.2.0-test1
COMMIT=0123456789abcdef0123456789abcdef01234567
SERIAL=1765500000
openssl genpkey -algorithm ed25519 -out "$T/key.pem" 2>/dev/null
openssl pkey -in "$T/key.pem" -pubout -out "$T/pub.pem"
openssl genpkey -algorithm ed25519 -out "$T/key2.pem" 2>/dev/null
printf '#!/bin/sh\n[ "${1:-}" = version ] && echo "mothership %s"\n' "$V" > "$T/bin"
printf '#!/bin/sh\n[ "${1:-}" = version ] && echo "mothership other"\n' > "$T/badbin"
chmod +x "$T/bin" "$T/badbin"
printf '[Unit]\nDescription=x\n' > "$T/svc"
# COMMIT is not in the repository: the serial check is skipped (CON_NG_RELEASE_SERIAL_ANY=1)
# unless ANY is set to something else around a run.
ANY=1
run() { # OUT [VERSION BINARY COMMIT SERIAL KEY]
    out=$1; shift
    [ $# -gt 0 ] || set -- "$V" "$T/bin" "$COMMIT" "$SERIAL" "$T/key.pem"
    CON_NG_RELEASE_SERIAL_ANY=$ANY sh "$tool" "$1" "$2" "$T/svc" "$3" "$4" "$out" "$5" >"$T/stdout" 2>"$T/stderr"
}
run "$T/o1" || { fail "release not made: $(cat "$T/stderr")"; }
R=$T/o1/$V
P=con-ng-mothership-$V-linux-amd64.tar.gz
[ -f "$R/$P" ] || fail "no package"
want="con-ng-mothership-release 1
version $V
commit $COMMIT
serial $SERIAL
package linux-amd64 $P $(wc -c < "$R/$P" | tr -d ' ') $(sha256sum < "$R/$P" | cut -d' ' -f1)"
[ "$(cat "$R/manifest" 2>/dev/null)" = "$want" ] || fail "manifest is not as wanted: $(cat "$R/manifest" 2>/dev/null)"
[ "$(wc -l < "$R/manifest")" = 5 ] || fail "manifest is not five lines"
sig=$(cat "$R/manifest.sig" 2>/dev/null)
case "$sig" in ''|*[!0-9a-f]*) fail "signature is not lower-case hex" ;; esac
[ "$(wc -l < "$R/manifest.sig")" = 1 ] || fail "signature is not one line"
printf '%s' "$sig" | python3 -I -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' > "$T/sig.bin"
openssl pkeyutl -verify -pubin -inkey "$T/pub.pem" -rawin -in "$R/manifest" -sigfile "$T/sig.bin" >/dev/null 2>&1 || fail "signature does not verify"
cp "$R/manifest" "$T/m2"; echo tampered >> "$T/m2"
openssl pkeyutl -verify -pubin -inkey "$T/pub.pem" -rawin -in "$T/m2" -sigfile "$T/sig.bin" >/dev/null 2>&1 && fail "signature verifies a changed manifest"
tar -tvzf "$R/$P" > "$T/list" 2>/dev/null
[ "$(wc -l < "$T/list")" = 3 ] || fail "package does not hold three files"
sed -n 1p "$T/list" | grep -q '^-rwxr-xr-x 0/0 .* mothership$' || fail "first entry: $(sed -n 1p "$T/list")"
sed -n 2p "$T/list" | grep -q '^-rw-r--r-- 0/0 .* mothership.service$' || fail "second entry: $(sed -n 2p "$T/list")"
sed -n 3p "$T/list" | grep -q '^-rw-r--r-- 0/0 .* LICENSE$' || fail "third entry: $(sed -n 3p "$T/list")"
mkdir "$T/x"; tar -xzf "$R/$P" -C "$T/x"
cmp -s "$T/x/mothership.service" "$T/svc" || fail "service file differs"
cmp -s "$T/x/LICENSE" LICENSE || fail "LICENSE is not the repository's"
[ "$(stat -c %Y "$T/x/mothership")" = "$SERIAL" ] || fail "mtime is not the serial"
run "$T/o2" || fail "second run failed"
cmp -s "$R/$P" "$T/o2/$V/$P" || fail "second run is not byte-identical"
# Refusals: nothing left behind.
refuse() { # NAME OUT args...
    n=$1; o=$2; shift 2
    if run "$o" "$@"; then fail "$n: not refused"; fi
    if [ -d "$o" ]; then [ -z "$(find "$o" -name '*.part' 2>/dev/null)" ] || fail "$n: part left"; fi
}
before=$(find "$T/o1" | sort)
refuse "existing" "$T/o1"
[ "$before" = "$(find "$T/o1" | sort)" ] || fail "existing: the release was changed"
refuse "bad version" "$T/r1" 'a/b' "$T/bin" "$COMMIT" "$SERIAL" "$T/key.pem"
refuse "empty version" "$T/r1" '' "$T/bin" "$COMMIT" "$SERIAL" "$T/key.pem"
# The version starts with a letter or a digit, as install.sh asks.
for v in .1 -x .. .; do
    printf '#!/bin/sh\n[ "${1:-}" = version ] && echo "mothership %s"\n' "$v" > "$T/vbin"; chmod +x "$T/vbin"
    refuse "version start ($v)" "$T/r1" "$v" "$T/vbin" "$COMMIT" "$SERIAL" "$T/key.pem"
    grep -q '^make-release: version .*starting with a letter or digit' "$T/stderr" || fail "version start ($v): not said: $(cat "$T/stderr")"
done
refuse "wrong binary version" "$T/r2" "$V" "$T/badbin" "$COMMIT" "$SERIAL" "$T/key.pem"
refuse "serial" "$T/r3" "$V" "$T/bin" "$COMMIT" "12x" "$T/key.pem"
refuse "commit" "$T/r4" "$V" "$T/bin" "0123" "$SERIAL" "$T/key.pem"
refuse "commit upper" "$T/r4" "$V" "$T/bin" "0123456789ABCDEF0123456789abcdef01234567" "$SERIAL" "$T/key.pem"
refuse "key" "$T/r5" "$V" "$T/bin" "$COMMIT" "$SERIAL" "$T/nokey.pem"
for d in r1 r2 r3 r4 r5; do [ ! -e "$T/$d/$V" ] || fail "$d: a release left"; done
# The serial is the commit's time: a commit not in the repository is refused without
# CON_NG_RELEASE_SERIAL_ANY=1; a commit in it with another serial is refused; with its own
# time, made.
ANY=; refuse "commit not here" "$T/r6"; ANY=1
grep -q '^make-release: commit .* is not in this repository' "$T/stderr" || fail "commit not here: not said: $(cat "$T/stderr")"
# A commit of this repository is needed for the rest: the build VM's tree is an export of
# one (no .git), where they are skipped.
if HEADC=$(git -C "$(dirname "$0")" rev-parse -q --verify HEAD 2> /dev/null); then
    HEADT=$(git show -s --format=%ct HEAD)
    ANY=; refuse "serial not the commit's time" "$T/r6" "$V" "$T/bin" "$HEADC" "$((HEADT + 1))" "$T/key.pem"; ANY=1
    grep -q "^make-release: serial $((HEADT + 1)) is not the time of commit $HEADC ($HEADT)" "$T/stderr" ||
        fail "serial not the commit's time: not said: $(cat "$T/stderr")"
    ANY=; run "$T/r7" "$V" "$T/bin" "$HEADC" "$HEADT" "$T/key.pem" || fail "commit and its time: refused: $(cat "$T/stderr")"; ANY=1
    [ -s "$T/r7/$V/manifest" ] || fail "commit and its time: no release"
else
    echo "SKIP: the serial against a commit's time (not a git checkout)"
fi
# The signature is checked after signing: an openssl that signs wrongly is caught, nothing left.
mkdir "$T/badssl"
realssl=$(command -v openssl)
cat > "$T/badssl/openssl" <<EOT
#!/bin/sh
"$realssl" "\$@" || exit
case " \$* " in
*" -sign "*) while [ \$# -gt 1 ]; do [ "\$1" = -out ] && { printf 'XXXXXXXX' | dd of="\$2" bs=1 seek=5 conv=notrunc 2>/dev/null; }; shift; done ;;
esac
EOT
chmod +x "$T/badssl/openssl"
(PATH=$T/badssl:$PATH; refuse "signature does not verify" "$T/r8"; [ "$failures" = 0 ]) || failures=$((failures + 1))
grep -q '^make-release: the signature just made does not verify' "$T/stderr" || fail "signature does not verify: not said: $(cat "$T/stderr")"
[ ! -e "$T/r8/$V" ] || fail "signature does not verify: a release left"
# publish.sh: dry run only; the host check is a curl stub, nothing is uploaded.
pub=$PWD/installer/mothership/tools/publish.sh
inst=$PWD/installer/mothership/install.sh
[ -f "$pub" ] || fail "no $pub"
sh -n "$pub" || fail "publish.sh does not parse"
printf 'R2_ACCESS_KEY_ID=secretid\nR2_SECRET_ACCESS_KEY=secretkey\nR2_ENDPOINT=https://r2.invalid\nR2_BUCKET=bkt\n' > "$T/r2.env"
B=con-ng/mothership
want="PUT $B/releases/$V/$P
PUT $B/releases/$V/manifest
PUT $B/releases/$V/manifest.sig
PUT $B/releases/$V/install.sh
PUT $B/install.sh
PUT $B/latest/manifest.sig
PUT $B/latest/manifest"
# The release key (the default) refuses a release signed by the test key; CON_NG_PUBLISH_KEY
# (the test's public key) lets it through.
sh "$pub" -n "$R" "$inst" "$T/r2.env" >"$T/pout" 2>&1; rc=$?
[ "$rc" = 1 ] && grep -q '^publish.sh: the manifest.s signature does not verify with ' "$T/pout" ||
    fail "publish: a test-key release with the release key should exit 1 (rc $rc): $(cat "$T/pout")"
grep -q '^PUT' "$T/pout" && fail "publish: PUT lines after a failed signature"
export CON_NG_PUBLISH_KEY="$T/pub.pem"
got=$(sh "$pub" -n "$R" "$inst" "$T/r2.env" 2>"$T/perr")
[ "$got" = "$want" ] || fail "publish -n lines: $got $(cat "$T/perr")"
grep -q '^publish.sh: note: .*not the release key' "$T/perr" || fail "publish: no note of the other key: $(cat "$T/perr")"
# What publish.sh refuses before anything is uploaded: RC NAME, on $T/pb (a copy of the
# release, changed by the caller).
pubrefuses() { # RC NAME TEXT [DIR]
    sh "$pub" -n "${4:-$T/pb/$V}" "$inst" "$T/r2.env" >"$T/pout" 2>&1; prc=$?
    [ "$prc" = "$1" ] || fail "publish $2: rc $prc, not $1: $(cat "$T/pout")"
    grep -q "^publish.sh: $3" "$T/pout" || fail "publish $2: no \"$3\": $(cat "$T/pout")"
    grep -q '^PUT' "$T/pout" && fail "publish $2: PUT lines"
}
pcopy() { rm -rf "${T:?}/pb"; mkdir "$T/pb"; cp -r "$R" "$T/pb/"; }
psign() { # MANIFEST [KEY]
    openssl pkeyutl -sign -inkey "${2:-$T/key.pem}" -rawin -in "$1" -out "$T/psig.bin"
    od -An -tx1 "$T/psig.bin" | tr -d ' \n' > "$1.sig"; echo >> "$1.sig"
}
pcopy; psign "$T/pb/$V/manifest" "$T/key2.pem"
pubrefuses 1 "other key" "the manifest's signature does not verify"
pcopy; sed -i 's/^serial 1/serial 2/' "$T/pb/$V/manifest"
pubrefuses 1 "changed manifest" "the manifest's signature does not verify"
pcopy; printf 'not hex\n' > "$T/pb/$V/manifest.sig"
pubrefuses 1 "signature not hex" "the manifest's signature is not 128 hex digits"
pcopy; echo >> "$T/pb/$V/manifest"; psign "$T/pb/$V/manifest"
pubrefuses 1 "blank line" "the manifest is signed but not valid"
pcopy; printf 'extra' >> "$T/pb/$V/manifest"; psign "$T/pb/$V/manifest"
pubrefuses 1 "unterminated line" "the manifest is signed but not valid"
pcopy; sed -i '/^commit/d' "$T/pb/$V/manifest"; psign "$T/pb/$V/manifest"
pubrefuses 1 "four lines" "the manifest is signed but not valid"
pcopy; sed -i 's/^commit .*/commit 0123/' "$T/pb/$V/manifest"; psign "$T/pb/$V/manifest"
pubrefuses 1 "short commit" "the manifest is signed but not valid"
pcopy; head -c 100 "$R/$P" > "$T/pb/$V/$P"
pubrefuses 1 "package size" "the package's size is 100 bytes"
pcopy; psize=$(wc -c < "$R/$P"); { head -c $((psize - 1)) "$R/$P"; printf 'Z'; } > "$T/pb/$V/$P"
cmp -s "$T/pb/$V/$P" "$R/$P" && { head -c $((psize - 1)) "$R/$P"; printf 'Y'; } > "$T/pb/$V/$P"
pubrefuses 1 "package SHA-256" "the package's SHA-256 is not the one in its manifest"
for v in -x .1 ..x; do
    rm -rf "${T:?}/pb"; mkdir -p "$T/pb/$v"
    sed "s|$V|$v|g" "$R/manifest" > "$T/pb/$v/manifest"; psign "$T/pb/$v/manifest"
    cp "$R/$P" "$T/pb/$v/con-ng-mothership-$v-linux-amd64.tar.gz"
    pubrefuses 2 "version ($v)" "version $v: letters, digits, . and -, starting with a letter or digit" "$T/pb/$v"
done
# The hex is turned into bytes as install.sh does it: the same function.
sed -n '/^hex_to_bin() {/,/^}$/p' "$pub" | sed 's/^/    /' > "$T/hex.pub"
sed -n '/^    hex_to_bin() {/,/^    }$/p' "$inst" > "$T/hex.inst"
[ -s "$T/hex.pub" ] && cmp -s "$T/hex.pub" "$T/hex.inst" || fail "publish: hex_to_bin is not install.sh's: $(diff "$T/hex.inst" "$T/hex.pub")"
case "$got$(cat "$T/perr")" in *secret*|*r2.invalid*) fail "publish.sh printed an R2 value" ;; esac
mkdir "$T/pr"; cp "$R/manifest" "$T/pr/manifest"
sh "$pub" -n "$T/pr" "$inst" "$T/r2.env" >/dev/null 2>&1; [ $? = 2 ] || fail "publish: no signature should exit 2"
mkdir "$T/other"; cp "$R"/* "$T/other/"
sh "$pub" -n "$T/other" "$inst" "$T/r2.env" >/dev/null 2>&1; [ $? = 2 ] || fail "publish: wrong directory name should exit 2"
sh "$pub" -n "$R" >/dev/null 2>&1; [ $? = 2 ] || fail "publish: missing arguments should exit 2"
sed 's/^MCowBQYDK2VwAyEA/MCowBQYDK2VwAyEB/' "$inst" > "$T/badinst"
sh "$pub" -n "$R" "$T/badinst" "$T/r2.env" >/dev/null 2>&1; [ $? = 1 ] || fail "publish: a different release key should exit 1"
mkdir "$T/stub"; printf '#!/bin/sh\necho 200\n' > "$T/stub/curl"; chmod +x "$T/stub/curl"
PATH=$T/stub:$PATH sh "$pub" "$R" "$inst" "$T/r2.env" >"$T/pout" 2>&1; rc=$?
[ "$rc" = 1 ] && grep -q 'on the host already' "$T/pout" || fail "publish: a version on the host should be refused (rc $rc)"
grep -q secret "$T/pout" && fail "publish.sh printed an R2 value"
# Real upload path with a recording curl stub (no network): HEAD answers $HEADCODE, PUT number
# $FAILAT answers 500, the others 200; HEADFAIL makes the HEAD request itself fail.
cat > "$T/stub/curl" <<'STUB'
#!/bin/sh
case " $* " in
*" -I "*) [ -z "${HEADFAIL:-}" ] || exit 6; echo "${HEADCODE:-404}"; exit 0 ;;
esac
for a; do k=$a; done
echo "$k" >> "$CURLLOG"
n=$(wc -l < "$CURLLOG")
[ "$n" = "${FAILAT:-0}" ] && echo 500 || echo 200
STUB
runpub() { : > "$T/curl.log"; CURLLOG=$T/curl.log PATH=$T/stub:$PATH sh "$pub" "$R" "$inst" "$T/r2.env" >"$T/pout" 2>&1; }
runpub; rc=$?
[ "$rc" = 0 ] || fail "publish: full run rc $rc"
[ "$(sed 's|^https://r2.invalid/bkt/|PUT |' "$T/curl.log")" = "$want" ] || fail "publish: full run PUT keys: $(cat "$T/curl.log")"
FAILAT=3 runpub; rc=$?
[ "$rc" = 1 ] && grep -q '^publish.sh: ' "$T/pout" || fail "publish: failed PUT should exit 1 with a message (rc $rc)"
[ "$(wc -l < "$T/curl.log")" = 3 ] && ! grep -q latest "$T/curl.log" || fail "publish: PUTs went on after a failure"
HEADFAIL=1 runpub; rc=$?
[ "$rc" = 1 ] && grep -q '^publish.sh: ' "$T/pout" || fail "publish: failed HEAD should exit 1 with a message (rc $rc)"
[ ! -s "$T/curl.log" ] || fail "publish: PUT after a failed HEAD"
grep -q secret "$T/pout" && fail "publish.sh printed an R2 value"
[ "$failures" = 0 ] && echo "test_mothership_release: ok" || { echo "$failures failure(s)"; exit 1; }
