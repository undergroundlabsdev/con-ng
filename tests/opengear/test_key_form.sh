#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Test of when the Opengear's stored logins are encrypted with the unit's master key and when they
# are put back in clear (usr/lib/con-ng/key-form), alone and with the real con-flash and con-second
# on files that stand for the flash and the internal drive; cut at each of con-flash's steps, and
# with con-key at work. Also the start script S12key, and make-imagebin.sh's mark in the image. The
# rule that every case is held to at its end:
#
#   while a login is stored encrypted, no image that cannot read it is whole in the flash, or on
#   the drive as the second, the previous or the staged one.
#
# con-consoled reform is a stand-in (the logins are one file, "sealed" or "clear", written as
# RUN/key/form says; the real one: console-c/tests/test_sealing.c). Run from the repository root;
# under BusyBox's own tools too, if there is a busybox.
set -u
O=$PWD/br-external/board/opengear-im42xx/rootfs-overlay
KF=$O/usr/lib/con-ng/key-form
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
for f in "$KF" "$O/etc/init.d/S12key"; do [ -x "$f" ] && sh -n "$f" || fail "$f is not a script that runs"; done
bin=$T/bin
mkdir -p "$bin" "$T/sysmtd"
${CC:-cc} -std=c11 -D_GNU_SOURCE -O1 -Iconsole-c/src -o "$bin/consecond" console-c/src/con-second.c \
    console-c/src/bootrec.c console-c/src/kexecimg.c console-c/src/sha256.c || { echo "FAIL: con-second does not build"; exit 1; }

# new.bin, new2.bin: images with the mark; old.bin: one without.
python3 -I - "$T" <<'PY'
import lzma, os, struct, sys
def newc(entries):
    out = b""
    for i, (name, mode, data) in enumerate(entries + [("TRAILER!!!", 0, b"")]):
        nb = name.encode() + b"\0"
        h = b"070701" + b"".join(b"%08X" % v for v in [i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0]) + nb
        h += b"\0" * (-len(h) % 4)
        out += h + data + b"\0" * (-len(data) % 4)
    return out
def image(version, mark):
    xz = lzma.compress(newc([("init", 0o100755, b"#!/bin/sh\n"), ("sbin", 0o40755, b""), ("sbin/init", 0o100755, b"x"),
                             ("dev", 0o40755, b""), ("dev/console", 0o20600, b"")]), format=lzma.FORMAT_XZ,
                       check=lzma.CHECK_CRC32, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])
    xz += b"\0" * (-len(xz) % 4)
    stub = bytearray(0x800)
    struct.pack_into("<9I", stub, 0, 0xEA00002A, 0x42534E43, 0x01000000, 0x00800000, 0x800, 0x03FFE000, 0x800 + 4096, 0x01800000, 3)
    stub[84:84 + len(version)] = version
    if mark:
        stub[144:148] = b"\1\2\3\4"
    z = bytearray(os.urandom(4096))
    struct.pack_into("<3I", z, 0x24, 0x016F2818, 0, 4096)
    return b"\x45\x3d\xcd\x28" + struct.pack("<I", 8 + len(xz)) + xz + bytes(stub) + bytes(z)
for name, version, mark in (("new", b"con-ng new", 1), ("new2", b"con-ng new2", 1), ("old", b"con-ng 114e8280", 0)):
    open("%s/%s.bin" % (sys.argv[1], name), "wb").write(image(version, mark))
PY

part() {
    mkdir -p "$T/sysmtd/$1"
    echo "$2" > "$T/sysmtd/$1/name"; echo "$3" > "$T/sysmtd/$1/offset"; echo "$4" > "$T/sysmtd/$1/size"
    echo 131072 > "$T/sysmtd/$1/erasesize"; echo "$5" > "$T/sysmtd/$1/flags"
}
part mtd0 u-boot 0 131072 0x800; part mtd1 boot-config 131072 131072 0x800; part mtd2 con-ng-settings 262144 2097152 0xc00
part mtd3 con-ng-image 2359296 13893632 0xc00; part mtd4 con-ng-key 16252928 262144 0xc00; part mtd5 con-ng-bootrec 16515072 131072 0xc00
cat > "$T/proc-mtd" <<'EOS'
dev:    size   erasesize  name
mtd0: 00020000 00020000 "u-boot"
mtd1: 00020000 00020000 "boot-config"
mtd2: 00200000 00020000 "con-ng-settings"
mtd3: 00d40000 00020000 "con-ng-image"
mtd4: 00040000 00020000 "con-ng-key"
mtd5: 00020000 00020000 "con-ng-bootrec"
EOS
printf 'MemTotal: 45000 kB\nMemFree: 30000 kB\nMemAvailable: 30000 kB\n' > "$T/meminfo"
echo "console=ttyAM0,115200 mem=48M con-ng.boot=flash" > "$T/cmdline"
U=$T/u
ff() { head -c "$1" /dev/zero | tr '\000' '\377'; }
ff 13893632 > "$T/blank"
printf '#!/bin/sh\nshift 2; echo "$*" >> "%s/log"\n' "$T" > "$bin/logger"
cat > "$bin/flash_eraseall" <<EOS
#!/bin/sh
for a; do :; done
n=\$(stat -c %s "\$a"); head -c "\$n" /dev/zero | tr '\000' '\377' | dd of="\$a" conv=notrunc bs=65536 2> /dev/null
EOS
cat > "$bin/conusb" <<EOS
#!/bin/sh
echo "\$*" >> "$U/conusb"
[ "\$1" != copy ] || [ ! -e "$U/copy-fails" ] || { echo "the drive is full" >&2; exit 1; }
[ "\$1" != system-dir ] || { [ -d "$U/drive" ] && echo "$U/drive"; }
EOS
for c in s70 s60 s15 s50 netapply power reboot killall mount umount; do printf '#!/bin/sh\nexit 0\n' > "$bin/$c"; done
printf '#!/bin/sh\nexit 1\n' > "$bin/pidof"
# con-consoled -state DIR reform (and audit, which con-flash asks for)
cat > "$bin/con-consoled" <<EOS
#!/bin/sh
[ "\$3" = reform ] || exit 0
[ ! -e "$U/reform-fails" ] || { echo "no room" >&2; exit 1; }
[ -s "\$2/logins" ] || exit 0
if [ -e "$U/lost" ]; then echo "the password of NET-A (core)"; exit 3; fi
head -n 1 "\$CON_NG_RUN/key/form" > "\$2/logins.new" && mv "\$2/logins.new" "\$2/logins"
EOS
chmod +x "$bin"/*

# unit FLASH SECOND STATE FORM LOGINS: a unit (all in U) with these images (- none; SECOND "away": no
# drive), the master key's STATE, what key-form had said since the start, and the logins stored.
unit() {
    mkdir -p "$U"; find "${U:?}" -mindepth 1 -delete
    mkdir -p "$U/run/key" "$U/settings/console" "$U/dev" "$U/tmp" "$U/proc"; : > "$T/log"
    for m in 0 1; do head -c 131072 /dev/zero > "$U/dev/mtd$m"; done
    ff 2097152 > "$U/dev/mtd2"; cp "$T/blank" "$U/dev/mtd3"; ff 262144 > "$U/dev/mtd4"; ff 131072 > "$U/dev/mtd5"
    [ "$1" = - ] || dd if="$T/$1.bin" of="$U/dev/mtd3" conv=notrunc 2> /dev/null
    if [ "$2" != away ]; then
        mkdir -p "$U/drive/images"
        [ "$2" = - ] || on_drive second "$2"
    fi
    : > "$U/run/boot-confirmed"; echo flash > "$U/run/image-running" # (con-flash writes only then)
    echo "$U/settings $U/settings jffs2 rw 0 0" > "$U/mounts"; : > "$U/settings/.con-ng-settings"; echo 0 > "$U/oom"
    [ -z "$3" ] || printf '%s 0011223344556677\n\n' "$3" > "$U/run/key/state"
    [ -z "$4" ] || printf '%s\n\n' "$4" > "$U/run/key/form"
    [ -z "$5" ] || echo "$5" > "$U/settings/console/logins"
    [ "$5" != sealed ] || echo systems-sealed.json > "$U/run/key/stored"
}
on_drive() { cp "$T/$2.bin" "$U/drive/images/$1.bin"; sha256sum < "$T/$2.bin" | cut -d' ' -f1 > "$U/drive/images/$1.sha256"; }
env_() {
    CON_NG_STATE_DIR=$U/settings/console CON_NG_SETTINGS_DIR=$U/settings CON_NG_RUN=$U/run CON_NG_CONSOLED=$bin/con-consoled \
        CON_NG_CON_USB=$bin/conusb CON_NG_CON_FLASH=$O/usr/sbin/con-flash CON_NG_POWER=$bin/power CON_NG_SYS_MTD=$T/sysmtd CON_NG_DEV=$U/dev CON_NG_AS_CONSOLED=1 CON_NG_OWNERS=$(id -u) CON_NG_ROOT_ONLY=no \
        CON_NG_FOLDER_LIB=$O/usr/lib/con-ng/consoled-folder CON_NG_KEYFORM=$KF CON_NG_PROC_MTD=$T/proc-mtd CON_NG_PROC_MOUNTS=$U/mounts \
        CON_NG_CMDLINE=$T/cmdline CON_NG_IMAGE_SYSFS=$U/nosys CON_NG_ERASEALL=$bin/flash_eraseall CON_NG_TMP=$U/tmp CON_NG_MEMINFO=$T/meminfo \
        CON_NG_S70=$bin/s70 CON_NG_S60=$bin/s60 CON_NG_S15=$bin/s15 CON_NG_S50CROND=$bin/s50 CON_NG_NET_APPLY=$bin/netapply CON_NG_REBOOT=$bin/reboot \
        CON_NG_PIDOF=$bin/pidof CON_NG_KILLALL=$bin/killall CON_NG_PROC=$U/proc CON_NG_OOM=$U/oom CON_NG_DROP_CACHES=$U/drop CON_NG_SECOND=$bin/consecond \
        CON_NG_UPLINK_FILES=$U/none PATH=$bin:$PATH "$@"
}
form() { env_ $SH "$KF" "$@" > "$T/out" 2>&1; }
flash() { env_ timeout -s KILL 100 $SH "$O/usr/sbin/con-flash" "$@" > "$T/out" 2>&1 < /dev/null; }
logins() { cat "$U/settings/console/logins" 2> /dev/null; }
in_flash() { cmp -s -n "$(stat -c %s "$T/$1.bin")" "$T/$1.bin" "$U/dev/mtd3"; }
# rule NAME: see above, looked at with nothing of key-form's own.
rule() {
    [ "$(logins)" = sealed ] || return 0
    in_flash old && fail "$1: the logins are encrypted, and the flash's image cannot read them"
    for k in second previous next; do
        cmp -s "$T/old.bin" "$U/drive/images/$k.bin" && fail "$1: the logins are encrypted, and the drive's $k image cannot read them"
    done
    return 0
}
says() { grep -q -- "$2" "$T/out" || fail "$1: did not say '$2': $(cat "$T/out")"; }
is() { [ "$(logins)" = "$2" ] || fail "$1: the logins are '$(logins)', not $2: $(cat "$T/out")"; rule "$1"; }

cases() {
    while read -r f s want; do
        unit $f $s ok "" clear; form look || fail "look, $f $s: failed"; is "look, flash $f, second $s" $want
    done <<EOT
new new sealed
new new2 sealed
new - sealed
new old clear
old new clear
new away clear
EOT
    unit new new ok "" clear; on_drive next old; form look; is "an older staged image" clear
    unit new new ok "" clear; on_drive previous old; form look; is "an older previous image" clear
    form encrypt < /dev/null && fail "encrypt, an older previous image: done unasked"; says "encrypt, an older previous image" "Nothing was erased"
    [ -e "$U/drive/images/previous.bin" ] || fail "the previous image was erased unasked"
    form created; [ -e "$U/drive/images/previous.bin" ] && ! grep -q "Type yes" "$T/out" || fail "after con-key create: asked: $(cat "$T/out")"
    echo yes > "$T/yes"; form encrypt < "$T/yes" || fail "encrypt, yes: $(cat "$T/out")"
    [ ! -e "$U/drive/images/previous.bin" ] && [ ! -e "$U/drive/images/previous.sha256" ] || fail "the previous image stays"
    is "the previous image erased" sealed
    # Not while it may be the only one that is known to work: asked nothing, or, if that came with the
    # question open, erased nothing.
    unit new new ok "" clear; on_drive previous old; rm "$U/run/boot-confirmed"; form encrypt < "$T/yes" && fail "encrypt, not confirmed: exit status 0"
    says "encrypt, not confirmed" "Nothing was erased: the drive may hold the only image that is known to work: this start is not confirmed"
    ! grep -q "Type yes" "$T/out" && [ -s "$U/drive/images/previous.bin" ] && [ -s "$U/drive/images/previous.sha256" ] || fail "encrypt, not confirmed: asked, or erased"
    is "encrypt, not confirmed" clear
    unit new new ok "" clear; on_drive previous old; form encrypt < "$T/yes" || fail "encrypt, confirmed: $(cat "$T/out")"
    is "encrypt, confirmed" sealed
    grep -q "encrypted with this unit's master key from now on" "$T/log" && grep -qx copy-alone "$U/conusb" || fail "first encrypted: no word in the log, or the older copies stay"
    form look; [ "$(grep -c copy-alone "$U/conusb")" = 1 ] || fail "the older copies are erased at each look"
    # The drive away: as it was; at the first look after a start by what con-key load found.
    unit new away ok "" sealed; form look; is "drive away, encrypted" sealed
    unit new away ok sealed sealed; form look; is "drive away, encrypted, a second look" sealed
    unit new away ok clear clear; echo systems-sealed.json > "$U/run/key/stored"; form look; is "drive away, put in clear since the start" clear
    # What is said.
    unit new old ok "" clear; form encrypt && fail "encrypt, old second: exit status 0"
    says "encrypt, old second" "not encrypted: the internal USB drive's second image is con-ng 114e8280, which could not read them"
    unit new new ok "" clear; form encrypt || fail "encrypt: $(cat "$T/out")"
    unit new new none "" clear; form encrypt && fail "encrypt without a key: exit status 0"; says "no key" "no master key"; is "no key" clear
    unit new new lost "" sealed; : > "$U/lost"; form look; grep -q "ALERT.*NET-A" "$T/log" || fail "lost key: the log does not name the login"
    [ "$(logins)" = sealed ] || fail "lost key: what cannot be read was changed"
    [ "$(stat -c %a "$U/run/key/unread")" = 600 ] || fail "the list of the logins that cannot be read is open to others"
    unit new new unusable "" sealed; : > "$U/lost"; form look
    grep -q "ALERT.*NET-A.*cannot be read now" "$T/log" && ! grep -q "nter them again" "$T/log" || fail "the chip cannot be read: $(cat "$T/log")"
    # The lock is not waited for without end; and a question holds nobody up.
    unit new new ok clear clear; flock "$U/run/con-key.lock" sleep 6 & h=$!; sleep 0.4; t0=$(date +%s)
    CON_NG_KEY_WAIT=1 form look && fail "the lock held: look: exit status 0"
    [ $(($(date +%s) - t0)) -lt 5 ] && [ "$(logins)" = clear ] || fail "the lock held: look waited, or did something"
    says "the lock held" "at work"; wait "$h"
    for then in same other unconfirmed; do
        unit new new ok "" clear; on_drive previous old; rm -f "$T/ask"; mkfifo "$T/ask"
        env_ $SH "$KF" encrypt < "$T/ask" > "$T/asked" 2>&1 & h=$!
        exec 5> "$T/ask"; i=0; until grep -q "Type yes" "$T/asked" || [ $i -ge 100 ]; do sleep 0.1; i=$((i + 1)); done
        flock -w 2 "$U/run/con-key.lock" true || fail "encrypt: its question holds the lock"
        case $then in other) on_drive second old ;; unconfirmed) rm "$U/run/boot-confirmed" ;; esac
        echo yes >&5; exec 5>&-; wait $h
        if [ $then = same ]; then [ ! -e "$U/drive/images/previous.bin" ]; else [ -e "$U/drive/images/previous.bin" ]; fi || fail "encrypt, yes, the images $then: $(cat "$T/asked")"
        rule "encrypt, yes, the images $then"
    done

    # con-flash: an older image, each way in.
    for how in "update -y" "update -y -n" "update --trial -y" "stage" "second"; do
        unit new new ok sealed sealed; flash $how "$T/old.bin" || fail "$how old: $(cat "$T/out")"
        says "$how old" "kept in clear"; is "$how old" clear
        grep -qx copy "$U/conusb" || fail "$how old: no copy of the settings in clear for it"
        # the copies cannot be made again: said
        unit new new ok sealed sealed; : > "$U/copy-fails"; flash $how "$T/old.bin"; says "$how old, no copy" "ALERT: the settings on the internal USB drive could not be copied again.*the drive is full"
        # and one that reads them
        unit new new ok sealed sealed; flash $how "$T/new2.bin" || fail "$how new2: $(cat "$T/out")"; is "$how new2" sealed
        # logins that the key does not open: nothing is written
        unit new new ok sealed sealed; : > "$U/lost"; flash $how "$T/old.bin" && fail "$how old, a lost login: done all the same"
        says "$how old, a lost login" "NET-A (core).*Enter them again"; is "$how old, a lost login" sealed
        in_flash new && cmp -s "$T/new.bin" "$U/drive/images/second.bin" || fail "$how old, a lost login: something was written"
        unit new new ok sealed sealed; : > "$U/reform-fails"; flash $how "$T/old.bin" && fail "$how old, no room: done all the same"
        says "$how old, no room" "no room"; in_flash new || fail "$how old, no room: written"; rule "$how old, no room"
        # con-key at work
        unit new new ok sealed sealed; : > "$U/run/con-key.lock"
        flock "$U/run/con-key.lock" sh -c 'echo > "$0"; exec sleep 60' "$U/held" & p=$!
        while [ ! -s "$U/held" ]; do sleep 0.05; done
        flash $how "$T/old.bin" && fail "$how, con-key at work: done all the same"
        says "$how, con-key at work" "con-key is at work"; is "$how, con-key at work" sealed
        pkill -P $p 2> /dev/null; kill $p 2> /dev/null; wait $p 2> /dev/null
    done
    # An older image that got there past con-flash: asked again before it is started on purpose.
    unit new old ok sealed sealed; flash try-second -y || fail "try-second, old: $(cat "$T/out")"; is "try-second, old" clear
    unit new old ok sealed sealed; : > "$U/lost"; flash try-second -y && fail "try-second, old, a lost login: done all the same"
    unit old new ok sealed sealed; echo flash > "$U/run/image-running"; flash use-flash; is "use-flash, old" clear
    # Encrypted again once the older ones are gone.
    unit new old ok clear clear; flash second "$T/new.bin" || fail "a new second image: $(cat "$T/out")"
    flash confirm-image; is "after one new second image, the older one kept" clear
    flash second "$T/new2.bin" || fail "a second new second image: $(cat "$T/out")"
    flash confirm-image; is "after a new second image" sealed
    # A system that was not unpacked whole changes no form; an older image is refused, one that reads them is not.
    for was in clear sealed; do
        [ $was = clear ] && f=new || f=old
        unit $f new ok "" $was; echo cut > "$U/run/not-whole"; form look || fail "not whole: look: $(cat "$T/out")"
        [ "$(logins)" = $was ] && [ ! -e "$U/run/key/form" ] || fail "not whole: $was became $(logins)"
        form encrypt && fail "not whole: encrypt: exit status 0"; says "not whole, encrypt" "not unpacked whole"
        flash second "$T/old.bin" && fail "not whole: an old image was taken"; says "not whole, an old image" "not unpacked whole.*nothing written"
        cmp -s "$T/new.bin" "$U/drive/images/second.bin" || fail "not whole: the second image was changed"
        flash second "$T/new2.bin" || fail "not whole: a good image was refused: $(cat "$T/out")"
        [ "$(logins)" = $was ] || fail "not whole, after con-flash: $was became $(logins)"
    done
    # What con-key load found is not known (key/state is missing: it did not run, or was ended). Encrypted
    # logins are put in clear first, or the old image is not taken; a unit that never had a key takes it.
    unit new new "" "" sealed; flash second "$T/old.bin" || fail "sealed, state missing: $(cat "$T/out")"; is "sealed, state missing" clear
    unit new new "" "" sealed; : > "$U/reform-fails"; flash second "$T/old.bin" && fail "sealed, state missing, reform refuses: taken"
    is "sealed, state missing, reform refuses" sealed
    unit new new "" "" clear; flash update -y "$T/old.bin" || fail "never had a key, state missing: $(cat "$T/out")"
    in_flash old && [ "$(logins)" = clear ] || fail "never had a key, state missing: not written, or $(logins)"
    unit new new "" "" ""; flash update -y "$T/old.bin" || fail "never had a key, nothing stored, state missing: $(cat "$T/out")"
    # The same in a system that was not unpacked whole: the stored files themselves are looked at.
    unit new new "" "" clear; echo cut > "$U/run/not-whole"; echo flash > "$U/run/settings-source"; echo '{"systems":{"101":{"password":"x"}}}' > "$U/settings/console/systems-secrets.json"
    echo '{"secret":"x"}' > "$U/settings/console/aaa.json"
    flash update -y "$T/old.bin" || fail "not whole, never had a key, state missing: $(cat "$T/out")"
    in_flash old || fail "not whole, never had a key, state missing: not written"
    for f in $(sed -n '/^var SealedFiles/,/}/p' console/internal/masterkey/files.go | grep -o '"[^"]*"' | tr -d '"'); do
        unit new new "" "" ""; echo cut > "$U/run/not-whole"; echo flash > "$U/run/settings-source"; echo '{"x":"con-ng:1:0011223344556677:AAAA"}' > "$U/settings/console/$f"
        flash second "$T/old.bin" && fail "not whole, sealed, state missing, $f: an old image was taken"
        says "not whole, sealed, state missing, $f" "Write an image that reads encrypted logins first.*nothing written"
        cmp -s "$T/new.bin" "$U/drive/images/second.bin" || fail "not whole, sealed, state missing, $f: the second image was changed"
        flash second "$T/new2.bin" || fail "not whole, sealed, state missing, $f: a good image was refused: $(cat "$T/out")"
    done
    for how in "no folder" "in RAM" "source not known"; do
        unit new new "" "" clear; echo cut > "$U/run/not-whole"; echo flash > "$U/run/settings-source"
        case $how in no*) mv "$U/settings/console" "$U/settings/away" ;; in*) echo ram > "$U/run/settings-source" ;; *) rm "$U/run/settings-source" ;; esac
        flash second "$T/old.bin" && fail "not whole, the settings $how, state missing: an old image was taken"
        says "not whole, the settings $how, state missing" "cannot be told.*Write an image that reads encrypted logins first"
    done
    # No key: nothing is asked, nothing said.
    unit new new none clear clear; flash second "$T/old.bin" || fail "no key, an old second image: $(cat "$T/out")"
    grep -q "clear" "$T/out" && fail "no key: con-flash speaks of the logins"
}

# Cut at each step: con-flash and all it runs, killed at the n-th of the tools that write.
cuts() {
    mkdir -p "$T/cut"; cp "$bin"/* "$T/cut/"
    for c in dd mv rm cp sync flash_eraseall consecond con-consoled; do
        real=$bin/$c; [ -x "$real" ] || real=$(command -v $c)
        cat > "$T/cut/$c" <<EOS
#!/bin/sh
n=\$((\$(cat "$T/count") + 1)); echo \$n > "$T/count"
[ \$n -ne \$(cat "$T/cutat") ] || kill -9 0
exec $real "\$@"
EOS
        chmod +x "$T/cut/$c"
    done
    while read -r img f s was how; do
        n=1 seen=0
        while [ $n -lt 400 ]; do
            unit $f $s ok $was $was; echo 0 > "$T/count"; echo $n > "$T/cutat"
            real_bin=$bin; bin=$T/cut
            env_ setsid -w sh -c 'echo $$ > "$0/pgid"; exec "$@"' "$T" $SH "$O/usr/sbin/con-flash" $how "$T/$img.bin" > "$T/out" 2>&1 < /dev/null; rc=$?
            bin=$real_bin
            rule "$how $img over $f $s, cut at step $n"
            form look; rule "$how $img over $f $s, cut at step $n, and the next look"
            [ -n "$(logins)" ] || fail "$how $img over $f $s, cut at step $n: the logins are gone"
            [ $rc -ne 0 ] || break
            n=$((n + 1))
        done
        [ $n -gt 4 ] && [ $n -lt 400 ] || fail "$how $img over $f $s: $n steps were cut (rc $rc: $(tail -n 1 "$T/out"))"
    done <<EOT
old new new sealed update -y
old new new sealed second
old new new sealed stage
new2 old new clear update -y
new2 new old clear second
EOT
}
SH=sh; cases; cuts
if command -v busybox > /dev/null 2>&1; then
    mkdir "$T/bb"
    for a in head tail tr sed grep mkdir mv rm dd cut cat flock sha256sum stat mktemp od awk cmp; do
        busybox --list | grep -qx $a && ln -s "$(command -v busybox)" "$T/bb/$a"
    done
    PATH=$T/bb:$PATH; SH="busybox sh"; cases
else echo "(no busybox here: its tools were not tried)"; fi

# ---- the start ----
unit new new ok "" clear
printf '#!/bin/sh\necho "con-key $*" >> "%s/order"; echo "ALERT: the key is lost"; exit 1\n' "$T" > "$bin/con-key"
printf '#!/bin/sh\necho "key-form $*" >> "%s/order"; exit 1\n' "$T" > "$bin/kf"; chmod +x "$bin/con-key" "$bin/kf"
env_ env CON_NG_KEYCMD="$bin/con-key" CON_NG_KEYFORM="$bin/kf" CON_NG_CONSOLE="$T/tty" sh "$O/etc/init.d/S12key" start || fail "S12key holds the start up"
[ "$(tr '\n' ' ' < "$T/order")" = "con-key load key-form look " ] || fail "S12key: $(cat "$T/order")"
grep -q "ALERT: the key is lost" "$T/tty" && grep -q "ALERT: the key is lost" "$T/log" || fail "S12key: what con-key said is lost"
[ "$(cd "$O/etc/init.d" && ls | grep -E '^S(10settings|12key|15usb|70console)$' | tr '\n' ' ')" = "S10settings S12key S15usb S70console " ] || fail "the order of the start scripts"

[ "$failures" -eq 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
