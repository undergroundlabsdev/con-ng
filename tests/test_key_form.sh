#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Test of when the stored logins are encrypted with the unit's master key and when they are put
# back in clear (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/key-form), alone and with
# the real con-update writing images to files that stand for the card's partitions; cut at each
# of its steps too. The rule that every case is held to at its end:
#
#   while a login is stored encrypted, the other bank holds nothing that starts, or an image
#   that reads encrypted logins.
#
# con-consoled reform is a stand-in here (the logins are one file, "sealed" or "clear", which it
# writes as RUN/key/form says; the real one has its own tests, internal/*/sealed_test.go).
# Run from the repository root; under BusyBox's own tools too, if there is a busybox.
set -u
O=$PWD/br-external/board/con-ng/rootfs-overlay
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$O/usr/lib/con-ng/key-form" || fail "key-form does not parse"
mkdir -p "$T/bin" "$T/dev" "$T/tmp"
bin=$T/bin
for c in blockdev hdparm ssh-keygen; do printf '#!/bin/sh\nexit 0\n' > "$bin/$c"; done
printf '#!/bin/sh\nshift 2; echo "$*" >> "%s/log"\n' "$T" > "$bin/logger"
# A system image is "hsqs", its tree's name at 2048 ("TREE=new"); mount shows that tree.
mkdir -p "$T/trees/new/etc" "$T/trees/new/usr/lib/con-ng" "$T/trees/old/etc" "$T/trees/stock/etc"
echo 0123abcd > "$T/trees/new/etc/con-ng-root"; echo 114e8280 > "$T/trees/old/etc/con-ng-root"
cp "$O/usr/lib/con-ng/reads-sealed-1" "$T/trees/new/usr/lib/con-ng/"
cat > "$bin/mount" <<EOS
#!/bin/sh
for a in "\$@"; do prev=\${last:-}; last=\$a; done
[ "\$(head -c 4 "\$prev")" = hsqs ] || exit 32
name=\$(dd if="\$prev" bs=1 skip=2048 count=16 2> /dev/null | tr -d '\0' | sed -n 's/^TREE=//p')
[ -n "\$name" ] && [ -d "$T/trees/\$name" ] || exit 32
mkdir -p "\$last" && cp -a "$T/trees/\$name/." "\$last/"
EOS
printf '#!/bin/sh\nfind "${1:?}" -mindepth 1 -delete\n' > "$bin/umount"
# con-consoled -state DIR ... reform
cat > "$bin/con-consoled" <<EOS
#!/bin/sh
[ ! -e "$T/u/reform-fails" ] || { echo "no room" >&2; exit 1; }
[ -s "\$2/logins" ] || exit 0
if [ -e "$T/u/lost" ]; then echo "the password of NET-A (core)"; exit 3; fi
head -n 1 "$T/u/run/key/form" > "\$2/logins.new" && mv "\$2/logins.new" "\$2/logins"
EOS
chmod +x "$bin"/*
image() { # image FILE TREE [trailer]
    python3 -I - "$@" <<'PY'
import sys
b = bytearray(i % 247 for i in range(100 * 1024))
b[:4] = b"hsqs"; b[1080:1082] = b"\0\0"
b[2048:2064] = ("TREE=" + sys.argv[2]).encode().ljust(16, b"\0")
if len(sys.argv) > 3:
    b += b"\ncon-ng system image\nreads-sealed-1\n".ljust(4096, b"\0")
open(sys.argv[1], "wb").write(b)
PY
}
kernel() { # kernel FILE TEXT [none]: gzip, unless "none"
    python3 -I - "$@" <<'PY'
import gzip, random, struct, sys, zlib
body = random.Random(1).randbytes(40000) + b"\0" + sys.argv[2].encode() + b"\0" + bytes(5000)
comp = 0 if len(sys.argv) > 3 else 1
if comp: body = gzip.compress(body, mtime=0)
open(sys.argv[1], "wb").write(struct.pack(">IIIIIIIBBBB32s", 0x27051956, zlib.crc32(sys.argv[2].encode()), 0, len(body), 0x80100000, 0x80100000, zlib.crc32(body), 5, 5, 2, comp, b"con-ng") + body)
PY
}
image "$T/new.sys" new trailer; image "$T/new-bare.sys" new; image "$T/old.sys" old; image "$T/stock.sys" stock
kernel "$T/new.k" x15-keyflash; kernel "$T/new-plain.k" x15-keyflash none; kernel "$T/old.k" x15-panel; kernel "$T/old-plain.k" x15-panel none
layout="1 32 131040
2 131072 163840
3 294912 32768
5 327712 131040
6 458784 32768"
mkdir -p "$T/sys/class/block/sda"; echo 501760 > "$T/sys/class/block/sda/size"
echo "$layout" | while read -r n s z; do mkdir -p "$T/sys/class/block/sda$n"; echo "$s" > "$T/sys/class/block/sda$n/start"; echo "$z" > "$T/sys/class/block/sda$n/size"; done
: > "$T/mounts"; printf '\text2\n\tsquashfs\n' > "$T/filesystems"

# unit KERNEL SYSTEM STATE FORM LOGINS: the unit (all in U) runs from bank 1; bank 2 holds KERNEL and
# SYSTEM (- none); the master key's STATE, what key-form had said, and the logins stored ("" none).
U=$T/u
unit() {
    mkdir -p "$U"; find "${U:?}" -mindepth 1 -delete
    mkdir -p "$U/run/key" "$U/state" "$U/dev" "$U/tmp" "$U/mnt"; : > "$T/log"
    for p in sda sda2 sda1 sda3 sda5 sda6; do head -c 300000 /dev/zero > "$U/dev/$p"; done
    put() { [ "$1" = - ] || dd if="$T/$1" of="$U/dev/$2" conv=notrunc 2> /dev/null; }
    put new.k sda3; put new.sys sda1; put "$1" sda6; put "$2" sda5
    : > "$U/run/boot-confirmed" # (con-update writes the other bank only then)
    [ "$3" = "" ] || printf '%s 0011223344556677\n\n' "$3" > "$U/run/key/state"
    [ "$4" = "" ] || printf '%s\n\n' "$4" > "$U/run/key/form"
    [ -z "$5" ] || echo "$5" > "$U/state/logins"
    [ "$5" != sealed ] || echo systems-sealed.json > "$U/run/key/stored"
}
env_() {
    CON_NG_STATE_DIR=$U/state CON_NG_RUN=$U/run CON_NG_CONSOLED=$bin/con-consoled CON_NG_ACCOUNT="" CON_NG_DEVDIR=$U/dev \
        CON_NG_CMDLINE=$T/cmdline CON_NG_KEY_MNT=$U/mnt/key CON_NG_KERNELS=$U/kernels CON_NG_SYSFS=$T/sys CON_NG_MOUNTS=$T/mounts \
        CON_NG_FILESYSTEMS=$T/filesystems CON_NG_ROOT_MODE=$T/mode CON_NG_TMP=$U/tmp CON_NG_MNT=$U/mnt/up CON_NG_LOCK=$U/lock \
        CON_NG_KEYFORM=$O/usr/lib/con-ng/key-form CON_NG_KEY_LOCK=$U/run/con-key.lock CON_NG_ETC=$U/etc CON_NG_MARKS=$U/marks \
        PATH=$bin:$PATH "$@"
}
echo card > "$T/mode"; echo "x15.bank=1" > "$T/cmdline"
form() { env_ $SH "$O/usr/lib/con-ng/key-form" "$@" > "$T/out" 2>&1; }
update() { env_ $SH "$O/usr/sbin/con-update" "$1" "$(sha256sum < "$2" | cut -d' ' -f1)" < "$2" > "$T/out" 2>&1; }
logins() { cat "$U/state/logins" 2> /dev/null; }
same() { cmp -s -n "$(stat -c %s "$1")" "$1" "$2"; }
# rule NAME: see above, looked at with nothing of key-form's own.
rule() {
    [ "$(logins)" = sealed ] || return 0
    [ "$(head -c 4 "$U/dev/sda6" | od -An -tx1 | tr -d ' ')" = 27051956 ] || return 0
    [ "$(head -c 4 "$U/dev/sda5" | tr -d '\0')" = hsqs ] || return 0
    dd if="$U/dev/sda5" bs=1 skip=2048 count=16 2> /dev/null | grep -aq TREE=new &&
        { same "$T/new.k" "$U/dev/sda6" || same "$T/new-plain.k" "$U/dev/sda6"; } ||
        fail "$1: bank 2 starts an image that cannot read the logins, and they are encrypted"
}
says() { grep -q -- "$2" "$T/out" || fail "$1: did not say '$2': $(cat "$T/out")"; }

cases() {
    # look: what each content of bank 2 gives, from clear logins.
    while read -r k s want; do
        unit "$k" "$s" ok "" clear; form look || fail "look, $k $s: failed: $(cat "$T/out")"
        [ "$(logins)" = "$want" ] || fail "look, bank 2 with $k and $s: the logins are '$(logins)', not $want"
        [ "$s" = stock.sys ] || rule "look, $k $s"
    done <<EOT
new.k new.sys sealed
new.k new-bare.sys sealed
new-plain.k new.sys sealed
- - sealed
old.k - sealed
new.k stock.sys sealed
old.k old.sys clear
old-plain.k new.sys clear
new.k old.sys clear
EOT
    unit old.k old.sys ok "" clear; form encrypt && fail "encrypt with an old bank 2: exit status 0"
    says "encrypt, old bank 2" "not encrypted: bank 2 holds 114e8280, which could not read them"
    unit new.k new.sys ok "" clear; form encrypt || fail "encrypt: failed"
    grep -q "encrypted with this unit's master key from now on" "$T/log" || fail "encrypt: not in the log"
    # A bank that cannot be looked at: as it was.
    for was in sealed clear; do
        unit new.k old.sys ok "$was" "$was"; printf 'TREE=nosuch' | dd of="$U/dev/sda5" bs=1 seek=2048 conv=notrunc 2> /dev/null
        form look; [ "$(logins)" = "$was" ] || fail "bank 2 cannot be mounted: $was became $(logins)"
    done
    # No key, a lost one, one that cannot be used.
    unit new.k new.sys none "" clear; form look; [ "$(logins)" = clear ] || fail "no key: $(logins)"
    form encrypt && fail "encrypt without a key: exit status 0"; says "no key" "no master key"
    unit new.k new.sys lost sealed sealed; : > "$U/lost"; form look
    grep -q "ALERT.*NET-A" "$T/log" || fail "lost key: the log does not name the login"
    [ "$(logins)" = sealed ] || fail "lost key: what cannot be read was changed"
    [ "$(stat -c %a "$U/run/key/unread")" = 600 ] || fail "the list of the logins that cannot be read is open to others"
    # A chip that could not be read: nothing is lost by that, and nobody is to enter anything.
    unit new.k new.sys unusable sealed sealed; : > "$U/lost"; form look
    grep -q "ALERT.*NET-A.*cannot be read now" "$T/log" && ! grep -q "nter them again" "$T/log" || fail "the chip cannot be read: $(cat "$T/log")"
    # The lock is not waited for without end (a prompt, an update from a slow line).
    unit new.k new.sys ok clear clear; flock "$U/run/con-key.lock" sleep 6 & h=$!; sleep 0.4; t0=$(date +%s)
    CON_NG_KEY_WAIT=1 form look && fail "the lock held: look: exit status 0"
    [ $(($(date +%s) - t0)) -lt 5 ] && [ "$(logins)" = clear ] || fail "the lock held: look waited, or did something"
    says "the lock held" "at work"; wait "$h"
    # From the copy in RAM the state is not seen: a note, once the image is taken, and not before a refusal.
    echo ram:unusable > "$T/mode" # (the running bank's own system is written then)
    unit new.k new.sys "" "" ""; update rootfs1 "$T/new.sys" || fail "from RAM: $(cat "$T/out")"; says "from RAM" "^con-update: note: from this copy in RAM"
    unit new.k new.sys "" "" ""; update rootfs1 "$T/new.k" && fail "from RAM: a kernel taken as a system"
    grep -q "note:" "$T/out" && fail "from RAM: a note although it was refused: $(cat "$T/out")"
    echo card > "$T/mode"
    # The kernel is looked into once.
    unit new.k new.sys ok "" clear; form look; form look; [ "$(grep -c ' yes$' "$U/kernels")" = 1 ] || fail "the kernel's answer was not kept"

    # con-update: an old system or kernel over a new one, from encrypted logins.
    unit new.k new.sys ok sealed sealed; update rootfs "$T/old.sys" || fail "an old system: $(cat "$T/out")"
    says "an old system" "kept in clear"; [ "$(logins)" = clear ] || fail "an old system: $(logins)"; rule "an old system"
    unit new.k new.sys ok sealed sealed; update kernel "$T/old.k" || fail "an old kernel: $(cat "$T/out")"
    [ "$(logins)" = clear ] || fail "an old kernel: $(logins)"; rule "an old kernel"
    # A new image without the last block's word is taken for an old one until it can be mounted.
    unit new.k new.sys ok sealed sealed; update rootfs "$T/new-bare.sys" || fail "a new system without its last block: $(cat "$T/out")"
    [ "$(logins)" = sealed ] || fail "a new system without its last block: $(logins) at the end"
    # New over old: encrypted once both parts are there, not before.
    unit old.k old.sys ok clear clear; update kernel "$T/new.k" || fail "new kernel: $(cat "$T/out")"
    [ "$(logins)" = clear ] || fail "a new kernel beside an old system: $(logins)"
    update rootfs "$T/new.sys" || fail "new system: $(cat "$T/out")"; [ "$(logins)" = sealed ] || fail "both new: $(logins)"; rule "both new"
    # What con-key load found is not known (key/state is missing: it did not run, or was ended). Encrypted
    # logins are put in clear first, or the old image does not start; a unit that never had a key takes it.
    unit new.k new.sys "" "" sealed; update rootfs "$T/old.sys" || fail "sealed, state missing: $(cat "$T/out")"
    [ "$(logins)" = clear ] || fail "sealed, state missing: $(logins)"; rule "sealed, state missing"
    for what in "rootfs $T/old.sys" "kernel $T/old.k"; do
        unit new.k new.sys "" "" sealed; : > "$U/reform-fails"; update $what && fail "sealed, state missing, reform refuses, $what: taken"
        rule "sealed, state missing, reform refuses, $what"
        unit new.k new.sys "" "" clear; update $what || fail "never had a key, state missing, $what: $(cat "$T/out")"
        [ "$(logins)" = clear ] || fail "never had a key, state missing, $what: $(logins)"
        unit new.k new.sys "" "" ""; update $what || fail "never had a key, nothing stored, state missing, $what: $(cat "$T/out")"
    done
    # What cannot be read forbids an old image, by name, and the bank does not start.
    unit new.k new.sys lost sealed sealed; : > "$U/lost"
    update rootfs "$T/old.sys" && fail "an old system with a lost key: accepted"
    says "an old system, lost key" "NET-A"; says "an old system, lost key" "bank 2 has no system now"; rule "an old system, lost key"
    unit new.k new.sys lost sealed sealed; : > "$U/lost"; before=$(sha256sum < "$U/dev/sda6")
    update kernel "$T/old.k" && fail "an old kernel with a lost key: accepted"
    says "an old kernel, lost key" "nothing was written"; [ "$(sha256sum < "$U/dev/sda6")" = "$before" ] || fail "an old kernel, lost key: written all the same"
    # A card without room: the same.
    unit new.k new.sys ok sealed sealed; : > "$U/reform-fails"; update kernel "$T/old.k" && fail "no room: accepted"
    rule "no room"
    # boot N.
    unit old.k old.sys ok sealed sealed; form boot 2 || fail "boot 2: $(cat "$T/out")"; [ "$(logins)" = clear ] || fail "boot 2: $(logins)"
    unit old.k old.sys lost sealed sealed; : > "$U/lost"; form boot 2 && fail "boot 2 with a lost key: allowed"
    unit new.k new.sys ok sealed sealed; form boot 2 || fail "boot 2, a new image: refused"; [ "$(logins)" = sealed ] || fail "boot 2, a new image: $(logins)"
    # Two at once: the lock.
    unit new.k new.sys ok sealed sealed; flock "$U/run/con-key.lock" sleep 2 & h=$!; sleep 0.4
    update kernel "$T/old.k" && fail "beside con-key: accepted"; says "beside con-key" "con-key is at work"; wait "$h"
    rule "beside con-key"
}
# Cut at each step: con-update is killed (KILL, its whole group) at its Nth use of a program that
# writes, for each N until it gets through; after each cut the rule holds, and after the next start's look.
cuts() {
    mkdir -p "$T/cut"; cp "$bin"/* "$T/cut/"
    for c in dd mv rm sync con-consoled; do
        real=$bin/$c; [ -x "$real" ] || real=$(command -v $c)
        cat > "$T/cut/$c" <<EOS
#!/bin/sh
n=\$((\$(cat "$T/count") + 1)); echo \$n > "$T/count"
[ \$n -ne \$(cat "$T/cutat") ] || kill -9 0
exec $real "\$@"
EOS
        chmod +x "$T/cut/$c"
    done
    for what in "kernel old.k new.k new.sys sealed" "rootfs old.sys new.k new.sys sealed" "rootfs new.sys old.k old.sys clear" "rootfs new.sys new.k old.sys clear" "kernel new.k old.k new.sys clear"; do
        set -- $what; n=1
        while [ $n -lt 80 ]; do
            unit "$3" "$4" ok "$5" "$5"; echo 0 > "$T/count"; echo $n > "$T/cutat"
            s=$(sha256sum < "$T/$2" | cut -d' ' -f1)
            real_bin=$bin; bin=$T/cut
            env_ setsid sh -c 'echo $$ > "$0/pgid"; exec "$@"' "$T" $SH "$O/usr/sbin/con-update" "$1" "$s" < "$T/$2" > "$T/out" 2>&1; rc=$?
            bin=$real_bin
            rule "$1 $2 over $3 $4, cut at step $n"
            find "$U/mnt" -mindepth 2 -delete
            form look; rule "$1 $2 over $3 $4, cut at step $n, and the next start"
            [ $rc -ne 0 ] || break
            n=$((n + 1))
        done
        [ $n -gt 4 ] && [ $n -lt 80 ] || fail "$1 $2: $n steps were cut (rc $rc: $(tail -n 1 "$T/out"))"
    done
}
SH=sh; cases; cuts
if command -v busybox > /dev/null 2>&1; then
    mkdir "$T/bb"
    for a in head tail tr sed grep hexdump gunzip mkdir mv rm dd cut cat flock sha256sum stat mktemp; do
        busybox --list | grep -qx $a && ln -s "$(command -v busybox)" "$T/bb/$a"
    done
    PATH=$T/bb:$PATH; SH="busybox sh"; cases
else echo "(no busybox here: its tools were not tried)"; fi

[ "$failures" -eq 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
