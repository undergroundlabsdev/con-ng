#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Test of when the stored logins are encrypted and when they are put back in clear on an ACM7000: key-form with the
# board's own part (br-external/board/opengear-acm7000/rootfs-overlay/usr/lib/con-ng/key-form.board), alone and
# with the board's real con-update, cut at each of its steps too. con-ubi, the service's reform and the second copy of
# the settings are stand-ins on files. The rule that every case is held to at its end:
#
#   while a login is stored encrypted, in the settings or in their second copy, the other volume holds nothing that
#   starts, or an image that reads encrypted logins.
#
# (test_key_form.sh does the same for the SLC.) From the repository root; under BusyBox's own tools too, if there is one.
set -u
O=$PWD/br-external/board/con-ng/rootfs-overlay
A=$PWD/br-external/board/opengear-acm7000/rootfs-overlay
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
for f in "$A/usr/lib/con-ng/key-form.board" "$A/usr/sbin/con-update"; do sh -n "$f" || fail "$f does not parse"; done
U=$T/u bin=$T/bin
mkdir -p "$bin"
printf '#!/bin/sh\nshift 2; echo "$*" >> "%s/log"\n' "$T" > "$bin/logger"
# Images: new reads encrypted logins, old does not.
image() { # FILE VERSION [MARK]
    python3 -I - "$@" <<'PY'
import sys
t = b"con-ng ACM7000 flash image 1\nversion %s (1.0)\nsystem 4096 9\nsize 70000\n" % sys.argv[2].encode()
for mark in sys.argv[3:]:
    t += mark.encode() + b"\n"
b = (b"\x45\x3d\xcd\x28".ljust(512, b"\0") + t).ljust(4096, b"\0") + b"hsqs" + b"reads-sealed-1\n" * 9
open(sys.argv[1], "wb").write(b.ljust(70000, b"x"))
PY
}
image "$T/joins" 89ababcd reads-sealed-1 joins-1; image "$T/new" 0123abcd reads-sealed-1; image "$T/new2" 4567abcd reads-sealed-1; image "$T/old" 0ad4820c
# con-ubi: volume N is the file vN; vN.upd while it is half written; act is the one the boot loader starts.
cat > "$bin/con-ubi" <<EOS
#!/bin/sh
cd "$U" || exit 1
[ ! -e dead ] || { echo "no volumes" >&2; exit 1; }
ok() { [ -s v\$1 ] && [ ! -e v\$1.upd ] && [ ! -e bad\$1 ] && [ "\$(head -c 2 v\$1)" = "E=" ]; }
case "\$1" in
list) for v in 2 3 5; do [ ! -e v\$v ] || echo "\$v name\$v 130 9 \$([ -e v\$v.upd ] && echo 1 || echo 0)"; done ;;
active) cat act ;;
head) ok \$2 && echo "70000 \$(tail -c +513 v\$2 | sed -n 's/^version //p' | head -n 1)" ;;
read) [ ! -e bad\$2 ] && tail -c +\$((\$3 + 1)) v\$2 | head -c \$4 ;;
write) : > v\$2.upd; cat > v\$2 && sync && rm v\$2.upd ;;
clear) : > v\$2 ;;
use) ok \$2 || [ \$2 = 2 ] || exit 1; echo \$2 > act ;;
set | record) ;;
*) echo "con-ubi \$*?" >&2; exit 9 ;;
esac
EOS
cat > "$bin/con-consoled" <<EOS
#!/bin/sh
[ ! -e "$U/reform-fails" ] || { echo "no room" >&2; exit 1; }
[ -s "\$2/logins" ] || exit 0
if [ -e "$U/lost" ]; then echo "the password of NET-A (core)"; exit 3; fi
head -n 1 "$U/run/key/form" > "\$2/logins.new" && mv "\$2/logins.new" "\$2/logins"
EOS
cat > "$bin/settings" <<EOS
#!/bin/sh
[ "\$1" = snapshot ] && [ ! -e "$U/copy-fails" ] && cp "$U/state/logins" "$U/copy.new" && mv "$U/copy.new" "$U/copy"
EOS
chmod +x "$bin"/*
# unit RUNS BESIDE-IMAGE KEY-WORD FORM LOGINS: a fresh unit; RUNS 3, 5 or 0 (in RAM).
unit() {
    [ ! -e "$U" ] || find "$U" -mindepth 1 -delete
    mkdir -p "$U/run/key" "$U/state"; : > "$T/log"
    [ "$1" = 0 ] || { echo "$1" > "$U/flash"; cp "$T/new" "$U/v$1"; echo "$1" > "$U/act"; [ "$2" = - ] || cp "$T/$2" "$U/v$((8 - $1))"; }
    [ -z "$3" ] || echo "$3 " > "$U/run/key/state" # (a word, a space, and why)
    [ -z "$4" ] || printf '%s\n\n' "$4" > "$U/run/key/form"
    [ -z "$5" ] || { echo "$5" > "$U/state/logins"; echo "$5" > "$U/copy"; }
    : > "$U/v2"; : > "$U/run/boot-confirmed"
}
env_() {
    env PATH="$bin:$PATH" CON_NG_UID=0 CON_NG_UBI="$bin/con-ubi" CON_NG_FLASH_MARK="$U/flash" CON_NG_RUN="$U/run" \
        CON_NG_LOCK="$U/lock" CON_NG_UPDATE_FILE="$U/img" CON_NG_KEYFORM="$T/key-form" CON_NG_KEYFORM_BOARD="$A/usr/lib/con-ng/key-form.board" \
        CON_NG_NET_GOOD="$U/good.json" CON_NG_STATE_DIR="$U/state" CON_NG_CONSOLED="$bin/con-consoled" CON_NG_ACCOUNT="" CON_NG_SETTINGS="$bin/settings" "$@"
}
form() { env_ $SH "$O/usr/lib/con-ng/key-form" "$@" > "$T/out" 2>&1; }
update() { f=$1; shift; env_ $SH "$A/usr/sbin/con-update" "$@" < "$f" > "$T/out" 2>&1; }
write() { update "$T/$1" image "$(sha256sum < "$T/$1" | cut -d' ' -f1)"; }
logins() { cat "$U/state/logins"; }
says() { grep -q -- "$2" "$T/out" || fail "$1: says \"$(cat "$T/out")\", not \"$2\""; }
rule() {
    case "$(cat "$U/state/logins" "$U/copy" 2> /dev/null)" in *sealed*) ;; *) return ;; esac
    for v in 3 5; do
        "$bin/con-ubi" head $v > /dev/null 2>&1 || continue
        "$bin/con-ubi" read $v 512 512 | tr -d '\0' | grep -qx reads-sealed-1 || fail "$1: encrypted logins beside an image in volume $v that cannot read them"
    done
}
cases() {
    printf '#!/bin/sh\nexec %s "%s" "$@"\n' "$SH" "$O/usr/lib/con-ng/key-form" > "$T/key-form"; chmod +x "$T/key-form"
    for run in 3 5; do for c in "new sealed" "- sealed" "old clear"; do
        # shellcheck disable=SC2086 # two words
        set -- $c
        for was in clear sealed; do
            [ "$1$was" != oldsealed ] || [ "$run" = 3 ] || continue
            unit $run "$1" ok "" $was; form look || fail "look beside $1: $(cat "$T/out")"
            [ "$(logins)" = "$2" ] && [ "$(cat "$U/copy")" = "$2" ] || fail "runs $run, beside $1, was $was: $(logins), copy $(cat "$U/copy"), not $2"
            rule "look beside $1"
        done
    done; done
    # A start that is not confirmed leaves the second copy alone; an older image beside it does not.
    unit 3 new ok "" clear; rm "$U/run/boot-confirmed"; form look; [ "$(logins) $(cat "$U/copy")" = "sealed clear" ] || fail "not confirmed: $(logins), copy $(cat "$U/copy")"
    unit 3 old ok "" clear; form encrypt && fail "encrypt beside an old image"
    says encrypt "not encrypted: volume 5 holds 0ad4820c, which could not read them"; says encrypt "Update that volume"
    # Half written, unreadable, no volumes at all.
    unit 3 old ok "" clear; : > "$U/v5.upd"; form look; [ "$(logins)" = sealed ] || fail "beside a half written one: $(logins)"
    for bad in bad5 dead; do for was in clear sealed; do
        unit 3 new ok $was $was; : > "$U/$bad"; form look; [ "$(logins)" = $was ] || fail "$bad: $was became $(logins)"
        form boot 5; rc=$?
        [ "$rc$was" = 0clear ] || [ "$rc$was" = 1sealed ] || fail "$bad, $was: boot says $rc"
    done; done
    # No key; in RAM; lost.
    unit 3 new none "" clear; form look; [ "$(logins)" = clear ] || fail "no key: $(logins)"
    unit 0 - ok "" clear; form look; [ "$(logins)" = sealed ] || fail "in RAM: $(logins)"
    unit 3 new lost sealed sealed; : > "$U/lost"; form look; grep -q "ALERT.*NET-A" "$T/log" || fail "lost: no alert"
    # Updates.
    unit 3 new ok sealed sealed; write new2 || fail "new over new: $(cat "$T/out")"; [ "$(logins)" = sealed ] || fail "new over new: $(logins)"; cmp -s "$T/new2" "$U/v5" || fail "not written"
    update /dev/null boot || fail "boot: $(cat "$T/out")"; [ "$(logins)$(cat "$U/act")" = sealed5 ] || fail "boot of a new one"; rule boot
    unit 5 old ok clear clear; write new2 || fail "new over old: $(cat "$T/out")"; [ "$(logins) $(cat "$U/copy")" = "sealed sealed" ] || fail "new over old: $(logins)"; rule "new over old"
    unit 3 new ok sealed sealed; write old || fail "old over new: $(cat "$T/out")"; says "old over new" "kept in clear"
    [ "$(logins) $(cat "$U/copy")" = "clear clear" ] || fail "old over new: $(logins)"; rule "old over new"
    update /dev/null boot || fail "boot of an old one: $(cat "$T/out")"; rule "boot of an old one"
    unit 3 old none "" clear; write old || fail "never had a key, old: $(cat "$T/out")"
    unit 3 new none "" clear; write new2 || fail "never had a key, new: $(cat "$T/out")"; [ "$(logins)" = clear ] || fail "never had a key: $(logins)"
    # What stands in the way of an older image: nothing is written, and it is not started.
    for why in lost reform-fails copy-fails; do
        unit 3 new ok sealed sealed; : > "$U/$why"; write old && fail "$why: an old image was taken"
        cmp -s "$T/new" "$U/v5" || fail "$why: written all the same"; rule "$why"
        unit 3 old ok sealed sealed; : > "$U/$why"; update /dev/null boot && fail "$why: an old image is to start"; [ "$(cat "$U/act")" = 3 ] || fail "$why: act"
    done
    # The web UI: whether the other copy can be started, and its note of an image that it had written.
    unit 3 new ok "" ""; update /dev/null startable || fail "startable: $(cat "$T/out")"; [ "$(cat "$U/act")" = 3 ] && [ ! -s "$T/out" ] || fail "startable changed or said something"
    : > "$U/v5"; update /dev/null startable && fail "startable: an empty volume"; says startable "volume 5 holds no whole con-ng"; [ ! -s "$T/log" ] || fail "startable: in the log"
    for keep in "" 1; do
        unit 3 new ok "" ""; mkdir -p "$U/run/update"; : > "$U/run/update/image.json"
        CON_NG_KEEP_MARKS=$keep; export CON_NG_KEEP_MARKS; write new2 || fail "a write with a note: $(cat "$T/out")"; unset CON_NG_KEEP_MARKS
        if [ -n "$keep" ]; then [ -e "$U/run/update/image.json" ] || fail "the helper's own note is gone"; else [ ! -e "$U/run/update/image.json" ] || fail "a note of another image stays"; fi
    done
    # The two sockets bonded in the confirmed settings (the SLC's con-update does the same: test_con_ng_update.sh): a copy
    # that does not know that asks for a second yes, with exit code 3; a write of one only says so.
    for mode in failover lacp; do for c in "new boot" "joins factory"; do
        # shellcheck disable=SC2086 # two words
        set -- $c
        unit 3 "$1" ok sealed sealed; printf '{\n  "hostname": "x",\n  "joined": "%s"\n}\n' $mode > "$U/good.json"; to=5; [ "$2" = boot ] || to=2
        update /dev/null "$2"; rc=$?
        [ "$rc$(cat "$U/act")" = 33 ] && [ ! -s "$T/log" ] || fail "bonded ($mode), $2: exit $rc, act $(cat "$U/act")"
        says "bonded ($mode), $2" "^con-update: REFUSED: eth0 and eth1 are bonded, with .* it runs eth0 alone.* To choose it all the same: con-update $2 one-socket$"
        says "bonded ($mode), $2" "^con-update: nothing was written$"
        if [ $mode = lacp ]; then says "bonded, $2" "may block"; else ! grep -q LACP "$T/out" || fail "bonded ($mode), $2: speaks of LACP"; fi
        update /dev/null "$2" two-sockets && fail "bonded, $2: another word than one-socket"; [ "$(cat "$U/act")" = 3 ] || fail "bonded, $2: another word: act"
        update /dev/null "$2" one-socket || fail "bonded ($mode), $2, the second yes: $(cat "$T/out")"; [ "$(cat "$U/act")" = $to ] || fail "bonded, $2, the second yes: act $(cat "$U/act")"
        says "bonded, $2, the second yes" "^con-update: WARNING: eth0 and eth1 are bonded"
        update /dev/null stay || fail "bonded, stay: $(cat "$T/out")"; [ "$(cat "$U/act")" = 3 ] || fail "bonded, stay: act"
    done; done
    unit 3 joins ok sealed sealed; echo '{ "joined": "lacp" }' > "$U/good.json"; update /dev/null boot || fail "bonded, a copy that knows it: $(cat "$T/out")"
    grep -q eth1 "$T/out" && fail "bonded, a copy that knows it: $(cat "$T/out")"
    for i in new joins; do
        unit 3 new ok sealed sealed; echo '{ "joined": "lacp" }' > "$U/good.json"; write $i || fail "bonded, $i written: $(cat "$T/out")"
        if [ $i = new ]; then says "bonded, written" "^con-update: WARNING: .* and the system written does not know that"; else ! grep -q eth1 "$T/out" || fail "bonded, $i written: $(cat "$T/out")"; fi
    done
    unit 3 new ok sealed sealed; echo '{ "hostname": "x" }' > "$U/good.json"; update /dev/null factory || fail "not bonded: $(cat "$T/out")"
    # Another at work.
    unit 3 new ok sealed sealed; flock "$U/run/con-key.lock" sleep 2 & h=$!; sleep 0.4
    write old && fail "beside con-key: accepted"; says "beside con-key" "con-key is at work"; wait "$h"; rule "beside con-key"
}
# Cut at each use of a program that changes something: con-update is killed there; then the next start's look.
cuts() {
    mkdir -p "$T/cut"; cp "$bin"/* "$T/cut/"; total=0
    for c in mv rm cp sync head con-ubi con-consoled settings; do
        real=$bin/$c; [ -x "$real" ] || real=$(command -v $c)
        printf '#!/bin/sh\nn=$(($(cat "%s") + 1)); echo $n > "%s"\n[ $n -ne $(cat "%s") ] || kill -9 0\nexec %s "$@"\n' "$T/count" "$T/count" "$T/cutat" "$real" > "$T/cut/$c"
        chmod +x "$T/cut/$c"
    done
    for what in "old new sealed" "new2 old clear" "new2 new sealed" "boot old sealed" "boot new sealed"; do
        # shellcheck disable=SC2086 # three words
        set -- $what; n=1
        while [ $n -lt 150 ]; do
            unit 3 "$2" ok "$3" "$3"; echo 0 > "$T/count"; echo $n > "$T/cutat"
            # (an old image beside encrypted logins is what "boot" has to do away with: not the rule's case at its start)
            if [ "$1" = boot ]; then set -- "$@"; f=/dev/null args=boot; else f=$T/$1 args="image $(sha256sum < "$T/$1" | cut -d' ' -f1)"; fi
            was=$bin; bin=$T/cut
            # shellcheck disable=SC2086 # words
            env_ setsid $SH "$A/usr/sbin/con-update" $args < "$f" > "$T/out" 2>&1; rc=$?
            bin=$was
            [ "$1 $2" = "boot old" ] && [ "$(cat "$U/act")" = 3 ] || rule "$what, cut at step $n"
            form look; rule "$what, cut at step $n, and the next start"
            total=$((total + 1))
            [ $rc -ne 0 ] || break
            n=$((n + 1))
        done
        [ $n -gt 3 ] && [ $n -lt 150 ] || fail "$what: $n steps were cut (rc $rc: $(tail -n 1 "$T/out"))"
    done
    echo "$total cuts"
}
SH=sh; cases; cuts
if command -v busybox > /dev/null 2>&1; then
    mkdir "$T/bb"
    for a in head tail tr sed grep mkdir mv rm cut cat flock sha256sum awk wc; do
        busybox --list | grep -qx $a && ln -s "$(command -v busybox)" "$T/bb/$a"
    done
    PATH=$T/bb:$PATH; SH="busybox sh"; cases
else echo "(no busybox here: its tools were not tried)"; fi
[ "$failures" -eq 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
