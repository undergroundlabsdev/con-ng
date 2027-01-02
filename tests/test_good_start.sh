#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Whole sequences of starts of an SLC, with the real scripts (boot-confirm, start-watch, S99bootconfirm,
# con-power, con-update, con-bootnote) and stand-ins for the rest: a card of plain files, a clock that only
# moves when boot-confirm sleeps, and U-Boot, which counts as the real one does: 1 more at each start, and
# at 4 the other bank is stored with count 1, while this fourth start still loads the old bank's
# kernel, with the other bank's system. Run from the repository root.
set -u
R=$PWD
S=$R/br-external/board/con-ng/rootfs-overlay
P=$R/br-external/package/con-ng-pam/src/power
SH=${TEST_SH:-sh}
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
ulimit -u 6000 2> /dev/null
# In parts, each a run of this file with its own folder, JOBS at once (one after another it takes a quarter
# of an hour). PART=NAME: that one alone, here.
PAIRS_ALL="nocon,nocon nocon,rescue none,flap"
if [ -z "${PART:-}" ]; then
    parts=""
    for d in ${PAIRS:-$PAIRS_ALL}; do for b in 1 2; do for c in 0 1 2 3; do parts="$parts worst:$d:$b:$c"; done; done; done
    [ -n "${PAIRS:-}" ] || parts="$parts note good new:nossh new:nocon new:none new:noaccounts new:flap new:rescue older after never pidfile
        time:late work:0 work:1 work:2 work:3 work:4 work:5 people nobody page hold refused locks unread noreboot down requested deaf"
    printf '%s\n' $parts | xargs -P "${JOBS:-6}" -I{} sh -c 'PART=$1 sh "$2" > "$3/$1" 2>&1; echo $? > "$3/$1.rc"' x {} "$0" "$T"
    failures=0 most=0
    for p in $parts; do
        [ "$(cat "$T/$p.rc")" = 0 ] || { failures=$((failures + 1)); echo "in part $p:"; cat "$T/$p"; }
        n=$(sed -n 's/^restarts by itself: //p' "$T/$p")
        [ "${n:-0}" -le $most ] || { most=$n; worst=$p; }
    done
    echo "both banks bad: at most $most restarts by itself (${worst:-})"
    { [ -n "${PAIRS:-}" ] || [ $most = 10 ]; } && [ $most -le 10 ] || { echo "FAIL: both bad: $most restarts"; failures=$((failures + 1)); }
    if [ $failures = 0 ]; then echo "PASS: good start (SLC)"; exit 0; else echo "$failures failure(s)"; exit 1; fi
fi
part() { case "$PART" in $1) return 0 ;; esac; return 1; }
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "$T/bin" "$T/card" "$T/sys/class/block" "$T/sys/bus/i2c/devices/0-0057" "$T/tty/console" "$T/tty/ttyS0"
W=$T/w
case "$SH" in *" "*) printf '#!/bin/sh\nexec %s "$@"\n' "$SH" > "$T/bin/test-sh"; chmod +x "$T/bin/test-sh"; SH=$T/bin/test-sh ;; esac # ("busybox sh")
${CC:-cc} -std=gnu11 -Wall -Wextra -Werror -o "$T/bin/con-bootnote" "$P/con-bootnote.c" || exit 1
echo ttyS0 > "$T/tty/console/active"; echo 4:64 > "$T/tty/ttyS0/dev" # 1088 in /proc/PID/stat

# ---- the card: the layout of both banks ours, sparse ----
echo 1000944 > "$T/sys/class/block/size"
for p in "1 32 131040" "2 131072 163840" "3 294912 32768" "5 327712 131040" "6 458784 32768"; do
    set -- $p
    mkdir -p "$T/sys/class/block/sda$1"; echo "$2" > "$T/sys/class/block/sda$1/start"; echo "$3" > "$T/sys/class/block/sda$1/size"
    truncate -s $(($3 * 512)) "$T/card/sda$1"
done
mkdir -p "$T/sys/class/block/sda"; echo 501760 > "$T/sys/class/block/sda/size"
le32() { printf "\\$(printf %03o $(($1 & 255)))\\$(printf %03o $(($1 >> 8 & 255)))\\$(printf %03o $(($1 >> 16 & 255)))\\$(printf %03o $(($1 >> 24 & 255)))"; }
be32() { printf "\\$(printf %03o $(($1 >> 24 & 255)))\\$(printf %03o $(($1 >> 16 & 255)))\\$(printf %03o $(($1 >> 8 & 255)))\\$(printf %03o $(($1 & 255)))"; }
kpart() { [ "$1" = 1 ] && echo 3 || echo 6; }
spart() { [ "$1" = 1 ] && echo 1 || echo 5; }
text() { echo "Linux version 6.12.1 (b@h) (gcc 14) #1 $1"; }
serial=0
# image BANK NAME BEHAVIOUR: a new kernel and system written there. What its system does: see "answers".
image() {
    serial=$((serial + 1))
    text "$2-$serial" > "$T/k"; { head -c 3000 /dev/zero; printf 'Linux version 6.12.1 (b@h) (gcc 14) # \n\0%%s version %%s (b@h) (gcc 14) %%s\n\0'; cat "$T/k"; head -c 3000 /dev/zero; } | gzip -n > "$T/k.gz"
    {
        printf '\047\005\031\126'; be32 $serial; be32 0; be32 "$(wc -c < "$T/k.gz")"; be32 $((0x80100000)); be32 0; be32 0; printf '\005\005\002\001'
        head -c 32 /dev/zero; cat "$T/k.gz"
    } | dd of="$T/card/sda$(kpart "$1")" conv=notrunc 2> /dev/null
    { printf hsqs; le32 $serial; head -c 32 /dev/zero; le32 4096; le32 0; head -c 4048 /dev/zero; } | dd of="$T/card/sda$(spart "$1")" conv=notrunc 2> /dev/null
    echo "$3" > "$T/does.$1"
}
empty() { head -c 4096 /dev/zero | dd of="$T/card/sda$(kpart "$1")" conv=notrunc 2> /dev/null; }

# ---- the programs ----
tool() { cat > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
# sleep: the clock moves; events that are due happen; a unit that is down, or 7000 s old, is ended.
tool vsleep <<'EOS'
#!/bin/sh
read -r t _ < "$W/proc/uptime"
end=$((${t%%.*} + $1))
while :; do
    if [ -e "$W/down" ] || [ "${t%%.*}" -ge "${MAX:-7000}" ]; then ! grep -qx "PPid:	$PPID" /proc/$$/status || kill -9 $PPID; exit; fi
    t=${t%%.*}
    [ "$t" -lt "$end" ] || exit 0
    n=$((t + 10)); [ $n -le $end ] || n=$end
    # (moved into place: others read it meanwhile)
    t=$n; echo "$n.00 1.00" > "$W/proc/uptime.$$" && mv "$W/proc/uptime.$$" "$W/proc/uptime"
    [ ! -x "$W/events" ] || "$W/events" "$n"
done
EOS
# con-answers: what the running system does, by the clock.
tool answers <<'EOS'
#!/bin/sh
read -r t _ < "$W/proc/uptime"; t=${t%%.*}
s=yes c=yes pid=77
[ -d "$W/proc/500" ] || s=no
case "$(cat "$W/does")" in
nossh) s=no ;; nocon) c=no ;; none) s=no c=no ;;
flap) pid=$((t / 20 + 100)) ;;
late:*) l=$(cat "$W/does"); [ $t -ge "${l#late:}" ] || c=no ;;
esac
[ ! -e "$W/con-dead" ] || c=no
[ $c = yes ] || pid=0
people=0; { read -r people < "$W/people"; } 2> /dev/null
[ $c = yes ] || people=0
echo "ssh=$s console=$c people=$people pid=$pid"
EOS
tool reboot <<'EOS'
#!/bin/sh
[ ! -e "$W/no-reboot" ] || exit 0
# init: the stop scripts, then every program ends
"$SH" "$S/etc/init.d/S99bootconfirm" stop
: > "$W/down"
EOS
tool consoled <<'EOS'
#!/bin/sh
echo "$*" >> "$T/audit"
EOS
printf '#!/bin/sh\nexit 0\n' | tool logger
printf '#!/bin/sh\nexit 1\n' | tool mount
printf '#!/bin/sh\necho unit\n' | tool hostname
printf '#!/bin/sh\n[ ! -e "$W/no-accounts" ]\n' | tool mountpoint
printf '#!/bin/sh\nexec "$SH" "%s" "$@"\n' "$P/con-power" | tool con-power
printf '#!/bin/sh\nexec "$SH" "%s" "$@"\n' "$S/usr/sbin/con-update" | tool con-update
printf '#!/bin/sh\nexec "$SH" "%s" "$@"\n' "$S/usr/lib/con-ng/boot-confirm" | tool boot-confirm
rec=$T/sys/bus/i2c/devices/0-0057
export T W S SH PATH="$T/bin:$PATH"
export CON_NG_PORT1="$T/port1" CON_NG_START_WATCH="$P/start-watch" CON_NG_ROOT_MODE="$W/mode" CON_NG_RUN="$W/run" CON_NG_PROC="$W/proc" \
    CON_NG_CMDLINE="$W/proc/cmdline" CON_NG_DEVDIR="$T/card" CON_NG_SYSFS="$T/sys" CON_NG_SYSTTY="$T/tty" CON_NG_CONSOLE="$W/console" \
    CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ANSWERS="$T/bin/answers" CON_NG_PIDFILE="$W/sshd.pid" CON_NG_ACCOUNTS="$W/accounts" \
    CON_NG_MOUNTPOINT="$T/bin/mountpoint" CON_NG_SLEEP="$T/bin/vsleep" CON_NG_POWER="$T/bin/con-power" CON_NG_CON_UPDATE="$T/bin/con-update" \
    CON_NG_BOOTNOTE="$T/bin/con-bootnote" CON_NG_BOOT_CONFIRM="$T/bin/boot-confirm" CON_NG_REBOOT="$T/bin/reboot" CON_NG_LOCK="$W/run/con-update.lock" \
    CON_NG_NOTE_DIR="$T/settings" CON_NG_NOTE_MOUNTED=yes CON_NG_SBIN="$T/bin" CON_NG_UID=0 CON_NG_POWER_KEEP=0 CON_NG_BOOT_RECORD="$rec" \
    CON_NG_TMP="$T" CON_NG_MNT="$T/mnt" CON_NG_MOUNTS=/dev/null CON_NG_MARKS="$T/marks" CON_NG_FORCE_RESTART="$T/none" \
    CON_NG_KEYFORM="$T/none" CON_NG_KEY_LOCK="$W/run/con-key.lock"
proc() { # proc PID COMM PARENT TERMINAL
    mkdir -p "$W/proc/$1"; echo "$2" > "$W/proc/$1/comm"; echo "$1 ($2) S $3 1 1 $4 0 0" > "$W/proc/$1/stat"
}
# boot: one start, to its end: sets how (confirmed, restarted, up), runs (the bank), mixed.
boot() {
    # (a program of the last start that still ends must not see this one's files)
    rm -rf "${T:?}/old"; [ ! -d "$W" ] || mv "$W" "$T/old"
    mkdir -p "$W/run/console" "$W/proc" "$W/accounts"
    ub=$(cat "$rec/bank") uc=$(($(cat "$T/count") + 1)) kern=$ub
    if [ $uc -ge 4 ]; then ub=$((3 - ub)) uc=1; fi
    if [ "$(head -c 4 "$T/card/sda$(kpart $kern)" | od -An -tx1 | tr -d ' ')" != 27051956 ]; then ub=$((3 - kern)) kern=$((3 - kern)) uc=1; fi
    echo $ub > "$rec/bank"; echo $uc > "$T/count"; [ -e "$T/no-count" ] || echo $uc > "$rec/boot_count"
    rm -f "$rec/confirm"; [ -e "$T/no-record" ] || : > "$rec/confirm"
    runs=$ub mixed=no; [ $kern = $ub ] || mixed=yes
    cp "$T/does.$ub" "$W/does"; echo "console=ttyS0 x15.bank=$ub" > "$W/proc/cmdline"
    gzip -dc < "$T/card/sda$(kpart $kern)" > /dev/null 2>&1
    tail -c +65 "$T/card/sda$(kpart $kern)" | gzip -dc 2> /dev/null | tr '\0' '\n' | grep '^Linux version.*#1' > "$W/proc/version"
    echo card > "$W/mode"; echo "30.00 1.00" > "$W/proc/uptime"; echo x > "$W/accounts/shadow"
    echo 500 > "$W/sshd.pid"; proc 1 init 0 0; proc 500 sshd 1 0; proc 90 getty 1 1088
    case "$(cat "$W/does")" in rescue) echo ram:unreadable > "$W/mode" ;; noaccounts) : > "$W/no-accounts" ;; esac
    [ ! -e "$T/start-with" ] || . "$T/start-with"
    if [ "$(cat "$W/does")" = old ]; then echo 1 > "$rec/confirm"; : > "$W/run/boot-confirmed" # (its own rule: sshd)
    else { ( "$SH" "$S/usr/lib/con-ng/boot-confirm" > "$W/out" 2>&1; : ); } 2> /dev/null; fi
    [ "$(cat "$rec/confirm" 2> /dev/null)" != 1 ] || echo 0 > "$T/count"
    # (a console that took nothing: whoever still waits for it goes on)
    [ ! -p "$W/console" ] || { timeout 1 cat "$W/console"; rm -f "$W/console"; } > /dev/null
    cat "$W/out" >> "$T/all" 2> /dev/null; cat "$W/console" >> "$T/said" 2> /dev/null
    if [ -e "$W/down" ]; then how=restarted; elif [ -e "$W/run/boot-confirmed" ]; then how=confirmed; else how=up; fi
}
# until_up: starts until the unit stays up: $n restarts, all by itself.
until_up() {
    [ -z "${VERBOSE:-}" ] || echo "- $1" >&2
    n=0 path=""
    : > "$T/said"; : > "$T/all"; : > "$T/audit"
    while :; do
        boot
        path="$path $runs$([ $mixed = no ] || echo m)$([ $how != restarted ] || echo r)"
        [ $how = restarted ] || break
        n=$((n + 1))
        [ $n -lt 25 ] || { fail "$1: no end to the restarts:$path"; break; }
    done
    ! grep -vx Killed "$T/all" > "$T/complaints" || fail "$1: complaints: $(sort "$T/complaints" | uniq -c | head -n 5)"
}
# unit BANK COUNT: the boot loader's record; no notes.
unit() { echo "$1" > "$rec/bank"; echo "$2" > "$T/count"; rm -rf "${T:?}/settings"; mkdir "$T/settings"; rm -f "$T/no-count" "$T/no-record" "$T/start-with"; CON_NG_NOTE_MOUNTED=yes; for p in 1 5; do head -c 512 /dev/zero | dd of="$T/card/sda$p" bs=512 seek=131039 conv=notrunc 2> /dev/null; done; }
note_of() { con-bootnote get "$1" | tr '\n' ' '; }
is() { # is NAME HOW BANK RESTARTS
    [ "$how $runs $n" = "$2 $3 $4" ] || fail "$1: $how, bank $runs, $n restarts ($path), wanted $2 $3 $4: $(tail -n 5 "$T/said")"
}

if part note; then
# ---- con-bootnote ----
image 1 old good; image 2 new good; unit 2 0
mkdir -p "$W/proc"; echo x15.bank=2 > "$W/proc/cmdline"
sector() { tail -c 512 "$T/card/sda$1"; }
[ "$(note_of 2)" = "bank=2 tries=0 mixed=0 good=no lack= seq=0 " ] || fail "no note: $(note_of 2)"
con-bootnote try sc && con-bootnote try c || fail "try: $?"
[ "$(note_of 2)" = "bank=2 tries=2 mixed=0 good=no lack=c seq=2 " ] || fail "two tries: $(note_of 2)"
sector 5 | cmp -s - "$T/settings/boot-note.2" || fail "the two places differ"
cp "$T/card/sda5" "$T/before"
rm "$T/settings/boot-note.2"; [ "$(note_of 2)" = "bank=2 tries=2 mixed=0 good=no lack=c seq=2 " ] || fail "from the sector alone: $(note_of 2)"
con-bootnote try s; cmp "$T/before" "$T/card/sda5" -l 2> /dev/null | awk '{ if ($1 <= 131040 * 512 - 512) bad = 1 } END { exit bad }' || fail "a write outside the last sector"
head -c 512 /dev/zero | dd of="$T/card/sda5" bs=512 seek=131039 conv=notrunc 2> /dev/null
[ "$(note_of 2)" = "bank=2 tries=3 mixed=0 good=no lack=s seq=3 " ] || fail "from the settings alone: $(note_of 2)"
# a power cut in the write: every part of the new block over the old one is no note, or the old, or the new one
con-bootnote try c; sector 5 > "$T/b1"; con-bootnote try s; sector 5 > "$T/b2"; rm "$T/settings/boot-note.2"
for i in $(seq 0 512); do
    { head -c "$i" "$T/b2"; tail -c +$((i + 1)) "$T/b1"; } | dd of="$T/card/sda5" bs=512 seek=131039 conv=notrunc 2> /dev/null
    case "$(note_of 2)" in "bank=2 tries=0 mixed=0 good=no lack= seq=0 " | "bank=2 tries=4 "*"lack=c seq=4 " | "bank=2 tries=5 "*"lack=s seq=5 ") ;; *) fail "cut after $i bytes: $(note_of 2)" ;; esac
done
# neither place: refused, and nothing is kept
export CON_NG_NOTE_MOUNTED=no
le32 $((131040 * 512 - 4000)) | dd of="$T/card/sda5" bs=1 seek=40 conv=notrunc 2> /dev/null # a system that reaches into the last 4 KiB
con-bootnote try c 2> /dev/null && fail "written into a system"
image 2 new good; sector 5 > "$T/b1"; echo 131041 > "$T/sys/class/block/sda5/size"
con-bootnote try c 2> /dev/null && fail "written with a partition table that is not known"
echo 131040 > "$T/sys/class/block/sda5/size"; sector 5 | cmp -s - "$T/b1" || fail "a refused note was written"
# not the other bank's sector, from here
CON_NG_NOTE_MOUNTED=yes; sector 1 > "$T/b1"; con-bootnote try c; con-bootnote void 2; [ "$(con-bootnote get 2 | grep tries)" = tries=0 ] || fail "void: $(note_of 2)"
sector 1 | cmp -s - "$T/b1" || fail "the other bank's sector was written"
con-bootnote good; con-bootnote void 2; [ "$(con-bootnote get | grep good)" = good=yes ] || fail "void: a proven image must stay so"
cp "$T/settings/boot-note.2" "$T/n"; image 2 other good; [ "$(note_of 2)" = "bank=2 tries=0 mixed=0 good=no lack= seq=0 " ] || fail "another image has the old one's note: $(note_of 2)"
# its table of layouts is card-layout's and con-update's
sed -n '/known\[3\]/,/^\t};/p' "$P/con-bootnote.c" | tr -d '{},' | grep -E '^\s*(OLD|NEW) ' | while read -r _ a b c d e A B C D E; do
    table="1 $a $A
2 $b $B
3 $c $C
5 $d $D
6 $e $E"
    for f in "$S/usr/sbin/con-update"; do [ -n "$(awk -v t="$table" 'BEGIN { RS = "\001" } index($0, t) { print "x" }' "$f")" ] || echo "FAIL: $f does not know the layout $table"; done
done > "$T/layouts"
[ ! -s "$T/layouts" ] || fail "$(cat "$T/layouts")"
# the RAM mark and the note do not disturb each other: the mark is at the block's start, the note at its end
[ "$(grep -c '^block=4096' "$S/usr/lib/con-ng/ram-once")" = 1 ] || fail "ram-once: another block"

# the other layouts: the stock card's (bank 2 alone is ours there), and the 512 MB card's
parts() { # parts START:SIZE... of partitions 1 2 3 5 6
    for p in 1 2 3 5 6; do echo "${1%:*}" > "$T/sys/class/block/sda$p/start"; echo "${1#*:}" > "$T/sys/class/block/sda$p/size"; truncate -s $((${1#*:} * 512)) "$T/card/sda$p"; shift; done
}
CON_NG_NOTE_MOUNTED=no
for l in "32:131040 131072:661504 792576:32768 825376:131040 956448:32768|both" "32:143328 143360:184320 327680:14336 342048:143328 485408:16352|2"; do
    parts ${l%|*}; image 1 a good; image 2 b good
    for bank in 1 2; do
        echo x15.bank=$bank > "$W/proc/cmdline"
        [ $bank = 1 ] && k=1 || k=5
        cp "$T/card/sda$k" "$T/before"; size=$(wc -c < "$T/before")
        if con-bootnote try c 2> /dev/null; then got=yes; else got=no; fi
        case "${l#*|}/$bank" in 2/1) want=no ;; *) want=yes ;; esac
        [ $got = $want ] || fail "layout $l, bank $bank: written: $got"
        cmp -l "$T/before" "$T/card/sda$k" 2> /dev/null | awk -v e=$((size - 512)) '{ n++; if ($1 <= e) bad = 1 } END { exit bad || (n > 0) != '$([ $want = yes ] && echo 1 || echo 0)' }' || fail "layout $l, bank $bank: other bytes than the last sector's"
    done
done
CON_NG_NOTE_MOUNTED=yes
parts 32:131040 131072:163840 294912:32768 327712:131040 458784:32768; echo x15.bank=2 > "$W/proc/cmdline"

# ---- the stand-in for the boot loader: every start adds one, the fourth goes to the other bank with
# this one's kernel, and so on from there; a confirmed start sets the count to 0 ----
unit 1 0; image 1 a good; image 2 b good; : > "$T/no-record"; swaps=""
echo ': > "$W/down"' > "$T/start-with"
for i in 1 2 3 4 5 6 7 8; do for b in 2; do boot; done; swaps="$swaps $runs$([ $mixed = no ] || echo m)$(cat "$T/count")"; done
[ "$swaps" = " 11 12 13 2m1 22 23 1m1 12" ] || fail "the stand-in for the boot loader: $swaps"
fi


if part good; then
# ---- both good ----
for b in 1 2; do for c in 0 1 2; do
    unit $b $c; image 1 a good; image 2 b good
    until_up "good"; is "good, bank $b, count $c" confirmed $b 0
    [ "$(cat "$T/count")" = 0 ] && [ "$(con-bootnote get | grep good)" = good=yes ] && [ ! -e "$W/run/boot-state" ] || fail "good: $(note_of $b)"
    [ "$(cat "$W/console")" = "boot-confirm: confirmed" ] || fail "good: $(cat "$W/console")"
    [ "$(cut -d. -f1 "$W/proc/uptime")" -le 100 ] || fail "good: confirmed only at $(cat "$W/proc/uptime")"
done; done

fi

# ---- a new image that does not start well, the other one proven ----
if part 'new:*'; then
d=${PART#new:}; for c in 0 1 2 3; do
    unit 1 0; image 1 a good; until_up x
    image 2 b $d; echo 2 > "$rec/bank"; echo $c > "$T/count"
    until_up "$d"
    [ "$how $runs" = "confirmed 1" ] && [ $n -le 4 ] || fail "new image $d, count $c: $how $runs, $path"
    [ $n = $((4 - c)) ] || fail "new image $d, count $c: $n restarts, $path"
    grep -q "came back to bank 1 by itself: bank 2 did not start well\|has bank 1's system with the other bank's kernel" "$T/said" || fail "$d: the way back is not said"
    [ $c = 3 ] || grep -q "came back to bank 1 by itself: bank 2 did not start well ($((3 - c)) restarts; missing: [a-z]" "$T/audit" || fail "$d, count $c: not in the activity record: $(cat "$T/audit")"
    until_up "$d again"; is "$d, the next start" confirmed 1 0; ! grep -q ALERT "$T/said" || fail "$d: said again: $(cat "$T/said")"
done
fi
if part older; then
# the settings do not mount in the new system: the note is in the bank's own sector, and the old one reads it
unit 1 0; image 1 a good; until_up x; image 2 b nocon; echo 2 > "$rec/bank"
echo '[ $runs = 1 ] && CON_NG_NOTE_MOUNTED=yes || CON_NG_NOTE_MOUNTED=no' > "$T/start-with"
until_up "no settings"; is "no settings in the new system" confirmed 1 4; grep -q "bank 2 did not start well (3 restarts" "$T/audit" || fail "no settings: $(cat "$T/audit")"
# a system of before all this in the other bank: it has no note, and confirms by its own rule
unit 2 0; image 1 a old; image 2 b nocon; until_up "an old system"; [ "$how $runs" = "confirmed 1" ] && [ $n = 3 ] || fail "an old system in the other bank: $how $runs $path"
# the same image written again: its tries begin anew
unit 2 0; image 1 a good; image 2 b nocon; until_up x; [ "$(con-bootnote get 2 | grep tries)" = tries=3 ] || fail "three tries: $(note_of 2)"

fi

# ---- the worst: both unproven, both bad ----
if part 'worst:*'; then
export CON_NG_CONFIRM_STEP=20 # (half as many looks)
IFS=:; set -- $PART; IFS=' '; d1=${2%,*} d2=${2#*,}
unit $3 $4; image 1 a $d1; image 2 b $d2
until_up "$PART"
[ $how = up ] || fail "both bad: $how"
echo "restarts by itself: $n"
grep -q "The unit stays as it is: 4 restarts have not helped" "$W/console" || fail "both bad: not said at the end: $(cat "$W/console")"
[ "$(head -n 1 "$W/run/boot-state")" = stays ] || fail "both bad: the page: $(cat "$W/run/boot-state"); $path"
fi
if part after; then
export CON_NG_CONFIRM_STEP=20
unit 2 3; image 1 a none; image 2 b flap; until_up "before that"
for i in 1 2 3 4 5 6; do until_up "after that"; [ $n -le 2 ] || fail "after that, a restart by hand gives $n more"; done
# with each place of the note alone
unit 2 0; image 1 a nocon; image 2 b nocon; CON_NG_NOTE_MOUNTED=no; until_up "sector only"; [ $how = up ] && [ $n -le 10 ] || fail "the sector alone: $path"
fi

bad() { image 1 a "${1:-good}"; image 2 b nocon; }
events() { printf '#!/bin/sh\n%s\n' "$1" > "$T/ev"; chmod +x "$T/ev"; echo 'cp "$T/ev" "$W/events"' > "$T/start-with"; }
# ---- never ----
if part never; then
unit 2 0; bad; empty 1; until_up "other empty"; is "the other bank empty" up 2 0; grep -q "the other bank cannot be started" "$W/console" || fail "other bank empty: $(cat "$W/console")"
unit 2 0; bad; : > "$T/no-count"; rm -f "$rec/boot_count"; until_up "no count"; is "no boot count" up 2 0
unit 2 0; bad; CON_NG_NOTE_MOUNTED=no; echo 131041 > "$T/sys/class/block/sda5/size"; until_up "no note"; is "no note possible" up 2 0
echo 131040 > "$T/sys/class/block/sda5/size"
unit 2 0; image 1 a good; image 2 b good; until_up x; echo nocon > "$T/does.2"; until_up proven; is "a proven image" up 2 0
grep -q "ALERT this start (bank 2) is not good (missing: the console service). The unit stays as it is: a start of this image was good before" "$W/console" || fail "proven: $(cat "$W/console")"
[ "$(grep -c ALERT "$W/console")" = 1 ] || fail "proven: said more than once: $(cat "$W/console")"
echo late:5000 > "$T/does.2"; until_up "proven, late"; is "a proven image, good after 5000 s" confirmed 2 0; [ ! -e "$W/run/boot-state" ] || fail "the alert stays on the page"
unit 2 0; bad; : > "$T/no-record"; echo good > "$T/does.2"; until_up "no record"; is "no boot record" up 2 0; [ "$(cat "$W/console")" = "boot-confirm: not confirmed: no boot record" ] || fail "no record: $(cat "$W/console")"

fi

if part pidfile; then
# ---- the SSH server is the one that its pid file names ----
for f in 'rm -f "$W/sshd.pid"' ': > "$W/sshd.pid"' 'echo "x 1" > "$W/sshd.pid"' 'echo 0 > "$W/sshd.pid"' 'echo 99999 > "$W/sshd.pid"' 'echo ../500 > "$W/sshd.pid"'; do
    unit 2 0; image 1 a good; image 2 b good; echo "$f" > "$T/start-with"; boot
    [ $how = restarted ] && grep -q "missing: the SSH server)" "$W/console" && ! grep -qvx Killed "$W/out" || fail "pid file ($f): $how: $(cat "$W/out")"
done

fi

# ---- in time, or just in time ----
if part time:late; then
unit 2 0; bad; echo late:550 > "$T/does.2"; until_up late; is "good after 550 s" confirmed 2 0
unit 2 0; bad; echo late:680 > "$T/does.2"; until_up later; is "good during the warning" confirmed 2 0
grep -q "ALERT this start (bank 2) is not good after 600 s (missing: the console service). The unit restarts in 60 s" "$W/console" || fail "no warning: $(cat "$W/console")"

fi

# ---- someone at work ----
at() { echo "proc() { mkdir -p \"\$W/proc/\$1\"; echo \"\$2\" > \"\$W/proc/\$1/comm\"; echo \"\$1 (\$2) S \$3 1 1 \$4 0 0\" > \"\$W/proc/\$1/stat\"; }; $1"; }
came() { grep -q "$1" "$T/said" || fail "$2: $(cat "$T/said")"; }
if part 'work:*'; then
i=0
for who in "proc 700 sh 1 1088|on the serial console (sh)" "proc 700 'a) b(' 1 1088|on the serial console$" "proc 700 sshd-session 500 0; proc 701 sh 700 34816|over SSH" "proc 700 sshd 500 0; proc 701 top 700 0|over SSH" ": > \$W/run/console.stopped|stopped by hand" "echo ttyS4 > \$T/tty/console/active; echo ttyS0 > \$T/port1; proc 700 sh 1 1088|on the serial console (sh)"; do
    [ "$PART" = work:$i ] || { i=$((i + 1)); continue; }
    i=$((i + 1))
    unit 2 0; bad; MAX=3000; export MAX; events "$(at "[ \$1 != 400 ] || { ${who%|*}; }")"
    until_up "$who"; is "at work: $who" up 2 0; came "not restarted: .*${who#*|}" "at work"
    [ "$(sed -n 1p "$W/run/boot-state")" = held ] || fail "held: the page: $(cat "$W/run/boot-state")"
    # gone at 2000: the time begins anew
    unit 2 0; bad; events "$(at "[ \$1 != 400 ] || { ${who%|*}; }; [ \$1 != 2000 ] || { rm -rf \$W/proc/70*; rm -f \$W/run/console.stopped; }; echo \$1 > \$T/last")"
    boot; [ $how = restarted ] && [ "$(cat "$T/last")" -ge 2600 ] && [ "$(cat "$T/last")" -le 3000 ] || fail "they have gone: $how at $(cat "$T/last")"
done
unset MAX
fi

# ---- people on the device ports, whoever they are and however they came: an hour at most (the console
# service has to answer for that: the SSH server is what is missing) ----
if part people; then
MAX=9000; export MAX
unit 2 0; image 1 a good; image 2 b nossh; events "[ \$1 != 400 ] || echo 2 > \$W/people; echo \$1 > \$T/last"
boot; [ $how = restarted ] && [ "$(cat "$T/last")" -ge 4200 ] && [ "$(cat "$T/last")" -le 4400 ] || fail "people on ports, for ever: $how at $(cat "$T/last")"
grep -q "not restarted: 2 people are on device ports or systems" "$W/console" && grep -q "The unit restarts in 60 s" "$W/console" || fail "people on ports: $(cat "$W/console")"
unit 2 0; image 1 a good; image 2 b nossh; events "[ \$1 != 400 ] || echo 1 > \$W/people; [ \$1 != 1000 ] || sed -n 1,2p \$W/run/boot-state | tr '\n' ' ' > \$T/page; [ \$1 != 2000 ] || rm \$W/people; echo \$1 > \$T/last"
boot; [ $how = restarted ] && [ "$(cat "$T/last")" -ge 2600 ] && [ "$(cat "$T/last")" -le 2800 ] || fail "people on ports have gone: $how at $(cat "$T/last")"
grep -q "one person is on a device port or a system" "$W/console" || fail "one person: $(cat "$W/console")"
read -r a b < "$T/page"; [ "$a" = held ] && [ "$b" -ge 4200 ] && [ "$b" -le 4300 ] || fail "people on ports: the page: $(cat "$T/page")"
# one hour in a start, also if they come and go
unit 2 0; image 1 a good; image 2 b nossh; events "case \$1 in 400 | 2400) echo 3 > \$W/people ;; 2000) rm \$W/people ;; esac; echo \$1 > \$T/last"
boot; [ $how = restarted ] && [ "$(cat "$T/last")" -ge 4200 ] && [ "$(cat "$T/last")" -le 4400 ] || fail "people come and go: $how at $(cat "$T/last")"
# they come during the warning
unit 2 0; image 1 a good; image 2 b nossh; events "[ \$1 != 640 ] || echo 1 > \$W/people; echo \$1 > \$T/last"
boot; [ $how = restarted ] && [ "$(cat "$T/last")" -ge 4200 ] && [ "$(cat "$T/last")" -le 4400 ] || fail "people come during the warning: $how at $(cat "$T/last")"
unset MAX
fi
# these are nobody at work: a user's SSH session whose port has gone, a login that waits
if part nobody; then
unit 2 0; bad; events "$(at "proc 700 sshd-session 500 0; proc 701 ports-shell 700 0; proc 702 con-attach 700 0; proc 703 login 1 1088; echo \$1 > \$T/last")"
boot; [ $how = restarted ] && [ "$(cat "$T/last")" -le 760 ] || fail "nobody at work: $how at $(cat "$T/last")"
fi
if part page; then
# the page's button: an hour, from a fresh request that is a plain file
unit 2 0; bad; events "[ \$1 != 650 ] || echo 'hold 645' > \$W/run/console/start.hold; echo \$1 > \$T/last"
boot; [ $how = restarted ] && [ "$(cat "$T/last")" -ge 4800 ] && [ "$(cat "$T/last")" -le 5100 ] || fail "held by the page: $how at $(cat "$T/last")"
fi
if part hold; then
for h in "echo 'hold 500'" "echo 'hold 0650'" "echo 'hold 9999'" "echo hold" "echo 'hold a[1]'" "echo 'x 650'" "ln -s \$T/fresh" ; do
    unit 2 0; bad; echo "hold 650" > "$T/fresh"
    case "$h" in ln*) h="$h \$W/run/console/start.hold" ;; *) h="$h > \$W/run/console/start.hold" ;; esac
    events "[ \$1 != 650 ] || $h; echo \$1 > \$T/last"; boot
    [ $how = restarted ] && [ "$(cat "$T/last")" -le 760 ] || fail "a hold that is none ($h): $how at $(cat "$T/last")"
    [ "$(cat "$T/fresh")" = "hold 650" ] && ! grep -qvx Killed "$W/out" || fail "a hold that is none ($h): $(cat "$W/out")"
done
fi
if part refused; then
# an update is being written: con-power refuses, nothing is noted; then the time begins anew
unit 2 0; bad; events "[ \$1 != 400 ] || { mkdir -p \$W/proc/800; echo mke2fs > \$W/proc/800/comm; }; [ \$1 != 3000 ] || { rm -r \$W/proc/800; con-bootnote get 2 | grep tries > \$T/tries; }; echo \$1 > \$T/last"
boot; [ $how = restarted ] && [ "$(cat "$T/last")" -ge 3600 ] && [ "$(cat "$T/tries")" = tries=0 ] || fail "con-power refuses: $how at $(cat "$T/last"), $(cat "$T/tries")"

fi
if part locks; then
# con-key is at work when the other bank is asked about: that says nothing about the bank
unit 2 0; bad
echo '( exec 9>>"$W/run/con-key.lock"; flock 9; while [ ! -e "$W/down" ] && { read -r t _ < "$W/proc/uptime"; [ "${t%%.*}" -lt 700 ]; }; do sleep 0.02; done ) > /dev/null 2>&1 &' > "$T/start-with"
printf '#!/bin/sh\nexit 0\n' | tool keyform; CON_NG_KEYFORM=$T/bin/keyform
until_up "con-key at work"; is "con-key at work" confirmed 1 4; ! grep -q "cannot be started" "$T/said" || fail "con-key at work: $(cat "$T/said")"
fi
if part unread; then
# the stored logins are encrypted, and the other bank's system could not be looked at: said with the warning
for f in "sealed|it cannot be told what bank 1 holds" "sealed|" "clear|it cannot be told what bank 1 holds"; do
    unit 2 0; bad; echo "mkdir -p \$W/run/key; printf '%s\n%s\n' '${f%|*}' '${f#*|}' > \$W/run/key/form" > "$T/start-with"; boot
    [ $how = restarted ] || fail "encrypted logins ($f): $how"
    if grep -q "restarts in 60 s.*stored logins .*may not be able to read" "$W/console"; then got=yes; else got=no; fi
    case "$f" in sealed\|it*) want=yes ;; *) want=no ;; esac
    [ $got = $want ] || fail "encrypted logins ($f): said: $got: $(cat "$W/console")"
done
fi
if part noreboot; then
# ---- the restart does not come about: tried again, noted each time, not for ever ----
unit 2 0; bad; echo ': > "$W/no-reboot"' > "$T/start-with"; until_up "no reboot"; is "restarts that do not come about" up 2 0
[ "$(con-bootnote get 2 | grep tries)" = tries=4 ] || fail "restarts that do not come about: $(note_of 2)"

fi

# ---- on the way down ----
if part down; then
down() { rm -f "$rec/confirm"; : > "$rec/confirm"; rm -f "$W/run/boot-confirmed"; "$SH" "$S/etc/init.d/S99bootconfirm" stop; cat "$rec/confirm"; }
unit 2 0; image 1 a good; image 2 b good; until_up x; [ "$(down)" = 1 ] || fail "a quick restart of a proven image is not confirmed"
: > "$W/run/boot-given-up"; [ -z "$(down)" ] || fail "a start that is given up is confirmed on the way down"; rm "$W/run/boot-given-up"
echo nossh > "$W/does"; [ -z "$(down)" ] || fail "a bad start is confirmed on the way down"
unit 2 0; image 2 c good; echo good > "$W/does"; [ -z "$(down)" ] || fail "an image that is not proven is confirmed on the way down"
echo ram:unreadable > "$W/mode"; [ -z "$(down)" ] || fail "a rescue copy is confirmed on the way down"

fi

# ---- a log and a console that take nothing, and a service's program that hangs: nothing waits for them ----
if part deaf; then
printf '#!/bin/sh\nexec sleep 60\n' | tool logger; printf '#!/bin/sh\nexec sleep 60\n' | tool consoled
export CON_NG_POWER_RECORDWAIT=1
unit 2 0; bad; echo 'mkfifo "$W/console"' > "$T/start-with"; a=$(date +%s)
boot; [ $how = restarted ] && [ $(($(date +%s) - a)) -le 50 ] || fail "nothing takes a word: $how after $(($(date +%s) - a)) s"
unit 2 0; image 1 a good; image 2 b good; echo 'mkfifo "$W/console"' > "$T/start-with"; a=$(date +%s)
boot; [ $how = confirmed ] && [ $(($(date +%s) - a)) -le 50 ] || fail "good, nothing takes a word: $how after $(($(date +%s) - a)) s"
fi

# ---- the rescue copy that was asked for; no card ----
if part requested; then
unit 2 0; image 1 a good; image 2 b good; echo 'echo ram:requested > "$W/mode"; : > "$W/con-dead"' > "$T/start-with"; until_up requested; is "the rescue copy asked for" confirmed 2 0
[ "$(con-bootnote get 2 | grep good)" = good=no ] || fail "the rescue copy proves the bank"
unit 2 0; bad; echo 'echo ram:no-card > "$W/mode"' > "$T/start-with"; until_up "no card"; is "no card" up 2 0

fi
[ $failures = 0 ]
