#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of con-power (br-external/package/con-ng-pam/src/power/con-power). Run from the
# repository root. What restarts or stops the machine (reboot, force-restart, the signal to init,
# con-hold) and everything it looks at are stand-ins.
set -u
script=$PWD/br-external/package/con-ng-pam/src/power/con-power
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'touch "$T/end"; sleep 0.3; rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
SH=${TEST_SH:-sh}
mkdir -p "$T/bin" "$T/sbin" "$T/lib" "$T/nosync"
printf '#!/bin/sh\n' > "$T/nosync/sync"; chmod +x "$T/nosync/sync"
tool() { printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n%s\n' "${1##*/}" "$T" "${2:-}" > "$T/$1"; chmod +x "$T/$1"; }
for t in reboot halt poweroff init; do tool "bin/$t"; done # never the machine's own
tool bin/killit
tool bin/consoled
tool bin/hostname 'echo unit-7'
printf '#!/bin/sh\necho "logger $*" >> "%s/log"\n' "$T" > "$T/bin/logger"
# force-restart's and con-hold's stand-ins say whether con-power still holds the locks.
held='for l in con-flash.lock restart.lock con-update.lock restore.lock power.lock con-key.lock usb.copies.lock; do ( flock -n 4 || echo "held $l" >> "'$T'/calls" ) 4>> "'$T'/run/$l"; done'
tool lib/force "$held"
tool lib/hold "[ \"\$1\" != console ] || exit 0
$held
while [ ! -e '$T/end' ]; do sleep 0.1; done"
chmod +x "$T/bin/"*
fresh() { # fresh slc|opengear
    touch "$T/end"; sleep 0.25
    rm -rf "${T:?}/end" "${T:?}/run" "${T:?}/proc" "${T:?}/sbin" "${T:?}/calls" "${T:?}/log" "${T:?}/console"
    mkdir -p "$T/run" "$T/proc/1" "$T/sbin"
    echo init > "$T/proc/1/comm"; echo "1000.55 1.00" > "$T/proc/uptime"
    echo '::restart:/usr/sbin/con-hold' > "$T/inittab"
    force=$T/none
    case $1 in slc) : > "$T/sbin/con-update" ;; opengear) : > "$T/sbin/con-flash"; force=$T/lib/force ;; esac
    uid=0 envs=""
}
run() {
    : > "$T/calls"; : > "$T/log"; : > "$T/console"
    # shellcheck disable=SC2086 # envs is words
    env -u DOAS_USER PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR=/state \
        CON_NG_HOLD="$T/lib/hold" CON_NG_REBOOT="$T/bin/reboot" CON_NG_KILL="$T/bin/killit" CON_NG_FORCE_RESTART="$force" \
        CON_NG_LOCK="$T/run/con-update.lock" \
        CON_NG_INITTAB="$T/inittab" CON_NG_CONSOLE="$T/console" CON_NG_PROC="$T/proc" CON_NG_SBIN="$T/sbin" \
        CON_NG_POWER_PAUSE=0 CON_NG_POWER_KEEP=1 CON_NG_POWER_COPYWAIT=1 CON_NG_UID="$uid" $envs "$SH" "${as:-$script}" "$@" > "$T/out.run" 2>&1 < "$T/in" # (no pipe: what hangs beside it would keep it open)
    rc=$?
    out=$(cat "$T/out.run")
    sleep 0.3
}
typed() { printf '%s\n' "$1" > "$T/in"; }
nothing() { grep -qE '^(reboot|killit|force|hold|halt|poweroff|init) ' "$T/calls" && fail "$1: something was done: $(cat "$T/calls")"; [ ! -e "$T/run/power-now" ] || fail "$1: the mark is there"; }
: > "$T/in"

# ---- the restart ----
fresh slc; typed no; run restart
[ $rc = 1 ] || fail "restart, not confirmed: exit $rc"; nothing "restart, not confirmed"
grep -q consoled "$T/calls" && fail "restart, not confirmed: recorded"
typed restart; envs="DOAS_USER=anna"; run restart
[ $rc = 0 ] && grep -qx 'reboot ' "$T/calls" || fail "restart: rc $rc: $out $(cat "$T/calls")"
grep -qx 'consoled -state /state audit anna - restart (con-power)' "$T/calls" || fail "restart: the record: $(cat "$T/calls")"
[ "$(sed -n 's/ .*//p' "$T/calls" | grep -v hostname | head -n 1)" = consoled ] || fail "restart: recorded after it"
[ "$(cat "$T/run/power-now")" = restart ] || fail "restart: no mark for the panel"
[ "$(grep -E '^(hold|reboot)' "$T/calls" | tr '\n' ' ')" = "hold console reboot  " ] || fail "restart: a console that is held is not let go first: $(cat "$T/calls")"
grep -q 'the unit restarts now (asked for by anna' "$T/console" || fail "restart: nothing on the console"
: > "$T/in"; run restart -y
[ $rc = 1 ] && case "$out" in *already*) ;; *) false ;; esac || fail "a second restart: rc $rc $out"
sleep 1.3
[ ! -e "$T/run/power-now" ] || fail "restart that does not come about: the mark stays for ever"
run restart -y; [ $rc = 0 ] || fail "asked again after that: $out"
sleep 1.3 # (the end of its wait, which writes to calls)
# It does not confirm the start: that is S99bootconfirm's, on the way down, for an image that is known to work.
fresh slc; run restart -y
[ "$(sed -n 's/ .*//p' "$T/calls" | grep -v hostname | tr '\n' ' ')" = "consoled hold reboot " ] || fail "a restart: $(cat "$T/calls")"
fresh slc; run -y restart
[ $rc = 0 ] && grep -qx 'reboot ' "$T/calls" || fail "-y restart: rc $rc: $out"
# A record that hangs (the service's program may be what is broken) does not hold the restart up.
fresh slc; tool bin/hangs 'exec sleep 30'; envs="CON_NG_CONSOLED=$T/bin/hangs CON_NG_POWER_RECORDWAIT=1"; t0=$(date +%s); run restart -y
grep -qx 'reboot ' "$T/calls" && [ $(($(date +%s) - t0)) -le 10 ] || fail "a record that hangs: $(cat "$T/calls")"
# boot-confirm's, of a start that is not good: recorded as the system's; refused, it is only logged.
fresh slc; envs="CON_NG_POWER_FROM=start"; run restart -y
grep -qx 'consoled -state /state audit system - restart (a start that is not good)' "$T/calls" || fail "boot-confirm's restart: $(cat "$T/calls")"
sleep 1.3 # (the end of its wait)
fresh slc; envs="CON_NG_POWER_FROM=start"; ( flock 4; sleep 3 ) 4> "$T/run/con-update.lock" & sleep 0.5; run restart -y
[ $rc = 1 ] && ! grep -q consoled "$T/calls" && grep -q 'restart refused: an update is being written' "$T/log" || fail "boot-confirm's restart, refused: rc $rc $(cat "$T/calls" "$T/log")"
wait
fresh opengear; run restart -y
grep -qx 'force -s' "$T/calls" && ! grep -q '^reboot' "$T/calls" || fail "opengear restart: $(cat "$T/calls")"
[ "$(grep '^held' "$T/calls" | tr '\n' ' ')" = "held con-flash.lock held power.lock held con-key.lock " ] || fail "opengear restart: the locks force-restart starts with: $(cat "$T/calls")"

# ---- the shutdown ----
fresh slc; typed shutdown; run shutdown
[ $rc = 1 ] || fail "shutdown, the wrong name: exit $rc"; nothing "shutdown, the wrong name"
case "$out" in *"DOES NOT COME BACK BY ITSELF"*unit-7*) ;; *) fail "shutdown: the warning: $out" ;; esac
typed unit-7; run shutdown
[ $rc = 0 ] && grep -qx 'killit -QUIT 1' "$T/calls" && grep -qx 'hold watch' "$T/calls" || fail "shutdown: rc $rc $out $(cat "$T/calls")"
[ "$(grep -E '^(hold watch|killit)' "$T/calls" | head -n 1)" = "hold watch" ] || fail "shutdown: init told before the watch runs"
[ "$(grep '^held' "$T/calls" | tr '\n' ' ')" = "held con-update.lock held restore.lock held power.lock held con-key.lock " ] || fail "shutdown: the locks: $(cat "$T/calls")"
[ "$(cat "$T/run/power-now")" = shutdown ] || fail "shutdown: the mark"
grep -qE '^(reboot|halt|poweroff)' "$T/calls" && fail "shutdown: restarted or halted"
# Whoever must save something is in power-due until it has said that it did (con-hold reads the rest).
due() { ls "$T/run/power-due" 2> /dev/null | tr '\n' ' '; }
[ "$(due)" = "service " ] || fail "shutdown: who must save: $(due)"
fresh slc; mkdir "$T/run/power-due"; echo old > "$T/run/power-due/old"; echo checking > "$T/run/logcard.state"; run shutdown -y
[ "$(due)" = "logs service " ] || fail "shutdown while the log card is checked: who must save: $(due)"
fresh slc; : > "$T/run/power-due"; run restart -y; [ ! -e "$T/run/power-due" ] || fail "restart: power-due is left"; sleep 1.3 # (the end of its wait)
for s in "flash:logs service " "copy 7:copy logs service " "ram:logs service settings " "stock:logs service settings " "escape:logs service settings " ":logs service settings "; do
    fresh opengear; [ -z "${s%%:*}" ] || echo "${s%%:*}" > "$T/run/settings-source"; run shutdown -y
    [ "$(due)" = "${s#*:}" ] || fail "opengear shutdown, settings from '${s%%:*}': who must save: $(due)"
done
fresh opengear; echo flash > "$T/run/settings-source"; mkdir "$T/run/usb"; : > "$T/run/usb/logs-on"; run shutdown -y
[ "$(due)" = "service " ] || fail "opengear shutdown, the logs on the drive: who must save: $(due)"
fresh opengear; run shutdown -y
[ "$(grep '^held' "$T/calls" | tr '\n' ' ')" = "held con-flash.lock held restart.lock held power.lock held con-key.lock " ] || fail "opengear shutdown: the locks: $(cat "$T/calls")"
# What it stands on is missing: refused before the question.
for w in inittab comm hold; do
    fresh slc
    case $w in inittab) : > "$T/inittab" ;; comm) echo sh > "$T/proc/1/comm" ;; hold) envs="CON_NG_HOLD=$T/none" ;; esac
    run shutdown -y; [ $rc = 1 ] || fail "shutdown without $w: rc $rc"; nothing "shutdown without $w"
done
fresh slc; tool lib/dead 'exit 1'; envs="CON_NG_HOLD=$T/lib/dead"; run shutdown -y
grep -q 'audit root - the shutdown was not begun' "$T/calls" || fail "con-hold that ends at once: not recorded: $(cat "$T/calls")"
[ $rc = 1 ] || fail "con-hold that ends at once: rc $rc"
grep -q killit "$T/calls" && fail "con-hold that ends at once: init told"
[ ! -e "$T/run/power-now" ] && [ ! -e "$T/run/power-due" ] || fail "con-hold that ends at once: marks are left"

# halt and poweroff are that.
for n in halt poweroff; do
    ln -sf "$script" "$T/lib/$n"; as=$T/lib/$n
    fresh slc; typed no; run; [ $rc = 1 ] || fail "$n: no question"; nothing "$n, not confirmed"
    run -y; grep -qx 'killit -QUIT 1' "$T/calls" || fail "$n -y: $(cat "$T/calls")"
    fresh slc; run -f; [ $rc = 2 ] || fail "$n -f: rc $rc"; nothing "$n -f"
    as=""
done

# ---- refused ----
: > "$T/in"
refused() { # refused NAME WORDS
    for a in restart shutdown; do
        run $a -y
        [ $rc = 1 ] || fail "$1: $a not refused"
        case "$out" in *"$2"*) ;; *) fail "$1: $a: $out" ;; esac
        nothing "$1: $a"
        grep -q "audit root - $a refused: " "$T/calls" || fail "$1: $a: the refusal is not recorded"
    done
    run check; [ $rc = 1 ] && ! grep -q audit "$T/calls" || fail "$1: check: $rc $(cat "$T/calls")"
}
while read -r make lock words; do
    fresh "$make"
    ( flock 9; while [ ! -e "$T/end" ]; do sleep 0.1; done ) 9>> "$T/run/$lock" &
    sleep 0.2
    refused "$lock" "$words"
done <<EOF
slc con-update.lock an update is being written
slc restore.lock the settings are being restored
slc power.lock already
opengear con-flash.lock being written or prepared
opengear restart.lock the flash is being written
opengear usb.copies.lock the settings are being copied
slc con-key.lock master key
opengear con-key.lock master key
EOF
# The flash holds nothing that starts (con-flash's mark after a write that failed): not by anyone, but
# for an administrator who types the unit's name after a word of its own.
fresh opengear; : > "$T/run/flash-unsure"; refused "flash-unsure" "the flash holds no whole system"
for w in "con-flash update" "--without-system"; do case "$out" in *"$w"*) ;; *) fail "flash-unsure: no way out in '$out'" ;; esac; done
envs="CON_NG_POWER_FROM=panel"; run restart -y; [ $rc = 1 ] || fail "flash-unsure: panel: rc $rc"; nothing "flash-unsure: panel"
envs=""; ( flock 9; sleep 1.5 ) 9>> "$T/run/con-flash.lock" & sleep 0.2; run restart -y
case "$out" in *"being written or prepared"*) ;; *) fail "flash-unsure while it is written: $out" ;; esac
flock "$T/run/con-flash.lock" true
for a in restart shutdown; do
    fresh opengear; : > "$T/run/flash-unsure"
    run $a -y --without-system; [ $rc = 2 ] || fail "$a --without-system -y: rc $rc"; nothing "$a --without-system -y"
    for t in restart yes ""; do typed "$t"; run $a --without-system; [ $rc = 1 ] || fail "$a --without-system, '$t': rc $rc"; nothing "$a --without-system, '$t'"; done
    typed unit-7; run $a --without-system
    [ $rc = 0 ] && grep -qE '^(force -s|killit -QUIT 1)' "$T/calls" || fail "$a --without-system: rc $rc $out"
    grep -q "audit root - $a (con-power), though the flash holds no whole system" "$T/calls" || fail "$a --without-system: the record: $(cat "$T/calls")"
    case "$out" in *"WILL NOT START AGAIN"*) ;; *) fail "$a --without-system: the warning: $out" ;; esac
done
fresh opengear; typed unit-7; run restart --without-system; [ $rc = 1 ] || fail "--without-system with a whole flash: rc $rc"; nothing "--without-system with a whole flash"
: > "$T/in"
# A copy that ends soon is waited for; and its lock is not kept: the last copy needs it.
fresh opengear; ( flock 9; sleep 0.6 ) 9>> "$T/run/usb.copies.lock" & sleep 0.2; run shutdown -y
[ $rc = 0 ] || fail "a copy that ends soon: refused: $out"
flock -n "$T/run/usb.copies.lock" true || fail "shutdown: the copies' lock is kept"
# con-key too, if it ends soon.
fresh slc; ( flock 9; sleep 0.6 ) 9>> "$T/run/con-key.lock" & sleep 0.2; run restart -y
[ $rc = 0 ] && grep -q '^reboot' "$T/calls" || fail "a con-key that ends soon: refused: $out"
# The flash chip left in a command by a write of the key: no restart, by nobody; the shutdown is the way.
fresh slc; mkdir "$T/run/key"; : > "$T/run/key/stuck"; run restart -y
[ $rc = 1 ] || fail "a stuck flash chip: restarted"; nothing "a stuck flash chip"
case "$out" in *"switch it off and on"*) ;; *) fail "a stuck flash chip: $out" ;; esac
run shutdown -y; [ $rc = 0 ] && grep -qx 'killit -QUIT 1' "$T/calls" || fail "a stuck flash chip: no shutdown either: $out"
fresh slc; mkdir "$T/proc/50"; echo mke2fs > "$T/proc/50/comm"; refused mke2fs "being prepared"
fresh opengear; mkdir "$T/proc/50"; echo con-reset > "$T/proc/50/comm"
run check; [ $rc = 0 ] || fail "a con-reset that still asks: refused: $out"
: > "$T/run/console.stopped"; refused con-reset "factory reset"
fresh slc; uid=1000; run restart -y; [ $rc = 1 ] || fail "not root: rc $rc"; nothing "not root"
fresh slc
for a in "" "restart now" "restart -y -y" "-y restart -y" "-y" "check -y" "-y check" "off"; do
    # shellcheck disable=SC2086
    run $a; [ $rc = 2 ] || fail "'$a': rc $rc"; nothing "'$a'"
done

# ---- the web page's request ----
ID=0123456789abcdef
ask() { printf '%s\n' "$1" > "$T/run/power.asked"; run asked; }
fresh slc; ask "$ID restart 990 anna 192.0.2.7"
[ "$(cat "$T/run/power.answer")" = "$ID ok" ] && grep -q '^reboot' "$T/calls" || fail "asked: $rc $(cat "$T/calls")"
grep -q ' audit ' "$T/calls" && fail "asked: recorded twice"
[ ! -e "$T/run/power.asked" ] || fail "asked: the request stays"
fresh slc; ask "$ID shutdown 990 anna fe80::1%eth0"
grep -qx 'killit -QUIT 1' "$T/calls" || fail "asked: shutdown: $(cat "$T/calls")"
# What was taken but does not come about is answered so, or the page waits for ever.
fresh slc; envs="CON_NG_HOLD=$T/lib/dead"; ask "$ID shutdown 990 anna 192.0.2.7"
grep -q "^$ID no the shutdown was not begun" "$T/run/power.answer" || fail "asked: con-hold that ends at once: $(cat "$T/run/power.answer")"
fresh slc; envs="CON_NG_KILL=false"; ask "$ID shutdown 990 anna 192.0.2.7"
grep -q "^$ID no the shutdown was not begun" "$T/run/power.answer" && [ ! -e "$T/run/power-now" ] || fail "asked: init cannot be told: $(cat "$T/run/power.answer")"
for m in slc opengear; do
    fresh $m; ask "$ID restart 990 anna 192.0.2.7"; sleep 1.5
    grep -q "^$ID no the restart did not come about" "$T/run/power.answer" && [ ! -e "$T/run/power-now" ] || fail "asked, $m: a restart that does not come about: $(cat "$T/run/power.answer")"
    grep -qx 'consoled -state /state audit anna 192.0.2.7 the restart did not come about' "$T/calls" || fail "asked, $m: a restart that does not come about is not recorded as one: $(cat "$T/calls")"
done
fresh slc; mkdir "$T/proc/50"; echo mke2fs > "$T/proc/50/comm"; ask "$ID restart 990 anna 192.0.2.7"
grep -q "^$ID no a card or drive is being prepared" "$T/run/power.answer" || fail "asked, refused: $(cat "$T/run/power.answer")"
# (the answer is out before the record, which may hang: mothership and the page wait 30 s for it)
mv "$T/calls" "$T/calls.refused"; : > "$T/calls"; rm -f "$T/run/power.answer"; tool bin/hangs 'exec sleep 30'; envs="CON_NG_CONSOLED=$T/bin/hangs CON_NG_POWER_RECORDWAIT=6"
ask "$ID restart 990 anna 192.0.2.7" & asking=$!
i=0; while [ ! -s "$T/run/power.answer" ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
grep -q "^$ID no a card or drive is being prepared" "$T/run/power.answer" 2> /dev/null || fail "asked, refused, the record hangs: no answer in 3 s"
wait $asking; envs=; mv "$T/calls.refused" "$T/calls"
grep -q 'audit anna 192.0.2.7 restart refused: a card' "$T/calls" || fail "asked, refused: the record: $(cat "$T/calls")"
for u in 900 1001; do
    fresh slc; ask "$ID restart $u anna 192.0.2.7"
    grep -q "^$ID no the request came too late" "$T/run/power.answer" || fail "asked at $u: taken"; nothing "asked at $u"
done
# shellcheck disable=SC2016
for r in "" "x" "$ID restart 990 anna" "$ID reboot 990 a b" "../../../../../x restart 990 a b" "${ID}0 restart 990 a b" \
    "$ID restart 99999999999 a b" "$ID restart -1 a b" "$ID restart * a b" '$(reboot) restart 990 a b'; do
    fresh slc; ask "$r"; [ $rc = 1 ] || fail "request '$r': rc $rc"; nothing "request '$r'"
    [ ! -e "$T/run/power.answer" ] || fail "request '$r': answered"
done
fresh slc; ask "$ID restart 990 an;na x\$y"
grep -q 'asked for by (web), the web page' "$T/console" || fail "a name that is none: $(cat "$T/console")"
fresh slc; echo "$ID restart 990 a b" > "$T/elsewhere"; ln -s "$T/elsewhere" "$T/run/power.asked"; run asked; nothing "a link"
sleep 1.3
fresh slc; envs="CON_NG_POWER_FROM=panel"; run restart -y
grep -q '^reboot' "$T/calls" && [ "$(grep ' audit ' "$T/calls")" = 'consoled -state /state audit - panel restart (the front panel)' ] || fail "panel: not done, or not recorded once: $(cat "$T/calls")"
grep -q 'asked for by panel, the front panel' "$T/console" || fail "panel: the console: $(cat "$T/console")"
sleep 1.3
grep -qx 'consoled -state /state audit - panel the restart did not come about' "$T/calls" || fail "panel: a restart that does not come about: $(cat "$T/calls")"
# A refusal: the panel records it, with a limit; it is told why.
for m in slc opengear; do
    fresh $m; : > "$T/run/power-now"; envs="CON_NG_POWER_FROM=panel"; run restart -y; rm "$T/run/power-now"
    [ $rc = 1 ] && ! grep -q ' audit ' "$T/calls" || fail "panel, $m, refused: rc $rc, or recorded without a limit: $(cat "$T/calls")"
    [ "$(cat "$T/run/power.refused")" = "the unit is restarting or shutting down already" ] && grep -q 'restart refused: the unit' "$T/log" || fail "panel, $m, refused: not told why, or not logged"
done
# (somebody whose name is panel is not the panel)
fresh slc; : > "$T/run/power-now"; envs="DOAS_USER=panel"; run restart -y; rm "$T/run/power-now"
grep -q 'audit panel - restart refused: ' "$T/calls" && [ ! -e "$T/run/power.refused" ] || fail "a user called panel, refused: $(cat "$T/calls")"

# An update's own restart: who asked records it, both ways; the answer is out before the unit goes down.
fresh slc; envs="CON_NG_POWER_FROM=update"; run restart -y
[ $rc = 0 ] && grep -q '^reboot' "$T/calls" && ! grep -q ' audit ' "$T/calls" || fail "update: rc $rc $(cat "$T/calls")"
[ "$out" = "the unit restarts now." ] || fail "update: what it says: $out"
sleep 1.3
grep -q ' audit .* the restart did not come about' "$T/calls" || fail "update: a restart that does not come about: $(cat "$T/calls")"
fresh slc; : > "$T/run/power-now"; envs="CON_NG_POWER_FROM=update"; run restart -y; rm "$T/run/power-now"
[ $rc = 1 ] && ! grep -q ' audit ' "$T/calls" && [ ! -e "$T/run/power.refused" ] || fail "update, refused: rc $rc $(cat "$T/calls")"

# A low battery of the UPS: by the service itself, recorded as that and not as a person's.
fresh slc; ask "$ID shutdown-ups 990 - -"
grep -qx 'killit -QUIT 1' "$T/calls" && [ "$(cat "$T/run/power-now")" = shutdown ] && [ ! -e "$T/run/power-again" ] || fail "ups: $rc $(cat "$T/calls")"
[ "$(grep ' audit ' "$T/calls")" = 'consoled -state /state audit - - shutdown (a low battery of the UPS)' ] || fail "ups: the record: $(cat "$T/calls")"
grep -q 'the unit shuts down now (a low battery of the UPS)' "$T/console" || fail "ups: the console: $(cat "$T/console")"
fresh opengear; ask "$ID shutdown-ups-again 990 - -"
grep -qx 'killit -QUIT 1' "$T/calls" && [ "$(cat "$T/run/power-now")" = shutdown ] && [ "$(cat "$T/run/power-again")" = 1800 ] || fail "ups again: $rc $(cat "$T/calls")"
# A person's shutdown never starts again, whatever lies there.
fresh slc; echo 1800 > "$T/run/power-again"; ask "$ID shutdown 990 anna 192.0.2.7"
[ ! -e "$T/run/power-again" ] || fail "a person's shutdown: starts again"
# Refused or not come about: told to the service, and no line in the record each time.
fresh slc; mkdir "$T/proc/50"; echo mke2fs > "$T/proc/50/comm"; ask "$ID shutdown-ups-again 990 - -"
grep -q "^$ID no a card or drive is being prepared" "$T/run/power.answer" && ! grep -q ' audit ' "$T/calls" || fail "ups, refused: $(cat "$T/calls")"; nothing "ups, refused"
fresh slc; envs="CON_NG_KILL=false"; ask "$ID shutdown-ups-again 990 - -"
grep -q "^$ID no the shutdown was not begun" "$T/run/power.answer" && [ ! -e "$T/run/power-again" ] && [ "$(grep -c ' audit ' "$T/calls")" = 1 ] || fail "ups, not begun: $(cat "$T/calls")"
sleep 0.3; ask "$ID shutdown-ups-again 990 - -"; grep -q ' audit ' "$T/calls" && fail "ups, not begun again: a second line: $(cat "$T/calls")"
for r in "$ID shutdown-ups 990 anna 192.0.2.7" "$ID shutdown-ups 990 - 192.0.2.7" "$ID restart-ups 990 - -" "$ID shutdown-ups-x 990 - -"; do
    fresh slc; ask "$r"; [ $rc = 1 ] && [ ! -e "$T/run/power.answer" ] || fail "request '$r': rc $rc"; nothing "request '$r'"
done

# ---- a log, a console and a caller that take nothing ----
# The pipe behind stderr full with nobody reading ($T/pipe: the panel's, and as the console a line that is
# held), and /dev/log (here $T/log.sock) full with a syslogd that is stopped: con-power goes to its end all
# the same, in a bounded time, and what hangs keeps none of its locks.
cat > "$T/deaf.py" << 'EOF'
import os, signal, socket, sys
d = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(d + "/log.sock")
def lines(): # from many programs: until a new one's first line finds no room
    while True:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); c.connect(d + "/log.sock"); c.setblocking(False)
        c.send(b"x")
        try:
            while True: c.send(b"x")
        except BlockingIOError: pass
os.mkfifo(d + "/pipe"); p = os.open(d + "/pipe", os.O_RDWR | os.O_NONBLOCK)
for fill in (lines, lambda: os.write(p, b"x" * 4096), lambda: os.write(p, b"x")):
    try:
        while True: fill()
    except BlockingIOError: pass
open(d + "/deaf", "w").close()
signal.pause()
EOF
python3 -I "$T/deaf.py" "$T" & deaf=$!
i=0; while [ ! -e "$T/deaf" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
mv "$T/bin/logger" "$T/logger.plain"
cat > "$T/bin/logger" << EOF
#!$(command -v python3) -I
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.connect("$T/log.sock"); s.send(b"line")
EOF
chmod +x "$T/bin/logger"
timeout 1 "$T/bin/logger" x; [ $? = 124 ] || fail "the test's own premise: the log takes a line"
timeout 1 sh -c 'echo x > "$1"' x "$T/pipe"; [ $? = 124 ] || fail "the test's own premise: the pipe takes a line"
deaf_run() { # OUTPUT ARGS...: as run, from FROM
    to=$1; shift
    : > "$T/calls"
    env -u DOAS_USER PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR=/state \
        CON_NG_HOLD="$T/lib/hold" CON_NG_REBOOT="$T/bin/reboot" CON_NG_KILL="$T/bin/killit" CON_NG_FORCE_RESTART="$force" \
        CON_NG_LOCK="$T/run/con-update.lock" \
        CON_NG_INITTAB="$T/inittab" CON_NG_CONSOLE="$T/pipe" CON_NG_PROC="$T/proc" CON_NG_SBIN="$T/sbin" \
        CON_NG_POWER_PAUSE=0 CON_NG_POWER_KEEP=1 CON_NG_POWER_COPYWAIT=1 CON_NG_UID=0 CON_NG_POWER_FROM="$FROM" \
        TO="$to" timeout -k 1 20 sh -c 'exec "$0" "$@" > "$TO" 2>&1' "$SH" "$script" "$@" < /dev/null 2> /dev/null # (this shell must not have the pipe)
    rc=$?
    sleep 0.3
}
for make in slc opengear; do
    want='^reboot'; [ $make = slc ] || want='^force -s'
    for FROM in panel update ""; do
        fresh $make; deaf_run "$T/pipe" restart -y
        [ $rc = 0 ] && grep -q "$want" "$T/calls" || fail "restart, $make, from '$FROM', nothing takes a word: rc $rc $(cat "$T/calls")"
        sleep 1.5
    done
    fresh $make; deaf_run "$T/pipe" shutdown -y
    [ $rc = 0 ] && grep -qx 'killit -QUIT 1' "$T/calls" || fail "shutdown, $make, nothing takes a word: rc $rc $(cat "$T/calls")"
    # the web page's and mothership's, by console-sync
    fresh $make; echo "0123456789abcdef restart 990 anna 192.0.2.7" > "$T/run/power.asked"; deaf_run /dev/null asked
    [ $rc = 0 ] && grep -q "$want" "$T/calls" && [ "$(cat "$T/run/power.answer")" = "0123456789abcdef ok" ] || fail "asked, $make, nothing takes a word: rc $rc $(cat "$T/calls")"
    sleep 1.5
    # refused, each lock taken by then: it ends, and the locks are free although its words still hang
    for FROM in panel ""; do
        fresh $make; echo mke2fs > "$T/proc/1/comm"; deaf_run "$T/pipe" restart -y
        [ $rc = 1 ] || fail "refused, $make, from '$FROM', nothing takes a word: rc $rc"; nothing "refused, nothing takes a word"
        for l in "$T/run"/*.lock; do flock -n "$l" true || fail "refused, $make, from '$FROM': ${l##*/} is still held"; done
    done
    [ $make = slc ] || { fresh opengear; : > "$T/run/flash-unsure"; FROM=panel; deaf_run "$T/pipe" restart -y; [ $rc = 1 ] || fail "flash-unsure, nothing takes a word: rc $rc"; nothing "flash-unsure, nothing takes a word"; }
done
# The update's helper reads the word that nothing refuses it any more.
fresh slc; FROM=update; deaf_run "$T/out" restart -y
[ "$(cat "$T/out")" = "the unit restarts now." ] || fail "update, the log and the console take nothing: it says: $(cat "$T/out")"
sleep 1.5
# force-restart, once the ordinary restart has not come about
: > "$T/calls"
CON_NG_RUN="$T/run" CON_NG_REBOOT="$T/bin/reboot" CON_NG_PROC="$T/proc" CON_NG_WATCHDOG_PIDFILE="$T/none" CON_NG_SOFT_LIMIT=0 CON_NG_FORCE_WAIT=0 CON_NG_FORCE_HOLD=0 \
    PATH="$T/nosync:$PATH" CON_NG_CONSOLE="$T/pipe" timeout -k 1 20 "$SH" br-external/board/opengear-im42xx/rootfs-overlay/usr/lib/con-ng/force-restart -s > /dev/null 2>&1
grep -qx 'reboot -n -f' "$T/calls" || fail "force-restart, the console held: $(cat "$T/calls")"
mv "$T/logger.plain" "$T/bin/logger"
kill $deaf
# The same function in all three.
one() { sed -n '/^briefly() {/,/^}/p' "$1" | sed 's/\$RUN\/[a-z]*\.told/told/'; }
for f in br-external/board/con-ng br-external/board/opengear-im42xx; do
    [ -n "$(one "$script")" ] && [ "$(one "$script")" = "$(one "$f/rootfs-overlay/usr/sbin/con-reset")" ] || fail "briefly() is not the same in con-power and $f's con-reset"
done
[ "$(one "$script")" = "$(one "${script%/*}/start-watch")" ] || fail "briefly() is not the same in con-power and start-watch"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
