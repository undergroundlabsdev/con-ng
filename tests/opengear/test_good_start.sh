#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Whole sequences of starts of an IM4248, with the real scripts (S00second, S98bootconfirm, boot-confirm,
# start-watch, con-power, force-restart, con-flash proven and confirm-image) and the real con-second,
# on a flash and a drive of plain files. The boot loader always starts the flash's image; the kexec of the
# drive's is a stand-in, and so is the clock, which only moves when boot-confirm sleeps.
# (tests/test_good_start.sh is the SLC's, with what the two makes share: someone at work, the page's
# button.) Run from the repository root.
set -u
R=$PWD
O=$R/br-external/board/opengear-im42xx/rootfs-overlay
P=$R/br-external/package/con-ng-pam/src/power
SH=${TEST_SH:-sh}
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'no_leftovers; rm -rf "${T:?}"' EXIT
ulimit -u 6000 2> /dev/null
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
no_leftovers() { T=$T "$T/bin/end-group"; rm -f "$T/s00.pid"; }
mkdir -p "$T/bin" "$T/real" "$T/mtd" "$T/sysmtd/mtd3" "$T/drive/images" "$T/none" "$T/dump" "$T/tty" "$T/old" "$T/kproc"
W=$T/w
case "$SH" in *" "*) printf '#!/bin/sh\nexec %s "$@"\n' "$SH" > "$T/bin/test-sh"; chmod +x "$T/bin/test-sh"; SH=$T/bin/test-sh ;; esac # ("busybox sh")
${CC:-cc} -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O1 -Iconsole-c/src -o "$T/real/con-second" \
    console-c/src/con-second.c console-c/src/bootrec.c console-c/src/kexecimg.c console-c/src/sha256.c || exit 1
# The boot record: the image partition's last block, or (once the master key has its place) a partition of its own.
isize=14286848
part() { mkdir -p "$T/sysmtd/$1"; echo "$2" > "$T/sysmtd/$1/name"; echo "$3" > "$T/sysmtd/$1/offset"; echo "$4" > "$T/sysmtd/$1/size"; echo 131072 > "$T/sysmtd/$1/erasesize"; }
if grep -q '"con-ng-bootrec"' console-c/src/con-second.c; then isize=13893632; part mtd5 con-ng-bootrec 16515072 131072; fi
part mtd3 con-ng-image 2359296 $isize
python3 -I - "$T" << 'PY'
import lzma, os, struct, sys
t = sys.argv[1]
def newc(names):
    out = b""
    for i, n in enumerate(list(names) + ["TRAILER!!!"]):
        n = n.encode() + b"\0"
        h = b"070701" + b"".join(b"%08X" % v for v in (i, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(n), 0)) + n
        out += h + b"\0" * (-len(h) % 4)
    return out
for name in "ABCD":
    p = lzma.compress(newc(["init", "sbin/init", "dev/console", "etc/" + name]), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32); p += b"\0" * (-len(p) % 4); k = 0x800 + 4096; n = len(p)
    s = bytearray(0x800)
    struct.pack_into("<9I", s, 0, 0xEA00002A, 0x42534E43, 0x01000000, 0x00800000, 0x800, 0x03FFE000, k, 0x01800000, 3)
    v = b"con-ng " + name.encode(); s[84:84 + len(v)] = v
    z = bytearray(os.urandom(4096)); struct.pack_into("<3I", z, 0x24, 0x016F2818, 0, 4096)
    open(t + "/" + name, "wb").write(b"\x45\x3d\xcd\x28" + struct.pack("<I", 8 + n) + p + bytes(s) + bytes(z))
open(t + "/kproc/atags", "wb").write(struct.pack("<5I", 5, 0x54410001, 1, 4096, 0) + struct.pack("<4I", 4, 0x54410002, 0x4000000, 0) + struct.pack("<2I", 0, 0))
PY
sum() { sha256sum "$1" | cut -d' ' -f1; }

tool() { cat > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
# end-group: ends what this test runs in the process group that s00.pid names, itself aside. (Never by the number
# alone: once that group has ended it may be another program's, within seconds on a busy machine.)
tool end-group << 'EOS'
#!/bin/sh
[ -s "$T/s00.pid" ] || exit 0
l=""
for p in $(pgrep -g "$(cat "$T/s00.pid")" 2> /dev/null); do
    [ "$p" != $$ ] && { tr '\0' '\n' < "/proc/$p/environ"; } 2> /dev/null | grep -qF "$T/" && l="$l $p"
done
[ -z "$l" ] || kill -9 $l 2> /dev/null
exit 0
EOS
tool vsleep << 'EOS'
#!/bin/sh
# (a restart that was taken: con-power's force-restart comes to it in its own time)
n=0
while [ "$1" -ge 600 ] && [ ! -e "$W/down" ] && [ ! -e "$W/no-reboot" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
read -r t _ < "$W/proc/uptime"
end=$((${t%%.*} + $1)) t=${t%%.*}
while :; do
    if [ -e "$W/down" ] || [ "$t" -ge "${END:-4500}" ]; then ! grep -qx "PPid:	$PPID" /proc/$$/status || kill -9 $PPID; exit; fi
    [ "$t" -lt "$end" ] || exit 0
    n=$((t + 10)); [ $n -le $end ] || n=$end
    # (moved into place: others read it meanwhile)
    t=$n; echo "$n.00 1.00" > "$W/proc/uptime.$$" && mv "$W/proc/uptime.$$" "$W/proc/uptime"
done
EOS
tool answers << 'EOS'
#!/bin/sh
s=yes c=yes
case "$(cat "$W/does")" in nossh) s=no ;; nocon) c=no ;; none) s=no c=no ;; esac
people=0; { read -r people < "$W/people"; } 2> /dev/null
[ $c = yes ] || people=0
echo "ssh=$s console=$c people=$people pid=77"
EOS
tool reboot << 'EOS'
#!/bin/sh
[ ! -e "$W/down" ] && [ ! -e "$W/no-reboot" ] || exit 0
[ -n "$*" ] || "$SH" "$O/etc/init.d/S98bootconfirm" stop
: > "$W/down"
EOS
tool con-second << 'EOS'
#!/bin/sh
case "$1" in
load) echo "$2 $4" > "$T/loaded" ;;
exec) mv "$T/loaded" "$T/started"; "$T/bin/end-group" ;; # (a kexec ends everything)
esac
CON_NG_KEXEC_DUMP="$T/dump" CON_NG_PROC="$T/kproc" CON_NG_SYS_MTD="$T/sysmtd" CON_NG_DEV="$T/mtd" exec "$T/real/con-second" "$@"
EOS
tool conusb << 'EOS'
#!/bin/sh
[ ! -e "$T/no-drive" ] || { echo "no drive (fake)"; exit 1; }
echo "$T/drive"
EOS
printf '#!/bin/sh\necho "$*" >> "$T/audit"\n' | tool consoled
printf '#!/bin/sh\necho unit\n' | tool hostname
for t in logger s99 mountpoint umount; do printf '#!/bin/sh\nexit 0\n' | tool $t; done
: > "$T/bin/con-flash" # (con-power: this make)
printf '#!/bin/sh\nexec "$SH" "%s" "$@"\n' "$P/con-power" | tool con-power
printf '#!/bin/sh\nexec "$SH" "%s" "$@"\n' "$O/usr/sbin/con-flash" | tool conflash
printf '#!/bin/sh\nexec "$SH" "%s" "$@"\n' "$O/usr/lib/con-ng/boot-confirm" | tool boot-confirm
printf '#!/bin/sh\nexec "$SH" "%s" "$@"\n' "$O/usr/lib/con-ng/force-restart" | tool force-restart
export T W O SH PATH="$T/bin:$PATH"
export CON_NG_START_WATCH="$P/start-watch" CON_NG_RUN="$W/run" CON_NG_PROC="$W/proc" CON_NG_CMDLINE="$W/proc/cmdline" CON_NG_SYSTTY="$T/tty" \
    CON_NG_CONSOLE="$W/console" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_ANSWERS="$T/bin/answers" CON_NG_PIDFILE="$W/sshd.pid" \
    CON_NG_ACCOUNTS="$W/accounts" CON_NG_MOUNTPOINT="$T/bin/mountpoint" CON_NG_SLEEP="$T/bin/vsleep" CON_NG_POWER="$T/bin/con-power" \
    CON_NG_BOOT_CONFIRM="$T/bin/boot-confirm" CON_NG_REBOOT="$T/bin/reboot" CON_NG_SBIN="$T/bin" CON_NG_UID=0 CON_NG_POWER_KEEP=0 \
    CON_NG_SECOND="$T/bin/con-second" CON_NG_CON_FLASH="$T/bin/conflash" CON_NG_FORCE_RESTART="$T/bin/force-restart" CON_NG_CON_USB="$T/bin/conusb" \
    CON_NG_FORCE_WAIT=0 CON_NG_FORCE_HOLD=0 CON_NG_SOFT_LIMIT=0 CON_NG_WATCHDOG_PIDFILE="$T/none/pid" CON_NG_S99="$T/bin/s99" \
    CON_NG_END_MARK="$T/mark" CON_NG_ROOT_MARK="$T/mark" CON_NG_DMESG=true CON_NG_DRIVE_WAIT=0 CON_NG_RESTART_WAIT=0 CON_NG_IMAGE_SYSFS="$T/none/held" \
    CON_NG_SYS_MTD="$T/sysmtd" CON_NG_DEV="$T/mtd" CON_NG_DROP_CACHES="$T/drop" CON_NG_UPTIME="$W/proc/uptime" CON_NG_ROOT_ONLY=no CON_NG_TMP="$T" CON_NG_KEYFORM="$T/none/key-form"
echo mark > "$T/mark"; echo "console=x con-ng.boot=flash" > "$T/kproc/cmdline"

# does IMAGE BEHAVIOUR. flash IMAGE: written there, with a new boot record. on NAME IMAGE: on the drive.
does() { echo "$2" > "$T/does.$(sum "$T/$1")"; }
flash() { { cat "$T/$1"; head -c $isize /dev/zero | tr '\000' '\377'; } | head -c $isize > "$T/mtd/mtd3"; [ ! -d "$T/sysmtd/mtd5" ] || head -c 131072 /dev/zero | tr '\000' '\377' > "$T/mtd/mtd5"; }
on() { cp "$T/$2" "$T/drive/images/$1.bin"; sum "$T/$2" > "$T/drive/images/$1.sha256"; }
aside() { [ ! -e "$1" ] || mv "$1" "$(mktemp -d "$T/old/XXXXXX")/"; }
unit() {
    aside "$T/drive/images"; mkdir "$T/drive/images"
    rm -f "$T/no-drive" "$T/start-with"
    for i in A B C D; do does $i good; done
    flash A
}
proven() { for i; do sum "$T/$i"; done >> "$T/drive/images/proven"; }
s00() {
    no_leftovers; rm -f "$T/started"
    setsid sh -c 'echo $$ > "$T/s00.pid"; exec "$SH" "$O/etc/init.d/S00second" start' > /dev/null 2>&1
}
boot() { # one start: $runs (flash, failover, trial), $img (A-D), $how (confirmed, restarted, up)
    no_leftovers
    aside "$W" # (a program of the last start that still ends must not see this one's files)
    mkdir -p "$W/run/console" "$W/proc/500" "$W/accounts"; echo x > "$W/accounts/shadow"; echo 500 > "$W/sshd.pid"
    echo "500 (sshd) S 1 1 1 0 0" > "$W/proc/500/stat"; echo sshd > "$W/proc/500/comm"
    echo "30.00 1.00" > "$W/proc/uptime"; echo "console=x con-ng.boot=flash" > "$W/proc/cmdline"
    s00
    img=$(sum "$T/mtd-image") mode=""
    if [ -e "$T/started" ]; then
        read -r file mode < "$T/started"
        img=$(sum "$file")
        aside "$W/run"; mkdir -p "$W/run/console"
        echo "console=x con-ng.boot=net con-ng.second=$mode" > "$W/proc/cmdline"
        s00
    fi
    runs=$(cat "$W/run/image-running"); cp "$T/does.$img" "$W/does"
    for i in A B C D; do [ "$(sum "$T/$i")" != "$img" ] || img=$i; done
    : > "$W/run/boot-done"
    [ ! -e "$T/start-with" ] || . "$T/start-with"
    { ( "$SH" "$O/usr/lib/con-ng/boot-confirm" > "$W/out" 2>&1; : ); } 2> /dev/null
    # (a console that took nothing: whoever still waits for it goes on)
    [ ! -p "$W/console" ] || { timeout 1 cat "$W/console"; rm -f "$W/console"; } > /dev/null
    grep -vx Killed "$W/out" >> "$T/all"; cat "$W/console" >> "$T/said" 2> /dev/null
    if [ -e "$W/down" ]; then how=restarted; elif [ -e "$W/run/boot-confirmed" ]; then how=confirmed; else how=up; fi
}
until_up() {
    n=0 path=""
    [ -z "${VERBOSE:-}" ] || echo "- $1" >&2
    : > "$T/said"; : > "$T/all"; : > "$T/audit"
    while :; do
        boot
        path="$path $runs:$img$([ $how != restarted ] || echo r)"
        [ $how = restarted ] || break
        n=$((n + 1))
        [ $n -lt 15 ] || { fail "$1: no end to the restarts:$path"; break; }
    done
    [ ! -s "$T/all" ] || fail "$1: complaints: $(sort "$T/all" | uniq -c | head -n 5)"
}
is() { # is NAME HOW RUNS IMAGE RESTARTS
    [ "$how $runs $img $n" = "$2 $3 $4 $5" ] || fail "$1: $how $runs $img, $n restarts ($path), wanted $2 $3 $4 $5: $(tail -n 5 "$T/said")"
}
same() { [ "$(cat "$T/drive/images/$1.sha256" 2> /dev/null)" = "$(sum "$T/$2")" ]; }
listed() { grep -qx "$(sum "$T/$1")" "$T/drive/images/proven" 2> /dev/null; }
flash() { cp "$T/$1" "$T/mtd-image"; { cat "$T/$1"; head -c $isize /dev/zero | tr '\000' '\377'; } | head -c $isize > "$T/mtd/mtd3"; [ ! -d "$T/sysmtd/mtd5" ] || head -c 131072 /dev/zero | tr '\000' '\377' > "$T/mtd/mtd5"; }

# a good image: confirmed, proven, and it becomes the second one by itself
unit; until_up good; is good confirmed flash A 0
listed A && same second A || fail "good: neither proven nor kept: $(ls "$T/drive/images")"
[ "$(cut -d. -f1 "$W/proc/uptime")" -le 100 ] && [ ! -e "$W/run/boot-state" ] || fail "good: at $(cat "$W/proc/uptime")"
until_up "good again"; is "good again" confirmed flash A 0

# a new image that is not good, the second one good: three starts, then the second one, which stays
for d in nossh nocon none; do
    unit; proven A; on second A; flash B; does B $d
    until_up "$d"; is "new image $d" confirmed failover A 3
    grep -q "ALERT boot: the flash's system did not start well: the second image" "$T/audit" || fail "$d: not said: $(cat "$T/audit")"
    until_up "$d, the next start"; is "$d, the next start" confirmed failover A 0
    ! listed B && same second A || fail "$d: the bad image counts as proven"
    # the second image, proven in this place, is then not given up for a setting
    does A nocon; until_up "$d, a setting"; is "$d, then a setting" up failover A 0
done
# ... with an image put there by name, which nothing has proven: two tries, then the flash's system for good
unit; flash B; on second C; does B nocon; does C nocon
until_up "both unproven and bad"; [ "$how $runs" = "up flash" ] && [ $n -le 6 ] || fail "both bad: $how $runs, $n restarts: $path"
echo "the flash's and the second image bad: $n restarts by itself ($path)"
for i in 1 2 3 4 5; do until_up "after that"; [ $n -le 2 ] || fail "after that, a restart by hand gives $n more: $path"; done

# a proven image is not given up, nor one with nothing to go to
unit; proven A; on second B; does A nocon; until_up proven; is "a proven image" up flash A 0
grep -q "The unit stays as it is: a start of this image was good before" "$W/console" && [ "$(head -n 1 "$W/run/boot-state")" = stays ] || fail "proven: $(cat "$W/console")"
unit; does A nocon; until_up "nothing else"; is "no second image" up flash A 0
grep -q "no other whole image on the internal USB drive" "$W/console" || fail "no second image: $(cat "$W/console")"
unit; on second A; does A nocon; until_up "the same"; is "the second image is the same" up flash A 0
unit; on second B; printf X | dd of="$T/drive/images/second.bin" bs=1 seek=99 conv=notrunc 2> /dev/null; does A nocon; until_up damaged; is "the second image damaged" up flash A 0
unit; does A nocon; : > "$T/no-drive"; until_up "no drive"; is "no drive" up flash A 0
unit; on second B; does A nocon; echo ': > "$W/run/flash-not-run"' > "$T/start-with"; until_up "written since"; is "the flash written since the start" up flash A 0
# the drive comes into use late: the same words count then, a proven image stays and one that is not goes
late='( while [ ! -e "$W/down" ] && { read -r t _ < "$W/proc/uptime"; [ "${t%%.*}" -lt AT ]; }; do sleep 0.02; done; rm -f "$T/no-drive" ) > /dev/null 2>&1 &'
for at in 130 900; do
    unit; proven A; on second B; does A nocon
    echo ": > \"\$T/no-drive\"; $(echo "$late" | sed "s/AT/$at/")" > "$T/start-with"
    until_up "late drive, $at"; is "a proven image, the drive in use at $at s" up flash A 0; [ -e "$W/run/boot-proven" ] || fail "late drive, $at: not known as proven"
    unit; on second B; does A nocon
    echo "[ -e \"\$T/did\" ] || { : > \"\$T/no-drive\"; $(echo "$late" | sed "s/AT/$at/") }; : > \"\$T/did\"" > "$T/start-with"; rm -f "$T/did"
    until_up "late drive, $at, not proven"; is "not proven, the drive in use at $at s" confirmed failover B 3
done
# good, and the drive is there only after that: noted all the same, and the second image
unit; echo ": > \"\$T/no-drive\"; $(echo "$late" | sed "s/AT/700/")" > "$T/start-with"; until_up "good, late drive"; is "good, late drive" confirmed flash A 0
listed A && same second A || fail "good, late drive: not noted: $(ls "$T/drive/images")"
# another con-flash, or con-key, is at work just then: tried again until it is noted
for l in con-flash con-key; do
    unit; on second B; echo '( exec 9>>"$W/run/'$l'.lock"; flock 9; while [ ! -e "$W/down" ] && { read -r t _ < "$W/proc/uptime"; [ "${t%%.*}" -lt 1500 ]; }; do sleep 0.02; done ) > /dev/null 2>&1 &' > "$T/start-with"
    until_up "$l at work"; is "$l at work" confirmed flash A 0
    [ "$(cut -d. -f1 "$W/proc/uptime")" -ge 1500 ] && listed A && same second A || fail "$l at work: not noted: $(cat "$W/proc/uptime")"
    rm "$T/start-with"; does A nocon; until_up "$l, then a setting"; is "$l, then a setting" up flash A 0
done
# the word cannot be kept: said, after an hour, once
unit; echo 'rm -rf "$T/drive/images/proven"; mkdir -p "$T/drive/images/proven/x" "$T/drive/images/proven.new/x"' > "$T/start-with"; until_up "no word"; is "no word" confirmed flash A 0
[ "$(grep -c "ALERT.*could not be noted" "$W/console")" = 1 ] || fail "no word: $(cat "$W/console")"
aside "$T/drive/images"

# people on the device ports: an hour at most
unit; proven A; on second A; flash B; does B nossh; echo 'echo 2 > "$W/people"' > "$T/start-with"; END=5000; export END
boot; t=$(cut -d. -f1 "$W/proc/uptime"); unset END
[ $how = restarted ] && [ "$t" -ge 4200 ] && [ "$t" -le 4600 ] && grep -q "2 people are on device ports or systems" "$W/console" || fail "people on ports: $how at $t: $(cat "$W/console")"

# neither way in: as before, whatever the image, while it helps
unit; proven A; on second B; does A none; until_up dead; is "a proven image, dead" confirmed failover B 3
unit; proven A; does A none; until_up "dead, alone"; is "dead, nothing else" up flash A 3

# a trial: once, back to the flash's system
unit; proven A; on second A; on next B; does B nocon; con-second add T 0 > /dev/null
until_up trial; is "a trial that is not good" confirmed flash A 1
unit; proven A; on second A; on next B; con-second add T 0 > /dev/null; until_up "good trial"; is "a good trial" confirmed trial B 0
! listed B || fail "a trial proves the image for the flash"

# con-power refuses for ten minutes (a drive that hangs): by force; not without the guard
unit; proven A; on second A; flash B; does B nocon; echo 'mkdir "$W/proc/800"; echo mke2fs > "$W/proc/800/comm"' > "$T/start-with"
boot; t=$(cut -d. -f1 "$W/proc/uptime")
[ $how = restarted ] && [ "$t" -ge 1250 ] && [ "$t" -le 1500 ] || fail "con-power refuses: $how at $t"
unit; on second A; flash B; does B nocon; echo 'rm -f "$CON_NG_RUN/boot-guard"' > "$T/start-with"; until_up "no guard"; is "no guard" up flash B 0

# on the way down: confirmed only if good and proven
down() { rm -f "$CON_NG_RUN/boot-confirmed"; con-second add S; "$SH" "$O/etc/init.d/S98bootconfirm" stop; con-second show | sed -n 's/^starts=//p'; }
unit; until_up x; until_up x; [ "$(down)" = 0 ] || fail "a quick restart of a proven image is not confirmed"
echo nossh > "$W/does"; [ "$(down)" != 0 ] || fail "a bad start confirmed on the way down"
echo good > "$W/does"; rm -f "$CON_NG_RUN/boot-proven"; [ "$(down)" != 0 ] || fail "an image that is not proven, confirmed on the way down"

# a log and a console that take nothing, and a service's program that hangs: nothing waits for them
for t in logger consoled; do printf '#!/bin/sh\nexec sleep 60\n' | tool $t; done
export CON_NG_POWER_RECORDWAIT=1
unit; proven A; on second A; flash B; does B nocon; echo 'mkfifo "$W/console"' > "$T/start-with"; a=$(date +%s)
boot; [ $how = restarted ] && [ $(($(date +%s) - a)) -le 50 ] || fail "nothing takes a word: $how after $(($(date +%s) - a)) s"

if [ $failures = 0 ]; then echo "PASS: good start (IM4248)"; else echo "$failures failure(s)"; exit 1; fi
