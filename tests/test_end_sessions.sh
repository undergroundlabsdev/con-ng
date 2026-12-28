#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Who loses the sessions when the accounts were written out (console-sync's accounts_now and lost,
# both makes): gone; another person of the same name, by the uid or the comment; no longer in wheel.
# With a stand-in for /proc, whose processes go as they are killed. Nobody else's process ends, none
# below uid 2000, and the programs started are the same few however many users go. Run from the
# repository root. SH: the shell the functions run in (default sh; CI: busybox sh).
set -u
SH=${SH:-sh}
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "$T/bin" "$T/run/accounts"
for c in sed awk cat; do # counted, then the real one
    real=$(command -v "$c")
    printf '#!/bin/sh\necho %s >> "%s/programs"\nexec %s "$@"\n' "$c" "$T" "$real" > "$T/bin/$c"
done
printf '#!/bin/sh\necho logger >> "%s/programs"\n/bin/cat >> "%s/log"\n' "$T" "$T" > "$T/bin/logger"
# KILL SIGNAL PID: the process goes, but one that is stubborn; one that forks leaves another
cat > "$T/bin/killone" << EOS
#!/bin/sh
echo "\$2" >> "$T/killed"
[ ! -e "$T/other" ] || { rm -rf "$T/proc/34"; mv "$T/other" "$T/proc/34"; }
[ ! -e "$T/proc/\$2/forks" ] || mv "$T/proc/\$2/forks" "$T/proc/9\$2"
[ -e "$T/proc/\$2/stubborn" ] || rm -rf "$T/proc/\$2"
EOS
chmod +x "$T/bin/"*

status() { # DIRECTORY PID REAL EFFECTIVE [STATE]
    mkdir -p "$1"
    printf 'Name:\tUid: 0\nUmask:\t0022\nState:\t%s (x)\nTgid:\t%s\nPid:\t%s\nPPid:\t1\nUid:\t%s\t%s\t%s\t%s\nGid:\t10\t10\t10\t10\n' \
        "${5:-S}" "$2" "$2" "$3" "$4" "$4" "$4" > "$1/status"
}
proc() { status "$T/proc/$1" "$@"; }
accounts() { printf '%s\n' "$1" > "$T/run/accounts/passwd"; printf 'root:x:0:\nwheel:x:10:%s\n' "$2" > "$T/run/accounts/group"; }
# change PASSWD WHEEL: from the accounts there are to these; what was killed, sorted, on one line
change() {
    : > "$T/killed"; : > "$T/log"; : > "$T/programs"
    printf '%s\n' "$1" > "$T/passwd.next"; printf 'root:x:0:\nwheel:x:10:%s\n' "$2" > "$T/group.next"
    { echo "RUN='$T/run' PROC='$T/proc' KILL='$T/bin/killone'"
      sed -n -e '/^accounts_now() {/,/^}/p' -e '/^lost() {/,/^}/p' "$sync"
      echo "before=\$(accounts_now); mv '$T/passwd.next' '$T/run/accounts/passwd'; mv '$T/group.next' '$T/run/accounts/group'; lost \"\$before\""
    } > "$T/one.sh"
    PATH="$T/bin:$PATH" $SH "$T/one.sh" > "$T/out" 2>&1 || fail "$make: lost fails: $(cat "$T/out")"
    [ ! -s "$T/out" ] || fail "$make: says: $(cat "$T/out")"
    KILLED=$(sort -n "$T/killed" | uniq | tr '\n' ' ')
}
want() { [ "$KILLED" = "$2" ] || fail "$make: $1: ended '$KILLED', want '$2'"; }
says() { grep -qxF "$1" "$T/log" || fail "$make: not logged: $1 ($(cat "$T/log"))"; }

SHELLP=/usr/lib/con-ng/ports-shell
ROOTL="root:x:0:0:root:/root:/bin/sh
recovery:x:1990:1990:recovery TFTP store:/files:/bin/x
other:x:1500:99:mothership user aaaaaaaaaaaaaaaa:/:/bin/false"
AMY="amy:x:2000:1001:console user:/var/empty:/bin/sh"
BOB="bob:x:2001:1001:console user:/var/empty:$SHELLP"
CARL="carl:x:10001:1001:mothership user aaaaaaaaaaaaaaaa:/var/empty:$SHELLP"
DORA="dora:x:10002:1001:mothership user bbbbbbbbbbbbbbbb:/var/empty:/bin/sh"
ALL="$ROOTL
$AMY
$BOB
$CARL
$DORA"
for make in con-ng opengear-im42xx; do
    sync=$PWD/br-external/board/$make/rootfs-overlay/usr/lib/con-ng/console-sync
    procs() {
        rm -rf "${T:?}/proc"
        proc 1 0 0; proc 20 1990 1990; proc 21 1500 1500; proc 30 2000 2000; proc 31 0 2000; proc 32 2001 2001
        proc 33 10001 10001; proc 34 10001 0; proc 35 10002 10002; proc 36 20000 20000; proc 37 200 200
        accounts "$ALL" root,amy,dora
    }
    procs; change "$ALL" root,amy,dora; want "nothing changed" ""
    [ ! -s "$T/log" ] || fail "$make: nothing changed: logged: $(cat "$T/log")"
    # the behaviour there was
    procs; change "$ROOTL
$AMY
$CARL
$DORA" root,amy,dora; want "bob removed" "32 "; says "bob removed: 1 of their processes ended"
    procs; change "$ALL" root,dora; want "amy no longer in wheel" "30 31 "
    says "amy no longer an administrator (or a password to change): 2 of their processes ended"
    procs; change "$ALL" root,amy,bob,dora; want "bob new in wheel" ""
    # another uid under the name; the same name and uid with another person
    procs; change "$ROOTL
$AMY
$BOB
carl:x:10009:1001:mothership user aaaaaaaaaaaaaaaa:/var/empty:$SHELLP
$DORA" root,amy,dora; want "another uid" "33 34 "
    procs; change "$ROOTL
$AMY
$BOB
carl:x:10001:1001:mothership user cccccccccccccccc:/var/empty:$SHELLP
$DORA" root,amy,dora; want "another person of that name and number" "33 34 "; says "carl removed: 2 of their processes ended"
    # the unit's own user in the place of mothership's, and back
    procs; change "$ROOTL
$AMY
$BOB
carl:x:2002:1001:console user:/var/empty:$SHELLP
$DORA" root,amy,dora; want "the unit's own in place of mothership's" "33 34 "
    procs; change "$ROOTL
$AMY
bob:x:10005:1001:mothership user cccccccccccccccc:/var/empty:$SHELLP
$CARL
$DORA" root,amy,dora; want "mothership's in place of the unit's own" "32 "
    # two people swap their names: both are somebody else now
    procs; change "$ROOTL
$AMY
$BOB
carl:x:10002:1001:mothership user bbbbbbbbbbbbbbbb:/var/empty:$SHELLP
dora:x:10001:1001:mothership user aaaaaaaaaaaaaaaa:/var/empty:$SHELLP" root,amy; want "names swapped" "33 34 35 "
    # nobody below uid 2000, whatever goes, and nobody who is not a user here
    procs; change "root:x:0:0:root:/root:/bin/sh" root; want "all gone" "30 31 32 33 34 35 "
    # one that is dead already; one that starts another as it ends; one that does not go
    procs; proc 32 2001 2001 Z; proc 40 2001 2001; status "$T/proc/40/forks" 940 2001 2001
    change "$ROOTL
$AMY" root,amy; want "one that starts another" "33 34 35 40 940 "; says "bob removed: 2 of their processes ended"
    procs; status "$T/other" 34 20000 20000; change "$ROOTL
$AMY
$BOB
$DORA" root,amy,dora; want "a number that is another's by the time" "33 "
    procs; : > "$T/proc/32/stubborn"; change "$ROOTL
$AMY
$CARL
$DORA" root,amy,dora; [ "$(cat "$T/killed" | tr '\n' ' ')" = "32 32 32 " ] || fail "$make: one that does not go: tried $(cat "$T/killed" | tr '\n' ' ')"
    says "bob removed: 1 of their processes ended"
    # the programs started: the same few for one user and for many
    few=""
    for n in 1 200 1000; do
        rm -rf "${T:?}/proc"
        i=0
        while [ $i -lt 60 ]; do proc $((100 + i)) $((10001 + i % n)) $((10001 + i % n)); i=$((i + 1)); done
        many=$(awk -v n=$n 'BEGIN { for (i = 1; i <= n; i++) printf "p%d:x:%d:1001:mothership user %016d:/var/empty:/bin/sh\n", i, 10000 + i, i }')
        accounts "$ROOTL
$many" root
        change "$ROOTL" root
        [ "$(sort -u "$T/killed" | wc -l)" = 60 ] || fail "$make: $n gone: $(sort -u "$T/killed" | wc -l) of 60 processes ended"
        few="$few$(wc -l < "$T/programs") "
    done
    case "$few" in "11 11 11 ") ;; *) fail "$make: programs started for 1, 200 and 1000 users gone: $few" ;; esac
done
[ "$failures" -eq 0 ] && echo "PASS: end_sessions" || { echo "$failures failures"; exit 1; }
