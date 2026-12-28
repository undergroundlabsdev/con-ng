#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of usr/lib/con-ng/proxies (con-proxyd and con-proxydial, the programs behind the systems
# that are reached through a port of the unit): when they run, how they are started again, and that only
# they are ever ended. With stand-ins that do nothing. The programs themselves: tests/test_webproxy.sh.
# Run from the repository root, on the build VM.
set -u
LIB=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
# (a process that has ended and that nobody has waited for yet, Z, is none: process 1 of a name space may leave them so)
born() { sed 's/.*) //' "/proc/$1/stat" 2> /dev/null | grep -v '^Z' | cut -d' ' -f20; }
# What a stand-in is: its pid and start time, so that the test too ends only its own.
end_all() {
    while read -r _ p b; do [ -z "$b" ] || [ "$(born "$p")" != "$b" ] || kill -KILL "$p" 2> /dev/null; done < "$T/started"
}
: > "$T/started"
trap 'end_all; find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT

OG=$PWD/br-external/board/opengear-im42xx/rootfs-overlay/usr/lib/con-ng
for d in "$LIB" "$OG"; do
    grep -q '^    proxies$' "$d/console-sync" || fail "$d/console-sync's round does not have it"
    # a round takes up to 9 s on a unit: somebody waits for the first start, so it is looked for between the steps
    [ "$(sed -n '/^round() {/,/^}/p' "$d/console-sync" | grep -c '^ *proxies_due$')" -ge 6 ] || fail "$d/console-sync's round looks for a first start too seldom"
    tail -n 6 "$d/console-sync" | tr -s ' \n' ' ' | grep -q ' sleep 1 proxies_due sleep 1 done $' || fail "$d/console-sync does not look for a first start in its pause"
done
cmp -s "$LIB/proxies" "$OG/proxies" || fail "proxies is not the same on both boards"
grep -q '^PROXYD_LIMITS="-max 12 -max-one 8 -max-person 8 -data 4"$' "$OG/console-sync" || fail "the IM4248's limits"
mkdir -p "$T/bin" "$T/run/console"
for p in con-proxyd con-proxydial; do
    cat > "$T/bin/$p" << EOS
#!/bin/sh
echo "$p \$*" >> "$T/calls"
echo "$p \$\$ \$(sed 's/.*) //' /proc/\$\$/stat | cut -d' ' -f20)" >> "$T/started"
[ ! -e "$T/ends" ] || { echo "first" >&2; echo "no account <b>" >&2; exit 1; }
[ ! -e "$T/stubborn" ] || trap '' TERM
exec sleep 60
EOS
done
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"
cat > "$T/bin/install" << EOS
#!/bin/sh
echo "install \$*" >> "$T/calls"
for d; do :; done
mkdir -p "\$d"
EOS
chmod +x "$T/bin/logger" "$T/bin/install"
# at UPTIME WORDS: console-sync's functions run at that time of the unit's
at() {
    PATH="$T/bin:$PATH" UP=$1 RUN="$T/run" PROC=/proc KILL=kill CON_NG_PROXYD="$T/bin/con-proxyd" CON_NG_PROXYDIAL="$T/bin/con-proxydial" \
        $SHL -c 'now() { echo "$UP"; }; . "$0"; '"$2" "$LIB/proxies" 2>> "$T/err"
    sleep 0.3
    for f in con-proxyd con-proxydial; do # on a busy machine a stand-in may not have said yet that it is there
        k=0 q=$(pid $f)
        while [ -n "$q" ] && [ -n "$(born "$q")" ] && ! grep -q "^$f $q " "$T/started" && [ $k -lt 50 ]; do sleep 0.1; k=$((k + 1)); done
    done
}
calls() { cut -d' ' -f1 < "$T/calls" | tr '\n' ,; : > "$T/calls"; }
pid() { cut -d' ' -f1 "$T/run/$1.run" 2> /dev/null; }
runs() { [ -n "$1" ] && [ -n "$2" ] && [ "$(born "$1")" = "$2" ]; }

shells=sh
busybox sh -c true 2> /dev/null && shells="sh busybox_sh"
for SHL in $shells; do
    SHL=$(echo "$SHL" | tr _ ' ')
    : > "$T/calls"; : > "$T/err"
    : > "$T/run/console/proxied"
    at 100 proxies; [ -z "$(calls)" ] || fail "$SHL: without the programs something ran"
    chmod +x "$T/bin/con-proxyd"; at 100 proxies; [ -z "$(calls)" ] || fail "$SHL: with one program alone something ran"
    chmod +x "$T/bin/con-proxydial"; rm "$T/run/console/proxied"
    at 100 proxies; [ -z "$(calls)" ] || fail "$SHL: no such system is defined, and something ran"

    : > "$T/run/console/proxied"
    at 90 'PROXYD_LIMITS="-max 12 -data 4" PROXYDIAL_LIMITS="-max 13"; proxies'
    grep -q -- " -user condial -max 13\$" "$T/calls" && grep -q -- " -user conproxy -max 12 -data 4\$" "$T/calls" || fail "$SHL: a board's limits: $(cat "$T/calls")"
    at 92 proxies_stop; rmdir "$T/run/proxy"; : > "$T/calls"

    at 100 proxies
    grep -qx "install -d -o root -g root -m 0711 $T/run/proxy" "$T/calls" || fail "$SHL: the sockets' folder: $(cat "$T/calls")"
    grep -qx "con-proxydial -socket $T/run/proxy/dev.sock -service-user consoled -front-user conproxy -user condial" "$T/calls" || fail "$SHL: con-proxydial: $(cat "$T/calls")"
    grep -qx "con-proxyd -socket $T/run/proxy/front.sock -dial $T/run/proxy/dev.sock -service-user consoled -user conproxy" "$T/calls" || fail "$SHL: con-proxyd: $(cat "$T/calls")"
    : > "$T/calls"; at 102 proxies; at 104 proxies
    [ -z "$(calls)" ] || fail "$SHL: they run, and were started again"

    # One ends: again after 5 s, 10 s, and so on, and what it said last is logged.
    p=$(pid con-proxydial); front=$(pid con-proxyd); fb=$(born "$front")
    runs "$p" "$(born "$p")" && kill "$p"; sleep 0.3
    : > "$T/ends"
    at 104 proxies; [ -z "$(calls)" ] || fail "$SHL: started again at once"
    at 105 proxies; grep -q "^logger -t console con-proxydial .*started again: it said nothing" "$T/calls" || fail "$SHL: not logged: $(cat "$T/calls")"
    [ "$(calls)" = "logger,con-proxydial," ] || fail "$SHL: after 5 s it was not started"
    at 114 proxies; [ -z "$(calls)" ] || fail "$SHL: the second time after 9 s already"
    at 115 proxies; grep -q "started again: no account <b>" "$T/calls" || fail "$SHL: its last words: $(cat "$T/calls")"; : > "$T/calls"
    at 134 proxies; [ -z "$(calls)" ] || fail "$SHL: the third time after 19 s already"
    t=135 n=0
    while [ $n -lt 6 ]; do at $t proxies; n=$((n + 1)); t=$((t + 300)); done
    : > "$T/calls"; at $((t - 1)) proxies; [ -z "$(calls)" ] || fail "$SHL: the pause does not become 5 minutes"
    rm "$T/ends"; at $t proxies; [ "$(calls)" = "logger,con-proxydial," ] || fail "$SHL: after 5 minutes it was not started"
    p=$(pid con-proxydial); runs "$p" "$(born "$p")" && kill "$p"; sleep 0.3
    at $((t + 599)) proxies; [ "$(cut -d' ' -f4 "$T/run/con-proxydial.run")" -gt 6 ] || fail "$SHL: it had not run for 10 minutes, and counts from 0"
    p=$(pid con-proxydial); runs "$p" "$(born "$p")" && kill "$p"; sleep 0.3
    at $((t + 1300)) proxies; [ "$(cut -d' ' -f4 "$T/run/con-proxydial.run")" = 1 ] || fail "$SHL: it had run for 10 minutes, and does not count from 0: $(cat "$T/run/con-proxydial.run")"
    runs "$front" "$fb" || fail "$SHL: the other program was touched"

    # While con-update runs they are ended, and come back; an old note of it says nothing.
    : > "$T/calls"; echo "$$ 1" > "$T/run/updating"; at 5000 proxies; [ -z "$(calls)" ] || fail "$SHL: an old note of an update"
    p=$(pid con-proxydial); b=$(born "$p")
    echo "$$ $(born $$)" > "$T/run/updating"; at 5000 proxies; at 5002 proxies
    if runs "$p" "$b" || runs "$front" "$fb"; then fail "$SHL: they run during an update"; fi
    [ -z "$(calls)" ] || fail "$SHL: something was started during an update"
    rm "$T/run/updating"; at 5004 proxies; [ "$(calls | tr , '\n' | sort | tr '\n' ' ')" = "con-proxyd con-proxydial " ] || fail "$SHL: not started after an update"

    # proxies_due starts them the first time alone: no restart, no end, nothing without such a system.
    at 5005 proxies_stop; : > "$T/calls"
    at 5005 proxies_due; [ "$(calls | tr , '\n' | sort | tr '\n' ' ')" = "con-proxyd con-proxydial " ] || fail "$SHL: proxies_due does not start them"
    p=$(pid con-proxydial); b=$(born "$p"); mv "$T/run/console/proxied" "$T/proxied"
    at 5005 proxies_due; runs "$p" "$b" || fail "$SHL: proxies_due ended one"
    at 5005 proxies_stop; at 5005 proxies_due; [ -z "$(calls)" ] || fail "$SHL: proxies_due started one without such a system"
    mv "$T/proxied" "$T/run/console/proxied"; at 5005 proxies; : > "$T/calls"

    # The last such system is removed: both end, also one that takes no TERM; nothing stays.
    at 5006 proxies_stop; : > "$T/stubborn"; at 5008 proxies; rm "$T/stubborn"
    p=$(pid con-proxydial); b=$(born "$p") front=$(pid con-proxyd) fb=$(born "$front")
    : > "$T/run/proxy/dev.sock"; rm "$T/run/console/proxied"; at 5010 proxies
    if runs "$p" "$b" || runs "$front" "$fb"; then fail "$SHL: they still run"; fi
    [ -z "$(ls "$T/run/proxy")$(find "$T/run" -name 'con-prox*')" ] || fail "$SHL: left: $(find "$T/run")"

    # A number that is another process's by now, and a file that is damaged: nobody is ended.
    sleep 60 & other=$!
    ob=$(born $other); echo "sleep $other $ob" >> "$T/started"
    for what in "$other $((ob + 1)) 5000 0" "$other" "$other x 1 1" "-1 5 5 5" ""; do
        echo "$what" > "$T/run/con-proxyd.run"; at 5010 proxies
        runs $other "$ob" || fail "$SHL: '$what': another process was ended"
    done

    # No room in /run for the note of it: it does not stay without one.
    : > "$T/run/console/proxied"; mkdir "$T/run/con-proxyd.run"; : > "$T/calls"; at 6000 proxies
    while read -r n p b; do
        if [ "$n" = con-proxyd ] && runs "$p" "$b"; then fail "$SHL: one runs of which there is no note"; fi
    done < "$T/started"
    rmdir "$T/run/con-proxyd.run"; at 6000 proxies_stop
    # (rm -f of the folder that stood in the file's place, and the made-up damage above, may be said)
    grep -v 'Is a directory\|is a directory\|cannot create\|can.t create\|cannot open\|Illegal number' "$T/err" | grep -q . && fail "$SHL: says $(cat "$T/err")"
    end_all; : > "$T/started"
    chmod -x "$T/bin/con-proxyd" "$T/bin/con-proxydial"; rm -f "$T/run/console/proxied"; rmdir "$T/run/proxy"
done

if [ "$failures" -gt 0 ]; then echo "test_proxies: $failures failure(s)"; exit 1; fi
echo "test_proxies: all passed ($shells)"
