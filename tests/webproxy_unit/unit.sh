#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Beside check.py, on the unit itself, as root. It installs nothing and changes no setting.
#
#   unit.sh watch SECONDS     (Ctrl-C or a TERM ends it early) the least memory available meanwhile, the programs and their memory, and at the end
#                             what the logs say of them (nothing about a sandbox, a hanging child or no memory)
#   unit.sh hang              for check.py's part "hang": waits for the child that speaks TLS with a device, stops it
#                             (SIGSTOP), and says when it is gone. It goes on by itself after 100 s in any case
#   unit.sh stream SECONDS    numbered lines to this unit's own serial console, as fast as it takes them: on the
#                             unit whose console is on the other's port
#   unit.sh lines FILE        on that other unit: whether any of these lines is missing in its port's log
set -u
b=""
command -v awk > /dev/null || b="busybox"

born() { # born PID: when that process started
    { read -r line < "/proc/$1/stat"; } 2> /dev/null || return 1
    # shellcheck disable=SC2086 # the fields after the name
    set -- ${line##*) }
    echo "${20}"
}

programs() { # the process ids of con-proxyd, con-proxydial and its children
    for p in /proc/[0-9]*; do
        case "$( { tr '\0' ' ' < "$p/cmdline"; } 2> /dev/null)" in
        */con-proxyd\ * | */con-proxydial\ * | con-proxydial\ *) echo "${p#/proc/}" ;;
        esac
    done
}

boxed() { # boxed PID: whether that process is in its sandbox (Seccomp: 2), as its own account
    { tr -s '\t\n' '  ' < "/proc/$1/status"; } 2> /dev/null | grep -q ' Uid: 109 109 109 109 .* NoNewPrivs: 1 Seccomp: 2 '
}

available() { $b awk '$1 == "MemAvailable:" { print $2 }' /proc/meminfo; }

said() { # what the logs say of the programs
    { cat /var/log/messages 2> /dev/null || logread 2> /dev/null; dmesg; } | grep -E 'con-prox|seccomp|SIGSYS|Out of memory|oom-kill' | tail -n 12
}

case "${1:-}" in
watch)
    end=$(($(cut -d. -f1 /proc/uptime) + ${2:?seconds})) first=$(available) least=$(available) most=0
    before=$(said | wc -l)
    shown="" in=0 out=0
    trap 'end=0' INT TERM
    while [ "$(cut -d. -f1 /proc/uptime)" -lt "$end" ]; do
        now=$(available)
        n=$(programs | wc -l)
        for p in $(programs); do
            case "$( { tr '\0' ' ' < "/proc/$p/cmdline"; } 2> /dev/null)" in
            "con-proxydial tls ") if boxed "$p"; then in=$((in + 1)); else out=$((out + 1)); fi ;;
            esac
        done
        if [ "$now" -lt "$least" ]; then
            least=$now
            shown=$(for p in $(programs); do echo "  $(tr '\0' ' ' < "/proc/$p/cmdline" | cut -c1-40) $(grep -E '^(RssAnon|Seccomp|Uid):' "/proc/$p/status" | tr -s '\t\n' '  ')"; done)
        fi
        [ "$n" -le "$most" ] || most=$n
        sleep 1
    done
    echo "available memory: $first kB at the beginning, $least kB at the least, $(available) kB now; at most $most programs"
    echo "children that speak TLS with a device, looked at each second: $in times in their sandbox, $out times not (0 or 1: just starting)"
    echo "the programs at the least:"
    echo "$shown"
    echo "the logs' last lines about them ($before before):"
    said
    ;;
hang)
    i=0 child=""
    while [ $i -lt 120 ] && [ -z "$child" ]; do
        for p in $(programs); do
            [ "$( { tr '\0' ' ' < "/proc/$p/cmdline"; } 2> /dev/null)" != "con-proxydial tls " ] || child=$p
        done
        [ -n "$child" ] || sleep 1
        i=$((i + 1))
    done
    [ -n "$child" ] || { echo "FAIL: no child came in two minutes"; exit 1; }
    when=$(born "$child")
    sleep 3 # (its connection has worked by then)
    [ "$(born "$child")" = "$when" ] || { echo "FAIL: it ended by itself"; exit 1; }
    # shellcheck disable=SC2064 # these two, now
    trap "[ \"\$(born $child)\" != $when ] || kill -CONT $child" EXIT
    trap 'exit 1' INT TERM HUP
    if boxed "$child"; then echo "ok: child $child is in its sandbox (Seccomp: 2)"; else echo "FAIL: child $child is not in its sandbox"; fi
    kill -STOP "$child"
    echo "child $child stopped"
    i=0
    while [ $i -lt 100 ] && [ "$(born "$child")" = "$when" ]; do sleep 1; i=$((i + 1)); done
    if [ $i -lt 100 ]; then echo "ok: it was ended after $i s (60 and a few expected)"; else echo "FAIL: it is still there after 100 s"; fi
    said | tail -n 2
    ;;
stream)
    end=$(($(cut -d. -f1 /proc/uptime) + ${2:?seconds})) i=0
    while [ "$(cut -d. -f1 /proc/uptime)" -lt "$end" ]; do
        k=0 block=""
        while [ $k -lt 50 ]; do
            i=$((i + 1)) k=$((k + 1))
            block="${block}CHECK-$i-abcdefghijklmnopqrstuvwxyz-0123456789-END
"
        done
        printf '%s' "$block" > /dev/console
    done
    echo "sent $i lines"
    ;;
lines)
    grep -ao 'CHECK-[0-9]*-abcdefghijklmnopqrstuvwxyz-0123456789-END' "${2:?file}" | cut -d- -f2 |
        $b awk 'NR == 1 { first = $1 } NR > 1 && $1 != last + 1 { gaps++; print "gap: " last " to " $1 } { last = $1 }
            END { print NR " whole lines, " first " to " last ", " gaps + 0 " gaps"; exit gaps > 0 }'
    ;;
*)
    sed -n '3,/^set /p' "$0" | sed -e '/^set /d' -e 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
