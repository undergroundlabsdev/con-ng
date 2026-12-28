#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# LLDP and CDP sent once a minute (console-sync's announce, usr/lib/con-ng/announce) with a
# stand-in for con-announce: nothing without the setting; at once, then every 60 s without
# drift; the neighbours told when the setting changes or ends, and at a stop; one that hangs
# neither waited for nor joined by a second, and killed; its trouble logged once. And that the
# program (console-c/announce) has no way to receive. On real sockets: tests/test_announce_net.sh.
# Under BusyBox's sh where there is one (CON_NG_TEST_SH chooses). From the repository root.
set -u
O=$PWD/br-external/board/opengear-im42xx/rootfs-overlay
LIB=$O/usr/lib/con-ng/announce
SH=${CON_NG_TEST_SH:-sh}
[ -z "${CON_NG_TEST_SH:-}" ] && command -v busybox > /dev/null 2>&1 && busybox sh -c true 2> /dev/null && SH="busybox sh"
T=$(mktemp -d)
[ -d "$T" ] || exit 2
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$LIB" || fail "announce does not parse"
cmp -s "$LIB" "$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/announce" || fail "the two boards' announce differ"
mkdir -p "$T/bin" "$T/run/net" "$T/dev"
for n in 0 1 2 3 4 5 6 7; do : > "$T/dev/ttyS$n"; done
echo 0123abc > "$T/mark"
printf '#!/bin/sh\necho "$*" >> "%s/log"\n' "$T" > "$T/bin/logger"
# con-announce: recorded, with the time; T/mode says how it ends ("slow": it sends after 2 s)
cat > "$T/bin/announce" << EOF
#!/bin/sh
echo "\$(cat "$T/now") \$*" >> "$T/calls"
case "\$(cat "$T/mode" 2> /dev/null)" in
slow) echo \$\$ >> "$T/hung"; sleep 2; echo "sent \$1" >> "$T/calls" ;;
hang) echo \$\$ >> "$T/hung"; exec sleep 60 ;;
bad) echo "con-announce: eth1 is not there" >&2; exit 1 ;;
mute) exit 3 ;;
esac
exit 0
EOF
chmod +x "$T/bin/logger" "$T/bin/announce"
# go SCRIPT: a shell with the library, as console-sync has it: "at N" is a round at uptime N, then
# a moment for what it started.
go() {
    : > "$T/calls"; : > "$T/log"
    cat > "$T/go.sh" << EOF
set -u
RUN=$T/run NET=$T/run/net
. "$LIB"
announce_model() { an_model="Opengear IM4208"; }
at() { CON_NG_NOW=\$1; echo "\$1" > "$T/now"; announce; sleep 0.15; }
$1
EOF
    env PATH="$T/bin:$PATH" CON_NG_ANNOUNCE="$T/bin/announce" CON_NG_PORTS="$T/dev/ttyS%d" CON_NG_ROOT_MARK="$T/mark" \
        PORTS="$T/dev/ttyS%d" timeout 60 $SH "$T/go.sh" || fail "the script ended with $?: $1"
}
calls() { cat "$T/calls"; }
is() { [ "$(calls)" = "$2" ] || fail "$1:
$(calls)
  not:
$2"; }
A="-user con-neigh -dir $T/run/announce -model Opengear IM4208"

go 'at 5; at 70'
is "nothing set: nothing sent" ""
[ ! -e "$T/run/announce" ] || fail "nothing set: a folder"

printf -- '-lldp eth0 -cdp eth0,eth1\n' > "$T/run/net/neighbours"
go 'at 5; at 7; at 63; at 65; at 67; at 126; at 127; at 185; at 400; at 402; at 460'
is "every 60 s, no drift" "5 $A -lldp eth0 -cdp eth0,eth1
65 $A -lldp eth0 -cdp eth0,eth1
126 $A -lldp eth0 -cdp eth0,eth1
185 $A -lldp eth0 -cdp eth0,eth1
400 $A -lldp eth0 -cdp eth0,eth1
460 $A -lldp eth0 -cdp eth0,eth1"
[ "$(ls -ld "$T/run/announce" | cut -c1-10)" = dr-xr-xr-x ] && [ -z "$(ls -A "$T/run/announce")" ] || fail "its root directory: $(ls -la "$T/run/announce")"

# changed, with the version; then ended
go "at 5
printf -- '-lldp eth1\nversion\n' > $T/run/net/neighbours
at 9; at 11; at 13
rm $T/run/net/neighbours
at 15; at 17; at 99"
is "a change, then the end" "5 $A -lldp eth0 -cdp eth0,eth1
9 bye $A -lldp eth0 -cdp eth0,eth1
11 $A -lldp eth1 -version 0123abc
15 bye $A -lldp eth1 -version 0123abc"
[ ! -e "$T/run/announce.sent" ] || fail "sent, it says, though ended"

# a stop: said once; a stopped service starts none
printf -- '-cdp eth0\n' > "$T/run/net/neighbours"
go "at 5; : > $T/run/console.stopped; at 70; announce_bye; announce_bye"
is "a stop" "5 $A -cdp eth0
70 bye $A -cdp eth0"
rm -f "$T/run/console.stopped"

# one that hangs: the round does not wait, no second one, killed after 10 s, then the next
echo hang > "$T/mode"
go "at 5; at 7; at 14; at 15; : > $T/mode; at 17; at 66"
is "one that hangs" "5 $A -cdp eth0
66 $A -cdp eth0"
kill -0 "$(tail -1 "$T/hung")" 2> /dev/null && fail "one that hangs is not killed"
[ "$(cat "$T/log")" = "-t console LLDP and CDP: con-announce ended with 137" ] || fail "one that hangs: logged: $(cat "$T/log")"
echo hang > "$T/mode"
t0=$(date +%s)
go "at 5; CON_NG_NOW=; announce_bye"
[ $(($(date +%s) - t0)) -le 12 ] || fail "a stop waits for one that hangs"
kill -0 "$(tail -1 "$T/hung")" 2> /dev/null && fail "one that hangs at a stop is not killed"
[ "$(grep -c . "$T/hung")" = 3 ] || fail "a stop with one that hangs: $(cat "$T/hung")"
for p in $(cat "$T/hung"); do kill -0 "$p" 2> /dev/null && { fail "$p, one that hangs, is left after a stop"; kill -9 "$p"; }; done
# while one hangs nothing else starts: not at a change, nor when the next is due
rm -f "$T/run/announce.sent"; echo hang > "$T/mode"
go "at 5; printf -- '-cdp eth1\n' > $T/run/net/neighbours; at 7; at 9; : > $T/mode; at 15; at 17; at 19"
is "a change while one hangs" "5 $A -cdp eth0
17 bye $A -cdp eth0
19 $A -cdp eth1"
printf -- '-cdp eth0\n' > "$T/run/net/neighbours"

# The last round's, slow, does not send after the farewell, which another process sends (S70console
# stop); nor does the one of a console-sync that died: the next ends it first.
rm -f "$T/run/announce.sent"; echo slow > "$T/mode"
go "at 5"
sed -i 's/^at 5$/CON_NG_NOW=; announce_bye/' "$T/go.sh"
env PATH="$T/bin:$PATH" CON_NG_ANNOUNCE="$T/bin/announce" timeout 60 $SH "$T/go.sh"
sleep 2.5
[ "$(calls | grep '^sent')" = "sent bye" ] && [ "$(tail -n 1 "$T/calls")" = "sent bye" ] || fail "a slow one of the last round: $(calls)"
[ ! -e "$T/run/announce.pid" ] || fail "its pid stays"
rm -f "$T/run/announce.sent"
go "at 5"
: > "$T/mode"; first=$(tail -n 1 "$T/hung")
go "at 7; at 9; at 11"
kill -0 "$first" 2> /dev/null && fail "the one of a console-sync that died goes on"
calls | grep -q '^sent' && fail "the one of a console-sync that died sends: $(calls)"
[ "$(calls | wc -l)" = 1 ] || fail "after a console-sync that died: $(calls)"
# a pid file that names another program, or none, ends nothing
sleep 30 & other=$!
echo "$other 1" > "$T/run/announce.pid"; go "at 70; announce_bye"
kill -0 "$other" 2> /dev/null || fail "a program that is not its own was ended"
kill "$other"
echo "x y" > "$T/run/announce.pid"; go "at 70"; [ "$(calls | wc -l)" = 1 ] || fail "a damaged pid file: $(calls)"

# A port about to go down that is sent on: the farewell first, waited for; the rest again at once.
rm -f "$T/run/announce.sent"; printf -- '-lldp eth0 -cdp eth1\n' > "$T/run/net/neighbours"
go "at 5; CON_NG_NOW=20; echo 20 > $T/now; announce_leaves eth1; echo down >> $T/calls
printf -- '-lldp eth0\n' > $T/run/net/neighbours; at 21; announce_leaves eth1; at 23; at 81"
is "a port that goes" "5 $A -lldp eth0 -cdp eth1
20 bye $A -lldp eth0 -cdp eth1
down
21 $A -lldp eth0
81 $A -lldp eth0"
printf -- '-cdp eth0\n' > "$T/run/net/neighbours"

# the SLC's options
rm -f "$T/mode" "$T/run/announce.sent"
printf -- '-listen eth0,eth1 -cdp eth0\n' > "$T/run/net/neighbours"; rm -f "$T/run/announce.sent"
go "at 5; printf -- '-listen eth1\n' > $T/run/net/neighbours; at 7; at 9"
is "what is said of listening is not its" "5 $A -cdp eth0
7 bye $A -cdp eth0"
printf -- '-cdp eth0\n' > "$T/run/net/neighbours"

# trouble: once, until it is another
echo bad > "$T/mode"
go "at 5; at 7; at 66; at 68; echo mute > $T/mode; at 126; at 128; at 186; at 188"
[ "$(cat "$T/log")" = "-t console LLDP and CDP: con-announce: eth1 is not there
-t console LLDP and CDP: con-announce ended with 3" ] || fail "trouble: logged: $(cat "$T/log")"

# console-sync has it: in its round, and "bye"
rm -f "$T/mode" "$T/run/announce.sent"; : > "$T/calls"
env PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" CON_NG_PORTS="$T/dev/ttyS%d" CON_NG_ANNOUNCE="$T/bin/announce" CON_NG_NOW=5 \
    CON_NG_ANNOUNCE_LIB="$LIB" $SH "$O/usr/lib/con-ng/console-sync" bye || fail "console-sync bye: exit $?"
is "console-sync bye, nothing sent" ""
printf -- '-cdp eth0\n\n' > "$T/run/announce.sent"
env PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" CON_NG_PORTS="$T/dev/ttyS%d" CON_NG_ANNOUNCE="$T/bin/announce" CON_NG_NOW=5 \
    CON_NG_ROOT_MARK="$T/mark" CON_NG_ANNOUNCE_LIB="$LIB" $SH "$O/usr/lib/con-ng/console-sync" bye || fail "console-sync bye: exit $?"
[ "$(calls | cut -d' ' -f2-)" = "bye $A -cdp eth0" ] || fail "console-sync bye: $(calls)"
sed -n '/^round() {/,/^}/p' "$O/usr/lib/con-ng/console-sync" | grep -q ' announce #' || fail "console-sync's round has no announce"
# S70console: after console-sync has ended
awk '/^stop\(\) \{/ {f=1} f && /console-sync.pid"$/ {a=NR} f && /"\$SYNC" bye/ {b=NR} f && /^}/ {exit} END {exit !(a && b > a)}' \
    "$O/etc/init.d/S70console" || fail "S70console stop: no bye once console-sync has ended"

# The program cannot receive: no call that reads a frame or listens, its one socket has no
# protocol and is bound to none (the kernel then hands it nothing).
S=$PWD/console-c/announce
code=$(cat "$S"/*.c "$S"/*.h | sed -e 's@/\*.*\*/@@' -e '/\/\*/,/\*\//d')
# (one small file of /sys is read: a bonded port's own MAC address)
for c in 'open(path, O_RDONLY | O_CLOEXEC)' 'read(fd, text, sizeof text - 1)'; do
    [ "$(echo "$code" | grep -cF "$c")" = 1 ] || fail "con-announce: not once: $c"
done
code=$(echo "$code" | sed -e 's/open(path, O_RDONLY | O_CLOEXEC)//' -e 's/read(fd, text, sizeof text - 1)//')
if echo "$code" | grep -nE '\b(recv|recvfrom|recvmsg|recvmmsg|read|readv|listen|accept|poll|select|epoll_[a-z]+|mmap|setsockopt|fopen|open|system|exec[lv][a-z]*|popen|fork)[[:space:]]*\('; then fail "con-announce: a call it is not to have"; fi
[ "$(echo "$code" | grep -c 'socket(')" = 1 ] && echo "$code" | grep -q 'socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)' &&
    echo "$code" | grep -q '\.sll_protocol = 0,' || fail "con-announce: its socket"

if [ "$failures" -gt 0 ]; then echo "test_announce (opengear): $failures failure(s)"; exit 1; fi
echo "test_announce (opengear): all passed"
