#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the gate in front of the device ports' SSH servers
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/ssh-gate): inetd runs it for each
# connection to a device port's SSH; it starts the SSH server for device port N while there is
# a place for one more that has not logged in, and room for its session. (With real SSH servers
# and floods: tests/ssh_gate_flood.py.) Run from the repository root.
set -u
lib=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng
gate=$lib/ssh-gate
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$gate" || fail "the gate does not parse"
sh -n "$lib/sshd-key" || fail "sshd-key does not parse"
mkdir -p "$T/bin" "$T/net"
printf '#!/bin/sh\necho "sshd $*" >> "%s/calls"\n' "$T" > "$T/bin/sshd"
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"
chmod +x "$T/bin/sshd" "$T/bin/logger"
head6='  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
head4='  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
# The unit as the gate sees it: its own connection is inode 500 (standard input's), from ADDR.
ADDR=0000000000000000FFFF0000F904140A
mkdir -p "$T/proc/self/fd"; ln -s 'socket:[500]' "$T/proc/self/fd/0"
line6() { echo "   0: 0000000000000000FFFF0000F40A140A:0BB9 $1:BE4C $2 00000000:00000000 00:00000000 00000000     0        0 $3 1 0 20 4 30 10 -1"; }
clear() { rm -rf "$T/wait" "$T"/proc/[1-9]*; mkdir "$T/wait"; id=1000; echo "$head4" > "$T/net/tcp"; { echo "$head6"; line6 "$ADDR" 01 500; } > "$T/net/tcp6"; }
# add N ADDRESS STATE TITLE [TCP]: N other connections of that address as the gates recorded
# them, whose processes have that title now (none: gone), and which are in the tables as TCP (01).
add() {
    i=0; while [ $i -lt "$1" ]; do
        i=$((i + 1)) id=$((id + 1)); echo "$id $2 $3" > "$T/wait/$id"
        [ -z "$4" ] || { mkdir "$T/proc/$id"; printf '%s\0' "$4" > "$T/proc/$id/cmdline"; }
        line6 0000000000000000FFFF0000F904140A "${5:-01}" $id >> "$T/net/tcp6"
    done
}
IN='sshd-session: ops [postauth]' WAITS='sshd-session: [accepted]'
me=F904140A
run() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_SSHD="$T/bin/sshd" CON_NG_PROC_NET="$T/net" CON_NG_PROC="$T/proc" \
    CON_NG_SSH_WAIT="$T/wait" CON_NG_MEMINFO="$T/meminfo" \
    CON_NG_SSHD_KEY="$lib/sshd-key" CON_NG_SSHD_HOSTKEY_FILE="$T/sshd-hostkey" CON_NG_SSHD_IMAGEKEY="$T/k/image" \
    CON_NG_SSHD_STATEKEY="$T/k/state" CON_NG_SSHD_RUNKEY="$T/k/run" \
    CON_NG_SSH_PASSWORDS="$T/ssh-passwords" timeout 0.7 sh "$gate" "${1-1}" > /dev/null 2>&1; }
ran() { grep -q "^sshd -i -f /etc/ssh/sshd_config_ports .*-o ForceCommand /usr/bin/con-attach -no-leave ${1:-1}$" "$T/calls"; }
nopw() { grep -q "^sshd .*-o PasswordAuthentication=no " "$T/calls"; }
echo yes > "$T/ssh-passwords"

clear; run; ran || fail "one connection (this one): not let through: $(cat "$T/calls")"
grep -qx "500 $me in" "$T"/wait/* || fail "no record of who was let through: $(cat "$T"/wait/*)"
# Sessions: 32, this one included. Those of connections that are gone do not count.
clear; add 31 $me in "$IN"; run; ran || fail "31 sessions: the 32nd not let through"
clear; add 32 $me in "$IN"; run; ran && fail "32 sessions: let through"
grep -q "^logger .*ssh-gate refused a connection to the device ports' SSH: 33 open, at most 32" "$T/calls" || fail "32 sessions: refused without a word in the log: $(cat "$T/calls")"
clear; add 31 $me in 'sshd-session: ops@pts/3'; add 5 $me in "$IN" 08; run; ran || fail "sessions whose connection is gone counted"
clear; add 24 0A0A0A0A in "$IN"; add 8 $me waits "sh /usr/lib/con-ng/ssh-gate 1"; run; ran && fail "24 sessions and 8 of its own address on their way: let through"
# Not logged in: 8 for an address, who comes next waits its turn (here until the test's end).
turn() { run; ! ran && ! grep -q refused "$T/calls" && grep -qx "500 .* waits" "$T"/wait/*; }
clear; add 7 $me in "$WAITS"; run; ran || fail "the 8th of an address that logs in: not let through"
clear; add 8 $me in "$WAITS"; turn || fail "the 9th of an address does not wait its turn: $(cat "$T/calls")"
clear; add 8 $me in "sshd-session: ops [priv]"; turn || fail "somebody half-way through the login does not count"
clear; add 8 $me in ""; run; ran || fail "processes that are gone counted"
[ "$(ls "$T/wait" | wc -l)" = 1 ] || fail "records of processes that are gone are kept"
# In all 16, of which the last 8 are for addresses that have none.
clear; add 8 0A0A0A0A in "$WAITS"; run; ran || fail "one address has its 8: another is not let through"
clear; add 15 0A0A0A0A in "$WAITS"; run; ran || fail "the last place: not for an address that has none"
clear; add 1 $me in "$WAITS"; add 7 0A0A0A0A in "$WAITS"; turn || fail "an address that has one takes a place kept for others"
clear; add 16 0A0A0A0A in "$WAITS"; turn || fail "16 not logged in: let through"
clear; add 16 0A0A0A0A in "$WAITS"; add 32 0B0B0B0B waits "sh /usr/lib/con-ng/ssh-gate 1"; run; ran && fail "48 others on their way: let through"
grep -q 'refused .* 48 others wait' "$T/calls" || fail "48 others on their way: not refused with a word: $(cat "$T/calls")"
# IPv6: a /64 is one address.
ADDR=B80D01200100000000000000AAAAAAAA; clear; add 8 B80D012001000000 in "$WAITS"; turn || fail "another address of the same /64 is let through"
ADDR=B80D01200200000000000000AAAAAAAA; clear; add 8 B80D012001000000 in "$WAITS"; run; ran || fail "an address of another /64 waits"
ADDR=0000000000000000FFFF0000F904140A
# The device port goes to the SSH server as its forced command; anything but a number is refused.
clear; run 7; ran 7 || fail "device port 7: $(cat "$T/calls")"
run "7;id"; grep -q '^sshd' "$T/calls" && fail "a device port that is not a number: started sshd"
run ""; grep -q '^sshd' "$T/calls" && fail "no device port: started sshd"
# Short of memory: none. What cannot be read lets the connection through.
echo "MemAvailable: 12287 kB" > "$T/meminfo"; run; ran && fail "short of memory: let through"
grep -q "^logger .*: 12287 kB of memory available, at least 12288 needed" "$T/calls" || fail "short of memory: $(cat "$T/calls")"
echo "MemAvailable: 12288 kB" > "$T/meminfo"; run; ran || fail "enough memory: not let through"
clear; add 2 $me in "$WAITS"; echo "MemAvailable: 15359 kB" > "$T/meminfo"; turn || fail "no memory for the sessions of the two before it: does not wait its turn"
clear; add 2 0A0A0A0A in "$WAITS"; run; ran || fail "strangers' logins take the memory of another address"
rm -f "$T/meminfo"

# Passwords: as the accounts' switch says (the web UI's Users panel); off unless it says yes.
clear; run; nopw && fail "passwords switched on: turned off"
echo no > "$T/ssh-passwords"; run; ran && nopw || fail "passwords switched off: not turned off: $(cat "$T/calls")"
rm -f "$T/ssh-passwords"; run; ran && nopw || fail "no switch: passwords not turned off"
echo yes > "$T/ssh-passwords"

# The host key: the one the unit's own SSH server runs with (S50sshd leaves its path), given
# as a path, never copied; without that path, S50sshd's rule (usr/lib/con-ng/sshd-key).
key() { sed -n 's/^sshd .* -h \([^ ]*\) .*/\1/p' "$T/calls"; }
mkdir -p "$T/k"; echo STATE > "$T/k/state"
run; ran && [ "$(key)" = "$T/k/state" ] || fail "a SquashFS image, the unit's key on the settings: $(cat "$T/calls")"
echo "$T/k/state" > "$T/sshd-hostkey"; echo IMAGE > "$T/k/image"
run; [ "$(key)" = "$T/k/state" ] || fail "the server runs with the settings' key, the image has another: '$(key)'"
echo RUN > "$T/k/run"; echo "$T/k/run" > "$T/sshd-hostkey"
run; [ "$(key)" = "$T/k/run" ] || fail "the server runs with a key made for this start: '$(key)'"
rm -f "$T/sshd-hostkey"; run; [ "$(key)" = "$T/k/image" ] || fail "an ext2 image's own key: '$(key)'"
rm -f "$T/k/image" "$T/k/state"; run; [ "$(key)" = "$T/k/run" ] || fail "settings not mounted, a key made for this start: '$(key)'"
echo "$T/k/run -o ProxyCommand=x" > "$T/sshd-hostkey"; rm -f "$T/k/run"; : > "$T/k/state"
run; ran && [ -z "$(key)" ] || fail "no key that can be used: $(cat "$T/calls")"
grep -q '^logger .*ssh-gate no SSH host key' "$T/calls" || fail "no key that can be used: not a word in the log"
# The ports' settings name no key of their own: one the image lacks would be complained of at
# each connection, and an ext2 image's stale copy would be a second identity.
grep -q '^HostKey ' "$lib/../../../etc/ssh/sshd_config_ports" && fail "sshd_config_ports names a HostKey: ssh-gate gives the unit's"

# Unreadable tables: let through (the gate must not stop SSH to the ports by itself).
rm -f "$T/net/tcp" "$T/net/tcp6"; run; ran || fail "no tables: not let through"
rm -rf "$T/wait"; : > "$T/wait"; run; ran || fail "no records can be kept: not let through"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
