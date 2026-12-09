#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the gate in front of the device ports' SSH servers
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/ssh-gate): inetd runs it for each
# connection to a device port's SSH (TCP 3001-3016 by default, or the ports in the gate's
# list); it starts the SSH server for device port N only while there are at most MAX
# connections to those ports, this one included. Run from the repository root.
set -u
gate=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/ssh-gate
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$gate" || fail "the gate does not parse"
mkdir -p "$T/bin" "$T/net"
printf '#!/bin/sh\necho "sshd $*" >> "%s/calls"\n' "$T" > "$T/bin/sshd"
printf '#!/bin/sh\necho "logger $*" >> "%s/calls"\n' "$T" > "$T/bin/logger"
chmod +x "$T/bin/sshd" "$T/bin/logger"
head6='  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
head4='  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
# line6 PORT STATE: one line of /proc/net/tcp6 for a connection with that local port (hex).
line6() { echo "   0: 0000000000000000FFFF0000F40A140A:$1 0000000000000000FFFF0000F904140A:BE4C $2 00000000:00000000 00:00000000 00000000     0        0 1 1 0 20 4 30 10 -1"; }
line4() { echo "   0: F40A140A:$1 F904140A:BE4C $2 00000000:00000000 00:00000000 00000000     0        0 1 1 0 20 4 30 10 -1"; }
# tables N6 N4: that many established connections to 3001-3016 in tcp6 and tcp, and others
# that must not count (port 22, 443, 3000, 3017, and listening sockets on the ports).
tables() {
    { echo "$head6"
      line6 0BB9 0A; line6 0BC8 0A; line6 0016 01; line6 01BB 01; line6 0BB8 01; line6 0BC9 01
      i=0; while [ $i -lt "$1" ]; do if [ $((i % 2)) = 0 ]; then line6 0BB9 01; else line6 0BC8 01; fi; i=$((i + 1)); done
    } > "$T/net/tcp6"
    { echo "$head4"; line4 0016 01
      i=0; while [ $i -lt "$2" ]; do line4 0BBD 01; i=$((i + 1)); done
    } > "$T/net/tcp"
}
run() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_SSHD="$T/bin/sshd" CON_NG_SSH_MAX=4 CON_NG_PROC_NET="$T/net" \
    CON_NG_SSH_PORTS="$T/ssh-ports" CON_NG_SSH_PASSWORDS="$T/ssh-passwords" sh "$gate" "${1-1}" > /dev/null 2>&1; }
ran() { grep -q "^sshd -i -f /etc/ssh/sshd_config_ports .*-o ForceCommand /usr/bin/con-attach ${1:-1}$" "$T/calls"; }
nopw() { grep -q "^sshd .*-o PasswordAuthentication=no " "$T/calls"; }
echo yes > "$T/ssh-passwords"

tables 1 0; run; ran || fail "one connection (this one): not let through: $(cat "$T/calls")"
tables 2 2; run; ran || fail "four connections, the most allowed: not let through"
tables 3 2; run; ran && fail "five connections: let through"
grep -q '^logger .*ssh-gate' "$T/calls" || fail "five connections: refused without a word in the log"
tables 0 5; run; ran && fail "five connections over IPv4: let through"
# The device port goes to the SSH server as its forced command; anything but a number is refused.
tables 1 0; run 7; ran 7 || fail "device port 7: $(cat "$T/calls")"
run "7;id"; grep -q '^sshd' "$T/calls" && fail "a device port that is not a number: started sshd"
run ""; grep -q '^sshd' "$T/calls" && fail "no device port: started sshd"
# With a list of the TCP ports SSH is on, only those count.
printf '08AE\n0BB9\n' > "$T/ssh-ports"
{ echo "$head6"; i=0; while [ $i -lt 5 ]; do line6 0BC8 01; i=$((i + 1)); done; line6 08AE 01; } > "$T/net/tcp6"
echo "$head4" > "$T/net/tcp"
run; ran || fail "five connections on a port no longer in the list counted"
{ echo "$head6"; i=0; while [ $i -lt 5 ]; do line6 08AE 01; i=$((i + 1)); done; } > "$T/net/tcp6"
run; ran && fail "five connections on 2222 (in the list): let through"
rm -f "$T/ssh-ports"

# Passwords: as the accounts' switch says (the web UI's Users panel); off unless it says yes.
tables 1 0; run; nopw && fail "passwords switched on: turned off"
echo no > "$T/ssh-passwords"; run; ran && nopw || fail "passwords switched off: not turned off: $(cat "$T/calls")"
rm -f "$T/ssh-passwords"; run; ran && nopw || fail "no switch: passwords not turned off"
echo yes > "$T/ssh-passwords"

# Unreadable tables: let through (the gate must not stop SSH to the ports by itself).
rm -f "$T/net/tcp" "$T/net/tcp6"; run; ran || fail "no tables: not let through"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
