#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of root's half of the console service
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-sync): when the service's
# users file changes, the system accounts are written out again (and laid over
# /etc/accounts if they were not); an unchanged file is left alone; a failed write-out is
# logged and does not stop it. Run from the repository root.
set -u
sync=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-sync
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

sh -n "$sync" || fail "the script does not parse"
mkdir -p "$T/bin" "$T/state" "$T/run"
cat > "$T/bin/consoled" <<EOS
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
[ -f "$T/fail" ] && { echo "a user named root" >&2; exit 1; }
[ -f "$T/note" ] && cat "$T/note"
mkdir -p "$T/run/accounts"; echo "root:\$(cat "$T/root.hash" 2> /dev/null):::::::" > "$T/run/accounts/shadow"
[ "\$3" = crypto-sshd ] && { cat "$T/state/crypto.json" > "\$4" 2> /dev/null || echo "KexAlgorithms default" > "\$4"; exit 0; }
[ "\$3" = notice-copy ] && { cat "$T/state/notice.txt" > "\$4" 2> /dev/null || : > "\$4"; exit 0; }
[ "\$3" = settings-backup ] && { echo "backup of \$(cat $T/state/users.json 2> /dev/null)" > "\$4"; exit 0; }
[ -f "$T/next-passwd" ] && cp "$T/next-passwd" "$T/run/accounts/passwd" && cp "$T/next-group" "$T/run/accounts/group"
exit 0
EOS
printf '#!/bin/sh\necho "ntpd $*" >> "%s/calls"\nexec sleep 30\n' "$T" > "$T/bin/ntpd"
for c in logger mount killall hwclock; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
printf '#!/bin/sh\necho "mountpoint $*" >> "%s/calls"\n[ -f "%s/mounted" ]\n' "$T" "$T" > "$T/bin/mountpoint"
printf '#!/bin/sh\necho "sshd $*" >> "%s/calls"\n[ ! -f "%s/sshd-refuses" ]\n' "$T" "$T" > "$T/bin/sshd"
printf '#!/bin/sh\necho "S70console $*" >> "%s/calls"\n' "$T" > "$T/bin/S70console"
chmod +x "$T/bin/"*
export CON_NG_S70CONSOLE="$T/bin/S70console"
round() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CARD_MNT="$T/card" \
    CON_NG_SSHD_PID="$T/sshd.pid" CON_NG_SSHD="$T/bin/sshd" CON_NG_SYNC_ONCE=1 sh "$sync" > /dev/null 2>&1; }
round2() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" \
    CON_NG_SSHD_PID="$T/sshd.pid" CON_NG_SSHD="$T/bin/sshd" CON_NG_PROC="$T/proc" CON_NG_KILL="$T/bin/killrec" CON_NG_SYNC_ONCE=1 sh "$sync" > /dev/null 2>&1; }
wrote() { grep -q "^consoled -state $T/state -accounts-out $T/run/accounts accounts$" "$T/calls"; }

round; wrote && fail "no users file: wrote out"
echo '{"users":[]}' > "$T/state/users.json"; round
wrote || fail "a new users file: not written out: $(cat "$T/calls")"
grep -q "^mount --bind $T/run/accounts /etc/accounts" "$T/calls" || fail "not laid over /etc/accounts"
touch "$T/mounted"
round; wrote && fail "an unchanged file: written out again"
echo '{"users":[{"name":"bob"}]}' > "$T/state/users.json"; round
wrote || fail "a changed file (same second): not written out"
grep -q '^mount --bind' "$T/calls" && fail "mounted again over a mount"
touch "$T/fail"; echo '{"users":[{"name":"root"}]}' > "$T/state/users.json"; round
grep -q "^logger -t console .*not written.*a user named root" "$T/calls" || fail "a refused write-out was not logged: $(cat "$T/calls")"
round; wrote && fail "a refused file: tried again every round"
rm -f "$T/fail"; echo '{"users":[]}' > "$T/state/users.json"; round
wrote || fail "after a refusal, the next change: not written out"
# root's password (the superuser's) is put back when it is changed (doas passwd root, say):
# the accounts are written out again from its kept hash.
echo '$6$kept$hash' > "$T/root.hash"; echo '{"users":[{"name":"amy"}]}' > "$T/state/users.json"; round
round; wrote && fail "root's password as kept: written out again"
echo 'root:$6$typed$other:::::::' > "$T/run/accounts/shadow"; round
wrote || fail "root's password changed: not put back"
grep -q "^logger -t console .*root's password" "$T/calls" || fail "root's password put back without a word in the log"
round; wrote && fail "root's password put back: written out again"
# A put-back that fails is logged once, not tried again every round.
echo 'root:$6$typed$again:::::::' > "$T/run/accounts/shadow"; touch "$T/fail"; round
round; wrote && fail "a failed put-back: tried again every round"
rm -f "$T/fail"
# What the accounts command reports while succeeding (root's hash replaced, say) is logged.
echo "root note" > "$T/note"; echo '{"users":[{"name":"amy2"}]}' > "$T/state/users.json"; round; rm -f "$T/note"
grep -q "^logger -t console root note" "$T/calls" || fail "the accounts command's note was not logged: $(cat "$T/calls")"

# The port settings: a change makes the SSH listeners again, and inetd reloads them.
listened() { grep -q "^consoled -state $T/state -ports /dev/ttyM%d listeners $T/run/inetd.conf $T/run/ssh-ports$" "$T/calls"; }
round; listened && fail "no ports file: listeners made"
echo '{"ports":[]}' > "$T/state/ports.json"; round
listened || fail "a new ports file: listeners not made: $(cat "$T/calls")"
grep -q '^killall -HUP inetd' "$T/calls" || fail "inetd was not told to reload"
round; listened && fail "an unchanged ports file: listeners made again"
touch "$T/fail"; echo '{"ports":[{"n":1}]}' > "$T/state/ports.json"; round
grep -q '^killall' "$T/calls" && fail "a refused listener list: inetd told to reload"
grep -q '^logger -t console .*listeners' "$T/calls" || fail "a refused listener list was not logged"
rm -f "$T/fail"

# The clock: ntpd on the servers set (the network's ntp file), else those DHCP offered;
# started again only when they change; none, no ntpd.
mkdir -p "$T/run/net"
ntpd_pid() { cat "$T/run/ntpd.pid" 2> /dev/null; }
echo 203.0.113.31 > "$T/run/net/ntp"; round; sleep 0.3
grep -q "^ntpd -n -p 203.0.113.31 -S $sync$" "$T/calls" || fail "ntpd not started on the server set: $(grep ntpd "$T/calls")"
first=$(ntpd_pid)
kill -0 "$first" 2> /dev/null || fail "ntpd's pid was not kept"
round; sleep 0.3; grep -q '^ntpd' "$T/calls" && fail "unchanged servers: ntpd started again"
: > "$T/run/net/ntp"; printf '192.0.2.5\n192.0.2.6\n' > "$T/run/ntp-dhcp.eth0"; round; sleep 0.3
grep -q "^ntpd -n -p 192.0.2.5 -p 192.0.2.6 -S $sync$" "$T/calls" || fail "ntpd not started on DHCP's servers: $(grep ntpd "$T/calls")"
kill -0 "$first" 2> /dev/null && fail "the old ntpd was left running"
second=$(ntpd_pid)
rm -f "$T/run/ntp-dhcp.eth0"; round; sleep 0.3
kill -0 "$second" 2> /dev/null && fail "no servers: ntpd left running"
grep -q '^ntpd' "$T/calls" && fail "no servers: ntpd started"
# ntpd's events: a step or a periodic update writes the hardware clock.
: > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" sh "$sync" step > /dev/null 2>&1
grep -q '^hwclock -w -u' "$T/calls" || fail "a clock step did not write the hardware clock"
: > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" sh "$sync" unsync > /dev/null 2>&1
grep -q '^hwclock' "$T/calls" && fail "an unsync wrote the hardware clock"

# Port 22 takes the administrators' passwords as the SSH passwords switch says (the file
# the accounts are written with): the line sshd includes is written from it, and sshd, the
# one in the pid file (never the device ports' sshd -i), reads its configuration again.
pwconf() { cat "$T/run/sshd-passwords.conf" 2> /dev/null; }
hups() { wc -l < "$T/hups" 2> /dev/null || echo 0; }
sh -c 'trap "echo hup >> \"$1\"" HUP; while :; do sleep 0.1; done' x "$T/hups" &
sshd=$!
echo "$sshd" > "$T/sshd.pid"
round; sleep 0.3
[ "$(pwconf)" = "PasswordAuthentication no" ] || fail "accounts with no switch: port 22 '$(pwconf)'"
mkdir -p "$T/run/accounts"; echo yes > "$T/run/accounts/ssh-passwords"; : > "$T/hups"; round; sleep 0.3
[ "$(pwconf)" = "PasswordAuthentication yes" ] || fail "the switch on: port 22 '$(pwconf)'"
[ "$(hups)" -eq 1 ] || fail "the switch on: sshd told $(hups) times"
round; sleep 0.3
[ "$(hups)" -eq 1 ] || fail "the switch unchanged: sshd told again"
echo no > "$T/run/accounts/ssh-passwords"; round; sleep 0.3
[ "$(pwconf)" = "PasswordAuthentication no" ] || fail "the switch off: port 22 '$(pwconf)'"
[ "$(hups)" -eq 2 ] || fail "the switch off: sshd told $(hups) times in all"
echo yes > "$T/run/accounts/ssh-passwords"; rm -f "$T/sshd.pid"; round
[ "$(pwconf)" = "PasswordAuthentication yes" ] || fail "no sshd running: the line not written"

# The Crypto panel's choice for SSH: the program writes the lines when crypto.json looks
# changed; sshd checks the whole configuration (sshd -t) before it is told to read it
# again; lines it refuses are taken back.
cconf() { cat "$T/run/sshd-crypto.conf" 2> /dev/null; }
echo "$sshd" > "$T/sshd.pid"; : > "$T/hups"
round; sleep 0.3
[ "$(cconf)" = "KexAlgorithms default" ] || fail "no choice: SSH lines '$(cconf)'"
round; sleep 0.3
grep -q "crypto-sshd" "$T/calls" && fail "an unchanged choice: lines written again"
echo "KexAlgorithms mlkem768x25519-sha256" > "$T/state/crypto.json"; round; sleep 0.3
[ "$(cconf)" = "KexAlgorithms mlkem768x25519-sha256" ] || fail "a new choice: '$(cconf)'"
grep -q "^sshd -t -f /etc/ssh/sshd_config$" "$T/calls" || fail "no check before the change: $(cat "$T/calls")"
[ "$(hups)" -eq 1 ] || fail "a new choice: sshd told $(hups) times"
touch "$T/sshd-refuses"; echo "KexAlgorithms broken" > "$T/state/crypto.json"; touch -d '2001-01-01' "$T/state/crypto.json"; round; sleep 0.3
[ "$(cconf)" = "KexAlgorithms mlkem768x25519-sha256" ] || fail "lines sshd refused were kept: '$(cconf)'"
[ "$(hups)" -eq 1 ] || fail "refused lines: sshd told"
grep -q "^logger .*refused" "$T/calls" || fail "refused lines: not logged"
round; sleep 0.3
grep -q "crypto-sshd" "$T/calls" && fail "refused lines: tried again every round"
# Refused at the first try after a start (no lines before): an empty file, not a retry
# every round.
rm -f "$T/run/sshd-crypto.conf" "$T/run/sshd-crypto.stamp"; round; sleep 0.3
[ -f "$T/run/sshd-crypto.conf" ] && [ ! -s "$T/run/sshd-crypto.conf" ] || fail "refused at the first try: '$(cconf)'"
round; grep -q "crypto-sshd" "$T/calls" && fail "refused at the first try: tried again every round"
rm -f "$T/sshd-refuses"
kill "$sshd" 2> /dev/null

# The login notice: root's copy made by the program (notice-copy: one plain file, checked;
# its own test), only when the file looks changed (size, time, inode: stat opens nothing);
# no notice in the state, an empty copy.
notice() { cat "$T/run/notice" 2> /dev/null; }
copied() { grep -q "^consoled -state $T/state notice-copy $T/run/notice$" "$T/calls"; }
printf 'Private.\nKeep out.\n' > "$T/state/notice.txt"; round
copied || fail "a new notice: not copied: $(cat "$T/calls")"
[ "$(notice)" = "$(printf 'Private.\nKeep out.')" ] || fail "the notice was not copied: '$(notice)'"
round; copied && fail "an unchanged notice: copied again"
printf 'Other.\n' > "$T/state/notice.txt"; touch -d '2001-01-01' "$T/state/notice.txt"; round
copied || fail "a changed notice: not copied"
rm -f "$T/state/notice.txt"; round
copied || fail "no notice: not copied (emptied)"
[ -s "$T/run/notice" ] && fail "no notice in the state: '$(notice)' kept"

# A user removed, or an administrator who is one no longer (out of wheel: demoted, or a new
# password to be changed): the processes running as them end when the accounts are
# written out (a shell opened before kept its groups, wheel among them, and so doas).
# Others are left alone.
mkdir -p "$T/proc/101" "$T/proc/102" "$T/proc/103" "$T/proc/104"
printf 'Name:\tsh\nUid:\t2000\t2000\t2000\t2000\n' > "$T/proc/101/status"   # amy, admin
printf 'Name:\tsh\nUid:\t0\t2000\t0\t0\n' > "$T/proc/102/status"            # amy's, effective
printf 'Name:\tsshd\nUid:\t2001\t2001\t2001\t2001\n' > "$T/proc/103/status" # bob, user
printf 'Name:\tsh\nUid:\t2002\t2002\t2002\t2002\n' > "$T/proc/104/status"   # cy, admin
printf '#!/bin/sh\necho "kill $*" >> "%s/calls"\n' "$T" > "$T/bin/killrec"; chmod +x "$T/bin/killrec"
accounts() { # the accounts the next write-out leaves: passwd lines, then wheel's members
    printf '%s' "$1" > "$T/next-passwd"; printf 'wheel:x:10:%s\n' "$2" > "$T/next-group"; }
pw="root:x:0:0::/root:/bin/sh
amy:x:2000:1001::/var/empty:/bin/sh
bob:x:2001:1001::/var/empty:/usr/lib/con-ng/ports-shell
cy:x:2002:1001::/var/empty:/bin/sh
"
accounts "$pw" "root,amy,cy"; echo '{"users":["a"]}' > "$T/state/users.json"; round2
grep -q '^kill' "$T/calls" && fail "the first write-out ended sessions: $(grep kill "$T/calls")"
accounts "$(echo "$pw" | grep -v '^bob:')
" "root,cy"; echo '{"users":["b"]}' > "$T/state/users.json"; round2
for pid in 101 102 103; do grep -q "^kill -KILL $pid$" "$T/calls" || fail "process $pid not ended: $(grep kill "$T/calls")"; done
grep -q '^kill -KILL 104$' "$T/calls" && fail "cy, still an administrator: ended"
grep -q "^logger -t console .*amy" "$T/calls" && grep -q "^logger -t console .*bob" "$T/calls" || fail "the ending not logged: $(grep logger "$T/calls")"
echo '{"users":["c"]}' > "$T/state/users.json"; round2
grep -q '^kill' "$T/calls" && fail "nothing lost this time: sessions ended: $(grep kill "$T/calls")"

# con-uplink follows the enrolment: when mothership.json appears in the state (a join from
# the web UI, whose account cannot start it), the next round has S70console start it
# (uplink), once; when it is gone (a leave), once more, to stop it.
asked() { grep -c '^S70console uplink$' "$T/calls"; }
round; round; [ "$(asked)" = 0 ] || fail "not enrolled, unchanged: S70console uplink run $(asked) times"
echo '{}' > "$T/state/mothership.json"; round
[ "$(asked)" = 1 ] || fail "enrolled: S70console uplink run $(asked) times, want 1: $(cat "$T/calls")"
round; [ "$(asked)" = 0 ] || fail "still enrolled: S70console uplink run again"
rm -f "$T/state/mothership.json"; round
[ "$(asked)" = 1 ] || fail "left: S70console uplink run $(asked) times, want 1"
round; [ "$(asked)" = 0 ] || fail "still not enrolled: S70console uplink run again"

# Stopped with TERM, the loop ends between rounds, promptly.
: > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" \
    CON_NG_SSHD_PID="$T/sshd.pid" sh "$sync" > /dev/null 2>&1 &
loop=$!
sleep 0.5; kill -TERM "$loop"; i=0
while kill -0 "$loop" 2> /dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
kill -0 "$loop" 2> /dev/null && { fail "TERM did not end the loop within 5 s"; kill -9 "$loop"; }
# At its start the loop makes con-uplink match the enrolment once, changed or not (S70console
# starts it before the loop, and it may have stopped since).
[ "$(asked)" = 1 ] || fail "the loop's start: S70console uplink run $(asked) times, want 1"

# The settings copied to the log card (con-ng-settings/) once they have rested a minute
# after a change (a burst of changes makes one copy, and the rounds stay quick), while a
# log card is mounted; the newest 20 kept; what was copied last is kept on the card, so
# that restarts make no copies of the same settings. (The minute is CON_NG_SETTLE here.)
copies() { ls "$T/card/con-ng-settings"/settings-*.tar.gz 2> /dev/null | wc -l; }
rest() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" \
    CON_NG_CARD_MNT="$T/card" CON_NG_SSHD_PID="$T/sshd.pid" CON_NG_SETTLE=60 CON_NG_NOW="$1" CON_NG_SYNC_ONCE=1 sh "$sync" > /dev/null 2>&1; }
rm -f "$T/mounted"; echo '{"users":["s1"]}' > "$T/state/users.json"; rest 100; rest 200
[ "$(copies)" = 0 ] || fail "no log card: a copy was made"
mkdir -p "$T/card/con-ng-logs"; touch "$T/mounted"; rest 1000
[ "$(copies)" = 0 ] || fail "settings not yet rested a minute: copied at once"
rest 1030; [ "$(copies)" = 0 ] || fail "rested 30 s: copied"
rest 1061; [ "$(copies)" = 1 ] || fail "rested a minute: no copy: $(ls -R "$T/card")"
[ "$(stat -c %a "$T/card/con-ng-settings")" = 700 ] || fail "the copies' folder is not private"
rest 1200; [ "$(copies)" = 1 ] || fail "unchanged settings: copied again"
find "$T/run" -maxdepth 1 -type f -delete; rest 1300; rest 1400; [ "$(copies)" = 1 ] || fail "a restart (fresh /run): copied again"
# A burst of changes: one copy, a minute after the last.
t=2000; i=0; while [ $i -lt 5 ]; do echo "{\"users\":[\"b$i\"]}" > "$T/state/u.new"; mv "$T/state/u.new" "$T/state/users.json"; rest $t; t=$((t + 10)); i=$((i + 1)); done
sleep 1.1 # a copy is named by the second it is made in: real ones are a minute apart
rest $((t + 61)); [ "$(copies)" = 2 ] || fail "a burst of changes: $(copies) copies, want one more"
# The newest 20 kept.
i=0; while [ $i -lt 22 ]; do echo "{\"users\":[\"x$i\"]}" > "$T/state/u.new"; mv "$T/state/u.new" "$T/state/users.json"
    t=$((t + 1000)); rest $t; rest $((t + 61)); sleep 1.05; i=$((i + 1)); done
[ "$(copies)" = 20 ] || fail "more than the newest 20 kept: $(copies)"
rm -rf "$T/card/con-ng-settings"; ln -s /tmp "$T/card/con-ng-settings"; echo '{"users":["y"]}' > "$T/state/users.json"; rest 90000; rest 90100
[ -L "$T/card/con-ng-settings" ] && [ "$(ls /tmp/settings-*.tar.gz 2> /dev/null | wc -l)" = 0 ] || fail "the copies were written through a link"
rm -f "$T/card/con-ng-settings" "$T/mounted"

# The log card pulled without eject, or put in later. A mounted log card whose device is gone
# (the kernel's block device and /dev node vanish when the card is pulled) is let go: the
# service stopped (it holds the day's files and would write to it), the mount dropped (lazily:
# the device is not there to flush), the service started again without it; logged once. With
# none mounted, a card that con-logcard ready names (only a card ready for logs) is mounted by
# the service's start, and that is logged once; a card not ready is never named, so nothing
# happens; one that failed to mount is not tried every round.
mkdir -p "$T/dev" "$T/sysblock"
printf '#!/bin/sh\necho "umount $*" >> "%s/calls"\nrm -f "%s/mounted"\nexit 0\n' "$T" "$T" > "$T/bin/umount"
printf '#!/bin/sh\necho "con-logcard $*" >> "%s/calls"\n[ "$1" = ready ] && [ -f "%s/ready" ] && { cat "%s/ready"; exit 0; }\nexit 1\n' "$T" "$T" "$T" > "$T/bin/con-logcard"
chmod +x "$T/bin/umount" "$T/bin/con-logcard"
lround() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CARD_MNT="$T/card" \
    CON_NG_MOUNTS="$T/mounts" CON_NG_DEVDIR="$T/dev" CON_NG_SYSBLOCK="$T/sysblock" CON_NG_LOGCARD="$T/bin/con-logcard" CON_NG_SETTLE=999999 \
    CON_NG_SSHD_PID="$T/sshd.pid" CON_NG_SYNC_ONCE=1 sh "$sync" > /dev/null 2>&1; }
steps() { grep -o '^S70console [a-z]*\|^umount .*' "$T/calls" | sed "s|$T/||" | tr '\n' ,; }
nlogs() { grep -c "^logger -t console .*$1" "$T/calls"; }
rm -f "$T/mounted" "$T/ready" "$T/mounts"
# A mounted card whose device is there: left alone.
touch "$T/dev/sdb" "$T/mounted"; mkdir -p "$T/sysblock/sdb"; echo "/dev/sdb $T/card ext2 rw 0 0" > "$T/mounts"; sed -i "s|^/dev/sdb|$T/dev/sdb|" "$T/mounts"
lround; [ -z "$(steps)" ] || fail "log card with its device: touched: $(steps)"
# The device node gone (card pulled): released, logged once.
rm -f "$T/dev/sdb"; lround
[ "$(steps)" = "S70console stop,umount -l card,S70console start," ] || fail "pulled log card: the steps: $(steps)"
[ "$(nlogs 'removed without eject')" = 1 ] || fail "pulled log card: not logged once: $(cat "$T/calls")"
lround; [ -z "$(steps)" ] && [ "$(nlogs 'removed without eject')" = 0 ] || fail "after the release: acted or logged again: $(cat "$T/calls")"
# Only the sysfs entry gone (the node left behind): also released.
touch "$T/dev/sdb" "$T/mounted"; rm -rf "$T/sysblock/sdb"; lround
[ "$(steps)" = "S70console stop,umount -l card,S70console start," ] || fail "pulled log card (sysfs gone): the steps: $(steps)"
# Gone and the unmount does not take: not repeated every round.
mkdir -p "$T/sysblock/sdb"; rm -f "$T/dev/sdb"; touch "$T/mounted"; lround
printf '#!/bin/sh\necho "umount $*" >> "%s/calls"\nexit 1\n' "$T" > "$T/bin/umount"
rm -f "$T/run/console-sync.card"; lround; lround
[ "$(steps)" = "" ] || fail "gone card, unmount refused: tried again the next round: $(steps)"
printf '#!/bin/sh\necho "umount $*" >> "%s/calls"\nrm -f "%s/mounted"\nexit 0\n' "$T" "$T" > "$T/bin/umount"
rm -f "$T/mounted" "$T/run/console-sync.card" "$T/mounts"
# No card mounted, none ready: nothing.
lround; [ -z "$(steps)" ] || fail "nothing mounted, no card: $(steps)"
# A ready card appears: the service is started again, which mounts it (S70console start,
# step 4); logged once.
echo /dev/sdb > "$T/ready"; lround
[ "$(steps)" = "S70console stop,S70console start," ] || fail "a ready card appeared: the steps: $(steps)"
[ "$(nlogs 'ready card')" = 1 ] || fail "a ready card appeared: not logged once: $(cat "$T/calls")"
# It did not mount (checked, repaired, refused): not tried again every round.
lround; [ -z "$(steps)" ] || fail "a card that did not mount: tried again: $(steps)"
# Taken out and a ready one put in again: tried again.
rm -f "$T/ready"; lround; echo /dev/sdb > "$T/ready"; lround
[ "$(steps)" = "S70console stop,S70console start," ] || fail "the card put in again: $(steps)"
# A card that is not ready is not named by ready: nothing happens (and nothing is written).
rm -f "$T/ready" "$T/run/console-sync.card"; lround; lround
[ -z "$(steps)" ] || fail "a card that is not ready: $(steps)"
rm -f "$T/mounted" "$T/mounts"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
