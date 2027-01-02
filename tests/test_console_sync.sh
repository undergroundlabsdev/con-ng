#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of root's half of the console service
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-sync): when the service's
# users file changes, the system accounts are written out again (and laid over
# /etc/accounts if they were not); an unchanged file is left alone; a failed write-out is
# logged and does not stop it. Run from the repository root.
set -u
# Started with SIGHUP ignored (under nohup, as the build VM's `make unit` runs), no shell
# below this one could trap it, and the stand-in sshd here counts the HUPs it is sent: the
# test starts itself once more with HUP at its default (env --default-signal, coreutils
# 8.31; else python3; else it goes on as it is). The variable keeps it from doing so twice.
if [ -z "${CON_NG_TEST_HUP_DEFAULT:-}" ]; then
    export CON_NG_TEST_HUP_DEFAULT=1
    if env --default-signal=HUP true 2> /dev/null; then
        exec env --default-signal=HUP sh "$0" "$@"
    elif command -v python3 > /dev/null 2>&1; then
        exec python3 -I -c 'import os, signal, sys
signal.signal(signal.SIGHUP, signal.SIG_DFL)
os.execvp("sh", ["sh"] + sys.argv[1:])' "$0" "$@"
    fi
fi
sync=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/console-sync
sshdkey=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/sshd-key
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
[ "\$3" = crypto-sshd ] && [ -f "$T/crypto-fails" ] && { echo "read crypto.json: input/output error" >&2; exit 1; }
[ "\$3" = crypto-sshd ] && [ -f "$T/crypto-damaged" ] && echo "the crypto settings are damaged (x): SSH gets the defaults" >&2
[ "\$3" = crypto-sshd ] && { cat "$T/state/crypto.json" > "\$4" 2> /dev/null || echo "KexAlgorithms default" > "\$4"; exit 0; }
[ "\$3" = notice-copy ] && { cat "$T/state/notice.txt" > "\$4" 2> /dev/null || : > "\$4"; exit 0; }
[ "\$3" = settings-backup ] && { echo "backup of \$(cat $T/state/users.json 2> /dev/null)" > "\$4"; exit 0; }
[ -f "$T/next-passwd" ] && cp "$T/next-passwd" "$T/run/accounts/passwd" && cp "$T/next-group" "$T/run/accounts/group"
exit 0
EOS
printf '#!/bin/sh\necho "ntpd $*" >> "%s/calls"\ntrap "kill \\$!; exit" TERM\nsleep 30 &\nwait $!\n' "$T" > "$T/bin/ntpd"
for c in logger mount killall hwclock; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
# with no message it takes one from each line
printf '#!/bin/sh\n[ "$*" = "-t console" ] || { echo "logger $*" >> "%s/calls"; exit; }\nsed "s/^/logger -t console /" >> "%s/calls"\n' "$T" "$T" > "$T/bin/logger"
printf '#!/bin/sh\necho "mountpoint $*" >> "%s/calls"\n[ -f "%s/mounted" ]\n' "$T" "$T" > "$T/bin/mountpoint"
printf '#!/bin/sh\necho "sshd $*" >> "%s/calls"\n[ ! -f "%s/sshd-refuses" ]\n' "$T" "$T" > "$T/bin/sshd"
printf '#!/bin/sh\necho "S70console $*" >> "%s/calls"\n' "$T" > "$T/bin/S70console"
# fstrim: recorded; fails while fstrim-fails is there; runs on while fstrim-sleeps is there (30 s
# at most), saying so in fstrim-sleeping; with fstrim-stubborn it takes no TERM.
cat > "$T/bin/fstrim" <<EOS
#!/bin/sh
echo "fstrim \$*" >> "$T/calls"
[ -f "$T/fstrim-fails" ] && { echo "fstrim: \$1: Operation not supported" >&2; exit 1; }
[ -f "$T/fstrim-sleeps" ] || exit 0
[ -f "$T/fstrim-stubborn" ] && trap '' TERM
echo \$\$ > "$T/fstrim-sleeping"
n=0
while [ -f "$T/fstrim-sleeps" ] && [ \$n -lt 600 ]; do sleep 0.05; n=\$((n + 1)); done
EOS
printf '#!/bin/sh\necho "nice $1 $2" >> "%s/calls"\nshift 2\nexec "$@"\n' "$T" > "$T/bin/nice"
printf '#!/bin/sh\necho "ionice $1" >> "%s/calls"\nshift\nexec "$@"\n' "$T" > "$T/bin/ionice"
chmod +x "$T/bin/"*
export CON_NG_S70CONSOLE="$T/bin/S70console"
for c in S50sshd S02klogd inetd start-stop-daemon; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$T" > "$T/bin/$c"; done
# start-stop-daemon makes the pid file, here for a syslogd that ends at once
printf 'case "$*" in --start*syslogd*) while [ "$1" != --pidfile ]; do shift; done; echo 1 > "$2" ;; esac\n' >> "$T/bin/start-stop-daemon"
printf '#!/bin/sh\ncat "%s/inetd-runs" 2> /dev/null\n' "$T" > "$T/bin/pidof"
chmod +x "$T/bin/"*
export CON_NG_S50SSHD="$T/bin/S50sshd" CON_NG_SYSLOGD_PID="$T/syslogd.pid" CON_NG_LOOK_AGAIN=0 CON_NG_KLOGD_PID="$T/klogd.pid" CON_NG_S02KLOGD="$T/bin/S02klogd"
round() { : > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CARD_MNT="$T/card" \
    CON_NG_SSHD_KEY="$sshdkey" CON_NG_SSHD_IMAGEKEY="$T/keys/image" CON_NG_SSHD_STATEKEY="$T/keys/state" CON_NG_SSHD_RUNKEY="$T/keys/run" \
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

# What a login server gave (user-rights.json) and its bounds (aaa.json) decide who has a shell.
for f in user-rights.json aaa.json; do
    round; wrote && fail "before $f: written out again"
    echo x > "$T/state/$f"; round; wrote || fail "$f made: not written out"
    round; wrote && fail "$f as it was: written out again"
    rm "$T/state/$f"; round; wrote || fail "$f removed: not written out"
done
# The SSH keys from an LDAP directory, which the service leaves in memory: each new file writes the
# accounts again, one that is as it was does not; a pipe there holds nothing up.
mkdir -p "$T/run/console"; round; wrote && fail "no LDAP keys: written out again"
echo '{"people":[]}' > "$T/run/console/new"; mv "$T/run/console/new" "$T/run/console/ldap-keys.json"; round
wrote || fail "keys from LDAP: accounts not written"
round; wrote && fail "the same keys from LDAP: accounts written again"
echo '{"people":[]}' > "$T/run/console/new"; mv "$T/run/console/new" "$T/run/console/ldap-keys.json"; round
wrote || fail "other keys from LDAP: accounts not written"
# Such a file that cannot be read just now is tried again, three times; one that can, not.
for i in 1 2; do
    echo '{"people":[]}' > "$T/run/console/new"; mv "$T/run/console/new" "$T/run/console/ldap-keys.json"
    echo "SSH keys from LDAP: none could be read: no memory" > "$T/note"; round; wrote || fail "keys that cannot be read, $i: not tried"
    for n in 1 2 3; do round; wrote || fail "keys that cannot be read, $i: not tried again ($n)"; done
    round; wrote && fail "keys that cannot be read, $i: tried for ever"
done
grep -q 'none could be read' "$T/calls" && fail "keys that cannot be read: said again"
CON_NG_NOW=$(($(cat "$T/run/console-sync.ldap-at") + 299)); export CON_NG_NOW
round; wrote && fail "keys that cannot be read: tried again before 5 minutes"
CON_NG_NOW=$((CON_NG_NOW + 1))
round; wrote || fail "keys that cannot be read: not tried after 5 minutes"
grep -q 'none could be read' "$T/calls" && fail "keys that cannot be read: said again after 5 minutes"
round; wrote && fail "keys that cannot be read: tried again at once after 5 minutes"
CON_NG_NOW=$((CON_NG_NOW + 300)); rm -f "$T/note"
round; wrote || fail "keys that can be read again: not tried after 5 minutes"
CON_NG_NOW=$((CON_NG_NOW + 900))
round; wrote && fail "keys that were read again: tried once more"
unset CON_NG_NOW
echo "SSH keys from LDAP: none could be read: no memory" > "$T/note"
echo '{"people":[]}' > "$T/run/console/new"; mv "$T/run/console/new" "$T/run/console/ldap-keys.json"; round
rm -f "$T/note"; round; wrote || fail "keys that could not be read: not tried again"
round; wrote && fail "keys read again: accounts written once more"
rm "$T/run/console/ldap-keys.json"; mkfifo "$T/run/console/ldap-keys.json"; round
wrote || fail "a pipe in place of the keys from LDAP: accounts not written"
rm -r "$T/run/console"; round
wrote || fail "the keys from LDAP removed: accounts not written"
# The recovery store's setting holds the device account's password and keys: a change to it
# writes the accounts again; removed, too.
round; wrote && fail "before the recovery setting: written out again"
echo '{"sftp_enabled":true}' > "$T/state/recovery.json"; round
wrote || fail "a new recovery setting: accounts not written: $(cat "$T/calls")"
round; wrote && fail "an unchanged recovery setting: accounts written again"
echo '{"sftp_enabled":true,"sftp_hash":"$6$x$y"}' > "$T/state/recovery.json"; round
wrote || fail "a changed recovery setting: accounts not written"
rm "$T/state/recovery.json"; round
wrote || fail "the recovery setting removed: accounts not written"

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
# The USB consoles have SSH listeners too.
echo '{"ports":[]}' > "$T/state/usb-consoles.json"; round
listened || fail "a new USB consoles file: listeners not made: $(cat "$T/calls")"
round; listened && fail "an unchanged USB consoles file: listeners made again"
# The defined systems have SSH listeners too: a change to them makes the listeners again.
echo '{"ports":[]}' > "$T/state/ports.json"; round
round; listened && fail "unchanged settings: listeners made again"
echo '{"systems":[]}' > "$T/state/systems.json"; round
listened || fail "a new systems file: listeners not made: $(cat "$T/calls")"
round; listened && fail "an unchanged systems file: listeners made again"
echo '{"systems":[{"n":101}]}' > "$T/state/systems.json"; round
listened || fail "a changed systems file: listeners not made"
rm "$T/state/systems.json"; round
listened || fail "the systems file removed: listeners not made"
# A unit whose serial ports were never set has no ports file: its systems count all the same.
rm "$T/state/ports.json"; round
listened || fail "the ports file removed: listeners not made"
round; listened && fail "no settings at all: listeners made again"
echo '{"systems":[{"n":102}]}' > "$T/state/systems.json"; round
listened || fail "a system, with no ports file: listeners not made: $(cat "$T/calls")"
grep -q '^killall -HUP inetd' "$T/calls" || fail "a system, with no ports file: inetd was not told to reload"
round; listened && fail "an unchanged system, with no ports file: listeners made again"
rm "$T/state/systems.json"; round
listened || fail "the system removed, with no ports file: listeners not made"
echo '{"systems":[]}' > "$T/elsewhere"; ln -s "$T/elsewhere" "$T/state/systems.json"; round
listened && fail "a link in the place of the systems file was read"
rm "$T/state/systems.json" "$T/elsewhere"

# The clock: ntpd on the servers set (the network's ntp file), else those DHCP offered;
# else the three built-in ones; started again only when they change.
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
kill -0 "$second" 2> /dev/null && fail "no servers: the old ntpd left running"
grep -q "^ntpd -n -p 0.pool.ntp.org -p 1.pool.ntp.org -p 2.pool.ntp.org -S $sync$" "$T/calls" || fail "no servers: ntpd not on the built-in ones: $(grep ntpd "$T/calls")"
round; sleep 0.3; grep -q '^ntpd' "$T/calls" && fail "the built-in servers: ntpd started again"
kill "$(ntpd_pid)" 2> /dev/null
# ntpd's events: a step or a periodic update writes the hardware clock.
: > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" sh "$sync" step > /dev/null 2>&1
grep -q '^hwclock -w -u' "$T/calls" || fail "a clock step did not write the hardware clock"
: > "$T/calls"; PATH="$T/bin:$PATH" CON_NG_RUN="$T/run" sh "$sync" unsync > /dev/null 2>&1
grep -q '^hwclock' "$T/calls" && fail "an unsync wrote the hardware clock"

# Port 22 takes the administrators' passwords as the SSH passwords switch says (the file
# the accounts are written with): the line sshd includes is written from it, and sshd, the
# one in the pid file (never the device ports' sshd -i), reads its configuration again.
pwconf() { cat "$T/run/sshd-passwords.conf" 2> /dev/null; }
# sshd_there: the stand-in started, and ready for signals. hups: how often it was told, once it has dealt
# with every signal sent so far, however busy the machine is (a fixed wait counted some in the
# next round). no_hups: counted from here on.
sshd_there() {
    rm -f "$T/sshd-ready"; : >> "$T/hups"; "$T/stand-in/sshd" &
    sshd=$!
    i=0; while [ ! -e "$T/sshd-ready" ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
    echo "$sshd" > "$T/sshd.pid"
}
hups() {
    for _ in 1 2; do # (twice: it may be looking through its signals just now, and past the first one)
        rm -f "$T/sshd-settled"; kill -USR1 "$sshd" 2> /dev/null || break
        i=0; while [ ! -e "$T/sshd-settled" ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
    done
    wc -l < "$T/hups"
}
no_hups() { hups > /dev/null; : > "$T/hups"; }
mkdir -p "$T/stand-in" # (known by its name: a pid file that names anything else is not sshd's)
printf '#!/bin/sh\ntrap "echo hup >> \\"%s\\"" HUP\ntrap ": > \\"%s\\"" USR1\n: > "%s"\nwhile :; do sleep 0.1; done\n' "$T/hups" "$T/sshd-settled" "$T/sshd-ready" > "$T/stand-in/sshd"; chmod +x "$T/stand-in/sshd"
sshd_there
round
[ "$(pwconf)" = "PasswordAuthentication no" ] || fail "accounts with no switch: port 22 '$(pwconf)'"
mkdir -p "$T/run/accounts"; echo yes > "$T/run/accounts/ssh-passwords"; no_hups; round
[ "$(pwconf)" = "PasswordAuthentication yes" ] || fail "the switch on: port 22 '$(pwconf)'"
[ "$(hups)" -eq 1 ] || fail "the switch on: sshd told $(hups) times"
round
[ "$(hups)" -eq 1 ] || fail "the switch unchanged: sshd told again"
echo no > "$T/run/accounts/ssh-passwords"; round
[ "$(pwconf)" = "PasswordAuthentication no" ] || fail "the switch off: port 22 '$(pwconf)'"
[ "$(hups)" -eq 2 ] || fail "the switch off: sshd told $(hups) times in all"
echo yes > "$T/run/accounts/ssh-passwords"; rm -f "$T/sshd.pid"; round
[ "$(pwconf)" = "PasswordAuthentication yes" ] || fail "no sshd running: the line not written"

# The Crypto panel's choice for SSH: the program writes the lines when crypto.json looks
# changed; sshd checks the whole configuration (sshd -t) before it is told to read it
# again; lines it refuses are taken back.
cconf() { cat "$T/run/sshd-crypto.conf" 2> /dev/null; }
echo "$sshd" > "$T/sshd.pid"; no_hups
round
[ "$(cconf)" = "KexAlgorithms default" ] || fail "no choice: SSH lines '$(cconf)'"
round
grep -q "crypto-sshd" "$T/calls" && fail "an unchanged choice: lines written again"
echo "KexAlgorithms mlkem768x25519-sha256" > "$T/state/crypto.json"; round
[ "$(cconf)" = "KexAlgorithms mlkem768x25519-sha256" ] || fail "a new choice: '$(cconf)'"
grep -q "^sshd -t -f /etc/ssh/sshd_config$" "$T/calls" || fail "no check before the change: $(cat "$T/calls")"
[ "$(hups)" -eq 1 ] || fail "a new choice: sshd told $(hups) times"
touch "$T/sshd-refuses"; echo "KexAlgorithms broken" > "$T/state/crypto.json"; touch -d '2001-01-01' "$T/state/crypto.json"; round
[ "$(cconf)" = "KexAlgorithms mlkem768x25519-sha256" ] || fail "lines sshd refused were kept: '$(cconf)'"
[ "$(hups)" -eq 1 ] || fail "refused lines: sshd told"
grep -q "^logger .*refused" "$T/calls" || fail "refused lines: not logged"
round
grep -q "crypto-sshd" "$T/calls" && fail "refused lines: tried again every round"
# Refused at the first try after a start (no lines before): an empty file, not a retry
# every round.
rm -f "$T/run/sshd-crypto.conf" "$T/run/sshd-crypto.stamp" "$T/run/sshd-crypto.again"; round
[ -f "$T/run/sshd-crypto.conf" ] && [ ! -s "$T/run/sshd-crypto.conf" ] || fail "refused at the first try: '$(cconf)'"
round; grep -q "crypto-sshd" "$T/calls" && fail "refused at the first try: tried again every round"
rm -f "$T/sshd-refuses"
# A step that failed is not taken for done: told (sshd-crypto.failed, for con-crypto show and
# the web UI), tried again after a pause that doubles, not every round, and logged once.
export CON_NG_NOW=1000
tried() { grep -q "crypto-sshd" "$T/calls"; }
touch "$T/crypto-fails"; no_hups; echo "KexAlgorithms again" > "$T/state/crypto.json"; round
grep -q "^logger -t console .*SSH lines were not made: read crypto.json: input/output error" "$T/calls" || fail "ssh-crypto-again: not logged: $(cat "$T/calls")"
grep -q "input/output error" "$T/run/sshd-crypto.failed" || fail "ssh-crypto-again: nothing says that the choice is not in force"
CON_NG_NOW=1005; round; tried && fail "ssh-crypto-again: tried again at once"
CON_NG_NOW=1010; round; tried || fail "ssh-crypto-again: not tried again"
grep -q "^logger .*were not made" "$T/calls" && fail "ssh-crypto-again: the same failure logged again"
CON_NG_NOW=1025; round; tried && fail "ssh-crypto-again: the pause does not grow"
rm "$T/crypto-fails"; CON_NG_NOW=1030; round
[ "$(cconf)" = "KexAlgorithms again" ] && [ "$(hups)" -eq 1 ] || fail "ssh-crypto-again: not made once it works: '$(cconf)', sshd told $(hups) times"
[ -e "$T/run/sshd-crypto.failed" ] && fail "ssh-crypto-again: still said not to be in force"
round; tried && fail "ssh-crypto-again: done again"
# sshd -t fails for a passing reason: likewise; another choice does not wait
touch "$T/sshd-refuses"; echo "KexAlgorithms second one" > "$T/state/crypto.json"; round; rm "$T/sshd-refuses"
[ "$(cconf)" = "KexAlgorithms again" ] || fail "ssh-crypto-again: refused lines kept: '$(cconf)'"
CON_NG_NOW=1040; round; [ "$(cconf)" = "KexAlgorithms second one" ] || fail "ssh-crypto-again: a check that failed once: '$(cconf)'"
touch "$T/crypto-fails"; echo "KexAlgorithms number three" > "$T/state/crypto.json"; round; rm "$T/crypto-fails"
echo "KexAlgorithms the fourth choice" > "$T/state/crypto.json"; round
[ "$(cconf)" = "KexAlgorithms the fourth choice" ] || fail "ssh-crypto-again: another choice waits: '$(cconf)'"
# damaged settings: done (the defaults), and told
touch "$T/crypto-damaged"; echo "x" > "$T/state/crypto.json"; round; rm "$T/crypto-damaged"
grep -q "damaged.*save the choice again" "$T/run/sshd-crypto.failed" || fail "ssh-crypto: damaged settings not told"
round; tried && fail "ssh-crypto: damaged settings done again"
rm "$T/state/crypto.json"; round; [ -e "$T/run/sshd-crypto.failed" ] && fail "ssh-crypto: no file any more: still told"
# con-crypto default ("crypto"): left to the console-sync that runs, and waited for; done here
# when none does; what is not in force is an error with the reason
mkdir -p "$T/proc/777"; echo console-sync > "$T/proc/777/comm"; echo 777 > "$T/run/console-sync.pid"
WAIT=1
cwait() {
    : > "$T/calls"; rc=0
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_PROC="$T/proc" \
        CON_NG_SSHD="$T/bin/sshd" CON_NG_SSHD_KEY="$sshdkey" CON_NG_SSHD_PID="$T/sshd.pid" CON_NG_CRYPTO_WAIT=$WAIT sh "$sync" crypto > "$T/crypto.out" 2>&1 || rc=$?
}
echo "KexAlgorithms waited for" > "$T/state/crypto.json"
cwait; tried && fail "crypto: done beside a running console-sync"
[ $rc != 0 ] && grep -q "not taken" "$T/crypto.out" || fail "crypto: a change nobody took is not said ($rc): $(cat "$T/crypto.out")"
(sleep 1; echo gone > "$T/proc/777/comm") & # it ends (S70console stop) without having taken it
WAIT=20; cwait; wait $!
[ $rc = 0 ] && [ "$(cconf)" = "KexAlgorithms waited for" ] || fail "crypto: left undone by a console-sync that ended ($rc): '$(cconf)'"
grep -q "^consoled .*accounts\|^consoled .*listeners\|^mount" "$T/calls" && fail "crypto: more than SSH's lines done: $(cat "$T/calls")"
echo console-sync > "$T/proc/777/comm"
cwait; [ $rc = 0 ] && [ "$(cat "$T/crypto.out")" = "SSH has taken them" ] || fail "crypto: taken, but ($rc): $(cat "$T/crypto.out")"
touch "$T/crypto-fails"; echo "KexAlgorithms that fail" > "$T/state/crypto.json"; round
cwait; [ $rc != 0 ] && grep -q "input/output error" "$T/crypto.out" || fail "crypto: a failure not said ($rc): $(cat "$T/crypto.out")"
rm "$T/crypto-fails" "$T/run/console-sync.pid" # no console-sync: at once, whatever pause there was
cwait; [ $rc = 0 ] && [ "$(cconf)" = "KexAlgorithms that fail" ] || fail "crypto: not done without a console-sync ($rc): $(cat "$T/crypto.out")"
# the command itself: both are asked, whichever fails, and either failure is its own
for d in "" web ssh; do
    printf '#!/bin/sh\necho "$*" >> "%s/calls"\n[ "$4" != taken ] || [ "%s" != web ]\n' "$T" "$d" > "$T/bin/cc-consoled"
    printf '#!/bin/sh\necho "sync $*" >> "%s/calls"\n[ "%s" != ssh ]\n' "$T" "$d" > "$T/bin/cc-sync"
    chmod +x "$T/bin/cc-consoled" "$T/bin/cc-sync"
    sed "s,/usr/sbin/con-consoled,$T/bin/cc-consoled,; s,/usr/lib/con-ng/console-sync,$T/bin/cc-sync,; s,/var/lib/con-ng/console,$T/state,g" \
        "${sync%/lib/con-ng/console-sync}/sbin/con-crypto" > "$T/con-crypto"
    : > "$T/calls"; rc=0; sh "$T/con-crypto" default || rc=$?
    [ "$(cat "$T/calls")" = "-state $T/state crypto default
-state $T/state crypto taken
sync crypto" ] || fail "con-crypto default: $(cat "$T/calls")"
    [ $rc = "${d:+1}" ] || [ "$rc$d" = 0 ] || fail "con-crypto default, failing '$d': ends with $rc"
done
rm -r "$T/proc/777"; rm "$T/state/crypto.json"; round
unset CON_NG_NOW
# The check is made with the host key sshd was started with (S50sshd), or sshd -t fails for
# want of a key and good lines are taken back: the system image's own key where it has one
# (an ext2 image); else the unit's key on the state (a SquashFS image carries none); else
# the key made for this start; with none of them, sshd's own default.
# checked N: crypto.json changed (its length too, so the change shows within one second),
# a round, and the sshd -t line of it.
checked() { printf 'KexAlgorithms %0*d\n' "$1" 0 > "$T/state/crypto.json"; round; grep '^sshd -t' "$T/calls"; }
mkdir -p "$T/keys"
got=$(checked 1); [ "$got" = "sshd -t -f /etc/ssh/sshd_config" ] || fail "no key anywhere: the check was '$got'"
echo RUN > "$T/keys/run"
got=$(checked 2); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/run" ] || fail "only the key made for this start: the check was '$got'"
echo STATE > "$T/keys/state"
got=$(checked 3); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/state" ] || fail "the unit's key on the state: the check was '$got'"
[ "$(cconf)" = "KexAlgorithms 000" ] || fail "the unit's key on the state: the lines were not kept: '$(cconf)'"
rm -f "$T/keys/run"
got=$(checked 4); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/state" ] || fail "the state's key alone: the check was '$got'"
: > "$T/keys/image"
got=$(checked 5); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/state" ] || fail "an empty key in the image: the check was '$got'"
echo IMAGE > "$T/keys/image"
got=$(checked 6); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/image" ] || fail "a key in the image (an ext2 image): the check was '$got'"
rm -f "$T/keys/image"; : > "$T/keys/state"; echo RUN > "$T/keys/run"
got=$(checked 7); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/run" ] || fail "an empty key on the state, one made for this start: the check was '$got'"
rm -f "$T/keys/state" "$T/keys/run"
# S50sshd leaves the path of the key it started the server with ($RUN/sshd-hostkey, review
# M1): that one is used, whatever else lies about (S50sshd runs with the state's key when
# the image's differs from it, which the rule above cannot see). A path that names no key
# any more, or is not a plain absolute path, is not believed: the rule above then.
echo IMAGE > "$T/keys/image"; echo STATE > "$T/keys/state"; echo "$T/keys/state" > "$T/run/sshd-hostkey"
got=$(checked 8); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/state" ] || fail "S50sshd runs with the state's key, the image has another: the check was '$got'"
echo RUN > "$T/keys/run"; echo "$T/keys/run" > "$T/run/sshd-hostkey"
got=$(checked 9); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/run" ] || fail "S50sshd runs with a key for this start: the check was '$got'"
echo "$T/keys/image" > "$T/run/sshd-hostkey"
got=$(checked 10); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/image" ] || fail "S50sshd runs with the image's key: the check was '$got'"
echo "$T/keys/gone" > "$T/run/sshd-hostkey"
got=$(checked 11); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/image" ] || fail "the path names no file: the check was '$got'"
echo "$T/keys/state -o ProxyCommand=x" > "$T/run/sshd-hostkey"
got=$(checked 12); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/image" ] || fail "more than a path in the file: the check was '$got'"
echo "keys/state" > "$T/run/sshd-hostkey"
got=$(checked 13); [ "$got" = "sshd -t -f /etc/ssh/sshd_config -h $T/keys/image" ] || fail "not an absolute path: the check was '$got'"
rm -f "$T/keys/state" "$T/keys/run" "$T/keys/image" "$T/run/sshd-hostkey"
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

# The console port's getty shows the notice before its login prompt (-f RUN/issue), and
# BusyBox getty reads "\" and "%" in that file as its own codes (libbb/login.c,
# print_login_issue: either takes the next character, which some letters replace and any
# other stands for itself). getty_shows FILE: what getty makes of FILE, after that code.
getty_shows() {
    awk '{ out = ""; n = length($0)
        for (i = 1; i <= n; i++) {
            c = substr($0, i, 1)
            if (c == "\\" || c == "%") {
                if (++i > n) c = "<line end eaten>"
                else { c = substr($0, i, 1); if (index("SsnhrvmDoOdtl", c)) c = "<replaced>" }
            }
            out = out c
        }
        print out }' "$1"
}
cat > "$T/odd" << 'EOF'
100% sure: \n \l %h %% \\ %
+--------------------+
|  C:\site\t  50%d   |\
+--------------------+	tab, and one at the end \
EOF
cp "$T/odd" "$T/state/notice.txt"; round
cmp -s "$T/odd" "$T/run/notice" || fail "issue: the copy SSH sends was changed: '$(cat "$T/run/notice")'"
[ "$(getty_shows "$T/run/issue")" = "$(cat "$T/odd")" ] || fail "issue: getty would not show the notice as written: '$(getty_shows "$T/run/issue" 2> /dev/null)'"
[ -e "$T/run/issue.new" ] && fail "issue: the new file is left behind"
ino=$(ls -i "$T/run/issue"); round
[ "$(ls -i "$T/run/issue")" = "$ino" ] || fail "issue: made again with nothing changed"
rm -f "$T/run/issue"; round
[ -s "$T/run/issue" ] || fail "issue: missing, not made again"
printf 'Changed 1%%.\n' > "$T/state/notice.txt"; round
[ "$(getty_shows "$T/run/issue")" = 'Changed 1%.' ] || fail "issue: a changed notice: '$(cat "$T/run/issue")'"
: > "$T/state/notice.txt"; round
[ -f "$T/run/issue" ] && [ ! -s "$T/run/issue" ] || fail "issue: an empty notice: '$(cat "$T/run/issue" 2> /dev/null)'"

# A user removed, or an administrator who is one no longer (out of wheel: demoted, or a new
# password to be changed): the processes running as them end when the accounts are
# written out (a shell opened before kept its groups, wheel among them, and so doas).
# Others are left alone.
mkdir -p "$T/proc/101" "$T/proc/102" "$T/proc/103" "$T/proc/104"
printf 'Name:\tsh\nState:\tS (sleeping)\nPid:\t101\nUid:\t2000\t2000\t2000\t2000\n' > "$T/proc/101/status"   # amy, admin
printf 'Name:\tsh\nState:\tS (sleeping)\nPid:\t102\nUid:\t0\t2000\t0\t0\n' > "$T/proc/102/status"            # amy's, effective
printf 'Name:\tsshd\nState:\tS (sleeping)\nPid:\t103\nUid:\t2001\t2001\t2001\t2001\n' > "$T/proc/103/status" # bob, user
printf 'Name:\tsh\nState:\tS (sleeping)\nPid:\t104\nUid:\t2002\t2002\t2002\t2002\n' > "$T/proc/104/status"   # cy, admin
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
# An administrator has the unit leave: root's part is asked for at every round until the mark
# (the web UI's, or con-mothership's) is gone.
mkdir -p "$T/run/mothership"
for mark in mothership/leaving uplink.leaving; do
    : > "$T/run/$mark"; round; a=$(asked); round
    [ "$a$(asked)" = 11 ] || fail "$mark: S70console uplink run $a and $(asked) times, want 1 and 1"
    rm -f "$T/run/$mark"; round; round
done

# con-uplink's directory, on the settings' partition: what con-uplink itself keeps there is left
# alone; more is not, nor a partition nearly full. Only uplink-files looks in there, never root.
cat > "$T/bin/uplink-files" << EOS
#!/bin/sh
echo "files \$*" >> "$T/calls"
[ -z "\${LOOK_FAILS:-}" ] || exit "\$LOOK_FAILS"
echo "\$LOOK"
EOS
printf '#!/bin/sh\necho "Filesystem 1K-blocks Used Available Use%%%% Mounted on"; echo "x 80000 1 ${FREE:-50000} 9%%%% /x"\n' > "$T/bin/df"
chmod +x "$T/bin/uplink-files" "$T/bin/df"; mkdir "$T/uplink"
export CON_NG_UPLINK_FILES="$T/bin/uplink-files" CON_NG_UPLINK_DIR="$T/uplink"
cleaned() { grep '^S70console uplink-clean' "$T/calls"; }
room() { export LOOK="$1" FREE="$2" LOOK_FAILS="${3:-}"; round; unset LOOK FREE LOOK_FAILS; }
room "2900 7" 50000; [ -z "$(cleaned)" ] || fail "uplink room: con-uplink's own files are too many: $(cleaned)"
grep -qx "files -limit 3 look $T/uplink" "$T/calls" || fail "uplink room: root looks itself: $(cat "$T/calls")"
room "8193 7" 50000; [ "$(cleaned)" = "S70console uplink-clean 8193 KiB in it" ] || fail "uplink room: 8 MiB: $(cat "$T/calls")"
room "10 41" 50000; [ "$(cleaned)" = "S70console uplink-clean more than 40 files in it" ] || fail "uplink room: 41 files: $(cat "$T/calls")"
room "10 7" 2000; [ "$(cleaned)" = "S70console uplink-clean" ] || fail "uplink room: the partition is nearly full: $(cat "$T/calls")"
echo 1500 > "$T/run/uplink.room"; room "10 7" 2300; [ -e "$T/run/uplink.room" ] || fail "uplink room: forgotten just above the limit"
room "10 7" 2600; [ ! -e "$T/run/uplink.room" ] || fail "uplink room: not forgotten"
for n in 1 2; do room "" 50000 3; [ -z "$(cleaned)" ] || fail "uplink room: held after $n failed looks"; done
room "" 50000 4; [ -z "$(cleaned)" ] || fail "uplink room: held for want of memory"
room "" 50000 3; [ "$(cleaned)" = "S70console uplink-clean it could not be looked at, 3 times in a row" ] || fail "uplink room: whoever ends the look is not found out: $(cat "$T/calls")"
# A count that is no number (a full /run leaves an empty file) does not end the round, and with
# it the whole of console-sync: in ash and dash arithmetic on it ends the script.
for bad in "" "1 2" 08 "1+("; do
    printf '%s\n' "$bad" > "$T/run/uplink.looks"; room "" 50000 3
    [ "$(cat "$T/run/uplink.looks")" = 1 ] || fail "uplink.looks was '$bad' and is '$(cat "$T/run/uplink.looks")'"
done
rm -f "$T/run/uplink.looks"
: > "$T/run/uplink.held"; room "9000 99" 100; grep -q "uplink-clean\|^files" "$T/calls" && fail "uplink room: again while the link is held"
rm -f "$T/run/uplink.held" "$T/bin/df"; rmdir "$T/uplink"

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
echo "1 2" > "$T/run/settings.since"
rest 1061 || fail "settings.since is no number: the round ended"
[ "$(copies)" = 1 ] || fail "rested a minute: no copy: $(ls -R "$T/card")"
[ "$(stat -c %a "$T/card/con-ng-settings")" = 700 ] || fail "the copies' folder is not private"
rest 1200; [ "$(copies)" = 1 ] || fail "unchanged settings: copied again"
find "$T/run" -maxdepth 1 -type f -delete; rest 1300; rest 1400; [ "$(copies)" = 1 ] || fail "a restart (fresh /run): copied again"
# A burst of changes: one copy, a minute after the last.
t=2000; i=0; while [ $i -lt 5 ]; do echo "{\"users\":[\"b$i\"]}" > "$T/state/u.new"; mv "$T/state/u.new" "$T/state/users.json"; rest $t; t=$((t + 10)); i=$((i + 1)); done
sleep 1.1 # a copy is named by the second it is made in: real ones are a minute apart
rest $((t + 61)); [ "$(copies)" = 2 ] || fail "a burst of changes: $(copies) copies, want one more"
# The keys' names and public halves (system-keys.json) are settings: a change makes a copy;
# the secrets file (passwords, the keys' private halves) never is.
echo '{"keys":[]}' > "$T/state/system-keys.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 3 ] || fail "a change of system-keys.json: $(copies) copies, want 3"
echo x > "$T/state/systems-secrets.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 3 ] || fail "a change of systems-secrets.json made a copy: it is never one of the settings"
# The defined systems' setting for mothership is one of the settings too.
echo '{"systems":"use"}' > "$T/state/mothership-systems.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 4 ] || fail "a change of mothership-systems.json: $(copies) copies, want 4"
# What the front panel is allowed (owner, 2026-12-22) is one of the settings too: turning a
# reset off makes a copy by itself.
echo '{"factory_reset":false,"reset_users":true}' > "$T/state/front-panel.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 5 ] || fail "a change of front-panel.json: $(copies) copies, want 5"
echo '{"restart":false}' > "$T/state/front-panel-restart.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 6 ] || fail "a change of front-panel-restart.json: $(copies) copies, want 6"
# Where copies are sent off the unit is one of the settings; its password and status are not.
echo '{"schedule":"off"}' > "$T/state/offbox-backup.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 7 ] || fail "a change of offbox-backup.json: $(copies) copies, want 7"
echo x > "$T/state/offbox-backup-secret.json"; echo x > "$T/state/offbox-backup-status.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 7 ] || fail "a change of the off-box backup's secret or status made a copy"
# The USB consoles are one of the settings; the numbers whose log is held are not.
echo '{"ports":[]} ' > "$T/state/usb-consoles.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 8 ] || fail "a change of usb-consoles.json: $(copies) copies, want 8"
echo '{"held":[201]}' > "$T/state/usb-logs-held.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 8 ] || fail "a change of usb-logs-held.json made a copy"
# Port 1 as the unit's console (an ACM7000's) is one too.
echo '{"console": true}' > "$T/state/port1.json"; sleep 1.1; t=$((t + 1000)); rest $t; rest $((t + 61))
[ "$(copies)" = 9 ] || fail "a change of port1.json: $(copies) copies, want 9"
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
# The start's own check and mount of the card still go on (logcard.state, S70console): the
# card, ready or not yet seen, is no news, and nothing is written to it; the check failing
# is no news either. A later card is.
rm -f "$T/run/console-sync.card" "$T/ready"; echo checking > "$T/run/logcard.state"; echo $$ > "$T/run/logcard.pid"; lround
echo /dev/sdb > "$T/ready"; lround
[ -z "$(steps)" ] || fail "a card still being checked: $(steps)"
echo /dev/sdb > "$T/run/logcard.tried"; echo none > "$T/run/logcard.state"; lround; lround
[ -z "$(steps)" ] || fail "a card whose check failed at the start: tried again: $(steps)"
rm -f "$T/ready"; lround; echo /dev/sdb > "$T/ready"; lround
[ "$(steps)" = "S70console stop,S70console start," ] || fail "a card put in after a failed check: $(steps)"
# One that came up just as the start's search ended (of two USB drives, the slower one): the
# start did not try it, so it is mounted now.
for tried in "" /dev/sdc; do
    rm -f "$T/run/console-sync.card" "$T/run/logcard.tried" "$T/ready"; echo checking > "$T/run/logcard.state"; lround
    [ -n "$tried" ] && echo "$tried" > "$T/run/logcard.tried"
    echo none > "$T/run/logcard.state"; echo /dev/sdb > "$T/ready"; lround
    [ "$(steps)" = "S70console stop,S70console start," ] || fail "a card the start did not try (it tried '$tried'): $(steps)"
done
# con-logcard killed outright during the check (it leaves logcard.check): the card is tried
# again, once; one that mounts or goes away may be tried again after that.
killed() { echo checking > "$T/run/logcard.state"; lround; echo /dev/sdb > "$T/run/logcard.tried"; echo "999999999 /dev/sdb" > "$T/run/logcard.check"; echo none > "$T/run/logcard.state"; lround; }
rm -f "$T/run/console-sync.card"; echo /dev/sdb > "$T/ready"; killed
[ "$(steps)" = "S70console stop,S70console start," ] || fail "a check that was killed: the card is not tried again: $(steps)"
killed; [ -z "$(steps)" ] || fail "a check that was killed twice: tried a third time: $(steps)"
lround; [ -z "$(steps)" ] || fail "a check that was killed twice, later: $(steps)"
rm -f "$T/ready"; lround; echo /dev/sdb > "$T/ready"; killed
[ "$(steps)" = "S70console stop,S70console start," ] || fail "taken out and put in, its check killed: $(steps)"
rm -f "$T/run/logcard.check" "$T/ready"; lround
# The loop starts when the start's mount has ended already: a ready card that mount did not
# try is mounted, one it tried is not.
for tried in "" /dev/sdb; do
    rm -f "$T/run/console-sync.card" "$T/run/logcard.tried"; echo /dev/sdb > "$T/ready"; echo none > "$T/run/logcard.state"
    [ -n "$tried" ] && echo "$tried" > "$T/run/logcard.tried"
    : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CARD_MNT="$T/card" \
        CON_NG_MOUNTS="$T/mounts" CON_NG_DEVDIR="$T/dev" CON_NG_SYSBLOCK="$T/sysblock" CON_NG_LOGCARD="$T/bin/con-logcard" CON_NG_SETTLE=999999 \
        CON_NG_SSHD_PID="$T/sshd.pid" sh "$sync" > /dev/null 2>&1 &
    loop=$!
    i=0; while [ "$(grep -c '^con-logcard ready' "$T/calls")" -lt 3 ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
    kill "$loop"; wait "$loop"
    want="S70console stop,S70console start,"; [ -n "$tried" ] && want=""
    [ "$(steps | sed 's/S70console uplink,//g')" = "$want" ] || fail "the loop's start, a ready card, the start tried '$tried': $(steps)"
done
rm -f "$T/run/logcard.state" "$T/run/logcard.pid" "$T/run/logcard.tried"
# A card that is not ready is not named by ready: nothing happens (and nothing is written).
rm -f "$T/ready" "$T/run/console-sync.card"; lround; lround
[ -z "$(steps)" ] || fail "a card that is not ready: $(steps)"
rm -f "$T/mounted" "$T/mounts"

# The recovery store: an ext4 image on the log card (con-ng-recovery.img), loop-mounted at
# $CARD/recovery while it is on (con-consoled recovery-env) and a log card is mounted; TFTP
# (tftp-serve) on the chosen sockets; the device account's sshd lines (sshd-recovery.conf),
# closed unless sftp is on. recovery-stop lets all of it go (S70console stop, con-logcard eject).
RC=$T/rcard; S=$RC/recovery
mkdir -p "$RC/con-ng-logs" "$T/rproc/201" "$T/rproc/202"
printf 'Name:\tsshd\nUid:\t1990\t1990\t1990\t1990\n' > "$T/rproc/201/status" # a device's sftp session
printf 'Name:\tsh\nUid:\t2000\t2000\t2000\t2000\n' > "$T/rproc/202/status"   # a console user's
echo SHELL1 > "$T/con-recovery-shell"
cat > "$T/bin/rconsoled" <<EOS
#!/bin/sh
case " \$* " in
*" recovery-record "*) sed 's/^/record /' >> "$T/records"; exit 0 ;;
*" recovery-modes "*) echo "consoled \$*" >> "$T/calls"; for f in "\$4"/*; do [ -L "\$f" ] || [ ! -f "\$f" ] || chmod 664 "\$f"; done; exit 0 ;;
*" recovery-env "*) echo "consoled \$*" >> "$T/calls"; [ -f "$T/renv-fail" ] && { echo "recovery.json is damaged" >&2; exit 1; }; cat "$T/renv"; exit 0 ;;
*" tftp-serve "*) echo "consoled \$*" >> "$T/calls"; trap 'echo "tftp-serve ended" >> "$T/calls"; exit 0' TERM; while :; do sleep 0.1; done ;;
esac
exec sh "$T/bin/consoled" "\$@"
EOS
# mount -o loop… adds the store to the fake mounts file and binds the fake loop0 to the
# image (its sysfs backing_file under $T/rsys); umount takes it away and unbinds it, as the
# kernel's autoclear does, unless keep-bound is there (umount without -l refuses while
# umount-busy is there); umount -l takes it out of the mounts only: a holder keeps the
# filesystem, and loop0 stays bound. losetup -d unbinds it unless it is busy.
bound=$T/rsys/loop0/loop
cat > "$T/bin/mount" <<EOS
#!/bin/sh
echo "mount \$*" >> "$T/calls"
case " \$* " in *" -o loop"*) for a; do last=\$a; done; echo "/dev/loop0 \$last ext4 rw,nosuid,nodev 0 0" >> "$T/rmounts"
    mkdir -p "$bound"; echo "$RC/con-ng-recovery.img" > "$bound/backing_file" ;; esac
exit 0
EOS
cat > "$T/bin/umount" <<EOS
#!/bin/sh
echo "umount \$*" >> "$T/calls"
[ -e "$T/rproc/201/status" ] && echo "umount with a session" >> "$T/calls"
[ "\$1" != -l ] && [ -f "$T/umount-busy" ] && exit 1
for a; do last=\$a; done
grep -v " \$last " "$T/rmounts" > "$T/rmounts.new" 2> /dev/null; mv "$T/rmounts.new" "$T/rmounts"
[ "\$1" != -l ] && [ ! -f "$T/keep-bound" ] && rm -rf "$bound"
exit 0
EOS
cat > "$T/bin/losetup" <<EOS
#!/bin/sh
echo "losetup \$*" >> "$T/calls"
[ "\$1" = -d ] && [ ! -f "$T/umount-busy" ] && rm -rf "$bound"
exit 0
EOS
# The device's session (uid 1990) is there at every round; ending it (kill) takes it away,
# half a second later. Only in the round that ended it ($T/rounds counts them): a removal still
# pending must not take a later round's new session away (rounds take 30 ms on a fast machine).
cat > "$T/bin/rkill" <<EOS
#!/bin/sh
echo "kill \$*" >> "$T/calls"
n=\$(wc -l < "$T/rounds")
( sleep 0.5; [ "\$(wc -l < "$T/rounds")" = "\$n" ] && rm -f "$T/rproc/\$2/status" ) > /dev/null 2>&1 &
EOS
cat > "$T/bin/resize2fs" <<EOS
#!/bin/sh
echo "resize2fs \$*" >> "$T/calls"
[ -f "$T/resize-refuses" ] && { echo "resize2fs: No space left on device" >&2; exit 1; }
[ -n "\${2:-}" ] && truncate -s "\$2" "\$1"
exit 0
EOS
# df and du: the card's free space ($T/df-kib) and what the port logs take ($T/du-kib), in
# KiB, where those files are; else the host's own.
realdf=$(command -v df) realdu=$(command -v du)
printf '#!/bin/sh\n[ -f "%s/df-kib" ] || exec %s "$@"\necho "Filesystem 1K-blocks Used Available Use%% Mounted on"\necho "/dev/sdz1 $(cat "%s/df-all" 2> /dev/null || echo 9999999) 0 $(cat "%s/df-kib") 0%% $2"\n' "$T" "$realdf" "$T" "$T" > "$T/bin/df"
printf '#!/bin/sh\necho "du $*" >> "%s/calls"\n[ -f "%s/du-kib" ] || exec %s "$@"\nprintf "%%s\\t%%s\\n" "$(cat "%s/du-kib")" "$2"\n' "$T" "$T" "$realdu" "$T" > "$T/bin/du"
printf '#!/bin/sh\necho "ip $*" >> "%s/calls"\nfor a; do last=$a; done\ncat "%s/ip.$last" 2> /dev/null\n' "$T" "$T" > "$T/bin/ip"
for c in mke2fs e2fsck chown; do printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$c" "$T" > "$T/bin/$c"; done
chmod +x "$T/bin/"*
: > "$T/rmounts"
printf '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever\n2: eth0    inet6 2001:db8::10/64 scope global dynamic \\       valid_lft 86000sec preferred_lft 14000sec\n2: eth0    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever\n' > "$T/ip.eth0"
printf '3: eth1    inet 198.51.100.7/24 brd 198.51.100.255 scope global eth1\\       valid_lft forever preferred_lft forever\n' > "$T/ip.eth1"
# rround [recovery-stop]: one round (or recovery-stop), its calls in $T/calls. The uptime clock
# (CON_NG_NOW) moves on a minute each time, unless RHOLD is set.
RNOW=600000 RHOLD= RLOGS=1
rround() { echo >> "$T/rounds"; : > "$T/calls"; printf 'Name:\tsshd\nUid:\t1990\t1990\t1990\t1990\n' > "$T/rproc/201/status"
    [ -n "$RHOLD" ] || RNOW=$((RNOW + 60))
    CON_NG_NOW=$RNOW CON_NG_LOGS_MAX=$RLOGS PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/rconsoled" CON_NG_STATE_DIR="$T/state" CON_NG_RUN="$T/run" CON_NG_CARD_MNT="$RC" CON_NG_SYSBLOCK="$T/rsys" \
    CON_NG_MOUNTS="$T/rmounts" CON_NG_SSHD_PID="$T/sshd.pid" CON_NG_SSHD="$T/bin/sshd" CON_NG_PROC="$T/rproc" CON_NG_KILL="$T/bin/rkill" \
    CON_NG_STATE_MNT="$T/statemnt" CON_NG_RECOVERY_SHELL="$T/con-recovery-shell" CON_NG_SETTLE=999999 CON_NG_SYNC_ONCE=1 sh "$sync" ${1:-} > /dev/null 2>&1; }
# renv LINE...: what recovery-env prints from now on; recovery.json replaced (a new inode, as
# the service writes it), which is what makes the round ask again.
renv() { printf '%s\n' "$@" > "$T/renv"; echo "{\"r\":\"$*\"}" > "$T/state/recovery.json.new"; mv "$T/state/recovery.json.new" "$T/state/recovery.json"; }
rconf() { cat "$T/run/sshd-recovery.conf" 2> /dev/null; }
closed="Match Group recovery
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication no
    MaxSessions 0"
tftps() { grep -c ' tftp-serve ' "$T/calls"; }
tftp_alive() { p=$(cat "$T/run/tftp-serve.pid" 2> /dev/null); [ -n "$p" ] && kill -0 "$p" 2> /dev/null; }
looped() { grep -q "^mount -t ext4 -o loop,nosuid,nodev $RC/con-ng-recovery.img $S$" "$T/calls"; }
size() { ls -ln "$RC/con-ng-recovery.img" 2> /dev/null | awk '{ print $5 }'; }
sshd_there
mkdir -p "$T/rproc/$sshd"; echo sshd > "$T/rproc/$sshd/comm"

# recovery: off writes the closed include and starts nothing. (A round before settles the other
# lines of sshd's: it is told of those too, and two signals close together may count as one.)
touch "$T/mounted"
renv ENABLED=0 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
printf '%s\n' "Match Group recovery LocalAddress 192.0.2.1" "    ChrootDirectory $S" > "$T/run/sshd-recovery.conf" # left open
renv ENABLED=0 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; no_hups; rround
[ "$(rconf)" = "$closed" ] || fail "recovery off: the include is '$(rconf)'"
[ "$(hups)" -eq 1 ] || fail "recovery off, the include closed: sshd told $(hups) times"
grep -q '^mke2fs\|^mount -t\|^truncate\| tftp-serve ' "$T/calls" && fail "recovery off: something was made or started: $(cat "$T/calls")"
[ -e "$RC/con-ng-recovery.img" ] && fail "recovery off: an image was made"
rround
[ "$(hups)" -eq 1 ] || fail "recovery off, unchanged: sshd told again"
grep -q 'recovery-env' "$T/calls" && fail "recovery off, recovery.json unchanged: recovery-env asked every round"

# recovery: on with no card mounted starts nothing
rm -f "$T/mounted"
renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
grep -q 'recovery-env' "$T/calls" || fail "recovery.json changed: recovery-env not asked"
grep -q '^mke2fs\|^mount -t\| tftp-serve ' "$T/calls" && fail "recovery on, no card: something was made or started: $(cat "$T/calls")"
[ "$(rconf)" = "$closed" ] || fail "recovery on, no card: the include is '$(rconf)'"
# A card mounted but not a log card (no con-ng-logs): nothing either.
rm -rf "$RC/con-ng-logs"; touch "$T/mounted"; rround
grep -q '^mke2fs\|^mount -t\| tftp-serve ' "$T/calls" && fail "recovery on, a card that is not the log card: something was made or started"
mkdir -p "$RC/con-ng-logs"

# recovery: the image is sparse, so the card must have room for all of it and for the port
# logs to grow to their limit (S70console's, CON_NG_LOGS_MAX, in MiB) beside it: else the
# store would fill the card and stop the port logs. Refused: not made, said once.
RLOGS=8; echo 20480 > "$T/df-kib"; echo 1024 > "$T/du-kib"; rround # 16 MiB + 7 MiB > 20 MiB
[ -e "$RC/con-ng-recovery.img" ] && fail "no room beside the port logs: the store was made"
grep -q "^du -sk $RC/con-ng-logs$" "$T/calls" || fail "no room beside the port logs: what they take not asked: $(grep '^du' "$T/calls")"
grep -q "^logger -t console the recovery store was not made: the log card has 20 MiB free; it needs 16 MiB for the store and 7 MiB for the port logs to grow to their 8 MiB$" "$T/calls" ||
    fail "no room beside the port logs: not said: $(grep logger "$T/calls")"
rround; grep -q '^logger -t console .*not made' "$T/calls" && fail "no room beside the port logs: said every round"
# A card smaller than the limit: the port logs have three quarters of it (con-consoled's logsMost).
RLOGS=3000; echo 24576 > "$T/df-all"; renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
grep -q "^logger -t console .*not made: the log card has 20 MiB free; it needs 16 MiB for the store and 17 MiB for the port logs to grow to their 18 MiB$" "$T/calls" ||
    fail "a small card: $(grep logger "$T/calls")"
# Room for a smaller one than the cap, as on a 1 GB drive with the cap of 256 MiB: made with what the port logs leave.
echo 20480 > "$T/df-kib"; echo 1024 > "$T/du-kib"; RLOGS=3; renv ENABLED=1 CAP_MIB=64 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround # 20 - (3 - 1) MiB
[ "$(size)" = $((18 * 1048576)) ] || fail "less room than the cap: the image is $(size) bytes, want 18 MiB"
grep -q "^logger -t console the recovery store was made with 18 MiB, not 64: the log card has 20 MiB free; it needs 64 MiB for the store and 2 MiB " "$T/calls" ||
    fail "less room than the cap: $(grep logger "$T/calls")"
looped || fail "less room than the cap: not mounted: $(grep mount "$T/calls")"
rround; grep -q '^resize2fs\|^truncate\|^logger -t console .*recovery store' "$T/calls" && fail "less room than the cap: again in the next round: $(cat "$T/calls")"
renv ENABLED=0 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround; rround recovery-stop # as before it
rm -rf "$RC/con-ng-recovery.img" "$S" "$T/run"/recovery.*
rm -f "$T/df-all"
# The limit unknown (console-sync started otherwise than by S70console): not made either.
RLOGS=; renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
[ -e "$RC/con-ng-recovery.img" ] && fail "the port logs' limit unknown: the store was made"
grep -q '^logger -t console .*port logs.*not known' "$T/calls" || fail "the port logs' limit unknown: not said: $(grep logger "$T/calls")"
RLOGS=8; echo 6144 > "$T/du-kib"; renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1 # 16 + 2 <= 20: made

# recovery: on makes the image at the cap and mounts it
mkdir -p "$S/files"; touch -d '-40 minutes' "$S/files/.tmp-old" "$S/files/kept-old"; touch "$S/files/.tmp-new"
no_hups; rround; sleep 0.3
rm -f "$T/df-kib" "$T/du-kib"; RLOGS=1
[ "$(size)" = $((16 * 1048576)) ] || fail "recovery on: the image is $(size) bytes, want 16 MiB"
# A small fixed number of inodes (files): a store of many thousands would slow every round.
grep -q "^mke2fs -q -F -t ext4 -m 0 -N 1024 -L con-ng-recovery -E root_owner=0:0 $RC/con-ng-recovery.img" "$T/calls" || fail "recovery on: mke2fs: $(grep mke2fs "$T/calls")"
looped || fail "recovery on: not mounted: $(grep mount "$T/calls")"
[ "$(grep -n '^mke2fs\|^mount -t' "$T/calls" | cut -d: -f2 | cut -c1-5 | tr '\n' ,)" = "mke2f,mount," ] || fail "recovery on: mounted before it was made"

# recovery: layout and the shell are put in place
[ "$(stat -c %a "$S/files")" = 2775 ] || fail "layout: files/ mode $(stat -c %a "$S/files")"
grep -q "^chown -h 1990:1990 $S/files$" "$T/calls" || fail "layout: files/ not given to recovery and its group: $(grep chown "$T/calls")"
grep -q "^chown -h 0:0 $S " "$T/calls" || fail "layout: the store's root not root's: $(grep chown "$T/calls")"
[ "$(stat -c %a "$S")" = 755 ] && [ "$(stat -c %a "$S/bin")" = 755 ] && [ "$(stat -c %a "$S/etc")" = 755 ] || fail "layout: the root, bin/ or etc/ is not 0755"
[ "$(cat "$S/bin/con-recovery-shell" 2> /dev/null)" = SHELL1 ] || fail "layout: the shell was not copied"
[ "$(stat -c %a "$S/bin/con-recovery-shell" 2> /dev/null)" = 755 ] || fail "layout: the shell is not 0755"
[ "$(cat "$S/etc/passwd" 2> /dev/null)" = "recovery:x:1990:1990:recovery TFTP store:/files:/bin/con-recovery-shell" ] || fail "layout: etc/passwd '$(cat "$S/etc/passwd" 2> /dev/null)'"
[ "$(cat "$S/etc/group" 2> /dev/null)" = "recovery:x:1990:consoled" ] || fail "layout: etc/group '$(cat "$S/etc/group" 2> /dev/null)'"
[ "$(stat -c %a "$S/etc/passwd")" = 644 ] || fail "layout: etc/passwd not 0644"
# Temporary files a writer left more than 30 minutes ago go; a fresh one and other files stay.
[ ! -e "$S/files/.tmp-old" ] && [ -e "$S/files/.tmp-new" ] && [ -e "$S/files/kept-old" ] || fail "the old .tmp- sweep: $(ls -a "$S/files")"

# recovery: tftp-serve started with the interfaces, -upload, -slow
grep -q "^consoled -state $T/state -user consoled tftp-serve -dir $S/files -iface eth0 -upload -slow$" "$T/calls" || fail "tftp-serve: $(grep tftp-serve "$T/calls")"
tftp_alive || fail "tftp-serve: not running from its pid file"
grep -q "^logger -t con-tftp" "$T/calls" || fail "tftp-serve: its log is not piped to logger -t con-tftp: $(grep logger "$T/calls")"

# recovery: sftp on writes Match LocalAddress with the chroot
open="Match Group recovery LocalAddress 192.0.2.10,2001:db8::10
    ChrootDirectory $S
    DisableForwarding yes
    PermitTTY no
    PasswordAuthentication yes
    PubkeyAuthentication yes
    X11Forwarding no
    PermitUserRC no
    MaxSessions 1
$closed"
[ "$(rconf)" = "$open" ] || fail "sftp on: the include is
$(rconf)"
[ "$(cat "$T/run/recovery.ssh-gate" 2> /dev/null)" = "ifaces eth0" ] || fail "sftp on: pam_slc is not told the network sockets: $(cat "$T/run/recovery.ssh-gate" 2>&1)"
grep -q '^sshd -t -f /etc/ssh/sshd_config' "$T/calls" || fail "sftp on: sshd did not check the lines first"
[ "$(hups)" -eq 1 ] || fail "sftp on: sshd told $(hups) times"

# Another round with nothing changed: nothing made, mounted, started, written or told again.
no_hups; rround; sleep 0.3
grep -q '^mke2fs\|^mount \|^chown\|^e2fsck\| tftp-serve \|^sshd -t' "$T/calls" && fail "an unchanged round did something: $(cat "$T/calls")"
[ "$(hups)" -eq 0 ] || fail "an unchanged round: sshd told"
tftp_alive || fail "an unchanged round: tftp-serve ended"
# A new shell in the image: copied at the next round.
echo SHELL2 > "$T/con-recovery-shell"; rround
[ "$(cat "$S/bin/con-recovery-shell")" = SHELL2 ] || fail "a new shell: not copied"

# recovery: what is not a plain file with a name the store takes is removed, and recorded
# (sftp checks no name); a plain .tmp- file is left to the 30 minutes' sweep. Root never
# removes a folder's contents (the service's account can write in files/ and could swap a
# folder for a link during the walk): an empty folder goes (rmdir), one with something in it
# is left and logged once, and nothing outside the store is touched.
long=$(printf '%0128d' 0)
mkdir -p "$S/files/adir/deep" "$S/files/.hdir" "$S/files/.tmp-dir"; echo x > "$S/files/adir/deep/f"
echo x > "$T/outside"; ln -s "$T/outside" "$S/files/alink"; ln -s nowhere "$S/files/dangling"
mkdir -p "$T/outdir"; echo y > "$T/outdir/g"; ln -s "$T/outdir" "$S/files/adir/deep/out"; ln -s "$T/outdir" "$S/files/dirlink"
touch "$S/files/has space" "$S/files/.hidden" "$S/files/..two" "$S/files/$(printf 'new\nline')" "$S/files/-r f" "$S/files/${long}1" \
    "$S/files/-dash" "$S/files/$long" "$S/files/a.B_9+-"
: > "$T/records"; rround
left=$(cd "$S/files" && ls -A | LC_ALL=C sort | tr '\n' ' ')
[ "$left" = "-dash .tmp-new $long a.B_9+- adir kept-old " ] || fail "the store's sweep left: $left"
[ -f "$T/outside" ] && [ -f "$T/outdir/g" ] && [ -d "$T/outdir" ] || fail "the store's sweep followed a link"
[ -f "$S/files/adir/deep/f" ] && [ -L "$S/files/adir/deep/out" ] || fail "the store's sweep went into a folder"
grep -q "^logger -t console the recovery store: the folder \"adir\" is not empty: left in place" "$T/calls" ||
    fail "a folder that is not empty: not logged: $(grep logger "$T/calls")"
# Eleven removals: at most 10 lines a minute go in the record, the rest are counted, and the
# count is one line once the minute is over (rround moves the clock a minute each round).
for l in '"alink": not a regular file' '"dangling": not a regular file' '"dirlink": not a regular file' '".hdir": not a regular file' \
    '".tmp-dir": not a regular file' '"has space": not a valid store name' '".hidden": not a valid store name' \
    '"..two": not a valid store name' '"new?line": not a valid store name' '"-r f": not a valid store name' "\"${long}1\": not a valid store name"; do
    echo "record removed $l"
done > "$T/expected"
[ "$(grep -c '^record removed "' "$T/records")" = 10 ] && [ "$(wc -l < "$T/records")" = 10 ] || fail "the store's sweep: records $(cat "$T/records")"
grep -vxF -f "$T/expected" "$T/records" && fail "the store's sweep: a record not expected"
grep -q 'adir' "$T/records" && fail "a folder left: recorded as removed"
: > "$T/records"; rround
grep -qxF "record 1 more changes in the store not listed" "$T/records" || fail "the 11th removal: $(cat "$T/records")"
grep -q '^logger -t console .*adir' "$T/calls" && fail "a folder that is not empty: logged every round"
# Within one minute: 10 lines in all, whatever the rounds; the count when it is over.
rround; RHOLD=1; : > "$T/records"
for i in 1 2 3 4 5 6; do touch "$S/files/.x$i" "$S/files/.y$i"; rround; done
[ "$(wc -l < "$T/records")" = 10 ] || fail "one minute's rounds: $(wc -l < "$T/records") lines recorded"
RHOLD=; : > "$T/records"; rround
[ "$(cat "$T/records")" = "record 2 more changes in the store not listed" ] || fail "one minute's rounds, the count: $(cat "$T/records")"
# A damaged count file is started again, not trusted.
echo "junk 99" > "$T/run/recovery.budget"; : > "$T/records"; touch "$S/files/.w"; RHOLD=1; rround; RHOLD=
[ "$(cat "$T/records")" = 'record removed ".w": not a valid store name' ] || fail "a damaged count file: $(cat "$T/records")"
rm -r "$S/files/adir"; rround
# sftp keeps the client's mode (0600, say), which TFTP and the web could not read: every
# file is made 0664 by the service's program (recovery-modes, which follows no link), only
# when one has another mode; root's own chmod would follow a link put there.
rround; echo x > "$T/outside2"; chmod 600 "$T/outside2"; ln -s "$T/outside2" "$S/files/planted"
printf 'cfg' > "$S/files/private"; chmod 600 "$S/files/private"; chmod 4775 "$S/files/-dash"; rround
grep -q "^consoled -state $T/state recovery-modes $S/files$" "$T/calls" || fail "a 0600 file: recovery-modes not run: $(cat "$T/calls")"
[ "$(stat -c %a "$S/files/private")" = 664 ] && [ "$(stat -c %a "$S/files/-dash")" = 664 ] || fail "a 0600 file: mode $(stat -c %a "$S/files/private")"
[ "$(stat -c %a "$T/outside2")" = 600 ] || fail "a planted link: the file it names was changed"
grep -q '^chmod\|^chown' "$T/calls" && fail "a 0600 file: root changed it itself: $(cat "$T/calls")"
rround
grep -q "recovery-modes" "$T/calls" && fail "all files 0664: recovery-modes run every round"
rm -f "$S/files/private"; rround; rround
# What appeared, changed or went since the last round is recorded, once two rounds saw the
# same (an upload under way is one line when it is done).
rround; : > "$T/records"; rround
[ -s "$T/records" ] && fail "the store unchanged: recorded $(cat "$T/records")"
printf 'abc' > "$S/files/cfg"; rround
[ -s "$T/records" ] && fail "a file first seen: recorded before it settled: $(cat "$T/records")"
printf 'abcde' > "$S/files/cfg"; rround
[ -s "$T/records" ] && fail "a file still growing: recorded: $(cat "$T/records")"
rround
[ "$(cat "$T/records")" = "record device or TFTP: new file cfg (5 bytes)" ] || fail "a new file: $(cat "$T/records")"
[ "$(stat -c %a "$T/run/recovery.listed")" = 600 ] && [ "$(stat -c %a "$T/run/recovery.seen")" = 600 ] || fail "the store's list is not root's alone"
: > "$T/records"; printf 'abcdefg' > "$S/files/cfg"; touch "$S/files/.tmp-up"; rround; rround; rround
[ "$(cat "$T/records")" = "record device or TFTP: changed file cfg (7 bytes)" ] || fail "a changed file: $(cat "$T/records")"
: > "$T/records"; touch -d '-5 minutes' "$S/files/cfg"; rround; rround
[ "$(cat "$T/records")" = "record device or TFTP: changed file cfg (7 bytes)" ] || fail "a file's time changed: $(cat "$T/records")"
: > "$T/records"; rm "$S/files/cfg" "$S/files/.tmp-up"; rround; rround; rround
[ "$(cat "$T/records")" = "record device or TFTP: removed file cfg" ] || fail "a removed file: $(cat "$T/records")"
# Let go (recovery-stop): what changed since is recorded first, settled or not.
: > "$T/records"; printf 'z' > "$S/files/late"; rm "$S/files/-dash"; rround recovery-stop
[ "$(cat "$T/records")" = "record device or TFTP: new file late (1 bytes)
record device or TFTP: removed file -dash" ] || fail "recovery-stop: the last changes: $(cat "$T/records")"
[ -e "$T/run/recovery.listed" ] && fail "recovery-stop: the store's list kept"
# Mounted again: the list is made, nothing in it is news.
: > "$T/records"; rround; rround
[ -s "$T/records" ] && fail "mounted again: recorded $(cat "$T/records")"
looped || rround
rm -f "$S/files/late" "$S/files/$long" "$S/files/a.B_9+-"; rround; rround; : > "$T/records"
# recovery-stop writes the count of what was left out at once, not a minute later.
rround; : > "$T/records"
RHOLD=1; for i in 1 2 3 4 5 6 7 8 9 10 11; do touch "$S/files/.z$i"; done; rround; rround recovery-stop; RHOLD=
[ "$(wc -l < "$T/records")" = 11 ] && [ "$(tail -n 1 "$T/records")" = "record 1 more changes in the store not listed" ] ||
    fail "recovery-stop: the count not written: $(cat "$T/records")"
rround; sleep 0.3; : > "$T/records"

# recovery: an address change restarts tftp-serve
old=$(cat "$T/run/tftp-serve.pid")
sed -i 's/192\.0\.2\.10/192.0.2.11/' "$T/ip.eth0"; no_hups; rround; sleep 0.3
grep -q '^tftp-serve ended$' "$T/calls" && [ "$(tftps)" = 1 ] || fail "an address change: tftp-serve not stopped and started: $(cat "$T/calls")"
kill -0 "$old" 2> /dev/null && fail "an address change: the old tftp-serve still runs"
tftp_alive || fail "an address change: no tftp-serve"
rconf | grep -q '^Match Group recovery LocalAddress 192.0.2.11,2001:db8::10$' || fail "an address change: the include did not follow: $(rconf)"
[ "$(hups)" -eq 1 ] || fail "an address change: sshd told $(hups) times"
# It ended by itself, and the time of its last start is no number: the round goes on, and starts it.
for bad in "" "1 2" 08; do
    kill "$(cat "$T/run/tftp-serve.pid")" 2> /dev/null; sleep 0.3; printf '%s\n' "$bad" > "$T/run/tftp-serve.started"
    rround || fail "tftp-serve.started is '$bad': the round ended"
    sleep 0.3; tftp_alive || fail "tftp-serve.started is '$bad': no tftp-serve"
done
# Both sockets: both in -iface and in LocalAddress.
renv ENABLED=1 CAP_MIB=16 'IFACES="eth0 eth1"' SLOW=0 UPLOAD=0 SFTP=1; rround
grep -q "^consoled -state $T/state -user consoled tftp-serve -dir $S/files -iface eth0,eth1$" "$T/calls" || fail "two sockets: $(grep tftp-serve "$T/calls")"
rconf | grep -q '^Match Group recovery LocalAddress 192.0.2.11,2001:db8::10,198.51.100.7$' || fail "two sockets: $(rconf)"
[ "$(cat "$T/run/recovery.ssh-gate")" = "ifaces eth0 eth1" ] || fail "two sockets: pam_slc is told $(cat "$T/run/recovery.ssh-gate")"
# R12: the settings changed while sftp was on: the device account's sessions end (uid 1990);
# a console user's do not.
grep -q '^kill -KILL 201$' "$T/calls" || fail "the recovery settings changed: the device's session was not ended: $(grep kill "$T/calls")"
grep -q '^kill -KILL 202$' "$T/calls" && fail "the recovery settings changed: a console user's session was ended"

# sftp off: closed again, the sessions end; sshd refusing the open lines: closed, logged once.
renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=0 SFTP=0; rround
[ "$(rconf)" = "$closed" ] || fail "sftp off: the include is '$(rconf)'"
[ ! -e "$T/run/recovery.ssh-gate" ] || fail "sftp off: pam_slc's list is left"
grep -q '^kill -KILL 201$' "$T/calls" || fail "sftp off: the device's session was not ended"
tftp_alive || fail "sftp off: tftp-serve ended"
touch "$T/sshd-refuses"; renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=0 SFTP=1; rround
[ "$(rconf)" = "$closed" ] || fail "sshd refuses the open lines: the include is '$(rconf)'"
grep -q '^logger -t console .*refused' "$T/calls" || fail "sshd refuses the open lines: not logged: $(grep logger "$T/calls")"
rround; grep -q '^sshd -t\|^logger -t console .*refused' "$T/calls" && fail "sshd refused the open lines: tried and logged again every round"
rm -f "$T/sshd-refuses"
# No socket chosen: no tftp-serve, closed.
renv ENABLED=1 CAP_MIB=16 'IFACES=""' SLOW=1 UPLOAD=0 SFTP=1; rround
tftp_alive && fail "no socket chosen: tftp-serve still runs"
[ "$(rconf)" = "$closed" ] || fail "no socket chosen: the include is '$(rconf)'"
looped && fail "no socket chosen: mounted again"
renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
tftp_alive || fail "a socket chosen again: no tftp-serve"
# Joined sockets: eth0 is the joined device, for sshd's lines and pam_slc too; eth1 alone is nowhere.
mkdir -p "$T/joinednet/bond0"; cp "$T/ip.eth0" "$T/ip.bond0"; export CON_NG_SYSNET="$T/joinednet"; rround
grep -q "tftp-serve -dir $S/files -iface bond0 " "$T/calls" || fail "joined: $(grep tftp-serve "$T/calls")"
[ "$(cat "$T/run/recovery.ssh-gate")" = "ifaces bond0" ] && rconf | grep -q '^Match Group recovery LocalAddress 192.0.2.11,' || fail "joined: $(cat "$T/run/recovery.ssh-gate") $(rconf)"
renv ENABLED=1 CAP_MIB=16 'IFACES="eth1"' SLOW=1 UPLOAD=1 SFTP=1; rround
tftp_alive && fail "joined, only eth1 chosen: served all the same"
[ "$(rconf)" = "$closed" ] && [ ! -e "$T/run/recovery.ssh-gate" ] || fail "joined, only eth1 chosen: open: $(rconf)"
unset CON_NG_SYSNET; renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
tftp_alive || fail "apart again: no tftp-serve"

# recovery: a cap change while mounted waits; grows after recovery-stop
renv ENABLED=1 CAP_MIB=32 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
grep -q '^resize2fs\|^e2fsck -f' "$T/calls" && fail "a cap change while mounted: resized at once"
[ "$(size)" = $((16 * 1048576)) ] || fail "a cap change while mounted: the image is $(size) bytes"
grep -q '^logger -t console .*32 MiB' "$T/calls" || fail "a cap change while mounted: not logged: $(grep logger "$T/calls")"
rround; grep -q '^logger -t console .*32 MiB' "$T/calls" && fail "a cap change while mounted: logged every round"
rround recovery-stop; rround
grep -q "^e2fsck -f -p $RC/con-ng-recovery.img$" "$T/calls" || fail "the cap grown: not checked first: $(cat "$T/calls")"
grep -q "^resize2fs $RC/con-ng-recovery.img 32M$" "$T/calls" || fail "the cap grown: $(grep resize2fs "$T/calls")"
[ "$(size)" = $((32 * 1048576)) ] || fail "the cap grown: the image is $(size) bytes"
looped || fail "the cap grown: not mounted again"
# Shrunk below what the store holds: resize2fs refuses; kept at its size, logged once.
touch "$T/resize-refuses"; renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround recovery-stop; rround
grep -q "^logger -t console the recovery store holds more than the new cap: kept at 32 MiB$" "$T/calls" || fail "a refused shrink: $(grep logger "$T/calls")"
[ "$(size)" = $((32 * 1048576)) ] || fail "a refused shrink: the image is $(size) bytes"
looped || fail "a refused shrink: not mounted at its size"
rround recovery-stop; rround
grep -q '^resize2fs\|kept at' "$T/calls" && fail "a refused shrink: tried and logged again"
looped || fail "a refused shrink, again: not mounted"
rm -f "$T/resize-refuses"
# Grown only where the card has room for the growth and for the port logs to grow to their
# limit; refused, kept at its size and said once.
RLOGS=8; echo 20480 > "$T/df-kib"; echo 0 > "$T/du-kib" # 20 MiB free, 8 MiB kept for the logs
renv ENABLED=1 CAP_MIB=48 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround recovery-stop; rround # 16 + 8 > 20
[ "$(size)" = $((32 * 1048576)) ] || fail "no room to grow beside the port logs: the image is $(size) bytes"
grep -q "^logger -t console the recovery store stays at 32 MiB: the log card has 20 MiB free; it needs 16 MiB to grow to 48 MiB and 8 MiB for the port logs to grow to their 8 MiB$" "$T/calls" ||
    fail "no room to grow beside the port logs: not said: $(grep logger "$T/calls")"
looped || fail "no room to grow: not mounted at its size"
renv ENABLED=1 CAP_MIB=40 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround recovery-stop; rround # 8 + 8 <= 20
[ "$(size)" = $((40 * 1048576)) ] || fail "room to grow beside the port logs: the image is $(size) bytes"
# A store already made at its size is used, whatever the room now.
echo 0 > "$T/df-kib"; rround recovery-stop; rround
looped || fail "no room, a store already at its size: not mounted"
grep -q '^logger -t console .*not made\|^logger -t console .*stays at' "$T/calls" && fail "no room, a store already at its size: refused"
rm -f "$T/df-kib" "$T/du-kib"; RLOGS=1

# recovery-stop: kills tftp-serve and unmounts
pid=$(cat "$T/run/tftp-serve.pid" 2> /dev/null); touch "$T/keep-bound"
rround recovery-stop
rm -f "$T/keep-bound"
kill -0 "$pid" 2> /dev/null && fail "recovery-stop: tftp-serve still runs"
grep -q "^umount $S$" "$T/calls" || fail "recovery-stop: not unmounted: $(cat "$T/calls")"
grep -q "^losetup -d /dev/loop0$" "$T/calls" && [ ! -e "$bound" ] || fail "recovery-stop: the loop device left attached: $(grep losetup "$T/calls")"
grep -q " $S " "$T/rmounts" && fail "recovery-stop: still in the mounts"
[ "$(rconf)" = "$closed" ] || fail "recovery-stop: the include is '$(rconf)'"
grep -q '^kill -KILL 201$' "$T/calls" || fail "recovery-stop: the device's session was not ended: $(cat "$T/calls")"
[ -e "$T/run/tftp-serve.pid" ] || [ -e "$T/run/tftp-serve.stamp" ] && fail "recovery-stop: tftp-serve's files left"
# Busy: let go lazily. Nothing running: nothing done, no failure.
rround; touch "$T/umount-busy"; rround recovery-stop
grep -q "^umount -l $S$" "$T/calls" || fail "recovery-stop, busy: not let go lazily: $(grep umount "$T/calls")"
rm -f "$T/umount-busy"; rround recovery-stop
grep -q '^umount\|^losetup\|^kill' "$T/calls" && fail "recovery-stop with nothing running: $(cat "$T/calls")"
# recovery: a store let go lazily is not mounted again while it lives on. Out of the mounts
# but still bound to its loop device (a holder: a file open in it), the image is neither
# checked nor mounted (two filesystems on one image); said once, looked at every round, and
# mounted once the binding is gone.
[ -e "$bound/backing_file" ] || fail "the lazy unmount: the stub left loop0 unbound"
rround
grep -q '^e2fsck\|^mount -t\|^resize2fs' "$T/calls" && fail "still bound after a lazy unmount: checked or mounted: $(cat "$T/calls")"
grep -q '^logger -t console .*still in use' "$T/calls" || fail "still bound after a lazy unmount: not logged: $(grep logger "$T/calls")"
rround
grep -q '^e2fsck\|^mount -t' "$T/calls" && fail "still bound, the next round: checked or mounted"
grep -q '^logger -t console .*still in use' "$T/calls" && fail "still bound: logged every round"
echo "$RC/con-ng-recovery.img (deleted)" > "$bound/backing_file"; rround
grep -q '^e2fsck\|^mount -t' "$T/calls" && fail "bound to the image, deleted since: checked or mounted"
rm -rf "$bound"; rround
grep -q "^e2fsck -p $RC/con-ng-recovery.img$" "$T/calls" && looped || fail "the binding gone: not checked and mounted: $(cat "$T/calls")"
# recovery-stop waits for the device's sessions to end (the stub's take half a second)
# before it unmounts.
rround recovery-stop
order=$(grep -o '^kill -KILL 201$\|^umount '"$S"'$' "$T/calls" | cut -c1-4 | tr '\n' ,)
[ "$order" = "kill,umou," ] || fail "recovery-stop: the steps $order ($(cat "$T/calls"))"
grep -q '^umount with a session' "$T/calls" && fail "recovery-stop: unmounted while the device's session was still there"
rround
# A card pulled: the store's files are not looked at any more, so none is recorded as gone.
rround; : > "$T/records"; touch "$S/files/pulled"; echo "gone /dev/sda1" > "$T/run/console-sync.card"; rround recovery-stop
[ -s "$T/records" ] && fail "the card pulled: recorded $(cat "$T/records")"
grep -q "^umount $S$" "$T/calls" || fail "the card pulled: the store not unmounted"
rm -f "$S/files/pulled" "$T/run/console-sync.card"; rround
# The log card no longer mounted, or the store turned off: the same as recovery-stop.
rround; rm -f "$T/mounted"; pid=$(cat "$T/run/tftp-serve.pid" 2> /dev/null); rround
kill -0 "$pid" 2> /dev/null && fail "the log card gone: tftp-serve still runs"
grep -q "^umount $S$" "$T/calls" || fail "the log card gone: the store not unmounted"
touch "$T/mounted"; rround; renv ENABLED=0 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
grep -q "^umount $S$" "$T/calls" && ! tftp_alive || fail "the store turned off: not stopped: $(cat "$T/calls")"
# recovery-env failing: off, logged once.
touch "$T/renv-fail"; renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
looped && fail "recovery-env failing: mounted"
grep -q "^logger -t console .*recovery.json is damaged" "$T/calls" || fail "recovery-env failing: not logged: $(grep logger "$T/calls")"
rm -f "$T/renv-fail"

# TRIM. The recovery store is a sparse image on the card: fstrim of its mount gives the space
# of deleted files back to the card. Once in a round that saw files go, and once a day.
# trims [DIR]: how many times the last round ran fstrim (of DIR).
trims() { grep -c "^fstrim ${1:-.*}$" "$T/calls"; }
# forget: forget the trims done and failed (the next round finds them all due).
forget() { rm -f "$T/run"/fstrim.*; }
later() { RNOW=$((RNOW + $1)); }
renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
[ -n "$(awk -v m="$S" '$2 == m' "$T/rmounts")" ] || fail "fstrim tests: the store is not mounted"
forget; rround
[ "$(trims "$S")" = 1 ] && [ "$(trims)" = 1 ] || fail "the daily trim: not run once: $(grep fstrim "$T/calls")"
rround; [ "$(trims)" = 0 ] || fail "the daily trim: run again a minute later"
later 85000; rround; [ "$(trims)" = 0 ] || fail "the daily trim: run again within the day"
later 2000; rround; [ "$(trims "$S")" = 1 ] || fail "the daily trim: not run the next day"
for f in "$T/run"/fstrim.*.at; do echo "1 2" > "$f"; done; rround
[ "$(trims "$S")" = 1 ] || fail "the daily trim: not run when the time of the last is no number: $(trims)"
rround; [ "$(trims)" = 0 ] || fail "the daily trim: run twice the next day"
# Files removed (any way): one trim in the round that records it, however many.
touch "$S/files/g1" "$S/files/g2"; rround; rround; rround
[ "$(trims)" = 0 ] || fail "files added: trimmed"
rm "$S/files/g1" "$S/files/g2"; : > "$T/records"; n=0
rround; n=$((n + $(trims)))
rround; [ "$(trims "$S")" = 1 ] || fail "two files removed: $(trims) trims in the round that saw them: $(cat "$T/records")"
n=$((n + $(trims))); rround; n=$((n + $(trims)))
[ "$n" = 1 ] || fail "two files removed: $n trims in all"
touch "$S/files/.bad1" "$S/files/.bad2"; rround
[ "$(trims "$S")" = 1 ] || fail "the sweep removed two files: $(trims) trims"
rround; [ "$(trims)" = 0 ] || fail "after the sweep's trim: trimmed again"
touch -d '1 hour ago' "$S/files/.tmp-old"; rround
[ ! -e "$S/files/.tmp-old" ] && [ "$(trims "$S")" = 1 ] || fail "a stale upload removed: $(trims) trims"
# One that somebody still writes stays, however old it looks (the clock jumped forward during the
# upload); once it is let go of, it is a stale one.
# (8>&-: this shell holds it, but not the ntpd that a round starts and leaves running.)
touch -d '1 hour ago' "$S/files/.tmp-busy"
exec 8>> "$S/files/.tmp-busy"; touch -d '1 hour ago' "$S/files/.tmp-busy" "$S/files/.tmp-old2"; rround 8>&-
[ -e "$S/files/.tmp-busy" ] || fail "an upload under way was removed after a clock jump"
[ ! -e "$S/files/.tmp-old2" ] || fail "a stale upload beside one under way stays"
exec 8>&-; rround
[ ! -e "$S/files/.tmp-busy" ] || fail "an upload that was cut off stays"
# One dated in the future (the clock was set back after it was cut off) goes too, once two rounds saw
# it so; not one that somebody still writes, nor one that is new.
touch -d '1 year' "$S/files/.tmp-ahead" "$S/files/.tmp-busy"; : > "$S/files/.tmp-new"
exec 8>> "$S/files/.tmp-busy"; rround 8>&-; ahead=$(ls -A "$S/files" | grep -c '^\.tmp-ahead'); rround 8>&-
[ "$ahead" = 1 ] || fail "an upload dated in the future was removed at the first look"
[ ! -e "$S/files/.tmp-ahead" ] || fail "an upload that was cut off, dated in the future, stays"
[ -e "$S/files/.tmp-busy" ] && [ -e "$S/files/.tmp-new" ] || fail "an upload under way was removed: $(ls -A "$S/files")"
exec 8>&-; rm -f "$S/files/.tmp-new"; rround; rround
[ ! -e "$S/files/.tmp-busy" ] || fail "an upload dated in the future, let go of, stays"
rround
# Never while the service is stopped (S70console stop, con-logcard eject) or the card is
# going: the trim waits.
: > "$T/run/console.stopped"; later 90000; touch "$S/files/.bad3"; rround
[ "$(trims)" = 0 ] || fail "the service stopped: trimmed"
rm "$T/run/console.stopped"; rround
[ "$(trims "$S")" = 1 ] || fail "started again: the trim owed was not run"
later 90000; echo "gone /dev/sda1" > "$T/run/console-sync.card"; rround
[ "$(trims)" = 0 ] || fail "the card going: trimmed"
rm "$T/run/console-sync.card"; rround
later 90000; rround recovery-stop
[ "$(trims)" = 0 ] || fail "recovery-stop: trimmed"
rround
# A trim under way holds its lock: no second one, and recovery-stop (also what con-logcard
# eject runs before it unmounts the card) waits for it, the store mounted or not.
hold() { rm -f "$T/holding"; ( flock 9; : > "$T/holding"; sleep 1; echo "trim over" >> "$T/calls" ) 9> "$T/run/fstrim.store.lock" &
    holder=$!; while [ ! -e "$T/holding" ]; do sleep 0.05; done; }
( flock 9; : > "$T/holding"; while [ -e "$T/holding" ]; do sleep 0.05; done ) 9> "$T/run/fstrim.store.lock" &
holder=$!
while [ ! -e "$T/holding" ]; do sleep 0.05; done
later 90000; rround
[ "$(trims)" = 0 ] || fail "a trim under way: a second one started"
rm "$T/holding"; wait "$holder"; rround
hold; rround recovery-stop; wait "$holder"
[ "$(grep -o "^trim over$\|^umount $S$" "$T/calls" | cut -c1-4 | tr '\n' ,)" = "trim,umou," ] || fail "recovery-stop: did not wait for the trim: $(cat "$T/calls")"
hold; rround recovery-stop
grep -q '^trim over$' "$T/calls" || fail "recovery-stop with no store: did not wait for the trim"
wait "$holder"; rround
# A failure: logged once to syslog; in the activity record only when it goes on (the third).
forget; : > "$T/records"; touch "$T/fstrim-fails"; rround
[ "$(trims)" = 1 ] && [ "$(grep -c '^logger -t console .*fstrim' "$T/calls")" = 1 ] || fail "a failed trim: not logged: $(cat "$T/calls")"
grep -q fstrim "$T/records" && fail "one failed trim: recorded"
later 90000; rround
grep -q '^logger -t console .*fstrim' "$T/calls" && fail "a second failure: logged again"
grep -q fstrim "$T/records" && fail "two failed trims: recorded"
later 90000; rround
[ "$(grep -c 'fstrim' "$T/records")" = 1 ] || fail "three failed trims: not recorded once: $(cat "$T/records")"
grep -q '^logger -t console .*fstrim' "$T/calls" && fail "a third failure: logged again"
later 90000; rround
[ "$(grep -c 'fstrim' "$T/records")" = 1 ] || fail "four failed trims: recorded again"
rm "$T/fstrim-fails"; later 90000; : > "$T/records"; rround
grep -q '^logger.*fstrim' "$T/calls" && fail "a trim that works: logged"
[ -s "$T/records" ] && fail "a trim that works: recorded"
touch "$T/fstrim-fails"; later 90000; rround
grep -q '^logger -t console .*fstrim' "$T/calls" || fail "a failure after a success: not logged"
rm "$T/fstrim-fails"
# At the lowest priority.
forget; rround
grep -q '^nice -n 19$' "$T/calls" && grep -q '^ionice -c3$' "$T/calls" || fail "a trim not at low priority: $(cat "$T/calls")"

# A trim that does not end holds nothing up for long: it is stopped, which is logged once.
# slow: a round in the background whose trim runs on; returns once it does.
slow() {
    rm -f "$T/fstrim-sleeping"; : > "$T/fstrim-sleeps"
    rround & slowround=$!
    n=0
    while [ ! -s "$T/fstrim-sleeping" ] && [ $n -lt 200 ]; do sleep 0.05; n=$((n + 1)); done
    [ -s "$T/fstrim-sleeping" ] || fail "no trim under way"
}
# ran_on: the slow trim still runs. over: its round, and it, ended.
ran_on() { kill -0 "$(cat "$T/fstrim-sleeping")" 2> /dev/null; }
over() { rm -f "$T/fstrim-sleeps" "$T/fstrim-stubborn"; wait "$slowround"; }
stopped() { grep -c '^logger -t console .*fstrim.*was stopped' "$T/calls"; }
took() { t0=$(date +%s); "$@"; echo $(($(date +%s) - t0)) > "$T/took"; }
# Service stop, eject, reboot (recovery-stop): 10 s, then the trim is stopped.
forget; slow
took rround recovery-stop; d=$(cat "$T/took")
[ "$d" -ge 8 ] && [ "$d" -le 13 ] || fail "recovery-stop waited $d s for a trim, not about 10"
ran_on && fail "recovery-stop: the trim not stopped"
[ "$(stopped)" = 1 ] || fail "recovery-stop: the stopped trim logged $(stopped) times: $(cat "$T/calls")"
grep -q "^umount $S$" "$T/calls" || fail "recovery-stop after a stopped trim: not unmounted"
grep -q 'could not be trimmed' "$T/calls" && fail "a stopped trim taken for a failed one"
over
[ -e "$T/run/fstrim.store.failed" ] && fail "a stopped trim counted as a failure"
rround
# The store turned off: the round does not wait.
forget; slow
renv ENABLED=0 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1
took rround; d=$(cat "$T/took")
[ "$d" -le 4 ] || fail "the store turned off during a trim: the round took $d s"
ran_on && fail "the store turned off: the trim not stopped"
[ "$(stopped)" = 1 ] || fail "the store turned off: logged $(stopped) times: $(cat "$T/calls")"
grep -q "^umount $S$" "$T/calls" || fail "the store turned off during a trim: not unmounted"
over
renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
# The card's trim does not hold the store: turning it off leaves that trim alone. Eject waits
# for it its time and then ends it, a trim that takes no TERM too; the job goes on to nothing.
printf '%s\n' "/dev/null $RC ext4 rw 0 0" "/dev/sda2 $T/statemnt ext4 rw 0 0" >> "$T/rmounts"
mkdir -p "$T/rsys/null/queue" "$T/rsys/sda/queue" "$T/rsys/sda/sda2" "$T/statemnt"
echo 512 > "$T/rsys/null/queue/discard_max_bytes"; echo 512 > "$T/rsys/sda/queue/discard_max_bytes"
forget; echo "$((RNOW + 60))" > "$T/run/fstrim.store.at"; : > "$T/fstrim-stubborn"; slow
renv ENABLED=0 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1
took rround; d=$(cat "$T/took")
[ "$d" -le 4 ] && ran_on || fail "the store turned off during the card's trim: $d s, or the trim stopped"
grep -q "^umount $S$" "$T/calls" || fail "the store turned off during the card's trim: not unmounted"
export CON_NG_TRIM_WAIT=2
took rround recovery-stop; d=$(cat "$T/took")
unset CON_NG_TRIM_WAIT
[ "$d" -le 5 ] || fail "eject with a trim that takes no TERM: $d s"
sleep 0.3; ran_on && fail "eject: the card's trim that takes no TERM still runs"
[ "$(stopped)" = 1 ] || fail "eject: logged $(stopped) times: $(cat "$T/calls")"
over
grep -q "^fstrim $T/statemnt$" "$T/calls" && fail "after a stopped trim, the job went on to the next"
: > "$T/rmounts"
renv ENABLED=1 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround

# Weekly: the log card's file system and the settings partition, only where the device takes
# discards (a partition's device is its disk's). /dev/null stands for the card's disk (the
# log card's device must exist).
renv ENABLED=0 CAP_MIB=16 'IFACES="eth0"' SLOW=1 UPLOAD=1 SFTP=1; rround
mkdir -p "$T/rsys/null/queue" "$T/rsys/sda/queue" "$T/rsys/sda/sda2" "$T/statemnt"
echo 2147450880 > "$T/rsys/null/queue/discard_max_bytes"; echo 0 > "$T/rsys/sda/queue/discard_max_bytes"
mounts2() { printf '%s\n' "/dev/root / squashfs ro,relatime 0 0" "/dev/null $RC ext4 ${1:-rw},noatime 0 0" \
    "/dev/sda2 $T/statemnt ${2:-ext4} rw,sync 0 0" > "$T/rmounts"; }
nodiscard() { grep -c '^logger -t console .*does not support TRIM' "$T/calls"; }
mounts2; forget; rround
[ "$(trims "$RC")" = 1 ] && [ "$(trims)" = 1 ] || fail "weekly: the card alone was to be trimmed: $(grep fstrim "$T/calls")"
[ "$(nodiscard)" = 1 ] && grep -q '^logger .*/dev/sda2.*does not support TRIM' "$T/calls" || fail "weekly: no discard not logged: $(grep logger "$T/calls")"
rround; [ "$(trims)" = 0 ] && [ "$(nodiscard)" = 0 ] || fail "weekly: run or logged again a minute later"
later 600000; rround; [ "$(trims)" = 0 ] || fail "weekly: run within the week"
later 10000; rround
[ "$(trims "$RC")" = 1 ] && [ "$(trims)" = 1 ] || fail "weekly: not run after a week: $(grep fstrim "$T/calls")"
[ "$(nodiscard)" = 0 ] || fail "weekly: no discard logged twice"
# The settings partition takes discards: trimmed, by its disk's word.
echo 512 > "$T/rsys/sda/queue/discard_max_bytes"; forget; rround
[ "$(trims "$RC")" = 1 ] && [ "$(trims "$T/statemnt")" = 1 ] && [ "$(trims)" = 2 ] || fail "weekly: both: $(grep fstrim "$T/calls")"
mounts2 ro squashfs; forget; rround
[ "$(trims)" = 0 ] || fail "weekly: a read-only or SquashFS file system trimmed: $(grep fstrim "$T/calls")"
mounts2; forget; : > "$T/run/console.stopped"; rround
[ "$(trims)" = 0 ] || fail "weekly: trimmed with the service stopped"
rm "$T/run/console.stopped"
# The card pulled (its disk gone from sysfs): let go, and not trimmed.
forget; mv "$T/rsys/null" "$T/null.away"; rround
grep -q "^fstrim $RC$" "$T/calls" && fail "weekly: a card that is going trimmed"
mv "$T/null.away" "$T/rsys/null"; rm -f "$T/run/console-sync.card"; mounts2 # the release unmounted it
forget; touch "$T/fstrim-fails"; : > "$T/records"; rround
[ "$(grep -c '^logger -t console .*fstrim' "$T/calls")" = 2 ] || fail "weekly failures: not logged: $(grep logger "$T/calls")"
later 700000; rround; grep -q '^logger -t console .*fstrim' "$T/calls" && fail "weekly failures: logged again"
rm "$T/fstrim-fails"
: > "$T/rmounts"
kill "$sshd" 2> /dev/null

# update: the service's request (a file in its own run-time folder) starts root's helper, once.
round; sleep 0.3
grep -q 'update-helper' "$T/calls" && fail "update: the helper started with nothing asked"
mkdir -p "$T/run/console"; : > "$T/run/console/update.request"; round; sleep 0.3
[ "$(grep -c '^consoled update-helper$' "$T/calls")" = 1 ] || fail "update: the helper not started once: $(grep update-helper "$T/calls")"
[ -e "$T/run/console/update.request" ] && fail "update: the request is still there"
round; sleep 0.3
grep -q 'update-helper' "$T/calls" && fail "update: the helper started again"

# power: the web page's restart or shutdown: con-power looks at it, once, out of the service's folder.
printf '#!/bin/sh\necho "power $* $(cat "%s/run/power.asked")" >> "%s/calls"\n' "$T" "$T" > "$T/bin/power"; chmod +x "$T/bin/power"
export CON_NG_POWER="$T/bin/power"
echo "ID restart" > "$T/run/console/power.request"; round; sleep 0.3
[ "$(grep '^power' "$T/calls")" = "power asked ID restart" ] || fail "power: con-power not started once: $(grep power "$T/calls")"
[ -e "$T/run/console/power.request" ] && fail "power: the request is still there"
ln -s /etc/passwd "$T/run/console/power.request"; round; sleep 0.3
grep -q '^power' "$T/calls" && fail "power: a link taken for a request"
rm -f "$T/run/console/power.request"

# alive: syslogd, klogd, sshd and inetd are started again when they have ended (killed, crashed: the pid
# file is still there, or, inetd's, S70console's note), each not more often than every 30 s; one that
# runs is let be, and so is one that was stopped (no pid file, no note).
A=$T/alive; mkdir -p "$A/proc" "$A/run/net"
printf 'IP\n' | sed 's/IP/192.0.2.9:514/' > "$A/run/net/syslog"; echo 192.0.2.9:514 > "$A/run/syslog.target"
alive() { # at NOW, a round in a state of its own; AGAIN: what it started
    : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$A/state" CON_NG_RUN="$A/run" CON_NG_PROC="$A/proc" CON_NG_CARD_MNT="$A/card" \
        CON_NG_SSHD_PID="$A/sshd.pid" CON_NG_SYSLOGD_PID="$A/syslogd.pid" CON_NG_KLOGD_PID="$A/klogd.pid" CON_NG_NOW="$1" CON_NG_SYNC_ONCE=1 sh "$sync" > /dev/null 2>&1
    AGAIN=$(sed -n 's/^start-stop-daemon --start .*syslogd.*/syslogd/p; s/^S50sshd again$/sshd/p; s/^S02klogd start$/klogd/p; s/^inetd .*/inetd/p' "$T/calls" | tr '\n' ' ')
}
runs() { mkdir -p "$A/proc/$1"; echo "$2" > "$A/proc/$1/comm"; echo "$1" > "$A/$2.pid"; }
mkdir -p "$A/state"
alive 100; [ -z "$AGAIN" ] || fail "alive: nothing was ever started: $AGAIN"
runs 501 syslogd; runs 505 klogd; runs 502 sshd; runs 503 inetd; echo 503 > "$T/inetd-runs"; : > "$A/run/inetd.started"
alive 102; [ -z "$AGAIN" ] || fail "alive: running ones were started again: $AGAIN"
rm -r "$A/proc/501" "$A/proc/505" "$A/proc/502" "$A/proc/503"; : > "$T/inetd-runs"
alive 104; [ "$AGAIN" = "syslogd klogd sshd inetd " ] || fail "alive: ended ones: '$AGAIN' started again: $(cat "$T/calls")"
grep -q "^start-stop-daemon --start .*--pidfile $A/syslogd.pid .*-- -n -L -R 192.0.2.9:514$" "$T/calls" || fail "alive: syslogd without its server: $(cat "$T/calls")"
grep -q "^inetd -R 600 $A/run/inetd.conf$" "$T/calls" || fail "alive: inetd's command: $(cat "$T/calls")"
[ "$(grep -c '^logger -t console .* had ended: started again' "$T/calls")" = 4 ] || fail "alive: not logged: $(cat "$T/calls")"
alive 133; [ -z "$AGAIN" ] || fail "alive: tried again within 30 s: $AGAIN"
mkdir -p "$A/proc/502"; echo other > "$A/proc/502/comm" # the pid has another program now
alive 134; [ "$AGAIN" = "syslogd klogd sshd inetd " ] || fail "alive: after 30 s: '$AGAIN'"
printf '#!/bin/sh\necho "S50sshd $*" >> "%s/calls"\n[ ! -e "%s/s50-fails" ]\n' "$T" "$T" > "$T/bin/S50sshd"
: > "$T/s50-fails"
alive 170; [ "$AGAIN" = "syslogd klogd sshd inetd " ] || fail "alive: S50sshd again fails: '$AGAIN'"
grep -q 'sshd had ended: started again' "$T/calls" && fail "alive: said that sshd was started, and it was not"
alive 199; [ -z "$AGAIN" ] || fail "alive: S50sshd again fails: tried within 30 s: $AGAIN"
rm "$T/s50-fails"
rm "$A/syslogd.pid" "$A/klogd.pid" "$A/sshd.pid" "$A/run/inetd.started"
alive 200; [ -z "$AGAIN" ] || fail "alive: stopped ones were started again: $AGAIN"
# A damaged note of the last time does not end the round.
echo 502 > "$A/sshd.pid"; echo x > "$A/run/sshd.again"
alive 300; [ "$AGAIN" = "sshd " ] || fail "alive: a damaged note: '$AGAIN'"
# sshd gone without a pid file while it is wanted (S50sshd's note): it took the file away to read its
# settings again and failed. Started again after 5 s, by the loop itself, once in 30 s; one that is
# back in time, or was stopped (no note), is let be.
lost() { # SECONDS: the loop for so long, by the real clock
    rm -f "$A/run/console.stopped" "$A/run/sshd.again"; : > "$T/calls"
    PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$A/state" CON_NG_RUN="$A/run" CON_NG_PROC="$A/proc" CON_NG_CARD_MNT="$A/card" \
        CON_NG_SSHD_PID="$A/sshd.pid" CON_NG_SYSLOGD_PID="$A/none" CON_NG_KLOGD_PID="$A/none" sh "$sync" > /dev/null 2>&1 &
    p=$!; sleep "$1"
}
lost_end() { : > "$A/run/console.stopped"; wait $p; LOST=$(grep -c '^S50sshd again$' "$T/calls"); }
rm -f "$A/sshd.pid"; : > "$A/run/sshd.started"
lost 20; lost_end; [ "$LOST" = 1 ] || fail "alive: sshd lost at a HUP: started $LOST times"
lost 3; runs 506 sshd; sleep 9; lost_end; [ "$LOST" = 0 ] || fail "alive: a sshd that reads its settings again was started a second time"
rm -f "$A/sshd.pid" "$A/run/sshd.started"
lost 12; lost_end; [ "$LOST" = 0 ] || fail "alive: a sshd stopped on purpose was started again"
# The loop, once the console service is stopped, starts nothing.
runs 504 none; echo 504 > "$A/sshd.pid"; : > "$A/run/console.stopped"; : > "$T/calls"
PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$A/state" CON_NG_RUN="$A/run" CON_NG_PROC="$A/proc" CON_NG_CARD_MNT="$A/card" \
    CON_NG_SSHD_PID="$A/sshd.pid" CON_NG_NOW=400 timeout 20 sh "$sync" > /dev/null 2>&1 || fail "alive: the loop does not end when it is stopped"
grep -q '^S50sshd' "$T/calls" && fail "alive: sshd started with the console service stopped"

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
