#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# While syslogd hangs, whoever writes to it goes on: an image's own sshd, login and logger (run by
# qemu, in a copy of the image of their own), with its libc as our patch makes it (patches/musl).
# syslogd is stopped (SIGSTOP) and its socket full. Then another syslogd takes the socket's name while the
# old one is still there, as one that cannot be killed is: what goes on writing finds the new one. At
# last console-sync's watch (syslogd-watch, log-ask) finds one that hangs and starts another.
#
#   test_log_hangs.sh TARGET [LIBC]     TARGET an image's target directory; LIBC another libc.so for it
#
# As root (sshd changes accounts), in namespaces of its own; needs binfmt's qemu, ssh and python3. No
# start script is run.
set -eu
[ $# -ge 1 ] || { echo "usage: $0 TARGET [LIBC]" >&2; exit 2; }
if [ -z "${LOG_HANGS_INSIDE:-}" ]; then
    [ "$(id -u)" = 0 ] || { echo "SKIP: not root"; exit 0; }
    LOG_HANGS_INSIDE=1 exec unshare -mnpf --kill-child --mount-proc sh "$0" "$@"
fi
target=$1 libc=${2:-}
work=$(mktemp -d)
mount -t tmpfs -o mode=0755 tmpfs "$work"
trap 'cd /; umount -l "$work"; rmdir "$work"' EXIT
R=$work/r
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir "$R"
(cd "$target" && tar -c --exclude=./lib/firmware --exclude=./lib/modules --exclude=./dev --exclude=./usr/share .) | tar -x --no-same-owner -C "$R"
[ -z "$libc" ] || install -m 0755 "$libc" "$R/lib/libc.so"
chroot "$R" /bin/true 2> /dev/null || { echo "SKIP: the image's programs do not run here (no qemu in binfmt)"; exit 0; }
mkdir -p "$R/dev/pts" "$R/proc" "$R/run" "$R/var/empty" "$R/root/.ssh" "$R/etc/pam.d"
mount --bind /proc "$R/proc"
mount -t devpts -o ptmxmode=666,newinstance devpts "$R/dev/pts"
for d in null zero urandom random tty; do : > "$R/dev/$d"; mount --bind "/dev/$d" "$R/dev/$d"; done
chmod 1777 "$R/tmp"; chmod 700 "$R/root" "$R/root/.ssh" "$R/var/empty"
# The accounts, and PAM's file for sshd, are the test's: the image asks the console service.
rm -f "$R/etc/passwd" "$R/etc/group" "$R/etc/shadow"
printf 'root:x:0:0:root:/root:/bin/sh\nsshd:x:74:74::/var/empty:/bin/false\nnobody:x:65534:65534::/:/bin/false\n' > "$R/etc/passwd"
printf 'root:x:0:\nsshd:x:74:\nnobody:x:65534:\n' > "$R/etc/group"
printf 'root:%s:20000:0:99999:7:::\nsshd:*:20000::::::\n' "$(openssl passwd -6 word)" > "$R/etc/shadow"; chmod 600 "$R/etc/shadow"
printf 'auth required pam_unix.so\naccount required pam_unix.so\nsession required pam_unix.so\n' | tee "$R/etc/pam.d/login" > "$R/etc/pam.d/sshd"
rm -f "$R/etc/securetty" "$R/etc/nologin"
# qemu has no seccomp filters, which sshd's part before the login wants: that call does nothing here.
cc=$(ls "$target"/../host/bin/*-linux-gcc | head -n 1)
printf '#include <stdarg.h>\n#include <unistd.h>\n#include <sys/syscall.h>\nint prctl(int o, ...)\n{\n\tva_list a;\n\tva_start(a, o);\n\tlong b = va_arg(a, long), c = va_arg(a, long), d = va_arg(a, long), e = va_arg(a, long);\n\tva_end(a);\n\treturn o == 22 ? 0 : (int)syscall(SYS_prctl, o, b, c, d, e);\n}\n' > "$work/noseccomp.c"
"$cc" -shared -fPIC -o "$R/lib/noseccomp.so" "$work/noseccomp.c"
printf '#!/bin/sh\nLD_PRELOAD=/lib/noseccomp.so exec /usr/libexec/sshd-auth "$@"\n' > "$R/usr/libexec/sshd-auth-here"
chmod 755 "$R/usr/libexec/sshd-auth-here"
ssh-keygen -q -t ed25519 -N '' -f "$work/host"; ssh-keygen -q -t ed25519 -N '' -f "$work/id"
install -m 600 "$work/host" "$R/host"; install -m 600 "$work/id.pub" "$R/root/.ssh/authorized_keys"
printf 'HostKey /host\nUsePAM yes\nPasswordAuthentication no\nPidFile none\nPermitRootLogin yes\nSshdAuthPath /usr/libexec/sshd-auth-here\n' > "$R/sshd_config"

LIMIT=8 # seconds until a login must be through: nothing here takes long by itself
took=0
clock() { cut -d ' ' -f 1 /proc/uptime; }
# timed NAME LIMIT COMMAND...: it ends well within LIMIT seconds.
timed() {
    name=$1 limit=$2; shift 2
    from=$(clock)
    rc=0; timeout -k 1 "$limit" "$@" > "$work/out" 2>&1 < /dev/null || rc=$?
    took=$(echo "$from $(clock)" | awk '{ printf "%.1f", $2 - $1 }')
    [ $rc = 0 ] || { fail "$name: rc $rc after $took s: $(tail -n 3 "$work/out" | cut -c1-300)"; return 0; }
    echo "   $name: $took s"
}
cat > "$work/ssh_in" << E2
#!/bin/sh
exec ssh -F none -i "$work/id" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o "ProxyCommand=chroot $R /usr/sbin/sshd -i -f /sshd_config" root@unit true
E2
# login at a terminal, as getty starts it at the serial console
cat > "$work/login_in" << 'PY'
import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.chroot(sys.argv[1]); os.chdir("/")
    os.execve("/bin/login", ["login", "root"], {"TERM": "vt100", "PATH": "/bin:/sbin:/usr/bin:/usr/sbin"})
got, sent = b"", 0
while b"through-it" not in got.replace(b"echo through", b""):
    try:
        got += os.read(fd, 1000)
    except OSError:
        sys.exit("login ended: %r" % got)
    if sent == 0 and b"assword" in got:
        os.write(fd, b"word\n"); sent = 1
    if sent == 1 and got.rstrip(b" ").endswith((b"#", b"$")):
        os.write(fd, b"echo through-$(echo it)\n"); sent = 2
PY
cat > "$work/fill" << 'PY'
import socket, sys
cs, sent = [], 1
while sent: # each sender has a limit of its own: until a new one can send nothing
    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    c.connect(sys.argv[1]); c.setblocking(False); cs.append(c); sent = 0
    try:
        while True:
            c.send(b"<14>Jan  1 00:00:00 test: filler"); sent += 1
    except BlockingIOError:
        pass
PY
chmod +x "$work/ssh_in"
cat > "$work/piped" << E2
#!/bin/sh
# a service that said more than a pipe holds, and has ended: what starts it again waits for logger
{ i=0; while [ \$i -lt 1500 ]; do echo "a line of the service, as long as such lines are, number \$i"; i=\$((i + 1)); done; } | chroot "$R" /usr/bin/logger -t service
E2
chmod +x "$work/piped"
logged() { grep -q "$1" "$R/var/log/$2"; }
until_() { n=$(($1 * 10)); shift; until "$@" 2> /dev/null; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done; }

chroot "$R" /sbin/syslogd -n -O /var/log/messages -s 0 &
one=$!
until_ 20 test -S "$R/dev/log" || { echo "FAIL: no syslogd"; exit 1; }
echo "syslogd as it should be:"
timed "SSH login" $LIMIT "$work/ssh_in"
timed "login" $LIMIT python3 -I "$work/login_in" "$R"
until_ 5 logged "Accepted publickey" messages || fail "sshd's words are not logged"
until_ 5 logged "login" messages || fail "login's words are not logged"

# One that writes through all of it, on one connection.
mkfifo "$work/long"
chroot "$R" /usr/bin/logger -t long < "$work/long" &
exec 5> "$work/long"
echo "before" >&5
until_ 5 logged "long: before" messages || fail "the long one's first line"

kill -STOP $one
python3 -I "$work/fill" "$R/dev/log"
echo "syslogd stopped, its socket full:"
timed "SSH login" $LIMIT "$work/ssh_in"
timed "login" $LIMIT python3 -I "$work/login_in" "$R"
timed "logger" $LIMIT chroot "$R" /usr/bin/logger -t test "one line"
timed "service | logger" $LIMIT "$work/piped"
echo "lost" >&5; sleep 2; echo "lost too" >&5
# A program with a timer's signals (sshd's listener has its children's), which forks later.
cat > "$work/forks.c" << 'C'
#include <signal.h>
#include <stdio.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
static void tick(int s) { (void)s; }
int main(void)
{
	struct sigaction a = {.sa_handler = tick, .sa_flags = SA_RESTART};
	struct itimerval every = {{0, 300000}, {0, 300000}}, none = {{0, 0}, {0, 0}};
	struct timespec t, u;
	sigaction(SIGALRM, &a, NULL);
	openlog("forks", 0, LOG_USER);
	setitimer(ITIMER_REAL, &every, NULL);
	clock_gettime(CLOCK_MONOTONIC, &t);
	for (int i = 0; i < 4; i++)
		syslog(LOG_NOTICE, "lost %d", i);
	clock_gettime(CLOCK_MONOTONIC, &u);
	setitimer(ITIMER_REAL, &none, NULL);
	FILE *f = fopen("/run/forks", "w");
	fprintf(f, "%ld\n", (long)((u.tv_sec - t.tv_sec) * 1000 + (u.tv_nsec - t.tv_nsec) / 1000000));
	fclose(f);
	while (access("/run/go", F_OK) != 0)
		usleep(100000);
	for (int i = 0; i < 2; i++)
		if (fork() == 0) {
			syslog(LOG_NOTICE, "child %d", i);
			_exit(0);
		}
	while (wait(NULL) > 0)
		;
	syslog(LOG_NOTICE, "parent");
	return 0;
}
C
"$cc" -O2 -o "$R/forks" "$work/forks.c"
chroot "$R" /forks &
until_ 8 test -s "$R/run/forks" && [ "$(cat "$R/run/forks")" -lt 1900 ] || fail "four lines with signals meanwhile: $(cat "$R/run/forks") ms"

# The old one stays, as one in state D would: another takes the name.
chroot "$R" /sbin/syslogd -n -O /var/log/new -s 0 &
until_ 20 sh -c 'chroot "$1" /usr/bin/logger -t test "it goes" && grep -q "it goes" "$1/var/log/new"' - "$R" || fail "the new syslogd takes nothing"
echo "another syslogd, the old one still there:"
timed "SSH login" $LIMIT "$work/ssh_in"
until_ 5 logged "Accepted publickey" new || fail "sshd's words do not come to the new syslogd"
echo "after" >&5
until_ 5 logged "long: after" new || fail "one that was writing all along does not find the new syslogd"
logged "long: 2 lines are missing here: the system's log took none" new || fail "its lost lines are not counted: $(grep long: "$R/var/log/new")"
exec 5>&-
: > "$R/run/go"
until_ 5 logged "forks: parent" new || fail "the program with children does not go on"
[ "$(grep "forks: " "$R/var/log/new" | sed 's/.*forks: //' | sort | tr '\n' ,)" = "4 lines are missing here: the system's log took none,child 0,child 1,parent," ] ||
    fail "the lost lines are to be counted once, whatever signals and children there are: $(grep forks: "$R/var/log/new")"

# The watch (console-sync's log_watch, by the image's ash): this one hangs too, and is told to end
# in the image's own way. Only the C program and the two scripts are the source tree's.
root=$(cd "$(dirname "$0")/.." && pwd)
if [ -e "$target/etc/init.d/S60lighttpd" ]; then make=opengear-im42xx; else make=con-ng; fi
lib=$root/br-external/board/$make/rootfs-overlay/usr/lib/con-ng
"$cc" -O2 -std=gnu11 -o "$R/ask" "$root/br-external/package/con-ng-pam/src/log/log-ask.c"
{
    echo 'RUN=/run SYSLOGD_PID=/run/syslogd.pid SSD=start-stop-daemon CON_NG_LOG_ASK=/ask NET=/run'
    echo '. /syslogd-watch'
    if [ $make = con-ng ]; then
        sed -n '/^syslog_apply() {/,/^}/p' "$lib/console-sync"
        echo 'syslogd_again() { syslog_apply /run/syslog again; }'
    else
        sed -n '/^syslog() {/,/^}/p' "$lib/net-apply"
        echo 'syslogd_again() { syslog again; }'
    fi
    echo 'now() { cut -d. -f1 /proc/uptime; }'
    echo 'while [ ! -e /run/stop ]; do log_watch; sleep 0.4; done'
} > "$R/watch"
cp "$lib/syslogd-watch" "$R/syslogd-watch"
two=$(pgrep -f 'syslogd -n -O /var/log/new' | tail -n 1)
echo "$two" > "$R/run/syslogd.pid"
chroot "$R" /bin/sh /watch &
sleep 3
[ "$(cat "$R/run/syslogd.pid")" = "$two" ] || fail "the watch ended a syslogd that takes lines"
rm -f "$R/var/log/messages"
kill -STOP "$two"
python3 -I "$work/fill" "$R/dev/log"
from=$(clock)
until_ 60 logged "ALERT syslogd hung: for at most [0-9]* s nothing was logged" messages || fail "the watch started no other syslogd"
echo "the watch: another syslogd after $(echo "$from $(clock)" | awk '{ printf "%.0f", $2 - $1 }') s: $(grep ALERT "$R/var/log/messages" | cut -d ' ' -f 5-)"
kill -0 "$two" 2> /dev/null && [ "$(cut -d ' ' -f 3 "/proc/$two/stat")" != Z ] && fail "the one that hung is still there"
timed "SSH login" $LIMIT "$work/ssh_in"
until_ 5 logged "Accepted publickey" messages || fail "sshd's words do not come to the watch's syslogd"
: > "$R/run/stop"
[ $failures = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
