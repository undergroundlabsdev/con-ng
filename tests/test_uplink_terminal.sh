#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Whoever has taken con-uplink's account over must not get hold of the terminal of an
# administrator who runs con-mothership, or who starts the service: a false password prompt
# there gives root. Both makes' con-mothership, with a program in con-uplink's place that tries;
# then the daemon and the service's runner, started from a terminal. And the runner, killed,
# comes again.
#
#   sudo tests/test_uplink_terminal.sh C
#
# C is a console-c build directory of this machine without the sanitizers. As root, on the
# build VM, in namespaces of its own; it opens no network socket.
set -u
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "FAIL: run it as root"; exit 1; }
if [ "${IN_NS:-}" != yes ]; then
    IN_NS=yes exec unshare --mount --pid --fork --kill-child --mount-proc --net --propagation private sh "$0" "$@"
fi
c=$(cd "${1:?the C programs}" && pwd)
W=$(mktemp -d); chmod 755 "$W"
trap 'case "$W" in "${TMPDIR:-/tmp}"/tmp.*) rm -rf "$W" ;; esac' EXIT
bad=0
ok() { echo "ok: $*"; }
fail() { echo "FAIL: $*"; bad=$((bad + 1)); }
till() { n=$(($1 * 10)); shift; while ! "$@" > /dev/null 2>&1; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done; }
printf 'root:x:0:0:root:/root:/bin/sh\nconsoled:x:101:102::/:/bin/false\nuplink:x:104:104::/:/bin/false\n' > "$W/passwd"
printf 'root:x:0:\nconsole:x:102:\nuplink:x:104:\n' > "$W/group"
mount --bind "$W/passwd" /etc/passwd && mount --bind "$W/group" /etc/group || exit 1
mkdir -m 1777 "$W/said"; mkdir -p "$W/bin" "$W/state" "$W/run/mothership" "$W/run/uplink"
cp "$here/uplink_terminal.py" "$W/t.py"
printf '#!/bin/sh\nexec python3 -I "%s/t.py" taken "%s/said/got" "$@"\n' "$W" "$W" > "$W/bin/con-uplink"
printf '#!/bin/sh\ncat > /dev/null 2>&1 < /dev/null\nexit 0\n' > "$W/bin/consoled"
printf '#!/bin/sh\nexit 0\n' > "$W/bin/s70"
chmod 755 "$W/bin"/* "$W/t.py"
shell() { python3 -I "$W/t.py" shell "$@"; }
said() { till 10 test -s "$W/said/got"; cat "$W/said/got" 2> /dev/null; }
clean() { pkill -KILL -u uplink; rm -f "$W/said/got"; }

for make in con-ng opengear-im42xx; do
    cm=$here/../br-external/board/$make/rootfs-overlay/usr/sbin/con-mothership
    cm() { # SENT ARGS...: on a terminal
        sent=$1; shift
        CON_NG_TEST_SECRET=x CON_NG_STATE_DIR="$W/state" CON_NG_UPLINK_DIR="$W/uplink" CON_NG_CONSOLED="$W/bin/consoled" CON_NG_UPLINK="$W/bin/con-uplink" \
            CON_NG_S70="$W/bin/s70" CON_NG_RUN="$W/run" CON_NG_UPLINK_FILES="$c/uplink-files" CON_NG_UPLINK_DATA=512 shell "$sent" sh "$cm" "$@"
    }
    echo '{}' > "$W/state/mothership.json"; : > "$W/state/mothership-joined"
    for what in "status" "internet on" "address m.example" "join m.example unit-1 - AB:CD"; do
        clean
        # shellcheck disable=SC2086
        case $what in join*) out=$(cm s3cret-code $what) ;; *) out=$(cm - $what) ;; esac
        got=$(said)
        case "$got" in "uid 104 "*" $what"*) ;; *) fail "$make: $what: con-uplink's place: $got; $out" ;; esac
        printf '%s\n' "$got" | grep -q "TERMINAL\|OPEN" && fail "$make: $what: the account has hold of the terminal: $(printf '%s\n' "$got" | grep "TERMINAL\|OPEN" | tr '\n' ' ')"
        case "$out" in *"its answer"*) ;; *) fail "$make: $what: the answer is not shown: $out" ;; esac
        case "$out" in *"its error"*) ;; *) fail "$make: $what: the error is not shown: $out" ;; esac
        [ -z "$(printf '%s' "$out" | LC_ALL=C tr -d '\t\n\r -~')" ] && case "$out" in *"its answer ?]0;title??31m ? ? ? ? ? end"*) true ;; *) false ;; esac ||
            fail "$make: $what: more than plain letters reaches the terminal: $(printf '%s' "$out" | LC_ALL=C cat -v)"
        printf '%s\n' "$got" | grep -q ENVIRONMENT && fail "$make: $what: the account gets the administrator's environment"
        case $what in
        join*)
            printf '%s\n' "$got" | grep -qx "input b's3cret-code.n'" || fail "$make: join: the code did not arrive: $got"
            case "$out" in *"[echo off]"*) ;; *) fail "$make: join: the code was shown: $out" ;; esac
            case "$out" in *s3cret*) fail "$make: join: the code is on the screen" ;; esac ;;
        *) printf '%s\n' "$got" | grep -qx "input b''" || fail "$make: $what: it was given an input: $got" ;;
        esac
    done
    # At the prompt: Ctrl-C and Ctrl-\ end it, Ctrl-Z does nothing; the terminal shows what is typed.
    for key in '^C' '^\'; do
        clean; out=$(cm "$key" join m.example unit-1 - AB:CD)
        case "$out" in *"[echo off]"*"[job over] [echo is on]"*) ;; *) fail "$make: $key at the prompt: $out" ;; esac
        [ ! -e "$W/said/got" ] || fail "$make: $key at the prompt, and con-uplink was run"
    done
    clean; out=$(cm '^Z' join m.example unit-1 - AB:CD)
    case "$out" in *"[job over] [echo is on]"*) said | grep -q typed-later ;; *) false ;; esac || fail "$make: Ctrl-Z at the prompt: $out"
    clean; cm - internet fail | grep -q '\[exit 7\]' || fail "$make: the program's failure is not the command's"
    clean; printf 'from-a-pipe\n' | CON_NG_STATE_DIR="$W/state" CON_NG_UPLINK_DIR="$W/uplink" CON_NG_CONSOLED="$W/bin/consoled" CON_NG_UPLINK="$W/bin/con-uplink" \
        CON_NG_S70="$W/bin/s70" CON_NG_RUN="$W/run" CON_NG_UPLINK_FILES="$c/uplink-files" CON_NG_UPLINK_DATA=512 sh "$cm" join m.example unit-1 - AB:CD > /dev/null 2>&1
    said | grep -q "from-a-pipe" || fail "$make: join: a code from a pipe: $(said)"
    [ $bad = 0 ] && ok "$make: con-mothership gives con-uplink's account nothing of the terminal; the code is asked for, unseen, and arrives"
done

# ---- a signal while a pipe that says nothing is read ----
mkfifo "$W/silent"
for sig in TERM INT QUIT HUP; do
    python3 -I - "$W/silent" "$sig" "$c/uplink-files" -prompt "code: " ask 512 64 "$W/bin/con-uplink" << 'EOF' || fail "ask, reading a silent pipe, is not ended by SIG$sig"
import os, signal, subprocess, sys, time
f = os.open(sys.argv[1], os.O_RDWR)
p = subprocess.Popen(sys.argv[3:], stdin=f, preexec_fn=lambda: signal.signal(signal.SIGQUIT, signal.SIG_DFL))
time.sleep(0.5); p.send_signal(getattr(signal, "SIG" + sys.argv[2]))
try: sys.exit(0 if p.wait(5) > 128 else 1)
except subprocess.TimeoutExpired: p.kill(); sys.exit(1)
EOF
done

# ---- the daemon, started by hand from a terminal ----
clean; CON_NG_TEST_SECRET=x shell - "$c/uplink-files" run 512 64 "$W/bin/con-uplink" > /dev/null
said | grep "TERMINAL\|OPEN\|ENVIRONMENT" && fail "run: the daemon has hold of the terminal"
clean
cat > "$W/daemon.py" << 'EOF'
import os, subprocess, sys, time
p = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)
print("tty_nr", open("/proc/%d/stat" % p.pid).read().rsplit(")", 1)[1].split()[4], "uid", os.stat("/proc/%d" % p.pid).st_uid)
p.kill()
EOF
install -d -o uplink -g console -m 0710 "$W/uplink"; chown uplink "$W/run/uplink"
out=$(shell - python3 -I "$W/daemon.py" "$c/con-uplink" -state "$W/uplink" -status "$W/run/uplink/uplink.json" -user uplink)
case "$out" in *"tty_nr 0 "*) ok "a con-uplink started from a terminal has none" ;; *) fail "con-uplink started from a terminal: $out" ;; esac

# ---- the SLC's runner: started from a terminal, killed by its account, its service ended ----
cat > "$W/service.py" << 'EOF'
import os, socket, struct, subprocess, sys, time
W, files = sys.argv[1:3]
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
a = socket.socket(fileno=__import__('fcntl').fcntl(a.detach(), 1030, 10)) # (F_DUPFD_CLOEXEC: out of the way of 3)
if b.fileno() != 3: os.dup2(b.fileno(), 3); 
os.set_inheritable(3, True)
if b.fileno() != 3: b.close()
else: b.detach()
p = subprocess.Popen([files, "serve", "512", "64"], close_fds=False)
os.close(3); a.settimeout(20)
assert a.recv(4) == b"\0\0\0\0"
def runner():
    for d in os.listdir("/proc"):
        try:
            if d.isdigit() and os.stat("/proc/" + d).st_uid == 104 and b" serve " in open("/proc/%s/cmdline" % d, "rb").read().replace(b"\0", b" "): return int(d)
        except OSError: pass
    return 0
def tty(pid): return open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[4]
def asuplink(sig, pid): return subprocess.call(["setpriv", "--reuid", "104", "--regid", "104", "--clear-groups", "kill", sig, str(pid)])
def ask(n):
    r, w = os.pipe(); i, j = os.pipe()
    socket.send_fds(a, [struct.pack("=I", n) + b"/bin/echo\0hello\0"], [i, w]); os.close(w); os.close(i); os.close(j)
    return os.read(r, 100)
r = runner(); print("runner", r > 0, "ttys", tty(r), tty(p.pid))
print("runs", ask(1)); a.recv(12)
began = time.time()
for k in (1, 2, 3):
    asuplink("-KILL", r)
    assert a.recv(4) == b"\0\0\0\0"
    n = runner(); assert n and n != r; r = n
print("again after three kills, in", "a while" if 5 <= time.time() - began <= 15 else "%.1f s" % (time.time() - began))
print("runs", ask(2)); a.recv(12)
subprocess.call([files, "end", "leave"]); print("spared by a leave", runner() == r)
subprocess.call([files, "end", "others"]); print("spared by others", runner() == r)
subprocess.call([files, "end", "runner"]); print("spared while its service is there", runner() == r)
r1, w1 = os.pipe(); i1, j1 = os.pipe()
socket.send_fds(a, [struct.pack("=I", 3) + b"/bin/sleep\0" b"271\0"], [i1, w1]); time.sleep(0.5)
def sleeper(): return subprocess.call(["pgrep", "-u", "uplink", "-fx", "/bin/sleep 271"], stdout=subprocess.DEVNULL) == 0
assert sleeper()
asuplink("-STOP", r); a.close()
p.wait(5); time.sleep(0.2); print("gone with its service, stopped or not", runner() == 0, "its command too", not sleeper())
EOF
out=$(shell - python3 -I "$W/service.py" "$W" "$c/uplink-files" | tr -d '\r')
want="runner True ttys 0 0
runs b'hello\\n'
again after three kills, in a while
runs b'hello\\n'
spared by a leave True
spared by others True
spared while its service is there True
gone with its service, stopped or not True its command too True
[exit 0]"
[ "$out" = "$want" ] && ok "the runner: no terminal; killed, it comes again, not at once; it ends with its service" || fail "the runner: $out"
[ $bad = 0 ] && echo "test_uplink_terminal: all passed" || { echo "test_uplink_terminal: $bad failure(s)"; exit 1; }
