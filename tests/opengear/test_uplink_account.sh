#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-uplink faces the network, and con-consoled's account is as good as root: what whoever
# takes con-uplink over can reach on the Opengear, and cannot. S70console itself starts both,
# for real, with the accounts of the image: a unit enrolled while both had one account is
# upgraded, every process of con-uplink's account has no other group, no capability and its
# limits, and a program in its place is refused the users, the TLS key, the AAA settings, the
# port logs, the ports, the policy, the other sockets, and con-consoled's process. Then the
# policy set by root (never root's file), the web UI's leave, a stop, con-reset.
#
#   sudo tests/opengear/test_uplink_account.sh C WEB
#
# C is a console-c build directory of this machine, without the sanitizers (the memory limit
# would stop them), WEB the web files. Run on the build VM, as root: everything is in mount,
# process and network namespaces of its own.
set -u
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "FAIL: run it as root"; exit 1; }
if [ "${IN_NS:-}" != yes ]; then
    IN_NS=yes exec unshare --mount --pid --fork --mount-proc --net --uts --ipc --propagation private sh "$0" "$@"
fi
c=$(cd "${1:?the C programs}" && pwd)
web=$(cd "${2:?the web files}" && pwd)
O=$here/../../br-external/board/opengear-im42xx/rootfs-overlay
W=$(mktemp -d)
chmod 755 "$W"
trap 'umount -l "$W/run/uplink" "$W/var" 2> /dev/null; case "$W" in "${TMPDIR:-/tmp}"/tmp.*) rm -rf "$W" ;; esac' EXIT
bad=0
ok() { echo "ok: $*"; }
fail() { echo "FAIL: $*"; bad=$((bad + 1)); }
till() { # SECONDS COMMAND...
    n=$(($1 * 10)); shift
    while ! "$@" > /dev/null 2>&1; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done
}
ip link set lo up

# ---- the image's accounts, for this namespace only ----
printf 'root:x:0:0:root:/root:/bin/sh\nconsoled:x:101:102::/:/bin/false\nuplink:x:104:104::/:/bin/false\nlighttpd:x:103:103::/:/bin/false\nbob:x:2000:102::/:/bin/sh\n' > "$W/passwd"
printf 'root:x:0:\ndialout:x:18:consoled\nconsole:x:102:\nlighttpd:x:103:\nuplink:x:104:\nwheel:x:10:root\n' > "$W/group"
printf 'root:*:::::::\nconsoled:*:::::::\nuplink:*:::::::\nlighttpd:*:::::::\n' > "$W/shadow"
mkdir "$W/ub" "$W/uw"; ln -s "$c/con-uplink" "$W/ub/con-uplink" # where the service looks for it
mount -t overlay -o "lowerdir=/usr/bin,upperdir=$W/ub,workdir=$W/uw" overlay /usr/bin || exit 1
mount --bind "$W/passwd" /etc/passwd && mount --bind "$W/group" /etc/group || exit 1
[ "$(id uplink)" = "uid=104(uplink) gid=104(uplink) groups=104(uplink)" ] || { echo "FAIL: the accounts are not in force: $(id uplink)"; exit 1; }

# ---- the unit: enrolled, with everything in the service's directory ----
S=$W/var/console U=$W/var/uplink L=$W/var/logs R=$W/run
mkdir -p "$W/var" "$W/tmp" "$W/shm"; chmod 1777 "$W/tmp" "$W/shm"
mount -t tmpfs -o size=2m tmpfs "$W/var" || exit 1 # as large as the settings' flash
mkdir -p "$R" "$W/bin" "$W/base" "$W/pt" "$W/dev" "$L/port-01"
install -d -o consoled -g console -m 0700 "$S"
P=$here/../../console-c/tests/fixtures/mship/pki
cp "$P/ca.pem" "$S/mothership-ca.pem"; cp "$P/unit-key.pem" "$S/mothership-key.pem"; cp "$P/unit.pem" "$S/mothership-cert.pem"
echo '{"address":"127.0.0.1:1","name":"unit-7"}' > "$S/mothership.json"
echo '{"ports":"none"}' > "$S/mothership-policy.json"
echo '{"secret":"radius"}' > "$S/aaa.json"; echo 'TLS KEY' > "$S/tls-key.pem"; echo '{}' > "$S/network.json"
echo 'login: root password: hunter2' > "$L/port-01/2026-12-23.log"
chown -R consoled:console "$S" "$L"; chmod 600 "$S"/*; chmod 750 "$L" "$L/port-01"; chmod 640 "$L/port-01"/*
cp "$W/passwd" "$W/group" "$W/shadow" "$W/base/"
python3 -I "$here/e2e_helper.py" ptys 2 "$W/pt" "$W/dev" 18 > "$W/pt.log" 2>&1 &
till 10 test -e "$W/dev/tty2" || { echo "FAIL: no ports: $(cat "$W/pt.log")"; exit 1; }
cat > "$W/bin/con-consoled" << EOF
#!/bin/sh
case " \$* " in *" -attach-socket "*) exec "$c/con-consoled" "\$@" ;; esac # S70console stop looks for it so
exec "$c/con-consoled" -accounts-base "$W/base" -root-hash "$W/root.hash" "\$@"
EOF
# console-sync's rounds are not wanted here: S70console uplink is called by this test
printf '#!/bin/sh\ncase "$1" in boot | bye) ;; *) exec sleep 1000 ;; esac\n' > "$W/bin/console-sync"
# root's tools as the unit has them: GNU rm does not go by path, BusyBox's does
for p in rm find du ls mv cp stat; do ln -s "$(command -v busybox)" "$W/bin/$p"; done
# Another program's large write, going on for minutes: whoever calls sync waits for it.
printf '#!/bin/sh\n[ ! -e "%s/busy" ] || sleep 60\n' "$W" > "$W/bin/sync"; : > "$W/busy"; chmod +x "$W/bin/sync"
# BusyBox's on the unit; con-reset empties the service's folders with it
printf '#!/bin/sh\nu=$1; shift\nexec setpriv --reuid "$u" --regid "$(id -g "$u")" --clear-groups "$@"\n' > "$W/bin/setuidgid"
for p in inetd s60 killall reboot; do printf '#!/bin/sh\nexit 0\n' > "$W/bin/$p"; done
printf '#!/bin/sh\nif [ $# -gt 2 ]; then echo "$*"; else cat; fi >> "%s/log"\n' "$W" > "$W/bin/logger"
printf '#!/bin/sh\ncase "$*" in *run/uplink) exec %s "$@" ;; esac\nexit 0\n' "$(command -v mountpoint)" > "$W/bin/mountpoint"
chmod +x "$W/bin"/*
env_="PATH=$W/bin:$PATH CON_NG_CONSOLED=$W/bin/con-consoled CON_NG_CONSOLE_SYNC=$W/bin/console-sync CON_NG_STATE_DIR=$S CON_NG_UPLINK_DIR=$U
    CON_NG_LOGS_DIR=$L CON_NG_RUN=$R CON_NG_INETD=$W/bin/inetd CON_NG_ACCOUNTS_MNT=$W/none CON_NG_KILLALL=$W/bin/killall
    CON_NG_CONSOLE=$W/console CON_NG_INETD_IMAGE=/dev/null CON_NG_PORTS=$W/dev/tty%d CON_NG_FIRST=1 CON_NG_S60=$W/bin/s60 CON_NG_WEB_FILES=$web
    CON_NG_UPLINK=$c/con-uplink CON_NG_REBOOT=$W/bin/reboot CON_NG_SSH_KEYDIR=$W/ssh CON_NG_ROOT_HASH=$W/root.hash
    CON_NG_NET_GOOD=$W/good CON_NG_SEED_DIR=$W/seed CON_NG_S70=$O/etc/init.d/S70console CON_NG_UPLINK_FILES=$c/uplink-files"
# shellcheck disable=SC2086
unit() { p=$1; shift; env $env_ CON_NG_PUBLIC_DIRS="$W/tmp $W/shm" sh "$O/$p" "$@"; }
M=$R/mothership/mothership.sock

# ---- the upgrade ----
unit etc/init.d/S70console start < /dev/null > "$W/start.out" 2>&1
till 15 test -S "$M" && till 15 test -S "$R/web/web.sock" && till 15 grep -q connected "$R/uplink/uplink.json" ||
    { cat "$W/start.out" "$W/log" "$W/console"; echo "FAIL: the unit did not start"; exit 1; }
[ "$(stat -c '%U:%G %a' "$U")" = "uplink:console 710" ] && [ -z "$(find "$U" -type f ! -user uplink -o -type f -perm /077)" ] &&
    [ -f "$U/mothership.json" ] && [ -f "$U/mothership-key.pem" ] && [ "$(ls "$S" | grep '^mothership' | tr '\n' ' ')" = "mothership-joined mothership-policy.json " ] &&
    ok "upgrade: the enrolment is con-uplink's, in its own directory" || fail "upgrade: $(ls -la "$U" "$S")"
[ "$(stat -c '%U:%G %a' "$S/mothership-policy.json")" = "consoled:console 600" ] || fail "the policy: $(ls -l "$S/mothership-policy.json")"

# ---- the processes ----
up=$(pgrep -u uplink -f "con-uplink.*-user uplink") cc=$(pgrep -u consoled -f "con-consoled.*-attach-socket")
run=$(pgrep -u uplink -f "con-consoled.*-attach-socket")
[ "$(echo $up | wc -w)$(echo $cc | wc -w)$(echo $run | wc -w)" = 111 ] || fail "processes: con-uplink $up, con-consoled $cc, its runner $run"
for p in $up $run; do
    st=$(tr '\t\n' ' ;' < "/proc/$p/status")
    for want in "Uid: 104 104 104 104;" "Gid: 104 104 104 104;" "Groups: 104 ;" "CapInh: 0000000000000000;" "CapPrm: 0000000000000000;" "CapEff: 0000000000000000;" \
        "CapAmb: 0000000000000000;" "NoNewPrivs: 1;"; do
        case "$st" in *"$want"*) ;; *) fail "process $p ($(tr '\0' ' ' < "/proc/$p/cmdline" | cut -c1-60)): no '$want' in $st" ;; esac
    done
done
[ "$(ps -o ni= -p "$up" | tr -d ' ')" = 5 ] && [ "$(cat "/proc/$up/oom_score_adj")" = 600 ] && grep -Eq '^Max data size +16777216 +16777216' "/proc/$up/limits" &&
    grep -Eq '^Max processes +24 +24' "/proc/$up/limits" && grep -Eq '^Max file size +262144 +262144' "/proc/$up/limits" && ok "con-uplink: low priority, first to go without memory, limits nobody can raise" ||
    fail "con-uplink's limits: $(ps -o ni= -p "$up") $(cat "/proc/$up/oom_score_adj") $(cat "/proc/$up/limits")"
for f in "Max data size" "Max processes" "Max file size" "Max open files" "Max core file size"; do
    [ "$(grep "^$f" "/proc/$run/limits")" = "$(grep "^$f" "/proc/$up/limits")" ] || fail "the runner's limits: $(grep "^$f" "/proc/$run/limits")"
done
[ "$(cat "/proc/$run/oom_score_adj")" = 600 ] || fail "the runner's oom_score_adj: $(cat "/proc/$run/oom_score_adj")"
[ "$(ls "/proc/$run/fd" | tr '\n' ' ')" = "0 1 2 3 " ] && [ "$(for i in 0 1 2; do readlink "/proc/$run/fd/$i"; done | sort -u)" = /dev/null ] &&
    ok "the runner: con-uplink's limits, and nothing of the service's open" || fail "the runner's files: $(ls -l "/proc/$run/fd")"
ls -l "/proc/$run/fd" | grep -q "$S\|$L\|$W/dev" && fail "the runner has the service's files open: $(ls -l "/proc/$run/fd")"

# ---- a program in con-uplink's place ----
cat > "$W/taken.py" << 'EOF'
import ctypes, errno, json, os, signal, socket, sys
W, S, U, L, R, cc, account = sys.argv[1:8]
cc = int(cc); bad = 0
def said(good, what):
    global bad
    print(("ok: " if good else "FAIL: ") + account + " " + what)
    bad += not good
def refused(what, f):
    try:
        v = f()
    except OSError as e:
        return said(e.errno in (errno.EACCES, errno.EPERM), "cannot " + what + " (" + os.strerror(e.errno) + ")")
    said(False, "CAN " + what + ": " + repr(v)[:80])
def rd(p): return lambda: open(p, "rb").read()
def ask(req):
    s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(R + "/mothership/mothership.sock")
    try:
        s.sendall(json.dumps(req).encode() + b"\n"); b = b""
        while True:
            k = s.recv(65536)
            if not k: return b.decode()
            b += k
    except (ConnectionResetError, BrokenPipeError):
        return ""
    finally: s.close()
def dial(p):
    def f():
        s = socket.socket(socket.AF_UNIX); s.connect(p)
    return f
if account == "uplink":
    for f in ("users.json", "tls-key.pem", "aaa.json", "mothership-policy.json", "network.json", "audit.log"):
        refused("read " + f, rd(S + "/" + f))
        refused("write " + f, lambda: open(S + "/" + f, "ab"))
        refused("replace " + f, lambda: os.rename(U + "/mothership-ca.pem", S + "/" + f))
        refused("link to " + f, lambda: os.link(S + "/" + f, U + "/x"))
    refused("list the service's directory", lambda: os.listdir(S))
    refused("read a port's log", rd(L + "/port-01/2026-12-23.log"))
    refused("list the logs", lambda: os.listdir(L))
    refused("read root's password hash", rd(R + "/accounts/shadow"))
    refused("write the accounts", lambda: open(R + "/accounts/passwd", "ab"))
    for f in ("/dev/tty1", "/dev/tty2"):
        refused("open a port, " + f, lambda: os.open(os.path.realpath(W + f), os.O_RDWR | os.O_NOCTTY))
    refused("reach the attach socket", dial(R + "/console/attach.sock"))
    refused("reach the web socket past lighttpd", dial(R + "/web/web.sock"))
    refused("reach the PAM socket", dial(S + "/pam.sock"))
    refused("put another socket in the mothership socket's place", lambda: os.unlink(R + "/mothership/mothership.sock"))
    for d in ("tmp", "shm"):
        refused("write in /" + d, lambda: open(W + "/" + d + "/con-flash.why", "w"))
        refused("list /" + d, lambda: os.listdir(W + "/" + d))
    n = 0
    try:
        while n < 200:
            open(R + "/uplink/fill%d" % n, "wb").write(b"x" * 4096); n += 1
    except OSError as e:
        said(e.errno == errno.ENOSPC and n < 33, "can put no more than 128 KiB into RAM (%d KiB)" % (4 * n))
    else: said(False, "can fill the RAM through its status directory")
    for f in os.listdir(R + "/uplink"):
        if f.startswith("fill"): os.unlink(R + "/uplink/" + f)
    libc = ctypes.CDLL(None, use_errno=True)
    def trace():
        if libc.ptrace(16, cc, None, None) != 0: raise OSError(ctypes.get_errno(), "")  # PTRACE_ATTACH
    refused("trace con-consoled", trace)
    refused("read con-consoled's memory", rd("/proc/%d/mem" % cc))
    refused("read con-consoled's environment", rd("/proc/%d/environ" % cc))
    refused("look at con-consoled's files", lambda: os.listdir("/proc/%d/fd" % cc))
    for g in (0, signal.SIGTERM, signal.SIGKILL, signal.SIGSTOP):
        refused("send con-consoled signal %d" % g, lambda: os.kill(cc, g))
    refused("become the service's account", lambda: os.setuid(101))
    refused("become root", lambda: os.setuid(0))
    refused("join the group dialout", lambda: os.setgroups([18]))
    # the policy is none: no request gets anything of a port, whatever name and level it gives
    for op in ("attach", "settings", "set", "disconnect", "findspeed", "ack"):
        for user in ("root", "admin"):
            a = ask({"op": op, "user": user, "level": "manage", "port": 1, "id": 1, "settings": {"name": "x", "baud": 1200}})
            said('"ok":false' in a and "policy" in a, "is refused %s as %s: %s" % (op, user, a.strip()[:110]))
    said(ask({"op": "ports", "user": "root", "level": "manage"}) == '{"ok":true,"ports":[]}\n', "is shown no ports")
    said('"ports":"none"' in ask({"op": "policy"}), "is told the policy")
    # what is left to it, for the record
    said(open(U + "/mothership-key.pem").read().startswith("-----BEGIN"), "has the unit's key for mothership (its own)")
else:
    said(ask({"op": "policy"}) == "", "gets nothing from the mothership socket")
sys.exit(bad != 0)
EOF
as() { a=$1; shift; setpriv --reuid "$a" --regid "$(id -g "$a")" --clear-groups --bounding-set=-all --no-new-privs "$@"; }
as uplink python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" uplink || bad=$((bad + 1))
# the folder keeps bob out; the service's own account and root get through it, and no further
if as bob python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" bob > "$W/bob" 2>&1 || ! grep -q "PermissionError" "$W/bob"; then fail "another account reaches the mothership socket: $(cat "$W/bob")"; fi
setpriv --reuid consoled --regid console --clear-groups python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" consoled || bad=$((bad + 1))
python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" root || bad=$((bad + 1))
kill -0 "$cc" || fail "con-consoled is gone"

# ---- root sets the policy: the file is the service's all the time ----
python3 -I -c 'import os, sys, time
seen = set()
open(sys.argv[2] + ".up", "w").close()
while not os.path.exists(sys.argv[2]):
    for f in os.listdir(sys.argv[1]):
        if "mothership-policy" in f and not f.startswith("."):
            try: seen.add(os.stat(sys.argv[1] + "/" + f).st_uid)
            except FileNotFoundError: pass
print(sorted(seen))' "$S" "$W/enough" > "$W/owners" &
till 10 test -e "$W/enough.up"
for v in none watch use none watch use none watch use none watch use none watch use none; do "$c/con-consoled" -state "$S" policy ports $v 2> /dev/null || fail "policy ports $v"; done
touch "$W/enough"; wait $!
[ "$(cat "$W/owners")" = "[101]" ] && ok "the policy set by root is never root's file" || fail "the policy's owners: $(cat "$W/owners")"

# ---- the service ends while its runner is stopped: it is always started again ----
kill -STOP "$run" # as con-uplink's account may
kill -9 "$cc"
newcc() { cc2=$(pgrep -u consoled -f "con-consoled.*-attach-socket") && [ "$cc2" != "$cc" ] && [ -S "$R/web/web.sock" ]; }
if till 20 newcc; then
    till 5 sh -c "! kill -0 $run"
    kill -0 "$run" 2> /dev/null && fail "the old runner is left" || ok "con-consoled ended with its runner stopped: started again"
else fail "con-consoled is not started again: its runner, stopped, holds something"; kill -9 "$run"; till 20 newcc; fi
cc=$cc2
# ---- the runner killed by its account ----
run=$(pgrep -u uplink -f "con-consoled.*-attach-socket"); as uplink sh -c 'kill -9 "$1"' sh "$run"
again() { r=$(pgrep -u uplink -f "con-consoled.*-attach-socket") && [ "$r" != "$run" ]; }
till 10 again && [ "$(pgrep -u consoled -f "con-consoled.*-attach-socket")" = "$cc" ] && ok "the runner killed by its account: there is another, for the same service" || fail "the runner is not started again"
"$c/uplink-files" end leave && [ "$(pgrep -u uplink -f "con-consoled.*-attach-socket")" = "$r" ] && ok "a leave spares it" || fail "a leave ends the new runner"
[ "$(ls "/proc/$(ps -o ppid= -p "$r" | tr -d ' ')/fd" | tr '\n' ' ')" = "0 1 2 3 " ] || fail "the process that keeps the runner has more open: $(ls -l "/proc/$(ps -o ppid= -p "$r" | tr -d ' ')/fd")"
till 30 pgrep -u uplink -f "con-uplink.*-user uplink" || fail "con-uplink is not started again"

# ---- the flash filled by con-uplink's account ----
policy() { "$c/con-consoled" -state "$S" -mothership-socket "$M" policy "$@"; }
policy ports manage 2> /dev/null || fail "policy ports manage"
cat > "$W/fill.py" << 'EOF'
import os, signal, sys, time
U = sys.argv[1]
for g in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT): signal.signal(g, signal.SIG_IGN)
held = open(U + "/gone", "wb", 0); os.unlink(U + "/gone")
def fill(f, n):
    try:
        for i in range(n): f.write(b"x" * 1024)
    except OSError: pass
fill(held, 200)
i = 0
while i < 400:
    try: f = open(U + "/f%d" % i, "wb", 0)
    except OSError: break
    fill(f, 200); i += 1
open(sys.argv[2], "w").close()
end = time.time() + 120
while time.time() < end: # a process that always has a new name and a new number
    if os.fork(): os._exit(0)
    time.sleep(0.002)
EOF
mkdir -m 1777 "$W/said"
full() { rm -f "$W/said/full"; as uplink python3 -I "$W/fill.py" "$U" "$W/said/full" > /dev/null 2>&1 & till 20 test -e "$W/said/full" || fail "the flash was not filled"; }
shown() { as uplink python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"{\"op\":\"ports\",\"user\":\"root\",\"level\":\"manage\"}\n")
print(s.makefile().read()[:60])' "$M"; }
full
[ "$(df -k "$W/var" | awk 'END { print $(NF - 2) }')" -lt 8 ] || fail "the flash is not full: $(df -k "$W/var")"
shown | grep -q '"n":1\|"port"\|"ports":\[{' || fail "manage shows no ports: $(shown)"
if policy ports none 2> "$W/none"; then fail "policy ports none: saved on a full flash?"; fi
grep -q "NOT SAVED" "$W/none" && shown | grep -qxF '{"ok":true,"ports":[]}' && grep -q manage "$S/mothership-policy.json" &&
    ok "the flash is full: none is in force at once, and said not to be saved" || fail "none on a full flash: $(cat "$W/none"; shown)"
unit etc/init.d/S70console uplink-clean "1900 KiB in it"
[ "$(ps -u uplink -o pid= | wc -l)" = 1 ] && [ -f "$U/mothership-key.pem" ] && ! ls "$U" | grep -q '^f' &&
    ok "uplink-clean: its processes ended (one that keeps forking too), the enrolment kept" || fail "uplink-clean: $(ps -u uplink -o pid,args; ls -A "$U")"
[ "$(df -k "$W/var" | awk 'END { print $(NF - 2) }')" -gt 1500 ] || fail "uplink-clean: no room yet: $(df -k "$W/var")"
unit etc/init.d/S70console uplink; sleep 1
pgrep -u uplink -f "con-uplink.*-user uplink" > /dev/null && fail "the link was started again after uplink-clean"
till 65 grep -q '"none"' "$S/mothership-policy.json" && till 5 test ! -e "$R/mothership/policy-held.json" && ok "there is room again: the service itself saves the policy that was held" ||
    fail "the policy held is not saved once there is room: $(cat "$S/mothership-policy.json")"
policy ports manage 2> /dev/null

# ---- the web UI's leave: root does it, whatever con-uplink's account does ----
rm -f "$R/uplink.held"; unit etc/init.d/S70console uplink
full; shown | grep -q '"ports":\[{' || fail "before the leave: $(shown)"
for f in restart updates usb neighbours; do : > "$S/mothership-$f.json"; done; : > "$S/update-job.json"
run=$(pgrep -u uplink -f "con-consoled.*-attach-socket"); kill -STOP "$run"
# console-sync's part
(while sleep 0.3; do [ ! -e "$R/mothership/leaving" ] || unit etc/init.d/S70console uplink; done) > /dev/null 2>&1 &
half=$!
rm -rf "${U:?}"/f1* # room for the login below
printf 'n3w-pass-word\n' | "$W/bin/con-consoled" -state "$S" -accounts-out "$R/accounts" passwd root > /dev/null 2>&1 || fail "passwd root"
chown consoled:console "$S/users.json"
sleep 1
cat > "$W/leave.py" << 'EOF'
import socket, sys
def ask(method, path, body=b"", cookie="", kind="application/json"):
    s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(sys.argv[1])
    s.sendall(("%s %s HTTP/1.1\r\nHost: u\r\nOrigin: https://u\r\nX-Forwarded-For: 192.0.2.7\r\nCookie: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
        % (method, path, cookie, kind, len(body))).encode() + body)
    b = b""
    while True:
        k = s.recv(65536)
        if not k: return b.decode()
        b += k
r = ask("POST", "/login", b"name=root&password=n3w-pass-word", kind="application/x-www-form-urlencoded")
cookie = [l.split(": ", 1)[1].split(";")[0] for l in r.split("\r\n") if l.lower().startswith("set-cookie:")]
key = [l for l in r.split("\r\n") if l.startswith("X-Con-Ng-Key: ")]
cookie = ["\r\n".join(cookie + key)] if cookie else []
if not cookie: sys.exit("no login: " + r[:300])
print(ask("GET", "/api/mothership", cookie=cookie[0]).split("\r\n\r\n")[1].strip()[:200])
print(ask("POST", "/api/mothership/leave", cookie=cookie[0]).split("\r\n\r\n")[1].strip())
print(ask("GET", "/api/mothership", cookie=cookie[0]).split("\r\n\r\n")[1].strip())
EOF
python3 -I "$W/leave.py" "$R/web/web.sock" > "$W/leave" 2>&1
grep -q '"configured": true' "$W/leave" && grep -q "left mothership" "$W/leave" && tail -n 1 "$W/leave" | grep -qx '{"configured":false}' &&
    [ -z "$(ls -A "$U")" ] && [ -f "$S/mothership-policy.json" ] && [ "$(ls "$S" | grep -c 'mothership-[run][a-z]*\.json\|update-job')" = 0 ] && [ "$(ps -u uplink -o pid= | tr -d ' ')" = "$run" ] && ok "the web UI's leave: the enrolment is gone, the policy stays" || fail "the web UI's leave: $(cat "$W/leave"; ls -la "$U" "$S"; ps -u uplink -o pid=,args=; echo "runner $run")"
kill $half; kill -CONT "$run"
# (The clean-up after a leave ends every process of the account: this one too, if it comes in between.)
not_joined() { shown | grep -q "has not joined a mothership"; }
till 5 not_joined && ok "con-uplink's account is served nothing after it" || fail "served after a leave: $(shown)"
unit etc/init.d/S70console uplink
till 10 sh -c "! pgrep -u uplink -f 'con-uplink.*-user uplink'" && ok "con-uplink stopped after it" || fail "con-uplink runs on after a leave"

# ---- whoever has the account, at work while root cleans up after it ----
# Its link leads to a directory of root's: nothing there may go. Root's part has a fixed time.
cc -O2 -Wall -o "$W/hostile" "$here/uplink_hostile.c" || fail "uplink_hostile.c"
chmod 755 "$W/hostile"
mkdir "$W/kept"
victims() { for f in users.json mothership-policy.json network.json x7; do echo "$f" > "$W/kept/$f"; done; }
hostile() {
    victims; rm -f "$W/said/ready"
    as uplink "$W/hostile" "$U" "$W/kept" "$W/said/ready" &
    till 20 test -e "$W/said/ready" || fail "the hostile program did not start"
}
hurt() { # WHAT SECONDS: what it did to root's directory, and the time taken since $began
    [ "$(cat "$W/kept"/* 2>&1 | sort | tr '\n' ' ')" = "mothership-policy.json network.json users.json x7 " ] || fail "$1: root removed files elsewhere: left $(ls "$W/kept" | tr '\n' ' ')"
    took=$(($(date +%s) - began))
    [ $took -le "$2" ] || fail "$1: took $took s"
    # all but the runner: the child of root's process that keeps it, itself the service's child
    # (no service, as after con-reset: none may be left)
    svc=$(pgrep -u consoled -f 'con-consoled.*-attach-socket')
    keeper=$(pgrep -u root -P "${svc:-0}" -f 'con-consoled.*-attach-socket')
    n=$(ps -u uplink -o pid=,ppid=,stat= | awk -v k="$keeper" '$2 != k && $3 !~ /Z/' | wc -l)
    [ "$n" = 0 ] || fail "$1: $n processes of the account are left"
}
# Three times: it may be lucky once.
for i in 1 2 3; do
    rm -f "$R/uplink.held"; cp "$P/unit-key.pem" "$U/mothership-key.pem"; echo '{"address":"127.0.0.1:1","name":"unit-7"}' > "$U/mothership.json"; echo TAGS > "$U/mothership-tags.json"
    chown uplink:uplink "$U"/*; "$c/con-consoled" -state "$S" joined 2> /dev/null
    hostile; : > "$W/log"; began=$(date +%s)
    unit etc/init.d/S70console uplink-clean "more than 40 files in it"
    hurt "uplink-clean" 45
    [ "$(ls -A "$U" | LC_ALL=C sort | tr '\n' ' ')" = "mothership-key.pem mothership-tags.json mothership.json " ] || fail "uplink-clean left: $(ls -A "$U" | head -5 | tr '\n' ' ')"
    unit etc/init.d/S70console uplink-clean "more than 40 files in it"
    [ "$(grep -c "ALERT con-uplink's directory" "$W/log")" = 1 ] || fail "uplink-clean while the link is held already: said $(grep -c "ALERT con-uplink's directory" "$W/log") times"
    hostile; : > "$R/mothership/leaving"; began=$(date +%s)
    unit etc/init.d/S70console uplink
    hurt "a leave" 45
    [ ! -e "$R/mothership/leaving" ] || { fail "a leave: it does not end"; rm -f "$R/mothership/leaving"; }
    [ -z "$(ls -A "$U")" ] || fail "a leave left: $(ls -A "$U" | head -5 | tr '\n' ' ')"
    as uplink sh -c 'echo "{\"address\":\"127.0.0.1:1\",\"name\":\"mine\"}" > "$1/mothership.json"' sh "$U"
    shown | grep -q "has not joined a mothership" || fail "after a leave an enrolment of the account's own making is served: $(shown)"
    unit etc/init.d/S70console uplink; sleep 0.5
    pgrep -u uplink -f "con-uplink.*-user uplink" > /dev/null && fail "after a leave an enrolment of the account's own making starts con-uplink"
    unit etc/init.d/S70console stop; as uplink sh -c 'rm -f "$1"/*' sh "$U"; unit etc/init.d/S70console start < /dev/null > /dev/null 2>&1; till 15 test -S "$R/web/web.sock"
done
i=0; while [ $i -lt 3 ]; do as uplink "$W/hostile" kill & i=$((i + 1)); sleep 0.2; done
till 20 newcc; sleep 1
began=$(date +%s)
"$c/uplink-files" -limit 20 end leave || fail "a process that kills all others of the account is not ended"
[ $(($(date +%s) - began)) -le 20 ] || fail "ending one that kills took $(($(date +%s) - began)) s"
[ "$(ps -u uplink -o args=,stat= | grep hostile | grep -vc Z)" = 0 ] || fail "one that kills all others is left"
# The helper killed to the end of its time, each time just after it has stopped everyone: the
# service's runner is not left stopped, or no join from the web would work again.
# (The service is started again first: the program above killed its runner.)
unit etc/init.d/S70console stop; unit etc/init.d/S70console start < /dev/null > /dev/null 2>&1; till 15 test -S "$R/web/web.sock"
run=$(pgrep -u uplink -f "con-consoled.*-attach-socket")
cat > "$W/killed.c" << 'EOF'
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <signal.h>
#include <unistd.h>
DIR *opendir(const char *n)
{
	if (getuid() != 0)
		raise(SIGKILL);
	return ((DIR * (*)(const char *)) dlsym(RTLD_NEXT, "opendir"))(n);
}
EOF
cc -shared -fPIC -o "$W/killed.so" "$W/killed.c" -ldl || fail "killed.c"
LD_PRELOAD="$W/killed.so" "$c/uplink-files" -limit 2 end leave 2> /dev/null; rc=$?
[ $rc = 3 ] || fail "uplink-files was to be killed each time, but ended with $rc"
sleep 0.2; case "$(ps -o stat= -p "$run")" in T* | "") fail "the runner is left stopped"; kill -CONT "$run" ;; esac
[ $bad = 0 ] && ok "the account at work during a clean-up and a leave: nothing elsewhere is touched, none of its processes is left, both end"

# ---- a stop leaves nothing of the account running; con-reset ----
hostile
as uplink sh -c 'trap "" TERM HUP; while :; do sleep 1; done' > /dev/null 2>&1 &
as uplink bash -c 'exec -a con-consoled sleep 1000' > /dev/null 2>&1 &
echo K > "$U/mothership-key.pem"; echo '{}' > "$U/mothership.json"; ln -s "$S" "$U/link"; chown -h uplink:uplink "$U"/*
sleep 0.5
[ "$(pgrep -c -u uplink)" -ge 3 ] || fail "the test's own processes did not start"
began=$(date +%s)
rm "$W/busy" # (con-reset waits for it, once, on purpose)
unit usr/sbin/con-reset -y > "$W/reset" 2>&1 || fail "con-reset: $(cat "$W/reset")"
hurt "con-reset" 90
[ -z "$(ps -u uplink,consoled -o stat= | grep -v Z)" ] && ok "a stop ends every process of con-uplink's account" || fail "left running: $(ps -u uplink,consoled -o pid,user,args)"
[ -z "$(ls -A "$U")" ] && [ -z "$(ls -A "$S")" ] && ok "con-reset: the enrolment and the policy are gone" || fail "con-reset left: $(ls -A "$U" "$S")"

[ $bad = 0 ] && echo "test_uplink_account: all passed" || { echo "test_uplink_account: $bad failure(s)"; exit 1; }
