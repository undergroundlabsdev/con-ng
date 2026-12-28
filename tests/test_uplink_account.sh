#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-uplink's own account on the SLC (the Opengear's: tests/opengear/test_uplink_account.sh).
# S70console itself starts the real programs, against a real mothership, all in namespaces of
# their own:
#
#  1. the two banks share the settings. The system before that account (OLD, its own scripts
#     and programs) and this one take turns on one enrolled unit; each must link with what the
#     other left: after the update, a certificate renewed on either side (mothership takes the
#     one before it no more), a new address, a power cut, a leave and a join on either side;
#  2. a program in con-uplink's place is refused everything of the service's; what it puts in
#     its directory leads neither root nor the service elsewhere; clean-up, leave, join from the
#     web, a stop and con-reset work whatever it does.
#
#   tests/test_uplink_account.sh build DIR OLD      as anyone: the programs into DIR
#   sudo tests/test_uplink_account.sh run DIR OLD
#
# With UNIT_ARCH=386 for both, the unit's programs are 32-bit ones, as the SLC's are: con-uplink
# then has the unit's own limit of 64 MiB (on a 64-bit machine Go takes 64 MiB at a time).
#
# OLD is a source tree of the version before the account (git archive 0fd4343c). GO names the
# patched Go (default out/go-patched/bin/go). On the build VM only: it opens sockets.
set -u
ARCH=${UNIT_ARCH:-amd64}
if [ "$ARCH" = 386 ]; then DATA=64; else DATA=512; fi
here=$(cd "$(dirname "$0")/.." && pwd)
what=${1:-} D=${2:-} OLD=${3:-}
[ -n "$D" ] && [ -d "$OLD/console" ] || { echo "usage: $0 build|run DIR OLD" >&2; exit 2; }

if [ "$what" = build ]; then
    set -e
    mkdir -p "$D/new" "$D/old" "$D/src"
    D=$(cd "$D" && pwd)
    GO=${GO:-$here/out/go-patched/bin/go}
    export GOTOOLCHAIN=local GOFLAGS=-mod=vendor CGO_ENABLED=0
    # mothership for this test: it asks for a renewal when the file $RENEW_NOW is there (once),
    # grants one at any time, and takes as many connections as this test makes (one address).
    L=$here/console/internal/mship/linkserver/linkserver.go G=$here/console/internal/mship/registry/registry.go N=$here/console/internal/mship/linkserver/limits.go
    sed -e 's/if ca.RenewDue(cert, now()) {/if ca.RenewDue(cert, now()) || os.Remove(os.Getenv("RENEW_NOW")) == nil {/' \
        -e 's/^\(\tdefaultRenewCheck *=\) .*/\1 time.Second/' "$L" > "$D/src/linkserver.go"
    grep -q '^	"os"$' "$L" || sed -i '0,/^	"net"$/s//	"net"\n	"os"/' "$D/src/linkserver.go"
    sed 's/^const renewEvery = .*/const renewEvery = time.Nanosecond/' "$G" > "$D/src/registry.go"
    sed 's/^\(\tdefaultPerSourcePerMinute *=\) .*/\1 1000/' "$N" > "$D/src/limits.go"
    cmp -s "$N" "$D/src/limits.go" && { echo "FAIL: defaultPerSourcePerMinute not found"; exit 1; }
    cmp -s "$G" "$D/src/registry.go" && { echo "FAIL: renewEvery not found"; exit 1; }
    [ "$(diff "$L" "$D/src/linkserver.go" | grep -c '^>.*RENEW_NOW\|^>.*time.Second$')" = 2 ] || { echo "FAIL: linkserver.go is not as expected"; exit 1; }
    printf '{"Replace":{"%s":"%s","%s":"%s","%s":"%s"}}' "$N" "$D/src/limits.go" "$L" "$D/src/linkserver.go" "$G" "$D/src/registry.go" > "$D/src/overlay.json"
    (cd "$here/console" && env -u GOFIPS140 "$GO" build -overlay "$D/src/overlay.json" -o "$D/new/" ./cmd/mothership &&
        env -u GOFIPS140 GOARCH="$ARCH" "$GO" build -o "$D/new/" ./cmd/con-uplink && GOARCH="$ARCH" GOFIPS140=v1.0.0 "$GO" build -o "$D/new/" ./cmd/con-consoled)
    (cd "$OLD/console" && env -u GOFIPS140 GOARCH="$ARCH" "$GO" build -o "$D/old/" ./cmd/con-uplink && GOARCH="$ARCH" GOFIPS140=v1.0.0 "$GO" build -o "$D/old/" ./cmd/con-consoled)
    C=$here/console-c/src
    cc -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Werror -o "$D/new/uplink-files" "$C/uplink-files.c" "$C/upfiles.c" "$C/uprun.c" "$C/modest.c" "$C/safefile.c" "$C/gojson.c"
    cc -O2 -Wall -Werror -o "$D/new/hostile" "$here/tests/opengear/uplink_hostile.c"
    chmod -R a+rX "$D"
    echo "built in $D"
    exit 0
fi
[ "$what" = run ] || exit 2
[ "$(id -u)" = 0 ] || { echo "FAIL: run it as root"; exit 1; }
if [ "${IN_NS:-}" != yes ]; then
    IN_NS=yes exec unshare --mount --pid --fork --kill-child --mount-proc --net --uts --ipc --propagation private sh "$0" "$@"
fi
D=$(cd "$D" && pwd) OLD=$(cd "$OLD" && pwd)
W=$(mktemp -d)
chmod 755 "$W"
trap 'umount -l "$W/run/uplink" "$W/run" "$W/card" "$W/var" 2> /dev/null; case "$W" in "${TMPDIR:-/tmp}"/tmp.*) rm -rf "$W" ;; esac' EXIT
ulimit -c 0
bad=0
ok() { echo "ok: $*"; }
fail() { echo "FAIL: $*"; bad=$((bad + 1)); }
till() { # SECONDS COMMAND...
    n=$(($1 * 5)); shift
    while ! "$@" > /dev/null 2>&1; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.2; done
}
ip link set lo up
mount --bind /dev/null /dev/console

# ---- the image's accounts, for this namespace only ----
printf 'root:x:0:0:root:/root:/bin/sh\nsshd:x:100:101::/:/bin/false\nconsoled:x:101:102::/:/bin/false\nuplink:x:104:104::/:/bin/false\nbob:x:1500:102::/:/bin/sh\n' > "$W/passwd"
printf 'root:x:0:\ndialout:x:18:consoled\nsshd:x:101:\nconsole:x:102:\nuplink:x:104:\nwheel:x:10:root\n' > "$W/group"
printf 'root:*:::::::\nsshd:*:::::::\nconsoled:*:::::::\nuplink:*:::::::\n' > "$W/shadow"
mount --bind "$W/passwd" /etc/passwd && mount --bind "$W/group" /etc/group || exit 1
[ "$(id uplink)" = "uid=104(uplink) gid=104(uplink) groups=104(uplink)" ] || { echo "FAIL: the accounts are not in force"; exit 1; }

# ---- the unit ----
V=$W/var S=$W/var/console U=$W/var/uplink R=$W/run L=$W/card/con-ng-logs
M=$R/mothership/mothership.sock
mkdir -p "$V" "$R" "$W/card" "$W/bin" "$W/base" "$W/tmp" "$W/shm" "$W/said" "$W/ms" "$W/kept"
chmod 1777 "$W/tmp" "$W/shm" "$W/said"; chmod 700 "$W/ms"
mount -t tmpfs -o size=14m,mode=755 tmpfs "$V" && mount -t tmpfs -o size=64m,mode=755 tmpfs "$R" && mount -t tmpfs -o size=8m,mode=755 tmpfs "$W/card" || exit 1
install -d -o consoled -g console -m 0700 "$S"
install -d -o consoled -g console -m 0750 "$L" "$L/port-01"
echo 'login: root password: hunter2' > "$L/port-01/2026-12-23.log"
chown consoled:console "$L/port-01/2026-12-23.log"; chmod 640 "$L/port-01/2026-12-23.log"
cp "$W/passwd" "$W/group" "$W/shadow" "$W/base/"
for v in old new; do
    mkdir "$W/$v"
    cat > "$W/$v/con-consoled" << EOF
#!/bin/sh
# simulated ports in the place of the unit's
case " \$* " in *" -listen "*) n=\$# ;; *) n=0 ;; esac
while [ \$n -gt 0 ]; do
    a=\$1; shift; n=\$((n - 1))
    if [ "\$a" = -ports ]; then shift; n=\$((n - 1)); set -- "\$@" -sim; else set -- "\$@" "\$a"; fi
done
case " \$* " in
*" -listen "*) exec "$D/$v/con-consoled" "\$@" ;;
*) exec "$D/$v/con-consoled" -accounts-base "$W/base" -root-hash "$W/root.hash" "\$@" ;;
esac
EOF
done
# console-sync's rounds are not wanted: this test calls S70console uplink itself
printf '#!/bin/sh\n[ $# = 0 ] || exit 0\nexec sleep 100000\n' > "$W/bin/console-sync"
for p in rm find du ls mv cp stat df; do ln -s "$(command -v busybox)" "$W/bin/$p"; done # by path, as on the unit
for p in inetd killall reboot logcard statefs net-import; do printf '#!/bin/sh\nexit 0\n' > "$W/bin/$p"; done
printf '#!/bin/sh\nif [ $# -gt 2 ]; then echo "$*"; else cat; fi >> "%s/log"\n' "$W" > "$W/bin/logger"
printf '#!/bin/sh\ncase "$*" in *run/uplink) exec %s "$@" ;; esac\nexit 0\n' "$(command -v mountpoint)" > "$W/bin/mountpoint"
chmod +x "$W/bin"/* "$W/old"/* "$W/new"/*
echo card > "$W/mode"
v=old
# unit PROGRAM ARGS: a script of the running version's, on this unit
unit() {
    p=$1; shift
    if [ $v = old ]; then tree=$OLD; else tree=$here; fi
    O=$tree/br-external/board/con-ng/rootfs-overlay
    env PATH="$W/bin:$PATH" CON_NG_CONSOLED="$W/$v/con-consoled" CON_NG_ROOT_MODE="$W/mode" CON_NG_STATEFS="$W/bin/statefs" \
        CON_NG_CONSOLE_SYNC="$W/bin/console-sync" CON_NG_LOGCARD="$W/bin/logcard" CON_NG_CARD_MNT="$W/card" CON_NG_STATE_DIR="$S" \
        CON_NG_RUN="$R" CON_NG_PANEL_DEV="$W/none" CON_NG_UPLINK="$D/$v/con-uplink" CON_NG_UPLINK_FILES="$D/new/uplink-files" \
        CON_NG_UPLINK_DIR="$U" CON_NG_PUBLIC_DIRS="$W/tmp $W/shm" CON_NG_UPLINK_DATA="$DATA" CON_NG_UPLINK_WAIT=1 CON_NG_NET_IMPORT="$W/bin/net-import" \
        CON_NG_INETD_IMAGE=/dev/null CON_NG_S70="$O/etc/init.d/S70console" CON_NG_NET_GOOD="$V/network.good.json" CON_NG_ROOT_HASH="$W/root.hash" \
        CON_NG_STATE_MNT="$V" CON_NG_STATE_P2="$W/none" CON_NG_TMPMNT="$W/none" CON_NG_FPGA_SALVAGE="$W/none" CON_NG_FPGA_KEEP="$W/none" \
        sh "$O/$p" "$@" 9>&-
}
s70() { unit etc/init.d/S70console "$@" < /dev/null >> "$W/s70.out" 2>&1; }
cm() { unit usr/sbin/con-mothership "$@"; }

# ---- mothership ----
export RENEW_NOW="$W/renew-now"
ms() { "$D/new/mothership" -state "$W/ms" "$@"; }
ms -name 127.0.0.1 -link 127.0.0.1:7022 init > /dev/null || { echo "FAIL: mothership init"; exit 1; }
"$D/new/mothership" -state "$W/ms" -listen 127.0.0.1:8443 -link 127.0.0.1:7022 > "$W/ms.log" 2>&1 &
MS=$!
till 30 ms devices || { echo "FAIL: no mothership: $(cat "$W/ms.log")"; exit 1; }
ms addbranch Lab > /dev/null
joinline() { grep '^doas con-mothership join ' "$W/dev" | { read -r _ _ _ addr name code fp; echo "$addr $name $code $fp"; }; }
ms adddevice unit-7 -branch Lab > "$W/dev" || { echo "FAIL: adddevice"; exit 1; }
# calm: mothership takes few joins a minute from one address
calm() { while [ $(($(date +%s) - ${calmed:-0})) -lt 61 ]; do sleep 1; done; calmed=$(date +%s); }
enrol() { # with a code of mothership's for the unit (the one in $W/dev, or a new one)
    [ -s "$W/dev" ] || ms newcode unit-7 > "$W/dev"
    calm
    # shellcheck disable=SC2046
    set -- $(joinline); : > "$W/dev"
    printf '%s\n' "$3" | cm join "$1" "$2" - "$4" > "$W/join.out" 2>&1 || { fail "join ($v): $(cat "$W/join.out")"; return 1; }
}
is_online() { ms devices | grep -q '^unit-7 .* online'; }
is_offline() { ! is_online; }
online() { till "${2:-40}" is_online && ok "$1" || fail "$1: $(ms devices; cat "$R"/uplink/uplink.json "$R"/console/uplink.json 2> /dev/null; tail -n 8 "$W/log"; tail -n 5 "$W/ms.log")"; }

# ---- the banks ----
up_new() { [ -S "$M" ] && [ -S "$R/console/attach.sock" ]; }
up_old() { [ -S "$R/console/attach.sock" ]; }
boot() { # VERSION: the RAM is new, the settings are as they were
    v=$1
    umount -l "$R/uplink" 2> /dev/null; find "${R:?}" -mindepth 1 -delete 2> /dev/null
    s70 start
    till 30 "up_$v" || { fail "$v: the service did not start: $(tail -n 5 "$W/log")"; }
}
everyone() { for p in /proc/[0-9]*; do p=${p#/proc/}; [ "$p" = 1 ] || [ "$p" = "$MS" ] || echo "$p"; done; }
power_cut() { # no power: everything of the unit's ends at once
    # (this namespace has nothing but this test's own processes)
    # shellcheck disable=SC2046
    for i in 1 2 3; do kill -9 $(everyone) 2> /dev/null; done
    till 20 is_offline || fail "offline after a power cut"
}
off() { s70 stop; power_cut; }
same() { cmp -s "$1/mothership-cert.pem" "$2/mothership-cert.pem" && cmp -s "$1/mothership-key.pem" "$2/mothership-key.pem"; }
hash_of() { sha256sum < "$1" 2> /dev/null; }
renewed() { [ "$(hash_of "$1/mothership-cert.pem")" != "$2" ]; }
renew() { # DIR: mothership asks for a new certificate, which the unit stores in DIR and links with
    was=$(hash_of "$1/mothership-cert.pem"); links=$(grep -c 'linked\|connected' "$W/ms.log")
    : > "$RENEW_NOW"
    till 30 renewed "$1" "$was" || { fail "no renewal ($v): $(tail -n 5 "$W/ms.log")"; return 1; }
}
presented() { python3 -I -c '
import json, sys, time
l = json.load(open(sys.argv[1]))["links"]
sys.exit(not (l and l[0]["connected"]))' "$1"; }
one_account() { # every con-uplink of the new system is its own account's
    [ -z "$(pgrep -u consoled -f "^$D/new/con-uplink")" ] && [ -n "$(pgrep -u uplink -f 'con-uplink.*-user uplink')" ]; }

printf 'n3w-pass-word\n' | "$W/old/con-consoled" -state "$S" passwd admin > /dev/null 2>&1 || fail "passwd admin"
boot old
enrol && online "the older system, joined"
cm policy ports manage > /dev/null 2>&1 || fail "policy (old)"
off

boot new
online "updated: the unit links again, nobody having done anything"
one_account && ok "by con-uplink's own account" || fail "con-uplink's account: $(ps -eo user,args | grep '[c]on-uplink')"
[ "$(stat -c '%U:%G %a' "$U")" = "uplink:console 710" ] && [ -z "$(find "$U" -type f ! -user uplink -o -type f -perm /077)" ] && same "$S" "$U" ||
    fail "updated: $(ls -la "$U" "$S")"
[ -z "$(find "$S" -name 'mothership*' ! -user consoled -o -name 'mothership*' -perm /077 ! -type s)" ] || fail "the copy: $(ls -la "$S")"
off; boot old
online "back to the older system at once"
off; boot new
online "and to the new one"

old_cert=$(hash_of "$S/mothership-cert.pem")
renew "$U"; first=$(date +%s)
till 15 same "$S" "$U" && ok "a renewed certificate is in the service's copy after $(($(date +%s) - first)) s" || fail "renewed: the copy is not up to date"
sleep 45; online "the renewed certificate presented" 60 # mothership takes the old one no more
[ "$(hash_of "$S/mothership-cert.pem")" != "$old_cert" ] || fail "renewed: the copy has the old certificate"
off; boot old
online "the older system links with the certificate the new one renewed"
renew "$S"; sleep 15; online "renewed by the older system" 60
off; boot new
online "the new system links with the certificate the older one renewed"
same "$S" "$U" || fail "the older system's certificate is not con-uplink's"

renew "$U"; power_cut # the power goes the moment it is stored: whatever the copy has, one of the two is taken
boot old; online "a power cut at the renewal: the older system links"
off; boot new; online "and then the new one"
renew "$U"; sleep 45; power_cut; boot old
online "a power cut after the renewal: the older system links"
renew "$S"; power_cut; boot new
online "a power cut at the older system's renewal: the new one links"
off

# The copy cannot be made (a folder in its lock's place): the renewed certificate waits, said
# once, and the older system still links; a setting changed there does not undo the renewal.
boot new; online "before a copy that fails"
till 10 same "$S" "$U"; rm -f "$S/.mothership-copy.lock"; mkdir "$S/.mothership-copy.lock"
renew "$U"; sleep 100
online "the copy fails: the link goes on"
same "$S" "$U" && fail "the copy was made after all"
# (con-uplink's own alert goes to the system log, which is not here: account_test.go)
[ "$(grep -c 'ALERT: the enrolment with mothership cannot be copied' "$W/log" "$W/s70.out" | awk -F: '{ n += $NF } END { print n }')" = 1 ] ||
    fail "a copy that fails is not said, or not once: $(grep -h ALERT "$W/log" "$W/s70.out" | tail -n 8)"
new_cert=$(hash_of "$U/mothership-cert.pem")
# con-uplink ended and started again, then given a new address: it goes on with the one before
pkill -KILL -u uplink -f 'con-uplink.*-user uplink'; till 20 is_offline; online "the copy fails, con-uplink started again" 60
cm address localhost:7022 > "$W/addr" 2>&1 && fail "address: a copy that fails is not said: $(cat "$W/addr")"
sleep 45; online "the copy fails, a new address" 60
off; boot old; online "the copy failed: the older system still links with the certificate before"
cm address localhost:7022 > "$W/addr" 2>&1 || fail "address (old): $(cat "$W/addr")"
off; rmdir "$S/.mothership-copy.lock"; boot new; online "a setting changed there, then the new one"
[ "$(hash_of "$U/mothership-cert.pem")" = "$new_cert" ] && same "$S" "$U" && grep -q localhost "$U/mothership.json" && ok "the renewed certificate and the older system's address are both kept" ||
    fail "a setting changed in the older system undid the renewal: $(cat "$U/mothership.json")"
sleep 45; online "the renewed certificate presented at last" 60
cm address 127.0.0.1:7022 > "$W/addr" 2>&1; off

boot old
till 30 is_online; cm address localhost:7022 > "$W/addr" 2>&1 || fail "address (old): $(cat "$W/addr")"
off; boot new
online "after the older system's new address"
grep -q localhost "$U/mothership.json" || fail "the older system's address is not the new one's: $(cat "$U/mothership.json")"
cm address 127.0.0.1:7022 > "$W/addr" 2>&1 || fail "address (new): $(cat "$W/addr")"
grep -q 127.0.0.1 "$S/mothership.json" || fail "a new address is not in the copy: $(cat "$S/mothership.json")"
off; boot old; online "after the new system's new address"

cm leave > "$W/leave" 2>&1 || fail "leave (old): $(cat "$W/leave")"
off; boot new; sleep 3
[ -z "$(ls -A "$U")" ] && [ -z "$(pgrep -f 'con-uplink.*-user uplink')" ] && is_offline && ok "left in the older system: the new one has no link and no key left" || fail "left (old): $(ls -A "$U")"
enrol && online "joined in the new system"
till 10 same "$S" "$U" || fail "joined: no copy"
off; boot old; online "the older system links with the new one's join"
cm leave > /dev/null 2>&1; enrol && online "the older system has left and joined again"
off; boot new; online "the new system links with the older one's join"
cm leave > "$W/leave" 2>&1 && [ -z "$(ls -A "$U")" ] && [ "$(ls "$S" | grep '^mothership')" = mothership-policy.json ] && ok "left in the new system: nothing is left in either place" || fail "leave (new): $(cat "$W/leave"; ls -A "$U" "$S")"
off; boot old; sleep 3
[ -z "$(pgrep -f 'con-uplink.*-user')" ] && ok "and the older system has not joined either" || fail "left (new): the older system has a link"
grep -q manage "$S/mothership-policy.json" || fail "the policy did not stay: $(cat "$S/mothership-policy.json")"
off

# ---- the processes ----
boot new; enrol && online "joined for the second part"
till 10 same "$S" "$U"
up=$(pgrep -u uplink -f "^$D/new/con-uplink.*-user uplink") cc=$(pgrep -u consoled -f "^$D/new/con-consoled.*-listen") run=$(pgrep -u uplink -f " serve ")
[ "$(echo $up | wc -w)$(echo $cc | wc -w)$(echo $run | wc -w)" = 111 ] || fail "processes: con-uplink $up, con-consoled $cc, its runner $run: $(ps -eo pid,user,args)"
for p in $up $run; do
    st=$(tr '\t\n' ' ;' < "/proc/$p/status")
    for want in "Uid: 104 104 104 104;" "Gid: 104 104 104 104;" "Groups: 104 ;" "CapInh: 0000000000000000;" "CapPrm: 0000000000000000;" "CapEff: 0000000000000000;" "CapAmb: 0000000000000000;" "NoNewPrivs: 1;"; do
        case "$st" in *"$want"*) ;; *) fail "process $p: no '$want' in $st" ;; esac
    done
    grep -Eq "^Max data size +$((DATA << 20)) +$((DATA << 20))" "/proc/$p/limits" && grep -Eq '^Max processes +64 +64' "/proc/$p/limits" && grep -Eq '^Max file size +2097152 +2097152' "/proc/$p/limits" && grep -Eq '^Max core file size +0 +0' "/proc/$p/limits" ||
        fail "process $p: limits: $(cat "/proc/$p/limits")"
    [ "$(cat "/proc/$p/oom_score_adj")" -ge 500 ] || fail "process $p: oom_score_adj $(cat "/proc/$p/oom_score_adj")"
    ls -l "/proc/$p/fd" | grep -q "$S\|$L\|:443" && fail "process $p has something of the service's open: $(ls -l "/proc/$p/fd")"
done

# ---- a program in con-uplink's place ----
cat > "$W/taken.py" << 'EOF'
import ctypes, errno, json, os, signal, socket, sys
W, S, U, L, R, cc, account = sys.argv[1:8]
cc = int(cc); bad = 0; V = W + "/var"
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
    for f in ("users.json", "tls-key.pem", "mothership-policy.json", "ports.json", "audit.log", "mothership-key.pem", "mothership.json", "mothership-copy.json"):
        refused("read " + f, rd(S + "/" + f))
        refused("write " + f, lambda: open(S + "/" + f, "ab"))
        refused("replace " + f, lambda: os.rename(U + "/mothership-ca.pem", S + "/" + f))
        refused("link to " + f, lambda: os.link(S + "/" + f, U + "/x"))
    refused("list the service's directory", lambda: os.listdir(S))
    refused("write beside its directory", lambda: open(V + "/x", "w"))
    refused("put something in its directory's place", lambda: os.rename(U, V + "/x"))
    refused("read a port's log", rd(L + "/port-01/2026-12-23.log"))
    refused("list the logs", lambda: os.listdir(L))
    refused("read root's password hash", rd(R + "/accounts/shadow"))
    refused("write the accounts", lambda: open(R + "/accounts/passwd", "ab"))
    refused("reach the attach socket", dial(R + "/console/attach.sock"))
    refused("reach the PAM socket", dial(S + "/pam.sock"))
    refused("put another socket in the mothership socket's place", lambda: os.unlink(R + "/mothership/mothership.sock"))
    refused("mark a leave", lambda: open(R + "/mothership/leaving", "w"))
    for f in ("uplink.leaving", "uplink.held", "uplink.failed", "console.stopped"):
        refused("make root's " + f, lambda: open(R + "/" + f, "w"))
    refused("hold root's lock", rd(R + "/uplink.lock"))
    for d in ("tmp", "shm"):
        refused("write in /" + d, lambda: open(W + "/" + d + "/x", "w"))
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
        if libc.ptrace(16, cc, None, None) != 0: raise OSError(ctypes.get_errno(), "")
    refused("trace con-consoled", trace)
    refused("read con-consoled's memory", rd("/proc/%d/mem" % cc))
    refused("read con-consoled's environment", rd("/proc/%d/environ" % cc))
    refused("look at con-consoled's files", lambda: os.listdir("/proc/%d/fd" % cc))
    for g in (0, signal.SIGTERM, signal.SIGKILL, signal.SIGSTOP):
        refused("send con-consoled signal %d" % g, lambda: os.kill(cc, g))
    refused("become the service's account", lambda: os.setuid(101))
    refused("become root", lambda: os.setuid(0))
    refused("join the group dialout", lambda: os.setgroups([18]))
    for op in ("attach", "settings", "set", "disconnect", "findspeed", "ack"):
        for user in ("root", "admin"):
            a = ask({"op": op, "user": user, "level": "manage", "port": 1, "id": 1, "settings": {"name": "x", "baud": 1200}})
            said('"ok":false' in a and "policy" in a, "is refused %s as %s: %s" % (op, user, a.strip()[:110]))
    said(ask({"op": "ports", "user": "root", "level": "manage"}) == '{"ok":true,"ports":[]}\n', "is shown no ports")
    said('"ports":"none"' in ask({"op": "policy"}), "is told the policy")
    said(open(U + "/mothership-key.pem").read().startswith("-----BEGIN"), "has the unit's key for mothership (its own)")
else:
    said(ask({"op": "policy"}) == "", "gets nothing from the mothership socket")
sys.exit(bad != 0)
EOF
as() { a=$1; shift; setpriv --reuid "$a" --regid "$(id -g "$a")" --clear-groups --bounding-set=-all --no-new-privs "$@"; }
cm policy ports none > /dev/null 2>&1 || fail "policy ports none"
sleep 2
as uplink python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" uplink || bad=$((bad + 1))
if as bob python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" bob > "$W/bob" 2>&1 || ! grep -q "PermissionError" "$W/bob"; then fail "another account reaches the mothership socket: $(cat "$W/bob")"; fi
setpriv --reuid consoled --regid console --clear-groups python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" consoled || bad=$((bad + 1))
python3 -I "$W/taken.py" "$W" "$S" "$U" "$L" "$R" "$cc" root || bad=$((bad + 1))
kill -0 "$cc" || fail "con-consoled is gone"

# ---- what it puts in the enrolment's place, for the service to copy ----
kept=$(hash_of "$S/mothership-key.pem"); users=$(hash_of "$S/users.json")
for how in link fifo directory large garbage; do
    cp -p "$U/mothership-key.pem" "$W/key.was"
    as uplink sh -c 'k=$1/mothership-key.pem; rm -f "$k"
        case $2 in link) ln -s "$3/users.json" "$k" ;; fifo) mkfifo "$k" ;; directory) mkdir "$k" ;; large) head -c 2097152 /dev/zero > "$k"; echo x >> "$k" ;; garbage) echo "{" > "$1/mothership.json" ;; esac' sh "$U" "$how" "$S" 2> /dev/null
    sleep 4
    [ "$(hash_of "$S/users.json")" = "$users" ] && [ -f "$S/mothership-key.pem" ] && [ ! -L "$S/mothership-key.pem" ] || fail "$how in the key's place: $(ls -la "$S")"
    [ $how = garbage ] || [ "$(hash_of "$S/mothership-key.pem")" = "$kept" ] || fail "$how in the key's place: the copy is not what it was"
    kill -0 "$cc" || fail "$how: con-consoled ended"
    as uplink sh -c 'rm -rf "$1/mothership-key.pem"' sh "$U"; cp -p "$W/key.was" "$U/mothership-key.pem"
    cp "$S/mothership.json" "$W/json"; [ $how != garbage ] || { as uplink sh -c 'cat > "$1/mothership.json"' sh "$U" < "$W/json"; }
done
[ $bad = 0 ] && ok "a link, a pipe, a directory, too much in the enrolment's place: the service's copy stays, the service goes on"

# ---- the service ends while its runner is stopped ----
run=$(pgrep -u uplink -f " serve "); kill -STOP "$run"; kill -9 "$cc"
newcc() { cc2=$(pgrep -u consoled -f "^$D/new/con-consoled.*-listen") && [ "$cc2" != "$cc" ] && [ -S "$M" ]; }
till 30 newcc && ! kill -0 "$run" 2> /dev/null && ok "con-consoled ended with its runner stopped: started again, no old runner left" || fail "con-consoled is not started again, or the old runner is left"
cc=${cc2:-0}
# ---- the runner killed by its account ----
till 30 pgrep -u uplink -f " serve "; run=$(pgrep -u uplink -f " serve "); as uplink sh -c 'kill -9 "$1"' sh "$run"
again() { r=$(pgrep -u uplink -f " serve ") && [ "$r" != "$run" ]; }
till 10 again && [ "$(pgrep -u consoled -f "^$D/new/con-consoled.*-listen")" = "$cc" ] && ok "the runner killed by its account: there is another, for the same service" || fail "the runner is not started again"

# ---- the settings' partition filled ----
cat > "$W/fill.py" << 'EOF'
import os, signal, sys, time
U = sys.argv[1]
for g in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT): signal.signal(g, signal.SIG_IGN)
held = open(U + "/gone", "wb", 0); os.unlink(U + "/gone")
def fill(f, n):
    try:
        for i in range(n): f.write(b"x" * 1024)
    except OSError: pass
fill(held, 1000)
i = 0
while i < 400:
    try: f = open(U + "/f%d" % i, "wb", 0)
    except OSError: break
    fill(f, 200); i += 1
open(sys.argv[2], "w").close()
end = time.time() + 120
while time.time() < end:
    if os.fork(): os._exit(0)
    time.sleep(0.002)
EOF
till 40 is_online
as uplink python3 -I "$W/fill.py" "$U" "$W/said/full" > /dev/null 2>&1 &
till 20 test -e "$W/said/full"
[ "$(df -k "$V" | awk 'END { print $(NF - 2) }')" -lt 64 ] || fail "the partition is not full: $(df -k "$V")"
s70 uplink-clean "9000 KiB in it"
[ -z "$(ps -u uplink -o stat=,args= | grep -v '^Z\| serve ')" ] && [ -f "$U/mothership-key.pem" ] && ! ls "$U" | grep -q '^f' && [ "$(df -k "$V" | awk 'END { print $(NF - 2) }')" -gt 8000 ] &&
    ok "uplink-clean: its processes ended, the room is back, the enrolment kept" || fail "uplink-clean: $(ps -u uplink -o pid,stat,args; ls -A "$U"; df -k "$V")"
s70 uplink; sleep 1; pgrep -u uplink -f "con-uplink.*-user uplink" > /dev/null && fail "the link was started again after uplink-clean"
s70 stop; s70 start; till 30 up_new; online "after a start of the service the link is up again" 60

# ---- the web UI's leave and join ----
cat > "$W/web.py" << 'EOF'
import http.client, json, ssl, sys
c = http.client.HTTPSConnection("127.0.0.1", 443, context=ssl._create_unverified_context(), timeout=120)
key = ""
def ask(m, p, body="", kind="application/json", cookie=""):
    c.request(m, p, body, {"Origin": "https://127.0.0.1", "Content-Type": kind, "Cookie": cookie, "X-Con-Ng-Key": key}); r = c.getresponse(); return r, r.read().decode()
r, b = ask("POST", "/login", "name=admin&password=n3w-pass-word", "application/x-www-form-urlencoded")
cookie = "; ".join(v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie")
key = r.getheader("X-Con-Ng-Key") or ""
if not cookie: sys.exit("no login: %d %s" % (r.status, b[:300]))
if sys.argv[1] == "join": ask_ = ("POST", "/api/mothership/join", json.dumps(dict(zip(("address", "name", "code", "fingerprint"), sys.argv[2:]))))
elif sys.argv[1] == "leave": ask_ = ("POST", "/api/mothership/leave", "")
else: ask_ = ("GET", "/api/mothership", "")
r, b = ask(*ask_, cookie=cookie); print(r.status, b.strip())
EOF
web() { python3 -I "$W/web.py" "$@" 2>&1; }
(while sleep 0.3; do [ ! -e "$R/mothership/leaving" ] || s70 uplink; done) > /dev/null 2>&1 & # console-sync's part
half=$!
run=$(pgrep -u uplink -f " serve "); kill -STOP "$run"
a=$(web leave)
case "$a" in "200 "*"left mothership"*) ;; *) fail "the web UI's leave: $a" ;; esac
[ -z "$(ls -A "$U")" ] && [ "$(ls "$S" | grep '^mothership')" = mothership-policy.json ] && web status | grep -q '"configured": *false' &&
    ok "the web UI's leave, with the account's runner stopped by it" || fail "the web UI's leave: $a; $(ls -A "$U"; ls "$S")"
kill $half; kill -CONT "$run" 2> /dev/null
as uplink python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"{\"op\":\"ports\",\"user\":\"root\",\"level\":\"manage\"}\n")
print(s.makefile().read())' "$M" | grep -q "has not joined a mothership" && ok "con-uplink's account is served nothing after it" || fail "served after a leave"
ms newcode unit-7 > "$W/dev"; calm
# shellcheck disable=SC2046
a=$(web join $(joinline)); : > "$W/dev"
case "$a" in "200 "*) ;; *) fail "the web UI's join: $a" ;; esac
s70 uplink; online "joined in the web UI"
till 10 same "$S" "$U" || fail "joined in the web UI: no copy"

# ---- whoever has the account, at work while root cleans up after it ----
victims() { for f in users.json mothership-policy.json network.json x7; do echo "$f" > "$W/kept/$f"; done; }
hostile() {
    victims; rm -f "$W/said/ready"
    as uplink "$D/new/hostile" "$U" "$W/kept" "$W/said/ready" &
    till 20 test -e "$W/said/ready" || fail "the hostile program did not start"
}
hurt() { # WHAT SECONDS
    took=$(($(date +%s) - began))
    [ "$(cat "$W/kept"/* 2>&1 | sort | tr '\n' ' ')" = "mothership-policy.json network.json users.json x7 " ] || fail "$1: root removed files elsewhere: left $(ls "$W/kept" | tr '\n' ' ')"
    [ $took -le "$2" ] || fail "$1: took $took s"
    left=$(ps -u uplink -o stat=,args= | grep -v '^Z\| serve ')
    [ -z "$left" ] || fail "$1: processes of the account are left: $left"
}
for i in 1 2 3; do
    hostile; began=$(date +%s)
    s70 uplink-clean "more than 40 files in it"; hurt "uplink-clean" 45
    [ -f "$U/mothership-key.pem" ] && [ -z "$(ls -A "$U" | grep -v '^mothership')" ] || fail "uplink-clean left: $(ls -A "$U" | head -5 | tr '\n' ' ')"
    hostile; began=$(date +%s)
    cm leave > "$W/leave" 2>&1 || fail "leave: $(cat "$W/leave")"; hurt "a leave" 45
    [ -z "$(ls -A "$U")" ] && [ ! -e "$S/mothership.json" ] || fail "a leave left: $(ls -A "$U" | head -5 | tr '\n' ' ')"
    as uplink sh -c 'echo "{\"address\":\"127.0.0.1:1\",\"name\":\"mine\"}" > "$1/mothership.json"' sh "$U"
    s70 uplink; sleep 3
    pgrep -u uplink -f "con-uplink.*-user uplink" > /dev/null && fail "after a leave an enrolment of the account's own making starts con-uplink"
    [ ! -e "$S/mothership.json" ] || fail "after a leave the service takes an enrolment of the account's own making"
    cm leave > "$W/leave" 2>&1 && [ -z "$(ls -A "$U")" ] || fail "a leave of what the account made itself: $(cat "$W/leave"; ls -A "$U")"
    enrol; till 10 same "$S" "$U" || fail "joined after a hostile program: no copy"
done
[ $bad = 0 ] && ok "the account at work during a clean-up and a leave: nothing elsewhere is touched, none of its processes is left"
i=0; while [ $i -lt 3 ]; do as uplink "$D/new/hostile" kill & i=$((i + 1)); done
sleep 1; began=$(date +%s); hostile_left() { ps -u uplink -o stat=,args= | grep -v '^Z' | grep -q hostile; }
s70 stop; [ $(($(date +%s) - began)) -le 60 ] && ! hostile_left && ok "one that kills all others of the account is ended by a stop" || fail "a stop: $(ps -u uplink -o stat=,args=)"

# ---- con-reset ----
s70 start; till 30 up_new
echo '{}' > "$V/network.good.json"; mkdir -p "$V/fpga"; echo jam > "$V/fpga/multi1_rev1.jam"
hostile; as uplink sh -c 'ln -s "$2" "$1/link"' sh "$U" "$S"; began=$(date +%s)
unit usr/sbin/con-reset -y > "$W/reset" 2>&1 || fail "con-reset: $(cat "$W/reset")"
hurt "con-reset" 100
[ -z "$(ps -u uplink,consoled -o stat= | grep -v Z)" ] || fail "con-reset: left running: $(ps -u uplink,consoled -o pid,user,args)"
[ ! -e "$U" ] && [ -z "$(ls -A "$S")" ] && [ -f "$V/fpga/multi1_rev1.jam" ] && ok "con-reset: the enrolment, its copy and the policy are gone" || fail "con-reset left: $(ls -AR "$V")"
# cut short, finished at the next start
install -d -o uplink -g console -m 0710 "$U"; echo K > "$U/mothership-key.pem"; ln -s "$W/kept" "$U/other"; mkdir "$V/console.reset"; victims
unit usr/sbin/con-reset --finish > "$W/reset" 2>&1 || fail "con-reset --finish: $(cat "$W/reset")"
[ ! -e "$U" ] && [ ! -e "$V/console.reset" ] && [ "$(ls "$W/kept" | wc -l)" = 4 ] && ok "con-reset --finish too" || fail "con-reset --finish left: $(ls -A "$V")"

[ $bad = 0 ] && echo "test_uplink_account: all passed" || { echo "test_uplink_account: $bad failure(s)"; exit 1; }
