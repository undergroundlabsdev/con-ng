#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The defined systems end to end, on the build VM, as root (it runs itself again with
# `sudo -n` if it is not), with the image's own programs: con-consoled, con-attach, the
# outbound client /usr/libexec/con-ng/ssh (OpenSSH with OpenSSL) and con-askpass, each a MIPS
# program run under qemu-mipsel by the VM's binfmt_misc (its entry must have the F flag, so that
# it works in a chroot), in a chroot of a copy of the image's target tree where they find each
# other at the paths they have on the unit; the image's con-mothership and con-reset (shell
# scripts) run by this VM's sh. The devices are tests' SSH servers of this VM's architecture
# (console/tools/sshtestd, built here with the image's host Go): a legacy one (group1-sha1,
# a 768-bit ssh-rsa host key, aes128-cbc and 3des-cbc, hmac-sha1, ssh-rsa signatures) and a
# modern one (ML-KEM, aes256-gcm, an ECDSA P-384 host key). People are tests/systems_e2e.py's
# web clients (TLS, the WebSocket terminal) and the image's con-attach on a terminal. A test
# mothership asks con-consoled's mothership socket as con-uplink does.
#
# Each check prints "ok NAME", "FAIL NAME: why" or "SKIP NAME: why" (tests/systems_e2e.py
# says what each does): define-system, first-connection-legacy, first-connection-modern,
# terminal (takes about 70 s: a system's connection ends 60 s after the last person left),
# end-notice, telnet (a system by Telnet: notice, break, what the device is told), key-login, key-cancel, start-failure-keeps-the-service, host-key-changed,
# wrong-password (30 s: one attempt, then held whatever is typed or attached, until a Test
# connection that works), log-set-aside (a removed system's log is not the next one's),
# backup-no-secrets, mothership-safe-state (the unit says whether it offers its systems; and
# mothership-positive, skipped while the service offers mothership no system), factory-reset,
# damaged-file, no-private-key-in-answers. The service keeps port logs in a folder of the
# chroot (-logs), as on a log card.
#
# Everything runs in a mount namespace of its own (unshare -m: the chroot's /dev nodes, a devpts
# of its own and /proc are mounted there, and go with it), every listener on the loopback (the web UI on
# 127.0.0.1, the devices on 127.0.0.2), and every process is ended by its recorded pid. The
# work directory is removed at the end; nothing of the VM's own system is changed.
#
# With the Opengear's output tree (its con-consoled is the C service) the same checks run on
# its programs, ARM ones under qemu-arm: see systems_e2e.py, "opengear". Its tree has no Go:
# GO names one (the SLC's OUT/host/bin/go). qemu-arm runs them as its default CPU here (the
# service gives its children no environment to name another): that they are ARMv4T programs is
# test_qemu_smoke.sh's and test_units_qemu.sh's to show.
#
# Usage: test_systems_e2e.sh OUT   (OUT is Buildroot's output tree of the SLC or the Opengear)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
out=${1:-}
[ -n "$out" ] || { echo "usage: test_systems_e2e.sh OUT"; exit 2; }
if [ "$(id -u)" != 0 ]; then
    if sudo -n true 2> /dev/null; then
        exec sudo -n env TMPDIR="${TMPDIR:-/tmp}" SYSTEMS_E2E_CONSOLED="${SYSTEMS_E2E_CONSOLED:-}" GO="${GO:-}" sh "$here/${0##*/}" "$out"
    fi
    echo "FAIL: run as root, or as a user who may use sudo -n"
    exit 1
fi
target=$out/target
go=${GO:-$out/host/bin/go}
make=slc arch=mipsel mothership=usr/sbin/con-mothership
[ -f "$target/usr/share/con-ng/web/templates/console.html" ] && make=opengear arch=arm mothership=
for f in usr/sbin/con-consoled usr/bin/con-attach usr/libexec/con-ng/ssh usr/libexec/con-ng/con-askpass \
    $mothership usr/sbin/con-reset; do
    [ -f "$target/$f" ] || { echo "FAIL: no $target/$f (build the image first)"; exit 1; }
done
[ -x "$go" ] || { echo "FAIL: no $go (build the SLC's image first)"; exit 1; }
for c in python3 setpriv unshare chroot mount; do
    command -v "$c" > /dev/null 2>&1 || { echo "FAIL: no $c"; exit 1; }
done
bf=/proc/sys/fs/binfmt_misc/qemu-$arch
if [ "$(head -n 1 "$bf" 2> /dev/null)" != enabled ] || ! grep -q '^flags:.*F' "$bf"; then
    echo "FAIL: this VM does not hand $arch programs to qemu-$arch with binfmt_misc's F flag ($bf)"
    exit 1
fi

# The run's folder in memory, if it has the room: the chroot's /run and /tmp are in it (in memory
# on the unit too), and a disk kept busy by a build has held a write for longer than the 20 s
# the service gives a login test.
base=${TMPDIR:-/tmp}
if [ -w /dev/shm ] && [ "$(df -Pk /dev/shm | awk 'NR == 2 { print $4 }')" -ge 1048576 ]; then base=/dev/shm; fi
W=$(mktemp -d "$base/con-ng-systems-e2e.XXXXXX")
case "$W" in *[!A-Za-z0-9/._-]*) echo "FAIL: odd temporary directory $W"; exit 1 ;; esac
# started PID: the start time of process PID (field 22 of /proc/PID/stat), empty if it is gone.
started() { sed 's/.*) //' "/proc/$1/stat" 2> /dev/null | cut -d' ' -f20; }
# cleanup: only the processes this run started and still recorded (the checks' runner in
# W/runner, and what it started in W/pids, as "PID STARTTIME NAME" while not reaped), each
# only while it is still the same process (its start time): TERM, up to 10 s for each to be
# gone, then KILL; then the work directory. No process is found by a pattern.
cleanup() {
    live=""
    for f in "$W/pids" "$W/runner"; do
        [ -f "$f" ] || continue
        while read -r pid st name; do
            case "$pid" in '' | *[!0-9]*) continue ;; esac
            [ -n "$st" ] && [ "$(started "$pid")" = "$st" ] || continue
            echo "cleanup: ending $name (pid $pid)"
            kill -TERM "$pid" 2> /dev/null || :
            live="$live $pid:$st"
        done < "$f"
    done
    [ -n "$live" ] || echo "cleanup: nothing the run started was still running"
    for e in $live; do
        pid=${e%%:*} st=${e#*:} i=0
        while [ "$(started "$pid")" = "$st" ] && [ $i -lt 100 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        if [ "$(started "$pid")" = "$st" ]; then
            echo "cleanup: pid $pid still there after 10 s: KILL"
            kill -KILL "$pid" 2> /dev/null || :
            sleep 0.2
        fi
    done
    # The mounts were in the namespace, which has ended with its processes: here they are
    # empty directories.
    rm -rf "${W:?}"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
chmod 0755 "$W"

echo "== the test's SSH server, for this VM"
(cd "$repo/console" && env -u GOFIPS140 GOTOOLCHAIN=local GOFLAGS=-mod=vendor CGO_ENABLED=0 HOME="$W/home" \
    GOCACHE="$W/gocache" GOPATH="$W/gopath" "$go" build -trimpath -o "$W/sshtestd" ./tools/sshtestd) ||
    { echo "FAIL: sshtestd does not build"; exit 1; }
chmod 0755 "$W/sshtestd"
rm -rf "$W/gocache" "$W/gopath" "$W/home"

echo "== the image's target tree, with the unit's accounts and the test's people"
T=$W/t
cp -a "$target" "$T"
# The image's accounts (package con-ng-console's users table: consoled 101, group console 102),
# and the people of the test: alice and bob, in the group console as the service's users are.
if [ $make = opengear ]; then # its accounts are made at the unit's start
    rm -f "$T/etc/passwd" "$T/etc/group"
    printf 'root:x:0:0:root:/root:/bin/sh\n' > "$T/etc/passwd"
    printf 'root:x:0:\ndialout:x:18:\n' > "$T/etc/group"
fi
cat >> "$T/etc/passwd" << 'EOF'
consoled:x:101:102:con-ng console service:/:/bin/false
alice:x:2001:102:console user:/var/empty:/bin/false
bob:x:2002:102:console user:/var/empty:/bin/false
EOF
sed -i 's/^dialout:x:18:$/dialout:x:18:consoled/' "$T/etc/group"
# The Opengear's users count from 2000 (its administrator is root, uid 0).
[ $make = slc ] || sed -i 's/^alice:x:2001/alice:x:2000/; s/^bob:x:2002/bob:x:2001/' "$T/etc/passwd"
echo "console:x:102:" >> "$T/etc/group"
# For a diagnosis only: SYSTEMS_E2E_CONSOLED names another con-consoled (a MIPS build of
# the same tree, say with the web server's error log on) to run in the image's place.
if [ -n "${SYSTEMS_E2E_CONSOLED:-}" ]; then
    echo "NOTE: con-consoled is $SYSTEMS_E2E_CONSOLED, not the image's"
    cp "$SYSTEMS_E2E_CONSOLED" "$T/usr/sbin/con-consoled"
    # and this tree's pages, which the SLC's program has in it
    [ $make = slc ] || cp "$repo"/console/internal/web/templates/*.html "$T/usr/share/con-ng/web/templates/"
fi
mkdir -p "$T/var/lib/con-ng" "$T/run/con-ng/console" "$T/var/empty" "$T/proc" "$T/dev/pts" "$T/tmp"
# /tmp is a tmpfs for everyone on the unit (the settings restore works in it).
chmod 1777 "$T/tmp"
install -d -o 101 -g 102 -m 0700 "$T/var/lib/con-ng/console"
chown 101:102 "$T/run/con-ng/console"
install -d -o 101 -g 102 -m 0750 "$T/run/con-ng/web"
chmod 0750 "$T/run/con-ng/console"
for d in null zero random urandom tty; do
    rm -f "$T/dev/$d"
    : > "$T/dev/$d"
done
# Terminals from a devpts of the chroot's own (a bind of the VM's /dev/ptmx finds no pts).
rm -f "$T/dev/ptmx"
ln -s pts/ptmx "$T/dev/ptmx"

echo "== the checks"
rc=0
unshare --mount --propagation private sh -eu -c '
    T=$1; shift
    for d in null zero random urandom tty; do mount --bind "/dev/$d" "$T/dev/$d"; done
    mount -t devpts -o newinstance,ptmxmode=0666,mode=0620 devpts "$T/dev/pts"
    mount -t proc proc "$T/proc"
    exec python3 -I "$@"
' sh "$T" "$here/systems_e2e.py" run "$W" $([ $make = slc ] || echo $make) &
runner=$!
echo "$runner $(started "$runner") the-checks-runner" > "$W/runner"
wait "$runner" || rc=$?
exit $rc
