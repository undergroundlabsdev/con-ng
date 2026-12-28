#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The firmware update from the web page, the whole way, as an ordinary user and in namespaces of its
# own (user, mount, network, process: no port and no file of the machine is used): a client with TLS ->
# the image's lighttpd with this tree's lighttpd.conf -> this tree's con-consoled (both ARM, under
# qemu-user) -> the request file, taken by console-sync's own update_helper -> con-consoled
# update-helper -> this tree's con-flash, on test_con_flash.sh's flash made of files. S70console and
# S60lighttpd are stand-ins, but they really stop and start the service and lighttpd.
#
# Usage: test_web_update.sh [OUT [CASE...]]
#   OUT   Buildroot's output tree (default /srv/slc16/out-opengear): its compiler, lighttpd and image.bin.
#         It runs on the build VM.
#   test_web_update.sh - accounts
#         that case alone, without OUT and with this machine's compiler. It needs newuidmap and
#         a range in /etc/subuid; without them it is left out, and that is said.
# Cases:
#   full      sent, checked, the present image kept as the second, written, a restart; U-Boot's block unchanged
#   trial     the boot record says one start from the drive, then the flash again
#   refuse    an SLC image refused with its text while it is still being sent; one cut half way: nothing left
#   doubt     no drive, a write that fails after the erase: the services come back, what is said, the image in
#             RAM stays whatever is sent, and is written then
#   later     an image in RAM, then one on the drive: the later one is shown and written
#   look      somebody only looked at the page (and a helper nobody asks waits): con-usb prepare goes on
#   turns     a drive that reads differently the second time: not written
#   accounts  the service as consoled, the helper as root, as on the unit: an update sent and
#             written; a third account does not reach the helper, nor is it heard if it does. Then the case
#             mothership: an update over the mothership socket, as con-uplink's account, a trial, a drop, the flash
set -u

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
OUT=${1:-/srv/slc16/out-opengear}
[ $# = 0 ] || shift
[ $# != 0 ] || { [ "$OUT" = - ] && set -- accounts || set -- full trial refuse doubt later look turns accounts; }
overlay=$repo/br-external/board/opengear-im42xx/rootfs-overlay
cd "$repo" || exit 1

if [ -z "${IN_NAMESPACE:-}" ]; then
    export IN_NAMESPACE=1 SIGNALS_RESET=1 # (test_con_flash.sh would reset them by starting itself again)
    rest="" rc=0
    for c in "$@"; do [ "$c" = accounts ] || rest="$rest $c"; done
    # shellcheck disable=SC2086 # a list of words
    [ -z "$rest" ] || timeout -k 10 1500 unshare -Urmnp -f --mount-proc --kill-child env --default-signal=HUP,INT,QUIT,TERM sh "$0" "$OUT" $rest || rc=1
    case " $* " in *" accounts "*)
        if command -v newuidmap > /dev/null && unshare -Ur --map-auto true 2> /dev/null; then
            timeout -k 10 600 unshare -Urmnp --map-auto -f --mount-proc --kill-child env --default-signal=HUP,INT,QUIT,TERM sh "$0" "$OUT" accounts || rc=1
        else
            echo "NOT RUN: accounts (no newuidmap or no range in /etc/subuid here)"
        fi ;;
    esac
    [ $rc = 0 ] && echo "PASS: the update from the web page" || echo "FAIL"
    exit $rc
fi

ulimit -u 6000 2> /dev/null
mount -t tmpfs tmpfs /run && mkdir -p /run/con-ng /run/w || exit 1
top=/run/w/top.sh

# test_con_flash.sh's stand-ins (up to its suite; it makes $T and removes it), then its drive() and rec().
awk '/^run_suite\(\) \{/ {exit} {print}' "$here/test_con_flash.sh" > $top
# shellcheck disable=SC1090
. $top
SH=sh
eval "$(sed -n '/^rec() {/p;/^gsum=/p' "$here/test_con_flash.sh" | sort -u)"
[ -n "$gsum" ] && [ -n "$T" ] || exit 1
ok() { echo "ok: $*"; }
check() { # check TEXT COMMAND...: whether it succeeds
    what=$1
    shift
    if "$@"; then ok "$what"; else fail "$what: ${said:-}"; fi
}
says() { case "$said" in *"$1"*) true ;; *) false ;; esac; }
within() { # within SECONDS COMMAND...
    n=$(($1 * 5))
    shift
    until "$@"; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.2; done
}

W=/run/w
mkdir -p $W/web $W/state $W/logs $W/dev $W/www
chmod 0755 /run $W
chmod 0700 $W/state $W/logs
export TOKEN_FILE=$T/token
client() { said=$(python3 -I "$here/web_update_client.py" "$@" 2>&1 | tail -n 1); }

accounts=""
[ "$1" != accounts ] || accounts=yes
if [ -n "$accounts" ]; then
    # This machine's own program, at the unit's own paths, and the unit's account in a passwd of its own.
    make -s -C console-c -j4 BUILD="$T/cbuild" "$T/cbuild/con-consoled" > "$T/make.out" 2>&1 || { tail -n 5 "$T/make.out"; exit 1; }
    cp "$T/cbuild/con-consoled" $W/con-consoled
    rm -rf "$T/cbuild"
    printf 'root:x:0:0:root:/:/bin/sh\nconsoled:x:2000:2000::/:/bin/false\nuplink:x:2003:2003::/:/bin/false\nother:x:2001:2001::/:/bin/false\n' > $W/passwd
    printf 'root:x:0:\nconsoled:x:2000:\nconsole:x:2002:\nuplink:x:2003:\nother:x:2001:\n' > $W/group
    mount --bind $W/passwd /etc/passwd && mount --bind $W/group /etc/group || exit 1
    CONSOLED=$W/con-consoled
    export WEB=$W/web/web.sock
    chown -R 2000:2000 $W/web $W/state $W/logs
    install -d -o 2000 -g 2003 -m 0750 $W/mship
    install -d -o 2003 -g 2003 -m 0700 $W/upstate
    set -- accounts mothership
else
    ip link set lo up || exit 1
    target=$OUT/target
    cc=$(ls "$OUT"/host/bin/arm-buildroot-linux-*-gcc 2> /dev/null | head -n 1)
    [ -n "$cc" ] && [ -x "$target/usr/sbin/lighttpd" ] && [ -f "$OUT/images/image.bin" ] ||
        { echo "FAIL: no compiler, lighttpd or image.bin in $OUT (make opengear-build)"; exit 1; }
    "$cc" -shared -fPIC -o "$T/novdso.so" "$here/qemu-no-vdso.c" || exit 1
    make -s -C console-c -j4 WERROR= CFLAGS=-Os CC="$cc" BUILD="$T/cbuild" "$T/cbuild/con-consoled" > "$T/make.out" 2>&1 ||
        { tail -n 5 "$T/make.out"; exit 1; }
    cp "$T/cbuild/con-consoled" $W/con-consoled
    rm -rf "$T/cbuild"
    ARM="qemu-arm -cpu ti925t -L $target -E LD_PRELOAD=$T/novdso.so"
    CONSOLED="$ARM $W/con-consoled"
    export WEB=127.0.0.1:28443 CERT=$W/cert
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -subj /CN=con-ng \
        -keyout $W/key -out $W/cert 2> /dev/null
    cat $W/key $W/cert > $W/pem
    sed -e "s|/run/con-ng/tls/pem|$W/pem|" -e "s|/run/con-ng/tls/crypto\.con\[f\]|$W/crypto.con[f]|" \
        -e "s|\"/etc/lighttpd/assets\.con\[f\]\"|\"$W/assets.con[f]\"|" -e "s|/usr/share/con-ng/web|$W/www|g" \
        -e "s|/run/con-ng/web/web.sock|$W/web/web.sock|" -e "s|^server.pid-file = .*|server.pid-file = \"$W/lighttpd.pid\"|" \
        -e "s|^server.errorlog-use-syslog = .*|server.errorlog = \"$W/error.log\"|" -e 's|"0\.0\.0\.0|"127.0.0.1|g' \
        -e '/^\$SERVER\["socket"\] == "\[::\]/d' -e 's|:443"|:28443"|g' -e 's|^server.port = 80$|server.port = 28080|' \
        -e '/^server.username/d' -e '/^server.groupname/d' "$overlay/etc/lighttpd/lighttpd.conf" > $W/lighttpd.conf
fi
mkdir -p $W/www/static $W/www/templates $W/www/term
cp -r console/internal/web/static/. $W/www/static/
cp console/internal/web/templates/*.html $W/www/templates/
cp -r console/internal/webterm/term/. $W/www/term/
chmod -R a+rX $W/www $W/con-consoled

# The service and lighttpd, stopped and started by con-flash as S70console and S60lighttpd do.
cat > "$T/bin/s70" << EOF
#!/bin/sh
echo "s70 \$*" >> "$T/calls"
case \$1 in
stop)
    p=\$(cat "$T/svc.pid" 2> /dev/null) || exit 0
    kill \$p 2> /dev/null
    n=0
    while kill -0 \$p 2> /dev/null && [ \$n -lt 100 ]; do sleep 0.1; n=\$((n + 1)); done
    rm -f "$T/svc.pid" $W/web/web.sock ;;
start)
    $CONSOLED -state $W/state -ports $W/dev/tty%d -first 1 -attach-socket $W/web/attach.sock -pam-socket $W/state/pam.sock \
        -web-socket $W/web/web.sock -web-files $W/www -logs $W/logs ${accounts:+-user consoled -mothership-socket $W/mship/mothership.sock -uplink-user uplink -uplink-state $W/upstate} >> "$T/service.log" 2>&1 < /dev/null &
    echo \$! > "$T/svc.pid" ;;
esac
exit 0
EOF
cat > "$T/bin/s60" << EOF
#!/bin/sh
echo "s60 \$*" >> "$T/calls"
[ -z "$accounts" ] || exit 0
case \$1 in
stop) [ ! -f "$T/lt.pid" ] || kill \$(cat "$T/lt.pid") 2> /dev/null ;;
start)
    ${ARM:-} ${target:-}/usr/sbin/lighttpd -D -f $W/lighttpd.conf >> "$T/lighttpd.out" 2>&1 < /dev/null &
    echo \$! > "$T/lt.pid" ;;
esac
exit 0
EOF
# con-flash with the stand-ins' surroundings (as cf has them); who asks comes from the helper.
printf 'export -p > "%s"\n' "$T/cfenv.all" > "$T/bin/dumpenv"
printf '#!/bin/sh\nunset LD_PRELOAD\n. "%s"\nexec sh "%s" "$@"\n' "$T/cfenv" "$CF" > "$T/bin/con-flash"
# con-consoled as console-sync calls it.
if [ -n "$accounts" ]; then
    # the unit's own paths: nothing but "update-helper" is said
    ln -s $W/con-consoled "$T/bin/cons"
    mkdir $W/sbin && cp "$T/bin/con-flash" $W/sbin/con-flash && ln -s $W/con-consoled $W/sbin/con-consoled || exit 1
    printf '#!/bin/sh\nexit 0\n' > $W/sbin/con-power # (con-flash's restarts are test_con_flash.sh's)
    chmod 0755 $W/sbin/con-flash $W/sbin/con-power
    mount --bind $W/sbin /usr/sbin || exit 1
else
    printf '#!/bin/sh\n[ "$1" != update-helper ] || set -- update-helper "%s" "%s"\nexec %s "$@"\n' \
        "$T/run" "$T/bin/con-flash" "$CONSOLED" > "$T/bin/cons"
fi
chmod +x "$T"/bin/s70 "$T"/bin/s60 "$T"/bin/con-flash "$T"/bin/cons 2> /dev/null
mount --bind "$T/run" /run/con-ng || exit 1

# console-sync's own function, every second.
helpers() {
    eval "$(sed -n '/^update_helper() {/,/^}/p' "$overlay/usr/lib/con-ng/console-sync")"
    RUN=/run/con-ng BIN=$T/bin/cons
    logger() { cat >> "$T/helper.log"; }
    while :; do update_helper; sleep 1; done
}
helpers &

login() { within 60 test -S $W/web/web.sock && sleep 1 && client login root n3w-pass-word; }
up() { # up drive|nodrive: a unit running from its flash, with the drive in use or not, logged in
    "$T/bin/s70" stop
    "$T/bin/s60" stop
    fresh flash
    dd if="$T/good.bin" of="$T/dev/mtd3" conv=notrunc 2> /dev/null
    [ "$1" = nodrive ] || mkdir -p "$T/drive/images"
    mkdir -p "$T/run/console"
    [ -z "$accounts" ] || { chown 2000:2000 "$T/run/console"; chmod 0755 "$T/run"; chmod 0700 "$T/run/console"; }
    : > "$T/run/boot-confirmed"
    rm -f "$T/run/no-way-back"
    printf 'con-consoled\nlighttpd\n' > "$T/running" # (cf makes the /proc con-flash sees from it)
    CF_RUN="$T/bin/dumpenv" cf
    grep -v 'SSH_CLIENT=\|DOAS_USER=\|PWD=\|CF_RUN\|TOKEN_FILE\|WEB=' "$T/cfenv.all" > "$T/cfenv"
    if [ -n "$accounts" ]; then as="setpriv --reuid 2000 --regid 2000 --clear-groups"; else as=""; fi
    # shellcheck disable=SC2086 # commands with their arguments
    printf 'n3w-pass-word\n' | $as $CONSOLED -state $W/state -accounts-out $W/state/accounts-out passwd root > "$T/pw" 2>&1 || true # (no accounts to write here)
    "$T/bin/s70" start
    "$T/bin/s60" start
    login
    client wait
}
restarted() { grep -q "^reboot" "$T/calls"; }
flash_is() { [ "$(region "$T/dev/mtd3" 0 "$(size_of "$1")")" = "$(sum "$1")" ]; }
image=$T/good2.bin
[ -n "$accounts" ] || image=$OUT/images/image.bin
isum=$(sum "$image")
started_again() { [ "$(grep -c "^s70 start" "$T/calls")" -ge "$1" ]; }

case_full() {
    up drive
    check "full: the state" says '"flash":"con-ng"'
    client put "$image"
    check "full: the image is taken" says '200 {"busy":"check"'
    client wait
    check "full: it is ready" says "\"ready\":{\"sha256\":\"$isum\""
    check "full: the present image is the second" test "$(sum "$T/drive/images/second.bin")" = "$gsum"
    check "full: the flash is as it was" flash_is "$T/good.bin"
    client write "$isum"
    check "full: the write begins" says '200 {"busy":"write"'
    check "full: a restart" within 300 restarted
    check "full: the flash holds the image" flash_is "$image"
    check "full: U-Boot's block" test "$(sum "$T/dev/mtd0")" = "$(sum "$T/uboot.bin")"
}

case_trial() {
    up drive
    client put "$image"
    client wait
    client try "$isum"
    check "trial: it begins" says '200 {"busy":"try"'
    check "trial: a restart" within 100 restarted
    check "trial: the next start is the drive's" test "$(rec decide)" = "trial next"
    rec add F 1 > /dev/null 2>&1
    check "trial: the one after is the flash's" test "$(rec decide)" = flash
    check "trial: the flash is as it was" flash_is "$T/good.bin"
}

case_refuse() {
    up drive
    { printf hsqs; tail -c +5 "$image"; } > "$T/slc.bin"
    for rate in 100000000 3000000; do
        client put "$T/slc.bin" - $rate
        check "refuse: an SLC image, $rate bytes a second" says "400 {\"error\":\"this is a system image for the SLC, not an Opengear image: nothing was changed\"}"
    done
    client put "$image" 300000
    client wait
    check "refuse: cut off" says '"error":"the image ended after '
    check "refuse: nothing left" test ! -e "$T/drive/upload.bin" -a ! -e "$T/drive/images/next.bin"
    check "refuse: the flash is as it was" flash_is "$T/good.bin"
}

case_doubt() {
    up nodrive
    client put "$image"
    check "doubt: no drive, so no way back: not taken" says "409 "
    check "doubt: why" says "the internal USB drive is not in use"
    grant # (an administrator has allowed it, on the command line)
    client put "$image"
    client wait
    check "doubt: the image is in RAM" says '"where":"ram"'
    n=$(grep -c "^s70 start" "$T/calls")
    echo 9 > "$T/dd-fails"
    client write "$isum"
    check "doubt: the services come back" within 200 started_again $((n + 1))
    echo 0 > "$T/dd-fails"
    login
    client wait
    check "doubt: the flash is in doubt" says '"flash":"unsure"'
    check "doubt: what failed, and what to do" says "writing con-ng-image failed; the image partition may now hold no bootable image. Do not restart: write an image again"
    set -- $(sed -n 's/^SigIgn:[^0-9a-f]*//p' "/proc/$(cat "$T/svc.pid")/status")
    said=$1
    check "doubt: the service has its SIGHUP" test $((0x$1 & 1)) = 0
    head -c 300000 /dev/zero > "$T/junk.bin"
    client put "$T/junk.bin"
    check "doubt: a wrong file is refused" says "400 "
    client put "$image" 300000
    client wait
    check "doubt: the whole image is still there, and shown" says "\"sha256\":\"$isum\""
    check "doubt: it is the same" test "$(sum "$T/run/update/image.bin")" = "$isum"
    client write "$isum"
    check "doubt: a restart" within 300 restarted
    check "doubt: the flash holds the image" flash_is "$image"
}

case_later() {
    up nodrive
    grant
    client put "$T/good2.bin"
    client wait
    check "later: the first is in RAM" says "\"sha256\":\"$g2sum\""
    mkdir -p "$T/drive/images"
    client put "$image"
    client wait
    check "later: the second is shown" says "\"ready\":{\"sha256\":\"$isum\""
    client write "$isum"
    check "later: the second is written" says '200 {"busy":"write"'
    check "later: a restart" within 300 restarted
    check "later: the flash holds the second" flash_is "$image"
}

# con-usb prepare with no drive in the unit: what it says once it is past the locks.
past="no internal drive on USB port"
prepare() {
    mkdir -p "$T/noblock"
    said=$(echo erase | env CON_NG_RUN="$T/run" CON_NG_SYS_BLOCK="$T/noblock" CON_NG_ROOT_ONLY=no CON_NG_OWNERS="$(id -u)" \
        CON_NG_AS_CONSOLED=1 CON_NG_FOLDER_LIB="$overlay/usr/lib/con-ng/consoled-folder" sh "$overlay/usr/sbin/con-usb" prepare 2>&1)
}
case_look() {
    up drive
    for i in 1 2 3; do
        "$T/bin/s70" stop
        "$T/bin/s70" start
        login
        client wait
        prepare
        check "look: prepare after look $i at the page" says "$past"
    done
    within 40 flock -n "$T/run/update.lock" true
    : > "$T/run/console/update.request"
    check "look: a helper nobody asks" within 20 test -S "$T/run/update.sock"
    check "look: it holds its lock" sh -c '! flock -n "$1" true' - "$T/run/update.lock"
    prepare
    check "look: prepare waits for it and goes on" says "$past"
    check "look: the lock's mode" test "$(stat -c %a "$T/run/update.lock")" = 600
}

case_turns() {
    up drive
    client put "$image"
    client wait
    rm -f "$T/turned"
    real=$(command -v sha256sum)
    cat > "$T/bin/sha256sum" << EOF
#!/bin/sh
"$real" "\$@"
rc=\$?
case "\${1:-}" in */next.bin) [ -e "$T/turned" ] || { : > "$T/turned"; printf X | dd of="\$1" bs=1 seek=1000000 conv=notrunc 2> /dev/null; } ;; esac
exit \$rc
EOF
    chmod +x "$T/bin/sha256sum"
    n=$(grep -c "^s70 start" "$T/calls")
    client write "$isum"
    within 100 test -e "$T/turned"
    client wait
    rm -f "$T/bin/sha256sum"
    check "turns: refused" says "reads differently the second time"
    check "turns: the flash is as it was" flash_is "$T/good.bin"
    check "turns: no restart" test "$(grep -c "^reboot" "$T/calls")" = 0
}

# as ACCOUNT: a request to the helper's socket by that uid, as the service makes it: what comes of it.
as_uid() {
    setpriv --reuid "$1" --regid "$1" --clear-groups python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
try:
    s.connect("/run/con-ng/update.sock")
    s.sendall(b"look\n")
    print("answer:", s.recv(100))
except OSError as e:
    print(type(e).__name__)' 2>&1
}

case_accounts() {
    up drive
    said=$(sed -n 's/^Uid:[^0-9]*\([0-9]*\).*/\1/p' "/proc/$(cat "$T/svc.pid")/status")
    check "accounts: the service is consoled" test "$said" = 2000
    said=$(stat -c %U:%a /run/con-ng/console)
    check "accounts: its folder" test "$said" = consoled:700
    client put "$image"
    check "accounts: the image is taken" says '200 {"busy":"check"'
    client wait
    check "accounts: it is ready" says "\"ready\":{\"sha256\":\"$isum\""
    said=$(stat -c %U:%a "$T/drive/images/next.bin")
    check "accounts: root's on the drive" test "${said%%:*}" = root
    # a helper waiting for its asker: a third account
    : > "$T/calls"
    : > /run/con-ng/console/update.request
    within 10 test -S /run/con-ng/update.sock
    said=$(stat -c %U:%a /run/con-ng/update.sock)
    check "accounts: the socket is the service's alone" test "$said" = consoled:600
    said=$(as_uid 2001)
    check "accounts: a third account cannot connect" test "$said" = PermissionError
    # and with the socket's mode out of the way: the helper itself looks at who it is
    chmod 0666 /run/con-ng/update.sock
    : > "$T/helper.log"
    said=$(as_uid 2001)
    check "accounts: a third account gets no answer" test "$said" = "answer: b''" -o "$said" = ConnectionResetError
    within 10 grep -q "asked for by another account: refused" "$T/helper.log"
    said=$(cat "$T/helper.log")
    check "accounts: it is refused by its account" says "asked for by another account: refused"
    client write "$isum"
    check "accounts: the write begins" says '200 {"busy":"write"'
    check "accounts: a restart" within 100 restarted
    check "accounts: the flash holds the image" flash_is "$image"
}

mship() { said=$(SOCK=$W/mship/mothership.sock setpriv --reuid 2003 --regid 2003 --clear-groups python3 -I $W/mship_client.py "$@" 2>&1 | tail -n 1); }
mstate() { mship ask "$1" && says "\"state\":\"$2\""; }
mship_file() { printf '%s\n' "$2" > "$W/state/$1"; chown 2000:2000 "$W/state/$1"; }
peak() { sed -n 's/^VmHWM:[^0-9]*\([0-9]*\).*/\1/p' "/proc/$(cat "$T/svc.pid")/status"; }
job=1111111111111111111111111111111
case_mothership() {
    cp "$here/mship_update_client.py" $W/mship_client.py && chmod 0755 $W/mship_client.py
    cp "$image" $W/image.bin && chmod 0644 $W/image.bin
    mship_file mothership-joined "joined 0123456789abcdef0123456789abcdef"
    mship_file mothership-policy.json '{"updates":"on"}'
    up drive
    echo flash > "$T/run/image-running"
    mship offer ${job}1 $W/image.bin
    check "mothership: off until it is turned on" says "does not let mothership update it"
    mship_file mothership-updates.json '{"take-updates":"on","for":"0123456789abcdef0123456789abcdef"}'
    mship offer ${job}1 $W/image.bin
    check "mothership: the job is taken" test "$said" = '{"ok":true}'
    mship image ${job}1 "$T/none" # (no such file: that one breaks off)
    was=$(peak)
    mship image ${job}1 $W/image.bin
    check "mothership: the image, every byte of it confirmed" test "$said" = "done after $(size_of "$image") taken"
    now=$(peak)
    echo "the service's peak: $was KB before the image, $now KB after it"
    check "mothership: the service holds none of it" test $((now - was)) -lt 600
    check "mothership: it is staged" test "$(cat "$T/drive/images/next.sha256")" = "$isum"
    check "mothership: the present image is the second" test "$(sum "$T/drive/images/second.bin")" = "$gsum"
    check "mothership: nothing is in RAM" test ! -e "$T/run/update/image.bin" -a ! -e "$T/run/update/image.new"
    check "mothership: the page shows it" client wait
    check "mothership: with who asked" says '"mothership":{"id":"11111111111111111111111111111111","label":"2.0"'
    check "mothership: ready" mstate ${job}1 ready
    : > "$T/calls"
    mship start ${job}1 trial
    check "mothership: the trial: a restart" within 100 restarted
    check "mothership: the next start is the drive's" test "$(rec decide)" = "trial next"
    check "mothership: the flash is as it was" flash_is "$T/good.bin"
    "$T/bin/s70" stop
    "$T/bin/s70" start # (the unit goes down and has not: the state stays)
    within 20 test -S $W/mship/mothership.sock
    sleep 5
    check "mothership: the trial is asked for" mstate ${job}1 asked-trial
    rm -f $W/state/update-job.json
    up drive
    mship offer ${job}2 $W/image.bin
    mship image ${job}2 $W/image.bin
    check "mothership: the next job's image" test "$said" = "done after $(size_of "$image") taken"
    mship drop ${job}2
    check "mothership: it is dropped" says '"state":"dropped"'
    check "mothership: the image is deleted from the drive" within 40 test ! -e "$T/drive/images/next.bin"
    mship offer ${job}3 $W/image.bin
    mship image ${job}3 $W/image.bin
    cp "$T/drive/images/second.bin" "$T/second.was"
    printf X | dd of="$T/drive/images/second.bin" bs=1 seek=1000000 conv=notrunc 2> /dev/null
    mship start ${job}3 final
    check "mothership: no flash write with a damaged second image" says "is damaged: nothing was changed"
    check "mothership: the flash is as it was still" flash_is "$T/good.bin"
    check "mothership: ready still" mstate ${job}3 ready
    cat "$T/second.was" > "$T/drive/images/second.bin"
    : > "$T/calls"
    mship start ${job}3 final
    check "mothership: the write: a restart" within 100 restarted
    check "mothership: the flash holds the image" flash_is "$image"
}

for c in "$@"; do
    echo "== $c"
    "case_$c"
    echo none > "$T/hooks"
done
"$T/bin/s70" stop
"$T/bin/s60" stop
if [ "$failures" != 0 ]; then
    echo "-- the helpers said:"
    tail -n 20 "$T/helper.log" 2> /dev/null
    echo "-- the service said:"
    tail -n 10 "$T/service.log" 2> /dev/null
    echo "$failures failure(s)"
    exit 1
fi
exit 0
