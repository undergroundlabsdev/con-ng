#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear's commands: every one answers help, -h and --help on its standard output with exit code
# 0, whatever state the unit is in; without a word that they need they say the same on standard error,
# with the exit code of before; con-settings hands con-usb what it is given; the line at a login. Run
# from the repository root.
set -u
O=$PWD/br-external/board/opengear-im42xx/rootfs-overlay
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
[ "$(ls "$O"/usr/sbin/con-* | wc -l)" -ge 11 ] || fail "the commands are not there"
BB=
command -v busybox > /dev/null 2>&1 && BB="busybox sh"

for sh in sh "$BB"; do
    [ -n "$sh" ] || continue
    for f in "$O"/usr/sbin/con-*; do
        n=${f##*/}
        [ -x "$f" ] || fail "$n is not executable"
        for w in help -h --help; do
            env -i PATH="$PATH" CON_NG_RUN="$T/none" CON_NG_STATE_DIR="$T/none" CON_NG_CONSOLED="$T/none/x" CON_NG_CON_USB="$T/none/x" $sh "$f" $w > "$T/out" 2> "$T/err" < /dev/null
            rc=$?
            [ $rc = 0 ] && [ ! -s "$T/err" ] || fail "$n $w ($sh): status $rc, $(cat "$T/err")"
            grep -q "$n" "$T/out" || fail "$n $w ($sh): does not show how it is used"
            grep -q '^#\|SPDX\|CON_NG_\|/etc/init.d' "$T/out" && fail "$n $w shows what is not for people"
        done
        [ ! -e "$T/none" ] || fail "$n help made something"
    done
    for c in con-net:1 con-tftp:1 con-cert:1 con-crypto:1 con-mothership:2 con-settings:2 con-usb:2 con-flash:2; do
        n=${c%:*}
        $sh "$O/usr/sbin/$n" > "$T/out" 2> "$T/err" < /dev/null; rc=$?
        [ $rc = "${c#*:}" ] && [ ! -s "$T/out" ] && grep -q "$n" "$T/err" || fail "$n alone ($sh): status $rc, $(head -c 300 "$T/out" "$T/err")"
    done

    # con-settings: con-usb's words
    printf '#!/bin/sh\necho "$*"\nexit 3\n' > "$T/usb"; chmod +x "$T/usb"
    cs() { CON_NG_CON_USB="$T/usb" $sh "$O/usr/sbin/con-settings" "$@" 2> "$T/err"; }
    is() { # is WANTED WORD...
        want=$1; shift
        got=$(cs "$@"); rc=$?
        [ "$got" = "$want" ] && [ $rc = 3 ] || fail "con-settings $* ($sh): '$got', status $rc"
    }
    is settings list
    is copy backup
    is "settings-to-flash 4" restore 4
    is "settings-to-flash -y 4 systems-settings usb-rights" -y restore 4 systems-settings usb-rights
    for bad in "restore" "restore x" "restore /tmp/file" "restore -n 4" "restore 4;id" "list 3" "backup x" "format" "-y"; do
        got=$(cs $bad); rc=$?
        [ -z "$got" ] && [ $rc = 2 ] && grep -q "con-settings list" "$T/err" || fail "con-settings $bad ($sh): '$got', status $rc"
    done
done

# The line at a login: with a prompt on a terminal, and never otherwise.
p=$O/etc/profile.d/prompt.sh
[ -z "$(PS1=x sh -c ". $p" 2>&1)" ] || fail "the login line comes without a terminal"
[ -z "$(sh -c "unset PS1; . $p" 2>&1)" ] || fail "the login line comes without a prompt"
if command -v script > /dev/null 2>&1; then
    script -qec "env PS1=x sh -c '. $p'" /dev/null < /dev/null | tr -d '\r' | grep -qx 'Commands: con-help' || fail "no line at a login"
fi

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
