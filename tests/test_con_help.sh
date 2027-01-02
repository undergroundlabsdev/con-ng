#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# con-help lists every command that the images of both makes install for people, and none that is not
# there; and every command of the SLC's and of both makes answers help, -h and --help on its standard
# output, with exit code 0, whatever state the unit is in. Run from the repository root.
set -u
R=$PWD
slc=$R/br-external/board/con-ng/rootfs-overlay og=$R/br-external/board/opengear-im42xx/rootfs-overlay
pam=$R/br-external/package/con-ng-pam help=$R/br-external/package/con-ng-pam/src/power/con-help
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

# Programs of the unit's own, not for people.
not_for_people="con-consoled con-uplink con-hold con-help con-announce con-neighbours con-recovery con-aaa-tls con-devtls"
of_make() { # of_make OVERLAY MK...: the commands its image has
    o=$1; shift
    ls "$o/usr/sbin" "$o/usr/bin" 2> /dev/null | grep '^con-'
    cat "$@" | grep 'INSTALL' | sed -n 's|.*$(TARGET_DIR)/usr/s*bin/\(con-[a-z0-9-]*\).*|\1|p'
}
listed() { sed -n 's/^c \(con-[a-z0-9-]*\) .*/\1/p' "$help"; }
of_make "$slc" "$pam/con-ng-pam.mk" "$R/br-external/package/con-ng-console/con-ng-console.mk" | sort -u > "$T/slc"
of_make "$og" "$pam/con-ng-pam.mk" "$R/br-external/package/con-ng-console-c/con-ng-console-c.mk" | sort -u > "$T/og"
[ "$(wc -l < "$T/slc")" -ge 15 ] && [ "$(wc -l < "$T/og")" -ge 8 ] || fail "the test does not find the commands: $(cat "$T/slc" "$T/og" | tr '\n' ' ')"
# (the C service's programs are installed by its own Makefile)
echo con-attach >> "$T/og"
# The ACM7000's: the SLC's, and what its board folder adds.
acm=$R/br-external/board/opengear-acm7000/rootfs-overlay
{ cat "$T/slc"; of_make "$acm" /dev/null; } | sort -u > "$T/acm"
grep -qx con-port1 "$T/acm" && ! grep -qx con-port1 "$T/slc" "$T/og" || fail "con-port1 is the ACM7000's alone"
for n in $(cat "$T/slc" "$T/og" "$T/acm" | sort -u); do
    case " $not_for_people " in *" $n "*) continue ;; esac
    listed | grep -qx "$n" || fail "con-help does not list $n"
done
for n in $(listed); do grep -qx "$n" "$T/slc" "$T/og" "$T/acm" || fail "con-help lists $n, which no image has"; done

# Only what is in the image; for a user without any right.
for make in slc og acm; do
    mkdir -p "$T/$make.root/usr/sbin" "$T/$make.root/usr/bin"
    while read -r n; do : > "$T/$make.root/usr/sbin/$n"; chmod 755 "$T/$make.root/usr/sbin/$n"; done < "$T/$make"
    CON_NG_ROOT=$T/$make.root sh "$help" > "$T/out" 2> "$T/err" || fail "con-help on $make: status $?"
    [ ! -s "$T/err" ] || fail "con-help on $make: $(cat "$T/err")"
    [ "$(wc -l < "$T/out")" -le 28 ] || fail "con-help on $make is longer than a screen"
    awk 'length > 79' "$T/out" | grep . && fail "con-help on $make: a line wider than a screen"
    sed -n 's/^  \(con-[a-z0-9-]*\) .*/\1/p' "$T/out" | sort > "$T/shown"
    listed | sort | grep -xF -f "$T/$make" > "$T/want"
    cmp -s "$T/shown" "$T/want" || fail "con-help on $make shows: $(tr '\n' ' ' < "$T/shown")"
done
CON_NG_ROOT=$T/slc.root sh "$help" | grep -q con-flash && fail "con-help on an SLC names con-flash"
CON_NG_ROOT=$T/slc.root sh "$help" | grep -q "con-panel .*what the front panel may do" || fail "con-help on an SLC: con-panel"
mkdir -p "$T/slc.root/etc"; cp "$R/br-external/board/opengear-acm7000/rootfs-overlay/etc/con-ng-board" "$T/slc.root/etc/"
CON_NG_ROOT=$T/slc.root sh "$help" | grep -q "con-panel .*what the Erase button may do" || fail "con-help on a unit with an Erase button: con-panel"

# help, -h and --help, with nothing there that they could use.
for f in "$slc"/usr/sbin/con-* "$R"/br-external/board/opengear-acm7000/rootfs-overlay/usr/sbin/con-panel "$acm/usr/sbin/con-port1" "$pam"/src/power/con-power "$pam"/src/power/con-ups "$R/br-external/package/con-ng-console/con-ldap"; do
    n=${f##*/}
    for w in help -h --help; do
        env -i PATH="$PATH" CON_NG_RUN="$T/none" CON_NG_STATE_DIR="$T/none" CON_NG_CONSOLED="$T/none/x" sh "$f" $w > "$T/out" 2> "$T/err" < /dev/null
        rc=$?
        [ $rc = 0 ] && [ ! -s "$T/err" ] || fail "$n $w: status $rc, $(cat "$T/err")"
        grep -q "$n" "$T/out" || fail "$n $w: does not show how it is used: $(cat "$T/out")"
        grep -q '^#\|SPDX\|CON_NG_\|/etc/init.d' "$T/out" && fail "$n $w shows what is not for people"
    done
    [ "$(wc -l < "$T/out")" -le 60 ] || fail "$n help: $(wc -l < "$T/out") lines"
    [ ! -e "$T/none" ] || fail "$n help made something"
done
# No words where they are needed: the same text, on standard error, with the exit code of before.
for c in con-net:1 con-tftp:1 con-cert:1 con-crypto:1 con-key:1 con-mothership:2; do
    n=${c%:*}
    sh "$slc/usr/sbin/$n" > "$T/out" 2> "$T/err" < /dev/null; rc=$?
    [ $rc = "${c#*:}" ] && [ ! -s "$T/out" ] && grep -q "$n" "$T/err" || fail "$n alone: status $rc, $(cat "$T/out" "$T/err")"
done
sh "$slc/usr/sbin/con-users" pasword bob > "$T/out" 2> "$T/err"; rc=$?
[ $rc = 1 ] && [ ! -s "$T/out" ] && grep -q 'con-users passwd NAME' "$T/err" || fail "con-users with a wrong word: status $rc"

# The line at a login: with a prompt on a terminal, and never otherwise.
[ -z "$(PS1=x sh -c ". $slc/etc/profile.d/prompt.sh" 2>&1)" ] || fail "the login line comes without a terminal"
[ -z "$(sh -c "unset PS1; . $slc/etc/profile.d/prompt.sh" 2>&1)" ] || fail "the login line comes without a prompt"
if command -v script > /dev/null 2>&1; then
    script -qec "env PS1=x sh -c '. $slc/etc/profile.d/prompt.sh'" /dev/null < /dev/null | tr -d '\r' | grep -qx 'Commands: con-help' || fail "no line at a login"
fi

[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
