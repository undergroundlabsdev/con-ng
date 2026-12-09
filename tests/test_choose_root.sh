#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the root filesystem choice
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/choose-root).
# Run from the repository root. The card is a plain file naming a fixture directory, and
# stand-ins for mount and umount copy that directory in and record their calls.
set -u

script=$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/choose-root
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

cat > "$T/fake-mount" <<'EOS'
#!/bin/sh
# usage: fake-mount DEVICE DIR. The "device" is a file holding the path of a fixture tree.
echo "mount $*" >> "$CALLS"
src=$(cat "$1")
[ "$src" = broken ] && exit 32
cp -a "$src/." "$2/"
EOS
cat > "$T/fake-umount" <<'EOS'
#!/bin/sh
echo "umount $*" >> "$CALLS"
rm -rf "${1:?}"/* "${1:?}"/.[!.]* 2>/dev/null
exit 0
EOS

# The stand-in for the one-shot "start in RAM" mark on the partition: set or not by
# ONCE_STATE, and "clear" can be made to fail.
cat > "$T/fake-once" <<'EOS'
#!/bin/sh
echo "once $*" >> "$CALLS"
case "$1" in
check) [ "${ONCE_STATE:-unset}" = set ] ;;
clear) [ "${ONCE_CLEAR:-ok}" = ok ] ;;
*) exit 2 ;;
esac
EOS

# The stand-in for "can a program of that system be run?": it can, if the tree has bin/ok.
cat > "$T/fake-probe" <<'EOS'
#!/bin/sh
echo "probe $*" >> "$CALLS"
[ -e "$1/bin/ok" ]
EOS

# Fixtures: this project's system, with and without a host key; the vendor's; odd ones.
mkdir -p "$T/ours/etc/ssh" "$T/ours-nokey/etc" "$T/vendor/etc" "$T/vendor/bin" "$T/dirmarker/etc/con-ng-root" \
    "$T/linkmarker/etc" "$T/empty"
echo commit-abc > "$T/ours/etc/con-ng-root"
echo PRIVATE > "$T/ours/etc/ssh/ssh_host_ed25519_key"
echo PUBLIC > "$T/ours/etc/ssh/ssh_host_ed25519_key.pub"
chmod 644 "$T/ours/etc/ssh/ssh_host_ed25519_key"
echo commit-abc > "$T/ours-nokey/etc/con-ng-root"
mkdir -p "$T/ours/bin" "$T/ours-nokey/bin" "$T/ours-broken/etc"; : > "$T/ours/bin/ok"; : > "$T/ours-nokey/bin/ok"
echo commit-abc > "$T/ours-broken/etc/con-ng-root"       # the marker is there; its programs do not run
echo "/dev/sda1 / ext2 ro 0 0" > "$T/vendor/etc/fstab"; echo cli > "$T/vendor/bin/cli"
ln -s /etc/passwd "$T/linkmarker/etc/con-ng-root"
# A system built before the rename: its marker is /etc/slc16-root.
mkdir -p "$T/ours-old/etc" "$T/ours-old/bin"; echo commit-old > "$T/ours-old/etc/slc16-root"; : > "$T/ours-old/bin/ok"
# One built before the second rename (slc-ng, to 0.1.0-test10): /etc/slc-ng-root.
mkdir -p "$T/ours-slcng/etc" "$T/ours-slcng/bin"; echo commit-slcng > "$T/ours-slcng/etc/slc-ng-root"; : > "$T/ours-slcng/bin/ok"

# run NAME FIXTURE-or-"none" CMDLINE WANT
run() {
    name=$1 fixture=$2 cmdline=$3 want=$4
    rm -rf "$T/mnt" "$T/etc" "$T/calls"; mkdir -p "$T/etc"; : > "$T/calls"
    echo "$cmdline" > "$T/cmdline"
    if [ "$fixture" = none ]; then rm -f "$T/card"
    elif [ "$fixture" = broken ]; then echo broken > "$T/card"
    else echo "$T/$fixture" > "$T/card"; fi
    got=$(CALLS=$T/calls CON_NG_CMDLINE=$T/cmdline CON_NG_CARD=$T/card CON_NG_MNT=$T/mnt CON_NG_WAIT=0 \
        CON_NG_MOUNT="sh $T/fake-mount" CON_NG_UMOUNT="sh $T/fake-umount" CON_NG_ETC=$T/etc \
        CON_NG_ONCE="sh $T/fake-once" ONCE_STATE="${once_state:-unset}" ONCE_CLEAR="${once_clear:-ok}" \
        CON_NG_PROBE="${probe:-sh $T/fake-probe}" sh "$script" 2>"$T/stderr")
    rc=$?
    [ $rc -eq 0 ] || fail "$name: exit status $rc"
    [ "$got" = "$want" ] || fail "$name: printed '$got', want '$want'"
    mounts=$(grep -c '^mount ' "$T/calls"); umounts=$(grep -c '^umount ' "$T/calls")
    case "$want" in
    card)
        [ "$umounts" -eq 0 ] || fail "$name: the card was unmounted"
        [ -f "$T/mnt/etc/con-ng-root" ] || [ -f "$T/mnt/etc/slc-ng-root" ] || [ -f "$T/mnt/etc/slc16-root" ] || fail "$name: the card is not mounted on the mount point" ;;
    ram:no-card)
        [ "$mounts" -eq 0 ] || fail "$name: mount was called without a card" ;;
    ram:unreadable)
        [ "$mounts" -eq 1 ] && [ "$umounts" -eq 0 ] || fail "$name: mounts=$mounts umounts=$umounts" ;;
    ram:*)
        [ "$mounts" -eq 1 ] && [ "$umounts" -eq 1 ] || fail "$name: mounts=$mounts umounts=$umounts, want 1 and 1" ;;
    esac
}
key_copied() { [ -f "$T/etc/ssh/ssh_host_ed25519_key" ]; }

run "no card" none "console=ttyS1,9600" ram:no-card
run "mount fails" broken "console=ttyS1,9600" ram:unreadable
run "vendor's system" vendor "console=ttyS1,9600" ram:not-ours
run "empty filesystem" empty "console=ttyS1,9600" ram:not-ours
run "marker is a directory" dirmarker "console=ttyS1,9600" ram:not-ours
run "marker is a symbolic link" linkmarker "console=ttyS1,9600" ram:not-ours
run "ours" ours "console=ttyS1,9600 ethaddr=00:80:a3:00:00:01" card
key_copied && fail "ours: the host key was copied although the card is the root"
run "ours, no key" ours-nokey "console=ttyS1,9600" card
run "ours, built before the rename" ours-old "console=ttyS1,9600" card
run "ours, built as slc-ng" ours-slcng "console=ttyS1,9600" card
run "rescue asked for" ours "console=ttyS1,9600 x15.rescue ethaddr=00:80:a3:00:00:01" ram:requested
key_copied || fail "rescue: the host key was not copied"
[ "$(cat "$T/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = PRIVATE ] || fail "rescue: wrong key content"
[ "$(cat "$T/etc/ssh/ssh_host_ed25519_key.pub" 2>/dev/null)" = PUBLIC ] || fail "rescue: public key not copied"
[ "$(stat -c %a "$T/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = 600 ] || fail "rescue: key mode is not 600"
# The one-shot mark on the partition asks for the same thing, without a word on the command
# line: the unit stays in RAM this once, with the card's host key, and the mark is cleared.
once_state=set
run "mark set" ours "console=ttyS1,9600" ram:requested
[ "$(cat "$T/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = PRIVATE ] || fail "mark set: the host key was not copied"
[ "$(grep -c '^once clear ' "$T/calls")" = 1 ] || fail "mark set: the mark was not cleared exactly once: $(cat "$T/calls")"
run "mark set, vendor system on the partition" vendor "console=ttyS1,9600" ram:not-ours
grep -q '^once' "$T/calls" && fail "mark on a partition that is not ours: it was looked at"
once_clear=fail
run "mark set and cannot be cleared" ours "console=ttyS1,9600" ram:requested
once_clear=ok; once_state=unset
run "mark not set" ours "console=ttyS1,9600" card
grep -q '^once clear' "$T/calls" && fail "mark not set: clear was called"
[ "$(grep -c '^once check ' "$T/calls")" = 1 ] || fail "mark not set: it was not looked at once"

run "rescue asked for, first word" ours "x15.rescue console=ttyS1,9600" ram:requested
run "rescue asked for, no key on the card" ours-nokey "x15.rescue" ram:requested
key_copied && fail "rescue without a key: something was copied"
run "x15.rescuex is not the word" ours "console=ttyS1,9600 x15.rescuex" card
run "nox15.rescue is not the word" ours "nox15.rescue console=ttyS1,9600" card
run "x15.rescue=1 is not the word" ours "x15.rescue=1" card
# Ours by its marker, but nothing in it can be run (a damaged image): do not switch to it.
run "ours, but its programs do not run" ours-broken "console=ttyS1,9600" ram:unusable
grep -q '^probe ' "$T/calls" || fail "broken: the probe was not run"
# The probe is only for a system we are about to enter: not for the vendor's, and not when
# the copy in RAM was asked for (that is how a broken one gets repaired).
run "broken, with the rescue word" ours-broken "x15.rescue" ram:requested
grep -q '^probe ' "$T/calls" && fail "rescue: the probe was run"
run "vendor's, no probe" vendor "console=ttyS1,9600" ram:not-ours
grep -q '^probe ' "$T/calls" && fail "vendor: the probe was run on a filesystem that is not ours"

# The vendor's system is never entered, even when the rescue word is absent or present.
run "vendor's system with the rescue word" vendor "x15.rescue" ram:not-ours
key_copied && fail "vendor: something was copied from a filesystem that is not ours"

# The bank U-Boot started (x15.bank on the command line) says which partition is the root:
# bank 1, partition 1; bank 2 or no word, partition 5. The partitions here are two fixture
# files (CON_NG_CARD unset).
echo "$T/ours" > "$T/part1"; echo "$T/vendor" > "$T/part5"
bank() { # bank CMDLINE WANT
    rm -rf "$T/mnt" "$T/calls"; : > "$T/calls"; echo "$1" > "$T/cmdline"
    got=$(CALLS=$T/calls CON_NG_CMDLINE=$T/cmdline CON_NG_PART1=$T/part1 CON_NG_PART5=$T/part5 CON_NG_MNT=$T/mnt CON_NG_WAIT=0 \
        CON_NG_MOUNT="sh $T/fake-mount" CON_NG_UMOUNT="sh $T/fake-umount" CON_NG_ETC=$T/etc \
        CON_NG_ONCE="sh $T/fake-once" CON_NG_PROBE="sh $T/fake-probe" sh "$script" 2>/dev/null)
    [ "$got" = "$2" ] || fail "cmdline '$1': printed '$got', want '$2' ($(cat "$T/calls" | tr '\n' ' '))"
}
bank "console=ttyS1,9600 x15.bank=1" card
grep -q "^mount $T/part1 " "$T/calls" || fail "bank 1: partition 1 not used"
bank "console=ttyS1,9600 x15.bank=2" ram:not-ours
grep -q "^mount $T/part5 " "$T/calls" || fail "bank 2: partition 5 not used"
bank "console=ttyS1,9600" ram:not-ours
grep -q "^mount $T/part5 " "$T/calls" || fail "no bank word: partition 5 not used"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
