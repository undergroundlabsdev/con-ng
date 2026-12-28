#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the root filesystem choice
# (br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/choose-root).
# Run from the repository root. The card is a plain file naming a fixture directory, and
# stand-ins for mount and umount copy that directory in and record their calls. The
# script's own mount (SquashFS first, then ext2) is exercised at the end, through a stand-in
# mount on PATH.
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
    # ram_key: a host key the copy in RAM has already (none unless set).
    [ -z "${ram_key:-}" ] || { mkdir -p "$T/etc/ssh"; echo "$ram_key" > "$T/etc/ssh/ssh_host_ed25519_key"; }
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
# An image with no host key in it (a SquashFS image carries none: the unit's key is on the
# settings, and sshd's start takes it from there): the copy does nothing at all, whichever
# way RAM was asked for, makes nothing under /etc, says nothing, and leaves what RAM has.
[ ! -e "$T/etc/ssh" ] || fail "rescue without a key: /etc/ssh was made: $(ls -A "$T/etc/ssh")"
[ ! -s "$T/stderr" ] || fail "rescue without a key: complained: $(cat "$T/stderr")"
once_state=set
run "mark set, no key in the image" ours-nokey "console=ttyS1,9600" ram:requested
key_copied && fail "mark set, no key in the image: something was copied"
[ ! -e "$T/etc/ssh" ] || fail "mark set, no key in the image: /etc/ssh was made"
[ ! -s "$T/stderr" ] || fail "mark set, no key in the image: complained: $(cat "$T/stderr")"
[ "$(grep -c '^once clear ' "$T/calls")" = 1 ] || fail "mark set, no key in the image: the mark was not cleared once"
ram_key=RAMKEY
run "mark set, no key in the image, one in RAM" ours-nokey "console=ttyS1,9600" ram:requested
[ "$(cat "$T/etc/ssh/ssh_host_ed25519_key" 2>/dev/null)" = RAMKEY ] || fail "no key in the image: RAM's own key was changed"
[ "$(ls -A "$T/etc/ssh")" = ssh_host_ed25519_key ] || fail "no key in the image: something was added beside RAM's key: $(ls -A "$T/etc/ssh")"
ram_key=; once_state=unset
# A key in the image that is a symbolic link is not followed.
mkdir -p "$T/ours-linkkey/etc/ssh"; echo commit-abc > "$T/ours-linkkey/etc/con-ng-root"
ln -s "$T/ours/etc/ssh/ssh_host_ed25519_key" "$T/ours-linkkey/etc/ssh/ssh_host_ed25519_key"
run "rescue asked for, the key in the image a link" ours-linkkey "x15.rescue" ram:requested
key_copied && fail "rescue, key a link: it was followed and copied"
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

# The script's own way of mounting (CON_NG_MOUNT unset; mount_card): the system is a
# SquashFS image since 2026-12-09, so that is tried first, read-only; then ext2 (a system of
# before, or the vendor's), read-only. Here "mount" is a stand-in on PATH that takes
# -t TYPE -o ro DEVICE DIR and nothing else, and mounts only the type the card holds (CARD_FS).
mkdir -p "$T/bin"
cat > "$T/bin/mount" <<'EOS'
#!/bin/sh
echo "mount $*" >> "$CALLS"
[ $# -eq 6 ] && [ "$1" = -t ] && [ "$3" = -o ] && [ "$4" = ro ] || { echo "mount: bad arguments: $*" >&2; exit 2; }
[ "$2" = "$CARD_FS" ] || { echo "mount: wrong fs type" >&2; exit 32; }
cp -a "$(cat "$5")/." "$6/"
EOS
chmod +x "$T/bin/mount"
# own NAME FSTYPE FIXTURE CMDLINE WANT WANTED-MOUNT-CALLS
own() {
    rm -rf "$T/mnt" "$T/etc" "$T/calls"; mkdir -p "$T/etc"; : > "$T/calls"
    echo "$4" > "$T/cmdline"; echo "$T/$3" > "$T/card"
    got=$(PATH="$T/bin:$PATH" CARD_FS=$2 CALLS=$T/calls CON_NG_CMDLINE=$T/cmdline CON_NG_CARD=$T/card CON_NG_MNT=$T/mnt CON_NG_WAIT=0 \
        CON_NG_UMOUNT="sh $T/fake-umount" CON_NG_ETC=$T/etc CON_NG_ONCE="sh $T/fake-once" \
        CON_NG_PROBE="sh $T/fake-probe" sh "$script" 2>"$T/stderr")
    rc=$?
    [ $rc -eq 0 ] || fail "$1: exit status $rc"
    [ "$got" = "$5" ] || fail "$1: printed '$got', want '$5' ($(cat "$T/calls" | tr '\n' ' '))"
    [ "$(grep '^mount ' "$T/calls")" = "$6" ] || fail "$1: the mount calls were: $(grep '^mount ' "$T/calls" | tr '\n' ';')"
    umounts=$(grep -c '^umount ' "$T/calls")
    case "$5" in
    card | ram:unreadable) [ "$umounts" -eq 0 ] || fail "$1: umounts=$umounts, want 0" ;;
    *) [ "$umounts" -eq 1 ] || fail "$1: umounts=$umounts, want 1" ;;
    esac
}
sq="mount -t squashfs -o ro $T/card $T/mnt"
e2="mount -t ext2 -o ro $T/card $T/mnt"
both="$sq
$e2"
own "SquashFS, ours" squashfs ours-nokey "console=ttyS1,9600" card "$sq"
[ -f "$T/mnt/etc/con-ng-root" ] || fail "SquashFS, ours: the card is not mounted on the mount point"
own "ext2, ours (a system of before)" ext2 ours "console=ttyS1,9600" card "$both"
[ -f "$T/mnt/etc/con-ng-root" ] || fail "ext2, ours: the card is not mounted on the mount point"
own "ext2, the vendor's" ext2 vendor "console=ttyS1,9600" ram:not-ours "$both"
own "SquashFS, not ours" squashfs empty "console=ttyS1,9600" ram:not-ours "$sq"
own "neither mounts" none ours "console=ttyS1,9600" ram:unreadable "$both"
own "SquashFS, rescue asked for" squashfs ours-nokey "console=ttyS1,9600 x15.rescue" ram:requested "$sq"
key_copied && fail "SquashFS, rescue: a host key was copied from an image that carries none"
[ ! -e "$T/etc/ssh" ] || fail "SquashFS, rescue: /etc/ssh was made"
own "SquashFS, its programs do not run" squashfs ours-broken "console=ttyS1,9600" ram:unusable "$sq"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
