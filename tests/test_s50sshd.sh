#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the SSH server's start script (br-external/package/openssh-lean/S50sshd):
# which host key it starts the server with, and the recovery account's closed default.
# ssh-keygen and sshd are stand-ins (but for the last case). Run from the repository root.
set -u
script=$PWD/br-external/package/openssh-lean/S50sshd
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || exit 2
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

mkdir -p "$T/bin"
cat > "$T/bin/ssh-keygen" <<'EOS'
#!/bin/sh
# -y -f FILE: succeeds for a file holding GOOD. -t ... -f FILE: makes one. -lf: a fingerprint.
echo "ssh-keygen $*" >> "$CALLS"
case " $* " in
*" -y "*) # W/fail-y: how many of the next ones are killed (no memory)
    n=$(cat "$W/fail-y" 2>/dev/null || echo 0); [ "$n" = 0 ] || { echo $((n - 1)) > "$W/fail-y"; exit 137; }
    while [ $# -gt 1 ]; do [ "$1" = -f ] && f=$2; shift; done; [ "$(head -n 1 "$f" 2>/dev/null)" = GOOD ] ;;
*" -t "*) while [ $# -gt 1 ]; do [ "$1" = -f ] && f=$2; shift; done; { echo GOOD > "$f" && echo PUB > "$f.pub"; } 2>/dev/null ;;
*) echo "256 SHA256:stand-in" ;;
esac
EOS
for c in sshd logger consoled; do printf '#!/bin/sh\necho "%s $*" >> "$CALLS"\n' "$c" > "$T/bin/$c"; done
export CON_NG_CONSOLED="$T/bin/consoled" CON_NG_KEY_PAUSE=0 CON_NG_SSHD_KEY="$PWD/br-external/board/con-ng/rootfs-overlay/usr/lib/con-ng/sshd-key"
chmod +x "$T/bin"/*

W=$T/work
# The mounts file says what the root filesystem is: an ext2 image unless a case says otherwise.
fresh() { mkdir -p "$W"; find "${W:?}" -mindepth 1 -delete; mkdir -p "$W/etc" "$W/run"; : > "$W/calls"; echo "/dev/sda5 / ext2 ro,relatime 0 0" > "$W/mounts"; }
squashfs() { echo "/dev/sda5 / squashfs ro,relatime 0 0" > "$W/mounts"; }
# The key the server was started with, as the script leaves its path for console-sync.
runs_with() { cat "$W/run/con-ng/sshd-hostkey" 2>/dev/null; }
# The state: CON_NG_STATEFS mounts it (a stand-in that succeeds unless $W/nostate exists);
# CON_NG_REMOUNT rw|ro makes the root filesystem ($W/etc here) writable and read-only again.
printf '#!/bin/sh\necho "statefs" >> "$CALLS"\n[ ! -e "$W/nostate" ]\n' > "$T/bin/statefs"
printf '#!/bin/sh\necho "remount $1" >> "$CALLS"\ncase "$1" in rw) chmod 755 "$W/etc" ;; ro) chmod 555 "$W/etc" ;; esac\n' > "$T/bin/remount"
# A root filesystem that cannot be made writable at all (a SquashFS image): the remount fails.
printf '#!/bin/sh\necho "noremount $1" >> "$CALLS"\nexit 1\n' > "$T/bin/noremount"
chmod +x "$T/bin/statefs" "$T/bin/remount" "$T/bin/noremount"
remount=$T/bin/remount
start() {
    W=$W CALLS=$W/calls PATH=$T/bin:$PATH CON_NG_HOSTKEY=$W/etc/key CON_NG_RUNDIR=$W/run/ssh CON_NG_SSHD=$T/bin/sshd \
        CON_NG_STATEFS=$T/bin/statefs CON_NG_STATEKEY=$W/state/ssh/key CON_NG_REMOUNT=$remount \
        CON_NG_MOUNTS=$W/mounts CON_NG_SSHD_HOSTKEY_FILE=$W/run/con-ng/sshd-hostkey \
        sh "$script" "${1:-start}" > "$W/out" 2>&1
    rc=$?
}
# reported TEXT: on the console, in the log and in the activity record.
reported() { grep -q "^sshd: .*$1" "$W/out" && grep -q "^logger -t sshd .*$1" "$W/calls" && grep -q "^consoled .* audit system - ALERT ssh: .*$1" "$W/calls"; }
sshd_args() { sed -n 's/^sshd //p' "$W/calls" | tail -1; }

fresh; echo GOOD > "$W/etc/key"; echo PUB > "$W/etc/key.pub"; start
[ "$(grep -c '^sshd' "$W/calls")" = 1 ] || fail "good key: sshd was not started once"
[ -z "$(sshd_args)" ] || fail "good key: sshd was given '$(sshd_args)'; the configured key should be used"
grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "good key: a new key was made"
# The path of the key the server runs with is left for console-sync, which checks sshd's
# settings with the same key (review M1): written whole, nothing else left beside it.
[ "$(runs_with)" = "$W/etc/key" ] || fail "good key: the key's path was not left for console-sync: '$(runs_with)'"
[ "$(ls -A "$W/run/con-ng" | tr '\n' ' ')" = "sshd-hostkey sshd-recovery.conf sshd.started " ] || fail "good key: something else was left beside the path: $(ls -A "$W/run/con-ng")"

fresh; start
[ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] || fail "no key, writable: none was made in place"
[ -z "$(sshd_args)" ] || fail "no key, writable: sshd was given '$(sshd_args)'"

# A key file that is there but not usable (empty, cut off, wrong mode): the server must
# still come up, with a key made for this start.
for bad in "" "TRUNCATED"; do
    fresh; printf '%s' "$bad" > "$W/etc/key"; start
    [ "$(sshd_args)" = "-h $W/run/ssh/ssh_host_ed25519_key" ] || fail "unusable key '$bad': sshd was given '$(sshd_args)'"
    [ "$(cat "$W/run/ssh/ssh_host_ed25519_key" 2>/dev/null)" = GOOD ] || fail "unusable key '$bad': no key for this start"
    [ "$(runs_with)" = "$W/run/ssh/ssh_host_ed25519_key" ] || fail "unusable key '$bad': the path left for console-sync is '$(runs_with)'"
    reported "cannot be used" || fail "unusable key '$bad': not said: $(cat "$W/out" "$W/calls")"
    [ "$(printf '%s' "$bad")" = "$(cat "$W/etc/key")" ] || fail "unusable key '$bad': the file on the root filesystem was changed"
done

# No key on a read-only root filesystem (a system installed by the con-ng installer: the
# public release carries none): the unit's key is kept on the state, made there once, and
# put on this bank's root filesystem, which is read-only again afterwards; sshd then runs
# with the configured key, as everything else expects (the port listeners, con-update).
if [ "$(id -u)" != 0 ]; then
    fresh; chmod 555 "$W/etc"; start
    [ "$(cat "$W/state/ssh/key" 2>/dev/null)" = GOOD ] || fail "read-only, no state key: none made on the state"
    [ "$(stat -c %a "$W/state/ssh" 2>/dev/null)" = 700 ] || fail "read-only: the state's key directory is not private"
    [ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] && [ "$(cat "$W/etc/key.pub" 2>/dev/null)" = PUB ] || fail "read-only: the key was not put on the root filesystem"
    [ "$(stat -c %a "$W/etc/key" 2>/dev/null)" = 600 ] || fail "read-only: the root filesystem's key is not private"
    [ "$(stat -c %a "$W/etc")" = 555 ] || fail "read-only: the root filesystem was left writable"
    [ -z "$(sshd_args)" ] || fail "read-only: sshd was given '$(sshd_args)'"
    chmod 755 "$W/etc"
    # The other bank's first start: the state already holds the unit's key: the same one.
    fresh; mkdir -p "$W/state/ssh"; echo GOOD > "$W/state/ssh/key"; echo PUB > "$W/state/ssh/key.pub"; chmod 555 "$W/etc"; start
    grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "state key there: a new key was made"
    [ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] || fail "state key there: not put on the root filesystem"
    chmod 755 "$W/etc"
fi

# Bank 1: its partition is also read-only in the kernel (/init: the last known good copy),
# so remounting fails until that flag is lifted; it is set again afterwards. S50sshd's own
# remount, with mount and blockdev stand-ins that hold to the flag ($W/sys/block/sda1/ro).
if [ "$(id -u)" != 0 ]; then
    cat > "$T/bin/mount" << 'EOS'
#!/bin/sh
echo "mount $*" >> "$CALLS"
case "$*" in
"-o remount,rw /") [ "$(cat "$W/sys/sda1/ro")" = 0 ] || { echo "mount: Permission denied" >&2; exit 255; }; chmod 755 "$W/etc" ;;
"-o remount,ro /") chmod 555 "$W/etc" ;;
*) exit 1 ;;
esac
EOS
    cat > "$T/bin/blockdev" << 'EOS'
#!/bin/sh
echo "blockdev $*" >> "$CALLS"
case "$1" in --setrw) echo 0 > "$W/sys/${2##*/}/ro" ;; --setro) echo 1 > "$W/sys/${2##*/}/ro" ;; *) exit 1 ;; esac
EOS
    chmod +x "$T/bin/mount" "$T/bin/blockdev"
    fresh; mkdir -p "$W/state/ssh" "$W/sys/sda1"; echo GOOD > "$W/state/ssh/key"; echo PUB > "$W/state/ssh/key.pub"
    echo 1 > "$W/sys/sda1/ro"; echo "/dev/sda1 / ext2 ro,relatime 0 0" > "$W/mounts"; chmod 555 "$W/etc"
    W=$W CALLS=$W/calls PATH=$T/bin:$PATH CON_NG_HOSTKEY=$W/etc/key CON_NG_RUNDIR=$W/run/ssh CON_NG_SSHD=$T/bin/sshd \
        CON_NG_STATEFS=$T/bin/statefs CON_NG_STATEKEY=$W/state/ssh/key CON_NG_MOUNTS=$W/mounts CON_NG_SYSBLOCK=$W/sys CON_NG_SSHD_HOSTKEY_FILE=$W/run/con-ng/sshd-hostkey \
        sh "$script" start > "$W/out" 2>&1
    [ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] || fail "bank 1: the key was not put on the root filesystem: $(cat "$W/calls")"
    [ "$(cat "$W/sys/sda1/ro")" = 1 ] || fail "bank 1: its partition was left writable in the kernel"
    [ "$(stat -c %a "$W/etc")" = 555 ] || fail "bank 1: the root filesystem was left writable"
    [ -z "$(sshd_args)" ] || fail "bank 1: sshd was given '$(sshd_args)'"
    chmod 755 "$W/etc"
    # The flag lifted, the remount still refused: the flag goes back, and the server uses
    # the unit's key where it is, on the state (2026-12-09; before, a key for this start).
    fresh; mkdir -p "$W/state/ssh" "$W/sys/sda1"; echo GOOD > "$W/state/ssh/key"; echo PUB > "$W/state/ssh/key.pub"
    echo 1 > "$W/sys/sda1/ro"; echo "/dev/sda1 / ext2 ro,relatime 0 0" > "$W/mounts"; chmod 555 "$W/etc"
    printf '#!/bin/sh\necho "mount $*" >> "$CALLS"\nexit 255\n' > "$T/bin/mount"
    W=$W CALLS=$W/calls PATH=$T/bin:$PATH CON_NG_HOSTKEY=$W/etc/key CON_NG_RUNDIR=$W/run/ssh CON_NG_SSHD=$T/bin/sshd \
        CON_NG_STATEFS=$T/bin/statefs CON_NG_STATEKEY=$W/state/ssh/key CON_NG_MOUNTS=$W/mounts CON_NG_SYSBLOCK=$W/sys CON_NG_SSHD_HOSTKEY_FILE=$W/run/con-ng/sshd-hostkey \
        sh "$script" start > "$W/out" 2>&1
    [ "$(cat "$W/sys/sda1/ro")" = 1 ] || fail "bank 1, remount refused: its partition was left writable in the kernel"
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "bank 1, remount refused: sshd was given '$(sshd_args)'"
    grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "bank 1, remount refused: a new key was made"
    [ -e "$W/run/ssh/ssh_host_ed25519_key" ] && fail "bank 1, remount refused: a key for this start was made"
    [ -e "$W/etc/key" ] && fail "bank 1, remount refused: a key was put on the root filesystem"
    chmod 755 "$W/etc"; rm -f "$T/bin/mount" "$T/bin/blockdev"
fi

# The state is the unit's key's home: a bank whose copy differs (after a factory reset made a
# new key, or after con-update brought an image with another) gets the state's key, and a
# unit whose state has none yet (a card made with the key in the image) keeps its bank's key
# there, for the other bank and for later.
if [ "$(id -u)" != 0 ]; then
    fresh; mkdir -p "$W/state/ssh"; echo GOOD > "$W/state/ssh/key"; echo NEWPUB > "$W/state/ssh/key.pub"
    printf 'GOOD\n#old\n' > "$W/etc/key"; echo OLDPUB > "$W/etc/key.pub"; chmod 555 "$W/etc"; start
    [ "$(cat "$W/etc/key")" = GOOD ] && [ "$(cat "$W/etc/key.pub")" = NEWPUB ] || fail "reset: the bank kept its old key"
    [ "$(stat -c %a "$W/etc")" = 555 ] || fail "reset: the root filesystem was left writable"
    [ -z "$(sshd_args)" ] || fail "reset: sshd was given '$(sshd_args)'"
    chmod 755 "$W/etc"
    fresh; echo GOOD > "$W/etc/key"; echo PUB > "$W/etc/key.pub"; start
    [ "$(cat "$W/state/ssh/key" 2>/dev/null)" = GOOD ] && [ "$(cat "$W/state/ssh/key.pub" 2>/dev/null)" = PUB ] || fail "seed: the bank's key was not kept on the state"
    [ "$(stat -c %a "$W/state/ssh/key" 2>/dev/null)" = 600 ] || fail "seed: the state's key is not private"
    grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "seed: a new key was made"
fi

# A system image that cannot be written (SquashFS, since 2026-12-09) carries no key and
# takes none: the server is started with the unit's key where it is, on the state (-h), and
# no key is made for this start. Where the root filesystem can be written, nothing changes:
# the key is put on the bank and sshd runs with the configured one.
if [ "$(id -u)" != 0 ]; then
    # The state holds the unit's key. (The mounts file does not name the root's type here:
    # a root that cannot be written or remounted, whatever it is called.)
    fresh; mkdir -p "$W/state/ssh"; echo GOOD > "$W/state/ssh/key"; echo PUB > "$W/state/ssh/key.pub"; chmod 555 "$W/etc"
    remount=$T/bin/noremount; start; remount=$T/bin/remount
    [ "$(grep -c '^sshd' "$W/calls")" = 1 ] || fail "squashfs, state key: sshd was not started once"
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "squashfs, state key: sshd was given '$(sshd_args)'"
    [ "$(runs_with)" = "$W/state/ssh/key" ] || fail "squashfs, state key: the path left for console-sync is '$(runs_with)'"
    grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "squashfs, state key: a new key was made"
    [ -e "$W/run/ssh/ssh_host_ed25519_key" ] && fail "squashfs, state key: a key for this start was made"
    grep -qx 'noremount rw' "$W/calls" || fail "squashfs, state key: the root filesystem was not tried: $(cat "$W/calls")"
    [ -z "$(ls -A "$W/etc")" ] || fail "squashfs, state key: something was put on the root filesystem: $(ls -A "$W/etc")"
    [ "$(stat -c %a "$W/etc")" = 555 ] || fail "squashfs, state key: the root filesystem was left writable"
    grep -q 'put on this bank' "$W/out" && fail "squashfs, state key: said to be put on the bank: $(cat "$W/out")"
    grep -q 'cannot be used' "$W/out" && fail "squashfs, state key: a key was said to be unusable: $(cat "$W/out")"
    grep -q 'sshd: host key 256 SHA256:stand-in' "$W/out" || fail "squashfs, state key: no fingerprint: $(cat "$W/out")"
    chmod 755 "$W/etc"
    # The state has none yet: made there, once, said so, and used from there.
    fresh; chmod 555 "$W/etc"; remount=$T/bin/noremount; start; remount=$T/bin/remount
    [ "$(cat "$W/state/ssh/key" 2>/dev/null)" = GOOD ] || fail "squashfs, no key: none made on the state"
    [ "$(stat -c %a "$W/state/ssh" 2>/dev/null)" = 700 ] || fail "squashfs, no key: the state's key directory is not private"
    [ "$(grep -c '^ssh-keygen.* -t ' "$W/calls")" = 1 ] || fail "squashfs, no key: not one key made: $(cat "$W/calls")"
    grep -q "^ssh-keygen .* -t .* -f $W/state/ssh/key\$" "$W/calls" || fail "squashfs, no key: the key was not made on the state: $(cat "$W/calls")"
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "squashfs, no key: sshd was given '$(sshd_args)'"
    [ -e "$W/run/ssh/ssh_host_ed25519_key" ] && fail "squashfs, no key: a key for this start was made"
    [ -z "$(ls -A "$W/etc")" ] || fail "squashfs, no key: something was put on the root filesystem: $(ls -A "$W/etc")"
    grep -qx "sshd: the unit's host key made (on the state)" "$W/out" || fail "squashfs, no key: the new key was not reported: $(cat "$W/out")"
    chmod 755 "$W/etc"
    # ...and the next start finds it there: no other key is made.
    : > "$W/calls"; chmod 555 "$W/etc"; remount=$T/bin/noremount; start; remount=$T/bin/remount
    grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "squashfs, second start: a new key was made"
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "squashfs, second start: sshd was given '$(sshd_args)'"
    chmod 755 "$W/etc"
    # An image that cannot be written and carries another key: the state's is the unit's.
    fresh; mkdir -p "$W/state/ssh"; echo GOOD > "$W/state/ssh/key"; echo NEWPUB > "$W/state/ssh/key.pub"
    printf 'GOOD\n#old\n' > "$W/etc/key"; echo OLDPUB > "$W/etc/key.pub"; chmod 555 "$W/etc"
    remount=$T/bin/noremount; start; remount=$T/bin/remount
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "squashfs, another key in the image: sshd was given '$(sshd_args)'"
    [ "$(cat "$W/etc/key.pub")" = OLDPUB ] || fail "squashfs, another key in the image: the image's was changed"
    grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "squashfs, another key in the image: a new key was made"
    chmod 755 "$W/etc"
fi
# The root filesystem can be written (no remount needed): as before, the state's key is put
# on the bank and sshd runs with the configured one; so too where the state has none.
fresh; mkdir -p "$W/state/ssh"; echo GOOD > "$W/state/ssh/key"; echo PUB > "$W/state/ssh/key.pub"; start
[ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] && [ "$(cat "$W/etc/key.pub" 2>/dev/null)" = PUB ] || fail "writable, state key: not put on the bank"
[ -z "$(sshd_args)" ] || fail "writable, state key: sshd was given '$(sshd_args)'"
grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "writable, state key: a new key was made"
grep -q '^remount\|^noremount' "$W/calls" && fail "writable, state key: remounted: $(cat "$W/calls")"
grep -qx "sshd: the unit's host key put on this bank (from the state)" "$W/out" || fail "writable, state key: not reported: $(cat "$W/out")"
fresh; start
[ "$(cat "$W/state/ssh/key" 2>/dev/null)" = GOOD ] && [ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] || fail "writable, no key: not made on the state and put on the bank"
[ "$(grep -c '^ssh-keygen.* -t ' "$W/calls")" = 1 ] || fail "writable, no key: not one key made: $(cat "$W/calls")"
[ -z "$(sshd_args)" ] || fail "writable, no key: sshd was given '$(sshd_args)'"
grep -qx "sshd: the unit's host key made (on the state) and put on this bank" "$W/out" || fail "writable, no key: not reported: $(cat "$W/out")"

# A root filesystem the mounts file calls squashfs (review I2b): nothing is tried on it at
# all: no write, no remount, no lifting of bank 1's read-only flag. Straight to the state's key.
printf '#!/bin/sh\necho "mount $*" >> "$CALLS"\n' > "$T/bin/mount"; printf '#!/bin/sh\necho "blockdev $*" >> "$CALLS"\n' > "$T/bin/blockdev"
chmod +x "$T/bin/mount" "$T/bin/blockdev"
untouched() {
    grep -q '^remount\|^noremount\|^mount\|^blockdev' "$W/calls" && fail "$1: the root filesystem was remounted or its flag touched: $(cat "$W/calls")"
    [ -z "$(ls -A "$W/etc")" ] || fail "$1: something was put on the root filesystem: $(ls -A "$W/etc")"
    grep -q "^ssh-keygen .* -t .* -f $W/etc/" "$W/calls" && fail "$1: a key was tried on the root filesystem"
}
# (The stand-in root can be written here: only the type in the mounts file holds the script back.)
fresh; squashfs; mkdir -p "$W/state/ssh" "$W/sys/sda5"; echo 1 > "$W/sys/sda5/ro"; echo GOOD > "$W/state/ssh/key"; echo PUB > "$W/state/ssh/key.pub"
W=$W CALLS=$W/calls PATH=$T/bin:$PATH CON_NG_HOSTKEY=$W/etc/key CON_NG_RUNDIR=$W/run/ssh CON_NG_SSHD=$T/bin/sshd \
    CON_NG_STATEFS=$T/bin/statefs CON_NG_STATEKEY=$W/state/ssh/key CON_NG_MOUNTS=$W/mounts CON_NG_SYSBLOCK=$W/sys \
    CON_NG_SSHD_HOSTKEY_FILE=$W/run/con-ng/sshd-hostkey sh "$script" start > "$W/out" 2>&1
untouched "type squashfs, state key"
[ "$(cat "$W/sys/sda5/ro")" = 1 ] || fail "type squashfs, state key: the partition's read-only flag was changed"
[ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "type squashfs, state key: sshd was given '$(sshd_args)'"
grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "type squashfs, state key: a new key was made"
grep -q 'put on this bank' "$W/out" && fail "type squashfs, state key: said to be put on the bank"
fresh; squashfs; start
untouched "type squashfs, no key"
[ "$(cat "$W/state/ssh/key" 2>/dev/null)" = GOOD ] || fail "type squashfs, no key: none made on the state"
[ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "type squashfs, no key: sshd was given '$(sshd_args)'"
grep -qx "sshd: the unit's host key made (on the state)" "$W/out" || fail "type squashfs, no key: not reported: $(cat "$W/out")"
rm -f "$T/bin/mount" "$T/bin/blockdev"

# The state's key file is there but cannot be used (empty after a power cut during
# ssh-keygen, or cut off): it is replaced (review I2a; before, the unit took a new key at
# every start for good, since one was only made where the file was absent). The new one is
# made under another name beside it and renamed over it, private and public; said in one line.
for bad in "" "TRUNCATED"; do
    fresh; squashfs; mkdir -p "$W/state/ssh"; printf '%s' "$bad" > "$W/state/ssh/key"; echo OLDPUB > "$W/state/ssh/key.pub"; start
    [ "$(cat "$W/state/ssh/key" 2>/dev/null)" = GOOD ] || fail "unusable state key '$bad': not replaced"
    [ "$(cat "$W/state/ssh/key.pub" 2>/dev/null)" = PUB ] || fail "unusable state key '$bad': the public half was not replaced"
    [ "$(stat -c %a "$W/state/ssh/key" 2>/dev/null)" = 600 ] || fail "unusable state key '$bad': the new key is not private"
    want="key key.pub "; [ -z "$bad" ] || want="key key.pub key.unusable "
    [ "$(ls -A "$W/state/ssh" | tr '\n' ' ')" = "$want" ] || fail "unusable state key '$bad': left behind: $(ls -A "$W/state/ssh" | tr '\n' ' ')"
    grep -q "^ssh-keygen .* -t .* -f $W/state/ssh/key\$" "$W/calls" && fail "unusable state key '$bad': the new key was made in place, not under another name"
    [ "$(grep -c '^ssh-keygen.* -t ' "$W/calls")" = 1 ] || fail "unusable state key '$bad': not one key made: $(cat "$W/calls")"
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "unusable state key '$bad': sshd was given '$(sshd_args)'"
    [ -e "$W/run/ssh/ssh_host_ed25519_key" ] && fail "unusable state key '$bad': a key for this start was made"
    [ "$(grep -c "host key could not be used.*new one was made" "$W/out")" = 1 ] || fail "unusable state key '$bad': not said in one line: $(cat "$W/out")"
    reported "new one was made" || fail "unusable state key '$bad': not in the log and the activity record: $(cat "$W/calls")"
    # The next start: the same key, none made.
    : > "$W/calls"; start
    grep -q '^ssh-keygen.* -t ' "$W/calls" && fail "unusable state key '$bad', next start: another key was made"
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "unusable state key '$bad', next start: sshd was given '$(sshd_args)'"
done
# The unusable file is kept, private, and those kept before it stay.
fresh; squashfs; mkdir -p "$W/state/ssh"; echo BAD2 > "$W/state/ssh/key"; chmod 644 "$W/state/ssh/key"; echo BAD1 > "$W/state/ssh/key.unusable"; start
[ "$(cat "$W/state/ssh/key.unusable.2" 2>/dev/null)" = BAD2 ] && [ "$(stat -c %a "$W/state/ssh/key.unusable.2")" = 600 ] || fail "unusable state key: not kept: $(ls -lA "$W/state/ssh")"
[ "$(cat "$W/state/ssh/key.unusable")" = BAD1 ] || fail "unusable state key: the one kept before was replaced"
grep -q "kept as $W/state/ssh/key.unusable.2" "$W/out" || fail "unusable state key: not said where it is kept: $(cat "$W/out")"
# ssh-keygen killed once or twice (no memory): a good key stays the unit's.
for n in 1 2; do
    fresh; squashfs; mkdir -p "$W/state/ssh"; printf 'GOOD\nmine\n' > "$W/state/ssh/key"; echo $n > "$W/fail-y"; start
    [ "$(cat "$W/state/ssh/key")" = "$(printf 'GOOD\nmine')" ] || fail "ssh-keygen fails $n times: a good host key was replaced"
    [ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "ssh-keygen fails $n times: sshd was given '$(sshd_args)'"
done
# again (console-sync, for a sshd that has ended): the key it ran with, looked at by nobody; none
# is made, whatever is wrong; without it, no sshd.
again() { : > "$W/calls"; start again; grep -q '^ssh-keygen\|^statefs\|^remount' "$W/calls" && fail "again, $1: $(cat "$W/calls")"; }
echo 99 > "$W/fail-y"; again "state key"
[ "$(sshd_args)" = "-h $W/state/ssh/key" ] || fail "again: sshd was given '$(sshd_args)': $(cat "$W/out")"
mv "$W/state/ssh/key" "$W/state/ssh/away"; echo GOOD > "$W/etc/key"; again "its key gone"
grep -q '^sshd' "$W/calls" && fail "again, its key gone: sshd started with another: $(cat "$W/calls")"
[ -e "$W/state/ssh/key" ] && fail "again, its key gone: one was made"
# (said once, not at every try of console-sync's; once more when it was back meanwhile)
reported "is not there" && [ "$rc" != 0 ] || fail "again, its key gone: not said, or exit $rc: $(cat "$W/out" "$W/calls")"
again "its key still gone"
grep -q '^logger\|^consoled' "$W/calls" && fail "again, its key still gone: said again: $(cat "$W/calls")"
mv "$W/state/ssh/away" "$W/state/ssh/key"; again "its key back"; [ "$rc" = 0 ] || fail "again, its key back: exit $rc"
rm "$W/state/ssh/key"; again "its key gone once more"; reported "is not there" || fail "again, its key gone once more: not said"
fresh; echo GOOD > "$W/etc/key"; start; again "the configured key"
[ "$(grep -c '^sshd' "$W/calls")" = 1 ] && [ -z "$(sshd_args)" ] || fail "again, the configured key: $(cat "$W/calls")"
rm "$W/run/con-ng/sshd-hostkey"; again "no path left"
[ "$(grep -c '^sshd' "$W/calls")" = 1 ] && [ -z "$(sshd_args)" ] || fail "again, no path left: $(cat "$W/calls")"
# So too with an ext2 image that can be written: replaced on the state, then put on the bank.
fresh; mkdir -p "$W/state/ssh"; : > "$W/state/ssh/key"; start
[ "$(cat "$W/state/ssh/key" 2>/dev/null)" = GOOD ] && [ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] || fail "unusable state key, writable root: not replaced and put on the bank"
[ -z "$(sshd_args)" ] || fail "unusable state key, writable root: sshd was given '$(sshd_args)'"
# A new one cannot be made: the unusable file stays as it is and the server still starts.
fresh; squashfs; mkdir -p "$W/state/ssh"; : > "$W/state/ssh/key"; chmod 500 "$W/state/ssh"; start; chmod 700 "$W/state/ssh"
if [ "$(id -u)" != 0 ]; then
    [ "$(sshd_args)" = "-h $W/run/ssh/ssh_host_ed25519_key" ] || fail "unusable state key, none can be made: sshd was given '$(sshd_args)'"
fi
[ "$(grep -c '^sshd' "$W/calls")" = 1 ] || fail "unusable state key, none can be made: sshd was not started once"
[ "$(id -u)" = 0 ] || reported "temporary host key" || fail "unusable state key, none can be made: not in the log and the activity record: $(cat "$W/calls")"

# A SquashFS system whose state cannot be mounted (review I2c): the server answers with a
# key made for this start, nothing is tried on the root filesystem, and the console line
# says what that is and why.
fresh; squashfs; : > "$W/nostate"; start
[ "$(sshd_args)" = "-h $W/run/ssh/ssh_host_ed25519_key" ] || fail "squashfs, no state: sshd was given '$(sshd_args)'"
grep -q "^ssh-keygen .* -t .* -f $W/etc/" "$W/calls" && fail "squashfs, no state: a key was tried on the root filesystem"
grep -q 'temporary host key' "$W/out" && grep -q 'settings' "$W/out" || fail "squashfs, no state: the console line does not say it is a temporary key, for want of the settings: $(cat "$W/out")"
reported "temporary host key" || fail "squashfs, no state: not in the log and the activity record: $(cat "$W/calls")"
[ "$(runs_with)" = "$W/run/ssh/ssh_host_ed25519_key" ] || fail "squashfs, no state: the path left for console-sync is '$(runs_with)'"

# No key, the state cannot be mounted, nowhere to keep one: a key for this start.
fresh; chmod 555 "$W/etc"; : > "$W/nostate"; start; chmod 755 "$W/etc"
if [ "$(id -u)" != 0 ]; then
    [ "$(sshd_args)" = "-h $W/run/ssh/ssh_host_ed25519_key" ] || fail "read-only: sshd was given '$(sshd_args)'"
fi
grep -q 'sshd: host key ' "$W/out" || fail "the host key's fingerprint was not printed"

# The device account stays closed until enabled: the file sshd_config includes last is made
# with the closed default when it is missing, and one that is there is left alone. Closed, it
# has no way to log in at all (no password, keyboard-interactive or key), not only no session:
# else its password could be tried on every address port 22 faces.
closed=$(printf 'Match Group recovery\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    PubkeyAuthentication no\n    MaxSessions 0')
fresh; start
[ "$(cat "$W/run/con-ng/sshd-recovery.conf" 2>/dev/null)" = "$closed" ] || fail "recovery: no closed default: '$(cat "$W/run/con-ng/sshd-recovery.conf" 2>&1)'"
printf 'Match Group recovery\n    ChrootDirectory /mnt/recovery\n' > "$W/run/con-ng/sshd-recovery.conf"; start
grep -q ChrootDirectory "$W/run/con-ng/sshd-recovery.conf" || fail "recovery: an existing file was overwritten"

conf=$PWD/br-external/package/openssh-lean/sshd_config
grep -qx 'Subsystem sftp internal-sftp -u 0002 -P mkdir,rmdir,symlink,hardlink,posix-rename,rename' "$conf" || fail "sshd_config: no internal sftp subsystem"
grep -qx 'AllowGroups root wheel recovery' "$conf" || fail "sshd_config: AllowGroups does not name recovery"
[ "$(grep -v '^[[:space:]]*#' "$conf" | grep -v '^[[:space:]]*$' | tail -n 1)" = "Include /run/con-ng/sshd-recovery.conf" ] ||
    fail "sshd_config: the recovery Include is not the last line"

# What a real sshd makes of it, where the host has one (CON_NG_TEST_SSHD names another).
real=${CON_NG_TEST_SSHD:-$(command -v sshd || { [ -x /usr/sbin/sshd ] && echo /usr/sbin/sshd; })}
if [ -n "$real" ]; then
    fresh; start
    ssh-keygen -q -t ed25519 -N "" -f "$W/hostkey" < /dev/null
    sed -e "s|/run/con-ng/|$W/run/con-ng/|g" -e "s|^HostKey .*|HostKey $W/hostkey|" -e "s|^PidFile .*|PidFile $W/sshd.pid|" \
        -e '/^UsePAM/d' "$conf" > "$W/sshd_config"
    # effective USER [LADDR]: sshd's settings for USER connecting to LADDR (port 22).
    effective() { "$real" -T -f "$W/sshd_config" -C "user=$1,addr=192.0.2.9,laddr=${2:-192.0.2.1},lport=22,host=x" 2> "$W/sshd.err"; }
    # Group matching needs the account to exist: without it, the Match is made by user.
    by_user() { id recovery > /dev/null 2>&1 || sed -i 's/^Match Group recovery/Match User recovery/' "$W/run/con-ng/sshd-recovery.conf"; }
    # shut FILE WHERE: no way in and no session for the device account.
    shut() {
        for k in 'passwordauthentication no' 'kbdinteractiveauthentication no' 'pubkeyauthentication no' 'maxsessions 0'; do
            grep -qix "$k" "$1" || fail "sshd: recovery $2: not '$k': $(grep -i "^${k% *} " "$1")"
        done
    }
    if effective root > "$W/root.conf"; then
        by_user
        effective nobody > "$W/other.conf"
        cp "$W/root.conf" "$W/recovery.conf"; effective recovery > "$W/recovery.conf" || fail "sshd -T for recovery: $(cat "$W/sshd.err")"
        shut "$W/recovery.conf" "closed"
        grep -qix 'maxsessions 1' "$W/root.conf" || fail "sshd: root is affected: $(grep -i maxsessions "$W/root.conf")"
        grep -qix 'pubkeyauthentication yes' "$W/root.conf" || fail "sshd: root's keys are affected: $(grep -i pubkeyauthentication "$W/root.conf")"
        # Open (console-sync's block, then the closed one under it): on a chosen address, a
        # password or a key and one session, the first value found winning; on any other
        # address the closed block's values, so no login at all.
        printf '%s\n' "Match Group recovery LocalAddress 192.0.2.1,2001:db8::1" "    ChrootDirectory /mnt/recovery" \
            "    DisableForwarding yes" "    PermitTTY no" "    PasswordAuthentication yes" "    PubkeyAuthentication yes" \
            "    X11Forwarding no" "    PermitUserRC no" "    MaxSessions 1" "$closed" > "$W/run/con-ng/sshd-recovery.conf"
        by_user
        effective recovery 192.0.2.1 > "$W/open.conf" || fail "sshd -T for recovery, open: $(cat "$W/sshd.err")"
        for k in 'passwordauthentication yes' 'pubkeyauthentication yes' 'kbdinteractiveauthentication no' 'maxsessions 1' 'chrootdirectory /mnt/recovery' 'permittty no'; do
            grep -qix "$k" "$W/open.conf" || fail "sshd: recovery on a chosen address: not '$k': $(grep -i "^${k% *} " "$W/open.conf")"
        done
        effective recovery 198.51.100.7 > "$W/elsewhere.conf" || fail "sshd -T for recovery elsewhere: $(cat "$W/sshd.err")"
        shut "$W/elsewhere.conf" "on an address not chosen"
        # So too with the administrators' SSH passwords switched on (the global value yes).
        echo 'PasswordAuthentication yes' > "$W/run/con-ng/sshd-passwords.conf"
        effective recovery 198.51.100.7 > "$W/elsewhere.conf" || fail "sshd -T, passwords on: $(cat "$W/sshd.err")"
        shut "$W/elsewhere.conf" "on an address not chosen, the SSH passwords on"
        effective root > "$W/root.conf"
        grep -qix 'passwordauthentication yes' "$W/root.conf" || fail "sshd: the SSH passwords switch has no effect for root: $(grep -i passwordauthentication "$W/root.conf")"
        rm -f "$W/run/con-ng/sshd-passwords.conf"
        grep -qi '^chrootdirectory /mnt' "$W/elsewhere.conf" && fail "sshd: recovery on an address not chosen: the open block applies"
        grep -qix 'subsystem sftp internal-sftp -u 0002 -P mkdir,rmdir,symlink,hardlink,posix-rename,rename' "$W/root.conf" || fail "sshd: no sftp subsystem: $(grep -i subsystem "$W/root.conf")"
    else
        echo "note: the sshd case is skipped: $real refuses the config: $(head -n 3 "$W/sshd.err")"
    fi
else
    echo "note: no sshd on this host: its reading of sshd_config is not checked"
fi

# stop: with a sshd that had died its pid file goes too, or console-sync would start it again.
echo 999999999 > "$T/sshd.pid"
mkdir -p "$T/r"; : > "$T/r/sshd.started"
CON_NG_SSHD_PID=$T/sshd.pid CON_NG_SSHD_HOSTKEY_FILE=$T/r/sshd-hostkey sh "$script" stop > /dev/null 2>&1
[ -e "$T/r/sshd.started" ] && fail "stop left the note that sshd is wanted"
[ -e "$T/sshd.pid" ] && fail "stop left the pid file of a sshd that had died"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
