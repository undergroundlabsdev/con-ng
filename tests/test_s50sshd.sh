#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the SSH server's start script (br-external/package/openssh-lean/S50sshd):
# which host key it starts the server with. ssh-keygen and sshd are stand-ins. Run from the
# repository root.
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
*" -y "*) while [ $# -gt 1 ]; do [ "$1" = -f ] && f=$2; shift; done; [ "$(head -n 1 "$f" 2>/dev/null)" = GOOD ] ;;
*" -t "*) while [ $# -gt 1 ]; do [ "$1" = -f ] && f=$2; shift; done; { echo GOOD > "$f" && echo PUB > "$f.pub"; } 2>/dev/null ;;
*) echo "256 SHA256:stand-in" ;;
esac
EOS
printf '#!/bin/sh\necho "sshd $*" >> "$CALLS"\n' > "$T/bin/sshd"
chmod +x "$T/bin"/*

W=$T/work
fresh() { mkdir -p "$W"; find "${W:?}" -mindepth 1 -delete; mkdir -p "$W/etc" "$W/run"; : > "$W/calls"; }
# The state: CON_NG_STATEFS mounts it (a stand-in that succeeds unless $W/nostate exists);
# CON_NG_REMOUNT rw|ro makes the root filesystem ($W/etc here) writable and read-only again.
printf '#!/bin/sh\necho "statefs" >> "$CALLS"\n[ ! -e "$W/nostate" ]\n' > "$T/bin/statefs"
printf '#!/bin/sh\necho "remount $1" >> "$CALLS"\ncase "$1" in rw) chmod 755 "$W/etc" ;; ro) chmod 555 "$W/etc" ;; esac\n' > "$T/bin/remount"
chmod +x "$T/bin/statefs" "$T/bin/remount"
start() {
    W=$W CALLS=$W/calls PATH=$T/bin:$PATH CON_NG_HOSTKEY=$W/etc/key CON_NG_RUNDIR=$W/run/ssh CON_NG_SSHD=$T/bin/sshd \
        CON_NG_STATEFS=$T/bin/statefs CON_NG_STATEKEY=$W/state/ssh/key CON_NG_REMOUNT=$T/bin/remount \
        sh "$script" start > "$W/out" 2>&1
}
sshd_args() { sed -n 's/^sshd //p' "$W/calls" | tail -1; }

fresh; echo GOOD > "$W/etc/key"; echo PUB > "$W/etc/key.pub"; start
[ "$(grep -c '^sshd' "$W/calls")" = 1 ] || fail "good key: sshd was not started once"
[ -z "$(sshd_args)" ] || fail "good key: sshd was given '$(sshd_args)'; the configured key should be used"
grep -q ' -t ' "$W/calls" && fail "good key: a new key was made"

fresh; start
[ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] || fail "no key, writable: none was made in place"
[ -z "$(sshd_args)" ] || fail "no key, writable: sshd was given '$(sshd_args)'"

# A key file that is there but not usable (empty, cut off, wrong mode): the server must
# still come up, with a key made for this start.
for bad in "" "TRUNCATED"; do
    fresh; printf '%s' "$bad" > "$W/etc/key"; start
    [ "$(sshd_args)" = "-h $W/run/ssh/ssh_host_ed25519_key" ] || fail "unusable key '$bad': sshd was given '$(sshd_args)'"
    [ "$(cat "$W/run/ssh/ssh_host_ed25519_key" 2>/dev/null)" = GOOD ] || fail "unusable key '$bad': no key for this start"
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
    grep -q ' -t ' "$W/calls" && fail "state key there: a new key was made"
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
        CON_NG_STATEFS=$T/bin/statefs CON_NG_STATEKEY=$W/state/ssh/key CON_NG_MOUNTS=$W/mounts CON_NG_SYSBLOCK=$W/sys \
        sh "$script" start > "$W/out" 2>&1
    [ "$(cat "$W/etc/key" 2>/dev/null)" = GOOD ] || fail "bank 1: the key was not put on the root filesystem: $(cat "$W/calls")"
    [ "$(cat "$W/sys/sda1/ro")" = 1 ] || fail "bank 1: its partition was left writable in the kernel"
    [ "$(stat -c %a "$W/etc")" = 555 ] || fail "bank 1: the root filesystem was left writable"
    [ -z "$(sshd_args)" ] || fail "bank 1: sshd was given '$(sshd_args)'"
    chmod 755 "$W/etc"
    # The flag lifted, the remount still refused: the flag goes back, a key for this start.
    fresh; mkdir -p "$W/state/ssh" "$W/sys/sda1"; echo GOOD > "$W/state/ssh/key"; echo PUB > "$W/state/ssh/key.pub"
    echo 1 > "$W/sys/sda1/ro"; echo "/dev/sda1 / ext2 ro,relatime 0 0" > "$W/mounts"; chmod 555 "$W/etc"
    printf '#!/bin/sh\necho "mount $*" >> "$CALLS"\nexit 255\n' > "$T/bin/mount"
    W=$W CALLS=$W/calls PATH=$T/bin:$PATH CON_NG_HOSTKEY=$W/etc/key CON_NG_RUNDIR=$W/run/ssh CON_NG_SSHD=$T/bin/sshd \
        CON_NG_STATEFS=$T/bin/statefs CON_NG_STATEKEY=$W/state/ssh/key CON_NG_MOUNTS=$W/mounts CON_NG_SYSBLOCK=$W/sys \
        sh "$script" start > "$W/out" 2>&1
    [ "$(cat "$W/sys/sda1/ro")" = 1 ] || fail "bank 1, remount refused: its partition was left writable in the kernel"
    [ "$(sshd_args)" = "-h $W/run/ssh/ssh_host_ed25519_key" ] || fail "bank 1, remount refused: sshd was given '$(sshd_args)'"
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
    grep -q ' -t ' "$W/calls" && fail "seed: a new key was made"
fi

# No key, the state cannot be mounted, nowhere to keep one: a key for this start.
fresh; chmod 555 "$W/etc"; : > "$W/nostate"; start; chmod 755 "$W/etc"
if [ "$(id -u)" != 0 ]; then
    [ "$(sshd_args)" = "-h $W/run/ssh/ssh_host_ed25519_key" ] || fail "read-only: sshd was given '$(sshd_args)'"
fi
grep -q 'sshd: host key ' "$W/out" || fail "the host key's fingerprint was not printed"

if [ "$failures" -ne 0 ]; then echo "$failures failure(s)"; exit 1; fi
echo PASS
