#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of /etc/init.d/S39ramnet: in the copy of the system in RAM only, the network is
# started from the good settings' files kept on the state filesystem (net-good/, written by
# console-sync): from partition 2 (the new layout), else from the state inside partition 5
# (the old one); mounted read-only and let go before the network starts. From the card, or
# with nothing kept, nothing is done (the image's DHCP). Run from the repository root.
set -u
script=$PWD/br-external/board/con-ng/rootfs-overlay/etc/init.d/S39ramnet
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$script" || fail "the script does not parse"
mkdir -p "$T/bin"
# mount DEV DIR: the "device" is a directory standing for the filesystem; copied in.
cat > "$T/bin/mount" <<'EOS'
#!/bin/sh
echo "mount $*" >> "$CALLS"
for a in "$@"; do dev=${dir:-}; dir=$a; done
case " $* " in *" -o ro "*) ;; *) echo "not read-only" >&2; exit 1 ;; esac
[ -d "$dev" ] || exit 32
cp -a "$dev/." "$dir/"
EOS
printf '#!/bin/sh\necho "umount $*" >> "$CALLS"\nfind "$1" -mindepth 1 -delete 2>/dev/null\nexit 0\n' > "$T/bin/umount"
cat > "$T/bin/losetup" <<'EOS'
#!/bin/sh
echo "losetup $*" >> "$CALLS"
case "$1" in -d) exit 0 ;; esac
for a in "$@"; do last=$a; prev=${p:-}; p=$a; done
[ -n "$OLDSTATE" ] && ln -sfn "$OLDSTATE" "$prev" && exit 0
exit 1
EOS
printf '#!/bin/sh\necho "hostname $*" >> "$CALLS"\n' > "$T/bin/hostname"
printf '#!/bin/sh\necho "${LAYOUT:-new}"\n' > "$T/bin/layout"
chmod +x "$T/bin/"*
run() { # run MODE
    : > "$T/calls"; echo "$1" > "$T/mode"; rm -rf "$T/mnt"; echo "image dhcp" > "$T/interfaces"; rm -f "$T/resolv.conf"
    PATH="$T/bin:$PATH" CALLS="$T/calls" OLDSTATE="${oldstate:-}" CON_NG_ROOT_MODE="$T/mode" CON_NG_STATE_P2="$T/p2" \
        CON_NG_STATE_PART="$T/p5" CON_NG_RAMNET_LOOP="$T/loop" CON_NG_RAMNET_MNT="$T/mnt" CON_NG_ETC_NET="$T/interfaces" \
        CON_NG_RESOLV="$T/resolv.conf" CON_NG_CARD_LAYOUT="$T/bin/layout" LAYOUT="${layout:-new}" sh "$script" start > "$T/out" 2>&1
}
mkdir -p "$T/p2/net-good" "$T/old/net-good"
printf 'auto eth0\niface eth0 inet static\n' > "$T/p2/net-good/interfaces"; echo con-ng > "$T/p2/net-good/hostname"
echo "nameserver 192.0.2.53" > "$T/p2/net-good/resolv.conf"
printf 'auto eth0\niface eth0 inet static # old\n' > "$T/old/net-good/interfaces"

run ram:requested
grep -q 'inet static' "$T/interfaces" || fail "RAM, partition 2: the kept interfaces not used: $(cat "$T/interfaces")"
grep -q "^hostname -F" "$T/calls" || fail "RAM: the host name not set"
[ -s "$T/resolv.conf" ] || fail "RAM: the kept resolv.conf not used"
grep -q '^umount' "$T/calls" || fail "RAM: the state not let go again"
grep -q '^losetup' "$T/calls" && fail "RAM, partition 2 has it: the old place was looked at"
run card
[ "$(cat "$T/interfaces")" = "image dhcp" ] && ! grep -q '^mount' "$T/calls" || fail "from the card: something was done: $(cat "$T/calls")"
# The new layout without kept files on partition 2: bank 2's partition is not looked at.
mv "$T/p2/net-good" "$T/p2-kept"; : > "$T/p5"; oldstate=$T/old; run ram:requested
[ "$(cat "$T/interfaces")" = "image dhcp" ] && ! grep -q '^losetup' "$T/calls" || fail "new layout, nothing kept: bank 2's partition was used: $(cat "$T/calls")"
mv "$T/p2-kept" "$T/p2/net-good"
# The old layout: the state inside partition 5 only; partition 2 (stock /www) not mounted.
layout=old; run ram:requested
grep -q "^mount .*$T/p2" "$T/calls" && fail "old layout: partition 2 (stock /www) was mounted"
rm -rf "$T/p2"; run ram:requested
grep -q 'inet static # old' "$T/interfaces" || fail "RAM, old layout: the kept interfaces not used: $(cat "$T/calls")"
grep -q '^losetup -d' "$T/calls" || fail "RAM, old layout: the loop device not let go"
oldstate=; run ram:requested
[ "$(cat "$T/interfaces")" = "image dhcp" ] || fail "nothing kept: the image's interfaces were changed"
layout=
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
