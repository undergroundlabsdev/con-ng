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
# Read-only and without the journal's replay (noload): after a power cut a plain read-only
# mount of ext4 replays the journal, and fails where the device itself is read-only (the
# old layout's loop device, losetup -r): the rescue system then came up without its address.
case " $* " in *" -o ro,noload "*) ;; *) echo "not read-only without replay" >&2; exit 1 ;; esac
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
        CON_NG_RESOLV="$T/resolv.conf" CON_NG_RAMNET_ROUTES="$T/routes" CON_NG_CARD_LAYOUT="$T/bin/layout" LAYOUT="${layout:-new}" sh "$script" start > "$T/out" 2>&1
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
# The state is ext4 (with a journal, 2026-12-09), mounted read-only.
grep -qx "mount -t ext4 -o ro,noload $T/p2 $T/mnt" "$T/calls" || fail "RAM, partition 2: not mounted as ext4, read-only: $(cat "$T/calls")"
grep -q net-routes "$T/interfaces" && fail "RAM: no static routes, and net-routes run"
# Static routes: set when a socket has come up, from a copy (the state is let go before).
printf 'auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet static\n\taddress 192.0.2.10\niface eth0 inet6 static\n\taddress 2001:db8::10\n' > "$T/p2/net-good/interfaces"
echo "eth0 198.51.100.0/24 192.0.2.254" > "$T/p2/net-good/routes"
run ram:requested
[ "$(grep -c "^	up /usr/lib/con-ng/net-routes $T/routes\$" "$T/interfaces")" = 2 ] || fail "RAM, static routes: $(cat "$T/interfaces")"
# (last in the socket's part: after the lines that bring it up)
[ "$(sed -n '/2001:db8::10/{n;p;}' "$T/interfaces")" = "	up /usr/lib/con-ng/net-routes $T/routes" ] || fail "RAM, static routes: not last: $(cat "$T/interfaces")"
[ "$(sed -n '/^iface lo/{n;p;}' "$T/interfaces")" = "" ] || fail "RAM, static routes: run for lo"
[ "$(cat "$T/routes")" = "eth0 198.51.100.0/24 192.0.2.254" ] || fail "RAM, static routes: no copy"
# Joined sockets: joined before S40network, whose file then says what is up, routes and all.
sed -i 's/eth0/bond0/' "$T/p2/net-good/interfaces"; echo failover > "$T/p2/net-good/joined"; echo "bond0 local" > "$T/p2/net-good/ipv6"
cat > "$T/bin/net-join" << EOS
#!/bin/sh
echo "net-join \$*" >> "\$CALLS"
[ "\$1" = up ] || { rm -rf "$T/sys/bond0"; exit; }
mkdir -p "$T/jrun"; dev=eth0; [ -e "$T/refuse" ] || { dev=bond0; mkdir -p "$T/sys/bond0"; }
{ echo; awk '/^(auto|iface) / { on = (\$2 == "bond0") } on && NF' "\$CON_NG_NET/interfaces" | sed "s/bond0/\$dev/"; } > "$T/jrun/net.up"
EOS
chmod +x "$T/bin/net-join"
export CON_NG_NET_JOIN="$T/bin/net-join" CON_NG_RUN="$T/jrun" CON_NG_SYSNET="$T/sys" CON_NG_RAMNET_FILES="$T/jnet" CON_NG_RAMNET_EVERY=0.2
run ram:requested; sleep 0.6
[ "$(grep '^net-join' "$T/calls" | tr '\n' ,)" = "net-join up failover start,net-join watch," ] || fail "RAM, joined: $(cat "$T/calls")"
[ "$(cat "$T/jnet/joined" "$T/jnet/ipv6" | tr '\n' ,)" = "failover,bond0 local," ] || fail "RAM, joined: the files for net-addr"
[ "$(grep -c '^iface lo\|^iface bond0\|^	up .*net-routes' "$T/interfaces")" = 5 ] || fail "RAM, joined: $(cat "$T/interfaces")"
: > "$T/refuse"; run ram:requested; sleep 0.4
grep -q '^iface eth0' "$T/interfaces" && ! grep -q bond0 "$T/interfaces" && ! grep -q 'net-join watch' "$T/calls" || fail "RAM, not joined: $(cat "$T/interfaces" "$T/calls")"
unset CON_NG_NET_JOIN CON_NG_RUN CON_NG_SYSNET CON_NG_RAMNET_FILES CON_NG_RAMNET_EVERY
sed -i 's/bond0/eth0/' "$T/p2/net-good/interfaces"; rm "$T/p2/net-good/joined" "$T/p2/net-good/ipv6"
rm "$T/p2/net-good/routes"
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
grep -q "^losetup -r " "$T/calls" || fail "RAM, old layout: the loop device is not read-only: $(cat "$T/calls")"
grep -q '^losetup -d' "$T/calls" || fail "RAM, old layout: the loop device not let go"
grep -qx "mount -t ext4 -o ro,noload $T/loop $T/mnt" "$T/calls" || fail "RAM, old layout: not mounted as ext4, read-only: $(cat "$T/calls")"
oldstate=; run ram:requested
[ "$(cat "$T/interfaces")" = "image dhcp" ] || fail "nothing kept: the image's interfaces were changed"
layout=
# The DHCP client's hook: the routes looked at with a lease and at its renewal, by the settings in
# force or, in RAM, the copy; nothing where there are none.
hook() { : > "$T/calls"; CALLS="$T/calls" CON_NG_RUN="$T/hrun" CON_NG_RAMNET_ROUTES="$T/ramroutes" CON_NG_NET_ROUTES="$T/bin/nr" \
    sh "$PWD/br-external/board/con-ng/rootfs-overlay/usr/share/udhcpc/default.script.d/con-ng-routes" "$1"; cat "$T/calls"; }
printf '#!/bin/sh\necho "$*" >> "$CALLS"\n' > "$T/bin/nr"; chmod +x "$T/bin/nr"; mkdir -p "$T/hrun/net"; rm -f "$T/ramroutes"
[ -z "$(hook bound)" ] || fail "hook: no routes, and net-routes run"
echo r > "$T/ramroutes"
[ "$(hook bound)" = "$T/ramroutes" ] && [ "$(hook renew)" = "$T/ramroutes" ] && [ -z "$(hook deconfig)" ] || fail "hook, in RAM"
echo r > "$T/hrun/net/routes"; [ "$(hook renew)" = "$T/hrun/net/routes" ] || fail "hook, the settings in force"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
