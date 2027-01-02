#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Test of the settings on an ACM7000's flash and their copy (usr/lib/con-ng/settings): a restore from the copy that is
# cut short, a settings file that cannot be read, two copies at the same time, settings made new. con-ubi, mount and
# umount are stand-ins on files: the volume is the folder vol, mounted when the mount point is a link to it. Run
# from the repository root, not as root (a file without rights must be one that cannot be read).
set -u
S=$PWD/br-external/board/opengear-acm7000/rootfs-overlay/usr/lib/con-ng/settings
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'chmod -R u+rw "${T:?}"; find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$S" || fail "it does not parse"
mkdir -p "$T/bin" "$T/run"
REALTAR=$(command -v tar)
cat > "$T/bin/con-ubi" << EOF
#!/bin/sh
case "\$1" in
list) printf '6 con-ng_boot 2 2 0\n7 con-ng_settings 33 9 0\n' ;;
leb-get) cat "$T/leb" ;;
leb-put) [ ! -e "$T/put-fails" ] || { head -c 600 > "$T/leb"; exit 1; }; cat > "$T/leb.\$\$"; sleep 0.2; mv "$T/leb.\$\$" "$T/leb"; echo put >> "$T/puts" ;;
clear) rm -f "$T/damaged"; find "$T/vol" -mindepth 1 -delete ;;
esac
EOF
cat > "$T/bin/mount" << EOF
#!/bin/sh
[ ! -e "$T/damaged" ] || exit 1
rmdir "$T/mnt" && ln -s "$T/vol" "$T/mnt" && echo "ubi0 $T/mnt ubifs rw 0 0" > "$T/mounts"
EOF
cat > "$T/bin/umount" << EOF
#!/bin/sh
[ -L "$T/mnt" ] && rm "$T/mnt" && mkdir "$T/mnt" && : > "$T/mounts"
EOF
# tar: with the file "cut" the power goes while it unpacks: one file is there, and what called it is killed.
cat > "$T/bin/tar" << EOF
#!/bin/sh
case "\$*" in *-xpf*) if [ -e "$T/cut" ]; then mkdir -p "$T/vol/console"; echo part > "$T/vol/console/ports.json"; kill -9 \$PPID; exit 1; fi ;; esac
exec "$REALTAR" "\$@"
EOF
chmod +x "$T/bin"/*
settings() { PATH="$T/bin:$PATH" CON_NG_UBI="$T/bin/con-ubi" CON_NG_STATE_MNT="$T/mnt" CON_NG_MOUNTS="$T/mounts" CON_NG_FLASH_MARK="$T/flash" \
    CON_NG_KMSG="$T/kmsg" CON_NG_RUN="$T/run" CON_NG_COPY_FILE="$T/copyfile" sh "$S" "$@" > "$T/out" 2>&1; }
# unit: settings with users, mounted, and their copy made; then the unit is "off" (not mounted, /run empty).
off() { [ ! -L "$T/mnt" ] || rm "$T/mnt"; mkdir -p "$T/mnt"; : > "$T/mounts"; find "$T/run" -mindepth 1 -delete; }
unit() {
    rm -f "$T/damaged" "$T/cut" "$T/put-fails" "$T/leb" "$T/puts"
    mkdir -p "$T/vol"; chmod -R u+rw "$T/vol"; find "$T/vol" -mindepth 1 -delete
    : > "$T/flash"; off
    mkdir -p "$T/vol/console"; echo mary > "$T/vol/console/users.json"; echo ports > "$T/vol/console/ports.json"
    settings mount && settings snapshot && [ -s "$T/leb" ] || fail "the unit: $(cat "$T/out")"
}
users() { cat "$T/mnt/console/users.json" 2> /dev/null; }

# The settings do not mount: from the copy.
unit; off; : > "$T/damaged"
settings mount || fail "from the copy: $(cat "$T/out")"
[ "$(users)" = mary ] && [ ! -e "$T/vol/.half-restored" ] || fail "not made anew from the copy"
settings snapshot || fail "no copy after it: $(cat "$T/out")"

# The power goes while it is made anew: the next start begins again, and no copy is taken of the half.
unit; off; : > "$T/damaged"; : > "$T/cut"
settings mount && fail "the cut did not cut"
[ -e "$T/vol/.half-restored" ] && [ "$(cat "$T/vol/console/ports.json")" = part ] || fail "the cut left something else"
cp "$T/leb" "$T/leb.was"
settings snapshot && fail "a copy was taken of half the settings"
cmp -s "$T/leb" "$T/leb.was" || fail "the good copy is gone"
off; rm "$T/cut"
settings mount || fail "after the cut: $(cat "$T/out")"
[ "$(users)" = mary ] && [ "$(cat "$T/vol/console/ports.json")" = ports ] || fail "after the cut: users \"$(users)\""
# The same with the cut before the first file: the volume is empty.
unit; off; find "$T/vol" -mindepth 1 -delete
settings mount; [ "$(users)" = mary ] || fail "an emptied volume was taken for the settings"
# Half made, and the copy is no good: never mounted as it is.
unit; off; : > "$T/vol/.half-restored"; rm "$T/vol/console/users.json"; echo junk > "$T/leb"
settings mount && fail "half the settings were mounted"
[ ! -L "$T/mnt" ] && grep -q FAILED "$T/out" || fail "half the settings stay mounted: $(cat "$T/out")"
# A new unit: an empty volume and no copy.
unit; off; find "$T/vol" -mindepth 1 -delete; : > "$T/leb"
settings mount || fail "a new unit: $(cat "$T/out")"
# Made new by hand: an old copy does not come back at the next start.
unit; off; : > "$T/damaged"; settings new || fail "new: $(cat "$T/out")"
off; settings mount; [ -z "$(users)" ] || fail "the old settings came back after settings new"

# A file that cannot be read: the good copy stays, and it is said.
if [ "$(id -u)" != 0 ]; then
    unit; cp "$T/leb" "$T/leb.was"
    echo more > "$T/vol/console/alerts.json"; chmod 000 "$T/vol/console/ports.json"
    settings snapshot && fail "a copy with a file missing was taken"
    cmp -s "$T/leb" "$T/leb.was" || fail "the good copy was overwritten by one with a file missing"
    grep -q 'ALERT.*ports.json' "$T/out" || fail "the file is not named: $(cat "$T/out")"
    chmod 600 "$T/vol/console/ports.json"; settings snapshot || fail "readable again: $(cat "$T/out")"
    cmp -s "$T/leb" "$T/leb.was" && fail "readable again: no new copy"
fi

# Two at once: both end well, what is there is whole, and the second has nothing left to do.
unit; rm "$T/puts"; echo two > "$T/vol/console/ports.json"
settings snapshot & a=$!
settings snapshot & b=$!
wait $a || fail "the first of two"; wait $b || fail "the second of two"
[ "$(wc -l < "$T/puts")" = 1 ] || fail "two at once: $(wc -l < "$T/puts") writes"
off; : > "$T/damaged"; settings mount; [ "$(cat "$T/mnt/console/ports.json")" = two ] || fail "two at once: the copy is not whole"
# A copy that could not be written is made again, though nothing changed.
unit; echo three > "$T/vol/console/ports.json"; : > "$T/put-fails"
settings snapshot && fail "a failed write is no failure"
echo ports > "$T/vol/console/ports.json"; rm "$T/put-fails"
settings snapshot || fail "after a failed write: $(cat "$T/out")"
off; : > "$T/damaged"; settings mount || fail "after a failed write the copy is not whole: $(cat "$T/out")"

if [ $failures -gt 0 ]; then echo "test_settings_acm: $failures failure(s)"; exit 1; fi
echo "test_settings_acm: all passed"
