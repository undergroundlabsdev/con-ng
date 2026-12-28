#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of usr/sbin/con-settings: list the copies on the log card (newest first), make
# one now, restore one (asked first, checked by the program, the service started again).
# Run from the repository root.
set -u
tool=$PWD/br-external/board/con-ng/rootfs-overlay/usr/sbin/con-settings
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$tool" || fail "the tool does not parse"
mkdir -p "$T/bin" "$T/card/con-ng-logs" "$T/card/con-ng-settings" "$T/state"
cat > "$T/bin/consoled" <<EOS
#!/bin/sh
echo "consoled \$*" >> "$T/calls"
case "\$3" in
settings-backup) echo backup > "\$4" ;;
settings-restore) [ -f "$T/bad" ] && { echo "not a settings backup" >&2; exit 1; }; echo "restored 4 files" ;;
esac
EOS
printf '#!/bin/sh\necho "S70console $*" >> "%s/calls"\n' "$T" > "$T/bin/S70"
printf '#!/bin/sh\n[ -f "%s/mounted" ]\n' "$T" > "$T/bin/mountpoint"
chmod +x "$T/bin/"*
run() { : > "$T/calls"; printf '%s\n' "${answer:-restore}" | PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_STATE_DIR="$T/state" \
    CON_NG_CARD_MNT="$T/card" CON_NG_S70="$T/bin/S70" sh "$tool" "$@" > "$T/out" 2>&1; rc=$?; }
touch "$T/mounted"
echo a > "$T/card/con-ng-settings/settings-20261201-100000.tar.gz"
echo b > "$T/card/con-ng-settings/settings-20261203-100000.tar.gz"
run list
[ "$rc" = 0 ] && [ "$(head -1 "$T/out" | grep -c 20261203)" = 1 ] || fail "list: not newest first: $(cat "$T/out")"
run backup
grep -q "^consoled -state $T/state settings-backup $T/card/con-ng-settings/settings-" "$T/calls" || fail "backup: $(cat "$T/calls")"
run restore "$T/card/con-ng-settings/settings-20261203-100000.tar.gz"
[ "$rc" = 0 ] || fail "restore: rc $rc: $(cat "$T/out")"
grep -q "^consoled -state $T/state settings-restore $T/card/con-ng-settings/settings-20261203-100000.tar.gz" "$T/calls" || fail "restore: not given to the program"
grep -q "^S70console" "$T/calls" && fail "restore: console-sync stopped too (the network settings would not go on trial)"
grep -q "restores: nothing (they, and the rights of the users who stay, are left as they are)" "$T/out" || fail "restore: not said that the systems stay: $(cat "$T/out")"
grep -q "Users who are not in it are gone" "$T/out" || fail "restore: not said that users go: $(cat "$T/out")"
grep -q "settings-restore $T/card/con-ng-settings/settings-20261203-100000.tar.gz$" "$T/calls" || fail "restore: something was chosen that was not asked for: $(cat "$T/calls")"
run restore "$T/card/con-ng-settings/settings-20261203-100000.tar.gz" systems-settings usb-rights
grep -q "settings-restore $T/card/con-ng-settings/settings-20261203-100000.tar.gz systems-settings usb-rights$" "$T/calls" || fail "restore: the choices were not given to the program: $(cat "$T/calls")"
grep -q "restores: systems-settings usb-rights" "$T/out" || fail "restore: the choices not said: $(cat "$T/out")"
run restore "$T/card/con-ng-settings/settings-20261203-100000.tar.gz" systems
[ "$rc" = 2 ] && [ ! -s "$T/calls" ] || fail "restore: a choice nobody knows: rc $rc, $(cat "$T/calls")"
answer=no; run restore "$T/card/con-ng-settings/settings-20261203-100000.tar.gz"; answer=
grep -q settings-restore "$T/calls" && fail "restore, not confirmed: done all the same"
f=$T/card/con-ng-settings/settings-20261203-100000.tar.gz
for order in "-y restore $f usb-rights" "restore -y $f usb-rights" "restore $f usb-rights -y"; do
    # shellcheck disable=SC2086
    answer=no; run $order; answer=
    [ "$rc" = 0 ] && grep -q "settings-restore $f usb-rights$" "$T/calls" || fail "$order: rc $rc, $(cat "$T/calls" "$T/out")"
done
touch "$T/bad"; run -y restore "$T/card/con-ng-settings/settings-20261203-100000.tar.gz"
[ "$rc" != 0 ] && ! grep -q "^S70console" "$T/calls" || fail "a bad backup: rc $rc, the service touched: $(cat "$T/calls")"
rm -f "$T/bad" "$T/mounted"; run backup
[ "$rc" != 0 ] && grep -q 'no log card' "$T/out" || fail "no log card: rc $rc: $(cat "$T/out")"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
