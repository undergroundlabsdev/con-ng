#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The ACM7004-2's Erase button and lights, the image's half (the program: console's internal/erase and
# con-consoled's erasebutton_test.go; con-reset: test_con_ng_reset.sh): S70console starts the program on a unit whose
# con-ng-board says erase=yes, and on no other without a front panel; con-panel; the names and the key that the
# device tree, the kernel's patch and the program must agree on; and no way to port 1. Run from the repository root.
set -u
S70=$PWD/br-external/board/con-ng/rootfs-overlay/etc/init.d/S70console
B=$PWD/br-external/board/opengear-acm7000
P=$B/rootfs-overlay/usr/sbin/con-panel
GO=$PWD/console/cmd/con-consoled/erasebutton.go
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
ends() { for p in $(cat "$T/pids" 2> /dev/null) $(cat "$T/run/panel.pid" 2> /dev/null); do kill "$p" 2> /dev/null; done; }
trap 'ends; sleep 0.3; find "${T:?}" -mindepth 1 -delete 2> /dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
mkdir -p "$T/bin" "$T/state" "$T/run"

# ---- S70console ----
# The program says its arguments and stays; the state is not there, so that the start ends after the panel.
cat > "$T/bin/consoled" << EOF
#!/bin/sh
echo \$\$ >> "$T/pids"
echo "started \$*" >> "$T/started"
exec sleep 60
EOF
printf '#!/bin/sh\ncat >> "%s/log"\n' "$T" > "$T/bin/logger"
printf '#!/bin/sh\necho "no state"; exit 1\n' > "$T/bin/statefs"
chmod +x "$T/bin"/*
echo card > "$T/mode"
start() { PATH="$T/bin:$PATH" CON_NG_CONSOLED="$T/bin/consoled" CON_NG_RUN="$T/run" CON_NG_STATE_DIR="$T/state" CON_NG_ROOT_MODE="$T/mode" \
    CON_NG_CONSOLE_STATE="$T/bin/statefs" CON_NG_PANEL_DEV="$T/none" CON_NG_BOARD="$1" sh "$S70" start > "$T/out" 2>&1 < /dev/null; sleep 0.5; }
started() { wc -l < "$T/started" 2> /dev/null || echo 0; }
: > "$T/started"
start "$T/none"
[ "$(started)" = 0 ] || fail "S70console starts a panel on a unit that has none"
printf 'make=Opengear\nerase=no\n' > "$T/board"; start "$T/board"
[ "$(started)" = 0 ] || fail "S70console starts a panel on a board without the button"
start "$B/rootfs-overlay/etc/con-ng-board"
[ "$(started)" = 1 ] && [ -s "$T/run/panel.pid" ] || fail "S70console does not start the Erase button's program: $(cat "$T/out")"
grep -q ' panel$' "$T/started" && ! grep -q -- '-state' "$T/started" || fail "its arguments (S70console stop ends every one with -state): $(cat "$T/started")"
start "$B/rootfs-overlay/etc/con-ng-board"
[ "$(started)" = 1 ] || fail "S70console starts it twice"
ends

# ---- con-panel ----
[ -x "$P" ] || fail "con-panel is not executable"
sh -n "$P" || fail "con-panel does not parse"
printf '#!/bin/sh\necho "$*"\n' > "$T/bin/args"; chmod +x "$T/bin/args"
got=$(CON_NG_CONSOLED="$T/bin/args" CON_NG_STATE_DIR="$T/state" sh "$P" factory-reset off)
[ "$got" = "-state $T/state panel-settings factory-reset off" ] || fail "con-panel: $got"
CON_NG_CONSOLED="$T/bin/args" CON_NG_STATE_DIR="$T/nowhere" sh "$P" > /dev/null 2>&1 && fail "con-panel with no state: went on"
sh "$P" help | grep -qi 'front panel\|reset-users' && fail "con-panel help speaks of a front panel"

# ---- names ----
dts=$B/linux-overlay/arch/arm/boot/dts/marvell/armada-370-opengear-acm7000.dts
for led in power heartbeat service; do
    grep -qF "label = \"acm7000:green:$led\"" "$dts" && grep -qF "\"acm7000:green:$led\"" "$GO" || fail "the light $led: the device tree and the program differ"
done
grep -A4 'acm7000:green:serial' "$dts" | grep -q 'linux,default-trigger = "serial"' || fail "the light serial has no trigger"
grep -q '^+.*led_trigger_register_simple("serial"' "$B"/patches/linux/0009-*.patch || fail "the kernel has no trigger serial"
grep -A12 'gpio-keys {' "$dts" | grep -q 'linux,code = <KEY_RESTART>' || fail "the button's key"
grep -q 'sig_[1-4]' "$GO" && fail "the program uses a signal light"
for o in LEDS_GPIO LEDS_TRIGGER_TIMER LEDS_TRIGGER_HEARTBEAT KEYBOARD_GPIO INPUT_EVDEV; do
    grep -qx "CONFIG_$o=y" "$B/linux.defconfig" || fail "linux.defconfig: CONFIG_$o"
done
# Nothing else in the kernel does something at this key, and nothing of the button's may be said on a console.
grep -q 'CONFIG_INPUT_APMPOWER=y\|CONFIG_MAGIC_SYSRQ_KEY' "$B/linux.defconfig" && fail "the kernel has something that may act on the key"
grep -v '^ *//' "$GO" | grep -q '/dev/console\|/dev/tty\|panelConsole' && fail "the button's program writes to a console"

if [ $failures -gt 0 ]; then echo "test_erase_acm: $failures failure(s)"; exit 1; fi
echo "test_erase_acm: all passed"
