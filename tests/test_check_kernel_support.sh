#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Tests for tools/check-kernel-support.sh. Run from the repository root.
set -eu
check=tools/check-kernel-support.sh
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT

required="
arch/mips/alchemy/common/platform.c
arch/mips/alchemy/common/irq.c
arch/mips/alchemy/common/gpiolib.c
arch/mips/alchemy/devboards/db1000.c
arch/mips/configs/db1xxx_defconfig
arch/mips/kernel/machine_kexec.c
drivers/net/ethernet/amd/au1000_eth.c
drivers/ata/pata_platform.c
drivers/i2c/busses/i2c-gpio.c
drivers/rtc/rtc-max6900.c
drivers/rtc/rtc-ds1307.c
drivers/watchdog/softdog.c
drivers/hwmon/ad7414.c
drivers/misc/eeprom/at24.c
drivers/mtd/maps/physmap-core.c
"
for f in $required; do
    mkdir -p "$tree/$(dirname "$f")"
    : > "$tree/$f"
done
mkdir -p "$tree/drivers/tty/serial/8250"
echo 'case UPIO_AU:' > "$tree/drivers/tty/serial/8250/8250_port.c"

fail() { echo "FAIL: $1"; exit 1; }

# 1. A complete tree passes and reports the optional paths.
out=$("$check" "$tree") || fail "complete tree was rejected: $out"
echo "$out" | grep -q '^optional: arch/mips/pci/pci-alchemy.c absent$' || fail "optional path not reported"

# 2. A missing required file fails and is named.
rm "$tree/drivers/ata/pata_platform.c"
if out=$("$check" "$tree"); then fail "tree without pata_platform.c was accepted"; fi
echo "$out" | grep -q '^MISSING: drivers/ata/pata_platform.c$' || fail "missing file not named: $out"
: > "$tree/drivers/ata/pata_platform.c"

# 3. Missing Alchemy UART support fails and is named.
echo 'nothing here' > "$tree/drivers/tty/serial/8250/8250_port.c"
if out=$("$check" "$tree"); then fail "tree without UPIO_AU was accepted"; fi
echo "$out" | grep -q '^MISSING: UPIO_AU' || fail "missing UPIO_AU not named: $out"

# 4. A path that is not a directory is an error, not a pass.
if "$check" "$tree/does-not-exist" >/dev/null 2>&1; then fail "nonexistent tree was accepted"; fi

echo PASS
