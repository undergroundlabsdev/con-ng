#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Check that a Linux source tree still contains what the SLC16 (Alchemy Au1500) port needs.
#
# Usage: check-kernel-support.sh TREE
# Exits 0 if every required piece is present. Otherwise prints "MISSING: <what>" for
# each missing piece and exits 1. Always reports the optional pieces.
set -eu

tree=${1:-}
if [ -z "$tree" ] || [ ! -d "$tree" ]; then
    echo "usage: $0 TREE (a Linux source directory)" >&2
    exit 2
fi

# What the X15 board file and the base system rely on.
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

# Only needed for stretch items (external PC-card slots, USB).
optional="
arch/mips/pci/pci-alchemy.c
drivers/pcmcia/yenta_socket.c
drivers/usb/host/ohci-hcd.c
"

missing=0
for f in $required; do
    if [ ! -e "$tree/$f" ]; then
        echo "MISSING: $f"
        missing=1
    fi
done

# The Alchemy on-chip UARTs (the console) need the 8250 driver's UPIO_AU access mode.
if ! grep -rqs UPIO_AU "$tree/drivers/tty/serial/8250/"; then
    echo "MISSING: UPIO_AU (Alchemy UART support) in drivers/tty/serial/8250/"
    missing=1
fi

for f in $optional; do
    if [ -e "$tree/$f" ]; then
        echo "optional: $f present"
    else
        echo "optional: $f absent"
    fi
done

exit $missing
