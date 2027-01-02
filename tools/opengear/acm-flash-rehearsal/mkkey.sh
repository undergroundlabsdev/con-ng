#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# After mkk.sh: the rehearsal's kernel (knew) with the key flash driver on its model of the chip, and the chip's contents at the
# start, spi0.raw: something everywhere the boot loader, its settings and the factory image are, and zeros in the unused part, as on the unit.
set -e; cd /srv/slc16/acm-flash; D=lnew/drivers/misc
cp --remove-destination src/opengear-acm7000/linux-overlay/drivers/misc/acm-keyflash* keymodel/acm-keyflash-model.c keymodel/acm_spi_model.h $D/
grep -q acm-keyflash-model $D/Makefile || { cp $D/Makefile /tmp/mk.$$; rm $D/Makefile; mv /tmp/mk.$$ $D/Makefile; echo 'obj-y += acm-keyflash-model.o acm-keyflash-core.o' >> $D/Makefile; }
# The Erase button and the lights, which QEMU has not (button.sh), and the ports' trigger (0009).
cp --remove-destination panelmodel/acm-panel-model.c $D/
grep -q acm-panel-model $D/Makefile || echo 'obj-y += acm-panel-model.o' >> $D/Makefile
grep -q serial8250_led lnew/drivers/tty/serial/8250/8250_port.c || patch -d lnew -p1 < src/opengear-acm7000/patches/linux/0009-serial-8250-a-LED-trigger-for-the-ports.patch
make -s -j16 -C lnew O=$PWD/knew ARCH=arm CROSS_COMPILE=/srv/slc16/out-acm-acm/host/bin/arm-buildroot-linux-musleabihf- zImage
ls -l knew/arch/arm/boot/zImage
[ -e spi0.raw ] || python3 - <<'P'
import random
r = random.Random(7)
d = bytearray(r.randbytes(0x17a0000)).ljust(0x2000000, b"\0")
d[0x1ffe000:] = r.randbytes(0x2000)
open("spi0.raw", "wb").write(d)
P
