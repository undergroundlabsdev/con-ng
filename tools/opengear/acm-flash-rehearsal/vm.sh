#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The rehearsal's machine (QEMU's "virt" board with fakenand), on the build VM only. In a folder per case, $1:
#   vm.sh DIR ram SECONDS COMMANDS...    the RAM system of the unit; COMMANDS run at the end of its start, then it is off
#   vm.sh DIR flash SECONDS [PORT]       what fakeflash.py boot finds; SSH on 127.0.0.1:PORT of the VM. CMD=COMMANDS run
#                                        in it if the image has hook.sh (test images only); IMG2=FILE is its /dev/vdb
# MEM=MB EXTRA="KERNEL ARGUMENTS" (K=nand: nandsim, a NAND chip with bad blocks, soft BCH and flipping bits, in memory).
# RESERVE=0|1: whether the kernel keeps the chip's last 8 blocks to itself (ram: 0, as be0aa00; flash: 1).
# USB="1=FILE 3=FILE": drives in the sockets U1 and U3, behind a hub at 2-1 as on the unit (usblog.py pulls them, by usb.sock).
# CUT=N PAIR=1: the power goes in the Nth write or erase. K=old|new: the kernel for ram. UNTIL=TEXT: stops QEMU then.
F=/srv/slc16/acm-flash; Q=/srv/slc16/tmp/usbqemu/q; D=$F/cases/$1; how=$2; secs=$3; shift 3
mkdir -p $D; cd $D
P="block2mtd.block2mtd=/dev/vda,2097152,ubi block2mtd.cut=${CUT:-0} block2mtd.pair=${PAIR:-0}"
if [ $how = ram ]; then
    rm -rf add; mkdir -p add/etc/init.d
    { echo '#!/bin/sh'; echo 'case $1 in start) ;; *) exit 0;; esac'; echo 'exec > /dev/ttyAMA0 2>&1; export CON_NG_ALLOW=/sys/module/block2mtd/parameters/allow CON_NG_FILES=/root/f; cd /root'
      echo "$*"; echo 'echo "ops $(cat /sys/module/block2mtd/parameters/ops)"; sync; echo "== END"; sleep 1; echo o > /proc/sysrq-trigger; sleep 9'; } > add/etc/init.d/S97test
    chmod +x add/etc/init.d/S97test
    mkdir -p add/root/f; cp ${FILES:-$F/kit}/* add/root/f/; cp $F/inst-old/acm-mlc.ko add/root/f/
    (cd add; find . | cpio --quiet -o -H newc -R 0:0) > add.cpio
    cat ${RAMROOT:-/srv/slc16/out-acm-acm.before/images/rootfs.cpio.xz} > initrd; truncate -s %4 initrd; cat add.cpio >> initrd; rm -rf add add.cpio
    KERNEL=$F/k${K:-old}/arch/arm/boot/zImage; A="$P block2mtd.reserve=${RESERVE:-0} block2mtd.allow=0 ubi.mlc=1 ubi.protect=23"; net=user,id=n,restrict=on
else
    python3 $F/fakeflash.py boot flash.raw boot > boot.txt 2>&1 || { cat boot.txt; exit 3; }
    cat boot.txt
    grep -q ^CONNG boot.txt || exit 4
    cp boot/early.xz initrd; KERNEL=$F/knew/arch/arm/boot/zImage
    A="$(PATH=$PATH:/srv/slc16/out-acm-acm/host/bin fdtget boot/dtb /chosen bootargs) $P block2mtd.reserve=${RESERVE:-1}"
    net=user,id=n,restrict=on${1:+,hostfwd=tcp:127.0.0.1:$1-:22}
fi
# (at a start from the flash the port has another address than the installer saw: con-ng must put that one back)
N="-netdev $net -device virtio-net-device,netdev=n"; [ $how = ram ] || N="$N,mac=52:54:00:99:99:99"; [ -z "$NONET" ] || N="-net none"
X=
if [ -n "$CMD" ]; then
    printf '%s\n' "$CMD" > cmd.raw; truncate -s 65536 cmd.raw
    X="-drive file=${IMG2:-cmd.raw},format=raw,if=none,id=e,readonly=on -device virtio-blk-device,drive=e -drive file=cmd.raw,format=raw,if=none,id=f,readonly=on -device virtio-blk-device,drive=f"
fi
# The SPI chip (mkkey.sh): kept from start to start. Not one byte of it may change but in a case that says KEY=1, and then only the two places.
K0=$F/spi0.raw; [ ! -e $K0 ] || [ -e spi.raw ] || cp $K0 spi.raw
[ ! -e spi.raw ] || X="$X -object memory-backend-file,id=spi,share=on,mem-path=spi.raw,size=32M -device ivshmem-plain,memdev=spi"
# (Two USB hosts without USB 3, so that each is one bus: the hub is on the second's port 1.)
M=none
if [ -n "$USB" ]; then
    rm -f usb.sock; M=unix:usb.sock,server=on,wait=off
    X="$X -device qemu-xhci,id=xa,p3=0 -device qemu-xhci,id=xb,p3=0 -device usb-hub,bus=xb.0,port=1"
    for u in $USB; do
        X="$X -blockdev driver=raw,node-name=u${u%%=*},file.driver=file,file.filename=${u#*=} -device usb-storage,bus=xb.0,port=1.${u%%=*},drive=u${u%%=*},id=s${u%%=*}"
    done
fi
: > console.log
# What is said on port 1 is in port1.log. PORT1=1: and somebody can be there, at the socket port1.sock.
C0=file,id=c0,path=port1.log
[ -z "$PORT1" ] || { rm -f port1.sock; C0=socket,id=c0,path=port1.sock,server=on,wait=off,logfile=port1.log; }
LD_LIBRARY_PATH=$Q/usr/lib/x86_64-linux-gnu timeout $secs $Q/usr/bin/qemu-system-arm -L /usr/share/qemu -M virt,highmem=off -cpu cortex-a7 -m ${MEM:-256} \
  -kernel $KERNEL -initrd initrd -append "$A $EXTRA console=ttyAMA0 panic=5" -display none -no-reboot -monitor $M -serial file:console.log \
  -drive file=flash.raw,format=raw,if=none,id=d,cache=unsafe $X -device virtio-blk-device,drive=d \
  -device i6300esb -action watchdog=reset -device pci-serial-4x,chardev1=c0,chardev2=c1,chardev3=c2,chardev4=c3 -chardev $C0 -chardev null,id=c1 -chardev null,id=c2 -chardev null,id=c3 \
  $N < /dev/null > qemu.log 2>&1 &
p=$!
while kill -0 $p 2>/dev/null; do
    [ -z "$UNTIL" ] || ! grep -qE "$UNTIL" console.log || { sleep ${AFTER:-1}; pkill -KILL -P $p 2>/dev/null; kill $p 2>/dev/null; break; }
    sleep 1
done
wait $p 2>/dev/null; rm -f initrd
if [ -e spi.raw ]; then
    [ -n "$KEY" ] || cmp spi.raw $K0 || echo "$D: the SPI chip was changed" >> $F/spi.bad
    python3 - spi.raw $K0 <<'P' || echo "$D: the SPI chip was changed outside the two places" >> $F/spi.bad
import sys
a, b = (bytearray(open(f, "rb").read()) for f in sys.argv[1:])
for p in 0x1800000, 0x1b00000:
    a[p:p + 65536] = b[p:p + 65536] = bytes(65536)
sys.exit(a != b)
P
    [ -n "$KEY" ] || rm -f spi.raw # (32 MB for each case)
fi
