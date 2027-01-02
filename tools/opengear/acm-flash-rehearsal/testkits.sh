#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The rehearsal's images, out of the real build ($1, its output directory): kit (the installer's files, version A), kitB, and kitX
# (without the web service), with hook.sh added, which runs the test's commands. kitR is the real image, untouched.
set -e; cd /srv/slc16/acm-flash; O=$1; S=src/opengear-acm7000; export PATH=$O/host/bin:$PATH; sudo -n rm -rf root; mkdir root
(cd root; xz -dc $O/images/rootfs.cpio.xz | sudo -n cpio -idm --quiet)
sudo -n install -m 755 hook.sh root/etc/init.d/S97test
mkdir -p w kit kitB kitX kitR; printf '\r\nx\r\n\000' > w/boot-banner.bin
arm-buildroot-linux-musleabihf-gcc -march=armv7-a -marm -nostdlib -Wa,-Iw -c $S/boot-stub.S -o w/stub.o; arm-buildroot-linux-musleabihf-objcopy -O binary -j .text w/stub.o w/stub.bin
one() { # KIT VERSION
    echo "$2" | sudo -n tee root/etc/con-ng-root > /dev/null; sudo -n rm -f p.sqfs
    sudo -n $O/host/bin/mksquashfs root p.sqfs -comp zstd -no-progress -quiet -noappend > /dev/null; sudo -n chown $USER p.sqfs
    python3 $S/make-image.py flash w/stub.bin $O/images/zImage $O/images/armada-370-opengear-acm7000.dtb p.sqfs $O/images/early.cpio.xz "$2" "${3-reads-sealed-1}" $1/acm7000-flash.img
    rm -f $1/*.dtb; (cd $1; sha256sum acm7000-flash.img > acm7000.sha256)
}
one kit "test-A 1111111"; one kitB "test-B 2222222"
sudo -n rm root/usr/sbin/con-consoled; one kitX "test-X 3333333"
cp $O/images/acm7000-flash.img kitR/; (cd kitR; sha256sum acm7000-flash.img > acm7000.sha256)
# kitO: con-ng 0ad4820c, which was on the unit before there was a key, as a test image.
if [ -e image-0ad4820c ]; then
    mkdir -p kitO; sudo -n rm -rf root; python3 -c "import struct;d=open(\"image-0ad4820c/acm7000-flash.img\",\"rb\").read();open(\"w/o.sqfs\",\"wb\").write(d[4096:])"
    sudo -n $O/host/bin/unsquashfs -no-progress -d root w/o.sqfs > /dev/null; sudo -n install -m 755 hook.sh root/etc/init.d/S97test; one kitO "test-O 0ad4820" ""
fi
# kit8: 8d21563f, the last one that does not know the setting for port 1 (port1.sh), as a test image.
if [ -e image-8d21563 ]; then
    mkdir -p kit8; sudo -n rm -rf root; tail -c +4097 image-8d21563/acm7000-flash.img > w/8.sqfs
    sudo -n $O/host/bin/unsquashfs -no-progress -d root w/8.sqfs > /dev/null; sudo -n install -m 755 hook.sh root/etc/init.d/S97test; one kit8 "test-8 8d21563"
fi
for k in kit kitR; do cp $O/target/usr/lib/con-ng/con-ubi $S/install/con-ng-flash $k/; done
