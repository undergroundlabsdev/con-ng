#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The folder that goes to the unit: /srv/slc16/acm-flash/unit
set -e; cd /srv/slc16/acm-flash; O=/srv/slc16/out-acmf-acm; rm -rf unit mlc; mkdir unit; cp -r src/opengear-acm7000/install mlc
for K in out-acm-acm.before out-acm-acm; do
make -s -C /srv/slc16/$K/build/linux-custom ARCH=arm CROSS_COMPILE=$O/host/bin/arm-buildroot-linux-musleabihf- M=$PWD/mlc modules; sha256sum mlc/acm-mlc.ko; strings mlc/acm-mlc.ko | grep vermagic=
[ $K = out-acm-acm ] || cp mlc/acm-mlc.ko unit/; done
cp $O/images/acm7000-flash.img $O/target/usr/lib/con-ng/con-ubi src/opengear-acm7000/install/con-ng-flash unit/
(cd unit; sha256sum acm7000-flash.img > acm7000.sha256; sha256sum -c acm7000.sha256; sha256sum *; ls -l)
cat $O/images/deployed-commit; echo; cat $O/target/etc/con-ng-root
