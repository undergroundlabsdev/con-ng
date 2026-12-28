#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# build-openssl.sh SOURCE OUT [CONFIGURE-ARGUMENT...]: con-proxydial's own copy of OpenSSL, static, with SSL 3,
# RC4 and 3DES for old devices, from an unpacked source tree (the image's own version). OUT gets
# libssl.a, libcrypto.a and include/. CC, AR, RANLIB and CFLAGS are the environment's.
# The image's own libraries stay without all this. (Not "no-deprecated": OpenSSL then refuses every SSL 3
# record of a block cipher, 3DES among them, as if its MAC were wrong.)
set -e
src=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
shift 2
[ $# -gt 0 ] || set -- linux-x86_64
rm -rf "$out/build"
mkdir "$out/build"
cd "$out/build"
"$src/Configure" "$@" --prefix=/usr --openssldir=/nonexistent --libdir=lib \
    no-shared no-module no-engine no-tests no-docs ${APPS:-no-apps} no-dso no-ui-console no-autoload-config \
    enable-legacy enable-ssl3 enable-ssl3-method enable-weak-ssl-ciphers \
    no-chacha no-poly1305 no-dtls no-quic no-sctp no-srp no-psk no-srtp no-ocsp no-cms no-ts no-ct no-cmp no-comp \
    no-camellia no-aria no-idea no-seed no-sm2 no-sm3 no-sm4 no-bf no-cast no-rc2 no-rc5 no-md4 no-mdc2 no-rmd160 \
    no-whirlpool no-blake2 no-siphash no-siv no-scrypt no-gost no-http no-argon2 no-ec2m no-ml-dsa no-slh-dsa no-rfc3779 \
    no-nextprotoneg \
    -ffunction-sections -fdata-sections > configure.log 2>&1 || { tail -20 configure.log >&2; exit 1; }
make -j"$(getconf _NPROCESSORS_ONLN)" build_generated > make.log 2>&1 || { tail -20 make.log >&2; exit 1; }
# shellcheck disable=SC2086 # none, or a program's name
make -j"$(getconf _NPROCESSORS_ONLN)" libssl.a libcrypto.a ${APPS:+apps/openssl} >> make.log 2>&1 || { tail -20 make.log >&2; exit 1; }
rm -rf "$out/include"
cp -R "$src/include" "$out/include"
cp -R include/. "$out/include/"
cp libssl.a libcrypto.a "$out/"
