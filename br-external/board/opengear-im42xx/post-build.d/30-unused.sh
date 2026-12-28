#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Files nothing on the unit opens (about 320 kB): GCC's shared library (no program is linked with
# it), OpenSSL's provider of retired algorithms (no program loads it: the outbound SSH client's
# retired algorithms are in libcrypto itself), and the module indexes only kmod reads (BusyBox's
# modprobe reads modules.dep, modules.alias and modules.builtin; modules.symbols only for a
# name "symbol:...").
set -eu
t=${1:?target directory}

rm -f "$t"/lib/libgcc_s.so* "$t"/usr/lib/libgcc_s.so*
rm -rf "$t/usr/lib/ossl-modules"
for d in "$t"/lib/modules/*/; do
    [ -d "$d" ] || continue
    rm -f "$d"modules.symbols "$d"modules.*bin "$d"modules.builtin.modinfo "$d"modules.order \
        "$d"modules.softdep "$d"modules.weakdep "$d"modules.devname
done
