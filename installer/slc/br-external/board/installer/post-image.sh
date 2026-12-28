#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The installer's kernel, with its RAM system built in, as a uImage for the stock boot
# loader (gzip, as con-ng's).
set -eu
images=${1:?images directory}
vmlinux=$images/vmlinux
entry=$("$HOST_DIR/bin/mipsel-linux-readelf" -h "$vmlinux" | awk '/Entry point address/ { print $NF }')
load=$("$HOST_DIR/bin/mipsel-linux-readelf" -lW "$vmlinux" | awk '$1 == "LOAD" { print $3; exit }')
"$HOST_DIR/bin/mipsel-linux-objcopy" -O binary "$vmlinux" "$images/vmlinux.bin"
gzip -9 -n -c "$images/vmlinux.bin" > "$images/vmlinux.bin.gz"
"$HOST_DIR/bin/mkimage" -A mips -O linux -T kernel -C gzip -a "$load" -e "$entry" \
    -n "con-ng installer" -d "$images/vmlinux.bin.gz" "$images/uImage"
echo "installer uImage: $(wc -c < "$images/uImage") bytes (the 128 MB card's kernel partition holds 6291456)"
