#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Wrap the kernel as the legacy uImage the SLC16's U-Boot 1.1.5 loads from a kernel
# partition, in two forms:
#   uImage               gzip-compressed (small; relies on U-Boot's gunzip)
#   uImage-uncompressed  as the stock firmware ships its kernels (the form this U-Boot
#                        is proven to boot)
# The load address and entry point are read from the ELF, so the header always
# describes the kernel that was actually linked. The address the SLC16 needs
# (0x80100000) is enforced by tests/test_artifacts.sh, not assumed here.
# Buildroot runs this after all images are built; $1 is the images directory.
set -eu

images=${1:?images directory}
vmlinux=$images/vmlinux
[ -f "$vmlinux" ] || { echo "post-image: $vmlinux not found" >&2; exit 1; }

# Remove earlier results first: if a step below fails, no stale image is left to be
# mistaken for the output of this build.
rm -f "$images/uImage" "$images/uImage-uncompressed" "$images/vmlinux.bin" \
    "$images/vmlinux.bin.gz" "$images/deployed-commit"

entry=$("$HOST_DIR/bin/mipsel-linux-readelf" -h "$vmlinux" | awk '/Entry point address/ { print $NF }')
[ -n "$entry" ] || { echo "post-image: could not read the kernel entry point" >&2; exit 1; }
# The address the kernel is linked to run at: the first loadable segment.
load=$("$HOST_DIR/bin/mipsel-linux-readelf" -lW "$vmlinux" | awk '$1 == "LOAD" { print $3; exit }')
[ -n "$load" ] || { echo "post-image: could not read the kernel load address" >&2; exit 1; }

"$HOST_DIR/bin/mipsel-linux-objcopy" -O binary "$vmlinux" "$images/vmlinux.bin"
gzip -9 -n -c "$images/vmlinux.bin" > "$images/vmlinux.bin.gz"
"$HOST_DIR/bin/mkimage" -A mips -O linux -T kernel -C gzip \
    -a "$load" -e "$entry" -n con-ng \
    -d "$images/vmlinux.bin.gz" "$images/uImage"
"$HOST_DIR/bin/mkimage" -A mips -O linux -T kernel -C none \
    -a "$load" -e "$entry" -n con-ng \
    -d "$images/vmlinux.bin" "$images/uImage-uncompressed"

# Which deployed commit these images came from (written by tools/vm.sh sync).
commit_file=$(dirname "$0")/../../../.deployed-commit
if [ -f "$commit_file" ]; then cp "$commit_file" "$images/deployed-commit"; fi
