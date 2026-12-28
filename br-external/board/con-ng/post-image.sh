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
# It also puts the system's updater beside the images (con-update): a release publishes it
# for units whose own con-update is too old to take a SquashFS system image
# (installer/slc/tools/make-release.sh takes it from here).
# Buildroot runs this after all images are built; $1 is the images directory.
set -eu

images=${1:?images directory}
vmlinux=$images/vmlinux
[ -f "$vmlinux" ] || { echo "post-image: $vmlinux not found" >&2; exit 1; }

# Remove earlier results first: if a step below fails, no stale image is left to be
# mistaken for the output of this build.
rm -f "$images/uImage" "$images/uImage-uncompressed" "$images/vmlinux.bin" \
    "$images/vmlinux.bin.gz" "$images/deployed-commit" "$images/con-update"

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

# The system image's last 4096 bytes, after the SquashFS, say what the system can do that an
# updater must know before it makes the image startable (con-update; key-form): as long as its
# first block is not written, it cannot be mounted. A line for each of these files in the system: that it
# reads encrypted logins (reads-sealed-1), that it can use its two network sockets as one (joins-1).
marks=${TARGET_DIR:?TARGET_DIR is not set}/usr/lib/con-ng
sysimg=$images/rootfs.squashfs
if [ -f "$sysimg" ] && ! tail -c 4096 "$sysimg" | tr -d '\000' | grep -qx 'con-ng system image'; then
    { printf '\ncon-ng system image\n'
      for m in reads-sealed-1 joins-1; do [ ! -f "$marks/$m" ] || echo $m; done
      head -c 4096 /dev/zero; } | head -c 4096 >> "$sysimg"
fi

# The updater as it is in the system image (check A44 compares the two).
updater=${TARGET_DIR:?TARGET_DIR is not set}/usr/sbin/con-update
[ -f "$updater" ] || { echo "post-image: $updater not found" >&2; exit 1; }
install -m 0755 "$updater" "$images/con-update"

# Which deployed commit these images came from (written by tools/vm.sh sync).
commit_file=$(dirname "$0")/../../../.deployed-commit
if [ -f "$commit_file" ]; then cp "$commit_file" "$images/deployed-commit"; fi
cp "$(dirname "$0")/../../../VERSION" "$images/version"
