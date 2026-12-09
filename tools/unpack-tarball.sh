#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unpack a source tarball so that a tree only ever appears under its final name complete.
#
# Usage: unpack-tarball.sh TARBALL DEST_PARENT NAME
#
# TARBALL must contain one top-level directory called NAME. It is unpacked into a
# temporary directory inside DEST_PARENT and renamed to DEST_PARENT/NAME only when tar
# has finished successfully. If DEST_PARENT/NAME already exists it is left alone: it
# can only have got that name by a completed unpack. An interrupted or failed unpack
# (full disk, truncated download) therefore never leaves a partial tree that later
# runs would mistake for a good one.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 TARBALL DEST_PARENT NAME" >&2; exit 2; }
tarball=$1 parent=$2 name=$3

# Clear what earlier interrupted runs left behind.
rm -rf "$parent/.$name.partial."*

[ -d "$parent/$name" ] && exit 0

tmp=$parent/.$name.partial.$$
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"
if ! tar -C "$tmp" -xf "$tarball"; then
    echo "unpack-tarball: failed to unpack $tarball" >&2
    exit 1
fi
if [ ! -d "$tmp/$name" ]; then
    echo "unpack-tarball: $tarball does not contain a top-level directory '$name'" >&2
    exit 1
fi
mv "$tmp/$name" "$parent/$name"
