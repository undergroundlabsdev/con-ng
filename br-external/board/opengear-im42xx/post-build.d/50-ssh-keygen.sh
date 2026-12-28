#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# One ssh-keygen (364 kB less): the defined systems' (the same OpenSSH release, with OpenSSL),
# which makes and reads the unit's own Ed25519 host key as well.
set -eu
t=${1:?target directory}
[ -d "$t/usr/libexec/con-ng" ] || exit 0

[ -x "$t/usr/libexec/con-ng/ssh-keygen" ] || { echo "50-ssh-keygen: no /usr/libexec/con-ng/ssh-keygen" >&2; exit 1; }
ln -sfn ../libexec/con-ng/ssh-keygen "$t/usr/bin/ssh-keygen"
