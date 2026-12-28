#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# What pam_slc takes for "no outside password check is set" when the console service does not
# answer (con-ng-pam's src/pam_slc.c, no_outside_check): the setting's text and what else can lie
# at its name. With the sanitizers, on the build VM; no service, no socket, no account.
# What sshd then does: test_aaa_sshd.sh (SLC), opengear/test_aaa_logins.sh restart (Opengear).
#
# Usage: test_pam_setting.sh [OUT]   (a Buildroot output tree, for libpam's headers)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'rm -rf "${W:?}"' EXIT
inc=$(ls -d "${1:-/srv/slc16/out}"/host/*/sysroot/usr/include/security /usr/include/security 2> /dev/null | head -n 1)
[ -n "$inc" ] || { echo "FAIL: no libpam headers"; exit 1; }
mkdir "$W/inc" "$W/state"
ln -s "$inc" "$W/inc/security"
src=$here/../br-external/package/con-ng-pam/src
${CC:-gcc} -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I"$W/inc" -I"$src" \
    -o "$W/t" "$here/pam_setting.c" "$src/recovery.c" "$src/tries.c" -lcrypt -l:libpam.so.0
"$W/t" "$W/state"
