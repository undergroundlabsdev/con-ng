#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# test_webproxy.sh PROGRAMS OPENSSL|- [NAME...]: con-proxyd and con-proxydial against made-up devices and
# users (webproxy_net.py), in name spaces of their own. Needs root (or sudo) for these, and runs
# on the build VM only.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 2 ] || { echo "usage: test_webproxy.sh PROGRAMS OPENSSL|- [NAME...]" >&2; exit 2; }
as=
[ "$(id -u)" = 0 ] || as="sudo -n"
exec timeout -k 5 "${T_TIMEOUT:-900}" $as unshare -pfmn --mount-proc --kill-child env WP_DATA="${WP_DATA:-}" python3 -B "$here/webproxy_net.py" "$@"
