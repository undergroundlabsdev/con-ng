#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# lighttpd_conf.sh TREE: the Opengear's lighttpd.conf for a test, on loopback alone and as nobody's: with
# @W@ (the test's folder), @WEB@ (the web files) and @PORT@ to be filled in.
sed -e 's|/run/con-ng/tls/pem|@W@/pem|' -e 's|/run/con-ng/tls/crypto\.con\[f\]|@W@/crypto.con[f]|' \
    -e 's|"/etc/lighttpd/assets\.con\[f\]"|"@W@/assets.con[f]"|' -e 's|/usr/share/con-ng/web|@WEB@|g' \
    -e 's|/run/con-ng/web/web.sock|@W@/web.sock|' -e 's|^server.pid-file = .*|server.pid-file = "@W@/lighttpd.pid"|' \
    -e 's|^server.errorlog-use-syslog = .*|server.errorlog = "@W@/lighttpd-errors.log"|' -e '/^server\.\(user\|group\)name/d' \
    -e '/"\[::\]:/d' -e 's|"0\.0\.0\.0:443"|"127.0.0.1:@PORT@"|' -e 's|"0\.0\.0\.0"|"127.0.0.3"|' -e 's|^server.port = 80$|server.port = @PORT@|' \
    "$1/br-external/board/opengear-im42xx/rootfs-overlay/etc/lighttpd/lighttpd.conf"
