#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Opengear's off-box backup (console-c/src/offbox.c), and what a defined system is told of a host key (sysport.c), with a real SSH client and a real server:
# an sshd of this machine's on loopback, as this account, with its own sftp-server and scp. For
# the build VM only (it listens). With OUT, Buildroot's output tree, also with the image's own
# client under qemu-arm, whose list of algorithms and options is what a unit has.
#
# Usage: test_offbox_ssh.sh [OUT]
set -eu
cd "$(dirname "$0")/../.."
[ -x /usr/sbin/sshd ] || { echo "FAIL: no sshd on this machine"; exit 1; }
T=$(mktemp -d)
pid=
trap '[ -z "$pid" ] || kill "$pid" 2> /dev/null; rm -rf "$T"' EXIT
trap 'exit 1' INT TERM
make -s -C console-c BUILD="$T/build" "$T/build/tests/test_offbox" "$T/build/tests/test_sysmgr" "$T/build/con-askpass"
ssh-keygen -q -t ecdsa -b 384 -N "" -f "$T/hostkey"
ssh-keygen -q -t ecdsa -b 384 -N "" -f "$T/other"
port=$((20000 + $$ % 10000))
shells=$((port + 10000))
printf '%s\n' '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @' 'Host key verification failed.' > "$T/banner"
cat > "$T/sshd_config" << END
ListenAddress 127.0.0.1
Port $port
Port $shells
HostKey $T/hostkey
AuthorizedKeysFile $T/authorized
StrictModes no
UsePAM no
PasswordAuthentication no
PidFile none
Subsystem sftp internal-sftp
Banner $T/banner
Match LocalPort $shells
AuthorizedKeysFile $T/authorized-shells
Banner none
ForceCommand exec env -i PATH=/usr/bin:/bin TERM=dumb PS1='% ' \$(cat $T/shell)
END
cp console-c/tests/fixtures/systems/keys/throwaway-test-key-ecdsa-p384-pkcs8.pem "$T/login"
chmod 600 "$T/login"
ssh-keygen -y -f "$T/login" > "$T/authorized-shells"
/usr/sbin/sshd -D -e -f "$T/sshd_config" 2> "$T/sshd.log" &
pid=$!
fails=0
round() { # NAME CLIENT
    rm -rf "$T/copies"; mkdir "$T/copies"; : > "$T/authorized"
    printf '%s\n' "$2" "$port" "$(id -un)" "$T/copies" "$T/hostkey.pub" "$T/authorized" "$T/other.pub" > "$T/real"
    if (cd console-c && OFFBOX_REAL="$T/real" timeout 200 "$T/build/tests/test_offbox" real_server) > "$T/log" 2>&1 && grep -q "^ok *real_server" "$T/log"; then
        echo "ok: $1"; grep -v '^ok' "$T/log" || true
    else
        echo "FAIL: $1"; cat "$T/log"; tail -20 "$T/sshd.log"; fails=$((fails + 1))
    fi
    if (cd console-c && SYSTEM_REAL="$T/real" timeout 200 "$T/build/tests/test_sysmgr" real_server) > "$T/log" 2>&1 && grep -q "^ok *real_server" "$T/log"; then
        echo "ok: $1, a defined system"
    else
        echo "FAIL: $1, a defined system"; cat "$T/log"; fails=$((fails + 1))
    fi
    printf '%s\n' "$2" "$shells" "$(id -un)" "$T/hostkey.pub" "$T/shell" > "$T/real-shells"
    if (cd console-c && SYSTEM_SHELLS="$T/real-shells" timeout 200 "$T/build/tests/test_sysmgr" real_shells) > "$T/log" 2>&1 && grep -q "^ok *real_shells" "$T/log"; then
        echo "ok: $1, the shells of a system"
    else
        echo "FAIL: $1, the shells of a system"; cat "$T/log"; tail -20 "$T/sshd.log"; fails=$((fails + 1))
    fi
}
i=0; until grep -q "Server listening" "$T/sshd.log" || [ $i = 50 ]; do sleep 0.1; i=$((i + 1)); done
round "this machine's client" "$(command -v ssh)"
if [ -n "${1:-}" ]; then
    for c in "$1"/host/bin/arm-buildroot-linux-*-gcc; do [ -x "$c" ] && "$c" -shared -fPIC -o "$T/no-vdso.so" tests/opengear/qemu-no-vdso.c && break; done
    # (qemu looks paths up in this tree first: the client asks who it is)
    mkdir -p "$T/root/etc" "$T/root/usr"
    cp -a "$1/target/lib" "$T/root/"; cp -a "$1/target/usr/lib" "$T/root/usr/"
    printf 'tester:x:%s:%s::/:/bin/sh\n' "$(id -u)" "$(id -g)" > "$T/root/etc/passwd"
    printf '#!/bin/sh\nexec qemu-arm -cpu ti925t -L "%s" -E LD_PRELOAD="%s" "%s" "$@"\n' "$T/root" "$T/no-vdso.so" "$1/target/usr/libexec/con-ng/ssh" > "$T/client"
    chmod +x "$T/client"
    round "the image's client" "$T/client"
fi
exit $fails
