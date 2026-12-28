#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of the acme.sh deploy hook (br-external/board/con-ng/rootfs-overlay/usr/share/
# con-ng/acme/conng.sh), with acme.sh's helpers and ssh replaced: it sends the key and the
# full chain to doas con-cert install on the unit, as the settings say, keeps the
# settings, and reports a refusal. Run from the repository root.
set -u
hook=$PWD/br-external/board/con-ng/rootfs-overlay/usr/share/con-ng/acme/conng.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
failures=0
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
sh -n "$hook" || fail "the hook does not parse"
mkdir -p "$T/bin"
printf 'KEY\n' > "$T/key.pem"; printf 'CERT\n' > "$T/cert.pem"; printf 'CA\n' > "$T/ca.pem"; printf 'CERT\nCA\n' > "$T/full.pem"
cat > "$T/bin/ssh" <<EOS
#!/bin/sh
echo "\$*" > "$T/ssh-args"
cat > "$T/ssh-in"
[ -f "$T/refuse" ] && { echo "cert install: the key and the certificate do not go together" >&2; exit 1; }
echo "installed: con-ng.example.lan, until 2027-03-03"
EOS
chmod +x "$T/bin/ssh"
deploy() {
    (
        _getdeployconf() { :; }
        _savedeployconf() { echo "$1=$2" >> "$T/saved"; }
        _info() { echo "info: $*" >> "$T/log"; }
        _err() { echo "err: $*" >> "$T/log"; }
        PATH="$T/bin:$PATH"
        . "$hook"
        conng_deploy con-ng.example.lan "$T/key.pem" "$T/cert.pem" "$T/ca.pem" "$T/full.pem"
    )
}
: > "$T/saved"; : > "$T/log"
DEPLOY_CONNG_HOST= DEPLOY_CONNG_USER= DEPLOY_CONNG_PORT= DEPLOY_CONNG_SSH_KEY= deploy; rc=$?
[ "$rc" = 0 ] || fail "deploy: rc $rc: $(cat "$T/log")"
[ "$(cat "$T/ssh-in")" = "$(printf 'KEY\nCERT\nCA')" ] || fail "sent: $(cat "$T/ssh-in")"
grep -q -- '-o BatchMode=yes .*-p 22 acme@con-ng.example.lan doas /usr/sbin/con-cert install$' "$T/ssh-args" || fail "ssh: $(cat "$T/ssh-args")"
grep -q '^DEPLOY_CONNG_HOST=con-ng.example.lan$' "$T/saved" && grep -q '^DEPLOY_CONNG_USER=acme$' "$T/saved" || fail "settings kept: $(cat "$T/saved")"
grep -q 'installed: con-ng.example.lan' "$T/log" || fail "the unit's answer not reported: $(cat "$T/log")"
# Settings given: host, user, port and key file.
DEPLOY_CONNG_HOST=192.0.2.10 DEPLOY_CONNG_USER=certs DEPLOY_CONNG_PORT=2222 DEPLOY_CONNG_SSH_KEY=/k/id deploy
grep -q -- '-p 2222 -i /k/id -o IdentitiesOnly=yes certs@192.0.2.10 doas /usr/sbin/con-cert install$' "$T/ssh-args" || fail "ssh with settings: $(cat "$T/ssh-args")"
# As root (the Opengear, which has no doas): the command itself.
DEPLOY_CONNG_HOST=192.0.2.11 DEPLOY_CONNG_USER=root DEPLOY_CONNG_PORT= DEPLOY_CONNG_SSH_KEY= deploy
grep -q -- '-p 22 root@192.0.2.11 /usr/sbin/con-cert install$' "$T/ssh-args" || fail "ssh as root: $(cat "$T/ssh-args")"
# The unit refuses: the hook fails and says why.
touch "$T/refuse"; : > "$T/log"
DEPLOY_CONNG_HOST= DEPLOY_CONNG_USER= DEPLOY_CONNG_PORT= DEPLOY_CONNG_SSH_KEY= deploy; rc=$?
[ "$rc" = 1 ] || fail "refused: rc $rc"
grep -q '^err: .*do not go together' "$T/log" || fail "a refusal not reported: $(cat "$T/log")"
# A missing file: nothing sent.
rm -f "$T/refuse" "$T/ssh-args" "$T/full.pem"
DEPLOY_CONNG_HOST= DEPLOY_CONNG_USER= DEPLOY_CONNG_PORT= DEPLOY_CONNG_SSH_KEY= deploy; rc=$?
[ "$rc" = 1 ] && [ ! -f "$T/ssh-args" ] || fail "no full chain: rc $rc, ssh run: $(cat "$T/ssh-args" 2>/dev/null)"
[ "$failures" = 0 ] || { echo "$failures failure(s)"; exit 1; }
echo PASS
