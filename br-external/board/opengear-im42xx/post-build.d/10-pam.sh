#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Linux-PAM installs some forty modules: those its settings name stay, the others and
# their helper programs go (596 kB). unix_chkpwd is pam_unix's and stays.
# Its settings are /etc/pam.d and, of Linux-PAM's own in /usr/lib/pam.d, "other" (pam_deny for
# everything) is read at every login, as what counts for a service without a file.
set -eu
t=${1:?target directory}
[ -d "$t/usr/lib/security" ] || exit 0

used=$(sed -n '/^[[:space:]]*#/d; s/.*[[:space:]]\(pam_[a-z0-9_]*\.so\).*/\1/p' "$t"/etc/pam.d/* "$t"/usr/lib/pam.d/other | sort -u)
[ -n "$used" ] || { echo "10-pam: /etc/pam.d names no module" >&2; exit 1; }
# What is asked for by a name without a file is refused: never without this.
grep -Eq '^auth[[:space:]]+required[[:space:]]+pam_deny\.so' "$t/usr/lib/pam.d/other" ||
    { echo "10-pam: /usr/lib/pam.d/other does not refuse" >&2; exit 1; }
for m in $used; do
    [ -f "$t/usr/lib/security/$m" ] || { echo "10-pam: PAM's settings name $m, which the image does not have" >&2; exit 1; }
done
for f in "$t"/usr/lib/security/*; do
    case " $(echo "$used" | tr '\n' ' ') " in *" ${f##*/} "*) ;; *) rm -rf "$f" ;; esac
done
rm -f "$t/usr/sbin/faillock" "$t/usr/sbin/mkhomedir_helper" "$t/usr/sbin/pwhistory_helper" \
    "$t/usr/sbin/pam_timestamp_check" "$t/usr/sbin/pam_namespace_helper" "$t"/usr/lib/libpamc.so*
# The modules' sample settings (Buildroot's copy of what belongs in /etc/security).
rm -rf "$t/usr/share/pam"
