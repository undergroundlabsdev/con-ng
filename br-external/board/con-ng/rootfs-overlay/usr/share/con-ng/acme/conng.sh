#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-2.0-only
# acme.sh deploy hook for a con-ng console server (SLC16 or Opengear): installs the
# certificate acme.sh issued, and every renewal, as the unit's web UI certificate, over
# SSH. This copy is kept on the unit for reference (/usr/share/con-ng/acme/conng.sh); the
# hook runs on the machine where acme.sh runs, never on the unit.
#
# Setting it up, once:
#
#  1. On the acme.sh machine, put this file in acme.sh's deploy folder:
#       scp admin@UNIT:/usr/share/con-ng/acme/conng.sh ~/.acme.sh/deploy/conng.sh
#
#  2. In the unit's web UI, Users: add an administrator for acme.sh (say "acme") with the
#     acme.sh machine's SSH public key (ssh-ed25519). Then set its password once: log in
#     as it in the web UI (it must change the first password), or as root on the unit run
#     con-users passwd acme. Only administrators whose password is set may use doas; the
#     certificate install itself takes no password (/etc/doas.conf).
#
#     On an Opengear there is no doas and root is an administrator: add the acme.sh
#     machine's key to root in Users instead, and deploy with DEPLOY_CONNG_USER=root (the
#     commands below are then run without doas).
#
#  3. Check that the acme.sh machine reaches it: ssh acme@UNIT doas /usr/sbin/con-cert show
#     (this also records the unit's host key in known_hosts).
#
#  4. Issue the certificate for the unit's name with an ECDSA key (acme.sh's default,
#     ec-256; an Opengear takes only --keylength ec-384, or RSA of 3072 bits or more) or
#     RSA of 2048 bits or more, by DNS validation (the unit serves nothing to the
#     internet), then deploy it:
#       DEPLOY_CONNG_HOST=con-ng.example.lan DEPLOY_CONNG_USER=acme \
#         acme.sh --deploy -d con-ng.example.lan --deploy-hook conng
#     acme.sh keeps these settings and runs the hook again after every renewal.
#
# Settings (kept by acme.sh after the first deploy):
#   DEPLOY_CONNG_HOST     the unit's name or address (default: the certificate's domain)
#   DEPLOY_CONNG_USER     the administrator to log in as (default: acme)
#   DEPLOY_CONNG_PORT     the unit's own SSH port (default: 22)
#   DEPLOY_CONNG_SSH_KEY  the private key file to log in with (default: ssh's own choice)
#
# What it does: sends the private key and the full chain on standard input to
# "doas /usr/sbin/con-cert install" on the unit (as root: without doas). The unit checks them whole (the key the
# certificate's, valid now, a key type its TLS takes) and keeps its certificate if anything
# is wrong; the web UI uses the new one within seconds, without a restart.

conng_deploy() {
  _cdomain="$1"
  _ckey="$2"
  _ccert="$3"
  _cca="$4"
  _cfullchain="$5"

  _getdeployconf DEPLOY_CONNG_HOST
  _getdeployconf DEPLOY_CONNG_USER
  _getdeployconf DEPLOY_CONNG_PORT
  _getdeployconf DEPLOY_CONNG_SSH_KEY

  _con_ng_host="${DEPLOY_CONNG_HOST:-$_cdomain}"
  _con_ng_user="${DEPLOY_CONNG_USER:-acme}"
  _con_ng_port="${DEPLOY_CONNG_PORT:-22}"

  if [ ! -f "$_ckey" ] || [ ! -f "$_cfullchain" ]; then
    _err "con-ng: the key ($_ckey) or the full chain ($_cfullchain) is missing"
    return 1
  fi

  _savedeployconf DEPLOY_CONNG_HOST "$_con_ng_host"
  _savedeployconf DEPLOY_CONNG_USER "$_con_ng_user"
  _savedeployconf DEPLOY_CONNG_PORT "$_con_ng_port"
  if [ -n "$DEPLOY_CONNG_SSH_KEY" ]; then
    _savedeployconf DEPLOY_CONNG_SSH_KEY "$DEPLOY_CONNG_SSH_KEY"
  fi

  # No questions (BatchMode), and not the unit's login notice in what is reported.
  set -- -o BatchMode=yes -o ConnectTimeout=30 -o LogLevel=ERROR -p "$_con_ng_port"
  if [ -n "$DEPLOY_CONNG_SSH_KEY" ]; then
    set -- "$@" -i "$DEPLOY_CONNG_SSH_KEY" -o IdentitiesOnly=yes
  fi

  _con_ng_doas="doas "
  if [ "$_con_ng_user" = root ]; then
    _con_ng_doas=""
  fi

  _info "con-ng: installing the certificate for $_cdomain on $_con_ng_user@$_con_ng_host"
  if ! _con_ng_out=$(cat "$_ckey" "$_cfullchain" | ssh "$@" "$_con_ng_user@$_con_ng_host" "${_con_ng_doas}/usr/sbin/con-cert install" 2>&1); then
    _err "con-ng: not installed: $_con_ng_out"
    return 1
  fi
  _info "con-ng: $_con_ng_out"
  return 0
}
