/* SPDX-License-Identifier: GPL-2.0-only */
/* usertls: con-ng's own TLS towards the user, by the settings of the web UI: its certificate, the
 * key exchanges, AES-128 or not, TLS 1.2 or not. ChaCha20 is in no list. */
#ifndef CON_NG_WEBPROXY_USERTLS_H
#define CON_NG_WEBPROXY_USERTLS_H

#include <openssl/ssl.h>
#include <stdbool.h>
#include <stddef.h>

/* groups: OpenSSL's names, best first, ":" between them. NULL: err says why (never the key). */
SSL_CTX *usertls_new(const char *cert, const char *key, const char *groups, bool aes128, bool tls12, char *err, size_t errlen);

#endif
