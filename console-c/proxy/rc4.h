/* SPDX-License-Identifier: GPL-2.0-only */
/* rc4: only for the login at Windows (NTLM), and always inside TLS. Nothing else may use it. */
#ifndef CON_NG_PROXY_RC4_H
#define CON_NG_PROXY_RC4_H

#include <stddef.h>
#include <stdint.h>

struct rc4 {
	uint8_t s[256], i, j;
};

void rc4_key(struct rc4 *r, const uint8_t *key, size_t n);
void rc4(struct rc4 *r, const uint8_t *in, uint8_t *out, size_t n); /* in and out may be the same */

#endif
