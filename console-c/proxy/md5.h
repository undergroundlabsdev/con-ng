/* SPDX-License-Identifier: GPL-2.0-only */
/* md5 and HMAC-MD5: only for the login at Windows (NTLM). Not from OpenSSL, which may be built
 * without them. Nothing else may use them. */
#ifndef CON_NG_PROXY_MD5_H
#define CON_NG_PROXY_MD5_H

#include <stddef.h>
#include <stdint.h>

struct md5 {
	uint32_t s[4];
	uint64_t n;
	uint8_t b[64];
};

void md5_init(struct md5 *m);
void md5_add(struct md5 *m, const void *p, size_t n);
void md5_end(struct md5 *m, uint8_t out[16]); /* m is wiped */

struct hmac {
	struct md5 in, out;
};

void hmac_init(struct hmac *h, const void *key, size_t n); /* n at most 64 */
void hmac_add(struct hmac *h, const void *p, size_t n);
void hmac_end(struct hmac *h, uint8_t out[16]); /* h is wiped */

#endif
