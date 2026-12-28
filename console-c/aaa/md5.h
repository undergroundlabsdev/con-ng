/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * md5: MD5 (RFC 1321) and HMAC-MD5 (RFC 2104), which RADIUS and classic TACACS+ are built
 * on (and nothing else here). Its own, so that con-aaa, which every login by RADIUS or
 * TACACS+ starts, needs no OpenSSL: loading libcrypto costs more memory and time on the
 * unit than the whole exchange.
 */
#ifndef CON_AAA_MD5_H
#define CON_AAA_MD5_H

#include <stddef.h>
#include <stdint.h>

struct md5 {
	uint32_t s[4];
	uint64_t n;
	uint8_t b[64];
};

void md5_init(struct md5 *m);
void md5_add(struct md5 *m, const void *data, size_t n);
void md5_end(struct md5 *m, uint8_t out[16]); /* m is wiped */

struct hmac_md5 {
	struct md5 in;
	uint8_t opad[64];
};

void hmac_md5_init(struct hmac_md5 *h, const void *key, size_t n);
void hmac_md5_add(struct hmac_md5 *h, const void *data, size_t n);
void hmac_md5_end(struct hmac_md5 *h, uint8_t out[16]); /* h is wiped */

/* Whether two 16-byte values are equal, in the same time whatever they hold. */
int equal16(const uint8_t a[16], const uint8_t b[16]);

#endif
