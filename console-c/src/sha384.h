/* SPDX-License-Identifier: GPL-2.0-only */
/* sha384: SHA-384 (FIPS 180-4) and HMAC-SHA-384 (RFC 2104), small and alone, for the login's guard
 * (guard.h) and the owners' marks in the alert snapshots (snapshot.h): con-consoled does not load
 * libcrypto (4 MB). */
#ifndef CONSOLE_C_SHA384_H
#define CONSOLE_C_SHA384_H

#include <stddef.h>
#include <stdint.h>

#define SHA384_LEN 48

struct sha384 {
	uint64_t h[8], len;
	unsigned char held[128];
};
void sha384_start(struct sha384 *s);
void sha384_add(struct sha384 *s, const void *data, size_t len);
void sha384_end(struct sha384 *s, unsigned char out[SHA384_LEN]);

/* The MAC of the n parts, a NUL byte between them, by a key of SHA384_LEN bytes. */
void hmac_sha384(const unsigned char key[SHA384_LEN], const char *const part[], int n,
		 unsigned char out[SHA384_LEN]);

#endif
