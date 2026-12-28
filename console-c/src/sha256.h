/* SPDX-License-Identifier: GPL-2.0-only */
/* sha256: FIPS 180-4's SHA-256, small and alone, for con-second: it runs first at boot, on a
 * 166 MHz CPU, where loading libcrypto (4 MB) for one checksum is not worth it. Checksums
 * only (is this the file that was written?), nothing secret. */
#ifndef CONSOLE_C_SHA256_H
#define CONSOLE_C_SHA256_H

#include <stddef.h>
#include <stdint.h>

/* The hash of len bytes, as 64 lower-case hex digits and a NUL. */
void sha256_hex(const void *data, size_t len, char out[65]);

/* The same for data that comes in pieces: start, add each, end (once). */
struct sha256 {
	uint32_t h[8];
	uint64_t len;
	unsigned char held[64];
};
void sha256_start(struct sha256 *s);
void sha256_add(struct sha256 *s, const void *data, size_t len);
void sha256_end(struct sha256 *s, char out[65]);

#endif
