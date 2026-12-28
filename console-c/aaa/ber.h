/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ber: the small part of BER that LDAP uses (RFC 4511, 5.1): tags of one byte and definite
 * lengths of at most four bytes. Reading takes the next element inside a given piece and never
 * looks beyond it; values are pointers into the piece, never C strings.
 */
#ifndef CON_AAA_BER_H
#define CON_AAA_BER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "radius.h" /* struct bytes */

/* The next element of *in, which then begins behind it; false when there is none, or it does not
 * fit (*in is then of no more use). */
bool ber_next(struct bytes *in, uint8_t *tag, struct bytes *val);
/* The next element, which must have this tag. */
bool ber_want(struct bytes *in, uint8_t tag, struct bytes *val);
/* The next element, a number (INTEGER or ENUMERATED, by tag) from 0 to 2^31-1. */
bool ber_number(struct bytes *in, uint8_t tag, int32_t *out);

struct ber_out {
	uint8_t *p;
	size_t cap, len;
	bool bad; /* it did not fit: what is there is of no use */
};
void ber_put(struct ber_out *o, uint8_t tag, const void *data, size_t n);
void ber_puts(struct ber_out *o, uint8_t tag, const char *s);
void ber_putn(struct ber_out *o, uint8_t tag, int32_t n); /* 0 to 2^31-1 */
void ber_raw(struct ber_out *o, const void *data, size_t n);
/* An element with others inside: ber_close with what ber_open gave. */
size_t ber_open(struct ber_out *o, uint8_t tag);
void ber_close(struct ber_out *o, size_t at);

#endif
