/* SPDX-License-Identifier: GPL-2.0-only */
#include "rc4.h"

void rc4_key(struct rc4 *r, const uint8_t *key, size_t n)
{
	uint8_t j = 0;
	for (int i = 0; i < 256; i++)
		r->s[i] = (uint8_t)i;
	for (size_t i = 0; i < 256; i++) {
		uint8_t t = r->s[i];
		j = (uint8_t)(j + t + key[i % n]);
		r->s[i] = r->s[j];
		r->s[j] = t;
	}
	r->i = r->j = 0;
}

void rc4(struct rc4 *r, const uint8_t *in, uint8_t *out, size_t n)
{
	while (n--) {
		uint8_t a = r->s[++r->i], b;
		r->j = (uint8_t)(r->j + a);
		b = r->s[r->j];
		r->s[r->i] = b;
		r->s[r->j] = a;
		*out++ = *in++ ^ r->s[(uint8_t)(a + b)];
	}
}
