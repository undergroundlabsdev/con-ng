/* SPDX-License-Identifier: GPL-2.0-only */
#include "md4.h"
#include "secret.h"

#include <string.h>

static void block(uint32_t s[4], const uint8_t *p)
{
	static const uint8_t order[3][16] = {
		{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
		{ 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 },
		{ 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 },
	};
	static const uint8_t turn[3][4] = { { 3, 7, 11, 19 }, { 3, 5, 9, 13 }, { 3, 9, 11, 15 } };
	static const uint32_t add[3] = { 0, 0x5a827999, 0x6ed9eba1 };
	uint32_t w[16], a = s[0], b = s[1], c = s[2], d = s[3];
	for (int i = 0; i < 16; i++, p += 4)
		w[i] = (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
	for (int i = 0; i < 48; i++) {
		int k = i / 16, r = turn[k][i % 4];
		uint32_t f = k == 0 ? (b & c) | (~b & d) : k == 1 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
		f += a + w[order[k][i % 16]] + add[k];
		a = d;
		d = c;
		c = b;
		b = f << r | f >> (32 - r);
	}
	s[0] += a;
	s[1] += b;
	s[2] += c;
	s[3] += d;
	wipe(w, sizeof w);
}

void md4(const void *p, size_t n, uint8_t out[16])
{
	const uint8_t *b = p;
	uint32_t s[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
	uint8_t last[128] = { 0 };
	uint64_t bits = (uint64_t)n * 8;
	for (; n >= 64; n -= 64, b += 64)
		block(s, b);
	if (n)
		memcpy(last, b, n);
	last[n] = 0x80;
	size_t len = n < 56 ? 64 : 128;
	for (int i = 0; i < 8; i++)
		last[len - 8 + (size_t)i] = (uint8_t)(bits >> 8 * i);
	for (size_t i = 0; i < len; i += 64)
		block(s, last + i);
	for (int i = 0; i < 16; i++)
		out[i] = (uint8_t)(s[i / 4] >> 8 * (i % 4));
	wipe(last, sizeof last);
	wipe(s, sizeof s);
}
