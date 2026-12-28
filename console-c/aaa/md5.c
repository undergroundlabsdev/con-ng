/* SPDX-License-Identifier: GPL-2.0-only */
/* md5: see md5.h. Written from RFC 1321 and RFC 2104. */
#include "md5.h"

#include <string.h>

static const uint32_t K[64] = {
	0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
	0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
	0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
	0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
	0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
	0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
	0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
	0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
static const uint8_t R[4][4] = {{7, 12, 17, 22}, {5, 9, 14, 20}, {4, 11, 16, 23}, {6, 10, 15, 21}};

static void block(uint32_t s[4], const uint8_t *p)
{
	uint32_t x[16], a = s[0], b = s[1], c = s[2], d = s[3];
	for (int i = 0; i < 16; i++)
		x[i] = (uint32_t)p[4 * i] | (uint32_t)p[4 * i + 1] << 8 | (uint32_t)p[4 * i + 2] << 16 |
		       (uint32_t)p[4 * i + 3] << 24;
	for (int i = 0; i < 64; i++) {
		uint32_t f;
		int g;
		if (i < 16) {
			f = (b & c) | (~b & d);
			g = i;
		} else if (i < 32) {
			f = (d & b) | (~d & c);
			g = (5 * i + 1) % 16;
		} else if (i < 48) {
			f = b ^ c ^ d;
			g = (3 * i + 5) % 16;
		} else {
			f = c ^ (b | ~d);
			g = 7 * i % 16;
		}
		int r = R[i / 16][i % 4];
		f += a + K[i] + x[g];
		a = d;
		d = c;
		c = b;
		b += f << r | f >> (32 - r);
	}
	s[0] += a;
	s[1] += b;
	s[2] += c;
	s[3] += d;
	explicit_bzero(x, sizeof x);
}

void md5_init(struct md5 *m)
{
	m->s[0] = 0x67452301;
	m->s[1] = 0xefcdab89;
	m->s[2] = 0x98badcfe;
	m->s[3] = 0x10325476;
	m->n = 0;
}

void md5_add(struct md5 *m, const void *data, size_t n)
{
	const uint8_t *p = data;
	while (n > 0) {
		size_t at = (size_t)(m->n % 64), k = 64 - at;
		if (k > n)
			k = n;
		memcpy(m->b + at, p, k);
		m->n += k;
		p += k;
		n -= k;
		if (at + k == 64)
			block(m->s, m->b);
	}
}

void md5_end(struct md5 *m, uint8_t out[16])
{
	static const uint8_t pad[64] = {0x80};
	uint64_t bits = m->n * 8;
	uint8_t len[8];
	for (int i = 0; i < 8; i++)
		len[i] = (uint8_t)(bits >> (8 * i));
	size_t at = (size_t)(m->n % 64);
	md5_add(m, pad, at < 56 ? 56 - at : 120 - at);
	md5_add(m, len, 8);
	for (int i = 0; i < 16; i++)
		out[i] = (uint8_t)(m->s[i / 4] >> (8 * (i % 4)));
	explicit_bzero(m, sizeof *m);
}

void hmac_md5_init(struct hmac_md5 *h, const void *key, size_t n)
{
	uint8_t k[64] = {0}, ipad[64];
	if (n > sizeof k) {
		md5_init(&h->in);
		md5_add(&h->in, key, n);
		md5_end(&h->in, k);
	} else if (n > 0) {
		memcpy(k, key, n);
	}
	for (int i = 0; i < 64; i++) {
		ipad[i] = k[i] ^ 0x36;
		h->opad[i] = k[i] ^ 0x5c;
	}
	md5_init(&h->in);
	md5_add(&h->in, ipad, sizeof ipad);
	explicit_bzero(k, sizeof k);
	explicit_bzero(ipad, sizeof ipad);
}

void hmac_md5_add(struct hmac_md5 *h, const void *data, size_t n)
{
	md5_add(&h->in, data, n);
}

void hmac_md5_end(struct hmac_md5 *h, uint8_t out[16])
{
	uint8_t in[16];
	md5_end(&h->in, in);
	md5_init(&h->in);
	md5_add(&h->in, h->opad, sizeof h->opad);
	md5_add(&h->in, in, sizeof in);
	md5_end(&h->in, out);
	explicit_bzero(h, sizeof *h);
}

int equal16(const uint8_t a[16], const uint8_t b[16])
{
	volatile uint8_t d = 0;
	for (int i = 0; i < 16; i++)
		d |= a[i] ^ b[i];
	return d == 0;
}
