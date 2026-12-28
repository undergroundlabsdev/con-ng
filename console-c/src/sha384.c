/* SPDX-License-Identifier: GPL-2.0-only */
/* sha384: see sha384.h. */
#include "sha384.h"

#include <string.h>

#define BLOCK 128
_Static_assert(sizeof(((struct sha384 *)0)->held) == BLOCK, "a block is held");

static const uint64_t K[80] = {
	0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
	0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
	0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
	0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
	0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
	0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
	0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
	0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
	0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
	0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
	0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
	0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
	0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
	0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
};

static uint64_t ror(uint64_t x, int n)
{
	return x >> n | x << (64 - n);
}

static void block(uint64_t h[8], const unsigned char *p)
{
	uint64_t w[16], s[8];
	for (int i = 0; i < 16; i++) {
		w[i] = 0;
		for (int k = 0; k < 8; k++)
			w[i] = w[i] << 8 | p[8 * i + k];
	}
	memcpy(s, h, sizeof s);
	for (int i = 0; i < 80; i++) {
		if (i >= 16) {
			uint64_t a = w[(i + 1) & 15], b = w[(i + 14) & 15];
			w[i & 15] += (ror(a, 1) ^ ror(a, 8) ^ a >> 7) + w[(i + 9) & 15] +
				     (ror(b, 19) ^ ror(b, 61) ^ b >> 6);
		}
		uint64_t t1 = s[7] + (ror(s[4], 14) ^ ror(s[4], 18) ^ ror(s[4], 41)) +
			      ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i & 15];
		uint64_t t2 = (ror(s[0], 28) ^ ror(s[0], 34) ^ ror(s[0], 39)) +
			      ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
		memmove(s + 1, s, 7 * sizeof s[0]);
		s[4] += t1;
		s[0] = t1 + t2;
	}
	for (int i = 0; i < 8; i++)
		h[i] += s[i];
	explicit_bzero(w, sizeof w);
	explicit_bzero(s, sizeof s);
}

void sha384_start(struct sha384 *s)
{
	static const uint64_t H[8] = {
		0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
		0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
	};
	memcpy(s->h, H, sizeof s->h);
	s->len = 0;
}

void sha384_add(struct sha384 *s, const void *data, size_t n)
{
	const unsigned char *p = data;
	while (n > 0) {
		size_t at = s->len % BLOCK, k = BLOCK - at < n ? BLOCK - at : n;
		memcpy(s->held + at, p, k);
		s->len += k;
		p += k;
		n -= k;
		if (at + k == BLOCK)
			block(s->h, s->held);
	}
}

void sha384_end(struct sha384 *s, unsigned char out[SHA384_LEN])
{
	static const unsigned char fill[BLOCK] = {0x80};
	const uint64_t bits = s->len * 8;
	unsigned char len[16] = {0}; /* of which the first 8 are always 0 */
	for (int i = 0; i < 8; i++)
		len[15 - i] = (unsigned char)(bits >> 8 * i);
	sha384_add(s, fill, 1 + (2 * BLOCK - 17 - s->len % BLOCK) % BLOCK);
	sha384_add(s, len, sizeof len);
	for (int i = 0; i < SHA384_LEN; i++)
		out[i] = (unsigned char)(s->h[i / 8] >> (56 - 8 * (i % 8)));
}

/* The hash begun with the key, filled up to a block and changed by pad (RFC 2104). */
static void keyed(struct sha384 *s, const unsigned char key[SHA384_LEN], unsigned char pad)
{
	unsigned char k[BLOCK];
	memset(k, pad, sizeof k);
	for (int i = 0; i < SHA384_LEN; i++)
		k[i] ^= key[i];
	sha384_start(s);
	sha384_add(s, k, sizeof k);
	explicit_bzero(k, sizeof k);
}

void hmac_sha384(const unsigned char key[SHA384_LEN], const char *const part[], int n,
		 unsigned char out[SHA384_LEN])
{
	struct sha384 s;
	keyed(&s, key, 0x36);
	for (int i = 0; i < n; i++)
		sha384_add(&s, part[i], strlen(part[i]) + (i < n - 1 ? 1 : 0));
	sha384_end(&s, out);
	keyed(&s, key, 0x5c);
	sha384_add(&s, out, SHA384_LEN);
	sha384_end(&s, out);
	explicit_bzero(&s, sizeof s);
}
