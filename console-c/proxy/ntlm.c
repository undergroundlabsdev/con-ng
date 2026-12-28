/* SPDX-License-Identifier: GPL-2.0-only */
#include "ntlm.h"
#include "md4.h"
#include "md5.h"

#include <string.h>

#define F_UNICODE 0x1u
#define F_TARGET 0x4u
#define F_SIGN 0x10u
#define F_SEAL 0x20u
#define F_NTLM 0x200u
#define F_ALWAYS_SIGN 0x8000u
#define F_SESSION2 0x80000u     /* "extended session security" */
#define F_INFO 0x800000u
#define F_VERSION 0x2000000u
#define F_128 0x20000000u
#define F_KEY 0x40000000u       /* a key of the session's own */

#define ASKED (F_UNICODE | F_TARGET | F_SIGN | F_SEAL | F_NTLM | F_ALWAYS_SIGN | F_SESSION2 | F_INFO | F_VERSION | F_128 | F_KEY)
#define NEEDED (F_UNICODE | F_SIGN | F_SEAL | F_SESSION2 | F_INFO | F_128 | F_KEY)

/* The names in the server's list, by their numbers. */
#define AV_END 0
#define AV_FLAGS 6
#define AV_TIME 7

#define HEAD 88 /* of the answer: with version and MIC */

static const uint8_t version[8] = { 10, 0, 0, 0, 0, 0, 0, 15 }; /* the last: NTLM's own revision */

static void put16(uint8_t *p, size_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
	put16(p, v & 0xffff);
	put16(p + 2, v >> 16);
}

static unsigned get16(const uint8_t *p)
{
	return (unsigned)p[0] | (unsigned)p[1] << 8;
}

static uint32_t get32(const uint8_t *p)
{
	return get16(p) | (uint32_t)get16(p + 2) << 16;
}

/* Capitals of the alphabets that names are written in: Latin, Greek, Cyrillic. Windows changes
 * single letters only (no "SS" for a sharp s). */
static uint32_t capital(uint32_t c)
{
	if ((c >= 'a' && c <= 'z') || (c >= 0xe0 && c <= 0xfe && c != 0xf7) || (c >= 0x3b1 && c <= 0x3cb && c != 0x3c2) ||
	    (c >= 0x430 && c <= 0x44f))
		return c - 32;
	if (c == 0xff)
		return 0x178;
	if ((c >= 0x100 && c <= 0x137 && c != 0x131) || (c >= 0x14a && c <= 0x177) || (c >= 0x460 && c <= 0x481) ||
	    (c >= 0x48a && c <= 0x4bf) || (c >= 0x4d0 && c <= 0x52f) || (c >= 0x1e00 && c <= 0x1e95) || (c >= 0x1ea0 && c <= 0x1eff))
		return c & ~1u;
	if ((c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17e) || (c >= 0x4c1 && c <= 0x4ce))
		return c & 1 ? c : c - 1;
	switch (c) {
	case 0x3ac: return 0x386;
	case 0x3ad: case 0x3ae: case 0x3af: return c - 37;
	case 0x3c2: return 0x3a3;
	case 0x3cc: return 0x38c;
	case 0x3cd: case 0x3ce: return c - 63;
	case 0x4cf: return 0x4c0;
	}
	if (c >= 0x450 && c <= 0x45f)
		return c - 80;
	return c;
}

int ntlm_utf16(const char *s, size_t n, bool upper, uint8_t *out, size_t max)
{
	const uint8_t *p = (const uint8_t *)s, *end = p + n;
	size_t k = 0;
	while (p < end) {
		uint32_t c = *p++;
		int more = c < 0x80 ? 0 : c >= 0xc2 && c < 0xe0 ? 1 : c >= 0xe0 && c < 0xf0 ? 2 : c >= 0xf0 && c < 0xf5 ? 3 : -1;
		if (more < 0 || end - p < more)
			return -1;
		if (more)
			c &= 0x3fu >> more;
		for (int i = 0; i < more; i++, p++) {
			if ((*p & 0xc0) != 0x80)
				return -1;
			c = c << 6 | (*p & 0x3f);
		}
		if ((more == 2 && (c < 0x800 || (c >= 0xd800 && c < 0xe000))) || (more == 3 && (c < 0x10000 || c > 0x10ffff)))
			return -1;
		if (upper)
			c = capital(c);
		size_t need = c >= 0x10000 ? 4 : 2;
		if (max - k < need)
			return -1;
		if (need == 4) {
			c -= 0x10000;
			put16(out + k, 0xd800 | c >> 10);
			put16(out + k + 2, 0xdc00 | (c & 0x3ff));
		} else {
			put16(out + k, c);
		}
		k += need;
	}
	return (int)k;
}

bool ntlm_owf(const struct login *l, uint8_t out[16])
{
	uint8_t t[2 * NTLM_NAME], h[16];
	struct hmac m;
	int n = ntlm_utf16(l->password, l->passwordlen, false, t, sizeof t);
	if (n >= 0) {
		md4(t, (size_t)n, h);
		wipe(t, sizeof t);
		hmac_init(&m, h, 16);
		wipe(h, sizeof h);
		if ((n = ntlm_utf16(l->user, l->userlen, true, t, sizeof t)) >= 0) {
			hmac_add(&m, t, (size_t)n);
			if ((n = ntlm_utf16(l->domain, l->domainlen, false, t, sizeof t)) >= 0)
				hmac_add(&m, t, (size_t)n);
		}
		hmac_end(&m, out);
	}
	wipe(t, sizeof t);
	return n >= 0;
}

void ntlm_proof(const uint8_t owf[16], const uint8_t server[8], const uint8_t *temp, size_t n, uint8_t proof[16], uint8_t base[16])
{
	struct hmac m;
	hmac_init(&m, owf, 16);
	hmac_add(&m, server, 8);
	hmac_add(&m, temp, n);
	hmac_end(&m, proof);
	hmac_init(&m, owf, 16);
	hmac_add(&m, proof, 16);
	hmac_end(&m, base);
}

static void derive(const uint8_t key[16], const char *what, size_t n, uint8_t out[16])
{
	struct md5 m;
	md5_init(&m);
	md5_add(&m, key, 16);
	md5_add(&m, what, n);
	md5_end(&m, out);
}

void ntlm_keys(struct ntlm *n, const uint8_t exported[16], bool server)
{
	/* the NUL at the end belongs to them */
	static const char cs[] = "session key to client-to-server signing key magic constant";
	static const char sc[] = "session key to server-to-client signing key magic constant";
	static const char cl[] = "session key to client-to-server sealing key magic constant";
	static const char sl[] = "session key to server-to-client sealing key magic constant";
	uint8_t k[16];
	derive(exported, cs, sizeof cs, server ? n->sign_in : n->sign_out);
	derive(exported, sc, sizeof sc, server ? n->sign_out : n->sign_in);
	derive(exported, cl, sizeof cl, k);
	rc4_key(server ? &n->in : &n->out, k, 16);
	derive(exported, sl, sizeof sl, k);
	rc4_key(server ? &n->out : &n->in, k, 16);
	n->seq_out = n->seq_in = 0;
	wipe(k, sizeof k);
}

void ntlm_hello(struct ntlm *n)
{
	memset(n->hello, 0, sizeof n->hello);
	memcpy(n->hello, "NTLMSSP", 8);
	n->hello[8] = 1;
	put32(n->hello + 12, ASKED);
	memcpy(n->hello + 32, version, 8);
}

/* A field's bytes: length, room, place. NULL: it is not inside the message. */
static const uint8_t *field(const uint8_t *m, size_t len, size_t at, size_t *n)
{
	uint32_t from = get32(m + at + 4);
	*n = get16(m + at);
	return from <= len && *n <= len - from ? m + from : NULL;
}

/* A field of the answer: its bytes are at the end already. */
static void note(uint8_t *head, size_t from, size_t n)
{
	put16(head, n);
	put16(head + 2, n);
	put32(head + 4, (uint32_t)from);
}

/* What the proof is made over: time, our challenge and the server's names, with the word that the
 * check over all messages is there. Its length, or 0 with a reason. */
static size_t blob(const uint8_t *info, size_t n, const uint8_t challenge[8], uint8_t *out, size_t max, const char **why)
{
	const uint8_t *time = NULL;
	size_t k = 28;
	bool end = false;
	*why = "The server's login could not be read.";
	if (n > NTLM_INFO || max < 28 + n + 8 + 4)
		return 0;
	while (n >= 4 && !end) {
		unsigned id = get16(info), len = get16(info + 2);
		if (len > n - 4)
			return 0;
		if (id == AV_END) {
			end = true;
			break;
		}
		if (id == AV_TIME) {
			if (len != 8 || time)
				return 0;
			time = info + 4;
		}
		if (id != AV_FLAGS) {
			memcpy(out + k, info, 4 + len);
			k += 4 + len;
		}
		info += 4 + len;
		n -= 4 + len;
	}
	if (!end)
		return 0;
	if (!time) {
		*why = "The server's login is of an old kind that con-ng does not make (no time in it).";
		return 0;
	}
	memcpy(out + k, (uint8_t[]){ AV_FLAGS, 0, 4, 0, 2, 0, 0, 0, AV_END, 0, 0, 0, 0, 0, 0, 0 }, 16);
	k += 16;
	memset(out, 0, 28);
	out[0] = out[1] = 1;
	memcpy(out + 8, time, 8);
	memcpy(out + 16, challenge, 8);
	return k;
}

size_t ntlm_answer(struct ntlm *n, const uint8_t *c, size_t len, const struct login *l, const uint8_t challenge[8],
		   const uint8_t key[16], uint8_t *out, size_t max, const char **why)
{
	uint8_t owf[16], base[16];
	size_t infolen, k = HEAD, at;
	*why = "The server's login could not be read.";
	if (len < 48 || memcmp(c, "NTLMSSP", 8) != 0 || get32(c + 8) != 2)
		return 0;
	uint32_t flags = get32(c + 20);
	if ((flags & NEEDED) != NEEDED) {
		*why = "The server's login is of an old kind that con-ng does not make (no 128-bit keys of the session's own).";
		return 0;
	}
	const uint8_t *info = field(c, len, 40, &infolen);
	if (!info)
		return 0;
	if (max < HEAD + 3 * 2 * NTLM_NAME)
		return 0;
	memset(out, 0, HEAD);
	memcpy(out, "NTLMSSP", 8);
	out[8] = 3;
	*why = "The user name, the domain or the password is too long, or has a letter that is none.";
	int m = ntlm_utf16(l->domain, l->domainlen, false, out + k, 2 * NTLM_NAME);
	if (m < 0)
		return 0;
	note(out + 28, k, (size_t)m);
	k += (size_t)m;
	if ((m = ntlm_utf16(l->user, l->userlen, false, out + k, 2 * NTLM_NAME)) < 0)
		return 0;
	note(out + 36, k, (size_t)m);
	k += (size_t)m;
	note(out + 44, k, 0); /* this unit's name: not said */
	if (!ntlm_owf(l, owf))
		return 0;
	note(out + 12, k, 24); /* the old answer: nothing but zeros */
	if (max - k < 24 + 16 + 16) {
		wipe(owf, sizeof owf);
		return 0;
	}
	memset(out + k, 0, 24);
	k += 24;
	at = k;
	size_t b = blob(info, infolen, challenge, out + k + 16, max - k - 16 - 16, why);
	if (!b) {
		wipe(owf, sizeof owf);
		return 0;
	}
	ntlm_proof(owf, c + 24, out + k + 16, b, out + k, base);
	k += 16 + b;
	note(out + 20, at, 16 + b);
	struct rc4 r;
	rc4_key(&r, base, 16);
	rc4(&r, key, out + k, 16);
	note(out + 52, k, 16);
	k += 16;
	put32(out + 60, flags & ASKED);
	memcpy(out + 64, version, 8);
	struct hmac h;
	hmac_init(&h, key, 16);
	hmac_add(&h, n->hello, NTLM_HELLO);
	hmac_add(&h, c, len);
	hmac_add(&h, out, k);
	hmac_end(&h, out + 72);
	ntlm_keys(n, key, false);
	wipe(owf, sizeof owf);
	wipe(base, sizeof base);
	wipe(&r, sizeof r);
	return k;
}

/* The check of a message, 8 bytes, sealed in its turn. */
static void check(struct rc4 *r, const uint8_t sign[16], uint32_t seq, const uint8_t *p, size_t n, uint8_t out[16])
{
	uint8_t d[16], s[4];
	struct hmac h;
	put32(s, seq);
	hmac_init(&h, sign, 16);
	hmac_add(&h, s, 4);
	hmac_add(&h, p, n);
	hmac_end(&h, d);
	put32(out, 1);
	rc4(r, d, out + 4, 8);
	put32(out + 12, seq);
}

void ntlm_seal(struct ntlm *n, const uint8_t *in, size_t len, uint8_t *out)
{
	rc4(&n->out, in, out + 16, len);
	check(&n->out, n->sign_out, n->seq_out++, in, len, out);
}

bool ntlm_open(struct ntlm *n, const uint8_t *in, size_t len, uint8_t *out)
{
	uint8_t want[16], bad = 0;
	if (len < 16)
		return false;
	rc4(&n->in, in + 16, out, len - 16);
	check(&n->in, n->sign_in, n->seq_in++, out, len - 16, want);
	for (int i = 0; i < 16; i++)
		bad |= want[i] ^ in[i];
	return !bad;
}
