/* SPDX-License-Identifier: GPL-2.0-only */
/* sshkey: see sshkey.h. The model is console/internal/systems/keys.go; SHA-256 is FIPS 180-4. */
#include "sshkey.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(char *err, size_t errlen, const char *text)
{
	if (err != NULL && errlen > 0)
		snprintf(err, errlen, "%s", text);
	return -1;
}

/* ---- SHA-256 ---- */

static uint32_t ror(uint32_t x, int n)
{
	return x >> n | x << (32 - n);
}

static void sha_block(uint32_t h[8], const unsigned char *p)
{
	static const uint32_t k[64] = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	};
	uint32_t w[64], v[8];
	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
		       (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
	for (int i = 16; i < 64; i++)
		w[i] = w[i - 16] + w[i - 7] +
		       (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ w[i - 15] >> 3) +
		       (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ w[i - 2] >> 10);
	memcpy(v, h, sizeof v);
	for (int i = 0; i < 64; i++) {
		uint32_t t1 = v[7] + (ror(v[4], 6) ^ ror(v[4], 11) ^ ror(v[4], 25)) +
			      ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
		uint32_t t2 = (ror(v[0], 2) ^ ror(v[0], 13) ^ ror(v[0], 22)) +
			      ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
		memmove(v + 1, v, 7 * sizeof v[0]);
		v[4] += t1;
		v[0] = t1 + t2;
	}
	for (int i = 0; i < 8; i++)
		h[i] += v[i];
}

void sshkey_sha256(const void *data, size_t len, unsigned char out[32])
{
	uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
			 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	const unsigned char *p = data;
	size_t left = len;
	for (; left >= 64; left -= 64, p += 64)
		sha_block(h, p);
	unsigned char last[128] = {0};
	if (left > 0)
		memcpy(last, p, left);
	last[left] = 0x80;
	size_t end = left < 56 ? 64 : 128;
	uint64_t bits = (uint64_t)len * 8;
	for (int i = 0; i < 8; i++)
		last[end - 1 - (size_t)i] = (unsigned char)(bits >> (8 * i));
	sha_block(h, last);
	if (end == 128)
		sha_block(h, last + 64);
	for (int i = 0; i < 32; i++)
		out[i] = (unsigned char)(h[i / 4] >> (24 - 8 * (i % 4)));
}

/* ---- base64 ---- */

static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64val(char c)
{
	const char *at = c != '\0' ? strchr(alphabet, c) : NULL;
	return at != NULL ? (int)(at - alphabet) : -1;
}

long sshkey_b64_decode(const char *s, size_t n, unsigned char *out, size_t cap)
{
	size_t o = 0;
	if (n % 4 != 0)
		return -1;
	for (size_t i = 0; i < n; i += 4) {
		uint32_t w = 0;
		int pad = 0;
		for (int j = 0; j < 4; j++) {
			int v = 0;
			if (s[i + (size_t)j] == '=' && i + 4 == n && j >= 2)
				pad++;
			else if (pad > 0 || (v = b64val(s[i + (size_t)j])) < 0)
				return -1;
			w = w << 6 | (uint32_t)v;
		}
		for (int j = 0; j < 3 - pad; j++) {
			if (o >= cap)
				return -1;
			out[o++] = (unsigned char)(w >> (16 - 8 * j));
		}
	}
	return (long)o;
}

void sshkey_b64_encode(struct buf *b, const unsigned char *data, size_t len, bool pad)
{
	for (size_t i = 0; i < len; i += 3) {
		size_t k = len - i < 3 ? len - i : 3;
		uint32_t w = (uint32_t)data[i] << 16 | (k > 1 ? (uint32_t)data[i + 1] << 8 : 0) |
			     (k > 2 ? data[i + 2] : 0);
		char t[4] = {alphabet[w >> 18], alphabet[w >> 12 & 63], alphabet[w >> 6 & 63], alphabet[w & 63]};
		buf_add(b, t, k + 1);
		if (pad)
			buf_add(b, "==", 3 - k);
	}
}

/* ---- the wire form ---- */

struct wire {
	const unsigned char *p;
	size_t n;
	bool bad;
};

static uint32_t w_u32(struct wire *w)
{
	if (w->n < 4) {
		w->bad = true;
		return 0;
	}
	uint32_t v = (uint32_t)w->p[0] << 24 | (uint32_t)w->p[1] << 16 | (uint32_t)w->p[2] << 8 | w->p[3];
	w->p += 4;
	w->n -= 4;
	return v;
}

struct str {
	const unsigned char *p;
	size_t n;
};

static struct str w_str(struct wire *w)
{
	uint32_t n = w_u32(w);
	if (w->bad || n > w->n) {
		w->bad = true;
		return (struct str){(const unsigned char *)"", 0};
	}
	struct str s = {w->p, n};
	w->p += n;
	w->n -= n;
	return s;
}

static bool str_is(struct str s, const char *t)
{
	return s.n == strlen(t) && memcmp(s.p, t, s.n) == 0;
}

static bool str_eq(struct str a, struct str b)
{
	return a.n == b.n && (a.n == 0 || memcmp(a.p, b.p, a.n) == 0);
}

static const struct {
	const char *ssh, *id;
	size_t point; /* an uncompressed point's length */
} curves[] = {
	{"ecdsa-sha2-nistp256", "nistp256", 65},
	{"ecdsa-sha2-nistp384", "nistp384", 97},
	{"ecdsa-sha2-nistp521", "nistp521", 133},
};

void sshkey_fingerprint(const unsigned char *blob, size_t len, char out[SSHKEY_FP_LEN])
{
	unsigned char sum[32];
	struct buf b = {0};
	sshkey_sha256(blob, len, sum);
	sshkey_b64_encode(&b, sum, sizeof sum, false);
	snprintf(out, SSHKEY_FP_LEN, "SHA256:%s", b.oom ? "" : buf_str(&b));
	buf_free(&b);
}

int sshkey_blob_type(const unsigned char *blob, size_t len, char type[SSHKEY_TYPE_LEN], char *err,
		     size_t errlen)
{
	static const char bad[] = "the key's public half is not one SSH key";
	struct wire w = {blob, len, false};
	struct str t = w_str(&w);
	if (w.bad)
		return fail(err, errlen, bad);
	if (str_is(t, "ssh-rsa")) {
		struct str e = w_str(&w), n = w_str(&w);
		if (e.n == 0 || n.n == 0 || (e.p[0] & 0x80) || (n.p[0] & 0x80))
			return fail(err, errlen, bad);
	} else if (str_is(t, "ssh-ed25519")) {
		if (w_str(&w).n != 32)
			return fail(err, errlen, bad);
	} else {
		size_t i = 0;
		while (i < 3 && !str_is(t, curves[i].ssh))
			i++;
		if (i == 3)
			return fail(err, errlen, SSHKEY_ERR_KIND);
		struct str id = w_str(&w), q = w_str(&w);
		if (!str_is(id, curves[i].id) || q.n != curves[i].point || q.p[0] != 4)
			return fail(err, errlen, bad);
	}
	if (w.bad || w.n != 0)
		return fail(err, errlen, bad);
	memcpy(type, t.p, t.n);
	type[t.n] = '\0';
	return 0;
}

int sshkey_rsa_bits(const unsigned char *blob, size_t len)
{
	struct wire w = {blob, len, false};
	if (!str_is(w_str(&w), "ssh-rsa"))
		return 0;
	w_str(&w);
	struct str n = w_str(&w);
	while (n.n > 0 && n.p[0] == 0) {
		n.p++;
		n.n--;
	}
	if (w.bad || n.n == 0)
		return 0;
	int bits = (int)n.n * 8;
	for (unsigned char top = n.p[0]; !(top & 0x80); top = (unsigned char)(top << 1))
		bits--;
	return bits;
}

long sshkey_line_blob(const char *line, bool known, unsigned char *out, size_t cap)
{
	const char *sp = strchr(line, ' ');
	if (sp == NULL)
		return -1;
	long n = sshkey_b64_decode(sp + 1, strlen(sp + 1), out, cap);
	if (n < 4)
		return -1;
	struct wire w = {out, (size_t)n, false};
	struct str t = w_str(&w);
	if (w.bad || t.n != (size_t)(sp - line) || memcmp(t.p, line, t.n) != 0)
		return -1;
	char type[SSHKEY_TYPE_LEN];
	return known && sshkey_blob_type(out, (size_t)n, type, NULL, 0) != 0 ? -1 : n;
}

/* ---- a private key ---- */

#define NOT_KEY "the key is not an SSH private key: one key, in PEM, as ssh-keygen writes it"

static bool blank(char c)
{
	return c == ' ' || (c >= '\t' && c <= '\r');
}

static bool all_blank(const char *s, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (!blank(s[i]))
			return false;
	return true;
}

/* The next line of [*p, end), without its break and the blanks at its end; *p after it. */
static struct str next_line(const char **p, const char *end)
{
	const char *s = *p, *nl = memchr(s, '\n', (size_t)(end - s));
	const char *e = nl != NULL ? nl : end;
	*p = nl != NULL ? nl + 1 : end;
	while (e > s && blank(e[-1]))
		e--;
	return (struct str){(const unsigned char *)s, (size_t)(e - s)};
}

/* A key in OpenSSH's own form (PROTOCOL.key), Go's opensshPublic. */
static int openssh_public(const unsigned char *data, size_t len, unsigned char *blob, size_t cap,
			  size_t *bloblen, char *err, size_t errlen)
{
	static const char magic[] = "openssh-key-v1"; /* with its NUL */
	static const char bad[] = "the key is not a whole OpenSSH private key";
	if (len < sizeof magic || memcmp(data, magic, sizeof magic) != 0)
		return fail(err, errlen, bad);
	struct wire w = {data + sizeof magic, len - sizeof magic, false};
	struct str cipher = w_str(&w), kdf = w_str(&w);
	w_str(&w);
	uint32_t n = w_u32(&w);
	if (w.bad)
		return fail(err, errlen, bad);
	if (!str_is(cipher, "none") || !str_is(kdf, "none"))
		return fail(err, errlen, SSHKEY_ERR_PASSPHRASE);
	if (n != 1)
		return fail(err, errlen, "the file holds more than one key: paste one");
	struct str pubs = w_str(&w), privs = w_str(&w);
	if (w.bad || w.n != 0)
		return fail(err, errlen, bad);
	char type[SSHKEY_TYPE_LEN];
	if (sshkey_blob_type(pubs.p, pubs.n, type, err, errlen) != 0)
		return -1;
	struct wire priv = {privs.p, privs.n, false}, pub = {pubs.p, pubs.n, false};
	uint32_t c1 = w_u32(&priv), c2 = w_u32(&priv);
	if (priv.bad || c1 != c2 || !str_is(w_str(&priv), type) || priv.bad)
		return fail(err, errlen, bad);
	w_str(&pub);
	bool same;
	struct str a = w_str(&pub);
	if (strcmp(type, "ssh-rsa") == 0) { /* e, n; the private section has n, e */
		struct str un = w_str(&pub), pn = w_str(&priv), pe = w_str(&priv);
		same = str_eq(un, pn) && str_eq(a, pe);
	} else if (strcmp(type, "ssh-ed25519") == 0) {
		struct str pk = w_str(&priv), sk = w_str(&priv);
		same = str_eq(a, pk) && sk.n == 64 && memcmp(sk.p + 32, a.p, 32) == 0;
	} else {
		struct str q = w_str(&pub), pid = w_str(&priv), pq = w_str(&priv);
		same = str_eq(a, pid) && str_eq(q, pq);
	}
	if (!same || priv.bad)
		return fail(err, errlen, "the key's two halves do not match: it is damaged");
	if (pubs.n > cap)
		return fail(err, errlen, SSHKEY_ERR_UNREADABLE);
	memcpy(blob, pubs.p, pubs.n);
	*bloblen = pubs.n;
	return 0;
}

int sshkey_private(const char *text, size_t len, unsigned char *blob, size_t cap, size_t *bloblen,
		   char *err, size_t errlen)
{
	static const char *const forms[] = {"RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY",
					    "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY"};
	*bloblen = 0;
	if (len > SSHKEY_MAX_PEM) {
		char t[64];
		snprintf(t, sizeof t, "the key is too long (at most %d bytes)", SSHKEY_MAX_PEM);
		return fail(err, errlen, t);
	}
	const char *at = memmem(text, len, "-----BEGIN", 10), *end = text + len;
	if (at == NULL || !all_blank(text, (size_t)(at - text)))
		return fail(err, errlen, NOT_KEY);
	struct str first = next_line(&at, end);
	char want[64] = "";
	size_t form = 0;
	for (; form < 5; form++) {
		snprintf(want, sizeof want, "-----BEGIN %s-----", forms[form]);
		if (str_is(first, want))
			break;
	}
	if (form == 5)
		return fail(err, errlen, NOT_KEY);
	if (form == 4)
		return fail(err, errlen, SSHKEY_ERR_PASSPHRASE);
	snprintf(want, sizeof want, "-----END %s-----", forms[form]);
	/* the headers of the traditional form ("Proc-Type: 4,ENCRYPTED"), then the base64 */
	struct buf body = {.secret = true};
	bool ended = false, encrypted = false;
	while (at < end && !ended) {
		struct str l = next_line(&at, end);
		if (str_is(l, want)) {
			ended = true;
		} else if (body.len == 0 && memchr(l.p, ':', l.n) != NULL) {
			encrypted |= memmem(l.p, l.n, "Proc-Type", 9) != NULL ||
				     memmem(l.p, l.n, "DEK-Info", 8) != NULL;
		} else {
			for (size_t i = 0; i < l.n; i++)
				if (!blank((char)l.p[i]))
					buf_add(&body, &l.p[i], 1);
		}
	}
	int rc = -1;
	unsigned char *der = NULL;
	long n = -1;
	if (ended && all_blank(at, (size_t)(end - at)) && !body.oom && body.len > 0 &&
	    (der = malloc(body.len)) != NULL)
		n = sshkey_b64_decode(body.p, body.len, der, body.len);
	if (n < 0)
		fail(err, errlen, NOT_KEY);
	else if (encrypted)
		fail(err, errlen, SSHKEY_ERR_PASSPHRASE);
	else if (form == 3)
		rc = openssh_public(der, (size_t)n, blob, cap, bloblen, err, errlen);
	else
		rc = 0;
	if (der != NULL)
		explicit_bzero(der, body.len);
	free(der);
	buf_free(&body);
	return rc;
}

char *sshkey_text(const char *text, size_t len)
{
	const char *at = memmem(text, len, "-----BEGIN", 10);
	if (at != NULL) {
		len -= (size_t)(at - text);
		text = at;
	}
	while (len > 0 && strchr(" \t\r\n", text[len - 1]) != NULL && text[len - 1] != '\0')
		len--;
	char *out = malloc(len + 2);
	if (out == NULL)
		return NULL;
	memcpy(out, text, len);
	memcpy(out + len, "\n", 2);
	return out;
}
