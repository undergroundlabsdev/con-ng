/* SPDX-License-Identifier: GPL-2.0-only */
#include "credssp.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

enum { S_CHALLENGE, S_PROOF, S_OVER };

/* --- DER: only the one form that both sides write --- */

struct der {
	const uint8_t *p, *end;
};

/* A tag's length, at p; the head's size, 0: not all here, -1: none that we take. */
static int head(const uint8_t *p, size_t n, size_t *len)
{
	if (n < 2)
		return 0;
	if (p[1] < 0x80) {
		*len = p[1];
		return 2;
	}
	int k = p[1] & 0x7f;
	if (k < 1 || k > 2)
		return -1;
	if (n < 2 + (size_t)k)
		return 0;
	*len = k == 1 ? p[2] : (size_t)p[2] << 8 | p[3];
	return 2 + k;
}

/* The next thing, if it has this tag: its inside. */
static bool take(struct der *d, uint8_t tag, struct der *in)
{
	size_t n = (size_t)(d->end - d->p), len;
	if (!n || *d->p != tag)
		return false;
	int h = head(d->p, n, &len);
	if (h <= 0 || len > n - (size_t)h)
		return false;
	in->p = d->p + h;
	in->end = in->p + len;
	d->p = in->end;
	return true;
}

static bool number(struct der d, uint32_t *v)
{
	struct der i;
	*v = 0;
	if (!take(&d, 2, &i) || d.p != d.end || i.p == i.end || i.end - i.p > 5)
		return false;
	while (i.p < i.end) /* an error's number may be written as a negative one, or with a zero before it */
		*v = *v << 8 | *i.p++;
	return true;
}

static bool octets(struct der d, struct der *o)
{
	return take(&d, 4, o) && d.p == d.end;
}

/* Written from the end to the front, as the lengths come first. */
struct rev {
	uint8_t *b;
	size_t at; /* the first byte that is written */
	bool full;
};

static void before(struct rev *r, const void *p, size_t n)
{
	if (r->full || n > r->at) {
		r->full = true;
		return;
	}
	r->at -= n;
	if (n)
		memcpy(r->b + r->at, p, n);
}

/* All that was written since end is the inside of tag. */
static void wrap(struct rev *r, uint8_t tag, size_t end)
{
	size_t n = end - r->at;
	uint8_t h[4] = { tag };
	size_t k = 2;
	if (n < 0x80) {
		h[1] = (uint8_t)n;
	} else if (n < 0x100) {
		h[1] = 0x81;
		h[2] = (uint8_t)n;
		k = 3;
	} else {
		h[1] = 0x82;
		h[2] = (uint8_t)(n >> 8);
		h[3] = (uint8_t)n;
		k = 4;
	}
	before(r, h, k);
}

/* [tag] OCTET STRING */
static void octet_member(struct rev *r, uint8_t tag, const void *p, size_t n)
{
	size_t end = r->at;
	before(r, p, n);
	wrap(r, 4, end);
	wrap(r, tag, end);
}

static void number_member(struct rev *r, uint8_t tag, uint8_t v)
{
	before(r, (uint8_t[]){ tag, 3, 2, 1, v }, 5);
}

/* --- --- */

static enum credssp_event fail(struct credssp *c, const char *code, const char *text)
{
	c->code = code;
	snprintf(c->text, sizeof c->text, "%s", text);
	c->state = S_OVER;
	return CREDSSP_FAILED;
}

#define VERSION 6

/* A TSRequest with those of the parts that are there; appended to out. */
static bool request(struct vnc_out *out, const uint8_t *token, size_t tokenlen, const uint8_t *auth, size_t authlen,
		    const uint8_t *key, size_t keylen, const uint8_t *nonce)
{
	uint8_t b[sizeof out->b];
	struct rev r = { b, sizeof b, false };
	if (nonce)
		octet_member(&r, 0xa5, nonce, 32);
	if (key)
		octet_member(&r, 0xa3, key, keylen);
	if (auth)
		octet_member(&r, 0xa2, auth, authlen);
	if (token) {
		size_t end = r.at;
		octet_member(&r, 0xa0, token, tokenlen);
		wrap(&r, 0x30, end);
		wrap(&r, 0x30, end);
		wrap(&r, 0xa1, end);
	}
	number_member(&r, 0xa0, VERSION);
	wrap(&r, 0x30, sizeof b);
	size_t n = sizeof b - r.at;
	bool ok = !r.full && n <= sizeof out->b - out->n;
	if (ok) {
		memcpy(out->b + out->n, b + r.at, n);
		out->n += n;
	}
	return ok;
}

void credssp_start(struct credssp *c, const struct credssp_random *r, const uint8_t *pub, size_t publen, struct vnc_out *out)
{
	memset(c, 0, sizeof *c);
	c->r = *r;
	c->publen = publen <= sizeof c->pub ? publen : 0;
	if (c->publen)
		memcpy(c->pub, pub, publen);
	ntlm_hello(&c->n);
	request(out, c->n.hello, NTLM_HELLO, NULL, 0, NULL, 0, NULL);
}

int credssp_length(const uint8_t *p, size_t n)
{
	size_t len = 0;
	if (n && p[0] != 0x30)
		return -1;
	int h = head(p, n, &len);
	return h <= 0 ? h : h + len > CREDSSP_MESSAGE ? -1 : (int)(h + len);
}

/* The hash with which one side shows the other the key that it sees. */
static bool binding(const struct credssp *c, bool server, uint8_t out[32])
{
	static const char cs[] = "CredSSP Client-To-Server Binding Hash", sc[] = "CredSSP Server-To-Client Binding Hash";
	EVP_MD_CTX *m = EVP_MD_CTX_new();
	bool ok = m && EVP_DigestInit_ex(m, EVP_sha256(), NULL) == 1 &&
		  EVP_DigestUpdate(m, server ? sc : cs, sizeof cs) == 1 && /* both as long, with the NUL */
		  EVP_DigestUpdate(m, c->r.nonce, 32) == 1 && EVP_DigestUpdate(m, c->pub, c->publen) == 1 && EVP_DigestFinal_ex(m, out, NULL) == 1;
	EVP_MD_CTX_free(m);
	return ok;
}

/* The server's number for why not. */
static enum credssp_event refused(struct credssp *c, uint32_t e)
{
	static const struct { uint32_t e; const char *why; } t[] = {
		{ 0xc000006d, "user name or password is wrong" }, { 0xc000006a, "the password is wrong" }, { 0xc0000064, "there is no such user" },
		{ 0xc000006e, "this account may not log in this way (perhaps it has no password)" }, { 0xc000006f, "this account may not log in at this hour" },
		{ 0xc0000070, "this account may not log in from here" }, { 0xc0000071, "the password has expired" },
		{ 0xc0000072, "the account is disabled" }, { 0xc0000193, "the account has expired" }, { 0xc0000224, "the password has to be changed first" },
		{ 0xc0000234, "the account is locked" }, { 0xc000015b, "this account may not log in by Remote Desktop" },
		{ 0xc000005e, "it finds no server of its domain" }, { 0xc00000dc, "it finds no server of its domain" },
	};
	char text[200];
	const char *why = NULL;
	for (size_t i = 0; i < sizeof t / sizeof *t; i++)
		if (t[i].e == e)
			why = t[i].why;
	if (why)
		snprintf(text, sizeof text, "The device refused the login: %s.", why);
	else
		snprintf(text, sizeof text, "The device refused the login (0x%08x).", (unsigned)e);
	return fail(c, "login", text);
}

struct parts {
	uint32_t version, error;
	bool has_error;
	struct der token, key;
};

static bool read_request(const uint8_t *m, size_t n, struct parts *p)
{
	struct der all = { m, m + n }, in, x;
	memset(p, 0, sizeof *p);
	if (!take(&all, 0x30, &in) || all.p != all.end || !take(&in, 0xa0, &x) || !number(x, &p->version))
		return false;
	if (take(&in, 0xa1, &x)) {
		struct der list, one, tok;
		if (!take(&x, 0x30, &list) || x.p != x.end || !take(&list, 0x30, &one) || list.p != list.end || !take(&one, 0xa0, &tok) ||
		    one.p != one.end || !octets(tok, &p->token))
			return false;
	}
	(void)take(&in, 0xa2, &x); /* a client's only */
	if (take(&in, 0xa3, &x) && !octets(x, &p->key))
		return false;
	if (take(&in, 0xa4, &x)) {
		if (!number(x, &p->error))
			return false;
		p->has_error = true;
	}
	(void)take(&in, 0xa5, &x);
	return in.p == in.end;
}

static bool sixteen(struct rev *r, uint8_t tag, const char *s, size_t n)
{
	uint8_t u[2 * NTLM_NAME];
	int k = ntlm_utf16(s, n, false, u, sizeof u);
	if (k >= 0)
		octet_member(r, tag, u, (size_t)k);
	wipe(u, sizeof u);
	return k >= 0;
}

/* The password and the names, sealed: only after the server's proof. */
static bool credentials(struct credssp *c, const struct login *l, struct vnc_out *out)
{
	uint8_t b[3 * 2 * NTLM_NAME + 80], sealed[sizeof b + 16];
	struct rev r = { b, sizeof b, false };
	bool ok = sixteen(&r, 0xa2, l->password, l->passwordlen) && sixteen(&r, 0xa1, l->user, l->userlen) &&
		  sixteen(&r, 0xa0, l->domain, l->domainlen);
	wrap(&r, 0x30, sizeof b);
	wrap(&r, 4, sizeof b);
	wrap(&r, 0xa1, sizeof b);
	number_member(&r, 0xa0, 1); /* a password */
	wrap(&r, 0x30, sizeof b);
	if ((ok = ok && !r.full)) {
		size_t n = sizeof b - r.at;
		ntlm_seal(&c->n, b + r.at, n, sealed);
		ok = request(out, NULL, 0, sealed, n + 16, NULL, 0, NULL);
	}
	wipe(b, sizeof b);
	return ok;
}

/* The server shows that it knows the password and has the certificate's key. */
static bool proven(struct credssp *c, struct der key)
{
	uint8_t got[CREDSSP_KEY + 16], want[CREDSSP_KEY];
	size_t n = (size_t)(key.end - key.p), len = c->version >= 5 ? 32 : c->publen;
	if (n != len + 16 || !ntlm_open(&c->n, key.p, n, got))
		return false;
	if (c->version >= 5) {
		if (!binding(c, true, want))
			return false;
	} else { /* the key, its first byte one more */
		memcpy(want, c->pub, len);
		want[0]++;
	}
	return memcmp(got, want, len) == 0;
}

enum credssp_event credssp_login(struct credssp *c, const uint8_t *m, size_t n, const struct login *l, struct vnc_out *out)
{
	uint8_t answer[3600], key[CREDSSP_KEY + 16], hash[32];
	const char *why;
	struct parts p;
	if (c->state != S_CHALLENGE || !c->publen || !read_request(m, n, &p) || !p.token.p)
		return fail(c, "device", "The server's login could not be read.");
	size_t k = ntlm_answer(&c->n, p.token.p, (size_t)(p.token.end - p.token.p), l, c->r.challenge, c->r.key, answer, sizeof answer, &why);
	if (!k)
		return fail(c, "device", why);
	bool now = c->version >= 5;
	size_t len = now ? 32 : c->publen;
	if (now && !binding(c, false, hash))
		return fail(c, "device", "con-ng has too little memory.");
	ntlm_seal(&c->n, now ? hash : c->pub, len, key);
	if (!request(out, answer, k, NULL, 0, key, len + 16, now ? c->r.nonce : NULL))
		return fail(c, "device", "The server's names or its certificate's key are too long.");
	c->state = S_PROOF;
	return CREDSSP_MORE;
}

enum credssp_event credssp_message(struct credssp *c, const uint8_t *m, size_t n, const struct login *l, struct vnc_out *out)
{
	struct parts p;
	if (c->state == S_OVER)
		return CREDSSP_FAILED;
	if (!read_request(m, n, &p))
		return fail(c, "device", "The server's login could not be read.");
	if (p.has_error && p.error)
		return c->state == S_PROOF ? refused(c, p.error) : fail(c, "device", "The device does not take con-ng's login (NTLM). It may be switched off there.");
	if (c->state == S_CHALLENGE) {
		if (p.version < 2)
			return fail(c, "device", "The server's login (CredSSP 1) is too old: it does not show whose certificate it is.");
		if (!p.token.p)
			return fail(c, "device", "The device does not take con-ng's login (NTLM). It may be switched off there.");
		c->version = p.version > 1000 ? 1000 : (int)p.version;
		return CREDSSP_KNOWN;
	}
	/* What it said first stands: nobody takes it to the older proof in between. */
	if ((p.version > 1000 ? 1000 : (int)p.version) != c->version || !p.key.p || !proven(c, p.key))
		return fail(c, "device", "The device could not show that the certificate is its own. No password was sent.");
	if (!credentials(c, l, out))
		return fail(c, "device", "con-ng could not send the login.");
	c->state = S_OVER;
	return CREDSSP_DONE;
}

bool credssp_judging(const struct credssp *c)
{
	return c->state == S_PROOF;
}

void credssp_wipe(struct credssp *c)
{
	wipe(c, sizeof *c);
	c->state = S_OVER;
}
