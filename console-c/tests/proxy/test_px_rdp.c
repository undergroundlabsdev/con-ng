/* SPDX-License-Identifier: GPL-2.0-only */
/* The login at Windows and the first words of RDP, against published examples and a server that
 * this test plays. */
#include "t.h"
#include "md4.h"
#include "md5.h"
#include "rdp.h"

#include <openssl/evp.h>

static size_t unhex(const char *h, uint8_t *out)
{
	size_t n = 0;
	unsigned v;
	for (; *h; h += 2) {
		while (*h == ' ')
			h++;
		if (!*h || sscanf(h, "%2x", &v) != 1)
			break;
		out[n++] = (uint8_t)v;
	}
	return n;
}

static bool is(const void *p, size_t n, const char *hex)
{
	uint8_t w[600];
	return unhex(hex, w) == n && memcmp(p, w, n) == 0;
}

/* --- published examples --- */

TEST(md4_examples) /* RFC 1320 */
{
	static const char *const t[][2] = {
		{ "", "31d6cfe0d16ae931b73c59d7e0c089c0" }, { "a", "bde52cb31de33e46245e05fbdbd6fb24" }, { "abc", "a448017aaf21d8525fc10ae87aa6729d" },
		{ "message digest", "d9130a8164549fe818874806e1c7014b" }, { "abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9" },
		{ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4" },
		{ "12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536" } };
	uint8_t h[16];
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		md4(t[i][0], strlen(t[i][0]), h);
		CHECK(is(h, 16, t[i][1]));
	}
}

TEST(md5_examples) /* RFC 1321, RFC 2202 */
{
	static const char *const t[][2] = {
		{ "", "d41d8cd98f00b204e9800998ecf8427e" }, { "a", "0cc175b9c0f1b6a831c399e269772661" }, { "abc", "900150983cd24fb0d6963f7d28e17f72" },
		{ "message digest", "f96b697d7cb7938d525a2f31aaf161d0" }, { "abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b" },
		{ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f" },
		{ "12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a" } };
	uint8_t h[16], k[16], d[50];
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		struct md5 m;
		size_t n = strlen(t[i][0]);
		for (size_t cut = 0; cut <= n; cut++) {
			md5_init(&m);
			md5_add(&m, t[i][0], cut);
			md5_add(&m, t[i][0] + cut, n - cut);
			md5_end(&m, h);
			CHECK(is(h, 16, t[i][1]));
		}
	}
	struct hmac m;
	memset(k, 0x0b, 16);
	hmac_init(&m, k, 16);
	hmac_add(&m, "Hi There", 8);
	hmac_end(&m, h);
	CHECK(is(h, 16, "9294727a3638bb1c13f48ef8158bfc9d"));
	hmac_init(&m, "Jefe", 4);
	hmac_add(&m, "what do ya want for nothing?", 28);
	hmac_end(&m, h);
	CHECK(is(h, 16, "750c783e6ab0b503eaa86e310a5db738"));
	memset(k, 0xaa, 16);
	memset(d, 0xdd, 50);
	hmac_init(&m, k, 16);
	hmac_add(&m, d, 50);
	hmac_end(&m, h);
	CHECK(is(h, 16, "56be34521d144c88dbb8c733f0e8b3f6"));
	/* every length around the blocks' edges, against another program's (OpenSSL's, if it has it) */
	uint8_t big[200], other[16];
	for (size_t i = 0; i < sizeof big; i++)
		big[i] = (uint8_t)(i * 7);
	for (size_t n = 0; n < sizeof big; n++) {
		struct md5 q;
		unsigned len;
		md5_init(&q);
		md5_add(&q, big, n);
		md5_end(&q, h);
		if (EVP_Digest(big, n, other, &len, EVP_md5(), NULL) == 1)
			CHECK(memcmp(h, other, 16) == 0);
	}
}

TEST(rc4_examples)
{
	static const char *const t[][3] = { { "Key", "Plaintext", "bbf316e8d940af0ad3" }, { "Wiki", "pedia", "1021bf0420" },
		{ "Secret", "Attack at dawn", "45a01f645fc35b383552544b9bf5" } };
	uint8_t o[32];
	for (size_t i = 0; i < 3; i++) {
		struct rc4 r;
		rc4_key(&r, (const uint8_t *)t[i][0], strlen(t[i][0]));
		rc4(&r, (const uint8_t *)t[i][1], o, strlen(t[i][1]));
		CHECK(is(o, strlen(t[i][1]), t[i][2]));
	}
}

static struct login who(const char *user, const char *domain, const char *password)
{
	struct login l = { .given = true, .userlen = strlen(user), .domainlen = strlen(domain), .passwordlen = strlen(password) };
	memcpy(l.user, user, l.userlen);
	memcpy(l.domain, domain, l.domainlen);
	memcpy(l.password, password, l.passwordlen);
	return l;
}

TEST(ntlm_examples) /* MS-NLMP, 4.2.4 */
{
	struct login l = who("User", "Domain", "Password");
	uint8_t owf[16], proof[16], base[16], key[16], temp[200], o[34], server[8];
	CHECK(ntlm_owf(&l, owf));
	CHECK(is(owf, 16, "0c868a403bfd7a93a3001ef22ef02e3f"));
	size_t n = unhex("0101000000000000 0000000000000000 aaaaaaaaaaaaaaaa 00000000 02000c0044006f006d00610069006e00 01000c00530065007200760065007200 00000000 00000000", temp);
	unhex("0123456789abcdef", server);
	ntlm_proof(owf, server, temp, n, proof, base);
	CHECK(is(proof, 16, "68cd0ab851e51c96aabc927bebef6a1c"));
	CHECK(is(base, 16, "8de40ccadbc14a82f15cb0ad0de95ca3"));
	struct rc4 r;
	memset(key, 0x55, 16);
	rc4_key(&r, base, 16);
	rc4(&r, key, o, 16);
	CHECK(is(o, 16, "c5dad2544fc9799094ce1ce90bc9d03e"));
	struct ntlm a, b;
	ntlm_keys(&a, key, false);
	ntlm_keys(&b, key, true);
	CHECK(is(a.sign_out, 16, "4788dc861b4782f35d43fd98fe1a2d39"));
	ntlm_seal(&a, (const uint8_t *)"P\0l\0a\0i\0n\0t\0e\0x\0t", 18, o);
	CHECK(is(o + 16, 18, "54e50165bf1936dc996020c1811b0f06fb5f"));
	CHECK(is(o, 16, "010000007fb38ec5c55d497600000000"));
	uint8_t back[18];
	CHECK(ntlm_open(&b, o, 34, back));
	CHECK(memcmp(back, "P\0l\0a\0i\0n\0t\0e\0x\0t", 18) == 0);
	ntlm_seal(&a, (const uint8_t *)"again", 5, o);
	o[17] ^= 1;
	CHECK(!ntlm_open(&b, o, 21, back));
	CHECK(!ntlm_open(&b, o, 15, back));
}

TEST(letters)
{
	uint8_t o[32];
	CHECK_INT(ntlm_utf16("a\xc3\xa4\xe2\x82\xac\xf0\x9f\x98\x80", 10, false, o, sizeof o), 10);
	CHECK(is(o, 10, "6100e400ac203dd800de"));
	static const struct { const char *s, *up; } t[] = {
		{ "az09\xc3\xa4\xc3\xbf\xc3\xb7\xc3\x9f", "41005a00300039 00c4007801f700df00" }, /* a z, ae, y with dots, the sign for dividing, sharp s */
		{ "\xc5\x82\xc5\xbe\xc4\xb1", "41017d013101" }, { "\xce\xac\xcf\x82\xcf\x89", "8603a303a903" }, { "\xd0\xb6\xd1\x91", "16040104" } };
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		int n = ntlm_utf16(t[i].s, strlen(t[i].s), true, o, sizeof o);
		CHECK(n > 0 && is(o, (size_t)n, t[i].up));
	}
	static const char *const bad[] = { "\x80", "\xc3", "\xc3\x28", "\xc0\xaf", "\xe0\x80\x80", "\xed\xa0\x80", "\xf0\x80\x80\x80", "\xf4\x90\x80\x80", "\xff" };
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
		CHECK_INT(ntlm_utf16(bad[i], strlen(bad[i]), false, o, sizeof o), -1);
	CHECK_INT(ntlm_utf16("abcd", 4, false, o, 8), 8);
	CHECK_INT(ntlm_utf16("abcd", 4, false, o, 7), -1);
	CHECK_INT(ntlm_utf16("\xf0\x9f\x98\x80", 4, false, o, 3), -1);
}

/* --- a server --- */

static const struct credssp_random RND = { .nonce = "a nonce of thirty-two bytes long", .challenge = "chalLeng", .key = "a session's key!" };
static uint8_t PUB[270];

struct server {
	int version;
	uint32_t selected;
	uint32_t flags;           /* the challenge's, 0: the good ones */
	bool no_time, other_key, plus_none, change_version;
	struct login l;           /* whom it knows */
	uint32_t error;           /* it answers with this in place of its proof */
	/* what came */
	uint8_t hello[64], challenge[400];
	size_t hellolen, challengelen;
	struct ntlm n;
	char said[400];           /* the credentials, as they came in the end */
	size_t saidlen;
};

static size_t tlv(uint8_t *o, uint8_t tag, const uint8_t *p, size_t n)
{
	uint8_t t[4096];
	memcpy(t, p, n);
	size_t h = n < 128 ? 2 : n < 256 ? 3 : 4;
	o[0] = tag;
	if (h == 2)
		o[1] = (uint8_t)n;
	else if (h == 3)
		o[1] = 0x81, o[2] = (uint8_t)n;
	else
		o[1] = 0x82, o[2] = (uint8_t)(n >> 8), o[3] = (uint8_t)n;
	memcpy(o + h, t, n);
	return h + n;
}

/* The inside of the first thing with this tag among p's things. */
static const uint8_t *inside(const uint8_t *p, size_t n, uint8_t tag, size_t *len)
{
	const uint8_t *end = p + n;
	while (end - p >= 2) {
		uint8_t t = p[0];
		size_t k = p[1], h = 2;
		if (k == 0x81)
			k = p[2], h = 3;
		else if (k == 0x82)
			k = (size_t)p[2] << 8 | p[3], h = 4;
		if (t == tag) {
			*len = k;
			return p + h;
		}
		p += h + k;
	}
	return NULL;
}

/* A TSRequest: version, then the inside given. */
static size_t request(uint8_t *o, int version, const uint8_t *rest, size_t n)
{
	uint8_t b[4096] = { 0xa0, 3, 2, 1, (uint8_t)version };
	memcpy(b + 5, rest, n);
	return tlv(o, 0x30, b, 5 + n);
}

static size_t token(uint8_t *o, const uint8_t *t, size_t n)
{
	n = tlv(o, 4, t, n);
	n = tlv(o, 0xa0, o, n);
	n = tlv(o, 0x30, o, n);
	n = tlv(o, 0x30, o, n);
	return tlv(o, 0xa1, o, n);
}

static void sha256(const char *magic, const uint8_t *key, uint8_t out[32])
{
	uint8_t b[600];
	memcpy(b, magic, 38);
	memcpy(b + 38, RND.nonce, 32);
	memcpy(b + 70, key, sizeof PUB);
	EVP_Digest(b, 70 + sizeof PUB, out, NULL, EVP_sha256(), NULL);
}

static unsigned le(const uint8_t *p, int n)
{
	unsigned v = 0;
	while (n--)
		v = v << 8 | p[n];
	return v;
}

#define MUST(c) do { if (!(c)) { CHECK(!#c); return 0; } } while (0)

/* The server's answer to one message of the client's; its length in o. 0: it says nothing more. */
static size_t serve(struct server *s, const uint8_t *m, size_t n, uint8_t *o)
{
	size_t len, k;
	uint8_t b[2048];
	const uint8_t *in = inside(m, n, 0x30, &len);
	MUST(in);
	const uint8_t *tok = inside(in, len, 0xa1, &k), *auth;
	if (tok) {
		tok = inside(tok, k, 0x30, &k);
		tok = inside(tok, k, 0x30, &k);
		tok = inside(tok, k, 0xa0, &k);
		tok = inside(tok, k, 4, &k);
		MUST(tok);
	}
	if (tok && tok[8] == 1) {
		memcpy(s->hello, tok, k);
		s->hellolen = k;
		CHECK(le(tok + 16, 4) == 0 && le(tok + 24, 4) == 0); /* no names */
		uint8_t c[400] = "NTLMSSP";
		uint32_t f = s->flags ? s->flags : le(tok + 12, 4);
		c[8] = 2;
		c[12] = c[14] = 2;
		c[16] = 56;
		c[20] = (uint8_t)f, c[21] = (uint8_t)(f >> 8), c[22] = (uint8_t)(f >> 16), c[23] = (uint8_t)(f >> 24);
		memcpy(c + 24, "SERVERch", 8);
		size_t at = 56;
		memcpy(c + at, "D\0", 2);
		at += 2;
		size_t info = at;
		at += unhex("02000200 4400 01000200 5300 06000400 01000000", c + at);
		if (!s->no_time)
			at += unhex("07000800 1122334455667788", c + at);
		at += 4;
		c[40] = c[42] = (uint8_t)(at - info);
		c[44] = (uint8_t)info;
		memcpy(s->challenge, c, at);
		s->challengelen = at;
		return request(o, s->version, b, token(b, c, at));
	}
	if (tok) {
		uint8_t a[4096], owf[16], proof[16], base[16], key[16], mic[16], want[16], plain[600];
		memcpy(a, tok, k);
		CHECK_INT(a[8], 3);
		unsigned ntlen = le(a + 20, 2), nt = le(a + 24, 4), ulen = le(a + 36, 2), u = le(a + 40, 4);
		uint8_t name[512];
		int nl = ntlm_utf16(s->l.user, s->l.userlen, false, name, sizeof name);
		if (s->error) {
			uint8_t e[9] = { 0xa4, 7, 2, 5, 0, (uint8_t)(s->error >> 24), (uint8_t)(s->error >> 16), (uint8_t)(s->error >> 8), (uint8_t)s->error };
			return request(o, s->version, e, 9);
		}
		CHECK((int)ulen == nl && memcmp(a + u, name, ulen) == 0);
		CHECK(ntlm_owf(&s->l, owf));
		ntlm_proof(owf, (const uint8_t *)"SERVERch", a + nt + 16, ntlen - 16, proof, base);
		CHECK(memcmp(proof, a + nt, 16) == 0);
		CHECK(memcmp(a + nt + 16 + 8, "\x11\x22\x33\x44\x55\x66\x77\x88" "chalLeng", 16) == 0);
		struct rc4 r;
		rc4_key(&r, base, 16);
		rc4(&r, a + le(a + 56, 4), key, 16);
		CHECK(memcmp(key, RND.key, 16) == 0);
		memcpy(mic, a + 72, 16);
		memset(a + 72, 0, 16);
		struct hmac h;
		hmac_init(&h, key, 16);
		hmac_add(&h, s->hello, s->hellolen);
		hmac_add(&h, s->challenge, s->challengelen);
		hmac_add(&h, a, k);
		hmac_end(&h, want);
		CHECK(memcmp(mic, want, 16) == 0);
		ntlm_keys(&s->n, key, true);
		size_t pk, nn;
		const uint8_t *p = inside(in, len, 0xa3, &pk), *nonce = inside(in, len, 0xa5, &nn);
		MUST(p && (p = inside(p, pk, 4, &pk)));
		CHECK(ntlm_open(&s->n, p, pk, plain));
		uint8_t hash[32], key2[sizeof PUB];
		if (s->version >= 5) {
			sha256("CredSSP Client-To-Server Binding Hash", PUB, hash);
			CHECK(pk == 48 && memcmp(plain, hash, 32) == 0);
			CHECK(nonce && (nonce = inside(nonce, nn, 4, &nn)) && nn == 32 && memcmp(nonce, RND.nonce, 32) == 0);
		} else {
			CHECK(pk == sizeof PUB + 16 && memcmp(plain, PUB, sizeof PUB) == 0 && !nonce);
		}
		memcpy(key2, PUB, sizeof PUB);
		key2[100] ^= s->other_key;
		uint8_t sealed[600];
		if (s->version >= 5) {
			sha256("CredSSP Server-To-Client Binding Hash", key2, hash);
			ntlm_seal(&s->n, hash, 32, sealed);
			pk = 48;
		} else {
			key2[0] = (uint8_t)(key2[0] + !s->plus_none);
			ntlm_seal(&s->n, key2, sizeof key2, sealed);
			pk = sizeof key2 + 16;
		}
		k = tlv(b, 4, sealed, pk);
		k = tlv(b, 0xa3, b, k);
		return request(o, s->change_version ? s->version - 1 : s->version, b, k);
	}
	auth = inside(in, len, 0xa2, &k);
	MUST(auth && (auth = inside(auth, k, 4, &k)) && k - 16 <= sizeof s->said);
	CHECK(ntlm_open(&s->n, auth, k, (uint8_t *)s->said));
	s->saidlen = k - 16;
	return 0;
}

static struct rdp r;
static struct login l;
static uint8_t all[20000]; /* everything that the server got after TLS */
static size_t alln;

static enum vnc_event feed(const uint8_t *p, size_t n, size_t piece)
{
	enum vnc_event e = VNC_GO_ON;
	for (size_t at = 0; at < n; at += piece)
		e = rdp_device(&r, p + at, n - at < piece ? n - at : piece);
	return e;
}

static enum vnc_event confirm(uint32_t selected)
{
	uint8_t c[19] = { 3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1f, 8, 0, (uint8_t)selected };
	CHECK_INT(rdp_begin(&r), VNC_GO_ON);
	CHECK_INT(r.to_dev.n, 19);
	r.to_dev.n = 0;
	return feed(c, 19, 5);
}

static enum vnc_event talk_to(struct server *s, size_t piece)
{
	uint8_t o[4096];
	enum vnc_event e = rdp_tls_up(&r, PUB, sizeof PUB);
	alln = 0;
	while (e == VNC_GO_ON && r.to_dev.n) {
		memcpy(all + alln, r.to_dev.b, r.to_dev.n);
		alln += r.to_dev.n;
		size_t n = serve(s, r.to_dev.b, r.to_dev.n, o);
		r.to_dev.n = 0;
		e = n ? feed(o, n, piece) : VNC_GO_ON;
	}
	if (e == VNC_OPEN && r.to_dev.n) { /* the password goes out with it */
		serve(s, r.to_dev.b, r.to_dev.n, o);
		r.to_dev.n = 0;
	}
	return e;
}

static struct server good(int version)
{
	for (size_t i = 0; i < sizeof PUB; i++)
		PUB[i] = (uint8_t)(i * 3 + 0x30);
	return (struct server){ .version = version, .l = who("J\xc3\xb6rg", "EXAMPLE", "pa\xe2\x82\xac\xf0\x9f\x98\x80!") };
}

static void begin(enum rdp_sec sec)
{
	l = who("J\xc3\xb6rg", "EXAMPLE", "pa\xe2\x82\xac\xf0\x9f\x98\x80!");
	rdp_start(&r, sec, &l, &RND);
}

static bool wiped(void)
{
	static const struct login none;
	static const struct credssp_random no;
	return memcmp(&l, &none, sizeof l) == 0 && memcmp(&r.rnd, &no, sizeof no) == 0 && r.c.publen == 0;
}

TEST(a_login)
{
	/* every version, with and without the word after it, in pieces and whole */
	for (int v = 2; v <= 6; v++)
		for (int early = 0; early < 2; early++)
			for (size_t piece = 1; piece < 5000; piece = piece * 7 + 1) {
				struct server s = good(v);
				begin(v >= 5 ? RDP_NLA : RDP_NLA_OLD);
				CHECK_INT(confirm(early ? 8 : 2), VNC_TLS);
				enum vnc_event e = talk_to(&s, piece);
				if (early) {
					CHECK_INT(e, VNC_GO_ON);
					e = feed((const uint8_t *)"\0\0\0\0", 4, piece);
				}
				CHECK_INT(e, VNC_OPEN);
				CHECK_STR(rdp_sec_name(r.sec), v >= 5 ? "nla" : "nla-old");
				CHECK(rdp_screen(&r) && wiped());
				/* the browser gets the server's answer to the request, as it came */
				CHECK(r.to_brw.n == 19 && memcmp(r.to_brw.b, "\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\x1f\x08\0", 15) == 0);
				/* TSCredentials: a password; domain, user and password in UTF-16 */
				static const char pw[] = "p\0a\0\xac\x20\x3d\xd8\0\xde!";
				CHECK(s.saidlen > 40 && memcmp(s.said + s.saidlen - 12, pw, 12) == 0);
				CHECK(memmem(s.said, s.saidlen, "J\0\xf6\0r\0g", 8) && memmem(s.said, s.saidlen, "\x04\x0e" "E\0X\0A\0M\0P\0L\0E", 16));
			}
}

TEST(an_updated_server)
{
	struct server s = good(6);
	begin(RDP_NLA_OLD);
	confirm(2);
	CHECK_INT(talk_to(&s, 4096), VNC_OPEN);
	CHECK_STR(rdp_sec_name(r.sec), "nla");
}

/* It ended with this code and words, the password was not sent, nothing is kept. */
static void ends(enum vnc_event e, const char *code, const char *words)
{
	CHECK_INT(e, VNC_FAILED);
	CHECK_STR(r.code, code);
	if (!strstr(r.text, words))
		CHECK_STR(r.text, words);
	CHECK(wiped());
	CHECK(r.to_dev.n == 0 && r.to_brw.n == 0);
}

TEST(what_is_refused)
{
	struct server s = good(4);
	begin(RDP_NLA);
	confirm(8);
	ends(talk_to(&s, 4096), "weaker", "weaker");
	CHECK(alln < 100); /* only the first message: no name */
	for (int v = 0; v < 2; v++) {
		s = good(v);
		begin(RDP_NLA_OLD);
		confirm(2);
		ends(talk_to(&s, 4096), "device", "too old");
	}
	/* another key than the one we see: somebody in the middle, or a certificate that is not its own */
	for (int v = 3; v <= 6; v += 3) {
		s = good(v);
		s.other_key = true;
		begin(RDP_NLA_OLD);
		confirm(2);
		ends(talk_to(&s, 4096), "device", "No password was sent");
		CHECK(s.saidlen == 0);
	}
	s = good(3);
	s.plus_none = true; /* our own proof, sent back */
	begin(RDP_NLA_OLD);
	confirm(2);
	ends(talk_to(&s, 4096), "device", "No password was sent");
	s = good(6);
	s.change_version = true;
	begin(RDP_NLA);
	confirm(2);
	ends(talk_to(&s, 4096), "device", "No password was sent");
	static const uint32_t lacks[] = { 0x20000000, 0x40000000, 0x80000, 0x800000, 1, 0x10, 0x20 };
	for (size_t i = 0; i < sizeof lacks / sizeof *lacks; i++) {
		s = good(6);
		s.flags = 0x62888235 & ~lacks[i];
		begin(RDP_NLA);
		confirm(2);
		ends(talk_to(&s, 4096), "device", "old kind");
	}
	s = good(6);
	s.no_time = true;
	begin(RDP_NLA);
	confirm(2);
	ends(talk_to(&s, 4096), "device", "no time in it");
	static const struct { uint32_t e; const char *words; } t[] = { { 0xc000006d, "user name or password is wrong" }, { 0xc0000071, "expired" },
		{ 0xc0000234, "locked" }, { 0xc0001234, "0xc0001234" } };
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		s = good(6);
		s.error = t[i].e;
		begin(RDP_NLA);
		confirm(2);
		ends(talk_to(&s, 4096), "login", t[i].words);
	}
	/* the word after the login */
	s = good(6);
	begin(RDP_NLA);
	confirm(8);
	CHECK_INT(talk_to(&s, 4096), VNC_GO_ON);
	ends(feed((const uint8_t *)"\5\0\0\0", 4, 1), "login", "may not log in by Remote Desktop");
}

TEST(names_that_are_none)
{
	static char big[300];
	memset(big, 'x', 299);
	const struct login bad[] = { who("a\xff", "", "p"), who("a", "\xc3", "p"), who("a", "", "p\x80"), who(big, "", "p"), who("a", big, "p"), who("a", "", big) };
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
		struct server s = good(6);
		begin(RDP_NLA);
		l = bad[i];
		confirm(2);
		ends(talk_to(&s, 4096), "device", "too long, or has a letter that is none");
	}
	/* the longest that go */
	struct server s = good(6);
	begin(RDP_NLA);
	big[256] = 0;
	l = s.l = who(big, big, big);
	confirm(2);
	s.saidlen = 0;
	uint8_t o[4096];
	rdp_tls_up(&r, PUB, sizeof PUB);
	size_t n = serve(&s, r.to_dev.b, r.to_dev.n, o);
	r.to_dev.n = 0;
	CHECK_INT(feed(o, n, 4096), VNC_GO_ON);
	n = serve(&s, r.to_dev.b, r.to_dev.n, o);
	r.to_dev.n = 0;
	CHECK_INT(feed(o, n, 4096), VNC_OPEN);
	CHECK(r.to_dev.n > 1536);
}

TEST(the_request)
{
	/* always the same bytes, whoever asks */
	begin(RDP_NLA);
	rdp_begin(&r);
	CHECK(r.to_dev.n == 19 && memcmp(r.to_dev.b, "\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\x0b\0\0\0", 19) == 0);
	begin(RDP_TLS);
	rdp_begin(&r);
	CHECK(r.to_dev.b[15] == 1);

	begin(RDP_TLS);
	CHECK_INT(confirm(1), VNC_TLS);
	CHECK_INT(rdp_tls_up(&r, PUB, sizeof PUB), VNC_OPEN);
	CHECK(r.to_dev.n == 0 && r.to_brw.n == 19 && wiped());

	begin(RDP_NLA);
	ends(confirm(1), "weaker", "weaker");
	begin(RDP_NLA);
	ends(confirm(0), "refused", "old encryption");
	begin(RDP_NLA);
	ends(confirm(4), "device", "did not ask for");
	begin(RDP_TLS);
	ends(confirm(2), "device", "did not ask for");
	static const struct { const char *m; size_t n; const char *code, *words; } t[] = {
		{ "\3\0\0\x0b\6\xd0\0\0\0\0\0", 11, "refused", "old encryption" }, { "\3\0\0\x13\x0e\xd0\0\0\0\0\0\3\0\x08\0\2\0\0\0", 19, "refused", "old encryption" },
		{ "\3\0\0\x13\x0e\xd0\0\0\0\0\0\3\0\x08\0\5\0\0\0", 19, "weaker", "NLA" }, { "\3\0\0\x13\x0e\xd0\0\0\0\0\0\3\0\x08\0\6\0\0\0", 19, "refused", "smart card" },
		{ "HTTP/1.1 400 Bad", 16, "device", "not a Remote Desktop" }, { "RFB 003.008\n", 12, "device", "not a Remote Desktop" },
		{ "\3\0\xff\xff", 4, "device", "not a Remote Desktop" }, { "\3\0\0\4", 4, "device", "not a Remote Desktop" },
		{ "\3\0\0\x13\x0e\xd0\0\0\0\0\0\2\0\x08\0\1\0\0\0x", 20, "device", "before its TLS" },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		begin(RDP_TLS);
		rdp_begin(&r);
		r.to_dev.n = 0;
		ends(rdp_device(&r, (const uint8_t *)t[i].m, t[i].n), t[i].code, t[i].words);
	}
	begin(RDP_TLS);
	ends(rdp_device(&r, (const uint8_t *)"x", 1), "device", "does not know"); /* before it was asked */
}

TEST(a_look)
{
	static const struct { uint32_t selected; int version; const char *is; } t[] = { { 1, 0, "tls" }, { 2, 6, "nla" }, { 8, 5, "nla" }, { 8, 3, "nla-old" } };
	for (size_t i = 0; i < 4; i++) {
		struct server s = good(t[i].version);
		l = who("nobody-says-this", "nor-this", "never");
		rdp_start_look(&r, &RND);
		CHECK_INT(confirm(t[i].selected), VNC_TLS);
		CHECK_INT(talk_to(&s, 4096), VNC_LOOKED);
		CHECK(r.offers == 1u << rdp_sec_of(t[i].is));
		CHECK(alln < 100 && r.to_dev.n == 0);
	}
}

TEST(it_closes)
{
	struct server s = good(6);
	uint8_t o[4096];
	begin(RDP_NLA);
	confirm(2);
	rdp_tls_up(&r, PUB, sizeof PUB);
	size_t n = serve(&s, r.to_dev.b, r.to_dev.n, o);
	r.to_dev.n = 0;
	feed(o, n, 4096);
	CHECK(r.to_dev.n > 200);
	ends(rdp_closed(&r), "login", "most likely the user name or the password is wrong");
	begin(RDP_NLA);
	confirm(2);
	ends(rdp_closed(&r), "device", "closed the connection");
}

/* What the server says in its login, spoiled in every byte: refused or taken for what it is, never
 * a password to one that does not have the key. */
TEST(spoiled)
{
	uint8_t o[4096], c[4096];
	for (int part = 0; part < 2; part++) {
		size_t len = 1;
		for (size_t at = 0; at < len; at++)
			for (int x = 1; x < 256; x = x * 4 - 1) {
				struct server s = good(6);
				begin(RDP_NLA);
				confirm(2);
				rdp_tls_up(&r, PUB, sizeof PUB);
				size_t n = serve(&s, r.to_dev.b, r.to_dev.n, o);
				r.to_dev.n = 0;
				if (part) {
					feed(o, n, 4096);
					n = serve(&s, r.to_dev.b, r.to_dev.n, o);
					r.to_dev.n = 0;
				}
				len = n;
				memcpy(c, o, n);
				c[at] ^= (uint8_t)x;
				enum vnc_event e = feed(c, n, 4096);
				if (part)
					CHECK(e != VNC_OPEN);
				if (e == VNC_FAILED)
					CHECK(r.to_dev.n == 0 && wiped());
			}
	}
}

static uint32_t next_of(size_t n)
{
	static uint32_t x = 7;
	x = x * 1103515245 + 12345;
	return (x >> 16) % (uint32_t)n;
}
#define NEXT(n) next_of(n)

/* The same with several bytes changed, and cut off or followed by more. */
TEST(spoiled_at_random)
{
	static uint8_t o[4096], c[4200];
	for (int round = 0; round < 20000; round++) {
		struct server s = good(NEXT(2) ? 6 : 3);
		int part = (int)NEXT(3);
		begin(RDP_NLA_OLD);
		confirm(NEXT(2) ? 8 : 2);
		rdp_tls_up(&r, PUB, sizeof PUB);
		size_t n = serve(&s, r.to_dev.b, r.to_dev.n, o);
		r.to_dev.n = 0;
		if (part) {
			feed(o, n, 4096);
			n = serve(&s, r.to_dev.b, r.to_dev.n, o);
			r.to_dev.n = 0;
		}
		memset(c, 0x30, sizeof c);
		memcpy(c, o, n);
		size_t was = n;
		for (unsigned k = 1 + NEXT(4); k; k--)
			c[NEXT(NEXT(2) ? 12 : n)] = (uint8_t)NEXT(256);
		if (!NEXT(3))
			n = NEXT(sizeof c);
		enum vnc_event e = feed(c, n, 1 + NEXT(4200));
		CHECK(r.to_dev.n <= sizeof r.to_dev.b && r.to_brw.n <= sizeof r.to_brw.b);
		if (part && e == VNC_OPEN)
			CHECK(n >= was && memcmp(c, o, was) == 0); /* only the true proof */
		if (e == VNC_FAILED)
			CHECK(r.to_dev.n == 0 && wiped());
	}
}

/* --- the browser's side --- */

static void open_it(void)
{
	begin(RDP_TLS);
	confirm(1);
	rdp_tls_up(&r, PUB, sizeof PUB);
	r.to_brw.n = 0;
}

TEST(keys_and_mouse)
{
	static const struct { const char *m; size_t n; bool counts; } t[] = {
		{ "\x04\x04\x00\x1e", 4, true }, { "\x04\x09\x20\0\x08\1\0\1\0", 9, true }, { "\x04\x03\x60", 3, false }, /* a key, the mouse, the locks */
		{ "\x04\x80\x04\x60", 4, false }, { "\x08\x05\x60\x00\x1e", 5, true }, { "\0\x05\2\x60\x60", 5, false }, { "\0\x06\2\x60\0\x1e", 6, true },
		{ "\x04\x05\x80\x41\0", 5, true }, { "\x04\x07\xc0\0\0\0\0", 7, false }, { "\3\0\0\x0b\2\xf0\x80\x04\0\0\0", 11, false }, /* the viewer's own */
		{ "\x04\x04\xe0\x00", 4, false },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++)
		for (size_t piece = 1; piece <= t[i].n; piece++) {
			open_it();
			for (int twice = 0; twice < 2; twice++)
				for (size_t at = 0; at < t[i].n; at += piece)
					CHECK_INT(rdp_browser(&r, (const uint8_t *)t[i].m + at, t[i].n - at < piece ? t[i].n - at : piece), VNC_GO_ON);
			CHECK(r.activity == t[i].counts);
			/* all of it goes to the device as it is */
			CHECK(r.to_dev.n == 2 * t[i].n && memcmp(r.to_dev.b, t[i].m, t[i].n) == 0 && memcmp(r.to_dev.b + t[i].n, t[i].m, t[i].n) == 0);
		}
	open_it();
	CHECK_INT(rdp_browser(&r, (const uint8_t *)"\3\0\0\x07xyz\x04\x04\x00\x1e", 11), VNC_GO_ON);
	CHECK(r.activity);
}

TEST(lengths_that_make_no_sense)
{
	static const struct { const char *m; size_t n; } t[] = { { "\3\0\0\0", 4 }, { "\3\0\0\x06", 4 }, { "\x04\0", 2 }, { "\x04\x02", 2 }, { "\x04\x80\x03", 3 },
		{ "\1", 1 }, { "\2", 1 }, { "G", 1 }, { "\x84\x05", 2 } };
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		open_it();
		ends(rdp_browser(&r, (const uint8_t *)t[i].m, t[i].n), "browser", "does not know");
	}
	begin(RDP_NLA);
	ends(rdp_browser(&r, (const uint8_t *)"\3", 1), "browser", "does not know"); /* before it is open */
}

/* Whatever a browser sends: it goes on as it is, or the session ends. */
TEST(anything_from_the_browser)
{
	uint32_t x = 1;
	for (int round = 0; round < 3000; round++) {
		uint8_t m[1024];
		open_it();
		for (int k = 0; k < 8; k++) {
			for (size_t i = 0; i < sizeof m; i++) {
				x = x * 1103515245 + 12345;
				m[i] = (uint8_t)(x >> 16) & (round & 1 ? 0x0f : 0xff);
			}
			r.to_dev.n = 0;
			enum vnc_event e = rdp_browser(&r, m, sizeof m);
			CHECK(e == VNC_GO_ON ? r.to_dev.n == sizeof m && memcmp(r.to_dev.b, m, sizeof m) == 0 : e == VNC_FAILED && r.to_dev.n == 0);
			if (e == VNC_FAILED)
				break;
		}
	}
}
