/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * md5, radius, tacacs: the RFCs' vectors, the Go tests' ones, and answers damaged in every
 * byte: none of them may be believed.
 */
#include "t.h"

#include <stdint.h>

#include "md5.h"
#include "radius.h"
#include "tacacs.h"

#define B(s) ((struct bytes){(s), sizeof(s) - 1})

static size_t unhex(const char *h, uint8_t *out)
{
	size_t n = 0;
	for (; h[0] != '\0'; h += 2) {
		unsigned v;
		sscanf(h, "%2x", &v);
		out[n++] = (uint8_t)v;
	}
	return n;
}

static const char *hex16(const uint8_t *p)
{
	static char s[33];
	for (int i = 0; i < 16; i++)
		sprintf(s + 2 * i, "%02x", p[i]);
	return s;
}

/* RFC 1321 A.5, whole and byte by byte. */
TEST(md5_vectors)
{
	static const char *const v[][2] = {
		{"", "d41d8cd98f00b204e9800998ecf8427e"},
		{"a", "0cc175b9c0f1b6a831c399e269772661"},
		{"abc", "900150983cd24fb0d6963f7d28e17f72"},
		{"message digest", "f96b697d7cb7938d525a2f31aaf161d0"},
		{"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
		 "d174ab98d277d9f5a5611c2c9f419d9f"},
		{"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
		 "57edf4a22be3c955ac49da2e2107b67a"},
	};
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
		struct md5 m;
		uint8_t s[16];
		md5_init(&m);
		md5_add(&m, v[i][0], strlen(v[i][0]));
		md5_end(&m, s);
		CHECK_STR(hex16(s), v[i][1]);
		md5_init(&m);
		for (const char *p = v[i][0]; *p != '\0'; p++)
			md5_add(&m, p, 1);
		md5_end(&m, s);
		CHECK_STR(hex16(s), v[i][1]);
	}
}

/* RFC 2202 2. */
TEST(hmac_md5_vectors)
{
	uint8_t key[80], data[80], s[16];
	struct hmac_md5 h;
	memset(key, 0x0b, 16);
	hmac_md5_init(&h, key, 16);
	hmac_md5_add(&h, "Hi There", 8);
	hmac_md5_end(&h, s);
	CHECK_STR(hex16(s), "9294727a3638bb1c13f48ef8158bfc9d");
	hmac_md5_init(&h, "Jefe", 4);
	hmac_md5_add(&h, "what do ya want for nothing?", 28);
	hmac_md5_end(&h, s);
	CHECK_STR(hex16(s), "750c783e6ab0b503eaa86e310a5db738");
	memset(key, 0xaa, 80);
	memset(data, 0xdd, 50);
	hmac_md5_init(&h, key, 16);
	hmac_md5_add(&h, data, 50);
	hmac_md5_end(&h, s);
	CHECK_STR(hex16(s), "56be34521d144c88dbb8c733f0e8b3f6");
	hmac_md5_init(&h, key, 80);
	hmac_md5_add(&h, "Test Using Larger Than Block-Size Key - Hash Key First", 54);
	hmac_md5_end(&h, s);
	CHECK_STR(hex16(s), "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd");
}

/* RFC 2865 7.1 (radius_test.go's). */
TEST(hidden_password)
{
	uint8_t ra[16], out[144];
	unhex("0f403f9473978057bd83d5cb98f4227a", ra);
	CHECK_INT(radius_hide(out, B("arctangent"), B("xyzzy5461"), ra), 16);
	CHECK_STR(hex16(out), "0dbe708d93d413ce3196e43f782a0aee");
	CHECK_INT(radius_hide(out, B(""), B("x"), ra), 16);
	CHECK_INT(radius_hide(out, B("sixteen bytes ok"), B("x"), ra), 16);
	CHECK_INT(radius_hide(out, B("seventeen bytes k"), B("x"), ra), 32);
}

static const uint8_t RA[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

/* The request, its fields in order, and its Message-Authenticator worked out apart. */
TEST(request)
{
	uint8_t q[RADIUS_REQ_MAX], z[RADIUS_REQ_MAX], s[16];
	size_t n = radius_request(q, B("k"), B("alice"), B("right"), B("10.0.0.5"), B("unit-7"), RA, 9);
	CHECK_INT(n, 20 + 7 + 18 + 8 + 10 + 18);
	CHECK(q[0] == 1 && q[1] == 9 && q[2] == 0 && q[3] == n && memcmp(q + 4, RA, 16) == 0);
	CHECK(memcmp(q + 20, "\1\7alice\2\x12", 9) == 0);
	CHECK(memcmp(q + 45, "\x20\10unit-7\x1f\12" "10.0.0.5\x50\x12", 20) == 0);
	memcpy(z, q, n);
	memset(z + n - 16, 0, 16);
	struct hmac_md5 h;
	hmac_md5_init(&h, "k", 1);
	hmac_md5_add(&h, z, n);
	hmac_md5_end(&h, s);
	CHECK(memcmp(s, q + n - 16, 16) == 0);
	/* the longest there is, and a byte more */
	static uint8_t big[300];
	memset(big, 'x', sizeof big);
	n = radius_request(q, B("k"), (struct bytes){big, 253}, (struct bytes){big, 128},
			   (struct bytes){big, 253}, (struct bytes){big, 300}, RA, 9);
	CHECK_INT(n, 933);
	CHECK_INT(radius_request(q, B("k"), (struct bytes){big, 254}, B(""), B(""), B(""), RA, 9), 0);
	CHECK_INT(radius_request(q, B("k"), B(""), (struct bytes){big, 129}, B(""), B(""), RA, 9), 0);
	CHECK_INT(radius_request(q, B("k"), B(""), B(""), (struct bytes){big, 254}, B(""), RA, 9), 0);
}

/* A server's answer: code, attributes a (al bytes), signed or not; its length. */
static size_t reply(uint8_t *r, int code, const uint8_t *q, const void *a, size_t al, bool sign,
		    const char *secret)
{
	size_t n = 20;
	memset(r, 0, 20);
	r[0] = (uint8_t)code;
	r[1] = q[1];
	memcpy(r + 4, q + 4, 16);
	if (al > 0)
		memcpy(r + n, a, al);
	n += al;
	size_t ma = n + 2;
	if (sign) {
		r[n] = 80;
		r[n + 1] = 18;
		memset(r + n + 2, 0, 16);
		n += 18;
	}
	r[2] = (uint8_t)(n >> 8);
	r[3] = (uint8_t)n;
	uint8_t s[16];
	if (sign) {
		struct hmac_md5 h;
		hmac_md5_init(&h, secret, strlen(secret));
		hmac_md5_add(&h, r, n);
		hmac_md5_end(&h, s);
		memcpy(r + ma, s, 16);
	}
	struct md5 m;
	md5_init(&m);
	md5_add(&m, r, n);
	md5_add(&m, secret, strlen(secret));
	md5_end(&m, s);
	memcpy(r + 4, s, 16);
	return n;
}

TEST(answers)
{
	uint8_t q[RADIUS_REQ_MAX], r[RADIUS_RESP_MAX + 1];
	struct bytes msg, k = B("s3cret");
	radius_request(q, k, B("alice"), B("right"), B(""), B("u"), RA, 77);
	static const char hello[] = "\x12\7hello";
	size_t n = reply(r, 2, q, hello, 7, true, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, true, &msg), RADIUS_YES);
	CHECK(msg.n == 5 && memcmp(msg.p, "hello", 5) == 0);
	CHECK_INT(radius_answer(r, n, q, B("other"), true, &msg), RADIUS_NOT);
	CHECK_INT(msg.n, 0);
	/* any byte changed, any byte cut or added: not believed */
	for (size_t i = 0; i < n; i++)
		for (int bit = 0; bit < 8; bit++) {
			uint8_t d[64];
			memcpy(d, r, n);
			d[i] ^= (uint8_t)(1 << bit);
			CHECK_INT(radius_answer(d, n, q, k, true, &msg), RADIUS_NOT);
			CHECK_INT(radius_answer(d, n, q, k, false, &msg), RADIUS_NOT);
		}
	for (size_t i = 0; i < n; i++)
		CHECK_INT(radius_answer(r, i, q, k, false, &msg), RADIUS_NOT);
	CHECK_INT(radius_answer(r, n + 1, q, k, false, &msg), RADIUS_NOT);
	/* for another request */
	uint8_t q2[RADIUS_REQ_MAX];
	uint8_t ra2[16] = {9};
	radius_request(q2, k, B("alice"), B("right"), B(""), B("u"), ra2, 77);
	CHECK_INT(radius_answer(r, n, q2, k, true, &msg), RADIUS_NOT);
	/* no, a challenge, another code */
	n = reply(r, 3, q, NULL, 0, true, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, true, &msg), RADIUS_NO);
	n = reply(r, 11, q, NULL, 0, true, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, true, &msg), RADIUS_NO);
	n = reply(r, 5, q, NULL, 0, true, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, true, &msg), RADIUS_ODD);
	/* unsigned: only where that is allowed */
	n = reply(r, 2, q, NULL, 0, false, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, true, &msg), RADIUS_UNSIGNED);
	CHECK_INT(radius_answer(r, n, q, k, false, &msg), RADIUS_YES);
	/* a Message-Authenticator that is wrong or short under a right Response Authenticator */
	static const char wrong[] = "\x50\x12xxxxxxxxxxxxxxxx", shorter[] = "\x50\4xx";
	n = reply(r, 2, q, wrong, 18, false, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, false, &msg), RADIUS_NOT);
	n = reply(r, 2, q, shorter, 4, false, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, false, &msg), RADIUS_NOT);
	/* attributes of no length, of one, past the end */
	n = reply(r, 2, q, "\x12\0", 2, false, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, false, &msg), RADIUS_NOT);
	n = reply(r, 2, q, "\x12\1", 2, false, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, false, &msg), RADIUS_NOT);
	n = reply(r, 2, q, "\x12\3", 2, false, "s3cret");
	CHECK_INT(radius_answer(r, n, q, k, false, &msg), RADIUS_NOT);
}

static const uint8_t SESS[4] = {0xde, 0xad, 0xbe, 0xef};

TEST(tacacs_question)
{
	uint8_t p[TACACS_START_MAX], big[256] = {0};
	size_t n = tacacs_start(p, SESS, B(""), true, B("alice"), B("right"), B("10.0.0.5"));
	CHECK_INT(n, 12 + 8 + 5 + 3 + 8 + 5);
	CHECK(memcmp(p, "\xc1\1\1\1\xde\xad\xbe\xef\0\0\0\x1d\1\1\2\1\5\3\10\5alicessh10.0.0.5right", n) == 0);
	n = tacacs_start(p, SESS, B("k3y"), false, B("alice"), B("right"), B("10.0.0.5"));
	CHECK(p[3] == 0 && memcmp(p + 12, "\1\1\2\1", 4) != 0);
	/* the pad's first block, from RFC 8907 4.5 */
	struct md5 m;
	uint8_t s[16];
	md5_init(&m);
	md5_add(&m, "\xde\xad\xbe\xefk3y\xc1\1", 9);
	md5_end(&m, s);
	CHECK((s[0] ^ 1) == p[12] && (s[15] ^ 'h') == p[27]);
	tacacs_pad(p + 12, n - 12, SESS, B("k3y"), 0xc1, 1);
	CHECK(memcmp(p + 12, "\1\1\2\1\5\3\10\5alicessh10.0.0.5right", 29) == 0);
	struct bytes l255 = {big, 255}, l256 = {big, 256};
	CHECK_INT(tacacs_start(p, SESS, B("k"), false, l255, l255, l255), TACACS_START_MAX);
	CHECK_INT(tacacs_start(p, SESS, B("k"), false, l256, B(""), B("")), 0);
	CHECK_INT(tacacs_start(p, SESS, B("k"), false, B(""), l256, B("")), 0);
	CHECK_INT(tacacs_start(p, SESS, B("k"), false, B(""), B(""), l256), 0);
}

TEST(tacacs_replies)
{
	uint8_t h[12] = {0xc1, 1, 2, 0, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 9}, b[16];
	struct bytes msg;
	int st;
	CHECK_INT(tacacs_reply_len(h, SESS), 9);
	static const struct {
		int at, v;
	} bad[] = {{0, 0xb1}, {1, 2}, {2, 1}, {2, 4}, {4, 0}, {7, 0}, {8, 1}, {9, 2}, {11, 5}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		uint8_t d[12];
		memcpy(d, h, 12);
		d[bad[i].at] = (uint8_t)bad[i].v;
		CHECK_INT(tacacs_reply_len(d, SESS), 0);
	}
	uint8_t most[12] = {0xc0, 1, 2, 0, 0xde, 0xad, 0xbe, 0xef, 0, 1, 0, 0};
	CHECK_INT(tacacs_reply_len(most, SESS), 65536);
	most[11] = 1;
	CHECK_INT(tacacs_reply_len(most, SESS), 0);

	static const struct {
		int status;
		enum tacacs_answer want;
	} t[] = {{1, TACACS_YES}, {2, TACACS_NO}, {3, TACACS_MORE}, {5, TACACS_MORE}, {7, TACACS_ERROR},
		 {0, TACACS_MORE}, {0x21, TACACS_MORE}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		const uint8_t body[9] = {(uint8_t)t[i].status, 0, 0, 2, 0, 1, 'h', 'i', 'd'};
		memcpy(b, body, 9);
		tacacs_pad(b, 9, SESS, B("k3y"), 0xc1, 2);
		CHECK_INT(tacacs_reply(h, b, 9, B("k3y"), false, &msg, &st), t[i].want);
		CHECK(st == t[i].status && msg.n == 2 && memcmp(msg.p, "hi", 2) == 0);
		/* inside TLS: in the clear, and flagged so */
		memcpy(b, body, 9);
		h[3] = 1;
		CHECK_INT(tacacs_reply(h, b, 9, B(""), true, &msg, &st), t[i].want);
		/* outside it a flagged one is not believed, whatever it says */
		memcpy(b, body, 9);
		CHECK_INT(tacacs_reply(h, b, 9, B("k3y"), false, &msg, &st), TACACS_CLEAR);
		h[3] = 0;
		CHECK_INT(tacacs_reply(h, b, 9, B(""), true, &msg, &st), TACACS_IN_TLS);
	}
	/* lengths that do not add up; another key's answer */
	const uint8_t odd[9] = {1, 0, 0, 2, 0, 2, 'h', 'i', 'd'};
	memcpy(b, odd, 9);
	tacacs_pad(b, 9, SESS, B("k3y"), 0xc1, 2);
	CHECK_INT(tacacs_reply(h, b, 9, B("k3y"), false, &msg, &st), TACACS_NONSENSE);
	const uint8_t good[9] = {1, 0, 0, 2, 0, 1, 'h', 'i', 'd'};
	memcpy(b, good, 9);
	tacacs_pad(b, 9, SESS, B("nope"), 0xc1, 2);
	CHECK_INT(tacacs_reply(h, b, 9, B("k3y"), false, &msg, &st), TACACS_NONSENSE);
	CHECK_INT(tacacs_reply(h, b, 5, B("k3y"), false, &msg, &st), TACACS_NONSENSE);
}
