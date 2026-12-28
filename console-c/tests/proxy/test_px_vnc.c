/* SPDX-License-Identifier: GPL-2.0-only */
#include "t.h"
#include "des.h"
#include "secret.h"
#include "vnc.h"

static struct vnc v;
static struct login l;

static void start(enum vnc_sec s, enum access a, bool view)
{
	CHECK_INT(login_read(&l, "{\"user\":\"op\",\"password\":\"Vnc-Pass\"}", 35), 0);
	vnc_start(&v, s, a, view, &l);
}

static enum vnc_event dev(const void *p, size_t n)
{
	v.to_dev.n = v.to_brw.n = 0;
	return vnc_device(&v, p, n);
}
#define DEV(s) dev(s, sizeof(s) - 1)

static bool sent(const struct vnc_out *o, const void *p, size_t n)
{
	return o->n == n && memcmp(o->b, p, n) == 0;
}
#define SENT(s) sent(&v.to_dev, s, sizeof(s) - 1)
#define TOLD(s) sent(&v.to_brw, s, sizeof(s) - 1)

static enum vnc_event brw(const void *p, size_t n, int64_t now)
{
	v.to_dev.n = v.to_brw.n = 0;
	return vnc_browser(&v, p, n, now);
}
#define BRW(s) brw(s, sizeof(s) - 1, 1000)

/* A session whose browser has started. */
static void opened(enum access a, bool view)
{
	start(SEC_NONE, a, view);
	DEV("RFB 003.008\n");
	DEV("\1\1");
	CHECK_INT(DEV("\0\0\0\0"), VNC_OPEN);
	CHECK(TOLD("RFB 003.008\n"));
	BRW("RFB 003.008\n");
	CHECK(TOLD("\1\1"));
	BRW("\1");
	CHECK(TOLD("\0\0\0\0"));
	CHECK(!vnc_screen(&v));
	CHECK_INT(BRW("\0"), VNC_GO_ON);
	CHECK(SENT("\1")); /* shared, though the browser said 0 */
	CHECK(vnc_screen(&v));
}

TEST(des_and_the_answer)
{
	uint8_t out[16];
	des_block((const uint8_t *)"\x13\x34\x57\x79\x9b\xbc\xdf\xf1", (const uint8_t *)"\x01\x23\x45\x67\x89\xab\xcd\xef", out);
	CHECK(memcmp(out, "\x85\xe8\x13\x54\x0f\x0a\xb4\x05", 8) == 0);
	des_block((const uint8_t *)"\x0e\x32\x92\x32\xea\x6d\x0d\x73", (const uint8_t *)"\x87\x87\x87\x87\x87\x87\x87\x87", out);
	CHECK(memcmp(out, "\0\0\0\0\0\0\0\0", 8) == 0);
	uint8_t a[16], b[16];
	vnc_answer("12345678", 8, (const uint8_t *)"0123456789abcdef", a);
	vnc_answer("123456789", 9, (const uint8_t *)"0123456789abcdef", b); /* eight characters count */
	CHECK(memcmp(a, b, 16) == 0);
	vnc_answer("1234567", 7, (const uint8_t *)"0123456789abcdef", b);
	CHECK(memcmp(a, b, 16) != 0);
}

TEST(a_login_is_read)
{
	static const char good[] = "{\"user\":\"a\\u00e9\\ud83d\\ude00\\n\",\"domain\":\"\",\"password\":\"\\u003cx\\\\\"} ";
	CHECK_INT(login_read(&l, good, sizeof good - 1), 0);
	CHECK(l.given && l.userlen == 8 && memcmp(l.user, "a\xc3\xa9\xf0\x9f\x98\x80\n", 8) == 0);
	CHECK(l.passwordlen == 3 && memcmp(l.password, "<x\\", 3) == 0);
	for (size_t i = 0; i < sizeof good - 2; i++) /* cut anywhere */
		CHECK_INT(login_read(&l, good, i), -1);
	CHECK_INT(login_read(&l, "{}", 2), 0);
	CHECK(l.given && !l.passwordlen);
	static const char *bad[] = { "", "[]", "{\"user\":1}", "{\"user\":null}", "{\"x\":\"\"}", "{\"user\":\"\",\"user\":\"\"}", "{}{}", "{\"user\":\"\",}",
		"{\"user\":\"\\u0000\"}", "{\"user\":\"\\ud800\"}", "{\"user\":\"\\udc00\"}", "{\"user\":\"\\x\"}", "{\"stay\":true}", "{,}" };
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
		CHECK_INT(login_read(&l, bad[i], strlen(bad[i])), -1);
		CHECK(!l.given && !l.userlen);
	}
}

TEST(versions)
{
	static const struct { const char *said, *answer; } t[] = {
		{ "RFB 003.003\n", "RFB 003.003\n" }, { "RFB 003.006\n", "RFB 003.003\n" }, { "RFB 003.007\n", "RFB 003.007\n" },
		{ "RFB 003.008\n", "RFB 003.008\n" }, { "RFB 003.889\n", "RFB 003.008\n" }, { "RFB 005.000\n", "RFB 003.008\n" },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		start(SEC_VNC, ACCESS_USE, false);
		CHECK_INT(dev(t[i].said, 12), VNC_GO_ON);
		CHECK(sent(&v.to_dev, t[i].answer, 12));
	}
	static const char *bad[] = { "HTTP/1.1 200", "RFB 003.00x\n", "RFB 003.008\r", "SSH-2.0-Open" };
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
		start(SEC_VNC, ACCESS_USE, false);
		CHECK_INT(dev(bad[i], 12), VNC_FAILED);
		CHECK_STR(v.code, "device");
	}
}

#define CHALLENGE "0123456789abcdef"

TEST(the_vnc_password)
{
	uint8_t want[16];
	vnc_answer("Vnc-Pass", 8, (const uint8_t *)CHALLENGE, want);
	/* 3.8, byte by byte */
	start(SEC_VNC, ACCESS_USE, false);
	static const char all[] = "RFB 003.008\n" "\2\2\1" CHALLENGE "\0\0\0\0";
	uint8_t got[64];
	size_t n = 0;
	enum vnc_event e = VNC_GO_ON;
	for (size_t i = 0; i < sizeof all - 1; i++) {
		CHECK_INT(e, VNC_GO_ON);
		e = dev(all + i, 1);
		memcpy(got + n, v.to_dev.b, v.to_dev.n);
		n += v.to_dev.n;
	}
	CHECK_INT(e, VNC_OPEN);
	CHECK(n == 12 + 1 + 16 && got[12] == 2 && memcmp(got + 13, want, 16) == 0);
	CHECK(!l.given && !l.passwordlen && !l.password[0]); /* gone */
	/* 3.3: the device chooses, nothing is answered but the challenge */
	start(SEC_VNC, ACCESS_USE, false);
	DEV("RFB 003.003\n");
	DEV("\0\0\0\2");
	CHECK_INT(v.to_dev.n, 0);
	DEV(CHALLENGE);
	CHECK(sent(&v.to_dev, want, 16));
	CHECK_INT(DEV("\0\0\0\1"), VNC_FAILED); /* no reason comes there */
	CHECK_STR(v.code, "login");
	CHECK_STR(v.text, "The device refused the login.");
	/* 3.8: with a reason, whose words are the device's */
	start(SEC_VNC, ACCESS_USE, false);
	DEV("RFB 003.008\n");
	DEV("\1\2");
	DEV(CHALLENGE);
	CHECK_INT(DEV("\0\0\0\1\0\0\0\7<b>\nno!"), VNC_FAILED);
	CHECK_STR(v.text, "The device refused the login. The device says: <b>?no!");
	/* a reason of 4 GB: the first of it is enough */
	start(SEC_VNC, ACCESS_USE, false);
	DEV("RFB 003.008\n");
	DEV("\1\2");
	DEV(CHALLENGE);
	CHECK_INT(DEV("\0\0\0\2\xff\xff\xff\xff"), VNC_GO_ON);
	char much[300];
	memset(much, 'x', sizeof much);
	CHECK_INT(dev(much, sizeof much), VNC_FAILED);
	CHECK(strlen(v.text) < 256 && strstr(v.text, "too many tries. The device says: xxx"));
}

TEST(no_login_at_all)
{
	start(SEC_NONE, ACCESS_USE, false);
	DEV("RFB 003.007\n");
	CHECK_INT(DEV("\1\1"), VNC_OPEN); /* 3.7 has no result */
	start(SEC_NONE, ACCESS_USE, false);
	DEV("RFB 003.003\n");
	CHECK_INT(DEV("\0\0\0\1"), VNC_OPEN);
	start(SEC_NONE, ACCESS_USE, false);
	DEV("RFB 003.008\n");
	CHECK_INT(DEV("\1\1"), VNC_GO_ON);
	CHECK(SENT("\1"));
	CHECK_INT(DEV("\0\0\0\0"), VNC_OPEN);
}

TEST(only_the_accepted_way)
{
	/* accepted with TLS, now without; accepted with a password, now none */
	static const struct { enum vnc_sec s; const char *types; size_t n; } t[] = {
		{ SEC_X509_PLAIN, "\2\1\2", 3 }, { SEC_VNC, "\1\1", 2 }, { SEC_NONE, "\1\2", 2 }, { SEC_VNC, "\1\x13", 2 }, { SEC_TLS_VNC, "\1\2", 2 },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		start(t[i].s, ACCESS_USE, false);
		DEV("RFB 003.008\n");
		CHECK_INT(dev(t[i].types, t[i].n), VNC_FAILED);
		CHECK_STR(v.code, "weaker");
		CHECK_INT(v.to_dev.n, 0);
		CHECK(!l.given);
	}
	start(SEC_X509_VNC, ACCESS_USE, false);
	DEV("RFB 003.008\n");
	DEV("\1\x13");
	DEV("\0\2");
	DEV("\0");
	CHECK_INT(DEV("\2\0\0\1\2\0\0\1\0"), VNC_FAILED); /* 258 and 256 */
	CHECK_STR(v.code, "weaker");
	CHECK_INT(v.to_dev.n, 0);
}

static void vencrypt(enum vnc_sec s, const char type[4])
{
	start(s, ACCESS_USE, false);
	DEV("RFB 003.008\n");
	CHECK_INT(DEV("\2\x13\2"), VNC_GO_ON);
	CHECK(SENT("\x13"));
	DEV("\0\2");
	CHECK(SENT("\0\2"));
	CHECK_INT(DEV("\0"), VNC_GO_ON);
	DEV("\7\0\0\1\1\0\0\1\2\0\0\1\3\0\0\1\4\0\0\1\5\0\0\1\6\0\0\1\0");
	CHECK(sent(&v.to_dev, type, 4));
}

TEST(with_tls)
{
	static const struct { enum vnc_sec s; const char *type; } t[] = {
		{ SEC_X509_PLAIN, "\0\0\1\6" }, { SEC_X509_VNC, "\0\0\1\5" }, { SEC_X509_NONE, "\0\0\1\4" },
		{ SEC_TLS_PLAIN, "\0\0\1\3" }, { SEC_TLS_VNC, "\0\0\1\2" }, { SEC_TLS_NONE, "\0\0\1\1" },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		vencrypt(t[i].s, t[i].type);
		CHECK_INT(DEV("\1"), VNC_TLS);
		CHECK_INT(v.to_dev.n, 0); /* nothing of a login before TLS */
		CHECK(l.given);
		CHECK_INT(vnc_tls_up(&v), VNC_GO_ON);
		if (t[i].s == SEC_X509_PLAIN || t[i].s == SEC_TLS_PLAIN)
			CHECK(SENT("\0\0\0\2\0\0\0\10opVnc-Pass"));
		else
			CHECK_INT(v.to_dev.n, 0);
		if (t[i].s == SEC_X509_VNC || t[i].s == SEC_TLS_VNC)
			DEV(CHALLENGE);
		CHECK(!l.given);
		CHECK_INT(DEV("\0\0\0\0"), VNC_OPEN);
	}
	/* bytes in the clear just where TLS begins: put there by somebody on the path */
	vencrypt(SEC_TLS_VNC, "\0\0\1\2");
	CHECK_INT(DEV("\1x"), VNC_FAILED);
	vencrypt(SEC_TLS_VNC, "\0\0\1\2");
	DEV("\1");
	CHECK_INT(DEV("x"), VNC_FAILED);
	vencrypt(SEC_TLS_VNC, "\0\0\1\2");
	CHECK_INT(DEV("\0"), VNC_FAILED);
}

TEST(the_look)
{
	vnc_start_look(&v);
	DEV("RFB 003.008\n");
	CHECK_INT(DEV("\4\2\1\x1e\x71"), VNC_LOOKED);
	CHECK_INT(v.offers, 1 << SEC_VNC | 1 << SEC_NONE);
	CHECK_STR(v.others, "Apple's login, UltraVNC's Windows login");
	CHECK_INT(v.to_dev.n, 0); /* no login is begun */
	vnc_start_look(&v);
	DEV("RFB 003.008\n");
	DEV("\2\x13\2");
	DEV("\0\2");
	DEV("\0");
	CHECK_INT(DEV("\2\0\0\1\2\0\0\1\0"), VNC_LOOKED);
	CHECK_INT(v.offers, 1 << SEC_VNC | 1 << SEC_TLS_VNC);
	CHECK_INT(v.to_dev.n, 0);
	vnc_start_look(&v);
	DEV("RFB 003.008\n");
	DEV("\1\x13");
	DEV("\0\2");
	DEV("\0");
	CHECK_INT(DEV("\3\0\0\1\2\0\0\1\4\0\0\1\6"), VNC_GO_ON);
	CHECK(SENT("\0\0\1\6")); /* one with a certificate, to see it */
	CHECK_INT(DEV("\1"), VNC_TLS);
	CHECK_INT(vnc_tls_up(&v), VNC_LOOKED);
	CHECK_INT(v.to_dev.n, 0);
	vnc_start_look(&v);
	DEV("RFB 003.003\n");
	CHECK_INT(DEV("\0\0\0\2"), VNC_LOOKED);
	vnc_start_look(&v);
	DEV("RFB 003.008\n");
	CHECK_INT(DEV("\0\0\0\0\4busy"), VNC_FAILED);
	CHECK_STR(v.text, "This VNC server refuses the connection. The device says: busy");
}

TEST(before_the_login_the_browser_is_not_heard)
{
	start(SEC_VNC, ACCESS_USE, false);
	DEV("RFB 003.008\n");
	CHECK_INT(BRW("R"), VNC_FAILED);
	start(SEC_NONE, ACCESS_USE, false);
	DEV("RFB 003.007\n");
	DEV("\1\1");
	CHECK_INT(DEV("x"), VNC_FAILED); /* nor the device, before the browser's start */
}

/* What each right does with each message: P passed, D dropped, R rewritten, E ends. */
struct msg {
	int type;
	const char *bytes;
	size_t n;
	char watch, use, manage;
};
#define M(t, b, w, u, m) { t, b, sizeof(b) - 1, w, u, m }
static const struct msg table[] = {
	M(0, "\0\0\0\0\x20\x18\0\1\0\xff\0\xff\0\xff\x10\x08\0\0\0\0", 'P', 'P', 'P'),
	M(0, "\0\0\0\0\x18\x18\0\1\0\xff\0\xff\0\xff\x10\x08\0\0\0\0", 'E', 'E', 'E'),
	M(2, "\2\0\0\2\0\0\0\7\xff\xff\xfe\xc4", 'R', 'R', 'R'), /* tight, -316 */
	M(3, "\3\1\0\0\0\0\4\0\3\0", 'P', 'P', 'P'),
	M(4, "\4\1\0\0\0\0\0a", 'D', 'P', 'P'),
	M(5, "\5\1\0\1\0\2", 'D', 'P', 'P'),
	M(6, "\6\0\0\0\0\0\0\3abc", 'D', 'D', 'D'),
	M(6, "\6\0\0\0\xff\xff\xff\xfd" "abc", 'D', 'D', 'D'),
	M(6, "\6\0\0\0\0\x10\0\1", 'E', 'E', 'E'),
	M(6, "\6\0\0\0\x80\0\0\0", 'E', 'E', 'E'),
	M(250, "\xfa\0\1\2", 'D', 'D', 'P'),
	M(250, "\xfa\0\1\4", 'D', 'D', 'P'),
	M(250, "\xfa\0\1\5", 'E', 'E', 'E'),
	M(251, "\xfb\0\x10\0\x10\0\1\0\0\0\0\0\0\0\0\0\x10\0\x10\0\0\0\0\0", 'D', 'P', 'P'),
	M(251, "\xfb\0\x10\1\x10\0\1\0\0\0\0\0\0\0\0\0\x10\1\x10\0\0\0\0\0", 'E', 'E', 'E'),
	M(251, "\xfb\0\x10\0\x10\0\2\0", 'E', 'E', 'E'),
	M(255, "\xff\0\0\1\0\0\0a\0\0\0\x1e", 'D', 'P', 'P'),
	M(255, "\xff\1\0\0", 'E', 'E', 'E'),
};

TEST(the_table_of_messages)
{
	static const char next[] = "\3\0\0\1\0\2\0\3\0\4";
	for (size_t i = 0; i < sizeof table / sizeof *table; i++) {
		const struct msg *m = &table[i];
		const char how[] = { m->watch, m->use, m->manage };
		for (int a = ACCESS_WATCH; a <= ACCESS_MANAGE; a++) {
			for (size_t cut = 0; cut <= m->n; cut++) {
				opened((enum access)a, false);
				uint8_t got[64];
				size_t n = 0;
				enum vnc_event e = brw(m->bytes, cut, 1000);
				memcpy(got, v.to_dev.b, n = v.to_dev.n);
				if (e != VNC_FAILED)
					e = brw(m->bytes + cut, m->n - cut, 1000);
				if (how[a] == 'E') {
					CHECK_INT(e, VNC_FAILED);
					CHECK_STR(v.code, "browser");
					CHECK_INT(v.to_dev.n, 0);
					continue;
				}
				CHECK_INT(e, VNC_GO_ON);
				memcpy(got + n, v.to_dev.b, v.to_dev.n);
				n += v.to_dev.n;
				if (how[a] == 'D')
					CHECK_INT(n, 0);
				else if (how[a] == 'P')
					CHECK(n == m->n && memcmp(got, m->bytes, n) == 0);
				else
					CHECK(n == 8 && memcmp(got, "\2\0\0\1\0\0\0\7", 8) == 0);
				BRW(next); /* what follows a dropped one is whole */
				CHECK(SENT(next));
			}
		}
	}
	/* every other number ends the session */
	for (int t = 0; t < 256; t++) {
		if (t == 0 || (t >= 2 && t <= 6) || t == 250 || t == 251 || t == 255)
			continue;
		opened(ACCESS_MANAGE, false);
		CHECK_INT(brw(&(uint8_t){ (uint8_t)t }, 1, 0), VNC_FAILED);
	}
}

TEST(view_only_holds_for_all)
{
	opened(ACCESS_MANAGE, true);
	CHECK_INT(BRW("\4\1\0\0\0\0\0a" "\5\1\0\1\0\2" "\xfa\0\1\4"), VNC_GO_ON);
	CHECK_INT(v.to_dev.n, 0);
	CHECK_INT(v.power, 0);
	CHECK(v.activity);
	opened(ACCESS_MANAGE, false);
	BRW("\xfa\0\1\4");
	CHECK_INT(v.power, 4);
}

static int32_t enc_at(size_t i)
{
	const uint8_t *p = v.to_dev.b + 4 + 4 * i;
	return (int32_t)((uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]);
}

static size_t encs(const int32_t *e, size_t n, uint8_t *m)
{
	m[0] = 2, m[1] = 0, m[2] = 0, m[3] = (uint8_t)n;
	for (size_t i = 0; i < n; i++)
		for (int b = 0; b < 4; b++)
			m[4 + 4 * i + (size_t)b] = (uint8_t)((uint32_t)e[i] >> (24 - 8 * b));
	return 4 + 4 * n;
}

TEST(encodings)
{
	static const int32_t in[] = { 1, 50, 7, -309, -312, -313, -316, -259, (int32_t)0xc0a1e5ce, -26, -254, -239 };
	static const int32_t out[] = { 1, 7, -309, -26, -254, -239 };
	uint8_t m[4 + 4 * 65];
	for (int a = ACCESS_USE; a <= ACCESS_MANAGE; a++) {
		opened((enum access)a, false);
		brw(m, encs(in, 12, m), 0);
		size_t k = 0;
		for (size_t i = 0; i < 6; i++)
			if (out[i] != -309 || a == ACCESS_MANAGE)
				CHECK_INT(enc_at(k++), out[i]);
		CHECK_INT(v.to_dev.b[3], k);
		CHECK_INT(v.to_dev.n, 4 + 4 * k);
	}
	int32_t many[65] = { 0 };
	opened(ACCESS_USE, false);
	CHECK_INT(brw(m, encs(many, 64, m), 0), VNC_GO_ON);
	CHECK_INT(brw(m, encs(many, 65, m), 0), VNC_FAILED);
}

#define ASK "\3\1\0\0\0\0\4\0\3\0"

TEST(slow_pictures_get_smaller)
{
	static const int32_t in[] = { 7, -26, -254 };
	uint8_t m[64];
	opened(ACCESS_USE, false);
	brw(m, encs(in, 3, m), 0);
	int64_t now = 100;
	static const int want[] = { -29, -31, -32 }; /* quality 3, 1, 0 */
	for (int i = 0; i < 3; i++) {
		vnc_passed(&v, now, false);
		vnc_passed(&v, now += 1200, true);
		brw(ASK, 10, now += 10);
		CHECK_INT(v.to_dev.n, 16 + 10); /* the list goes before the next request */
		CHECK_INT(enc_at(1), want[i]);
		CHECK_INT(enc_at(2), 6 - 256);
	}
	vnc_passed(&v, now, false);
	vnc_passed(&v, now += 1200, true);
	brw(ASK, 10, now);
	CHECK_INT(v.to_dev.n, 10); /* no lower than that */
	/* quick ones: a step back after 10 s, not before */
	int64_t t0 = now;
	int back = 0;
	for (; now < t0 + 35000; now += 100) {
		vnc_passed(&v, now, false);
		brw(ASK, 10, now + 50);
		if (v.to_dev.n > 10) {
			CHECK(now + 50 >= t0 + 10000 * (back + 1));
			back++;
		}
	}
	CHECK_INT(back, 3);
	CHECK_INT(v.step, 0);
	/* a quiet screen is not a slow picture: a bell, a minute later a small change */
	vnc_passed(&v, now, false);
	vnc_passed(&v, now += 60000, false);
	brw(ASK, 10, now + 20);
	CHECK_INT(v.to_dev.n, 10);
}

/* Bytes that nobody would send, from both sides: no fault, never more than the places hold, and
 * nothing for the device that is not in the table. PX_FUZZ is the number of sessions. */
static uint32_t rnd = 1;
static uint32_t r(uint32_t n)
{
	rnd ^= rnd << 13, rnd ^= rnd >> 17, rnd ^= rnd << 5;
	return n ? rnd % n : rnd;
}

TEST(random_bytes)
{
	static const char *const said[] = { "RFB 003.008\n", "RFB 003.003\n", "RFB 003.007\n", "\1\x13", "\2\1\2", "\0\2", "\0", "\1", "\0\0\0\0", "\0\0\0\2",
		"\1\0\0\1\5", "\3\0\0\1\1\0\0\1\2\0\0\1\6", "0123456789abcdef", "\0\0\0\1\0\0\0\5hello" };
	static const size_t len[] = { 12, 12, 12, 2, 3, 2, 1, 1, 4, 4, 5, 13, 16, 13 };
	const char *many = getenv("PX_FUZZ");
	long sessions = many ? atol(many) : 20000;
	for (long i = 0; i < sessions; i++) {
		if (r(4) == 0)
			vnc_start_look(&v);
		else
			start((enum vnc_sec)r(SEC_N), (enum access)r(3), r(2));
		enum vnc_event e = VNC_GO_ON;
		for (int k = 0; k < 14 && e != VNC_FAILED && e != VNC_LOOKED; k++) {
			unsigned w = r(sizeof len / sizeof *len);
			uint8_t junk[40];
			for (size_t j = 0; j < sizeof junk; j++)
				junk[j] = (uint8_t)r(256);
			e = r(8) ? dev(said[w], len[w]) : dev(junk, r(sizeof junk));
			if (e == VNC_TLS)
				e = vnc_tls_up(&v);
			CHECK(v.to_dev.n <= sizeof v.to_dev.b);
		}
		opened((enum access)r(3), r(2));
		for (int k = 0; k < 20; k++) {
			uint8_t m[VNC_PIECE];
			size_t n = 0;
			while (n + 48 < sizeof m && r(6)) {
				const struct msg *t = &table[r(sizeof table / sizeof *table)];
				memcpy(m + n, t->bytes, t->n);
				if (!r(3))
					m[n + r((uint32_t)t->n)] = (uint8_t)r(256);
				n += t->n;
			}
			e = brw(m, n, k * 700);
			vnc_passed(&v, k * 700 + r(700), r(2));
			CHECK(v.to_dev.n <= sizeof v.to_dev.b);
			CHECK(e != VNC_FAILED || v.to_dev.n == 0);
			if (e == VNC_FAILED)
				break;
		}
	}
}
