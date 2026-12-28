/* SPDX-License-Identifier: GPL-2.0-only */
/* Random sessions with an iLO, a browser and a program that are mostly right and sometimes not: so
 * most get past the login, and many to the picture. What must hold at each end is checked here, the
 * rest by the sanitizers. 3 s in "make check"; IL_SECONDS and IL_SEED for more. */
#include "il.h"

#undef CHECK
#undef CHECK_INT
#define CHECK(x) do { if (!(x)) die(#x, __LINE__); } while (0)
#define CHECK_INT(a, b) CHECK((a) == (b))

#include <time.h>

static unsigned long long rng;
static unsigned long long run;
static unsigned pick(unsigned n)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return (unsigned)(rng >> 11) % n;
}
static bool rarely(void) { return pick(40) == 0; }

static void die(const char *what, int line)
{
	fprintf(stderr, "run %llu, line %d: %s\nstates: %s\n", run, line, what, G.st);
	abort();
}

/* Bytes in random pieces, now and then damaged. */
static void pieces(int c, const void *d, size_t n)
{
	unsigned char b[3000];
	if (n > sizeof b)
		n = sizeof b;
	memcpy(b, d, n);
	if (rarely() && n > 0)
		b[pick((unsigned)n)] = (unsigned char)pick(256);
	if (rarely())
		n = pick((unsigned)n + 1);
	for (size_t i = 0; i < n;) {
		size_t k = pick(3) == 0 ? 1 + pick(5) : n - i;
		if (k > n - i)
			k = n - i;
		il_bytes(c, b + i, k);
		i += k;
	}
}

static void answer(const char *head, const char *body)
{
	static const char *const status[] = {"200 OK", "200 OK", "200 OK", "200 OK", "200 OK", "200 OK", "403 No", "500 X", "204 N", "999"};
	char b[2500];
	const char *s = pick(8) ? "200 OK" : status[pick(10)];
	int n;
	switch (pick(6)) {
	case 0:
		n = snprintf(b, sizeof b, "HTTP/1.1 %s\r\n%sTransfer-Encoding: chunked\r\n\r\n%zx\r\n%s\r\n0\r\n\r\n", s, head, strlen(body), body);
		break;
	case 1:
		n = snprintf(b, sizeof b, "HTTP/1.1 %s\r\n%s\r\n%s", s, head, body);
		break;
	default:
		n = snprintf(b, sizeof b, "HTTP/1.1 %s\r\n%s%sContent-Length: %zu\r\n\r\n%s", s, head,
			     pick(4) ? "" : "Connection: close\r\n", strlen(body), body);
	}
	pieces(0, b, (size_t)n);
	if (pick(4) == 0 && G.up[0])
		il_closed(0);
}

static void frame(const void *d, size_t n)
{
	unsigned char f[600] = {0x82};
	size_t h = 2;
	if (rarely())
		f[0] = (unsigned char)pick(256);
	f[1] = (unsigned char)n;
	if (n > 125) {
		f[1] = 126;
		f[2] = (unsigned char)(n >> 8);
		f[3] = (unsigned char)n;
		h = 4;
	}
	memcpy(f + h, d, n);
	pieces(1, f, h + n);
}

static void upgrade(void)
{
	if (rarely()) {
		pieces(1, "HTTP/1.1 101 X\r\n\r\n", 18);
		return;
	}
	il_upgrade(rarely() ? "Sec-WebSocket-Extensions: x\r\n" : "");
}

static void browser(void)
{
	static const unsigned char len[6] = {1, 8, 9, 1, 1, 1};
	unsigned char m[12];
	for (size_t i = 0; i < sizeof m; i++)
		m[i] = pick(2) ? 0 : (unsigned char)pick(256);
	m[0] = (unsigned char)(rarely() ? pick(256) : 1 + pick(4));
	if (m[0] == 2 && !rarely())
		m[2] = m[4] = (unsigned char)pick(11);
	il_browser(m, rarely() ? pick(12) : len[m[0] < 5 ? m[0] : 5]);
}

/* One session; whether the picture ran. */
static bool session(void)
{
	static const char *const login[] = {
		LOGIN_OK, LOGIN_OK, LOGIN_OK, LOGIN_OK, "{\"session_key\":\"" SK "\",\"remote_cons_priv\":0}",
		"{\"x\":[1.5e3,{\"y\":\"\\u00fc\"}],\"session_key\":\"" SK "\"}", "{\"session_key\":\"a\\nb\"}", "[]"};
	static const char *const rc[] = {RC(""), RC(""), RC("ENCRYPT_KEY"), RC("ENCRYPT_KEY;ENCRYPT_VMKEY"), "{}", "{\"enc_key\":1,\"optional_features\":\"ENCRYPT_KEY\"}"};
	ilo4_cfg c = il_cfg();
	uint32_t now = 1000;
	bool ran;
	c.seize = pick(2) != 0;
	c.view_only = pick(4) == 0;
	il_start(c);
	il_random_fails = 0;
	for (int step = 0; step < 60 && !S.dead; step++) {
		il_random_fails = pick(300) == 0;
		if (pick(60) == 0)
			il_end();
		else if (pick(200) == 0)
			il_stop();
		else if (pick(6) == 0)
			browser();
		else if (pick(6) == 0)
			il_time(now += pick(200) == 0 ? 50000 : pick(300));
		else if (pick(80) == 0)
			il_closed((int)pick(2));
		else if (pick(80) == 0 && S.conn[0] != 1 && S.conn[1] != 1)
			ev(ILO4_EV_OPEN, (int)pick(2), NULL, 0, 0); /* one that nobody waits for */
		else if ((G.due[0] || G.due[1]) && pick(3))
			il_settle();
		else if (S.conn[1] == 1 && pick(10))
			il_open(1);
		else if (S.conn[0] == 1 && pick(10))
			il_open(0);
		else if (S.conn[1] == 2) {
			unsigned char b[300];
			size_t n = 1 + pick(sizeof b);
			static const char st[] = "RRRRRRRRWSSSYQXZ";
			for (size_t i = 0; i < n; i++)
				b[i] = (unsigned char)pick(256);
			if (!sent(1, "GET /wss"))
				continue;
			if (S.kvm_st == 0)
				upgrade();
			else if (S.kvm_st == 1)
				frame("P", 1);
			else if (S.kvm_st < 4)
				frame(st + pick(sizeof st - 1), 1);
			else if (S.kvm_st == 4)
				frame(rarely() ? HEAD1 : HEAD0, 7);
			else if (pick(4) == 0)
				il_frame(0x89, b, n % 126);
			else
				frame(b, n);
		} else if (S.conn[0] == 2) {
			if (sent(0, "\"logout\""))
				answer("", "");
			else if (sent(0, "rc_info"))
				answer("", rc[pick(6)]);
			else
				answer(SET_COOKIE, login[pick(8)]);
		}
	}
	il_random_fails = 0;
	ran = strstr(G.st, "[ready]") != NULL;
	/* whatever happened: it comes to an end by itself */
	for (int i = 0; i < 8 && !S.dead; i++) {
		il_end();
		if (pick(2))
			il_settle();
		il_time(now += 5000);
	}
	CHECK(S.dead && G.final == 1 && !G.late && !G.unasked);
	/* every connection was closed by one of the two */
	CHECK(!G.up[0] && !G.up[1]);
	if (G.tn[0] < sizeof G.tx[0] - 400 && G.tn[1] < sizeof G.tx[1] - 400) {
		/* an iLO's session is logged out, refused, or owned up to */
		if (sent(0, "\"login\"") && !sent(0, "\"logout\"") && strstr(G.st, "[login refused]") == NULL)
			CHECK(strstr(G.st, "[ended, session may be left]") != NULL);
		/* what the console was sent: the request first, then never type 0, the power button */
		unsigned char p[sizeof G.tx[1]];
		size_t n = il_plain(il_frames_at(), p, sizeof p), i = 34;
		CHECK(n == 0 || (n >= 34 && p[0] == 1 && (p[1] & 0x3f) == 0x20));
		CHECK(ran || n <= 36); /* the seizing, and nothing else before the header */
		while (i < n) {
			size_t len = p[i] == 1 || p[i] == 2 ? 10 : p[i] == 5 || p[i] == 0x0b || p[i] == 0x0c || p[i] == 0x55 ? 2 : 0;
			CHECK(len != 0 && p[i + 1] == 0 && i + len <= n);
			CHECK(!(c.view_only && len == 10));
			CHECK(!(p[i] == 0x55 && !c.seize));
			i += len;
		}
	}
	CHECK(memmem(G.st, sizeof G.st, SK, 32) == NULL && memmem(G.st, sizeof G.st, PW, strlen(PW)) == NULL);
	for (size_t i = 0; i < sizeof S; i++)
		CHECK(((const unsigned char *)&S)[i] == 0 || i == offsetof(ilo4, phase) || i == offsetof(ilo4, dead));
	return ran;
}

TEST(sessions)
{
	const char *sec = getenv("IL_SECONDS"), *seed = getenv("IL_SEED");
	time_t end = time(NULL) + (sec ? atoi(sec) : 3);
	unsigned long long ready = 0;
	rng = seed ? strtoull(seed, NULL, 0) : 88172645463325252ull;
	while (time(NULL) < end) {
		run++;
		ready += session();
	}
	fprintf(stderr, "     %llu sessions, %llu with a picture\n", run, ready);
	if (ready * 20 < run)
		die("too few sessions get to the picture", __LINE__);
}
