/* SPDX-License-Identifier: GPL-2.0-only */
/* The iLO 4 session: from the login to the logout, and every way it can go wrong. The numbers I1 to
 * I9 are those of the review the mends come from. */
#include "il.h"

static const uint8_t KEY_A[8] = {1, 0x02, 4, 0, 0, 0, 0, 5};

/* ---- the way it should go ---- */

TEST(whole_session)
{
	CHECK_INT(il_start(il_cfg()), 0);
	CHECK_INT(G.opens[0], 1);
	CHECK_INT(G.tn[0], 0);
	il_open(0);
	CHECK(sent(0, "POST /json/login_session HTTP/1.1\r\nHost: ilo.example.com\r\n"));
	CHECK(sent(0, "OData-Version: 4.0\r\n"));
	CHECK(sent(0, "\r\n\r\n{\"method\":\"login\",\"user_login\":\"bob\",\"password\":\"" PW "\"}"));
	il_answer(0, "200 OK", SET_COOKIE, LOGIN_OK);
	CHECK(sent(0, "GET /json/rc_info HTTP/1.1\r\n"));
	CHECK(sent(0, "X-Auth-Token: " SK "\r\n"));
	CHECK(sent(0, "Cookie: sessionKey=" CK "\r\n"));
	il_rc(RC(""));
	CHECK_INT(G.closes[0], 1);
	CHECK_INT(G.opens[1], 1);
	CHECK_INT(G.tn[1], 0);
	il_open(1);
	CHECK(sent(1, "GET /wss/ircport HTTP/1.1\r\nHost: ilo.example.com\r\n"));
	CHECK(sent(1, "Cookie: sessionKey=" CK "\r\n"));
	CHECK(!sent(1, "Origin:"));
	size_t m = G.tn[1];
	il_upgrade("");
	CHECK_INT(G.tn[1], m);
	il_kvm("P", 1);
	CHECK(il_sent_is(m, "\x01\x20" SK, 34));
	il_kvm("R", 1);
	CHECK_STR(G.st, "");
	CHECK_INT(G.brn, 0);
	il_kvm(HEAD0, sizeof HEAD0);
	CHECK_STR(G.st, "[ready]");
	CHECK_INT(G.brn, 7);
	il_kvm("picture", 7);
	CHECK(G.brn == 14 && memcmp(G.br + 7, "picture", 7) == 0);
	m = G.tn[1];
	il_browser(KEY_A, 8);
	SENT(m, 1, 0, 2, 0, 4, 0, 0, 0, 0, 5);
	m = G.tn[1];
	BROWSER(2, 0xb8, 0x0b, 1, 0, 0xff, 2, 3, 0x88);
	SENT(m, 2, 0, 0xb8, 0x0b, 1, 0, 0x81, 2, 3, 0x88);
	m = G.tn[1];
	BROWSER(2, 0, 0, 0xb8, 0x0b, 0x80, 0x7f, 0, 0); /* -128 is held to -127 */
	SENT(m, 2, 0, 0, 0, 0xb8, 0x0b, 0xff, 0x7f, 0, 0);
	m = G.tn[1];
	BROWSER(3);
	BROWSER(4);
	SENT(m, 5, 0, 0x0c, 0);
	m = G.tn[1];
	il_end();
	SENT(m, 0x0b, 0);
	CHECK_INT(G.closes[1], 1);
	il_logout("200 OK");
	CHECK_STR(G.st, "[ready][ended]");
	CHECK(!G.unasked && !G.late);
	CHECK_INT(G.opens[0], 2);
}

TEST(settings_in_the_handshake)
{
	ilo4_cfg c = il_cfg();
	strcpy(c.ws_path, "/other");
	strcpy(c.origin, "https://ilo.example.com");
	strcpy(c.subprotocol, "bin");
	c.https_port = 8443;
	il_start(c);
	il_login();
	il_rc(RC(""));
	il_open(1);
	CHECK(sent(1, "GET /other HTTP/1.1\r\nHost: ilo.example.com:8443\r\n"));
	CHECK(sent(1, "\r\nOrigin: https://ilo.example.com\r\n"));
	CHECK(sent(1, "\r\nSec-WebSocket-Protocol: bin\r\n"));
	il_upgrade("");
	CHECK_STR(G.st, "[protocol error: websocket]");
	il_start(c);
	il_login();
	il_rc(RC(""));
	il_open(1);
	il_upgrade("Sec-WebSocket-Protocol: bin\r\n");
	CHECK_STR(G.st, "");
}

TEST(session_key_hidden_in_the_request)
{
	static const struct {
		const char *rc;
		int hi;
		bool hidden;
	} t[] = {{RC("ENCRYPT_KEY"), 0xa0, true},
		 {RC("ENCRYPT_KEY;ENCRYPT_VMKEY;ENCRYPT_CMD"), 0x60, true},
		 {RC("ENCRYPT_VMKEY"), 0x20, false},
		 {RC("XENCRYPT_KEY;ENCRYPT_KEYS"), 0x20, false}};
	for (size_t i = 0; i < 4; i++) {
		il_start(il_cfg());
		il_login();
		il_rc(t[i].rc);
		il_open(1);
		il_upgrade("");
		size_t m = G.tn[1];
		il_kvm("P", 1);
		unsigned char want[34] = {0x01, (unsigned char)t[i].hi};
		for (int k = 0; k < 32; k++)
			want[2 + k] = (unsigned char)(SK[k] ^ (t[i].hidden ? EH[k] : 0));
		CHECK(il_sent_is(m, want, 34));
	}
	il_start(il_cfg());
	il_login();
	il_rc("{\"enc_key\":\"a1b2\",\"optional_features\":\"ENCRYPT_KEY\"}");
	CHECK_STR(G.st, "[protocol error: json]");
}

/* ---- status bytes ---- */

TEST(status_bytes)
{
	static const struct {
		char c;
		const char *st;
	} t[] = {{'R', ""}, {'W', "[not licensed]"}, {'S', "[held]"}, {'Y', "[held]"}, {'Q', "[too many sessions]"},
		 {'X', "[too many sessions]"}, {'Z', "[protocol error: negotiation]"}, {0, "[protocol error: negotiation]"}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		il_start(il_cfg());
		il_status(t[i].c);
		CHECK_STR(G.st, t[i].st);
		unsigned char b[64];
		CHECK_INT(il_plain(il_frames_at(), b, sizeof b), 34); /* the request, and no seizing */
		if (i >= 2) {
			il_logout("200 OK");
			CHECK(strstr(G.st, "[ended]") != NULL);
		}
	}
	il_start(il_cfg());
	il_login();
	il_rc(RC(""));
	il_open(1);
	il_upgrade("");
	il_kvm("Q", 1);
	CHECK_STR(G.st, "[protocol error: negotiation]");
}

TEST(seizing)
{
	static const struct {
		char c;
		const char *st;
	} t[] = {{'R', "[ready]"}, {'W', "[not licensed][ready]"}, {'Q', "[held]"}, {'S', "[protocol error: negotiation]"}};
	for (size_t i = 0; i < 4; i++) {
		ilo4_cfg c = il_cfg();
		c.seize = 1;
		il_start(c);
		il_login();
		il_rc(RC(""));
		il_open(1);
		il_upgrade("");
		il_kvm("P", 1);
		size_t m = G.tn[1];
		il_kvm("S", 1);
		SENT(m, 0x55, 0);
		il_kvm(&t[i].c, 1);
		il_kvm(HEAD0, 7);
		CHECK_STR(G.st, t[i].st);
	}
}

/* ---- the header: nothing before it, and no cipher ---- */

TEST(header)
{
	int c = -1;
	CHECK_INT(ilo4_header(HEAD1, 7, &c), 1);
	CHECK_INT(c, 1);
	CHECK_INT(ilo4_header(HEAD0, 7, &c), 1);
	CHECK_INT(c, 0);
	for (size_t n = 0; n < 7; n++)
		CHECK_INT(ilo4_header(HEAD0, n, &c), 0);
	CHECK_INT(ilo4_header((const uint8_t *)"\0\0\0\0", 4, &c), -1);
	uint8_t ff[16];
	memset(ff, 0xff, sizeof ff);
	CHECK_INT(ilo4_header(ff, sizeof ff, &c), -1);
	/* another command first, 16: the bits 10111 00010000 0 */
	CHECK_INT(ilo4_header((const uint8_t[]){0x1d, 0x01, 0x00}, 3, &c), -1);
	/* 12 with 13's values */
	CHECK_INT(ilo4_header((const uint8_t[]){0x1d, 0x20, 0x40, 0xf0, 0x90, 0x61, 0xb4}, 7, &c), -1);
	/* 13 without its values: 10111 00001101 0 */
	CHECK_INT(ilo4_header((const uint8_t[]){0x1d, 0x16, 0x00}, 3, &c), -1);

	for (size_t cut = 1; cut < 7; cut++) {
		il_start(il_cfg());
		il_status('R');
		il_kvm(HEAD0, cut);
		CHECK_INT(G.brn, 0);
		il_kvm(HEAD0 + cut, 7 - cut);
		CHECK_STR(G.st, "[ready]");
		CHECK(G.brn == 7 && memcmp(G.br, HEAD0, 7) == 0);
	}
	il_start(il_cfg());
	il_status('R');
	size_t m = G.tn[1];
	il_kvm(HEAD1, 7);
	CHECK_STR(G.st, "[protocol error: cipher]");
	CHECK_INT(G.brn, 0);
	CHECK_INT(G.tn[1], m); /* not even the closing message: the iLO would decrypt it */
	il_start(il_cfg());
	il_status('R');
	il_kvm(ff, sizeof ff);
	CHECK_STR(G.st, "[protocol error: header]");
	CHECK_INT(G.brn, 0);
}

TEST(before_the_header) /* I6 */
{
	il_start(il_cfg());
	il_login();
	for (int i = 0; i < 100; i++) {
		BROWSER(2, 1, 0, 1, 0, 1, 1, 0, 0);
		il_browser(KEY_A, 8);
		BROWSER(3);
		BROWSER(4);
	}
	CHECK_STR(G.st, "");
	il_rc(RC(""));
	il_open(1);
	il_upgrade("");
	il_kvm("P", 1);
	size_t m = G.tn[1];
	il_kvm("R", 1);
	il_browser(KEY_A, 8);
	il_kvm(HEAD0, 7);
	SENT(m, 5, 0); /* the refresh, once; no key from before */
}

/* ---- the browser ---- */

TEST(browser_messages)
{
	static const struct {
		uint8_t b[10];
		size_t n;
	} bad[] = {{{0}, 1}, {{5}, 1}, {{0xff}, 1}, {{1, 0, 4, 0, 0, 0, 0}, 7}, {{1, 0, 4, 0, 0, 0, 0, 0, 0}, 9},
		   {{2, 0xb9, 0x0b, 0, 0, 0, 0, 0, 0}, 9}, {{2, 0, 0, 0xb9, 0x0b, 0, 0, 0, 0}, 9},
		   {{2, 0, 0, 0, 0, 0, 0, 0}, 8}, {{3, 3}, 2}, {{4, 0}, 2}, {{3}, 0}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		il_running(il_cfg());
		size_t m = G.tn[1];
		il_browser(bad[i].b, bad[i].n);
		CHECK_STR(G.st, "[ready][protocol error: browser]");
		SENT(m, 0x0b, 0);
	}
}

TEST(view_only)
{
	ilo4_cfg c = il_cfg();
	c.view_only = 1;
	il_running(c);
	size_t m = G.tn[1];
	il_browser(KEY_A, 8);
	BROWSER(2, 1, 0, 1, 0, 1, 1, 1, 0);
	CHECK_INT(G.tn[1], m);
	BROWSER(3);
	BROWSER(4);
	SENT(m, 5, 0, 0x0c, 0);
}

/* Whatever the browser sends, the type field is one of ours: never 0, the power button. */
TEST(never_the_power_button)
{
	srand(5);
	for (int round = 0; round < 300; round++) {
		il_running(il_cfg());
		size_t m = G.tn[1];
		for (int i = 0; i < 40; i++) {
			uint8_t b[9] = {0};
			b[0] = (uint8_t)(1 + rand() % 4);
			for (int k = 1; k < 9; k++)
				b[k] = rand() % 2 ? 0 : (uint8_t)rand();
			if (b[0] == 2)
				b[2] = b[4] = 0;
			il_browser(b, b[0] == 1 ? 8 : b[0] == 2 ? 9 : 1);
		}
		il_end();
		unsigned char p[2048];
		size_t n = il_plain(m, p, sizeof p), i = 0;
		while (i < n) {
			CHECK_INT(p[i + 1], 0);
			size_t len = p[i] == 1 || p[i] == 2 ? 10 : p[i] == 5 || p[i] == 0x0b || p[i] == 0x0c ? 2 : 0;
			REQUIRE(len != 0);
			i += len;
		}
		CHECK_INT(i, n);
	}
}

/* ---- the login ---- */

TEST(login_refused)
{
	il_start(il_cfg());
	il_open(0);
	il_answer(0, "403 Forbidden", "", "{\"message\":\"JS_ERR_NO_PRIV\"}");
	CHECK_STR(G.st, "[login refused][ended]");
	CHECK_INT(G.opens[0], 1);
	CHECK(!G.late);
}

TEST(the_right)
{
	static const struct {
		const char *v, *st;
	} t[] = {{"0", "[no right]"}, {"false", "[no right]"}, {"1", ""}, {"true", ""}, {"null", ""}, {"\"x\"", "[protocol error: json]"}};
	for (size_t i = 0; i < 6; i++) {
		char b[200];
		snprintf(b, sizeof b, "{\"session_key\":\"" SK "\",\"remote_cons_priv\":%s}", t[i].v);
		il_start(il_cfg());
		il_open(0);
		il_answer(0, "200 OK", SET_COOKIE, b);
		CHECK_STR(G.st, t[i].st);
		if (t[i].st[0] != '\0')
			il_logout("200 OK");
	}
}

TEST(names_nobody_reads) /* I2 */
{
	static const char *const more[] = {
		"\"user_name\":\"J\\u00fcrg \\ud83d\\ude00\"", "\"x\":1.5e3", "\"x\":[{\"y\":[true,false,-0.1]}]",
		"\"x\":12345678901234567890",
		"\"a_name_of_more_than_sixty_three_letters_is_no_reason_to_leave_a_session\":0"};
	for (size_t i = 0; i < 5; i++) {
		char b[400];
		snprintf(b, sizeof b, "{%s,\"session_key\":\"" SK "\",\"remote_cons_priv\":1}", more[i]);
		il_start(il_cfg());
		il_open(0);
		il_answer(0, "200 OK", SET_COOKIE, b);
		CHECK_STR(G.st, "");
		CHECK(sent(0, "GET /json/rc_info"));
	}
}

TEST(login_answers_that_cannot_be_used) /* I1, I7 */
{
	static const char *const bad[] = {
		"", "{", "[]", "{\"session_key\":\"\"}", "{\"session_key\":7}", "{\"a\":1}", "{\"session_key\":\"" SK "0\"}",
		"{\"session_key\":\"a\\r\\nX-Evil: 1\"}", "{\"session_key\":\"a b\"}", "{\"session_key\":\"a\\u0000b\"}",
		"{\"session_key\":\"" SK "\",\"session_key\":\"" SK "\"}", "{\"session_key\":\"" SK "\"} x"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		il_start(il_cfg());
		il_open(0);
		il_answer(0, "200 OK", SET_COOKIE, bad[i]);
		CHECK_STR(G.st, "[protocol error: json][ended, session may be left]");
	}
}

TEST(cut_off_after_the_login_was_sent) /* I1 */
{
	il_start(il_cfg());
	il_end();
	CHECK_STR(G.st, "[ended]"); /* nothing was sent */
	il_start(il_cfg());
	il_closed(0);
	CHECK_STR(G.st, "[protocol error: connection lost][ended]");
	il_start(il_cfg());
	il_open(0);
	il_end();
	CHECK_STR(G.st, "[ended, session may be left]");
	il_start(il_cfg());
	il_open(0);
	il_closed(0);
	CHECK_STR(G.st, "[protocol error: connection lost][ended, session may be left]");
	il_start(il_cfg());
	il_open(0);
	il_answer(0, "500 Oops", "", "");
	CHECK_STR(G.st, "[protocol error: http][ended, session may be left]");
}

TEST(answer_that_ends_with_the_connection) /* I1 */
{
	il_start(il_cfg());
	il_open(0);
	il_text(0, "HTTP/1.1 200 OK\r\n" SET_COOKIE "\r\n" LOGIN_OK);
	CHECK_STR(G.st, "");
	il_closed(0);
	CHECK_STR(G.st, "");
	CHECK_INT(G.opens[0], 2);
	il_open(0);
	CHECK(sent(0, "GET /json/rc_info"));
}

TEST(cookie) /* I7 */
{
	static const char *const head[] = {
		"X-Other: sessionKey=WRONG\r\n" SET_COOKIE, "Set-Cookie: xsessionKey=WRONG\r\n" SET_COOKIE,
		"Set-Cookie: sessionKey=; Path=/\r\n" SET_COOKIE, "set-cookie:  sessionKey=" CK "\r\n"};
	for (size_t i = 0; i < 4; i++) {
		il_start(il_cfg());
		il_open(0);
		il_answer(0, "200 OK", head[i], LOGIN_OK);
		CHECK(sent(0, "Cookie: sessionKey=" CK "\r\n"));
		CHECK(!sent(0, "WRONG"));
	}
	il_start(il_cfg());
	il_open(0);
	il_answer(0, "200 OK", "Set-Cookie: sessionKey=abc\nX-Evil: 1\r\n", LOGIN_OK);
	CHECK(!sent(0, "X-Evil"));
	/* one too long: logged out without it, and the iLO then refuses */
	char b[300] = "Set-Cookie: sessionKey=";
	memset(b + strlen(b), 'c', 200);
	strcat(b, "\r\n");
	il_start(il_cfg());
	il_open(0);
	il_answer(0, "200 OK", b, LOGIN_OK);
	CHECK_STR(G.st, "[protocol error: http]");
	il_logout("500 Error");
	CHECK_STR(G.st, "[protocol error: http][ended, session may be left]");
}

TEST(ilo_closes_after_an_answer) /* I3 */
{
	for (int said = 0; said < 2; said++) {
		il_start(il_cfg());
		il_open(0);
		il_answer(0, "200 OK", said ? SET_COOKIE "Connection: close\r\n" : SET_COOKIE, LOGIN_OK);
		if (said) {
			CHECK_INT(G.closes[0], 1);
			CHECK(!sent(0, "rc_info"));
		}
		size_t m = G.tn[0];
		il_closed(0);
		CHECK_STR(G.st, "");
		CHECK_INT(G.opens[0], 2);
		il_open(0);
		CHECK(memmem(G.tx[0] + m, G.tn[0] - m, "GET /json/rc_info", 17) != NULL);
		il_rc(RC(""));
		CHECK_INT(G.opens[1], 1);
	}
	/* but not for ever */
	il_start(il_cfg());
	il_login();
	il_closed(0);
	il_open(0);
	il_closed(0);
	CHECK_STR(G.st, "[protocol error: connection lost]");
	il_logout("200 OK");
	CHECK_STR(G.st, "[protocol error: connection lost][ended]");
	/* nor in the middle of an answer */
	il_start(il_cfg());
	il_login();
	il_text(0, "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{");
	il_closed(0);
	CHECK_STR(G.st, "[protocol error: connection lost]");
}

/* ---- time ---- */

/* Up to step k: 0 the connection opens, 1 the login, 2 rc_info, 3 the console's connection, 4 its
 * handshake, 5 its P, 6 its letter, 7 the seizing, 8 the header. */
static void to_step(int k)
{
	if (k >= 1)
		il_open(0);
	if (k >= 2)
		il_answer(0, "200 OK", SET_COOKIE, LOGIN_OK);
	if (k >= 3)
		il_rc(RC(""));
	if (k >= 4)
		il_open(1);
	if (k >= 5)
		il_upgrade("");
	if (k >= 6)
		il_kvm("P", 1);
	if (k >= 7)
		il_kvm("S", 1);
	if (k >= 8)
		il_kvm("R", 1);
}
static const char *const SLOW[9] = {"connection", "login", "settings", "connection", "console", "console", "console", "console", "picture"};

/* A starting server's iLO took 8 to more than 15 s for one answer. */
TEST(deadlines) /* I4 */
{
	for (int k = 0; k < 9; k++) {
		char want[200];
		ilo4_cfg c = il_cfg();
		c.seize = 1;
		il_start(c); /* at 1000 */
		il_time(5000);
		to_step(k); /* each step has its own time: k's begins at 5000, the first at 1000 */
		uint32_t t0 = k == 0 ? 1000 : 5000;
		il_time(t0 + 4999);
		CHECK_STR(G.st, "");
		il_time(t0 + 5000);
		snprintf(want, sizeof want, "[slow to answer: %s]", SLOW[k]);
		CHECK_STR(G.st, want);
		il_time(t0 + 39999);
		CHECK_STR(G.st, want); /* said once */
		il_time(t0 + 40000);
		if (k < 2) {
			strcat(want, k == 0 ? "[timed out][ended]" : "[timed out][ended, session may be left]");
			CHECK_STR(G.st, want);
			continue;
		}
		strcat(want, "[timed out]");
		il_time(t0 + 69999);
		CHECK_STR(G.st, want);
		il_time(t0 + 70000);
		strcat(want, "[ended, session may be left]");
		CHECK_STR(G.st, want);
		CHECK(!G.late);
	}
}

TEST(a_slow_ilo_gets_there)
{
	il_start(il_cfg());
	il_time(16000);
	il_open(0);
	il_time(31000);
	il_answer(0, "200 OK", SET_COOKIE, LOGIN_OK);
	il_closed(0); /* it closes after each answer */
	il_time(46000);
	il_open(0);
	il_time(61000);
	il_rc(RC(""));
	il_time(76000);
	il_open(1);
	il_time(91000);
	il_upgrade("");
	il_kvm("P", 1);
	il_kvm("R", 1);
	il_time(106000);
	il_kvm(HEAD0, 7);
	CHECK_STR(G.st, "[slow to answer: connection][slow to answer: login][slow to answer: connection][slow to answer: settings]"
			"[slow to answer: connection][slow to answer: console][slow to answer: picture][ready]");
	il_time(150999);
	CHECK(strstr(G.st, "silence") == NULL);
}

TEST(two_minutes_in_all)
{
	il_start(il_cfg()); /* at 1000 */
	il_time(36000);
	il_open(0);
	il_time(71000);
	il_answer(0, "200 OK", SET_COOKIE, LOGIN_OK);
	il_time(106000);
	il_rc(RC(""));
	il_time(120999);
	CHECK(strstr(G.st, "timed out") == NULL);
	il_time(121000);
	CHECK(strstr(G.st, "[timed out]") != NULL);
	il_logout("200 OK");
	CHECK(strstr(G.st, "[ended]") != NULL);
	/* an answer in drops is one answer */
	il_start(il_cfg());
	il_open(0);
	for (uint32_t t = 2000; t <= 41000; t += 1000) {
		CHECK(strstr(G.st, "timed out") == NULL);
		il_text(0, t == 2000 ? "HTTP/1.1 200 OK\r\nX: " : "x");
		il_time(t);
	}
	CHECK(strstr(G.st, "[timed out]") != NULL);
}

TEST(silence)
{
	il_running(il_cfg());
	il_time(30000);
	il_frame(0x89, "", 0);
	il_time(74999);
	CHECK_STR(G.st, "[ready]");
	il_time(75000);
	CHECK_STR(G.st, "[ready][protocol error: kvm silence]");
	/* the clock's numbers begin again at 0 */
	memset(&G, 0, sizeof G);
	ilo4_cfg c = il_cfg();
	CHECK_INT(ilo4_init(&S, &c, il_emit, NULL), 0);
	ilo4_start(&S, 0xffffff00u);
	il_status('R');
	il_kvm(HEAD0, 7);
	il_time(44000);
	CHECK_STR(G.st, "[ready]");
}

TEST(logout_that_hangs) /* I4 */
{
	static const char *const a[] = {"H", "HTTP/1.1 200 OK\r\n", "garbage\r\n\r\n"};
	for (size_t i = 0; i < 3; i++) {
		il_running(il_cfg());
		il_end();
		il_settle();
		il_open(0);
		il_text(0, a[i]);
		il_time(30999);
		CHECK_STR(G.st, i < 2 ? "[ready]" : "[ready][ended, session may be left]"); /* no HTTP: at once */
		il_time(31000);
		CHECK_STR(G.st, "[ready][ended, session may be left]");
		CHECK_INT(G.closes[0], 2);
	}
	/* the status says it all: no length, on a connection that stays open */
	il_running(il_cfg());
	il_end();
	il_settle();
	il_open(0);
	il_text(0, "HTTP/1.1 200 OK\r\n\r\n");
	CHECK_STR(G.st, "[ready][ended]");
	/* refused, and lost */
	for (int k = 0; k < 2; k++) {
		il_running(il_cfg());
		il_end();
		il_settle();
		if (k)
			il_open(0);
		il_closed(0);
		CHECK_STR(G.st, "[ready][ended, session may be left]");
	}
}

/* A unit that stops does not wait 30 s for a slow iLO. */
TEST(stop)
{
	for (int k = 0; k < 4; k++) {
		il_running(il_cfg());
		if (k >= 1)
			il_end();
		if (k >= 2)
			il_settle();
		if (k >= 3)
			il_open(0);
		il_time(11000);
		il_stop();
		il_stop(); /* said again, it does not begin anew */
		CHECK_STR(G.st, "[ready]");
		if (k == 0) { /* there is time for an iLO that answers */
			il_logout("200 OK");
			CHECK_STR(G.st, "[ready][ended]");
			continue;
		}
		il_time(12000);
		il_stop();
		il_time(13999);
		CHECK_STR(G.st, "[ready]");
		il_time(14000);
		CHECK_STR(G.st, "[ready][ended, session may be left]");
		CHECK_INT(G.opens[0], G.closes[0]);
		CHECK_INT(G.opens[1], G.closes[1]);
	}
	/* nor longer than it had */
	il_running(il_cfg());
	il_end();
	il_time(30000);
	il_stop();
	il_time(31000);
	CHECK_STR(G.st, "[ready][ended, session may be left]");
	il_start(il_cfg());
	il_stop();
	CHECK_STR(G.st, "[ended]");
}

/* ---- the end while something is on its way ---- */

TEST(end_while_the_console_opens) /* I5 */
{
	il_start(il_cfg());
	il_login();
	il_rc(RC(""));
	CHECK_INT(G.opens[1], 1);
	il_end();
	CHECK_INT(G.closes[1], 1);
	ev(ILO4_EV_OPEN, 1, NULL, 0, 0); /* it had opened before the program read our CLOSE */
	CHECK_INT(G.tn[1], 0);
	CHECK_INT(G.opens[0], 1);
	il_settle();
	il_open(0);
	il_text(1, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
	CHECK_STR(G.st, "");
	il_answer(0, "200 OK", "", "");
	CHECK_STR(G.st, "[ended]");
}

TEST(end_in_every_step)
{
	for (int k = 0; k < 9; k++) {
		il_start(il_cfg());
		if (k >= 1)
			il_open(0);
		if (k >= 2)
			il_answer(0, "200 OK", SET_COOKIE, LOGIN_OK);
		if (k >= 3)
			il_rc(RC(""));
		if (k >= 4)
			il_open(1);
		if (k >= 5)
			il_upgrade("");
		if (k >= 6)
			il_kvm("P", 1);
		if (k >= 7)
			il_kvm("R", 1);
		if (k >= 8)
			il_kvm(HEAD0, 7);
		il_end();
		il_end();
		if (k >= 2) {
			il_logout("200 OK");
			CHECK(sent(0, "Cookie: sessionKey=" CK "\r\nConnection: close"));
		}
		CHECK_INT(G.final, 1);
		CHECK_STR(strrchr(G.st, '['), k == 1 ? "[ended, session may be left]" : "[ended]");
		CHECK(!G.late && !G.unasked);
		/* every connection asked for has been closed */
		CHECK_INT(G.opens[0], G.closes[0]);
		CHECK_INT(G.opens[1], G.closes[1]);
	}
}

/* The page ends the session, then its socket closes and the program says END again. */
TEST(end_again_while_it_logs_out)
{
	for (int k = 0; k < 3; k++) {
		il_running(il_cfg());
		il_end();
		if (k == 0)
			il_end();
		il_settle();
		if (k == 1)
			il_end();
		il_open(0);
		if (k == 2)
			il_end();
		CHECK(sent(0, "\"logout\""));
		CHECK_STR(G.st, "[ready]");
		il_answer(0, "200 OK", "", "");
		CHECK_STR(G.st, "[ready][ended]");
	}
}

TEST(console_lost)
{
	il_running(il_cfg());
	il_closed(1);
	CHECK_STR(G.st, "[ready][protocol error: connection lost]");
	il_logout("200 OK");
	il_running(il_cfg());
	il_frame(0x88, "", 0);
	CHECK_STR(G.st, "[ready][protocol error: connection lost]");
	il_logout("403 X");
	CHECK_STR(G.st, "[ready][protocol error: connection lost][ended, session may be left]");
}

/* ---- WebSocket ---- */

TEST(handshake_checks)
{
	static const char *const bad[] = {
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 101 X\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
		"HTTP/1.1 101 X\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
		"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"};
	for (size_t i = 0; i < 4; i++) {
		il_start(il_cfg());
		il_login();
		il_rc(RC(""));
		il_open(1);
		if (i < 3)
			il_text(1, bad[i]);
		else
			il_upgrade("Sec-WebSocket-Extensions: permessage-deflate\r\n");
		CHECK_STR(G.st, "[protocol error: websocket]");
		il_logout("200 OK");
	}
}

TEST(ping_and_fragments)
{
	il_running(il_cfg());
	il_frame(0x02, "ab", 2);
	size_t m = G.tn[1];
	il_frame(0x89, "ping!", 5);
	REQUIRE(G.tn[1] == m + 11);
	CHECK_INT(G.tx[1][m], 0x8a);
	for (size_t i = 0; i < 5; i++)
		CHECK_INT(G.tx[1][m + 6 + i] ^ G.tx[1][m + 2 + i % 4], "ping!"[i]);
	il_frame(0x00, "cd", 2);
	il_frame(0x80, "ef", 2);
	CHECK(G.brn == 13 && memcmp(G.br + 7, "abcdef", 6) == 0);
	il_frame(0x82, "gh", 2);
	CHECK_STR(G.st, "[ready]");
	il_bytes(1, "\x82\x82" "1234ab", 8); /* a server does not mask */
	CHECK_STR(G.st, "[ready][protocol error: websocket]");
}

TEST(random_numbers) /* I8 */
{
	ilo4_cfg c = il_cfg();
	c.random = NULL;
	CHECK_INT(il_start(c), -1);
	il_running(il_cfg());
	size_t m = G.tn[1];
	BROWSER(3);
	BROWSER(3);
	CHECK(memcmp(G.tx[1] + m + 2, G.tx[1] + m + 10, 4) != 0);
	il_random_fails = 1;
	m = G.tn[1];
	BROWSER(3);
	CHECK_STR(G.st, "[ready][protocol error: random]");
	CHECK_INT(G.tn[1], m);
	il_random_fails = 0;
	il_logout("200 OK");
	il_start(il_cfg());
	il_login();
	il_rc(RC(""));
	il_random_fails = 1;
	il_open(1);
	CHECK_INT(G.tn[1], 0);
	CHECK_STR(G.st, "[protocol error: random]");
}

/* ---- settings ---- */

TEST(settings_refused) /* I7 */
{
	static const struct {
		int at;
		const char *v;
	} bad[] = {{0, ""}, {0, "h\r\nX-Evil: 1"}, {0, "a b"}, {0, "h/x"}, {0, "[::1]"}, {0, "h@x"}, {1, "x"}, {1, "/a b"},
		   {1, "/a\r\nX: 1"}, {1, "/\x7f"}, {2, "a b"}, {2, "https://x\n"}, {3, "a\r"}, {3, "a b"}, {4, ""},
		   {4, "a\r\nb"}, {4, "a\tb"}, {5, "p\nq"}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		ilo4_cfg c = il_cfg();
		char *f[6] = {c.host, c.ws_path, c.origin, c.subprotocol, c.user, c.password};
		strcpy(f[bad[i].at], bad[i].v);
		if (!CHECK_INT(il_start(c), -1))
			fprintf(stderr, "  (setting %d, case %zu)\n", bad[i].at, i);
	}
	ilo4_cfg c = il_cfg();
	memset(c.password, 'x', sizeof c.password); /* no NUL: it would be cut */
	CHECK_INT(il_start(c), -1);
	c = il_cfg();
	c.https_port = 65536;
	CHECK_INT(il_start(c), -1);
	c = il_cfg();
	strcpy(c.host, "2001:db8::1");
	CHECK_INT(il_start(c), 0);
	il_open(0);
	CHECK(sent(0, "Host: [2001:db8::1]\r\n"));
	c = il_cfg();
	strcpy(c.user, "a\"b\\c");
	strcpy(c.password, "J\xc3\xbcrg / \"x\"");
	CHECK_INT(il_start(c), 0);
	il_open(0);
	CHECK(sent(0, "\"user_login\":\"a\\\"b\\\\c\",\"password\":\"J\xc3\xbcrg / \\\"x\\\"\"}"));
}

/* ---- secrets ---- */

static bool left(const void *p, size_t n)
{
	static const char *const k[] = {PW, SK, CK, EH};
	bool any = false;
	for (size_t i = 0; i < 4; i++)
		if (memmem(p, n, k[i], strlen(k[i])) != NULL) {
			fprintf(stderr, "  left: %s\n", k[i]);
			any = true;
		}
	return any;
}

TEST(nothing_left_in_the_struct) /* I9 */
{
	il_start(il_cfg());
	il_open(0);
	CHECK(memmem(&S, sizeof S, PW, strlen(PW)) == NULL);
	il_answer(0, "200 OK", SET_COOKIE, "{\"session_key\":\"" SK "\"} x");
	CHECK(S.dead && !left(&S, sizeof S));
	il_running(il_cfg());
	il_browser(KEY_A, 8);
	il_end();
	il_logout("200 OK");
	static ilo4 z;
	z.phase = S.phase;
	z.dead = S.dead;
	CHECK(S.dead && memcmp(&S, &z, sizeof S) == 0); /* typed keys too */
	il_start(il_cfg());
	il_end();
	CHECK(S.dead && !left(&S, sizeof S));
}

/* The stack that the calls used, painted before and looked at after. */
static const char *g_text;
static __attribute__((noinline)) void paint(int look)
{
	volatile unsigned char a[60000];
	if (!look) {
		for (size_t i = 0; i < sizeof a; i++)
			a[i] = 0xEE;
	} else {
		__asm__ volatile("" : "=m"(a)); /* for the compiler: a holds something */
		CHECK(!left((const void *)a, sizeof a));
	}
}

static __attribute__((noinline)) void step(int k)
{
	if (k == 0 || k == 3)
		il_open(k == 0 ? 0 : 1);
	else
		il_bytes(k == 4 ? 1 : 0, g_text, strlen(g_text));
}

static void looked_at(int k)
{
	paint(0);
	step(k);
	paint(1);
}

TEST(nothing_left_on_the_stack) /* I9 */
{
#ifdef __SANITIZE_ADDRESS__
	t_skip("the address sanitizer cuts the stack in pieces; seen in a plain build only: make build/tests/test_il_session");
#endif
	static char a[600], b[600];
	snprintf(a, sizeof a, "HTTP/1.1 200 OK\r\n" SET_COOKIE "Content-Length: %zu\r\n\r\n" LOGIN_OK, strlen(LOGIN_OK));
	for (int hidden = 0; hidden < 2; hidden++) { /* the session key in the request: as it is, and xored */
		const char *rc = hidden ? RC("ENCRYPT_KEY") : RC("");
		snprintf(b, sizeof b, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(rc), rc);
		il_start(il_cfg());
		looked_at(0);
		g_text = a;
		looked_at(1);
		g_text = b;
		looked_at(2);
		il_settle();
		looked_at(3);
		il_upgrade("");
		g_text = "\x82\x01P";
		looked_at(4);
		il_end();
		il_settle();
		looked_at(0);
		CHECK(sent(0, "logout"));
	}
}

TEST(no_secret_shown)
{
	il_running(il_cfg());
	il_end();
	il_logout("500 X");
	CHECK(!left(G.st, sizeof G.st) && !left(G.br, sizeof G.br));
}

/* ---- byte by byte the same as in one piece ---- */

TEST(cut_anywhere)
{
	for (int one = 0; one < 2; one++) {
		il_start(il_cfg());
		il_open(0);
		char a[600];
		int n = snprintf(a, sizeof a,
				 "HTTP/1.1 200 OK\r\n" SET_COOKIE "Transfer-Encoding: chunked\r\n\r\n"
				 "10;x=y\r\n%.16s\r\n%zx\r\n%s\r\n0\r\nT: 1\r\n\r\n",
				 LOGIN_OK, strlen(LOGIN_OK) - 16, LOGIN_OK + 16);
		for (int i = 0; i < n; i += one ? 1 : n)
			il_bytes(0, a + i, one ? 1 : (size_t)n);
		CHECK_STR(G.st, "");
		CHECK(sent(0, "rc_info"));
		il_rc(RC(""));
		il_open(1);
		il_upgrade("");
		size_t m = G.tn[1];
		/* the header in three fragments, one of them empty; then a short and a longer frame */
		static const char w[] = "\x82\x02PR\x02\x03\x1d\x20\x40\x00\x00\x80\x04\xf0\x90\x61\xb5\x82\x03xyz\x82\x7e\x00\x7e";
		char f[sizeof w - 1 + 126];
		memcpy(f, w, sizeof w - 1);
		memset(f + sizeof w - 1, 'q', 126);
		il_bytes(1, "\x82\x01P", 3);
		for (size_t i = 3; i < sizeof f; i += one ? 1 : sizeof f)
			il_bytes(1, i == 3 ? "\x82\x01R" : f + i, i == 3 ? 3 : one ? 1 : sizeof f - i);
		if (!one)
			il_bytes(1, f + 4, sizeof f - 4);
		CHECK_STR(G.st, "[ready]");
		CHECK_INT(G.brn, 7 + 3 + 126);
		CHECK(memcmp(G.br, "\x1d\x20\x40\xf0\x90\x61\xb5xyzqqq", 13) == 0);
		CHECK(il_sent_is(m, "\x01\x20" SK, 34));
	}
}
