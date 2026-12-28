/* SPDX-License-Identifier: GPL-2.0-only */
/* il.h: for the iLO 4 session's tests: the program around it and an iLO, both played by hand. */
#ifndef CONSOLE_C_TESTS_IL_H
#define CONSOLE_C_TESTS_IL_H

#include <stdbool.h>

#include "ilo4.h"
#include "t.h"
#include "wsproto.h"

#define SK "fedcba98765432100123456789abcdef"
#define CK "COOKIEcookie77"
#define EH "a1b2c3d4e5f60718293a4b5c6d7e8f90"
#define PW "Pa55-W0rd!xyz"

static ilo4 S;
static struct {
	unsigned char tx[2][16384]; /* sent, by connection */
	size_t tn[2];
	char st[2000];              /* the states, each in [] */
	int opens[2], closes[2], up[2];
	int due[2];                 /* a CLOSE not yet answered with CLOSED */
	unsigned char br[8192];     /* to the browser */
	size_t brn;
	int final;                  /* "ended..." came */
	int late;                   /* something came after it */
	int unasked;                /* sent on a connection that is not up */
} G;
static int il_random_fails;

T_FN int il_random(void *u, uint8_t *d, size_t n)
{
	static uint8_t v = 0x40;
	(void)u;
	if (il_random_fails)
		return -1;
	while (n--)
		*d++ = v += 7;
	return 0;
}

T_FN void il_emit(void *u, const ilo4_action *a)
{
	(void)u;
	if (G.final)
		G.late = 1;
	switch (a->type) {
	case ILO4_ACT_OPEN:
		G.opens[a->conn]++;
		break;
	case ILO4_ACT_CLOSE:
		G.closes[a->conn]++;
		G.due[a->conn] = 1;
		G.up[a->conn] = 0;
		break;
	case ILO4_ACT_SEND:
		if (!G.up[a->conn])
			G.unasked = 1;
		if (G.tn[a->conn] + a->len <= sizeof G.tx[0]) {
			memcpy(G.tx[a->conn] + G.tn[a->conn], a->data, a->len);
			G.tn[a->conn] += a->len;
		}
		break;
	case ILO4_ACT_BROWSER:
		if (G.brn + a->len <= sizeof G.br) {
			memcpy(G.br + G.brn, a->data, a->len);
			G.brn += a->len;
		}
		break;
	case ILO4_ACT_STATE:
		if (strlen(G.st) + strlen(a->text) + 3 < sizeof G.st) {
			strcat(G.st, "[");
			strcat(G.st, a->text);
			strcat(G.st, "]");
		}
		if (strncmp(a->text, "ended", 5) == 0)
			G.final++;
	}
}

T_FN ilo4_cfg il_cfg(void)
{
	ilo4_cfg c;
	memset(&c, 0, sizeof c);
	strcpy(c.host, "ilo.example.com");
	strcpy(c.user, "bob");
	strcpy(c.password, PW);
	c.random = il_random;
	return c;
}

T_FN void ev(int type, int conn, const void *d, size_t n, uint32_t ms)
{
	ilo4_ev e;
	memset(&e, 0, sizeof e);
	e.type = type;
	e.conn = conn;
	e.data = d;
	e.len = n;
	e.time_ms = ms;
	ilo4_event(&S, &e);
}

T_FN void il_open(int c) { G.up[c] = 1; ev(ILO4_EV_OPEN, c, NULL, 0, 0); }
T_FN void il_closed(int c) { G.up[c] = G.due[c] = 0; ev(ILO4_EV_CLOSED, c, NULL, 0, 0); }
T_FN void il_bytes(int c, const void *d, size_t n) { ev(ILO4_EV_BYTES, c, d, n, 0); }
T_FN void il_text(int c, const char *s) { il_bytes(c, s, strlen(s)); }
T_FN void il_time(uint32_t ms) { ev(ILO4_EV_TIME, 0, NULL, 0, ms); }
T_FN void il_end(void) { ev(ILO4_EV_END, 0, NULL, 0, 0); }
T_FN void il_stop(void) { ev(ILO4_EV_STOP, 0, NULL, 0, 0); }
T_FN void il_browser(const void *d, size_t n) { ev(ILO4_EV_BROWSER, 0, d, n, 0); }
#define BROWSER(...) il_browser((const uint8_t[]){__VA_ARGS__}, sizeof(uint8_t[]){__VA_ARGS__})

/* What the program does after a CLOSE: it says when the connection is gone. */
T_FN void il_settle(void)
{
	for (int c = 0; c < 2; c++)
		if (G.due[c])
			il_closed(c);
}

T_FN int il_start(ilo4_cfg c)
{
	memset(&G, 0, sizeof G);
	if (ilo4_init(&S, &c, il_emit, NULL) != 0)
		return -1;
	ilo4_start(&S, 1000);
	return 0;
}

T_FN void il_answer(int c, const char *status, const char *head, const char *body)
{
	char b[2000];
	snprintf(b, sizeof b, "HTTP/1.1 %s\r\n%sContent-Length: %zu\r\n\r\n%s", status, head, strlen(body), body);
	il_text(c, b);
}

#define SET_COOKIE "Set-Cookie: sessionKey=" CK "; Path=/; HttpOnly\r\n"
#define LOGIN_OK "{\"session_key\":\"" SK "\",\"remote_cons_priv\":1}"
#define RC(features) "{\"enc_key\":\"" EH "\",\"enc_type\":0,\"rc_port\":17990,\"protocol_version\":\"1.1\"," \
	"\"optional_features\":\"" features "\",\"bay\":null}"

T_FN void il_login(void)
{
	il_open(0);
	il_answer(0, "200 OK", SET_COOKIE, LOGIN_OK);
}

T_FN void il_rc(const char *body)
{
	il_answer(0, "200 OK", "", body);
	il_settle();
}

/* The iLO's side of the handshake. */
T_FN void il_upgrade(const char *more)
{
	char key[25] = "", want[29], b[400];
	const char *k = memmem(G.tx[1], G.tn[1], "Sec-WebSocket-Key: ", 19);
	if (k == NULL)
		return;
	memcpy(key, k + 19, 24);
	ws_accept(key, want);
	snprintf(b, sizeof b, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
		 "Sec-WebSocket-Accept: %s\r\n%s\r\n", want, more);
	il_text(1, b);
}

T_FN void il_frame(int b0, const void *d, size_t n)
{
	unsigned char f[700];
	size_t h = 2;
	f[0] = (unsigned char)b0;
	f[1] = (unsigned char)n;
	if (n > 125) {
		f[1] = 126;
		f[2] = (unsigned char)(n >> 8);
		f[3] = (unsigned char)n;
		h = 4;
	}
	memcpy(f + h, d, n);
	il_bytes(1, f, h + n);
}
T_FN void il_kvm(const void *d, size_t n) { il_frame(0x82, d, n); }

/* The header that firmware 2.82 sent (the appendix, section 3), and the same with cipher 0. */
static const unsigned char HEAD1[7] = {0x1d, 0x20, 0x60, 0xf0, 0x90, 0x61, 0xb5};
static const unsigned char HEAD0[7] = {0x1d, 0x20, 0x40, 0xf0, 0x90, 0x61, 0xb5};

/* Up to the status byte. */
T_FN void il_status(int letter)
{
	char l = (char)letter;
	il_login();
	il_rc(RC(""));
	il_open(1);
	il_upgrade("");
	il_kvm("P", 1);
	il_kvm(&l, 1);
}

T_FN void il_running(ilo4_cfg c)
{
	il_start(c);
	il_status('R');
	il_kvm(HEAD0, sizeof HEAD0);
}

T_FN bool sent(int c, const char *s) { return memmem(G.tx[c], G.tn[c], s, strlen(s)) != NULL; }

/* Where the frames begin: after the handshake's request. */
T_FN size_t il_frames_at(void)
{
	const unsigned char *p = memmem(G.tx[1], G.tn[1], "\r\n\r\n", 4);
	return p == NULL ? G.tn[1] : (size_t)(p - G.tx[1]) + 4;
}

/* The console's bytes sent since mark, unmasked and without the frames, each of which is checked. */
T_FN size_t il_plain(size_t mark, unsigned char *out, size_t cap)
{
	size_t n = 0, i = mark;
	while (i + 6 <= G.tn[1]) {
		const unsigned char *p = G.tx[1] + i;
		size_t len = p[1] & 0x7F;
		CHECK((p[1] & 0x80) != 0 && len < 126 && i + 6 + len <= G.tn[1]);
		if (p[0] == 0x82)
			for (size_t k = 0; k < len && n < cap; k++)
				out[n++] = p[6 + k] ^ p[2 + k % 4];
		i += 6 + len;
	}
	CHECK_INT(i, G.tn[1]);
	return n;
}

T_FN bool il_sent_is(size_t mark, const void *want, size_t n)
{
	unsigned char b[1024];
	size_t got = il_plain(mark, b, sizeof b);
	if (got == n && memcmp(b, want, n) == 0)
		return true;
	fprintf(stderr, "sent:");
	for (size_t i = 0; i < got; i++)
		fprintf(stderr, " %02x", b[i]);
	fprintf(stderr, "\n");
	return false;
}
#define SENT(mark, ...) CHECK(il_sent_is(mark, (const uint8_t[]){__VA_ARGS__}, sizeof(uint8_t[]){__VA_ARGS__}))

/* The logout's connection: opened, asked, answered. */
T_FN void il_logout(const char *status)
{
	il_settle();
	CHECK(!sent(0, "\"logout\""));
	il_open(0);
	CHECK(sent(0, "{\"method\":\"logout\",\"session_key\":\"" SK "\"}"));
	il_answer(0, status, "", "");
}

#endif
