/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tweb.h: the web tests' client, playing lighttpd on webd's socket: one request a
 * connection, the answer read to the end and taken apart. Include it after t.h (and
 * tpty.h, when used, before t.h).
 *
 *   struct tweb w = {.l = loop, .sock = path};
 *   static struct resp p;
 *   tweb_ask(&w, "GET /login HTTP/1.1\r\nHost: h\r\n\r\n", &p);
 *   CHECK_INT(p.status, 200);
 *   CHECK_STR(hval(&p, "Location"), "/");
 *
 * The loop is run while waiting (loop_once with 2 ms), so the server and whatever answers
 * later (a password check's thread) get their turns; TWEB_ROUNDS bounds the wait.
 */
#ifndef CONSOLE_C_TESTS_TWEB_H
#define CONSOLE_C_TESTS_TWEB_H

#include <fcntl.h>
#include <stdbool.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "gojson.h"
#include "loop.h"
#include "tguard.h"

#define TWEB_ROUNDS 15000

#define TWEB_CSP "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; " \
		 "frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n"

struct tweb {
	struct loop *l;
	const char *sock;
};

struct cli {
	int fd;
	struct buf got;
	bool eof;
};

T_FN void cli_open(const struct tweb *w, struct cli *c)
{
	memset(c, 0, sizeof *c);
	c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%.107s", w->sock);
	CHECK(c->fd >= 0 && connect(c->fd, (struct sockaddr *)&sa, sizeof sa) == 0);
	fcntl(c->fd, F_SETFL, O_NONBLOCK);
}

T_FN void cli_send(struct cli *c, const char *s, size_t n)
{
	struct buf b = {0};
	tg_request(&b, s, n);
	CHECK(send(c->fd, b.p, b.len, MSG_NOSIGNAL) == (ssize_t)b.len);
	buf_free(&b);
}

T_FN void cli_read(struct cli *c)
{
	char b[65536];
	for (;;) {
		ssize_t k = read(c->fd, b, sizeof b);
		if (k > 0) {
			buf_add(&c->got, b, (size_t)k);
			continue;
		}
		if (k == 0 || (errno != EAGAIN && errno != EINTR))
			c->eof = true;
		return;
	}
}

T_FN void cli_pump(const struct tweb *w, struct cli *c)
{
	loop_once(w->l, 2);
	if (!c->eof)
		cli_read(c);
}

#define CLI_UNTIL(w, c, cond)                                                            \
	do {                                                                             \
		for (int cu_ = 0; cu_ < TWEB_ROUNDS && !(cond); cu_++)                   \
			cli_pump((w), (c));                                              \
	} while (0)

T_FN void cli_close(struct cli *c)
{
	if (c->fd >= 0)
		close(c->fd);
	c->fd = -1;
	buf_free(&c->got);
}

/* A response, taken apart. */
struct resp {
	char raw[128 * 1024];
	size_t len;
	int status;
	char head[16384]; /* the header lines, each with its CRLF */
	const char *body;
	size_t body_len;
	bool eof;
};

T_FN void take_apart(struct resp *p, const struct buf *got, bool eof)
{
	memset(p, 0, sizeof *p);
	p->eof = eof;
	p->len = got->len < sizeof p->raw - 1 ? got->len : sizeof p->raw - 1;
	if (p->len > 0)
		memcpy(p->raw, got->p, p->len);
	p->body = "";
	if (p->len == 0)
		return;
	sscanf(p->raw, "HTTP/1.1 %d", &p->status);
	const char *eol = strstr(p->raw, "\r\n");
	const char *end = strstr(p->raw, "\r\n\r\n");
	if (eol == NULL || end == NULL)
		return;
	size_t hl = (size_t)(end + 2 - (eol + 2));
	if (hl < sizeof p->head) {
		memcpy(p->head, eol + 2, hl);
		p->head[hl] = '\0';
	}
	p->body = end + 4;
	p->body_len = p->len - (size_t)(p->body - p->raw);
}

/* The value of header name in the response, or NULL (one of the last four calls'). */
T_FN const char *hval(const struct resp *p, const char *name)
{
	static char out[4][1024];
	static int next;
	char *o = out[next++ % 4];
	size_t n = strlen(name);
	for (const char *s = p->head; *s != '\0';) {
		const char *e = strstr(s, "\r\n");
		if (e == NULL)
			break;
		if ((size_t)(e - s) > n + 1 && strncasecmp(s, name, n) == 0 && s[n] == ':') {
			const char *v = s + n + 1;
			while (*v == ' ')
				v++;
			snprintf(o, sizeof out[0], "%.*s", (int)(e - v), v);
			return o;
		}
		s = e + 2;
	}
	return NULL;
}

/* tg_to of p; and 303 for an answer that sends on, whatever its kind, else its status. */
T_FN const char *sent_to(const struct resp *p)
{
	return tg_to(p->status, hval(p, "Location"), hval(p, GUARD_KEY_HEADER), p->body);
}

T_FN int sent_on(const struct resp *p)
{
	return sent_to(p) != NULL ? 303 : p->status;
}

/* Send req (len bytes) whole, read to the end. */
T_FN void tweb_exchange(const struct tweb *w, const char *req, size_t len, struct resp *p)
{
	struct cli c;
	cli_open(w, &c);
	cli_send(&c, req, len);
	CLI_UNTIL(w, &c, c.eof);
	CHECK(c.eof);
	take_apart(p, &c.got, c.eof);
	cli_close(&c);
}

T_FN void tweb_ask(const struct tweb *w, const char *req, struct resp *p)
{
	tweb_exchange(w, req, strlen(req), p);
}

/* W §2.6's headers, with or without no-store. */
T_FN void check_common(const struct resp *p, bool no_store)
{
	CHECK(strstr(p->head, TWEB_CSP) != NULL);
	CHECK_STR(hval(p, "X-Content-Type-Options"), "nosniff");
	CHECK_STR(hval(p, "Referrer-Policy"), "same-origin");
	CHECK_STR(hval(p, "X-Frame-Options"), "DENY");
	CHECK_STR(hval(p, "Cross-Origin-Opener-Policy"), "same-origin");
	CHECK_STR(hval(p, "Cross-Origin-Resource-Policy"), "same-origin");
	CHECK_STR(hval(p, "Origin-Agent-Cluster"), "?1");
	CHECK(hval(p, "Strict-Transport-Security") == NULL && hval(p, "Clear-Site-Data") == NULL);
	if (no_store)
		CHECK_STR(hval(p, "Cache-Control"), "no-store");
	else
		CHECK(hval(p, "Cache-Control") == NULL);
	CHECK_STR(hval(p, "Connection"), "close");
}

/* The body is want, and Content-Length says so. */
T_FN void check_body(const struct resp *p, const char *want)
{
	static char got[128 * 1024];
	snprintf(got, sizeof got, "%.*s", (int)p->body_len, p->body);
	CHECK_STR(got, want);
	char cl[32];
	snprintf(cl, sizeof cl, "%zu", strlen(want));
	CHECK_STR(hval(p, "Content-Length"), cl);
}

#endif
