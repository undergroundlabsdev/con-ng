/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * webd: the web server behind lighttpd on the event loop (contracts W §1.1, §1.2, §2.5,
 * §2.6, §10; the plan's Task 3).
 *
 * The rig: a webd on a socket in the test's directory, on a loop with a fake clock, a toy
 * routes table, a users.json (admin; alice, who manages port 2 and uses 1 and 3; newbie, who
 * must change the password) and a stub session table (token "tok-NAME" is NAME's session).
 * Three ports (nhubs 3, no hubs: webd looks only at the count). The test's clients are its
 * own sockets, sending what lighttpd sends.
 */
#include "t.h"

#define TFIX_DIR "webd"
#include "tfix.h"

#include <dirent.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "gojson.h"
#include "http.h"
#include "loop.h"
#include "users.h"
#include "webd.h"
#include "tguard.h"

#define CSP "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; " \
	    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n"

/* ---- the rig ---- */

struct fake {
	int64_t mono_ms;
};

static int fake_now(void *arg, clockid_t id, struct timespec *ts)
{
	const struct fake *f = arg;
	int64_t ms = f->mono_ms + (id == CLOCK_REALTIME ? (int64_t)1796289300 * 1000 : 0);
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}

struct rig {
	struct fake fk;
	struct loop *l;
	struct store st;
	struct hub *hubs[3];
	struct webd_ctx ctx;
	char users[4200], sock[4200];
};

static struct rig *the_rig; /* for the routes */
static int calls;           /* route functions run */
static int upgraded_fd = -1;

static const char *stub_session(struct webd_ctx *ctx, const char *token)
{
	(void)ctx;
	static const char *const names[] = {"admin", "alice", "newbie", "ghost"};
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		char t[32];
		snprintf(t, sizeof t, "tok-%s", names[i]);
		if (strcmp(token, t) == 0)
			return names[i];
	}
	return NULL;
}

/* {"user":U,"addr":A,"port":N,"seg":[...],"body":B} for whatever the call has. */
static void echo(struct web_call *c)
{
	calls++;
	struct buf j = {0};
	buf_adds(&j, "{\"user\":");
	if (c->user != NULL)
		gj_quote(&j, c->user, strlen(c->user));
	else
		buf_adds(&j, "null");
	buf_adds(&j, ",\"addr\":");
	gj_quote(&j, c->addr, strlen(c->addr));
	buf_addf(&j, ",\"port\":%d,\"seg\":[", c->port);
	for (int i = 0; i < 4 && c->seg[i] != NULL; i++) {
		if (i > 0)
			buf_adds(&j, ",");
		gj_quote(&j, c->seg[i], strlen(c->seg[i]));
	}
	buf_adds(&j, "],\"body\":");
	gj_quote(&j, c->req->body != NULL ? c->req->body : "", c->req->body_len);
	buf_adds(&j, "}");
	web_json(c, 200, &j);
	buf_free(&j);
}

static void login_page(struct web_call *c)
{
	calls++;
	struct buf p = {0};
	buf_adds(&p, "<p>login</p>\n");
	web_html(c, 200, &p);
	buf_free(&p);
}

static void text_ok(struct web_call *c)
{
	calls++;
	web_text(c, 200, "ok");
}

static void late(struct web_call *c)
{
	web_text(c, 200, "late");
}

static void resume_now(struct loop *l, void *arg)
{
	(void)l;
	web_resume(arg, late);
}

static void slow(struct web_call *c)
{
	calls++;
	web_defer(c);
	loop_timer(the_rig->l, 15000, false, resume_now, c);
}

/* A deferred call that nobody resumes (a lost password check): the backstop answers it. */
static int gone_calls;
static void *gone_arg;

static void on_gone(void *arg)
{
	gone_calls++;
	gone_arg = arg;
}

static void forever(struct web_call *c)
{
	calls++;
	web_defer_with(c, on_gone, &gone_calls);
	web_resume(c, late); /* from inside the route's own function: nothing */
}

static void nothing(struct web_call *c)
{
	(void)c;
	calls++;
}

static void cookie_redirect(struct web_call *c)
{
	calls++;
	web_header(c, "Set-Cookie: __Host-con-ng=x; Path=/; HttpOnly; Secure; SameSite=Strict");
	web_header(c, "X-Bad: a\r\nX-Injected: b"); /* dropped */
	web_header(c, "X-Two: 2");
	web_header(c, "X-Three: 3");
	web_header(c, "X-Four: 4");
	web_header(c, "X-Five: 5"); /* one too many: dropped */
	web_redirect(c, 303, "/");
	web_text(c, 500, "a second reply is ignored");
}

/* A location with control bytes (a route's mistake): they are dropped, no header injected. */
static void ctl_redirect(struct web_call *c)
{
	calls++;
	web_redirect(c, 303, "/a\r\nX-Injected: 1\x01\x7f?q=\t1");
}

static void raw_reply(struct web_call *c)
{
	calls++;
	struct buf b = {0};
	buf_adds(&b, "HTTP/1.1 418 I'm a teapot\r\nContent-Length: 3\r\n\r\ntea");
	web_raw(c, &b);
	buf_free(&b);
}

static void upgrade(struct web_call *c)
{
	calls++;
	int fd = -1;
	if (web_upgrade(c, &fd) != 0) {
		web_text(c, 400, "no upgrade");
		return;
	}
	upgraded_fd = fd;
}

/* A reply whose bytes could not be made (a buffer out of memory), then more calls on the
 * same call: under ASan, any use of a freed connection fails the test. */
static void oom_raw(struct web_call *c)
{
	calls++;
	struct buf b = {.oom = true};
	web_raw(c, &b);
	web_header(c, "X-After: 1");
	web_text(c, 200, "after");
	web_defer(c);
	CHECK(c->req != NULL && strcmp(c->req->method, "GET") == 0);
}

static void oom_json(struct web_call *c)
{
	calls++;
	struct buf b = {.oom = true};
	web_json(c, 200, &b);
	web_text(c, 200, "after");
}

/* web_plain_take: a body of TAKE_LEN bytes (more than the socket takes at once) handed over;
 * the route's buffer is left empty (moved, not copied). web_on_end counts the ends. */
#define TAKE_LEN 300000
static int ends;
static bool taken_empty;

static void on_end(void *arg)
{
	(void)arg;
	ends++;
}

static char take_byte(size_t i)
{
	return (char)('a' + i % 26);
}

static void take(struct web_call *c)
{
	calls++;
	struct buf b = {0};
	for (size_t i = 0; i < TAKE_LEN; i++) {
		char ch = take_byte(i);
		buf_add(&b, &ch, 1);
	}
	web_on_end(c, on_end, NULL);
	web_plain_take(c, 200, &b);
	taken_empty = b.p == NULL && b.len == 0;
	web_plain(c, 500, &b); /* a second reply is ignored */
}

/* A port-log read's largest answer (1 MiB), for the write deadline's tests. */
#define BIG_LEN (1 << 20)

static void big(struct web_call *c)
{
	calls++;
	struct buf b = {0};
	for (size_t i = 0; i < BIG_LEN; i++) {
		char ch = take_byte(i);
		buf_add(&b, &ch, 1);
	}
	web_on_end(c, on_end, NULL);
	web_plain_take(c, 200, &b);
}

static const struct web_route routes[] = {
	{"GET", "/login", WRAP_NONE, false, 0, login_page, 0},
	{"GET", "/{$}", WRAP_PAGE, false, 0, text_ok, 0},
	{"GET", "/password", WRAP_LOGGED_IN, false, 0, text_ok, 0},
	{"GET", "/api/me", WRAP_API, false, 0, echo, 0},
	{"POST", "/api/echo", WRAP_API, false, 16, echo, 0},
	{"POST", "/api/long", WRAP_API, false, 16, echo, 70000},
	{"PUT", "/api/ports/{n}", WRAP_API, true, 4096, echo, 0},
	{"POST", "/api/ports/{n}/sessions/{id}/disconnect", WRAP_MANAGE, false, 0, echo, 0},
	{"GET", "/api/users", WRAP_ADMIN, false, 0, echo, 0},
	{"DELETE", "/api/users/{name}", WRAP_ADMIN, false, 0, echo, 0},
	{"GET", "/slow", WRAP_NONE, false, 0, slow, 0},
	{"GET", "/nothing", WRAP_NONE, false, 0, nothing, 0},
	{"GET", "/forever", WRAP_NONE, false, 0, forever, 0},
	{"GET", "/cookie", WRAP_NONE, false, 0, cookie_redirect, 0},
	{"GET", "/raw", WRAP_NONE, false, 0, raw_reply, 0},
	{"GET", "/ctl", WRAP_NONE, false, 0, ctl_redirect, 0},
	{"GET", "/upgrade", WRAP_NONE, false, 0, upgrade, 0},
	{"GET", "/addr", WRAP_NONE, false, 0, echo, 0},
	{"GET", "/oom", WRAP_NONE, false, 0, oom_raw, 0},
	{"GET", "/oom-json", WRAP_NONE, false, 0, oom_json, 0},
	{"GET", "/take", WRAP_NONE, false, 0, take, 0},
	{"GET", "/big", WRAP_NONE, false, 0, big, 0},
};

static const char users_json[] =
	"{\"users\":["
	"{\"name\":\"admin\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
	"{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":[1,3],"
	"\"manage\":[2]},"
	"{\"name\":\"newbie\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2002,\"ports\":null,"
	"\"must_change\":true}"
	"],\"next_uid\":2003}\n";

static int rig_up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	the_rig = r;
	calls = 0;
	upgraded_fd = -1;
	struct loop_clock clk = {fake_now, &r->fk};
	r->l = loop_new(&clk);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->users, sizeof r->users, "%s/users.json", d);
	snprintf(r->sock, sizeof r->sock, "%s/web.sock", d);
	put(r->users, users_json, strlen(users_json), 0600);
	char err[512] = "";
	if (store_open(&r->st, r->users, NULL, err, sizeof err) != 0) {
		fprintf(stderr, "store_open: %s\n", err);
		return -1;
	}
	r->ctx = (struct webd_ctx){.routes = routes,
				   .nroutes = (int)(sizeof routes / sizeof routes[0]),
				   .store = &r->st,
				   .hubs = r->hubs,
				   .nhubs = 3,
				   .session_user = stub_session,
				   .guard = guard_new()};
	tg_ctx = &r->ctx;
	if (webd_listen(r->l, r->sock, &r->ctx, err, sizeof err) != 0) {
		fprintf(stderr, "webd_listen: %s\n", err);
		return -1;
	}
	return 0;
}

static void rig_down(struct rig *r)
{
	webd_close(&r->ctx);
	guard_free(r->ctx.guard);
	store_close(&r->st);
	loop_free(r->l);
}

static void advance(struct rig *r, int64_t ms)
{
	r->fk.mono_ms += ms;
	loop_once(r->l, 0);
}

/* ---- the test's clients ---- */

struct cli {
	int fd;
	struct buf got;
	bool eof;
};

static void cli_open(struct rig *r, struct cli *c)
{
	memset(c, 0, sizeof *c);
	c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%.107s", r->sock);
	CHECK(c->fd >= 0 && connect(c->fd, (struct sockaddr *)&sa, sizeof sa) == 0);
	fcntl(c->fd, F_SETFL, O_NONBLOCK);
}

static void cli_send(struct cli *c, const char *s, size_t n)
{
	struct buf b = {0};
	tg_request(&b, s, n);
	CHECK(send(c->fd, b.p, b.len, MSG_NOSIGNAL) == (ssize_t)b.len);
	buf_free(&b);
}

static void cli_sends(struct cli *c, const char *s)
{
	cli_send(c, s, strlen(s));
}

static void cli_read(struct cli *c)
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

static void cli_pump(struct rig *r, struct cli *c)
{
	loop_once(r->l, 2);
	if (!c->eof)
		cli_read(c);
}

#define CLI_UNTIL(r, c, cond)                                                            \
	do {                                                                             \
		for (int cu_ = 0; cu_ < 2500 && !(cond); cu_++)                          \
			cli_pump((r), (c));                                              \
	} while (0)

static void cli_close(struct cli *c)
{
	if (c->fd >= 0)
		close(c->fd);
	c->fd = -1;
	buf_free(&c->got);
}

/* A response, taken apart. */
struct resp {
	char raw[70000];
	size_t len;
	int status;
	char head[16384]; /* the header lines, each with its CRLF */
	const char *body;
	size_t body_len;
	bool eof;
};

static void take_apart(struct resp *p, const struct buf *got, bool eof)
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

/* The value of header name in the response, or NULL. */
static const char *hval(const struct resp *p, const char *name)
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

/* Send req whole, read to the end. */
static void exchange(struct rig *r, const char *req, size_t len, struct resp *p)
{
	struct cli c;
	cli_open(r, &c);
	cli_send(&c, req, len);
	CLI_UNTIL(r, &c, c.eof);
	CHECK(c.eof);
	take_apart(p, &c.got, c.eof);
	cli_close(&c);
}

static void ask(struct rig *r, const char *req, struct resp *p)
{
	exchange(r, req, strlen(req), p);
}

/* method path, with a Host, lighttpd's X-Forwarded-For and the extra header lines given. */
static void askf(struct rig *r, struct resp *p, const char *method, const char *path,
		 const char *extra)
{
	char req[8192];
	snprintf(req, sizeof req,
		 "%s %s HTTP/1.1\r\nHost: con-ng.example\r\n%s"
		 "X-Forwarded-For: 192.0.2.99, 127.0.0.1\r\nConnection: close\r\n\r\n",
		 method, path, extra != NULL ? extra : "");
	ask(r, req, p);
}

/* W §2.6's headers, with or without no-store. */
static void check_common(const struct resp *p, bool no_store)
{
	CHECK(strstr(p->head, CSP) != NULL);
	CHECK_STR(hval(p, "X-Content-Type-Options"), "nosniff");
	CHECK_STR(hval(p, "Referrer-Policy"), "same-origin");
	if (no_store)
		CHECK_STR(hval(p, "Cache-Control"), "no-store");
	else
		CHECK(hval(p, "Cache-Control") == NULL);
	CHECK_STR(hval(p, "Connection"), "close");
}

static void check_body(const struct resp *p, const char *want)
{
	char got[70000];
	snprintf(got, sizeof got, "%.*s", (int)p->body_len, p->body);
	CHECK_STR(got, want);
	char cl[32];
	snprintf(cl, sizeof cl, "%zu", strlen(want));
	CHECK_STR(hval(p, "Content-Length"), cl);
}

#define ORIGIN "Origin: https://con-ng.example\r\n"
#define AS(name) "Cookie: __Host-con-ng=tok-" name "\r\n"

/* ---- the catch-all (W §1.1) ---- */

TEST(catch_all_logged_out)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	askf(&r, &p, "GET", "/nope", NULL);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	CHECK_STR(hval(&p, "Content-Type"), "text/html; charset=utf-8");
	check_common(&p, true);

	/* not GET or HEAD: no body, no type */
	askf(&r, &p, "POST", "/nope", NULL);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	CHECK(hval(&p, "Content-Type") == NULL);
	check_body(&p, "");
	check_common(&p, true);

	/* HEAD: the type, no body */
	askf(&r, &p, "HEAD", "/nope", NULL);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Type"), "text/html; charset=utf-8");
	CHECK_INT(p.body_len, 0);

	/* an unknown session, a trailing slash, a method no route has, a path under /static/
	 * (lighttpd's: here, the catch-all without no-store) */
	askf(&r, &p, "GET", "/api/me/", AS("nobody"));
	CHECK_INT(p.status, 401);
	askf(&r, &p, "PATCH", "/api/ports/1", NULL);
	CHECK_INT(p.status, 401);
	askf(&r, &p, "GET", "/static/x.js", NULL);
	CHECK_INT(sent_on(&p), 303);
	check_common(&p, false);
	CHECK_INT(calls, 0);
	rig_down(&r);
}

TEST(catch_all_logged_in)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	askf(&r, &p, "GET", "/nope", AS("alice"));
	CHECK_INT(p.status, 404);
	CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
	check_body(&p, "404 page not found\n");
	check_common(&p, true);
	/* no 405 anywhere: a route's path with another method is the catch-all */
	askf(&r, &p, "POST", "/api/me", AS("alice"));
	CHECK_INT(p.status, 404);
	askf(&r, &p, "DELETE", "/api/users", AS("admin"));
	CHECK_INT(p.status, 404);
	/* a user who must change the password gets 404 too */
	askf(&r, &p, "GET", "/nope", AS("newbie"));
	CHECK_INT(p.status, 404);
	/* /port/3/extra is not /api/ports/{n} */
	askf(&r, &p, "PUT", "/api/ports/3/extra", AS("alice") ORIGIN);
	CHECK_INT(p.status, 404);
	CHECK_INT(calls, 0);
	rig_down(&r);
}

TEST(head_like_get)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp g, h;
	askf(&r, &g, "GET", "/login", NULL);
	askf(&r, &h, "HEAD", "/login", NULL);
	CHECK_INT(g.status, 200);
	CHECK_INT(h.status, 200);
	check_body(&g, "<p>login</p>\n");
	CHECK_STR(h.head, g.head);
	CHECK_INT(h.body_len, 0);
	CHECK_STR(hval(&h, "Content-Length"), "13");
	CHECK_STR(hval(&h, "Content-Type"), "text/html; charset=utf-8");
	/* HEAD on a JSON route, through its wrapper */
	askf(&r, &g, "GET", "/api/me", AS("alice"));
	askf(&r, &h, "HEAD", "/api/me", AS("alice"));
	CHECK_INT(h.status, 200);
	CHECK_STR(h.head, g.head);
	CHECK_INT(h.body_len, 0);
	/* POST is not HEAD */
	askf(&r, &h, "HEAD", "/api/echo", AS("alice"));
	CHECK_INT(h.status, 404);
	rig_down(&r);
}

TEST(unclean_307)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	askf(&r, &p, "GET", "//api/me?q=1", AS("alice"));
	CHECK_INT(p.status, 307);
	CHECK_STR(hval(&p, "Location"), "/api/me?q=1");
	CHECK_STR(hval(&p, "Content-Type"), "text/html; charset=utf-8");
	check_body(&p, "<a href=\"/api/me?q=1\">Temporary Redirect</a>.\n\n");
	check_common(&p, true);
	askf(&r, &p, "GET", "/api/../api/me", NULL);
	CHECK_INT(p.status, 307);
	CHECK_STR(hval(&p, "Location"), "/api/me");
	askf(&r, &p, "POST", "/a/./b/", NULL);
	CHECK_INT(p.status, 307);
	CHECK_STR(hval(&p, "Location"), "/a/b/");
	CHECK(hval(&p, "Content-Type") == NULL);
	check_body(&p, "");
	/* the escaped path is cleaned and kept as sent; an escape is no "/" or "." */
	askf(&r, &p, "GET", "//port/%33?x=<a>&y", NULL);
	CHECK_INT(p.status, 307);
	CHECK_STR(hval(&p, "Location"), "/port/%33?x=<a>&y");
	check_body(&p, "<a href=\"/port/%33?x=&lt;a&gt;&amp;y\">Temporary Redirect</a>.\n\n");
	/* Go's headers look at the path as sent, before the mux cleans it */
	askf(&r, &p, "GET", "/static/../x", NULL);
	CHECK_INT(p.status, 307);
	CHECK_STR(hval(&p, "Location"), "/x");
	check_common(&p, false);
	askf(&r, &p, "GET", "/api/../static/x", NULL);
	CHECK_INT(p.status, 307);
	CHECK_STR(hval(&p, "Location"), "/static/x");
	check_common(&p, true);
	/* not unclean: an escaped dot, an escaped digit */
	askf(&r, &p, "PUT", "/api/ports/%33", AS("alice") ORIGIN);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"port\":3") != NULL);
	askf(&r, &p, "GET", "/a/%2e%2e/b", NULL);
	CHECK_INT(sent_on(&p), 303);
	CHECK_INT(calls, 1);
	rig_down(&r);
}

/* ---- deadlines, limits, refusals ---- */

TEST(slow_header)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c, quiet;
	cli_open(&r, &c);
	cli_open(&r, &quiet);
	cli_sends(&c, "GET /login HTTP/1.1\r\nHost: h\r\n");
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	CHECK_INT(webd_conns(&r.ctx), 2);
	advance(&r, HTTP_HEADER_MS - 1);
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	advance(&r, 1);
	CLI_UNTIL(&r, &c, c.eof);
	CLI_UNTIL(&r, &quiet, quiet.eof);
	CHECK(c.eof && c.got.len == 0);
	CHECK(quiet.eof && quiet.got.len == 0);
	CHECK_INT(webd_conns(&r.ctx), 0);
	CHECK_INT(calls, 0);
	cli_close(&c);
	cli_close(&quiet);

	/* a client that ends before its head is whole: no answer either */
	cli_open(&r, &c);
	cli_sends(&c, "GET /login HTTP/1.1\r\n");
	shutdown(c.fd, SHUT_WR);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.got.len == 0);
	cli_close(&c);
	rig_down(&r);
}

TEST(bad_heads_answered)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	static char big[HTTP_HEADER_MAX + 64];
	int n = snprintf(big, sizeof big, "GET /login HTTP/1.1\r\nHost: h\r\nX: ");
	memset(big + n, 'a', sizeof big - (size_t)n);
	exchange(&r, big, sizeof big, &p);
	CHECK_INT(p.status, 431);
	CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
	check_body(&p, "431 Request Header Fields Too Large");
	check_common(&p, true);
	ask(&r, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &p);
	CHECK_INT(p.status, 505);
	check_body(&p, "505 HTTP Version Not Supported: unsupported protocol version");
	check_common(&p, true);
	ask(&r, "GET /login\r\n\r\n", &p);
	CHECK_INT(p.status, 400);
	check_body(&p, "400 Bad Request");
	CHECK_INT(calls, 0);
	rig_down(&r);
}

TEST(body_over_limit)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r,
	    "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
	    "Content-Length: 17\r\n\r\n0123456789abcdefg",
	    &p);
	CHECK_INT(p.status, 413);
	CHECK_STR(hval(&p, "Content-Type"), "application/json");
	check_body(&p, "{\"error\":\"too large\"}\n");
	check_common(&p, true);
	CHECK_INT(calls, 0);
	/* at the limit: read whole, then the call */
	ask(&r,
	    "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
	    "Content-Length: 16\r\n\r\n0123456789abcdef",
	    &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"body\":\"0123456789abcdef\"") != NULL);
	CHECK_INT(calls, 1);
	/* the wrappers come first: not logged in is 401, whatever the length */
	ask(&r, "POST /api/echo HTTP/1.1\r\nHost: h\r\nContent-Length: 999999\r\n\r\n", &p);
	CHECK_INT(p.status, 401);
	check_body(&p, "not logged in\n");
	/* bytes after the body are not read into it */
	ask(&r,
	    "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
	    "Content-Length: 3\r\n\r\nabcGET / HTTP/1.1\r\n\r\n",
	    &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"body\":\"abc\"") != NULL);
	/* a route that takes no body answers without reading it */
	ask(&r, "GET /api/me HTTP/1.1\r\nHost: h\r\n" AS("alice") "Content-Length: 5\r\n\r\n",
	    &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"body\":\"\"") != NULL);
	/* no Content-Length: an empty body */
	ask(&r, "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice") "\r\n", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"body\":\"\"") != NULL);
	rig_down(&r);
}

TEST(bad_length)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	static const char *const bad[] = {"abc", "-1", "+1", "1 2", "0x10", "",
					  "99999999999999999999999"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		char req[256];
		snprintf(req, sizeof req,
			 "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
			 "Content-Length: %s\r\n\r\n", bad[i]);
		ask(&r, req, &p);
		if (!CHECK_INT(p.status, 400))
			fprintf(stderr, "  case \"%s\"\n", bad[i]);
		check_body(&p, "400 Bad Request");
		check_common(&p, true);
	}
	/* two that differ; two the same are one */
	ask(&r,
	    "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
	    "Content-Length: 1\r\nContent-Length: 2\r\n\r\nab",
	    &p);
	CHECK_INT(p.status, 400);
	ask(&r,
	    "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
	    "Content-Length: 2\r\nContent-Length:  2 \r\n\r\nab",
	    &p);
	CHECK_INT(p.status, 200);
	CHECK_INT(calls, 1);
	rig_down(&r);
}

TEST(chunked_411)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r,
	    "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
	    "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
	    &p);
	CHECK_INT(p.status, 411);
	check_body(&p, "411 Length Required");
	check_common(&p, true);
	ask(&r,
	    "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
	    "Content-Length: 3\r\nTransfer-Encoding: identity\r\n\r\nabc",
	    &p);
	CHECK_INT(p.status, 411);
	CHECK_INT(calls, 0);
	rig_down(&r);
}

TEST(short_body)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	const char *req = "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
			  "Content-Length: 10\r\n\r\n01234";
	cli_send(&c, req, strlen(req));
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	advance(&r, HTTP_HEADER_MS - 1);
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	advance(&r, 1);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof && c.got.len == 0);
	CHECK_INT(calls, 0);
	cli_close(&c);

	/* the body ends early: closed, no call */
	cli_open(&r, &c);
	cli_send(&c, req, strlen(req));
	shutdown(c.fd, SHUT_WR);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.got.len == 0);
	CHECK_INT(calls, 0);
	cli_close(&c);
	CHECK_INT(webd_conns(&r.ctx), 0);
	rig_down(&r);
}

/* A route with a deadline of its own (deadline_ms, the restore's 70 s, ruling R5): its body
 * may come later than HTTP_HEADER_MS, counted from the connection's start still; a body
 * that is not whole by then gets no call. Other routes keep HTTP_HEADER_MS. */
TEST(route_deadline)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *head = "POST /api/long HTTP/1.1\r\nHost: h\r\n" AS("alice")
			   "Content-Length: 16\r\n\r\n01234567";
	struct cli c;
	cli_open(&r, &c);
	cli_pump(&r, &c); /* accepted now: the start */
	advance(&r, 3000); /* the head comes 3 s after the connection */
	cli_sends(&c, head);
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	advance(&r, HTTP_HEADER_MS);
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	advance(&r, 70000 - 3000 - HTTP_HEADER_MS - 1); /* 1 ms before 70 s from the start */
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	cli_sends(&c, "89abcdef");
	CLI_UNTIL(&r, &c, c.eof);
	static struct resp p;
	take_apart(&p, &c.got, c.eof);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"body\":\"0123456789abcdef\"") != NULL);
	CHECK_INT(calls, 1);
	cli_close(&c);

	/* not whole at 70 s from the start: closed, no answer, no call */
	cli_open(&r, &c);
	cli_pump(&r, &c); /* accepted now: the start */
	advance(&r, 3000);
	cli_sends(&c, head);
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	advance(&r, 70000 - 3000 - 1);
	cli_pump(&r, &c);
	CHECK(!c.eof);
	advance(&r, 1);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof && c.got.len == 0);
	CHECK_INT(calls, 1);
	cli_close(&c);

	/* another route still has HTTP_HEADER_MS */
	cli_open(&r, &c);
	cli_sends(&c, "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
		      "Content-Length: 16\r\n\r\n0123");
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	advance(&r, HTTP_HEADER_MS);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof && c.got.len == 0);
	CHECK_INT(calls, 1);
	cli_close(&c);
	CHECK_INT(webd_conns(&r.ctx), 0);
	rig_down(&r);
}

/* The body after the head, in later writes: answered as soon as it is whole. */
TEST(body_in_later_writes)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *head = "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
			   "Content-Length: 16\r\n\r\n";
	const char *body = "0123456789abcdef";
	for (int bytewise = 0; bytewise <= 1; bytewise++) {
		struct cli c;
		cli_open(&r, &c);
		if (bytewise) {
			struct buf b = {0};
			tg_request(&b, head, strlen(head));
			for (size_t i = 0; i < b.len; i++) {
				cli_send(&c, b.p + i, 1);
				cli_pump(&r, &c);
			}
			buf_free(&b);
		} else {
			cli_sends(&c, head);
		}
		for (int i = 0; i < 20; i++)
			cli_pump(&r, &c);
		CHECK(!c.eof && c.got.len == 0);
		CHECK_INT(calls, bytewise);
		if (bytewise) {
			for (const char *s = body; *s != '\0'; s++) {
				CHECK(c.got.len == 0);
				cli_send(&c, s, 1);
				cli_pump(&r, &c);
			}
		} else {
			cli_sends(&c, "01234567");
			for (int i = 0; i < 10; i++)
				cli_pump(&r, &c);
			CHECK(c.got.len == 0);
			cli_sends(&c, body + 8);
		}
		/* no time passes: the answer comes from the body's arrival, not a deadline */
		CLI_UNTIL(&r, &c, c.eof);
		static struct resp p;
		take_apart(&p, &c.got, c.eof);
		CHECK_INT(p.status, 200);
		CHECK(strstr(p.body, "\"body\":\"0123456789abcdef\"") != NULL);
		CHECK_INT(calls, bytewise + 1);
		cli_close(&c);
	}
	CHECK_INT(r.fk.mono_ms, 0);
	rig_down(&r);
}

/* A reply that runs out of memory from a route: the connection ends without an answer once
 * the call is over, nothing freed under it (ASan), nothing left open. */
TEST(oom_reply_closes)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	askf(&r, &p, "GET", "/oom", NULL);
	CHECK(p.eof);
	CHECK_INT(p.len, 0);
	CHECK_INT(calls, 1);
	/* JSON that could not be made: a 500 in its place (the later reply ignored) */
	askf(&r, &p, "GET", "/oom-json", NULL);
	CHECK_INT(p.status, 500);
	check_common(&p, true);
	CHECK(strstr(p.body, "after") == NULL);
	for (int i = 0; i < 50 && webd_conns(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_conns(&r.ctx), 0);
	rig_down(&r);
}

TEST(conn_cap)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c[WEBD_CONNS_MAX + 1];
	for (int i = 0; i < WEBD_CONNS_MAX; i++)
		cli_open(&r, &c[i]);
	for (int i = 0; i < 50 && webd_conns(&r.ctx) < WEBD_CONNS_MAX; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_conns(&r.ctx), WEBD_CONNS_MAX);
	cli_open(&r, &c[WEBD_CONNS_MAX]);
	CLI_UNTIL(&r, &c[WEBD_CONNS_MAX], c[WEBD_CONNS_MAX].eof);
	CHECK(c[WEBD_CONNS_MAX].eof && c[WEBD_CONNS_MAX].got.len == 0);
	CHECK_INT(webd_conns(&r.ctx), WEBD_CONNS_MAX);
	cli_close(&c[WEBD_CONNS_MAX]);
	/* the 16 are still served */
	const char *req = "GET /login HTTP/1.1\r\nHost: h\r\n\r\n";
	for (int i = 0; i < WEBD_CONNS_MAX; i++)
		cli_send(&c[i], req, strlen(req));
	for (int i = 0; i < WEBD_CONNS_MAX; i++) {
		CLI_UNTIL(&r, &c[i], c[i].eof);
		static struct resp p;
		take_apart(&p, &c[i].got, c[i].eof);
		CHECK_INT(p.status, 200);
		cli_close(&c[i]);
	}
	CHECK_INT(calls, WEBD_CONNS_MAX);
	/* and once they are gone, a new one is taken */
	static struct resp p;
	askf(&r, &p, "GET", "/login", NULL);
	CHECK_INT(p.status, 200);
	rig_down(&r);
}

TEST(defer_resume)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	const char *req = "GET /slow HTTP/1.1\r\nHost: h\r\n\r\n";
	cli_send(&c, req, strlen(req));
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	CHECK_INT(calls, 1);
	/* past the request's deadline: a deferred call has none */
	advance(&r, 12000);
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	CHECK_INT(webd_conns(&r.ctx), 1);
	advance(&r, 3000);
	CLI_UNTIL(&r, &c, c.eof);
	static struct resp p;
	take_apart(&p, &c.got, c.eof);
	CHECK_INT(p.status, 200);
	check_body(&p, "late\n");
	check_common(&p, true);
	cli_close(&c);
	for (int i = 0; i < 50 && webd_conns(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_conns(&r.ctx), 0);
	rig_down(&r);
}

/* Ruling C-12: a deferred call never resumed is answered 500 after WEBD_DEFER_MS, its gone
 * hook called first; one ended by webd_close gets its hook too. */
TEST(defer_backstop)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	gone_calls = 0;
	gone_arg = NULL;
	struct cli c;
	cli_open(&r, &c);
	const char *req = "GET /forever HTTP/1.1\r\nHost: h\r\n\r\n";
	cli_send(&c, req, strlen(req));
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	CHECK_INT(calls, 1);
	CHECK(c.got.len == 0); /* the resume from inside the route did nothing */
	advance(&r, WEBD_DEFER_MS - 1);
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	CHECK_INT(gone_calls, 0);
	advance(&r, 1);
	CHECK_INT(gone_calls, 1);
	CHECK(gone_arg == &gone_calls);
	CLI_UNTIL(&r, &c, c.eof);
	static struct resp p;
	take_apart(&p, &c.got, c.eof);
	CHECK_INT(p.status, 500);
	check_body(&p, "the unit did not finish this in time: look again in a minute\n");
	CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
	check_common(&p, true);
	cli_close(&c);
	for (int i = 0; i < 50 && webd_conns(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_conns(&r.ctx), 0);
	CHECK_INT(gone_calls, 1);

	/* a resumed call's hook is never called */
	cli_open(&r, &c);
	req = "GET /slow HTTP/1.1\r\nHost: h\r\n\r\n";
	cli_send(&c, req, strlen(req));
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	advance(&r, 15000);
	CLI_UNTIL(&r, &c, c.eof);
	take_apart(&p, &c.got, c.eof);
	CHECK_INT(p.status, 200);
	cli_close(&c);

	/* webd_close with a deferred call: its hook, then the connection freed (ASan: no use
	 * after, no leak) */
	cli_open(&r, &c);
	req = "GET /forever HTTP/1.1\r\nHost: h\r\n\r\n";
	cli_send(&c, req, strlen(req));
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	CHECK_INT(gone_calls, 1);
	webd_close(&r.ctx);
	CHECK_INT(gone_calls, 2);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof);
	cli_close(&c);
	guard_free(r.ctx.guard);
	store_close(&r.st);
	loop_free(r.l);
}

/* 1000 connections, each its own way: the descriptors open after are those before. */
static int fd_count(void)
{
	DIR *d = opendir("/proc/self/fd");
	if (d == NULL)
		return -1;
	int n = 0;
	while (readdir(d) != NULL)
		n++;
	closedir(d);
	return n;
}

TEST(fd_leak)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	int before = fd_count();
	REQUIRE(before > 0);
	for (int i = 0; i < 1000; i++) {
		struct cli c;
		cli_open(&r, &c);
		switch (i % 5) {
		case 0: /* a whole request, answered */
			cli_sends(&c, "GET /login HTTP/1.1\r\nHost: h\r\n\r\n");
			CLI_UNTIL(&r, &c, c.eof);
			break;
		case 1: /* gone at once */
			loop_once(r.l, 0);
			break;
		case 2: /* gone in the middle of the head */
			cli_sends(&c, "GET /login HT");
			for (int k = 0; k < 3; k++)
				cli_pump(&r, &c);
			break;
		case 3: /* gone before reading the answer */
			cli_sends(&c, "GET /api/me HTTP/1.1\r\nHost: h\r\n" AS("alice") "\r\n");
			loop_once(r.l, 0);
			break;
		case 4: /* a body that never comes, the client gone */
			cli_sends(&c, "POST /api/echo HTTP/1.1\r\nHost: h\r\n" AS("alice")
				 "Content-Length: 9\r\n\r\nab");
			for (int k = 0; k < 3; k++)
				cli_pump(&r, &c);
			break;
		}
		cli_close(&c);
	}
	for (int i = 0; i < 200 && webd_conns(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	advance(&r, HTTP_HEADER_MS + WEBD_DRAIN_MS + WEBD_WRITE_MS);
	CHECK_INT(webd_conns(&r.ctx), 0);
	CHECK_INT(fd_count(), before);
	rig_down(&r);
}

/* ---- the wrappers (W §1.2), the address, replies ---- */

TEST(wrappers_in_order)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	/* page */
	askf(&r, &p, "GET", "/", NULL);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	askf(&r, &p, "GET", "/", AS("newbie"));
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/password");
	askf(&r, &p, "GET", "/", AS("alice"));
	CHECK_INT(p.status, 200);
	check_body(&p, "ok\n");
	/* loggedIn: a user who must change the password passes */
	askf(&r, &p, "GET", "/password", NULL);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	askf(&r, &p, "GET", "/password", AS("newbie"));
	CHECK_INT(p.status, 200);
	/* api */
	askf(&r, &p, "GET", "/api/me", NULL);
	CHECK_INT(p.status, 401);
	CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
	check_body(&p, "not logged in\n");
	askf(&r, &p, "GET", "/api/me", AS("newbie"));
	CHECK_INT(p.status, 403);
	check_body(&p, "the password must be changed first\n");
	/* a session whose user is not in the store: logged in, not an administrator */
	askf(&r, &p, "GET", "/api/users", AS("ghost"));
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"only an administrator may manage users\"}\n");
	/* admin: the Origin for any method but GET (HEAD included), then the role */
	askf(&r, &p, "GET", "/api/users", AS("alice"));
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"only an administrator may manage users\"}\n");
	askf(&r, &p, "GET", "/api/users", AS("admin"));
	CHECK_INT(p.status, 200);
	askf(&r, &p, "HEAD", "/api/users", AS("admin"));
	CHECK_INT(p.status, 403);
	askf(&r, &p, "HEAD", "/api/users", AS("admin") ORIGIN);
	CHECK_INT(p.status, 200);
	askf(&r, &p, "DELETE", "/api/users/bob", AS("alice"));
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"not from the SLC16's own pages\"}\n");
	askf(&r, &p, "DELETE", "/api/users/bob", AS("alice") ORIGIN);
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"only an administrator may manage users\"}\n");
	askf(&r, &p, "DELETE", "/api/users/b%20o%2Fb", AS("admin") ORIGIN);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"seg\":[\"b o/b\"]") != NULL);
	CHECK(strstr(p.body, "\"port\":0") != NULL);
	/* manage: the Origin, then the port, then the right to manage it */
	const char *dis = "/api/ports/2/sessions/7/disconnect";
	askf(&r, &p, "POST", dis, AS("alice"));
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"not from the SLC16's own pages\"}\n");
	askf(&r, &p, "POST", "/api/ports/02/sessions/7/disconnect", AS("alice") ORIGIN);
	CHECK_INT(p.status, 404);
	check_body(&p, "{\"error\":\"no such port\"}\n");
	askf(&r, &p, "POST", "/api/ports/4/sessions/7/disconnect", AS("admin") ORIGIN);
	CHECK_INT(p.status, 404);
	askf(&r, &p, "POST", "/api/ports/1/sessions/7/disconnect", AS("alice") ORIGIN);
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"only someone who manages the port may do that\"}\n");
	askf(&r, &p, "POST", dis, AS("alice") ORIGIN);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"user\":\"alice\"") != NULL);
	CHECK(strstr(p.body, "\"port\":2,\"seg\":[\"7\"]") != NULL);
	askf(&r, &p, "POST", "/api/ports/1/sessions/7/disconnect", AS("admin") ORIGIN);
	CHECK_INT(p.status, 200);
	askf(&r, &p, "POST", dis, AS("newbie") ORIGIN);
	CHECK_INT(p.status, 403);
	check_body(&p, "the password must be changed first\n");
	/* the route's own Origin check, after the wrapper */
	askf(&r, &p, "PUT", "/api/ports/1", NULL);
	CHECK_INT(p.status, 401);
	askf(&r, &p, "PUT", "/api/ports/1", AS("alice"));
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"not from the SLC16's own pages\"}\n");
	static const char *const wrong[] = {
		"Origin: http://con-ng.example\r\n", "Origin: https://other.example\r\n",
		"Origin: null\r\n", "Origin: https://CON-NG.example\r\n",
		"Origin: https://con-ng.example:443\r\n", "Origin: https://con-ng.example/\r\n"};
	for (size_t i = 0; i < sizeof wrong / sizeof wrong[0]; i++) {
		char extra[256];
		snprintf(extra, sizeof extra, AS("alice") "%s", wrong[i]);
		askf(&r, &p, "PUT", "/api/ports/1", extra);
		CHECK_INT(p.status, 403);
	}
	/* {n} not a port is the route's to answer */
	askf(&r, &p, "PUT", "/api/ports/01", AS("alice") ORIGIN);
	CHECK_INT(p.status, 200);
	CHECK(strstr(p.body, "\"port\":0") != NULL);
	rig_down(&r);
}

TEST(client_address)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	askf(&r, &p, "GET", "/addr", NULL);
	CHECK(strstr(p.body, "\"addr\":\"127.0.0.1\"") != NULL);
	ask(&r, "GET /addr HTTP/1.1\r\nHost: h\r\n\r\n", &p);
	CHECK(strstr(p.body, "\"addr\":\"-\"") != NULL);
	ask(&r, "GET /addr HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 10.9.8.7, ::ffff:192.0.2.5\r\n\r\n",
	    &p);
	CHECK(strstr(p.body, "\"addr\":\"192.0.2.5\"") != NULL);
	ask(&r, "GET /addr HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 10.9.8.7, ::1\r\n\r\n", &p);
	CHECK(strstr(p.body, "\"addr\":\"::1\"") != NULL);
	rig_down(&r);
}

TEST(replies)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	/* a function that answers nothing: 200, no body (as Go) */
	askf(&r, &p, "GET", "/nothing", NULL);
	CHECK_INT(p.status, 200);
	CHECK(hval(&p, "Content-Type") == NULL);
	check_body(&p, "");
	check_common(&p, true);
	/* extra header lines on a redirect; a bad one and a fifth dropped; one reply only */
	askf(&r, &p, "GET", "/cookie", NULL);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	CHECK_STR(hval(&p, "Set-Cookie"),
		  "__Host-con-ng=x; Path=/; HttpOnly; Secure; SameSite=Strict");
	CHECK_STR(hval(&p, "X-Two"), "2");
	CHECK_STR(hval(&p, "X-Four"), "4");
	CHECK(hval(&p, "X-Five") == NULL);
	CHECK(hval(&p, "X-Bad") == NULL && hval(&p, "X-Injected") == NULL);
	check_body(&p, "<a href=\"/\">See Other</a>.\n\n");
	check_common(&p, true);
	/* control bytes in a location are dropped: no header line can be injected */
	askf(&r, &p, "GET", "/ctl", NULL);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(hval(&p, "Location"), "/aX-Injected: 1?q=1");
	CHECK(hval(&p, "X-Injected") == NULL);
	check_body(&p, "<a href=\"/aX-Injected: 1?q=1\">See Other</a>.\n\n");
	/* raw bytes as they are */
	askf(&r, &p, "GET", "/raw", NULL);
	CHECK_STR(p.raw, "HTTP/1.1 418 I'm a teapot\r\nContent-Length: 3\r\n\r\ntea");
	/* the connection handed over: webd lets go of it */
	struct cli c;
	cli_open(&r, &c);
	cli_sends(&c, "GET /upgrade HTTP/1.1\r\nHost: h\r\n\r\n");
	for (int i = 0; i < 50 && upgraded_fd < 0; i++)
		cli_pump(&r, &c);
	REQUIRE(upgraded_fd >= 0);
	CHECK_INT(webd_conns(&r.ctx), 0);
	/* every connection's send buffer is WEBD_SNDBUF, which the kernel doubles (ruling C-28):
	 * a terminal keeps it */
	int sndbuf = 0;
	socklen_t sl = sizeof sndbuf;
	CHECK(getsockopt(upgraded_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, &sl) == 0);
	CHECK_INT(sndbuf, 2 * WEBD_SNDBUF);
	advance(&r, HTTP_HEADER_MS + WEBD_WRITE_MS); /* no deadline of webd's closes it */
	CHECK(write(upgraded_fd, "UP", 2) == 2);
	CLI_UNTIL(&r, &c, c.got.len >= 2);
	CHECK_STR(buf_str(&c.got), "UP");
	close(upgraded_fd);
	CLI_UNTIL(&r, &c, c.eof);
	cli_close(&c);
	/* bytes after the head: no handover */
	upgraded_fd = -1;
	ask(&r, "GET /upgrade HTTP/1.1\r\nHost: h\r\n\r\nearly", &p);
	CHECK_INT(p.status, 400);
	check_body(&p, "no upgrade\n");
	CHECK_INT(upgraded_fd, -1);
	rig_down(&r);
}

/* web_plain_take (ruling C-26): the body's buffer is taken over, sent whole after the head,
 * HEAD gets the head alone; web_on_end runs once when the answer is out, or when the
 * connection ends before (the client gone). Under ASan: nothing leaks or is used freed. */
TEST(plain_take)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	ends = 0;
	taken_empty = false;
	cli_open(&r, &c);
	cli_sends(&c, "GET /take HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(taken_empty);
	const char *end = memmem(c.got.p, c.got.len, "\r\n\r\n", 4);
	REQUIRE(end != NULL);
	CHECK(strncmp(c.got.p, "HTTP/1.1 200 OK\r\n", 17) == 0);
	CHECK(memmem(c.got.p, (size_t)(end + 4 - c.got.p), "\r\nContent-Length: 300000\r\n", 26) != NULL);
	size_t body = c.got.len - (size_t)(end + 4 - c.got.p);
	CHECK_INT((long long)body, TAKE_LEN);
	bool same = body == TAKE_LEN;
	for (size_t i = 0; same && i < body; i++)
		same = end[4 + i] == take_byte(i);
	CHECK(same);
	CHECK_INT(ends, 1);
	cli_close(&c);
	/* HEAD: the head alone, the length told */
	cli_open(&r, &c);
	cli_sends(&c, "HEAD /take HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.got.len > 4 && memcmp(c.got.p + c.got.len - 4, "\r\n\r\n", 4) == 0);
	CHECK(memmem(c.got.p, c.got.len, "\r\nContent-Length: 300000\r\n", 26) != NULL);
	CHECK_INT(ends, 2);
	cli_close(&c);
	/* a client that goes before the answer is out: the end runs when the connection ends */
	cli_open(&r, &c);
	cli_sends(&c, "GET /take HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
	for (int i = 0; i < 50 && calls < 3; i++)
		loop_once(r.l, 2);
	CHECK_INT(ends, 2); /* 300000 bytes do not fit the socket: not out yet */
	cli_close(&c);
	for (int i = 0; i < 200 && webd_conns(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_conns(&r.ctx), 0);
	CHECK_INT(ends, 3);
	rig_down(&r);
}

/* The write deadline (ruling C-31): WEBD_WRITE_MS without progress ends the connection, every
 * send that makes progress starts it again, and WEBD_ANSWER_MS bounds the whole answer. The
 * client asks for /big and reads step bytes every gap ms of the fake clock until webd lets go
 * of the connection (the answer all sent, or cut), then what is left at once. The body's
 * length; *eof, whether the end was seen; *took, the ms from the request to webd letting go. */
static size_t slow_read(struct rig *r, size_t step, int64_t gap, bool *eof, int64_t *took)
{
	struct cli c;
	cli_open(r, &c);
	cli_sends(&c, "GET /big HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
	int64_t t0 = r->fk.mono_ms;
	for (int i = 0; i < 50 && calls == 0; i++)
		loop_once(r->l, 2);
	char b[8192];
	if (step > sizeof b)
		step = sizeof b;
	for (int rounds = 0; rounds < 100000 && webd_conns(&r->ctx) > 0; rounds++) {
		advance(r, gap);
		ssize_t k = read(c.fd, b, step);
		if (k > 0)
			buf_add(&c.got, b, (size_t)k);
		for (int i = 0; i < 4; i++)
			loop_once(r->l, 0); /* webd sends what now fits */
	}
	*took = r->fk.mono_ms - t0;
	for (int i = 0; i < 100000 && !c.eof; i++)
		cli_read(&c);
	*eof = c.eof;
	size_t got = c.got.len;
	const char *end = got > 0 ? memmem(c.got.p, got, "\r\n\r\n", 4) : NULL;
	size_t body = end != NULL ? got - (size_t)(end + 4 - c.got.p) : 0;
	bool same = true;
	for (size_t i = 0; same && i < body; i++)
		same = end[4 + i] == take_byte(i);
	CHECK(same);
	cli_close(&c);
	return body;
}

TEST(write_deadline_slow_reader)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	ends = 0;
	/* 8 KiB every 2 s (4 KiB/s): 1 MiB in about 4 minutes, all of it */
	bool eof;
	int64_t took;
	size_t body = slow_read(&r, 8192, 2000, &eof, &took);
	CHECK_INT((long long)body, BIG_LEN);
	CHECK(eof);
	CHECK_INT(ends, 1);
	CHECK_INT(webd_conns(&r.ctx), 0);
	rig_down(&r);
}

TEST(write_deadline_stalled_reader)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	ends = 0;
	/* reads 256 KiB at 8 KiB a second (well past the old 30 s for the whole answer), then
	 * nothing: cut WEBD_WRITE_MS after webd's last progress, which came with one of the
	 * client's reads (each time the socket had room: every 8 s or so here) */
	struct cli c;
	cli_open(&r, &c);
	cli_sends(&c, "GET /big HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
	for (int i = 0; i < 50 && calls == 0; i++)
		loop_once(r.l, 2);
	char b[8192];
	while (c.got.len < 256 * 1024) {
		advance(&r, 1000);
		ssize_t k = read(c.fd, b, sizeof b);
		REQUIRE(k > 0);
		buf_add(&c.got, b, (size_t)k);
		for (int i = 0; i < 4; i++)
			loop_once(r.l, 0);
	}
	CHECK_INT(webd_conns(&r.ctx), 1);
	advance(&r, WEBD_WRITE_MS - 10000);
	CHECK_INT(webd_conns(&r.ctx), 1); /* 20 s after the last read: still there */
	advance(&r, 10000);
	CHECK_INT(webd_conns(&r.ctx), 0); /* 30 s: cut */
	CHECK_INT(ends, 1);
	for (int i = 0; i < 1000 && !c.eof; i++)
		cli_read(&c);
	CHECK(c.eof);
	CHECK(c.got.len < BIG_LEN);
	cli_close(&c);
	rig_down(&r);
}

TEST(write_deadline_answer_cap)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	ends = 0;
	/* 3 KiB a second keeps making progress (the socket has room every 20 s or so) but would
	 * take nearly 6 minutes: cut at WEBD_ANSWER_MS */
	bool eof;
	int64_t took;
	size_t body = slow_read(&r, 3072, 1000, &eof, &took);
	CHECK(eof);
	CHECK(body < BIG_LEN);
	CHECK(took >= WEBD_ANSWER_MS - 1000);
	CHECK(took <= WEBD_ANSWER_MS + 1000);
	CHECK(body > BIG_LEN * 3 / 4); /* it was not the 30 s that cut it */
	CHECK_INT(ends, 1);
	CHECK_INT(webd_conns(&r.ctx), 0);
	rig_down(&r);
}

TEST(socket_file)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct stat st;
	REQUIRE(stat(r.sock, &st) == 0);
	CHECK(S_ISSOCK(st.st_mode));
	CHECK_INT(st.st_mode & 0777, 0666);
	/* a second server at the same path is refused in Go's words */
	struct webd_ctx other = r.ctx;
	other.srv = NULL;
	char err[512] = "";
	CHECK_INT(webd_listen(r.l, r.sock, &other, err, sizeof err), -1);
	char want[4400];
	snprintf(want, sizeof want, "%s is in use: is the service already running?", r.sock);
	CHECK_STR(err, want);
	/* an open connection is closed with the server */
	struct cli c;
	cli_open(&r, &c);
	for (int i = 0; i < 10; i++)
		cli_pump(&r, &c);
	CHECK_INT(webd_conns(&r.ctx), 1);
	rig_down(&r);
	cli_read(&c);
	CHECK(c.eof);
	cli_close(&c);
	CHECK(stat(r.sock, &st) != 0);
}
