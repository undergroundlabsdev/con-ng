/* SPDX-License-Identifier: GPL-2.0-only */
/* webd: see webd.h. The model is Go 1.27's net/http server and ServeMux as W/web.go uses
 * them (Handler, headers, loggedIn, page, api, admin, manage), with lighttpd in front: a
 * connection is one request, its state on the loop. */
#include "webd.h"
#include "web_proxy.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include "guard.h"
#include "safefile.h"
#include "syslabel.h"
#include "sysmgr.h"
#include "tmpl.h"
#include "usbmgr.h"
#include "unixsock.h"
#include "users.h"

#define ACCEPT_REST_MS 1000 /* out of descriptors: the listener rests this long */

enum cstate {
	C_HEAD,  /* reading the head */
	C_BODY,  /* reading the body */
	C_CALL,  /* the route's function is running (or deciding) */
	C_DEFER, /* waiting for web_resume */
	C_WRITE, /* writing the answer */
	C_DRAIN, /* answered, the writing side shut: dropping what comes until the peer closes */
};

struct conn {
	struct webd *srv;
	struct conn *prev, *next;
	int fd;
	enum cstate st;
	short events;
	int64_t timer;
	int64_t started; /* the loop's time at accept */
	char *in; /* the head, HTTP_HEADER_MAX bytes */
	size_t in_len, head_len;
	char *body;
	size_t body_len, body_want;
	unsigned long long clen; /* Content-Length (0 when none) */
	struct http_req req;
	struct web_call call;
	char user[64];
	char token[128];
	char *segs; /* the pattern's {name} values, unescaped */
	struct buf extra; /* web_header's lines, each with its CRLF */
	int nextra;
	struct buf out;
	size_t out_off;
	struct buf tail; /* the body after out, the reply's own buffer (web_plain_take) */
	size_t tail_off;
	int64_t answer_end; /* C_WRITE: the loop's time by which the answer must be out (C-31) */
	web_fn route_fn; /* C_BODY: the route's function, for when the body is whole */
	void (*gone)(void *arg); /* C_DEFER: web_defer_with's hook */
	void (*end)(void *arg);  /* web_on_end's hook, until it has run */
	void *end_arg;
	bool replied, deferred, upgraded, in_fn;
	enum web_hold_for hold; /* its place among the calls that wait (web_hold) */
	bool big; /* holds ctx->big_held (a body over WEBD_BIG_BODY) */
};

struct webd {
	struct loop *l;
	struct webd_ctx *ctx;
	char *path;
	int fd;
	int64_t rest_timer;
	struct conn *conns;
	int nconns;
	int held[WEB_HOLD_NFOR];
};

static void on_conn(struct loop *l, int fd, short revents, void *arg);
static void on_timer(struct loop *l, void *arg);

static struct conn *conn_of(struct web_call *c)
{
	return (struct conn *)(void *)((char *)c - offsetof(struct conn, call));
}

/* ---- a connection ---- */

/* A deferred call ends without web_resume: its hook first (once). */
static void defer_gone(struct conn *c)
{
	void (*gone)(void *) = c->gone;
	c->gone = NULL;
	if (gone != NULL)
		gone(c->call.arg);
}

/* The answer has been taken whole, or never will be: the place given back (web_hold),
 * web_on_end's hook (once). */
static void answer_over(struct conn *c)
{
	void (*end)(void *) = c->end;
	c->end = NULL;
	if (c->hold != WEB_HOLD_NONE)
		c->srv->held[c->hold]--;
	c->hold = WEB_HOLD_NONE;
	if (end != NULL)
		end(c->end_arg);
}

static void conn_free(struct conn *c)
{
	struct webd *srv = c->srv;
	if (c->st == C_DEFER)
		defer_gone(c);
	answer_over(c);
	if (c->big) {
		c->big = false;
		web_big_release(srv->ctx);
	}
	if (c->prev != NULL)
		c->prev->next = c->next;
	else
		srv->conns = c->next;
	if (c->next != NULL)
		c->next->prev = c->prev;
	srv->nconns--;
	loop_timer_cancel(srv->l, c->timer);
	if (c->fd >= 0) {
		loop_del_fd(srv->l, c->fd);
		close(c->fd);
	}
	/* the request may hold a password (a login form): wiped, the head's buffer too (it
	 * holds the first bytes of the body) */
	explicit_bzero(c->in, HTTP_HEADER_MAX);
	free(c->in);
	if (c->body != NULL)
		explicit_bzero(c->body, c->body_want);
	free(c->body);
	free(c->segs);
	/* the answer may hold a session's cookie (Set-Cookie) */
	if (c->extra.p != NULL)
		explicit_bzero(c->extra.p, c->extra.cap);
	buf_free(&c->extra);
	if (c->out.p != NULL)
		explicit_bzero(c->out.p, c->out.cap);
	buf_free(&c->out);
	buf_free(&c->tail);
	explicit_bzero(c, sizeof *c); /* the session's token and the user's name, copied */
	free(c);
}

static void conn_watch(struct conn *c, short ev)
{
	if (ev != c->events) {
		loop_mod_fd(c->srv->l, c->fd, ev);
		c->events = ev;
	}
}

static void conn_timer(struct conn *c, long ms)
{
	loop_timer_cancel(c->srv->l, c->timer);
	c->timer = ms > 0 ? loop_timer(c->srv->l, ms, false, on_timer, c) : 0;
	if (c->timer < 0)
		c->timer = 0; /* no memory for it: the connection has no deadline */
}

/* The answer in c->out is to be written: from the next round on. */
static void conn_answer(struct conn *c)
{
	c->replied = true;
	c->st = C_WRITE;
	c->answer_end = loop_now_ms(c->srv->l) + WEBD_ANSWER_MS;
	conn_timer(c, WEBD_WRITE_MS);
	conn_watch(c, POLLOUT);
}

/* Some of the answer went out: WEBD_WRITE_MS more for the next bytes (ruling C-31), never past
 * the answer's whole time. False when that is over (the caller ends the connection). */
static bool write_progress(struct conn *c)
{
	int64_t left = c->answer_end - loop_now_ms(c->srv->l);
	if (left <= 0)
		return false;
	conn_timer(c, left < WEBD_WRITE_MS ? (long)left : WEBD_WRITE_MS);
	return true;
}

/* No memory for the answer: the connection ends, without one, once the call is over
 * (conn_send frees it). No reply function frees the connection itself: the route's
 * function, and run() after it, still use the call. */
static void answer_oom(struct conn *c)
{
	if (c->replied || c->upgraded)
		return;
	c->out.oom = true;
	conn_answer(c);
}

static bool is_head(const struct conn *c)
{
	return strcmp(c->req.method, "HEAD") == 0;
}

/* The answer: the common head, pre (whole header lines of the reply's own, or NULL), the
 * call's extra lines, the body (none for HEAD; its length told all the same; body NULL: the
 * caller puts it in c->tail). */
static void reply(struct conn *c, int status, const char *ctype, const char *pre,
		  const char *body, size_t len)
{
	if (c->replied || c->upgraded)
		return;
	struct buf lines = {0};
	if (pre != NULL)
		buf_adds(&lines, pre);
	if (c->extra.len > 0)
		buf_add(&lines, c->extra.p, c->extra.len);
	http_head(&c->out, status, c->req.path, ctype, len, lines.len > 0 ? buf_str(&lines) : NULL);
	buf_free(&lines);
	if (!is_head(c) && body != NULL)
		buf_add(&c->out, body, len);
	conn_answer(c);
}

/* A refusal of the request as such, before any route (Go's own answers to a bad request,
 * with W §2.6's headers). */
static void refuse(struct conn *c, int status)
{
	char body[96];
	if (status == 505)
		snprintf(body, sizeof body, "505 HTTP Version Not Supported: unsupported protocol "
					    "version");
	else
		snprintf(body, sizeof body, "%d %s", status, http_status_text(status));
	http_head(&c->out, status, NULL, "text/plain; charset=utf-8", strlen(body), NULL);
	buf_adds(&c->out, body);
	conn_answer(c);
}

/* Write what is left of b from *off: 1 when it is all out, 0 when the socket takes no more
 * for now, -1 on an error. (*off tells the caller whether any went.) */
static int send_rest(struct conn *c, const struct buf *b, size_t *off)
{
	while (*off < b->len) {
		ssize_t n = send(c->fd, b->p + *off, b->len - *off, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n > 0) {
			*off += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return 0;
		return -1;
	}
	return 1;
}

/* Write what is left of the answer (out, then tail); once it is all out, shut the writing
 * side and drain. */
static void conn_send(struct conn *c)
{
	if (c->out.oom) {
		conn_free(c);
		return;
	}
	size_t before = c->out_off + c->tail_off;
	int r = send_rest(c, &c->out, &c->out_off);
	if (r == 1)
		r = send_rest(c, &c->tail, &c->tail_off);
	if (r == 0) {
		/* the deadline restarts on progress, within the answer's whole time */
		if (c->out_off + c->tail_off != before && !write_progress(c))
			conn_free(c);
		return;
	}
	if (r < 0) {
		conn_free(c);
		return;
	}
	buf_free(&c->tail);
	shutdown(c->fd, SHUT_WR);
	if (c->out.p != NULL)
		explicit_bzero(c->out.p, c->out.cap); /* a session's cookie, perhaps */
	buf_free(&c->out);
	answer_over(c);
	c->st = C_DRAIN;
	conn_timer(c, WEBD_DRAIN_MS);
	conn_watch(c, POLLIN);
}

/* ---- the route's function ---- */

/* Run fn on the call, then do what it left: nothing answered, nothing deferred, the
 * connection not taken, is Go's empty 200. May free c. */
static void run(struct conn *c, web_fn fn)
{
	c->st = C_CALL;
	c->deferred = false;
	c->gone = NULL;
	c->call.late = NULL;
	c->call.late_ms = 0;
	c->in_fn = true;
	fn(&c->call);
	c->in_fn = false;
	if (c->upgraded) {
		conn_free(c);
		return;
	}
	if (c->replied)
		return;
	if (c->deferred) {
		c->st = C_DEFER;
		/* the backstop (ruling C-12) */
		conn_timer(c, c->srv->ctx->defer_ms > 0 ? c->srv->ctx->defer_ms : c->call.late_ms > 0 ? c->call.late_ms : WEBD_DEFER_MS);
		conn_watch(c, 0);
		return;
	}
	reply(c, 200, NULL, NULL, "", 0);
}

/* ---- routing ---- */

static bool method_matches(const struct web_route *rt, const char *method)
{
	return strcmp(rt->method, method) == 0 ||
	       (strcmp(rt->method, "GET") == 0 && strcmp(method, "HEAD") == 0);
}

/* Whether pattern matches path (both from "/"; path escaped and clean), as ServeMux matches
 * segments: each of path's unescaped, a {name} a single non-empty one. With c, the values
 * are put in the call. */
static bool pattern_matches(const char *pattern, const char *path, struct conn *c)
{
	if (strcmp(pattern, "/{$}") == 0)
		return strcmp(path, "/") == 0;
	char seg[HTTP_HEADER_MAX];
	char *vals = NULL;
	size_t vo = 0;
	int nseg = 0;
	if (c != NULL) {
		vals = malloc(strlen(path) + 1); /* the values, each with its NUL, fit */
		if (vals == NULL)
			return false;
		free(c->segs);
		c->segs = vals;
	}
	const char *p = pattern, *s = path;
	while (*p == '/' && *s == '/') {
		p++;
		s++;
		const char *pe = strchr(p, '/');
		if (pe == NULL)
			pe = p + strlen(p);
		const char *se = strchr(s, '/');
		if (se == NULL)
			se = s + strlen(s);
		size_t sn = (size_t)(se - s), pn = (size_t)(pe - p);
		if (sn >= sizeof seg)
			return false;
		http_path_unescape(s, sn, seg);
		if (pn >= 2 && p[0] == '{' && pe[-1] == '}') {
			if (sn == 0)
				return false;
			if (c != NULL) {
				size_t vn = strlen(seg);
				memcpy(vals + vo, seg, vn + 1);
				if (pn == 3 && p[1] == 'n') {
					/* Go's hubOf: Atoi, 1 .. nhubs, and Itoa(n) the segment */
					int n;
					char canon[16];
					const struct webd_ctx *ctx = c->srv->ctx;
					if (go_atoi(seg, &n) == 0 && n >= 1 &&
					    (n <= ctx->nhubs || web_hub(ctx, n) != NULL) &&
					    snprintf(canon, sizeof canon, "%d", n) > 0 &&
					    strcmp(canon, seg) == 0)
						c->call.port = n;
				} else if (nseg < 4) {
					c->call.seg[nseg++] = vals + vo;
				}
				vo += vn + 1;
			}
		} else if (strlen(seg) != pn || memcmp(seg, p, pn) != 0) {
			return false;
		}
		p = pe;
		s = se;
	}
	return *p == '\0' && *s == '\0';
}

struct hub *web_hub(const struct webd_ctx *ctx, int n)
{
	if (n >= 1 && n <= ctx->nhubs)
		return ctx->hubs != NULL ? ctx->hubs[n - 1] : NULL;
	return usb_is(n) ? usbmgr_hub(ctx->usb, n) : sysmgr_hub(ctx->systems, n);
}

bool web_hidden(const struct webd_ctx *ctx, const char *user, int n)
{
	if (!port_own(n))
		return false;
	const struct user *u = store_lookup(ctx->store, user);
	return u == NULL || user_access(u, n) < LEVEL_WATCH;
}

bool web_same_origin(const struct web_call *c)
{
	const char *origin = http_get(c->req, "Origin");
	const char *host = http_get(c->req, "Host");
	if (origin == NULL)
		return false;
	if (host == NULL)
		host = "";
	return strncmp(origin, "https://", 8) == 0 && strcmp(origin + 8, host) == 0;
}

bool web_is_admin(const struct webd_ctx *ctx, const char *user)
{
	const struct user *u = store_lookup(ctx->store, user);
	return u != NULL && u->role == ROLE_ADMIN;
}

bool web_must_renew(struct webd_ctx *ctx, const struct user *u, const char *token)
{
	return u->must_change ||
	       (store_expired(ctx->store, u) &&
		!(token != NULL && ctx->session_outside != NULL && ctx->session_outside(ctx, token)));
}

/* Go's refused: the answer to a request that is nobody's, without a login or without the proof
 * that the login is this browser's own. A page's address gets the loader page (guard.h); a
 * download's gets it with 401, so that "Save link as" does not take it for the file. */
static void refused(struct web_call *call)
{
	struct webd_ctx *ctx = call->ctx;
	const char *path = call->req->path;
	bool get = strcmp(call->req->method, "GET") == 0 || strcmp(call->req->method, "HEAD") == 0;
	bool file = get && (strcmp(path, "/api/settings/backup") == 0 ||
			    strncmp(path, "/api/recovery/files/", 20) == 0 ||
			    (strncmp(path, "/api/ports/", 11) == 0 && strstr(path, "/snapshots/") != NULL));
	if (!file && (strncmp(path, "/api/", 5) == 0 || strncmp(path, "/ws/", 4) == 0)) {
		if (!call->proved && call->token != NULL && ctx->session_lone != NULL)
			ctx->session_lone(call);
		web_text(call, 401, "not logged in");
	} else if (get) {
		struct buf b = {0};
		guard_loader(&b, ctx->pages != NULL ? ctx->pages->assets : "");
		web_html(call, file ? 401 : 200, &b);
		buf_free(&b);
	} else {
		web_redirect(call, 303, "/login");
	}
}

/* W §1.2's wrapper of the route: true to go on, false when it answered. */
static bool wrap(struct conn *c, const struct web_route *rt)
{
	struct web_call *call = &c->call;
	if (rt->wrap == WRAP_NONE)
		return true;
	struct store *st = c->srv->ctx->store;
	if (rt->wrap == WRAP_LOGGED_IN || rt->wrap == WRAP_PAGE) {
		if (call->user == NULL) {
			refused(call);
			return false;
		}
		if (rt->wrap == WRAP_PAGE) {
			const struct user *u = store_lookup(st, call->user);
			if (u != NULL && web_must_renew(c->srv->ctx, u, call->token)) {
				web_redirect(call, 303, "/password");
				return false;
			}
		}
		return true;
	}
	/* api, and admin and manage inside it */
	if (call->user == NULL) {
		refused(call);
		return false;
	}
	const struct user *u = store_lookup(st, call->user);
	if (u != NULL && web_must_renew(c->srv->ctx, u, call->token)) {
		web_text(call, 403, "the password must be changed first");
		return false;
	}
	if (rt->wrap == WRAP_ADMIN) {
		if (strcmp(c->req.method, "GET") != 0 && !web_same_origin(call)) {
			web_fail(call, 403, "not from the SLC16's own pages");
			return false;
		}
		u = store_lookup(st, call->user);
		if (u == NULL || u->role != ROLE_ADMIN) {
			web_fail(call, 403, "only an administrator may manage users");
			return false;
		}
	} else if (rt->wrap == WRAP_MANAGE) {
		if (!web_same_origin(call)) {
			web_fail(call, 403, "not from the SLC16's own pages");
			return false;
		}
		if (call->port == 0 || web_hidden(c->srv->ctx, call->user, call->port)) {
			web_fail(call, 404, "no such port");
			return false;
		}
		u = store_lookup(st, call->user);
		if (u == NULL || user_access(u, call->port) < LEVEL_MANAGE) {
			web_fail(call, 403, "only someone who manages the port may do that");
			return false;
		}
	}
	return true;
}

/* Content-Length as Go reads it: every one the same, digits only (strconv.ParseUint, 63
 * bits), blanks around taken off. 0 and *n (0 when there is none), or -1. */
static int content_length(const struct http_req *r, unsigned long long *n)
{
	const char *first = NULL;
	*n = 0;
	for (int i = 0; i < r->nhdr; i++) {
		if (strcasecmp(r->hdr[i].name, "Content-Length") != 0)
			continue;
		const char *v = r->hdr[i].value;
		if (first == NULL)
			first = v;
		else if (strcmp(first, v) != 0)
			return -1;
	}
	if (first == NULL)
		return 0;
	if (first[0] == '\0')
		return -1;
	unsigned long long v = 0;
	for (const char *p = first; *p != '\0'; p++) {
		if (*p < '0' || *p > '9')
			return -1;
		unsigned d = (unsigned)(*p - '0');
		if (v > (((1ULL << 63) - 1) - d) / 10)
			return -1;
		v = v * 10 + d;
	}
	*n = v;
	return 0;
}

/* The head is whole: refuse it, redirect it, or find its route and go on. May free c. */
static void head_done(struct conn *c)
{
	struct webd_ctx *ctx = c->srv->ctx;
	struct web_call *call = &c->call;
	call->req = &c->req;
	call->ctx = ctx;
	c->req.body = "";
	c->req.body_len = 0;
	if (http_get(&c->req, "Transfer-Encoding") != NULL) {
		refuse(c, 411);
		return;
	}
	if (content_length(&c->req, &c->clen) != 0) {
		refuse(c, 400);
		return;
	}
	http_forwarded_for(&c->req, call->addr, sizeof call->addr);
	if (http_cookie(&c->req, WEB_COOKIE, c->token, sizeof c->token))
		call->token = c->token;
	/* before anything else looks at the address: a ticket is taken off it */
	call->proved = ctx->guard != NULL &&
		       guard_look(ctx->guard, &c->req, call->token, loop_now_ms(c->srv->l));

	/* ServeMux: the escaped path, cleaned */
	const char *t = c->req.target;
	size_t rawlen = strcspn(t, "?");
	struct buf esc = {0};
	http_escaped_path(&esc, t, rawlen, c->req.path);
	const char *escp = buf_str(&esc);
	size_t cap = esc.len + 2;
	char *clean = malloc(cap);
	if (escp == NULL || clean == NULL) {
		free(clean);
		buf_free(&esc);
		conn_free(c);
		return;
	}
	if (http_clean(escp, clean, cap)) {
		struct buf loc = {0};
		buf_adds(&loc, clean);
		if (c->req.query[0] != '\0') {
			buf_adds(&loc, "?");
			buf_adds(&loc, c->req.query);
		}
		web_redirect(call, 307, buf_str(&loc));
		buf_free(&loc);
		free(clean);
		buf_free(&esc);
		return;
	}
	buf_free(&esc);

	if (call->proved && ctx->session_user != NULL) {
		const char *name = ctx->session_user(ctx, call->token);
		if (name != NULL && strlen(name) < sizeof c->user) {
			memcpy(c->user, name, strlen(name) + 1);
			call->user = c->user;
			if (ctx->openings != NULL)
				web_proxy_seen(ctx, call->token, call->addr);
		}
	}

	const struct web_route *rt = NULL;
	for (int i = 0; i < ctx->nroutes; i++) {
		if (method_matches(&ctx->routes[i], c->req.method) &&
		    pattern_matches(ctx->routes[i].pattern, clean, NULL)) {
			rt = &ctx->routes[i];
			break;
		}
	}
	if (rt == NULL) {
		free(clean);
		if (call->user == NULL)
			refused(call);
		else
			web_text(call, 404, "404 page not found");
		return;
	}
	bool ok = pattern_matches(rt->pattern, clean, c);
	free(clean);
	if (!ok) { /* no memory for the values */
		conn_free(c);
		return;
	}
	if (!wrap(c, rt))
		return;
	if (rt->origin && !web_same_origin(call)) {
		web_fail(call, 403, "not from the SLC16's own pages");
		return;
	}
	if (rt->body_max == 0 || c->clen == 0) {
		run(c, rt->fn);
		return;
	}
	if (c->clen > rt->body_max) {
		web_fail(call, 413, "too large");
		return;
	}
	if (c->clen > WEBD_BIG_BODY) {
		/* one large body in all at a time (ruling D-11): refused from the head */
		if (ctx->big_held > 0) {
			if (rt->wrap == WRAP_API || rt->wrap == WRAP_ADMIN || rt->wrap == WRAP_MANAGE)
				web_fail(call, 429, WEBD_BUSY_TEXT);
			else
				web_text(call, 429, WEBD_BUSY_TEXT);
			return;
		}
		ctx->big_held++;
		c->big = true;
	}
	c->body_want = (size_t)c->clen;
	c->body = malloc(c->body_want + 1);
	if (c->body == NULL) {
		conn_free(c);
		return;
	}
	size_t have = c->in_len - c->head_len;
	if (have > c->body_want)
		have = c->body_want;
	memcpy(c->body, c->in + c->head_len, have);
	c->body_len = have;
	c->req.body = c->body;
	if (c->body_len == c->body_want) {
		c->req.body_len = c->body_len;
		run(c, rt->fn);
		return;
	}
	c->route_fn = rt->fn;
	c->st = C_BODY;
	if (rt->deadline_ms > 0) {
		/* the route's own deadline, from the connection's start as HTTP_HEADER_MS */
		int64_t left = c->started + rt->deadline_ms - loop_now_ms(c->srv->l);
		conn_timer(c, left > 0 ? (long)left : 1);
	}
	conn_watch(c, POLLIN);
}

/* ---- the loop's callbacks ---- */

static void read_head(struct conn *c)
{
	ssize_t n = read(c->fd, c->in + c->in_len, HTTP_HEADER_MAX - c->in_len);
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return;
	if (n <= 0) {
		conn_free(c); /* gone, or an error, before the head was whole: no answer */
		return;
	}
	c->in_len += (size_t)n;
	int rc = http_parse_head(c->in, c->in_len, &c->req, &c->head_len);
	if (rc == 1)
		return;
	if (rc != 0) {
		refuse(c, rc);
		return;
	}
	c->st = C_CALL;
	conn_watch(c, 0);
	head_done(c);
}

static void read_body(struct conn *c)
{
	ssize_t n = read(c->fd, c->body + c->body_len, c->body_want - c->body_len);
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return;
	if (n <= 0) {
		conn_free(c); /* a body shorter than its length: no call */
		return;
	}
	c->body_len += (size_t)n;
	if (c->body_len < c->body_want)
		return;
	c->req.body_len = c->body_len;
	conn_watch(c, 0);
	run(c, c->route_fn);
}

static void drain(struct conn *c)
{
	char b[4096];
	for (;;) {
		ssize_t n = read(c->fd, b, sizeof b);
		if (n > 0)
			continue;
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		conn_free(c);
		return;
	}
}

static void on_conn(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)fd;
	(void)revents;
	struct conn *c = arg;
	switch (c->st) {
	case C_HEAD:
		read_head(c);
		break;
	case C_BODY:
		read_body(c);
		break;
	case C_WRITE:
		conn_send(c);
		break;
	case C_DRAIN:
		drain(c);
		break;
	case C_CALL:
	case C_DEFER:
		break;
	}
}

/* The request's deadline (no answer), the answer's (the peer takes nothing), the drain's;
 * for a deferred call the backstop: its hook, then 500. */
static void on_timer(struct loop *l, void *arg)
{
	(void)l;
	struct conn *c = arg;
	c->timer = 0;
	if (c->st == C_DEFER) {
		defer_gone(c);
		c->st = C_CALL;
		c->deferred = false;
		web_text(&c->call, 500,
			 c->call.late != NULL ? c->call.late : "the unit did not finish this in time: look again in a minute");
		return;
	}
	conn_free(c);
}

/* ---- replies ---- */

void web_json(struct web_call *call, int status, const struct buf *json)
{
	struct conn *c = conn_of(call);
	if (json->oom) {
		web_text(call, 500, safefile_errstr(ENOMEM));
		return;
	}
	struct buf b = {0};
	if (json->len > 0)
		buf_add(&b, json->p, json->len);
	if (json->len == 0 || json->p[json->len - 1] != '\n')
		buf_adds(&b, "\n");
	reply(c, status, "application/json", NULL, b.p, b.len);
	buf_free(&b);
}

void web_fail(struct web_call *call, int status, const char *text)
{
	struct buf b = {0};
	buf_adds(&b, "{\"error\":");
	gj_quote(&b, text, strlen(text));
	buf_adds(&b, "}");
	web_json(call, status, &b);
	buf_free(&b);
}

void web_text(struct web_call *call, int status, const char *text)
{
	struct conn *c = conn_of(call);
	struct buf b = {0};
	buf_adds(&b, text);
	buf_adds(&b, "\n");
	reply(c, status, "text/plain; charset=utf-8", NULL, b.oom ? "" : b.p, b.oom ? 0 : b.len);
	buf_free(&b);
}

void web_html(struct web_call *call, int status, const struct buf *page)
{
	if (page->oom) {
		web_text(call, 500, safefile_errstr(ENOMEM));
		return;
	}
	reply(conn_of(call), status, "text/html; charset=utf-8", NULL, page->len > 0 ? page->p : "",
	      page->len);
}

void web_take(struct web_call *call, int status, const char *ctype, struct buf *body)
{
	struct conn *c = conn_of(call);
	if (body->oom || c->replied || c->upgraded) {
		bool oom = body->oom;
		buf_free(body);
		if (oom)
			web_text(call, 500, safefile_errstr(ENOMEM));
		return;
	}
	reply(c, status, ctype, NULL, NULL, body->len);
	if (!is_head(c)) {
		c->tail = *body; /* moved, not copied */
		c->tail_off = 0;
		*body = (struct buf){0};
	}
	buf_free(body);
}

void web_plain_take(struct web_call *call, int status, struct buf *text)
{
	web_take(call, status, "text/plain; charset=utf-8", text);
}

void web_plain(struct web_call *call, int status, const struct buf *text)
{
	if (text->oom) {
		web_text(call, 500, safefile_errstr(ENOMEM));
		return;
	}
	reply(conn_of(call), status, "text/plain; charset=utf-8", NULL, text->len > 0 ? text->p : "",
	      text->len);
}

void web_empty(struct web_call *call, int status)
{
	reply(conn_of(call), status, NULL, NULL, "", 0);
}

/* Go's htmlEscape (htmlReplacer). */
static void html_escape(struct buf *b, const char *s)
{
	for (; *s != '\0'; s++) {
		switch (*s) {
		case '&': buf_adds(b, "&amp;"); break;
		case '<': buf_adds(b, "&lt;"); break;
		case '>': buf_adds(b, "&gt;"); break;
		case '"': buf_adds(b, "&#34;"); break;
		case '\'': buf_adds(b, "&#39;"); break;
		default: buf_add(b, s, 1); break;
		}
	}
}

void web_redirect(struct web_call *call, int status, const char *location)
{
	struct conn *c = conn_of(call);
	/* http.Redirect: a path from "/" is cleaned, its trailing slash and query kept */
	struct buf url = {0};
	/* control bytes are dropped (a header line must not be injected; Go turns CR and LF
	 * into spaces, a deliberate difference, W §11) */
	struct buf safe = {0};
	for (const unsigned char *s = (const unsigned char *)location; *s != '\0'; s++)
		if (*s >= 0x20 && *s != 0x7f)
			buf_add(&safe, s, 1);
	if (safe.oom) {
		buf_free(&safe);
		answer_oom(c);
		return;
	}
	location = buf_str(&safe);
	if (location[0] == '/' && location[1] != '/') {
		size_t pn = strcspn(location, "?");
		char *p = malloc(pn + 1), *clean = malloc(pn + 2);
		if (p != NULL && clean != NULL) {
			memcpy(p, location, pn);
			p[pn] = '\0';
			http_clean(p, clean, pn + 2);
			buf_adds(&url, clean);
			buf_adds(&url, location + pn);
		} else {
			url.oom = true;
		}
		free(p);
		free(clean);
	} else {
		buf_adds(&url, location);
	}
	const char *u = url.oom ? NULL : buf_str(&url);
	if (u == NULL) {
		buf_free(&url);
		buf_free(&safe);
		answer_oom(c);
		return;
	}
	/* Location: hexEscapeNonASCII */
	struct buf pre = {0};
	buf_adds(&pre, "Location: ");
	for (const unsigned char *s = (const unsigned char *)u; *s != '\0'; s++) {
		if (*s >= 0x80)
			buf_addf(&pre, "%%%x", *s);
		else
			buf_add(&pre, s, 1);
	}
	buf_adds(&pre, "\r\n");
	bool get = strcmp(c->req.method, "GET") == 0;
	struct buf body = {0};
	if (get) {
		buf_adds(&body, "<a href=\"");
		html_escape(&body, u);
		buf_addf(&body, "\">%s</a>.\n\n", http_status_text(status));
	}
	reply(c, status, get || is_head(c) ? "text/html; charset=utf-8" : NULL, buf_str(&pre),
	      body.len > 0 ? body.p : "", body.len);
	buf_free(&body);
	buf_free(&pre);
	buf_free(&url);
	buf_free(&safe);
}

void web_raw(struct web_call *call, const struct buf *head_and_body)
{
	struct conn *c = conn_of(call);
	if (c->replied || c->upgraded)
		return;
	if (head_and_body->oom) {
		answer_oom(c);
		return;
	}
	buf_add(&c->out, head_and_body->p, head_and_body->len);
	conn_answer(c);
}

void web_on_end(struct web_call *call, void (*end)(void *arg), void *arg)
{
	struct conn *c = conn_of(call);
	c->end = end;
	c->end_arg = arg;
}

char *web_body_take(struct web_call *call, size_t *len)
{
	struct conn *c = conn_of(call);
	*len = 0;
	if (c->body == NULL || c->req.body_len == 0)
		return NULL;
	char *b = c->body;
	*len = c->req.body_len;
	c->big = false; /* a large body's hold goes with it: the caller's web_big_release */
	c->body = NULL;
	c->body_len = c->body_want = 0;
	c->req.body = "";
	c->req.body_len = 0;
	return b;
}

void web_big_release(struct webd_ctx *ctx)
{
	if (ctx != NULL && ctx->big_held > 0)
		ctx->big_held--;
}

void web_header(struct web_call *call, const char *line)
{
	struct conn *c = conn_of(call);
	size_t n = strlen(line);
	if (c->nextra >= WEBD_HEADER_LINES || n == 0 || n > WEBD_HEADER_LINE_MAX ||
	    strpbrk(line, "\r\n") != NULL)
		return;
	buf_add(&c->extra, line, n);
	buf_adds(&c->extra, "\r\n");
	c->nextra++;
}

bool web_hold(struct web_call *call, enum web_hold_for what)
{
	static const int most[WEB_HOLD_NFOR] = {
		[WEB_HOLD_LOGIN] = WEBD_HOLD_LOGINS,	 [WEB_HOLD_SAVE] = WEBD_HOLD_SAVES,
		[WEB_HOLD_READ] = WEBD_HOLD_READS,	 [WEB_HOLD_SEARCH] = WEBD_HOLD_SEARCHES,
		[WEB_HOLD_JOB] = WEBD_HOLD_JOBS,
	};
	struct conn *c = conn_of(call);
	int *held = c->srv->held, others = 0;
	if (c->hold == what)
		return true;
	for (int i = WEB_HOLD_NONE + 1; i < WEB_HOLD_NFOR; i++)
		others += i != WEB_HOLD_LOGIN ? held[i] : 0;
	if (c->hold != WEB_HOLD_NONE && c->hold != WEB_HOLD_LOGIN)
		others--; /* its own, which it would give back */
	if (held[what] >= most[what] || (what != WEB_HOLD_LOGIN && others >= WEBD_HOLD_OTHERS))
		return false;
	if (c->hold != WEB_HOLD_NONE)
		held[c->hold]--;
	held[what]++;
	c->hold = what;
	return true;
}

void web_defer_with(struct web_call *call, void (*gone)(void *arg), void *arg)
{
	struct conn *c = conn_of(call);
	if (c->in_fn && !c->replied && !c->upgraded) {
		c->deferred = true;
		c->gone = gone;
		call->arg = arg;
	}
}

void web_defer(struct web_call *call)
{
	web_defer_with(call, NULL, NULL);
}

void web_resume(struct web_call *call, web_fn fn)
{
	struct conn *c = conn_of(call);
	if (c->st == C_DEFER) {
		c->gone = NULL;
		run(c, fn);
	}
}

bool web_peer_gone(const struct web_call *call)
{
	/* the call is the connection's own: conn_of only computes its address */
	const struct conn *c = conn_of((struct web_call *)call);
	struct pollfd p = {.fd = c->fd};
	/* a local socket hangs up when the other end is closed, not when it only stops sending */
	return c->fd >= 0 && poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR)) != 0;
}

int web_upgrade(struct web_call *call, int *fd)
{
	struct conn *c = conn_of(call);
	if (!c->in_fn || c->replied || c->upgraded || c->in_len > c->head_len)
		return -1;
	loop_del_fd(c->srv->l, c->fd);
	conn_timer(c, 0);
	*fd = c->fd;
	c->fd = -1;
	c->upgraded = true;
	c->deferred = false;
	return 0;
}

int web_handoff(struct web_call *call, int (*give)(int fd, const char *early, size_t n, void *arg),
		void *arg)
{
	struct conn *c = conn_of(call);
	if (!c->in_fn || c->replied || c->upgraded || c->deferred)
		return -1;
	size_t n = c->in_len - c->head_len;
	if (n > c->clen)
		n = (size_t)c->clen;
	int rc = give(c->fd, c->in + c->head_len, n, arg);
	if (rc == 0)
		c->upgraded = true; /* run() closes it here */
	return rc;
}

unsigned long long web_length(const struct web_call *call)
{
	return conn_of((struct web_call *)(uintptr_t)call)->clen;
}

/* ---- the server ---- */

static void conn_new(struct webd *srv, int fd)
{
	struct conn *c = calloc(1, sizeof *c);
	if (c == NULL || (c->in = malloc(HTTP_HEADER_MAX)) == NULL) {
		free(c);
		close(fd);
		return;
	}
	int sndbuf = WEBD_SNDBUF; /* ruling C-28; if it cannot be set, the default stands */
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
	c->srv = srv;
	c->fd = fd;
	c->started = loop_now_ms(srv->l);
	c->st = C_HEAD;
	c->events = POLLIN;
	if (loop_add_fd(srv->l, fd, POLLIN, on_conn, c) != 0) {
		free(c->in);
		free(c);
		close(fd);
		return;
	}
	c->timer = loop_timer(srv->l, HTTP_HEADER_MS, false, on_timer, c);
	if (c->timer < 0) {
		loop_del_fd(srv->l, fd);
		free(c->in);
		free(c);
		close(fd);
		return;
	}
	c->next = srv->conns;
	if (c->next != NULL)
		c->next->prev = c;
	srv->conns = c;
	srv->nconns++;
}

static void rest_over(struct loop *l, void *arg)
{
	struct webd *srv = arg;
	srv->rest_timer = 0;
	loop_mod_fd(l, srv->fd, POLLIN);
}

static void on_listen(struct loop *l, int fd, short revents, void *arg)
{
	(void)revents;
	struct webd *srv = arg;
	for (int i = 0; i < 16; i++) {
		int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (c >= 0) {
			if (srv->nconns >= WEBD_CONNS_MAX)
				close(c); /* ruling R6: the 17th is closed at accept */
			else
				conn_new(srv, c);
			continue;
		}
		if (errno == EINTR || errno == ECONNABORTED)
			continue;
		if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
			/* not to be told again at once, for ever: rest a while */
			loop_mod_fd(l, fd, 0);
			srv->rest_timer = loop_timer(l, ACCEPT_REST_MS, false, rest_over, srv);
			if (srv->rest_timer < 0) {
				srv->rest_timer = 0;
				loop_mod_fd(l, fd, POLLIN);
			}
		}
		return;
	}
}

int webd_listen(struct loop *l, const char *path, struct webd_ctx *ctx, char *err,
		size_t errlen)
{
	int fd = unixsock_listen(path, WEBD_MODE, err, errlen);
	if (fd < 0)
		return -1;
	struct webd *srv = calloc(1, sizeof *srv);
	if (srv == NULL || (srv->path = strdup(path)) == NULL)
		goto oom;
	srv->l = l;
	srv->ctx = ctx;
	srv->fd = fd;
	if (loop_add_fd(l, fd, POLLIN, on_listen, srv) != 0)
		goto oom;
	ctx->loop = l;
	ctx->srv = srv;
	return 0;
oom:
	if (srv != NULL)
		free(srv->path);
	free(srv);
	unixsock_close(fd, path);
	if (err != NULL && errlen > 0)
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	return -1;
}

void webd_close(struct webd_ctx *ctx)
{
	struct webd *srv = ctx->srv;
	if (srv == NULL)
		return;
	while (srv->conns != NULL)
		conn_free(srv->conns);
	loop_timer_cancel(srv->l, srv->rest_timer);
	loop_del_fd(srv->l, srv->fd);
	unixsock_close(srv->fd, srv->path);
	free(srv->path);
	free(srv);
	ctx->srv = NULL;
}

int webd_conns(const struct webd_ctx *ctx)
{
	return ctx->srv != NULL ? ctx->srv->nconns : 0;
}

int webd_held(const struct webd_ctx *ctx, enum web_hold_for what)
{
	return ctx->srv != NULL ? ctx->srv->held[what] : 0;
}
