/* SPDX-License-Identifier: GPL-2.0-only */
/* web_term: see web_term.h. The model is W/web.go socket with coder/websocket v1.8.15: its
 * goroutines (browser to device, device to browser, the recheck ticker) become one
 * terminal's state on the loop, as console-c's attach server does for SSH (attachd.c), and
 * the hub client's Recv its notify function and client_peek. */
#include "web_term.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include "audit.h"
#include "gojson.h"
#include "guard.h"
#include "http.h"
#include "hub.h"
#include "syslabel.h"
#include "sysproc.h"
#include "users.h"
#include "wsproto.h"

#define IN_MAX 4096 /* the socket is read this much at a time */
#define NAME_LEN 64
#define TOKEN_LEN 128

enum tstate {
	T_LIVE,    /* attached: the device's bytes both ways */
	T_CLOSING, /* the close is going out, or gone and the browser's awaited */
};

struct term {
	struct web_terms *ts;
	struct term *prev, *next;
	int fd;
	short events; /* what the loop watches */
	enum tstate st;
	struct client *c; /* the hub's client; NULL once it has left */
	bool ended;       /* the hub ended it: what it queued goes, then the close */
	int port;
	bool watching;
	char user[NAME_LEN];
	char token[TOKEN_LEN]; /* the handshake's cookie (W §4.5) */
	struct ws_rx rx;
	unsigned char in[IN_MAX]; /* read from the socket, not yet taken by the reader */
	size_t in_off, in_len;
	const unsigned char *pend; /* a binary message's bytes the device has not taken yet */
	size_t pend_len;           /* (in rx's room: the reader is not called meanwhile) */
	struct buf ctl;            /* control frames waiting for the frame going out to end */
	bool pong_waiting;         /* ctl holds a pong: the socket is not read meanwhile */
	struct buf out;            /* what goes out now: a control frame, or a data frame's head */
	size_t out_off;
	size_t frame_left; /* the data frame's payload still to go, from the client's queue */
	int64_t wtimer;    /* the frame going out: WEB_WRITE_MS */
	int64_t ctimer;    /* the close sent: WEB_CLOSE_MS for the browser's */
	int64_t kick;      /* the hub's news: handled in the next round */
	int close_code;
	char close_reason[WS_REASON_MAX + 1];
	bool close_queued; /* the close frame is in ctl or out */
	bool close_sent;
	bool peer_closed; /* the browser's close came */
};

struct web_terms {
	struct loop *l;
	struct webd_ctx *ctx;
	struct term *list;
	int n;
	int64_t recheck_timer, ping_timer;
};

static void on_term(struct loop *l, int fd, short revents, void *arg);

/* ---- a terminal's end ---- */

static void drop_client(struct term *t)
{
	if (t->c != NULL) {
		hub_detach(t->c);
		t->c = NULL;
	}
}

static void wipe_buf(struct buf *b)
{
	if (b->p != NULL)
		explicit_bzero(b->p, b->cap);
	buf_free(b);
}

static void term_free(struct term *t)
{
	struct web_terms *ts = t->ts;
	if (t->prev != NULL)
		t->prev->next = t->next;
	else
		ts->list = t->next;
	if (t->next != NULL)
		t->next->prev = t->prev;
	ts->n--;
	loop_timer_cancel(ts->l, t->wtimer);
	loop_timer_cancel(ts->l, t->ctimer);
	loop_timer_cancel(ts->l, t->kick);
	loop_del_fd(ts->l, t->fd);
	close(t->fd);
	drop_client(t);
	ws_rx_free(&t->rx);
	wipe_buf(&t->ctl);
	wipe_buf(&t->out);
	explicit_bzero(t, sizeof *t);
	free(t);
}

/* Close with code and reason (W §4.4): no new output frame, the one going out finished, then
 * the client leaves and the close frame goes (term_flush does it). Typing waiting for the
 * device is dropped. The first close asked for is the one sent. */
static void term_close(struct term *t, int code, const char *reason, size_t rlen)
{
	if (t->st == T_CLOSING)
		return;
	t->st = T_CLOSING;
	t->close_code = code;
	if (rlen > WS_REASON_MAX)
		rlen = WS_REASON_MAX;
	memcpy(t->close_reason, reason, rlen);
	t->close_reason[rlen] = '\0';
	t->pend = NULL;
	t->pend_len = 0;
}

static void term_close_text(struct term *t, int code, const char *reason)
{
	term_close(t, code, reason, strlen(reason));
}

/* ---- the loop ---- */

static void on_wtimer(struct loop *l, void *arg)
{
	(void)l;
	struct term *t = arg;
	t->wtimer = 0;
	term_free(t); /* a frame not taken in 30 s: Go cancels and closes, saying nothing */
}

static void on_ctimer(struct loop *l, void *arg)
{
	(void)l;
	struct term *t = arg;
	t->ctimer = 0;
	term_free(t); /* the browser did not answer the close */
}

static void set_timer(struct term *t, int64_t *id, long ms, loop_timer_fn fn)
{
	loop_timer_cancel(t->ts->l, *id);
	*id = loop_timer(t->ts->l, ms, false, fn, t);
	if (*id < 0)
		*id = 0; /* no memory for it: no deadline */
}

/* Whether the socket is to be read: not while typing waits for the device or a pong waits
 * to go (Go's reader waits for its pong's write), nor while bytes already read wait. */
static bool may_read(const struct term *t)
{
	if (t->st == T_CLOSING)
		return true; /* what comes is read and dropped, the browser's close looked for */
	return t->pend_len == 0 && !t->pong_waiting && t->in_off == t->in_len;
}

/* Whether anything is to be sent now. */
static bool pending(struct term *t)
{
	if (t->out_off < t->out.len || t->frame_left > 0 || t->ctl.len > 0)
		return true;
	if (t->close_sent)
		return false;
	if (t->st == T_CLOSING)
		return !t->close_queued;
	const void *p;
	return t->c != NULL && (t->ended || client_peek(t->c, &p) > 0);
}

static void term_watch(struct term *t)
{
	short ev = 0;
	if (may_read(t))
		ev |= POLLIN;
	else
		ev |= POLLRDHUP; /* reading waits: only whether the browser has gone */
	if (pending(t))
		ev |= POLLOUT;
	if (ev != t->events) {
		loop_mod_fd(t->ts->l, t->fd, ev);
		t->events = ev;
	}
}

/* Between frames: what goes next into out (a frame's head, or control frames), or what is
 * done. false if the terminal is freed; *more false when there is nothing to send. */
static bool next_frame(struct term *t, bool *more)
{
	struct web_terms *ts = t->ts;
	*more = true;
	loop_timer_cancel(ts->l, t->wtimer);
	t->wtimer = 0;
	wipe_buf(&t->out);
	t->out_off = 0;
	if (t->ctl.len > 0) {
		t->out = t->ctl;
		t->ctl = (struct buf){0};
		t->pong_waiting = false;
		if (t->out.oom) {
			term_free(t);
			return false;
		}
		set_timer(t, &t->wtimer, WEB_WRITE_MS, on_wtimer);
		return true;
	}
	if (t->close_queued) {
		/* the close frame is out */
		t->close_sent = true;
		*more = false;
		if (t->peer_closed) {
			term_free(t);
			return false;
		}
		if (t->ctimer == 0)
			set_timer(t, &t->ctimer, WEB_CLOSE_MS, on_ctimer);
		return true;
	}
	if (t->st == T_CLOSING) {
		drop_client(t); /* Go's cl.Close once the handler returns */
		ws_close_frame(&t->ctl, t->close_code, t->close_reason);
		t->close_queued = true;
		return true;
	}
	if (t->c == NULL) {
		*more = false;
		return true;
	}
	const void *p;
	size_t n = client_peek(t->c, &p);
	if (n > 0) {
		unsigned char h[10];
		buf_add(&t->out, h, ws_frame_head(h, WS_BINARY, n));
		if (t->out.oom) {
			term_free(t);
			return false;
		}
		t->frame_left = n;
		set_timer(t, &t->wtimer, WEB_WRITE_MS, on_wtimer);
		return true;
	}
	if (t->ended) {
		/* what the hub queued is out: its reason (Go: all but ErrClosed) */
		if (client_end(t->c) == CLIENT_CLOSED) {
			term_free(t);
			return false;
		}
		term_close_text(t, WS_POLICY, client_reason(t->c));
		return true;
	}
	*more = false;
	return true;
}

/* Send what waits, as much as the socket takes now. false if the terminal is freed. */
static bool term_flush(struct term *t)
{
	for (;;) {
		const void *p;
		size_t n;
		bool own = t->out_off < t->out.len;
		if (own) {
			p = t->out.p + t->out_off;
			n = t->out.len - t->out_off;
		} else if (t->frame_left > 0) {
			n = client_peek(t->c, &p);
			if (n > t->frame_left)
				n = t->frame_left;
		} else {
			bool more;
			if (!next_frame(t, &more))
				return false;
			if (!more)
				break;
			continue;
		}
		ssize_t w = send(t->fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (w > 0) {
			if (own) {
				t->out_off += (size_t)w;
			} else {
				client_consumed(t->c, (size_t)w);
				t->frame_left -= (size_t)w;
			}
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			break;
		term_free(t); /* the browser has gone */
		return false;
	}
	term_watch(t);
	return true;
}

/* A binary message's bytes to the device, in pieces of at most WEB_PIECE; when the device
 * takes nothing the rest waits for CLIENT_ROOM. */
static void feed(struct term *t)
{
	while (t->pend_len > 0 && t->c != NULL && !t->ended) {
		size_t n = t->pend_len < WEB_PIECE ? t->pend_len : WEB_PIECE;
		long k = hub_write(t->c, t->pend, n);
		if (k == 0)
			return; /* full: on CLIENT_ROOM */
		if (k < 0)
			break; /* the client has ended: its notify function says so */
		t->pend += n;
		t->pend_len -= n;
	}
	t->pend = NULL;
	t->pend_len = 0;
}

/* Whether the session of the handshake's cookie still holds (Go's valid). */
static bool session_valid(struct term *t)
{
	struct webd_ctx *ctx = t->ts->ctx;
	return ctx->session_user != NULL && ctx->session_user(ctx, t->token) != NULL;
}

/* A message from the browser (W §4.2). */
static void message(struct term *t, const struct ws_msg *m)
{
	struct webd_ctx *ctx = t->ts->ctx;
	switch (m->opcode) {
	case WS_PING:
		if (t->st == T_LIVE) {
			ws_frame(&t->ctl, WS_PONG, m->data, m->len);
			t->pong_waiting = true;
		}
		return;
	case WS_PONG:
		return;
	case WS_CLOSE:
		t->peer_closed = true;
		/* answered with its code and reason (an empty close with an empty one) */
		term_close(t, m->code, m->reason != NULL ? m->reason : "", m->reason_len);
		return;
	default:
		break;
	}
	if (t->st != T_LIVE)
		return;
	if (!session_valid(t)) {
		term_close_text(t, WS_POLICY, "logged out");
		return;
	}
	if (t->watching || t->c == NULL || t->ended)
		return; /* what a watcher sends goes nowhere */
	if (m->opcode == WS_TEXT) {
		char err[128];
		if (m->len == 5 && memcmp(m->data, "break", 5) == 0)
			hub_break(web_hub(ctx, t->port), err, sizeof err); /* Go ignores its end */
		else if (m->len == 3 && memcmp(m->data, "dtr", 3) == 0)
			hub_dtr(web_hub(ctx, t->port), t->user, err, sizeof err);
		return;
	}
	t->pend = m->data;
	t->pend_len = m->len;
	feed(t);
}

/* Take what was read, message by message, while typing does not wait. */
static void take_input(struct term *t)
{
	while (t->in_off < t->in_len && t->pend_len == 0) {
		if (t->rx.err_code != 0) {
			t->in_off = t->in_len; /* after a protocol error: dropped */
			break;
		}
		size_t used;
		struct ws_msg m;
		int rc = ws_read(&t->rx, t->in + t->in_off, t->in_len - t->in_off, &used, &m);
		t->in_off += used;
		if (rc < 0) {
			term_close_text(t, m.code, m.reason);
			continue;
		}
		if (rc == 1)
			message(t, &m);
	}
	if (t->in_off == t->in_len) {
		explicit_bzero(t->in, t->in_len); /* typing */
		t->in_off = t->in_len = 0;
	}
}

/* Read the socket. false if the terminal is freed. */
static bool term_read(struct term *t)
{
	if (t->in_off < t->in_len) {
		take_input(t); /* what was read before goes first (closing, nothing waits) */
		if (t->in_off < t->in_len)
			return true;
	}
	ssize_t k = recv(t->fd, t->in, sizeof t->in, 0);
	if (k > 0) {
		t->in_off = 0;
		t->in_len = (size_t)k;
		take_input(t);
		return true;
	}
	if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return true;
	term_free(t); /* the browser has gone: the client leaves at once */
	return false;
}

/* After the hub's news or a send: typing waiting goes on, what was read is taken, what
 * waits is sent. */
static void term_run(struct term *t)
{
	if (t->pend_len > 0)
		feed(t);
	take_input(t);
	term_flush(t);
}

static void on_kick(struct loop *l, void *arg)
{
	(void)l;
	struct term *t = arg;
	t->kick = 0;
	term_run(t);
}

/* The hub's news about the client: here only the client is looked at and the loop changed
 * (hub.h); the work is done in the next round (a send is tried without waiting for POLLOUT,
 * as attachd's). */
static void on_client(struct client *c, int what, void *arg)
{
	(void)c;
	struct term *t = arg;
	if (what & CLIENT_ENDED)
		t->ended = true;
	if (t->kick == 0) {
		t->kick = loop_timer(t->ts->l, 0, false, on_kick, t);
		if (t->kick < 0) {
			t->kick = 0; /* no memory: POLLOUT will do */
			t->events |= POLLOUT;
			loop_mod_fd(t->ts->l, t->fd, t->events);
		}
	}
}

static void on_term(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)fd;
	struct term *t = arg;
	if ((revents & (POLLOUT | POLLERR | POLLHUP)) && pending(t) && !term_flush(t))
		return;
	if (t->events & POLLIN) {
		if ((revents & (POLLIN | POLLERR | POLLHUP)) && !term_read(t))
			return;
	} else if (revents & (POLLERR | POLLHUP | POLLRDHUP)) {
		term_free(t); /* gone while its typing waited */
		return;
	}
	term_flush(t);
}

/* ---- the table's timers ---- */

/* Every WEB_RECHECK_MS (W §4.5): the session, the right to watch, the right to use. */
static void recheck(struct loop *l, void *arg)
{
	(void)l;
	struct web_terms *ts = arg;
	struct term *next;
	for (struct term *t = ts->list; t != NULL; t = next) {
		next = t->next;
		if (t->st != T_LIVE || t->ended)
			continue; /* (an ended client's own reason comes once its queue is out) */
		const char *why = NULL;
		if (!session_valid(t)) {
			why = "logged out";
		} else {
			const struct user *u = store_lookup(ts->ctx->store, t->user);
			enum level lv = u != NULL ? user_access(u, t->port) : LEVEL_NONE;
			if (lv < LEVEL_WATCH)
				why = "you may no longer use this port";
			else if (!t->watching && lv < LEVEL_USE)
				why = "you may now only watch this port: reconnect";
		}
		if (why != NULL) {
			term_close_text(t, WS_POLICY, why);
			term_flush(t);
		}
	}
}

/* Every WEB_PING_MS (ruling R7): a ping to every open terminal. */
static void ping_all(struct loop *l, void *arg)
{
	(void)l;
	struct web_terms *ts = arg;
	struct term *next;
	for (struct term *t = ts->list; t != NULL; t = next) {
		next = t->next;
		if (t->st != T_LIVE)
			continue;
		ws_frame(&t->ctl, WS_PING, "", 0);
		term_flush(t);
	}
}

struct web_terms *web_terms_new(struct webd_ctx *ctx, struct loop *l)
{
	struct web_terms *ts = calloc(1, sizeof *ts);
	if (ts == NULL)
		return NULL;
	ts->l = l;
	ts->ctx = ctx;
	ts->recheck_timer = loop_timer(l, WEB_RECHECK_MS, true, recheck, ts);
	ts->ping_timer = loop_timer(l, WEB_PING_MS, true, ping_all, ts);
	if (ts->recheck_timer < 0 || ts->ping_timer < 0) {
		loop_timer_cancel(l, ts->recheck_timer);
		loop_timer_cancel(l, ts->ping_timer);
		free(ts);
		errno = ENOMEM;
		return NULL;
	}
	return ts;
}

void web_terms_free(struct web_terms *ts)
{
	if (ts == NULL)
		return;
	while (ts->list != NULL)
		term_free(ts->list);
	loop_timer_cancel(ts->l, ts->recheck_timer);
	loop_timer_cancel(ts->l, ts->ping_timer);
	free(ts);
}

int web_terms_count(const struct web_terms *ts)
{
	return ts != NULL ? ts->n : 0;
}

/* ---- the handshake ---- */

/* Whether the request's name headers hold token, split on commas, case ignored (coder's
 * headerContainsTokenIgnoreCase). */
static bool has_token(const struct http_req *r, const char *name, const char *token)
{
	size_t tl = strlen(token);
	for (int i = 0; i < r->nhdr; i++) {
		if (strcasecmp(r->hdr[i].name, name) != 0)
			continue;
		const char *s = r->hdr[i].value;
		for (;;) {
			size_t n = strcspn(s, ",");
			const char *a = s, *b = s + n;
			while (a < b && (*a == ' ' || *a == '\t'))
				a++;
			while (b > a && (b[-1] == ' ' || b[-1] == '\t'))
				b--;
			if ((size_t)(b - a) == tl && strncasecmp(a, token, tl) == 0)
				return true;
			if (s[n] == '\0')
				break;
			s += n + 1;
		}
	}
	return false;
}

/* Go's http.Error with "TEXT %q" of v (v NULL: ""). */
static void refuse_q(struct web_call *c, int status, const char *text, const char *v,
		     const char *tail)
{
	struct buf b = {0};
	buf_adds(&b, text);
	go_quote(&b, v != NULL ? v : "", v != NULL ? strlen(v) : 0);
	buf_adds(&b, tail);
	const char *s = buf_str(&b);
	web_text(c, status, s != NULL ? s : "");
	buf_free(&b);
}

/* coder/websocket's verifyClientRequest (W §4.1 step 7): 0 and the accept key, or -1 when it
 * answered. */
static int verify(struct web_call *c, char accept[29])
{
	const struct http_req *r = c->req;
	if (r->minor < 1) {
		char proto[32];
		snprintf(proto, sizeof proto, "HTTP/1.%d", r->minor);
		refuse_q(c, 426, "WebSocket protocol violation: handshake request must be at least "
				 "HTTP/1.1: ",
			 proto, "");
		return -1;
	}
	if (!has_token(r, "Connection", "Upgrade")) {
		web_header(c, "Upgrade: websocket");
		refuse_q(c, 426, "WebSocket protocol violation: Connection header ",
			 http_get(r, "Connection"), " does not contain Upgrade");
		return -1;
	}
	if (!has_token(r, "Upgrade", "websocket")) {
		web_header(c, "Upgrade: websocket");
		refuse_q(c, 426, "WebSocket protocol violation: Upgrade header ",
			 http_get(r, "Upgrade"), " does not contain websocket");
		return -1;
	}
	if (strcmp(r->method, "GET") != 0) {
		refuse_q(c, 405, "WebSocket protocol violation: handshake request method is not GET "
				 "but ",
			 r->method, "");
		return -1;
	}
	const char *v = http_get(r, "Sec-WebSocket-Version");
	if (v == NULL || strcmp(v, "13") != 0) {
		web_header(c, "Sec-Websocket-Version: 13");
		refuse_q(c, 400, "unsupported WebSocket protocol version (only 13 is supported): ", v,
			 "");
		return -1;
	}
	const char *key = NULL;
	int nkeys = 0;
	for (int i = 0; i < r->nhdr; i++) {
		if (strcasecmp(r->hdr[i].name, "Sec-WebSocket-Key") == 0) {
			if (nkeys++ == 0)
				key = r->hdr[i].value;
		}
	}
	if (nkeys == 0) {
		web_text(c, 400, "WebSocket protocol violation: missing Sec-WebSocket-Key");
		return -1;
	}
	if (nkeys > 1) {
		web_text(c, 400, "WebSocket protocol violation: multiple Sec-WebSocket-Key headers");
		return -1;
	}
	if (ws_accept(key, accept) != 0) {
		refuse_q(c, 400, "WebSocket protocol violation: invalid Sec-WebSocket-Key ", key,
			 ", must be a 16 byte base64 encoded string");
		return -1;
	}
	/* the library's own Origin check (the host of Origin equal to Host, case ignored)
	 * cannot fail once sameOrigin has passed */
	return 0;
}

/* The 101 (Go writes W §2.6's headers, then the library's, in its sorted order). */
static void switching(struct buf *b, const char *accept, bool named)
{
	buf_addf(b, "HTTP/1.1 101 Switching Protocols\r\n"
		    "Content-Security-Policy: default-src 'self'; style-src 'self' "
		    "'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n"
		    "X-Content-Type-Options: nosniff\r\n"
		    "Referrer-Policy: same-origin\r\n" HTTP_GUARD_HEADERS
		    "Cache-Control: no-store\r\n"
		    "Connection: Upgrade\r\n"
		    "Sec-Websocket-Accept: %s\r\n%s"
		    "Upgrade: websocket\r\n\r\n",
		 accept, named ? "Sec-Websocket-Protocol: " GUARD_SUBPROTOCOL "\r\n" : "");
}

/* The connection is taken but not attached (step 9): the 101 and the close in one write,
 * and the end. */
static void refuse_open(int fd, const char *accept, bool named, const char *reason)
{
	struct buf b = {0};
	switching(&b, accept, named);
	ws_close_frame(&b, WS_TRY_LATER, reason);
	if (!b.oom)
		(void)send(fd, b.p, b.len, MSG_NOSIGNAL | MSG_DONTWAIT);
	buf_free(&b);
	close(fd);
}

static void ws_route(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	struct web_terms *ts = ctx->terms;
	int n = c->port;
	/* 2. hubOf */
	if (n < 1 || web_hub(ctx, n) == NULL || web_hidden(ctx, c->user, n)) {
		web_text(c, 404, "404 page not found");
		return;
	}
	/* 3. mayWatch; 4. watching */
	const struct user *u = store_lookup(ctx->store, c->user);
	enum level lv = u != NULL ? user_access(u, n) : LEVEL_NONE;
	if (lv < LEVEL_WATCH) {
		web_text(c, 403, "you may not use this port");
		return;
	}
	bool watching = lv < LEVEL_USE;
	/* 5. sameOrigin */
	if (!web_same_origin(c)) {
		web_text(c, 403, "not from the SLC16's own pages");
		return;
	}
	/* 6. the token, kept */
	if (c->token == NULL || strlen(c->token) >= TOKEN_LEN || strlen(c->user) >= NAME_LEN) {
		web_text(c, 401, "not logged in"); /* cannot happen: the session is the cookie's */
		return;
	}
	/* 7. Accept */
	char accept[29];
	if (verify(c, accept) != 0)
		return;
	if (ts == NULL) {
		web_text(c, 500, "the web terminals are not running");
		return;
	}
	/* the subprotocol the key came beside (guard.h); a browser wants it named */
	bool named = has_token(c->req, "Sec-WebSocket-Protocol", GUARD_SUBPROTOCOL);
	int fd;
	if (web_upgrade(c, &fd) != 0) {
		/* the browser sent frames before the answer */
		web_text(c, 400, "WebSocket protocol violation: data before the handshake's answer");
		return;
	}
	/* 9. the unit's cap (ruling R6), then Attach */
	if (ts->n >= WEB_TERMS_MAX) {
		refuse_open(fd, accept, named, WEB_TERMS_FULL);
		return;
	}
	if (!sysproc_session_room(u->role == ROLE_ADMIN)) {
		refuse_open(fd, accept, named, SYSPROC_NO_SESSION);
		return;
	}
	struct hub *h = web_hub(ctx, n);
	struct client *cl;
	char err[300], called[SYSLABEL_LEN], via[64];
	if (hub_attach(h, c->user, users_via(u, watching ? "web, watching" : "web", via), watching, &cl, err,
		       sizeof err) != 0) {
		refuse_open(fd, accept, named, err);
		return;
	}
	struct term *t = calloc(1, sizeof *t);
	if (t == NULL || loop_add_fd(ts->l, fd, POLLIN | POLLOUT, on_term, t) != 0) {
		free(t);
		hub_detach(cl);
		close(fd);
		return;
	}
	t->ts = ts;
	t->fd = fd;
	t->events = POLLIN | POLLOUT;
	t->st = T_LIVE;
	t->c = cl;
	t->port = n;
	t->watching = watching;
	memcpy(t->user, c->user, strlen(c->user) + 1);
	memcpy(t->token, c->token, strlen(c->token) + 1);
	switching(&t->out, accept, named);
	t->next = ts->list;
	if (t->next != NULL)
		t->next->prev = t;
	ts->list = t;
	ts->n++;
	client_set_notify(cl, on_client, t);
	/* 10. the activity record */
	audit_port_safe(ctx->audit, n, "", c->user, c->addr, "terminal on %s", sys_called(n, called));
	set_timer(t, &t->wtimer, WEB_WRITE_MS, on_wtimer);
	term_flush(t); /* the 101, then the scrollback */
}

const struct web_route web_term_routes[] = {
	{"GET", "/ws/port/{n}", WRAP_API, false, 0, ws_route, 0},
};
const int web_term_nroutes = (int)(sizeof web_term_routes / sizeof web_term_routes[0]);
