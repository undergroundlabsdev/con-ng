/* SPDX-License-Identifier: GPL-2.0-only */
/* yamux: see yamux.h. */
#include "yamux.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { T_DATA, T_WINDOW, T_PING, T_GOAWAY };
enum { F_SYN = 1, F_ACK = 2, F_FIN = 4, F_RST = 8 };

struct ymx_stream {
	struct ymx *y;
	struct ymx_stream *next;
	uint32_t id;
	ymx_fn fn;
	void *arg;
	struct buf in;    /* received, from off */
	size_t off;
	uint32_t window;  /* what the peer may still send */
	uint32_t freed;   /* consumed and not granted again yet */
	uint32_t credit;  /* what may be sent */
	bool fin_in, fin_out, gone, closed, waits; /* closed: the owner is done with it */
	int64_t closed_ms;
};

struct ymx {
	void (*accept)(struct ymx_stream *st, void *arg);
	void *arg;
	struct ymx_stream *all;
	int n;
	struct buf out;
	size_t sent;
	size_t held;
	unsigned char head[12];
	int nhead;
	struct ymx_stream *cur; /* of the data frame being read; NULL: thrown away */
	uint32_t left;
	bool cur_fin, failed;
	int busy;               /* callbacks under way: streams are freed after them */
	int64_t now, ping_ms, tick_ms;
	uint32_t ping;
	bool waiting;           /* for the answer to ping */
	char err[96];
};

static size_t held_all; /* over all sessions */

static void hold(struct ymx *y, size_t more, size_t less)
{
	y->held += more - less;
	held_all += more - less;
}

struct ymx *ymx_new(void (*accept)(struct ymx_stream *st, void *arg), void *arg)
{
	struct ymx *y = calloc(1, sizeof *y);
	if (y != NULL) {
		y->accept = accept;
		y->arg = arg;
		y->tick_ms = -1;
	}
	return y;
}

static int fail(struct ymx *y, const char *why)
{
	if (!y->failed)
		snprintf(y->err, sizeof y->err, "%s", why);
	y->failed = true;
	return -1;
}

static void put(struct ymx *y, int type, int flags, uint32_t id, uint32_t len)
{
	const unsigned char h[12] = {0, (unsigned char)type, (unsigned char)(flags >> 8), (unsigned char)flags,
				     (unsigned char)(id >> 24), (unsigned char)(id >> 16),
				     (unsigned char)(id >> 8), (unsigned char)id,
				     (unsigned char)(len >> 24), (unsigned char)(len >> 16),
				     (unsigned char)(len >> 8), (unsigned char)len};
	buf_add(&y->out, h, sizeof h);
}

static void tell(struct ymx_stream *st, int what)
{
	struct ymx *y = st->y;
	if (st->closed || st->fn == NULL)
		return;
	y->busy++;
	st->fn(st, what, st->arg);
	y->busy--;
}

/* Free the streams both sides are done with. */
static void sweep(struct ymx *y)
{
	if (y->busy > 0)
		return;
	for (struct ymx_stream **p = &y->all; *p != NULL;) {
		struct ymx_stream *st = *p;
		if (!st->closed || !(st->gone || (st->fin_in && st->fin_out))) {
			p = &st->next;
			continue;
		}
		*p = st->next;
		y->n--;
		hold(y, 0, st->in.len - st->off);
		if (y->cur == st)
			y->cur = NULL;
		buf_free(&st->in);
		free(st);
	}
}

static void reset(struct ymx_stream *st, bool say)
{
	if (st->gone)
		return;
	if (say)
		put(st->y, T_WINDOW, F_RST, st->id, 0);
	st->gone = true;
	if (st->y->cur == st)
		st->y->cur = NULL;
	tell(st, YMX_GONE);
}

static struct ymx_stream *find(struct ymx *y, uint32_t id)
{
	for (struct ymx_stream *st = y->all; st != NULL; st = st->next)
		if (st->id == id && !st->gone)
			return st;
	return NULL;
}

/* A frame's flags: SYN here; FIN and RST by the caller. The stream the frame is for goes to
 * *out, NULL if there is none. */
static int opened(struct ymx *y, uint32_t id, int flags, struct ymx_stream **out)
{
	*out = find(y, id);
	if (!(flags & F_SYN))
		return 0;
	if (id % 2 == 0 || *out != NULL)
		return fail(y, "a stream opened with a wrong number");
	if (y->n >= YMX_STREAMS) {
		put(y, T_WINDOW, F_RST, id, 0);
		return 0;
	}
	struct ymx_stream *st = calloc(1, sizeof *st);
	if (st == NULL) {
		put(y, T_WINDOW, F_RST, id, 0);
		return 0;
	}
	st->y = y;
	st->id = id;
	st->window = st->credit = YMX_WINDOW;
	st->next = y->all;
	y->all = st;
	y->n++;
	put(y, T_WINDOW, F_ACK, id, 0);
	y->busy++;
	y->accept(st, y->arg);
	y->busy--;
	*out = st;
	return 0;
}

static void finished(struct ymx_stream *st)
{
	if (st->fin_in || st->gone)
		return;
	st->fin_in = true;
	tell(st, YMX_READ);
}

static int header(struct ymx *y)
{
	const unsigned char *h = y->head;
	int type = h[1], flags = h[2] << 8 | h[3];
	uint32_t id = (uint32_t)h[4] << 24 | (uint32_t)h[5] << 16 | (uint32_t)h[6] << 8 | h[7];
	uint32_t len = (uint32_t)h[8] << 24 | (uint32_t)h[9] << 16 | (uint32_t)h[10] << 8 | h[11];
	struct ymx_stream *st;
	if (h[0] != 0)
		return fail(y, "a frame of another protocol version");
	switch (type) {
	case T_PING:
		if (flags & F_SYN)
			put(y, T_PING, F_ACK, 0, len);
		else if (y->waiting && len == y->ping)
			y->waiting = false;
		return 0;
	case T_GOAWAY:
		if (len == 0)
			return 0; /* no new streams; those there are go on */
		return fail(y, len == 1 ? "mothership ended the link: a protocol error"
					: "mothership ended the link: an error of its own");
	case T_WINDOW:
		if (opened(y, id, flags, &st) != 0)
			return -1;
		if (st == NULL)
			return 0;
		if (len > UINT32_MAX - st->credit)
			return fail(y, "a window past its limit");
		st->credit += len;
		if (flags & F_RST) {
			reset(st, false);
			return 0;
		}
		if (len > 0 && st->waits) {
			st->waits = false;
			tell(st, YMX_WRITE);
		}
		if (flags & F_FIN)
			finished(st);
		return 0;
	case T_DATA:
		if (opened(y, id, flags, &st) != 0)
			return -1;
		if (st != NULL && (flags & F_RST)) {
			reset(st, false);
			st = NULL;
		}
		if (st != NULL && len > st->window)
			return fail(y, "more data than the window");
		if (st != NULL && st->fin_in && len > 0)
			return fail(y, "data after a stream's end");
		if (st != NULL)
			st->window -= len;
		y->cur = st;
		y->left = len;
		y->cur_fin = (flags & F_FIN) != 0;
		if (len == 0 && st != NULL && y->cur_fin)
			finished(st);
		return 0;
	}
	return fail(y, "a frame of an unknown type");
}

/* n bytes of the current frame's data. */
static void data(struct ymx *y, const char *p, size_t n)
{
	struct ymx_stream *st = y->cur;
	y->left -= (uint32_t)n;
	if (st == NULL)
		return;
	if (!st->closed && !st->gone) {
		if (st->off > 0 && st->off == st->in.len) {
			st->in.len = st->off = 0;
		} else if (st->off >= 4096 && st->off >= st->in.len / 2) {
			memmove(st->in.p, st->in.p + st->off, st->in.len - st->off);
			st->in.len -= st->off;
			st->off = 0;
		}
		hold(y, n, 0);
		size_t was = st->in.len;
		bool fits = y->held <= YMX_HELD_MAX && held_all <= YMX_TOTAL_MAX;
		if (fits)
			buf_add(&st->in, p, n);
		if (!fits || st->in.oom) {
			hold(y, 0, n);
			st->in.len = was;
			reset(st, true);
			return;
		}
	}
	if (y->left == 0 && y->cur_fin)
		st->fin_in = true;
	tell(st, YMX_READ);
}

int ymx_input(struct ymx *y, const void *bytes, size_t n, int64_t now_ms)
{
	const char *p = bytes;
	y->now = now_ms;
	while (n > 0 && !y->failed) {
		if (y->left > 0) {
			size_t k = n < y->left ? n : y->left;
			data(y, p, k);
			p += k;
			n -= k;
			sweep(y);
			continue;
		}
		size_t k = sizeof y->head - (size_t)y->nhead;
		if (k > n)
			k = n;
		memcpy(y->head + y->nhead, p, k);
		y->nhead += (int)k;
		p += k;
		n -= k;
		if (y->nhead == (int)sizeof y->head) {
			y->nhead = 0;
			header(y);
			sweep(y);
		}
	}
	if (y->out.oom)
		fail(y, "cannot allocate memory");
	return y->failed ? -1 : 0;
}

const char *ymx_error(const struct ymx *y)
{
	return y->err;
}

const char *ymx_out(struct ymx *y, size_t *n)
{
	*n = y->out.len - y->sent;
	return *n > 0 ? y->out.p + y->sent : NULL;
}

void ymx_sent(struct ymx *y, size_t n)
{
	y->sent += n;
	if (y->sent == y->out.len) {
		if (y->out.cap > 2 * YMX_OUT_ROOM)
			buf_free(&y->out);
		y->out.len = y->sent = 0;
	} else if (y->sent >= YMX_OUT_ROOM) {
		memmove(y->out.p, y->out.p + y->sent, y->out.len - y->sent);
		y->out.len -= y->sent;
		y->sent = 0;
	}
	if (y->out.len - y->sent >= YMX_OUT_ROOM / 2)
		return;
	y->busy++;
	for (struct ymx_stream *st = y->all; st != NULL; st = st->next)
		if (st->waits && st->credit > 0 && !st->gone) {
			st->waits = false;
			tell(st, YMX_WRITE);
		}
	y->busy--;
	sweep(y);
}

int ymx_tick(struct ymx *y, int64_t now_ms)
{
	y->now = now_ms;
	if (y->failed)
		return -1;
	if (y->tick_ms < 0)
		y->tick_ms = now_ms;
	if (y->waiting && now_ms - y->ping_ms >= YMX_PING_WAIT_MS)
		return fail(y, "mothership does not answer (keepalive timeout)");
	if (!y->waiting && now_ms - y->tick_ms >= YMX_PING_MS) {
		y->tick_ms = y->ping_ms = now_ms;
		y->waiting = true;
		put(y, T_PING, F_SYN, 0, ++y->ping);
	}
	for (struct ymx_stream *st = y->all; st != NULL; st = st->next)
		if (st->closed && !st->gone && !st->fin_in && now_ms - st->closed_ms >= YMX_HALF_CLOSED_MS)
			reset(st, true);
	sweep(y);
	return 0;
}

void ymx_owner(struct ymx_stream *st, ymx_fn fn, void *arg)
{
	st->fn = fn;
	st->arg = arg;
}

const char *ymx_peek(const struct ymx_stream *st, size_t *n, bool *eof)
{
	*n = st->in.len - st->off;
	*eof = st->fin_in || st->gone;
	return *n > 0 ? st->in.p + st->off : "";
}

void ymx_consume(struct ymx_stream *st, size_t n)
{
	st->off += n;
	hold(st->y, 0, n);
	st->freed += (uint32_t)n;
	if (st->off == st->in.len) {
		if (st->in.cap > 4096)
			buf_free(&st->in);
		st->in.len = st->off = 0;
	}
	if (st->freed >= YMX_WINDOW / 2 && !st->gone && !st->fin_in) {
		put(st->y, T_WINDOW, 0, st->id, st->freed);
		st->window += st->freed;
		st->freed = 0;
	}
}

size_t ymx_room(struct ymx_stream *st)
{
	size_t wait = st->y->out.len - st->y->sent;
	if (st->gone || st->closed || wait >= YMX_OUT_ROOM)
		return 0;
	return st->credit;
}

int ymx_write(struct ymx_stream *st, const void *bytes, size_t n)
{
	if (n > ymx_room(st)) {
		st->waits = true;
		return -1;
	}
	if (n == 0)
		return 0;
	put(st->y, T_DATA, 0, st->id, (uint32_t)n);
	buf_add(&st->y->out, bytes, n);
	st->credit -= (uint32_t)n;
	return 0;
}

void ymx_close(struct ymx_stream *st)
{
	struct ymx *y = st->y;
	if (st->closed)
		return;
	st->closed = true;
	st->closed_ms = y->now;
	st->fn = NULL;
	if (!st->gone) {
		put(y, T_WINDOW, F_FIN, st->id, 0);
		st->fin_out = true;
	}
	hold(y, 0, st->in.len - st->off);
	buf_free(&st->in);
	st->off = 0;
}

int ymx_streams(const struct ymx *y)
{
	return y->n;
}

void ymx_free(struct ymx *y)
{
	if (y == NULL)
		return;
	y->busy++;
	for (struct ymx_stream *st = y->all; st != NULL; st = st->next) {
		if (!st->gone) {
			st->gone = true;
			tell(st, YMX_GONE);
		}
	}
	y->busy--;
	hold(y, 0, y->held);
	while (y->all != NULL) {
		struct ymx_stream *st = y->all;
		y->all = st->next;
		buf_free(&st->in);
		free(st);
	}
	buf_free(&y->out);
	free(y);
}
