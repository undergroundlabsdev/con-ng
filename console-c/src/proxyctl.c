/* SPDX-License-Identifier: GPL-2.0-only */
/* proxyctl: see proxyctl.h. The model is console/internal/proxy/client.go. */
#include "proxyctl.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

struct wait {
	struct wait *next;
	struct proxyline *line;
	int req;
	int64_t timer;
	proxy_answer_fn fn;
	void *arg;
};

struct proxyline {
	struct loop *l;
	int fd;
	proxy_news_fn news;
	proxy_gone_fn gone;
	void *arg;
	struct buf in, out;
	size_t sent; /* of out */
	int last;
	struct wait *waits;
	int64_t end;	/* the timer that ends a line whose write failed: never from inside a call of its owner */
	int64_t write;	/* the timer for a program that does not read */
	int busy;	/* callbacks running */
	bool dying, closed;
};

static const struct gj *member(const struct gj *o, const char *name)
{
	for (const struct gj *m = o != NULL ? o->child : NULL; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0)
			return m;
	return NULL;
}

const char *proxyev_str(const struct proxyev *e, const char *name)
{
	const struct gj *m = member(e->o, name);
	return m != NULL && m->type == GJ_STRING ? m->s : "";
}

int64_t proxyev_int(const struct proxyev *e, const char *name)
{
	const struct gj *m = member(e->o, name);
	int64_t v;
	return m != NULL && m->type == GJ_NUMBER && gj_int(m, 0, INT64_MAX, &v) == 0 ? v : 0;
}

static void shut(struct proxyline *p)
{
	if (p->fd >= 0) {
		loop_del_fd(p->l, p->fd);
		close(p->fd);
		p->fd = -1;
	}
	loop_timer_cancel(p->l, p->end);
	loop_timer_cancel(p->l, p->write);
	p->end = p->write = 0;
}

static void done(struct proxyline *p)
{
	if (!p->closed || p->busy > 0)
		return;
	while (p->waits != NULL) {
		struct wait *w = p->waits;
		p->waits = w->next;
		loop_timer_cancel(p->l, w->timer);
		free(w);
	}
	buf_free(&p->in);
	buf_free(&p->out);
	free(p);
}

void proxyline_close(struct proxyline *p)
{
	if (p == NULL || p->closed)
		return;
	shut(p);
	p->closed = true;
	done(p);
}

/* The request's wait, taken out of the list; NULL: nobody waits for it. */
static struct wait *taken(struct proxyline *p, int req)
{
	for (struct wait **at = &p->waits; *at != NULL; at = &(*at)->next)
		if ((*at)->req == req) {
			struct wait *w = *at;
			*at = w->next;
			loop_timer_cancel(p->l, w->timer);
			return w;
		}
	return NULL;
}

/* The line has ended: whoever waits is told, then its owner. */
static void ended(struct proxyline *p)
{
	shut(p);
	p->busy++;
	while (!p->closed && p->waits != NULL) {
		struct wait *w = taken(p, p->waits->req);
		w->fn(w->arg, NULL, PROXY_GONE);
		free(w);
	}
	if (!p->closed && p->gone != NULL)
		p->gone(p->arg);
	p->closed = true;
	p->busy--;
	done(p);
}

static void on_end(struct loop *l, void *arg)
{
	(void)l;
	struct proxyline *p = arg;
	if (p->dying)
		ended(p);
}

/* It ends in the next round. */
static void ends(struct proxyline *p)
{
	if (p->fd >= 0)
		loop_mod_fd(p->l, p->fd, 0);
	loop_timer_cancel(p->l, p->write);
	p->write = 0;
	p->dying = true;
	loop_timer_in(p->l, p->end, 0);
}

static void on_slow_reader(struct loop *l, void *arg)
{
	(void)l;
	struct proxyline *p = arg;
	p->write = 0;
	ended(p);
}

static void push(struct proxyline *p)
{
	bool some = false;
	if (p->out.oom) { /* a line of it is missing */
		ends(p);
		return;
	}
	while (p->sent < p->out.len) {
		ssize_t k = send(p->fd, p->out.p + p->sent, p->out.len - p->sent, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && errno == EAGAIN)
			break;
		if (k <= 0) {
			ends(p);
			return;
		}
		p->sent += (size_t)k;
		some = true;
	}
	bool all = p->sent == p->out.len;
	if (all) {
		buf_free(&p->out); /* wiped: one of the lines holds the certificate's key */
		p->out = (struct buf){.secret = true};
		p->sent = 0;
	}
	if ((all || some) && p->write != 0) {
		loop_timer_cancel(p->l, p->write);
		p->write = 0;
	}
	if (!all && p->write == 0 && (p->write = loop_timer(p->l, PROXY_ANSWER_MS, false, on_slow_reader, p)) < 0) {
		p->write = 0;
		ends(p);
		return;
	}
	loop_mod_fd(p->l, p->fd, (short)(all ? POLLIN : POLLIN | POLLOUT));
}

/* A line of theirs, NUL-terminated; false: it is none, or the line has been closed meanwhile. */
static bool heard(struct proxyline *p, const char *s, size_t len)
{
	struct gj *o = NULL;
	char err[200];
	if (gj_parse(s, len, &o, err, sizeof err) != 0 || o->type != GJ_OBJECT) {
		gj_free(o);
		ended(p); /* it speaks another language: as if it had gone */
		return false;
	}
	struct proxyev e = {.o = o};
	const struct gj *m = member(o, "error");
	if (m != NULL && m->type == GJ_STRING && m->len > 0)
		e.error = m->s;
	bool answer = e.error != NULL || ((m = member(o, "ok")) != NULL && m->type != GJ_NULL) ||
		      ((m = member(o, "tls")) != NULL && m->type == GJ_TRUE);
	if (answer) {
		struct wait *w = taken(p, (int)proxyev_int(&e, "req"));
		if (w != NULL) {
			w->fn(w->arg, &e, NULL);
			free(w);
		}
	} else if (p->news != NULL) {
		p->news(p->arg, &e);
	}
	gj_free(o);
	return !p->closed;
}

static void on_fd(struct loop *l, int fd, short ev, void *arg)
{
	(void)l;
	struct proxyline *p = arg;
	if ((ev & POLLOUT) != 0)
		push(p);
	if ((ev & (POLLIN | POLLHUP | POLLERR)) == 0)
		return;
	char *room = buf_room(&p->in, 4096);
	ssize_t k = room != NULL ? recv(fd, room, 4096, MSG_DONTWAIT) : 0;
	if (k < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (k <= 0) {
		ended(p);
		return;
	}
	buf_commit(&p->in, (size_t)k);
	size_t from = 0;
	p->busy++;
	bool on = true;
	for (char *nl; on && from < p->in.len && (nl = memchr(p->in.p + from, '\n', p->in.len - from)) != NULL;) {
		char *s = p->in.p + from;
		*nl = '\0';
		from = (size_t)(nl - p->in.p) + 1;
		on = heard(p, s, (size_t)(nl - s));
	}
	p->busy--;
	if (!on) {
		done(p);
		return;
	}
	p->in.len -= from;
	if (p->in.len == 0) {
		buf_free(&p->in);
		p->in = (struct buf){0};
	} else if (from > 0) {
		memmove(p->in.p, p->in.p + from, p->in.len + 1);
	}
	if (p->in.len > PROXY_LINE_MAX)
		ended(p);
}

struct proxyline *proxyline_dial(struct loop *l, const char *path, proxy_news_fn news, proxy_gone_fn gone, void *arg)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	if (strlen(path) >= sizeof a.sun_path)
		return NULL;
	memcpy(a.sun_path, path, strlen(path) + 1);
	struct proxyline *p = calloc(1, sizeof *p);
	if (p == NULL)
		return NULL;
	*p = (struct proxyline){.l = l, .news = news, .gone = gone, .arg = arg, .out = {.secret = true}};
	/* a full backlog answers at once too: as if nobody was there */
	p->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (p->fd < 0 || connect(p->fd, (struct sockaddr *)&a, sizeof a) != 0 || loop_add_fd(l, p->fd, POLLIN, on_fd, p) != 0) {
		if (p->fd >= 0)
			close(p->fd);
		free(p);
		return NULL;
	}
	/* made beforehand, so that ending it needs no memory */
	p->end = loop_timer(l, 1000L * 60 * 60 * 24, true, on_end, p);
	if (p->end < 0) {
		p->end = 0;
		proxyline_close(p);
		return NULL;
	}
	return p;
}

static void on_late(struct loop *l, void *arg)
{
	(void)l;
	struct wait *w = arg;
	struct proxyline *p = w->line;
	w->timer = 0;
	taken(p, w->req);
	p->busy++;
	w->fn(w->arg, NULL, PROXY_SLOW);
	free(w);
	p->busy--;
	done(p);
}

static void put(struct proxyline *p, const char *head, const char *rest, size_t len)
{
	if (p->fd < 0 || p->dying)
		return;
	if (p->out.len - p->sent > PROXY_WAITING_MAX) {
		ends(p);
		return;
	}
	buf_adds(&p->out, head);
	buf_add(&p->out, rest, len);
	buf_adds(&p->out, "}\n");
	push(p);
}

int proxyline_ask(struct proxyline *p, const struct buf *rest, long wait_ms, proxy_answer_fn fn, void *arg)
{
	struct wait *w = rest->oom ? NULL : calloc(1, sizeof *w);
	if (w == NULL)
		return 0;
	*w = (struct wait){.next = p->waits, .line = p, .fn = fn, .arg = arg};
	if ((w->timer = loop_timer(p->l, wait_ms, false, on_late, w)) < 0) {
		free(w);
		return 0;
	}
	p->last = p->last < 1 << 30 ? p->last + 1 : 1;
	w->req = p->last;
	p->waits = w;
	char head[32];
	snprintf(head, sizeof head, "{\"req\":%d,", w->req);
	put(p, head, rest->p, rest->len);
	return w->req;
}

void proxyline_forget(struct proxyline *p, int req)
{
	if (p != NULL)
		free(taken(p, req));
}

void proxyline_tell(struct proxyline *p, const char *rest)
{
	put(p, "{", rest, strlen(rest));
}
