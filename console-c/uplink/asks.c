/* SPDX-License-Identifier: GPL-2.0-only */
/* asks: see asks.h. */
#include "asks.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gojson.h"
#include "lnk.h"
#include "refusal.h"
#include "safefile.h"
#include "unixsock.h"

#define READ_MS 5000 /* for the request to come */
#define PORTS_MAX 48

struct asks {
	struct loop *l;
	char *path, *service;
	int lfd, fd; /* fd: the connection in hand, -1 */
	int64_t timer;
	size_t n;
	char line[ASKS_LINE_MAX + 1];
	struct ask_tags t;
	asks_fn fn;
	void *arg;
	void (*log)(const char *line);
};

static void on_accept(struct loop *l, int fd, short ev, void *arg);

/* The connection in hand is done with; the next is taken. */
static void next(struct asks *a)
{
	if (a->fd >= 0) {
		loop_del_fd(a->l, a->fd); /* not there once the request was read */
		close(a->fd);
	}
	a->fd = -1;
	a->n = 0;
	loop_timer_cancel(a->l, a->timer);
	a->timer = 0;
	loop_mod_fd(a->l, a->lfd, POLLIN);
}

void asks_answer(struct asks *a, const char *error)
{
	struct buf b = {0};
	if (a->fd < 0)
		return;
	if (error == NULL) {
		buf_adds(&b, "{\"ok\":true}\n");
	} else {
		buf_adds(&b, "{\"ok\":false,\"error\":");
		gj_quote(&b, error, strlen(error));
		buf_adds(&b, "}\n");
	}
	/* the first bytes on this connection: its buffer has the room, or the asker does without */
	if (!b.oom)
		(void)!send(a->fd, b.p, b.len, MSG_NOSIGNAL | MSG_DONTWAIT);
	buf_free(&b);
	next(a);
}

static bool one_of_us(const struct asks *a, int fd)
{
	uid_t uid;
	struct stat st;
	if (unixsock_peer_uid(fd, &uid) != 0)
		return false;
	return uid == geteuid() || (a->service[0] != '\0' && lstat(a->service, &st) == 0 && S_ISSOCK(st.st_mode) && uid == st.st_uid);
}

/* The request on a's line in a->t: NULL, or what is wrong with it. */
static const char *decode(struct asks *a, char why[400])
{
	struct gj *v = NULL;
	size_t used = 0;
	char err[300], c[REFUSAL_MOST + 1], q[4 * REFUSAL_MOST + 3];
	const char *op = "", *user = "", *bad = NULL;
	struct ask_tags *t = &a->t;
	memset(t, 0, sizeof *t);
	if (gj_parse_first(a->line, a->n, &v, &used, err, sizeof err) != 0) {
		snprintf(why, 400, "not a request: %s", err);
		return why;
	}
	if (v->type != GJ_OBJECT)
		bad = "not a request: it is no object";
	for (struct gj *m = bad == NULL ? v->child : NULL; m != NULL && bad == NULL; m = m->next) {
		int64_t n = 0;
		bool nothing = m->type == GJ_NULL;
		if (gj_field(m, "op") && (nothing || m->type == GJ_STRING)) {
			op = nothing ? op : m->s;
		} else if (gj_field(m, "user") && (nothing || m->type == GJ_STRING)) {
			user = nothing ? user : m->s;
		} else if (gj_field(m, "port") && (nothing || gj_int(m, INT32_MIN, INT32_MAX, &n) == 0)) {
			t->port = nothing ? t->port : (int)n;
		} else if (gj_field(m, "tags") && (nothing || m->type == GJ_ARRAY)) {
			t->n = 0;
			for (struct gj *e = m->child; e != NULL && bad == NULL; e = e->next) {
				if (gj_int(e, 0, UINT16_MAX, &n) != 0 || t->n == ASKS_TAGS_MAX)
					bad = "not a request: a tag is not an id";
				else
					t->tags[t->n++] = (uint16_t)n;
			}
		} else {
			snprintf(why, 400, "not a request: the field %s is not known, or of another type",
				 go_quotes(refusal_clip(m->key, c), q, sizeof q));
			bad = why;
		}
	}
	if (bad == NULL && strspn(a->line + used, " \t\r\n") != a->n - used)
		bad = "not a request: more after it";
	if (bad == NULL && strcmp(op, "set-port-tags") != 0) {
		snprintf(why, 400, "unknown op %s", go_quotes(refusal_clip(op, c), q, sizeof q));
		bad = why;
	}
	if (bad == NULL && lnk_bad_person(user, "use") != NULL)
		bad = "the user is not a name the unit gives";
	if (bad == NULL && (t->port < 1 || t->port > PORTS_MAX)) {
		snprintf(why, 400, "there is no port %d", t->port);
		bad = why;
	}
	if (bad == NULL)
		snprintf(t->user, sizeof t->user, "%s", user);
	gj_free(v);
	return bad;
}

static void on_line(struct loop *l, int fd, short ev, void *arg)
{
	(void)l, (void)ev;
	struct asks *a = arg;
	char why[400], b[200], c;
	ssize_t k = recv(fd, a->line + a->n, sizeof a->line - a->n, MSG_DONTWAIT);
	if (k < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (k <= 0)
		return asks_answer(a, "no request");
	char *nl = memchr(a->line + a->n, '\n', (size_t)k);
	a->n += (size_t)k;
	if ((nl == NULL && a->n > ASKS_LINE_MAX) || (nl != NULL && nl - a->line >= ASKS_LINE_MAX))
		return asks_answer(a, "request too long");
	if (nl == NULL)
		return;
	bool more = nl != a->line + a->n - 1;
	a->n = (size_t)(nl - a->line);
	a->line[a->n] = '\0';
	/* out of the loop until the answer: a connection closed meanwhile would never be quiet */
	loop_del_fd(a->l, fd);
	loop_timer_cancel(a->l, a->timer);
	a->timer = 0;
	const char *bad = decode(a, why);
	if (bad != NULL)
		return asks_answer(a, bad);
	/* The service waits for the answer without closing: a connection ended meanwhile is a
	 * request given up (it waited its turn too long), and is not sent. */
	if (more || recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) >= 0 || errno != EAGAIN) {
		snprintf(b, sizeof b, "the tags of port %d asked for %s: given up by the console service before it was sent",
			 a->t.port, a->t.user);
		a->log(b);
		return next(a);
	}
	a->fn(a->arg, &a->t);
}

static void late(struct loop *l, void *arg)
{
	(void)l;
	struct asks *a = arg;
	a->timer = 0;
	asks_answer(a, "no request");
}

static void on_accept(struct loop *l, int fd, short ev, void *arg)
{
	(void)ev;
	struct asks *a = arg;
	int c = accept4(fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (c < 0)
		return;
	if (!one_of_us(a, c)) {
		close(c);
		return;
	}
	a->fd = c;
	a->n = 0;
	loop_mod_fd(l, a->lfd, 0); /* one at a time: the others wait in the socket's queue */
	a->timer = loop_timer(l, READ_MS, false, late, a);
	if (a->timer <= 0 || loop_add_fd(l, c, POLLIN, on_line, a) != 0)
		next(a);
}

struct asks *asks_new(struct loop *l, const char *path, mode_t mode, const char *service, asks_fn fn, void *arg,
		      void (*log)(const char *line), char *err, size_t errlen)
{
	struct asks *a = calloc(1, sizeof *a);
	if (a == NULL || (a->path = strdup(path)) == NULL || (a->service = strdup(service)) == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		goto out;
	}
	a->l = l;
	a->fd = -1;
	a->fn = fn;
	a->arg = arg;
	a->log = log;
	a->lfd = unixsock_listen(path, mode, err, errlen);
	if (a->lfd < 0)
		goto out;
	if (loop_add_fd(l, a->lfd, POLLIN, on_accept, a) == 0)
		return a;
	snprintf(err, errlen, "%s", safefile_errstr(errno));
	unixsock_close(a->lfd, path);
out:
	if (a != NULL) {
		free(a->path);
		free(a->service);
	}
	free(a);
	return NULL;
}

void asks_free(struct asks *a)
{
	if (a == NULL)
		return;
	if (a->fd >= 0) {
		loop_del_fd(a->l, a->fd);
		close(a->fd);
	}
	loop_timer_cancel(a->l, a->timer);
	loop_del_fd(a->l, a->lfd);
	unixsock_close(a->lfd, a->path);
	free(a->path);
	free(a->service);
	free(a);
}
