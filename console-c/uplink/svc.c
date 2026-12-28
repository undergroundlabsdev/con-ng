/* SPDX-License-Identifier: GPL-2.0-only */
/* svc: see svc.h. */
#include "svc.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "lnk.h"
#include "safefile.h"

struct svc {
	struct loop *l;
	int fd;
	int64_t timer;
	struct buf out, in;
	size_t sent, line; /* line: where the answer ends in in, with its newline */
	svc_fn fn;
	void *arg;
	bool cut; /* the service takes no more of the request: it may have answered already */
	char err[160];
};

static void drop(struct svc *s)
{
	loop_timer_cancel(s->l, s->timer);
	if (s->fd >= 0) {
		loop_del_fd(s->l, s->fd);
		close(s->fd);
	}
	buf_free(&s->out);
	buf_free(&s->in);
	free(s);
}

void svc_cancel(struct svc *s)
{
	if (s != NULL)
		drop(s);
}

static void done(struct svc *s, const char *err)
{
	static const char *const names[SVC_N] = {"ok", "error", "ports", "port", "settings", "found", "policy",
					  "systems", "systems_set", "systems_error", "restart", "usb", "usb_known", "takes", "take_updates", "update", "users_mark", "users_key"};
	struct js v[SVC_N];
	if (err == NULL && js_object(s->in.p, s->line, names, v, SVC_N) != 0)
		err = "the console service: a bad answer";
	s->fn(s, err, err == NULL ? v : NULL, s->arg);
	drop(s);
}

static void late(struct loop *l, void *arg)
{
	(void)l;
	struct svc *s = arg;
	s->timer = 0;
	done(s, s->err[0] != '\0' ? s->err : "the console service: no answer: i/o timeout");
}

static void ready(struct loop *l, int fd, short ev, void *arg)
{
	struct svc *s = arg;
	(void)ev;
	if (s->sent < s->out.len) {
		ssize_t n = send(fd, s->out.p + s->sent, s->out.len - s->sent, MSG_NOSIGNAL);
		if (n > 0)
			s->sent += (size_t)n;
		else if (errno != EAGAIN && errno != EINTR)
			s->cut = true;
		if (s->cut || s->sent == s->out.len) {
			buf_free(&s->out);
			s->sent = 0;
			loop_mod_fd(l, fd, POLLIN);
		}
		return;
	}
	char *p = buf_room(&s->in, 4096);
	ssize_t n = p != NULL ? recv(fd, p, 4096, 0) : -1;
	if (n < 0 && p != NULL && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0)
		return done(s, s->cut ? "the console service: it closed the connection" : "the console service: no answer: it closed the connection");
	size_t was = s->in.len;
	buf_commit(&s->in, (size_t)n);
	char *nl = memchr(s->in.p + was, '\n', (size_t)n);
	if (nl != NULL) {
		s->line = (size_t)(nl - s->in.p) + 1;
		return done(s, NULL);
	}
	if (s->in.len > LNK_LINE_MAX)
		done(s, "the console service: its answer is too long");
}

struct svc *svc_ask(struct loop *l, const char *path, struct buf *req, long ms, svc_fn fn, void *arg)
{
	struct svc *s = calloc(1, sizeof *s);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	if (s == NULL || req->oom) {
		free(s);
		buf_free(req);
		return NULL;
	}
	s->l = l;
	s->fn = fn;
	s->arg = arg;
	s->out = *req;
	memset(req, 0, sizeof *req);
	buf_adds(&s->out, "\n");
	s->fd = -1;
	if (path[0] == '\0') {
		snprintf(s->err, sizeof s->err, "the console service: no mothership socket");
	} else if (strlen(path) >= sizeof a.sun_path) {
		snprintf(s->err, sizeof s->err, "the console service: the socket's path is too long");
	} else {
		strcpy(a.sun_path, path);
		s->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (s->fd < 0 || connect(s->fd, (struct sockaddr *)&a, sizeof a) != 0 ||
		    loop_add_fd(l, s->fd, POLLOUT, ready, s) != 0) {
			snprintf(s->err, sizeof s->err, "the console service: dial unix %s: connect: %s", path, safefile_errstr(errno));
			if (s->fd >= 0)
				close(s->fd);
			s->fd = -1;
		}
	}
	s->timer = loop_timer(l, s->err[0] != '\0' ? 0 : ms, false, late, s);
	if (s->timer > 0 && !s->out.oom)
		return s;
	s->timer = 0;
	drop(s);
	return NULL;
}

int svc_take(struct svc *s, struct buf *rest)
{
	int fd = s->fd;
	loop_del_fd(s->l, fd);
	s->fd = -1;
	buf_add(rest, s->in.p + s->line, s->in.len - s->line);
	return fd;
}

bool svc_ok(const struct js *v, char *out, size_t outlen)
{
	bool ok = false;
	out[0] = '\0';
	if (js_bool(v[SVC_OK], &ok) == 0 && ok)
		return true;
	if (js_str(v[SVC_ERROR], out, outlen) != 0 || out[0] == '\0')
		snprintf(out, outlen, "refused by the console service");
	return false;
}
