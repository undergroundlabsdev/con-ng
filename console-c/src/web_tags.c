/* SPDX-License-Identifier: GPL-2.0-only */
/* web_tags: see web_tags.h. The model is console/internal/web/tags.go (getTags, setPortTags,
 * askUplink). */
#include "web_tags.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "audit.h"
#include "gjdecode.h"
#include "safefile.h"
#include "syslabel.h"
#include "tags.h"
#include "unixsock.h"
#include "users.h"
#include "web_ports.h"

#define NOT_ENROLLED "the unit is not enrolled with a mothership"

static void big_done(void *arg)
{
	*(bool *)arg = false;
}

static void get_tags(struct web_call *c)
{
	static bool big; /* an answer over WEBD_BIG_BODY is on its way out */
	struct webd_ctx *ctx = c->ctx;
	const struct tag_table *t = tags_get(ctx->tags);
	if (t == NULL) {
		web_fail(c, 404, NOT_ENROLLED);
		return;
	}
	const struct user *u = store_lookup(ctx->store, c->user);
	bool any = false;
	for (int n = 1; u != NULL && n <= ctx->nhubs && !any; n++)
		any = user_access(u, n) >= LEVEL_WATCH;
	if (!any) {
		web_fail(c, 403, "you have not been given any ports");
		return;
	}
	bool large = t->json_len > WEBD_BIG_BODY;
	if (large && big) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	struct buf b = {0};
	char *room = buf_room(&b, t->json_len);
	if (room != NULL) {
		memcpy(room, t->json, t->json_len);
		buf_commit(&b, t->json_len);
	}
	if (large) {
		big = true;
		web_on_end(c, big_done, &big);
	}
	web_take(c, 200, "application/json", &b);
}

/* ---- a change, on its way through con-uplink ---- */

struct tag_ask {
	struct webd_ctx *ctx;
	struct web_call *call;
	int fd;
	int64_t timer;
	int port;
	struct gjd_ints ids;
	char got[WEB_UPLINK_ANSWER_MAX];
	size_t ngot;
};

static void ask_free(struct tag_ask *a)
{
	if (a->fd >= 0) {
		loop_del_fd(a->ctx->loop, a->fd);
		close(a->fd);
	}
	loop_timer_cancel(a->ctx->loop, a->timer);
	a->ctx->tag_ask = NULL;
	free(a->ids.v);
	free(a);
}

/* The call has ended without an answer (webd_close). */
static void ask_gone(void *arg)
{
	ask_free(arg);
}

static void record_change(struct web_call *c, const struct tag_ask *a)
{
	/* the names as this unit knows them; it may have left meanwhile (none then) */
	const struct tag_table *t = tags_get(c->ctx->tags);
	struct buf names = {0};
	for (int i = 0; i < a->ids.n; i++) {
		const struct tag *g = t != NULL ? tags_find(t, a->ids.v[i]) : NULL;
		if (i > 0)
			buf_adds(&names, ", ");
		if (g != NULL)
			buf_adds(&names, g->name);
		else
			buf_addf(&names, "#%d", a->ids.v[i]);
	}
	audit_tags(c->ctx->audit, web_is_admin(c->ctx, c->user), a->port, c->user, c->addr, "port %d tags set through mothership: %s", a->port,
		   a->ids.n > 0 ? buf_str(&names) : "none");
	buf_free(&names);
}

/* The answer's line is in got (ngot bytes of it), or there is none (ngot 0). */
static void ask_answer(struct web_call *c)
{
	struct tag_ask *a = c->arg;
	struct gjd_bool ok = {0};
	struct gjd_str error = {.s = ""};
	const struct gjd_field f[] = {{"ok", GJD_BOOL, &ok}, {"error", GJD_STR, &error}};
	struct gj *doc = NULL;
	char err[300];
	if (a->ngot == 0 ||
	    gjd_unmarshal(a->got, a->ngot, f, 2, "web.UplinkReply", "UplinkReply", &doc, err, sizeof err) != 0 ||
	    strcmp(error.s, WEB_UPLINK_UNREACHABLE) == 0) {
		web_fail(c, 503, WEB_UPLINK_UNREACHABLE);
	} else if (!ok.v) {
		web_fail(c, 400, error.s[0] != '\0' ? error.s : "mothership did not take the change");
	} else {
		record_change(c, a);
		struct buf b = {0};
		buf_adds(&b, "{\"message\":\"mothership took the change: the port's tags change when the "
			     "unit receives its new database, within seconds\"}");
		web_json(c, 200, &b);
		buf_free(&b);
	}
	gj_free(doc);
	ask_free(a);
}

static void no_answer(struct tag_ask *a)
{
	a->ngot = 0;
	web_resume(a->call, ask_answer);
}

static void on_late(struct loop *l, void *arg)
{
	(void)l;
	struct tag_ask *a = arg;
	a->timer = 0;
	no_answer(a);
}

static void on_answer(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)revents;
	struct tag_ask *a = arg;
	ssize_t n = read(fd, a->got + a->ngot, sizeof a->got - a->ngot);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0) {
		no_answer(a);
		return;
	}
	char *end = memchr(a->got + a->ngot, '\n', (size_t)n);
	a->ngot += (size_t)n;
	if (end != NULL) {
		a->ngot = (size_t)(end - a->got);
		web_resume(a->call, ask_answer);
	} else if (a->ngot == sizeof a->got) {
		no_answer(a);
	}
}

/* Connect and send the line: 0, or -1 (nobody there, not this account's, not taken whole). */
static int ask_send(struct tag_ask *a, const char *path, const struct buf *line)
{
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	uid_t uid;
	if (strlen(path) >= sizeof sa.sun_path)
		return -1;
	memcpy(sa.sun_path, path, strlen(path));
	a->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (a->fd < 0)
		return -1;
	if (connect(a->fd, (struct sockaddr *)&sa, sizeof sa) != 0 || unixsock_peer_uid(a->fd, &uid) != 0 ||
	    uid != (a->ctx->uplink_other ? a->ctx->uplink_uid : geteuid()) || send(a->fd, line->p, line->len, MSG_NOSIGNAL) != (ssize_t)line->len ||
	    loop_add_fd(a->ctx->loop, a->fd, POLLIN, on_answer, a) != 0) {
		close(a->fd);
		a->fd = -1;
		return -1;
	}
	return 0;
}

/* Each id once, where it is first named. */
static void drop_repeats(struct gjd_ints *ids)
{
	int n = 0;
	for (int i = 0; i < ids->n; i++) {
		int k = 0;
		while (k < n && ids->v[k] != ids->v[i])
			k++;
		if (k == n)
			ids->v[n++] = ids->v[i];
	}
	ids->n = n;
}

static void set_tags(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	if (!tags_enrolled(ctx->tags)) {
		web_fail(c, 404, NOT_ENROLLED);
		return;
	}
	if (!web_same_origin(c)) {
		web_fail(c, 403, "not from the SLC16's own pages");
		return;
	}
	if (c->port == 0 || web_hidden(ctx, c->user, c->port)) {
		web_fail(c, 404, "no such port");
		return;
	}
	const struct user *u = store_lookup(ctx->store, c->user);
	if (u == NULL || user_access(u, c->port) < LEVEL_MANAGE) {
		web_fail(c, 403, "only someone who manages the port may do that");
		return;
	}
	if (port_own(c->port)) { /* Go's serialOnly, notUSB: tags are the serial ports' */
		web_fail(c, 404, "no such port");
		return;
	}
	struct gjd_ints ids = {0};
	const struct gjd_field f[] = {{"tags", GJD_U16S, &ids}};
	struct gj *doc = NULL;
	char err[1100] = "";
	int status = gjd_request(c->req->body, c->req->body_len, WEB_TAGS_MAX, f, 1,
				 "struct { Tags []uint16 \"json:\\\"tags\\\"\" }", "", &doc, err, sizeof err);
	gj_free(doc);
	if (status != 0) {
		free(ids.v);
		web_fail(c, status, err);
		return;
	}
	drop_repeats(&ids);
	if (ctx->tag_ask != NULL) {
		free(ids.v);
		web_fail(c, 503, "busy: another tag change is on its way to mothership; try again in a moment");
		return;
	}
	if (!web_hold(c, WEB_HOLD_JOB)) {
		free(ids.v);
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	struct buf line = {0};
	buf_addf(&line, "{\"op\":\"set-port-tags\",\"port\":%d,\"tags\":[", c->port);
	for (int i = 0; i < ids.n; i++)
		buf_addf(&line, "%s%d", i > 0 ? "," : "", ids.v[i]);
	buf_adds(&line, "],\"user\":");
	gj_quote(&line, c->user, strlen(c->user));
	buf_adds(&line, "}\n");
	struct tag_ask *a = calloc(1, sizeof *a);
	if (a == NULL || line.oom) {
		free(a);
		free(ids.v);
		buf_free(&line);
		web_text(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	*a = (struct tag_ask){.ctx = ctx, .call = c, .fd = -1, .port = c->port, .ids = ids};
	ctx->tag_ask = a;
	int rc = ask_send(a, ctx->uplink_socket != NULL ? ctx->uplink_socket : WEB_UPLINK_SOCKET, &line);
	buf_free(&line);
	if (rc == 0) {
		a->timer = loop_timer(ctx->loop, WEB_UPLINK_WAIT_MS, false, on_late, a);
		if (a->timer < 0) {
			a->timer = 0;
			rc = -1;
		}
	}
	if (rc != 0) {
		ask_free(a);
		web_fail(c, 503, WEB_UPLINK_UNREACHABLE);
		return;
	}
	web_defer_with(c, ask_gone, a);
}

const struct web_route web_tags_routes[] = {
	{"GET", "/api/tags", WRAP_API, false, 0, get_tags, 0},
	{"POST", "/api/ports/{n}/tags", WRAP_API, false, WEB_SETTINGS_ROUTE_MAX, set_tags, 0},
};
const int web_tags_nroutes = (int)(sizeof web_tags_routes / sizeof web_tags_routes[0]);
