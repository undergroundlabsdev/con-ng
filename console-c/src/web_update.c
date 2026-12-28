/* SPDX-License-Identifier: GPL-2.0-only */
/* web_update: see web_update.h. */
#include "web_update.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "fwhelper.h"
#include "gjdecode.h"
#include "mupdate.h"
#include "safefile.h"
#include "upsmgr.h"
#include "session.h"

#define RETRY_MS 200
#define LEAVE_MS 5000

enum op { OP_NONE, OP_LOOK, OP_SEND, OP_CHECK, OP_WRITE, OP_TRY, OP_DROP, OP_HOLDS };

/* What the helper is asked for, and its connection. Two: a look, and all else. */
struct ask {
	struct web_update *u;
	enum op op; /* OP_NONE: free */
	int fd;     /* the helper; -1 while it is waited for */
	int64_t timer, by;
	char line[FW_LINE_MAX];
	char in[1300];
	size_t n;
	bool heard, twice; /* a word of the helper's; connected once more */
};

struct web_update {
	struct webd_ctx *ctx;
	struct ask look, main;
	int64_t looked; /* when root last said what there is; 0: never */
	/* main's */
	int body; /* the browser's connection, answered here; -1: answered */
	char *early;
	size_t nearly;
	unsigned long long size, sent;
	int64_t may;    /* the timer of the look at the right */
	struct web_call *call; /* a write's or a trial's, waiting for "begun" */
	const struct web_update_job *job; /* a mothership's: its end is told there, not recorded here */
	bool went;      /* its step was told to go on */
	char user[64], addr[64], token[SESSION_TOKEN_LEN + 1], sha[65];
	char error[1300];
	bool restarting;
	/* the connection just answered, read until the browser's side is closed */
	int leaving;
	int64_t leave;
};

static const char *run_dir(const struct webd_ctx *ctx)
{
	return ctx->update_run != NULL ? ctx->update_run : FW_RUN;
}

static void ask_end(struct ask *k)
{
	struct loop *l = k->u->ctx->loop;
	loop_timer_cancel(l, k->timer);
	k->timer = 0;
	if (k->fd >= 0) {
		loop_del_fd(l, k->fd);
		close(k->fd);
	}
	k->fd = -1;
	k->op = OP_NONE;
	k->n = 0;
}

/* ---- what the page gets ---- */

static const char *const busy_words[] = {"", "", "send", "check", "write", "try", "check", "check"};

static void member(struct buf *b, const char *name, const char *v)
{
	buf_addf(b, ",\"%s\":", name);
	gj_quote(b, v, strlen(v));
}

/* The value of name in FW_STATE's lines. */
static const char *value(const char *text, const char *name, char *out, size_t size)
{
	size_t n = strlen(name);
	out[0] = '\0';
	for (const char *l = text; *l != '\0'; l += strcspn(l, "\n"), l += *l == '\n')
		if (strncmp(l, name, n) == 0 && l[n] == '=')
			snprintf(out, size, "%.*s", (int)strcspn(l + n + 1, "\n"), l + n + 1);
	return out;
}

static void state_text(const struct webd_ctx *ctx, char *text, size_t size)
{
	char path[4096];
	safefile_join(path, sizeof path, run_dir(ctx), FW_STATE);
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	ssize_t n = fd >= 0 ? read(fd, text, size - 1) : 0;
	if (fd >= 0)
		close(fd);
	text[n > 0 ? n : 0] = '\0';
}

void web_update_value(const struct webd_ctx *ctx, const char *name, char *out, size_t size)
{
	char text[4096];
	state_text(ctx, text, sizeof text);
	value(text, name, out, size);
}

static void put_state(struct buf *b, const struct web_update *u)
{
	char text[4096], v[1300], sha[80], size[32];
	state_text(u->ctx, text, sizeof text);
	buf_addf(b, "{\"busy\":\"%s\",\"looking\":%s,\"restarting\":%s,\"size\":%llu,\"sent\":%llu",
		 busy_words[u->main.op], u->look.op != OP_NONE ? "true" : "false",
		 u->restarting ? "true" : "false", u->size, u->sent);
	static const char *const words[] = {"booted", "flash", "flash_version", "second", "previous", "refuse"};
	for (size_t i = 0; i < sizeof words / sizeof words[0]; i++)
		member(b, words[i], value(text, words[i], v, sizeof v));
	static const char *const yes[] = {"trial", "confirmed", "drive"};
	for (size_t i = 0; i < sizeof yes / sizeof yes[0]; i++)
		buf_addf(b, ",\"%s\":%s", yes[i], strcmp(value(text, yes[i], v, sizeof v), "yes") == 0 ? "true" : "false");
	bool ram = value(text, "ram_sha", sha, sizeof sha)[0] != '\0';
	if (!ram)
		value(text, "next_sha", sha, sizeof sha);
	if (fw_valid_sha(sha)) {
		buf_adds(b, ",\"ready\":{\"sha256\":\"");
		buf_adds(b, sha);
		buf_addf(b, "\",\"size\":%llu,\"where\":\"%s\"",
			 strtoull(value(text, ram ? "ram_size" : "next_size", size, sizeof size), NULL, 10),
			 ram ? "ram" : "drive");
		member(b, "version", value(text, ram ? "ram" : "next", v, sizeof v));
		buf_adds(b, "}");
	} else {
		buf_adds(b, ",\"ready\":null");
	}
	member(b, "error", u->error[0] != '\0' ? u->error : value(text, "failed", v, sizeof v));
	mupdate_page(u->ctx->mupdate, b);
	buf_adds(b, "}\n");
}

/* ---- the browser's connection, once it is ours ---- */

static void left(struct web_update *u)
{
	if (u->leaving < 0)
		return;
	loop_timer_cancel(u->ctx->loop, u->leave);
	loop_del_fd(u->ctx->loop, u->leaving);
	close(u->leaving);
	u->leaving = -1;
}

static void on_leave(struct loop *l, void *arg)
{
	(void)l;
	((struct web_update *)arg)->leave = 0;
	left(arg);
}

/* The rest of an image that was refused is read and dropped: closed with bytes unread, the
 * connection is reset and the answer lost with it. */
static void on_leaving(struct loop *l, int fd, short revents, void *arg)
{
	static char b[16384];
	(void)l;
	(void)revents;
	ssize_t n = recv(fd, b, sizeof b, MSG_DONTWAIT);
	if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
		left(arg);
}

static void answer(struct web_update *u, int status, const struct buf *json)
{
	struct buf b = {0};
	if (u->body < 0)
		return;
	left(u);
	http_head(&b, status, NULL, "application/json", json->len, NULL);
	buf_add(&b, json->p, json->len);
	/* small, and nothing was sent before it: it fits, or the peer is gone */
	if (!b.oom && !json->oom)
		(void)!send(u->body, b.p, b.len, MSG_NOSIGNAL | MSG_DONTWAIT);
	buf_free(&b);
	shutdown(u->body, SHUT_WR);
	u->leaving = u->body;
	u->body = -1;
	u->leave = loop_timer(u->ctx->loop, LEAVE_MS, false, on_leave, u);
	if (loop_add_fd(u->ctx->loop, u->leaving, POLLIN, on_leaving, u) != 0 || u->leave < 0) {
		loop_timer_cancel(u->ctx->loop, u->leave);
		loop_del_fd(u->ctx->loop, u->leaving);
		close(u->leaving);
		u->leaving = -1;
	}
}

static void write_failed(struct web_call *c)
{
	struct web_update *u = c->ctx->update;
	web_fail(c, 409, u->error);
}

static void write_begun(struct web_call *c)
{
	struct buf b = {0};
	put_state(&b, c->ctx->update);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* main's end without what was asked for: told to whoever waits, kept for the page, recorded
 * (what: what did not come about; NULL: by what was asked). */
static void ended(struct web_update *u, int status, const char *text, const char *as)
{
	static const char *const what[] = {"", "", "the image was not taken", "the image was refused",
					   "the flash was not written", "the trial was not started"};
	enum op op = u->main.op;
	ask_end(&u->main);
	loop_timer_cancel(u->ctx->loop, u->may);
	u->may = 0;
	snprintf(u->error, sizeof u->error, "%s", text);
	if (u->job != NULL) {
		const struct web_update_job *j = u->job;
		u->job = NULL;
		u->body = -1;
		j->over(j->arg, u->went && status == 500 && as != NULL ? -1 : status, text);
		return;
	}
	audit_record(u->ctx->audit, AUDIT_ADMIN, u->user, u->addr, "update: %s: %s", as != NULL ? as : what[op], text);
	struct buf b = {0};
	buf_adds(&b, "{\"error\":");
	gj_quote(&b, text, strlen(text));
	buf_adds(&b, "}\n");
	answer(u, status, &b);
	buf_free(&b);
	free(u->early);
	u->early = NULL;
	explicit_bzero(u->token, sizeof u->token);
	if (u->call != NULL) {
		struct web_call *c = u->call;
		u->call = NULL;
		web_resume(c, write_failed);
	}
}

static void refused(struct web_update *u, int status, const char *text)
{
	ended(u, status, text, NULL);
}

/* ---- the helper ---- */

static void ask_failed(struct ask *k, int status, const char *text)
{
	if (k->op == OP_LOOK) {
		k->u->looked = loop_now_ms(k->u->ctx->loop); /* not again at once */
		ask_end(k);
	} else {
		refused(k->u, status, text);
	}
}

/* The helper is silent, or gone without its last word: of what had begun, nobody knows the end. */
static void lost(struct ask *k, const char *text)
{
	struct web_update *u = k->u;
	if ((k->op == OP_WRITE || k->op == OP_TRY) && u->call == NULL && (u->job == NULL || u->went))
		ended(u, 500, WEB_UPDATE_UNKNOWN,
		      k->op == OP_WRITE ? "it is not known whether the flash was written"
					: "it is not known whether the trial was started");
	else if (k->op == OP_CHECK)
		ended(u, 500, text, "the check of the image did not come to its end");
	else
		ask_failed(k, 500, text);
}

/* Whether whoever sent the image still may (WRAP_ADMIN's look, again). */
static bool still_may(struct web_update *u)
{
	struct webd_ctx *ctx = u->ctx;
	if (u->job != NULL) {
		if (u->job->may(u->job->arg))
			return true;
		refused(u, 403, "the update was dropped");
		return false;
	}
	const char *who = ctx->session_user != NULL ? ctx->session_user(ctx, u->token) : NULL;
	if (who == NULL || strcmp(who, u->user) != 0) {
		refused(u, 401, WEB_UPDATE_ENDED);
		return false;
	}
	const struct user *p = store_lookup(ctx->store, u->user);
	if (p == NULL || p->must_change || p->role != ROLE_ADMIN) {
		refused(u, 403, "only an administrator may update the unit: the image was dropped");
		return false;
	}
	return true;
}

static void on_may(struct loop *l, void *arg)
{
	struct web_update *u = arg;
	u->may = 0;
	if (u->main.op == OP_SEND && still_may(u))
		u->may = loop_timer(l, WEB_UPDATE_LOOK_MS, false, on_may, u);
}

static void silent(struct loop *l, void *arg)
{
	struct ask *k = arg;
	(void)l;
	k->timer = 0;
	lost(k, WEB_UPDATE_SILENT);
}

static long silence(const struct web_update *u)
{
	return u->ctx->update_silent_ms > 0 ? u->ctx->update_silent_ms : WEB_UPDATE_SILENT_MS;
}

/* One line of the helper's; false: the ask is over. */
static bool on_word(struct ask *k, const char *s)
{
	struct web_update *u = k->u;
	int status = 0, at = 0;
	if (sscanf(s, "no %3d %n", &status, &at) == 1 && at > 0) {
		ask_failed(k, status >= 400 && status < 600 ? status : 500, s + at);
		return false;
	}
	if (strcmp(s, "done") == 0) {
		enum op op = k->op;
		if (op == OP_SEND || (u->job != NULL && k == &u->main && (op == OP_WRITE || op == OP_TRY) && !u->went) || (u->call != NULL && k == &u->main)) {
			ask_failed(k, 500, WEB_UPDATE_NO_ANSWER); /* out of turn */
			return false;
		}
		ask_end(k);
		u->looked = loop_now_ms(u->ctx->loop);
		if (k == &u->main && u->job != NULL) {
			const struct web_update_job *j = u->job;
			u->job = NULL;
			u->body = -1;
			u->restarting = op == OP_WRITE || op == OP_TRY;
			j->over(j->arg, 0, "");
			return false;
		}
		if (op == OP_CHECK)
			audit_record(u->ctx->audit, AUDIT_ADMIN, u->user, u->addr, "update: the image is checked and ready, SHA-256 %s", u->sha);
		if (op == OP_WRITE || op == OP_TRY)
			u->restarting = true;
		return false;
	}
	if (k->op == OP_HOLDS && (strcmp(s, "yes") == 0 || strcmp(s, "no") == 0)) {
		const struct web_update_job *j = u->job;
		const char *said = s[0] == 'y' ? "yes" : "no";
		u->job = NULL;
		ask_end(k);
		j->over(j->arg, 0, said);
		return false;
	}
	if ((k->op == OP_WRITE || k->op == OP_TRY) && u->job != NULL && !u->went && strcmp(s, "ready") == 0) {
		u->job->ready(u->job->arg);
		return k->op != OP_NONE;
	}
	if (k->op == OP_SEND && sscanf(s, "got %llu", &u->sent) == 1)
		return true;
	if (k->op == OP_SEND && strcmp(s, "have") == 0) {
		if (!still_may(u))
			return false;
		loop_timer_cancel(u->ctx->loop, u->may);
		u->may = 0;
		if (send(k->fd, "go\n", 3, MSG_DONTWAIT | MSG_NOSIGNAL) != 3)
			return true; /* its end is told by the loop */
		u->sent = u->size;
		k->op = OP_CHECK;
		explicit_bzero(u->token, sizeof u->token);
		if (u->job != NULL)
			return true;
		struct buf b = {0};
		put_state(&b, u);
		answer(u, 200, &b);
		buf_free(&b);
		return true;
	}
	if ((k->op == OP_WRITE || k->op == OP_TRY) && strcmp(s, "begun") == 0 && u->call != NULL) {
		struct web_call *c = u->call;
		u->call = NULL;
		audit_record(u->ctx->audit, AUDIT_ADMIN, u->user, u->addr,
			     k->op == OP_TRY ? "update: restart into the image on the internal USB drive, once, SHA-256 %s"
					     : "update: writing the image to the flash, then a restart, SHA-256 %s", u->sha);
		web_resume(c, write_begun);
	}
	return true;
}

static void reach(struct loop *l, void *arg);

static long wait_ms(const struct web_update *u)
{
	return u->ctx->update_wait_ms > 0 ? u->ctx->update_wait_ms : WEB_UPDATE_WAIT_MS;
}

static void on_helper(struct loop *l, int fd, short revents, void *arg)
{
	struct ask *k = arg;
	(void)revents;
	ssize_t n = recv(fd, k->in + k->n, sizeof k->in - 1 - k->n, MSG_DONTWAIT);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0 && !k->heard && !k->twice && k->op != OP_SEND) {
		/* Not a word: the connection came to a helper that had just taken another's, and nothing
		 * begins without one. Once more. */
		loop_timer_cancel(l, k->timer);
		loop_del_fd(l, k->fd);
		close(k->fd);
		k->fd = -1;
		k->twice = true;
		k->by = loop_now_ms(l) + wait_ms(k->u);
		k->timer = loop_timer(l, RETRY_MS, false, reach, k);
		if (k->timer > 0)
			return;
		k->timer = 0;
	}
	if (n <= 0) {
		lost(k, WEB_UPDATE_NO_ANSWER);
		return;
	}
	k->heard = true;
	k->n += (size_t)n;
	k->in[k->n] = '\0';
	loop_timer_cancel(l, k->timer);
	k->timer = loop_timer(l, silence(k->u), false, silent, k);
	char *s = k->in, *e;
	for (; (e = strchr(s, '\n')) != NULL; s = e + 1) {
		*e = '\0';
		if (!on_word(k, s))
			return;
	}
	k->n -= (size_t)(s - k->in);
	memmove(k->in, s, k->n + 1);
	if (k->n == sizeof k->in - 1)
		ask_failed(k, 500, WEB_UPDATE_NO_ANSWER);
}

/* The request to the helper that is there; false: it did not take it. */
static bool hand(struct ask *k, int fd)
{
	struct web_update *u = k->u;
	union {
		struct cmsghdr h;
		char b[CMSG_SPACE(sizeof(int))];
	} c = {0};
	struct iovec v[2] = {{k->line, strlen(k->line)}, {u->early, u->nearly}};
	struct msghdr m = {.msg_iov = v, .msg_iovlen = 1};
	size_t all = v[0].iov_len;
	if (k->op == OP_SEND) {
		m.msg_iovlen = u->nearly > 0 ? 2 : 1;
		all += u->nearly;
		m.msg_control = &c;
		m.msg_controllen = sizeof c;
		c.h.cmsg_level = SOL_SOCKET;
		c.h.cmsg_type = SCM_RIGHTS;
		c.h.cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(&c.h), &u->body, sizeof(int));
	}
	return sendmsg(fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)all;
}

/* Until a helper is there: console-sync looks for the request every 2 s or so. */
static void reach(struct loop *l, void *arg)
{
	struct ask *k = arg;
	struct web_update *u = k->u;
	char path[4096];
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	k->timer = 0;
	if (k == &u->main && u->look.op != OP_NONE && loop_now_ms(l) < k->by) { /* that one's helper first */
		k->timer = loop_timer(l, RETRY_MS, false, reach, k);
		if (k->timer > 0)
			return;
		k->timer = 0;
	}
	safefile_join(path, sizeof path, run_dir(u->ctx), FW_SOCKET);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	snprintf(sa.sun_path, sizeof sa.sun_path, "%.107s", path);
	if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) {
		if (hand(k, fd) && loop_add_fd(l, fd, POLLIN, on_helper, k) == 0) {
			k->fd = fd;
			k->timer = loop_timer(l, silence(u), false, silent, k);
			if (k->op == OP_SEND) {
				free(u->early);
				u->early = NULL;
				u->nearly = 0;
			}
			return;
		}
		close(fd);
		ask_failed(k, 500, WEB_UPDATE_NO_ANSWER);
		return;
	}
	if (fd >= 0)
		close(fd);
	safefile_join(path, sizeof path, run_dir(u->ctx), FW_REQUEST);
	if (loop_now_ms(l) >= k->by) {
		unlink(path);
		ask_failed(k, 503, WEB_UPDATE_NO_HELPER);
		return;
	}
	/* made again when it is gone: one helper may have been started for two that asked */
	fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd >= 0)
		close(fd);
	k->timer = loop_timer(l, RETRY_MS, false, reach, k);
	if (k->timer < 0) {
		k->timer = 0;
		ask_failed(k, 500, safefile_errstr(ENOMEM));
	}
}

/* false: no memory for it, and k is free again. */
static bool begin(struct ask *k, enum op op)
{
	struct loop *l = k->u->ctx->loop;
	k->op = op;
	k->fd = -1;
	k->n = 0;
	k->heard = k->twice = false;
	k->by = loop_now_ms(l) + wait_ms(k->u);
	k->timer = loop_timer(l, 0, false, reach, k);
	return k->timer > 0;
}

/* ---- the routes ---- */

/* The updates' own record; NULL: no memory. */
static struct web_update *own(struct webd_ctx *ctx)
{
	if (ctx->update == NULL && (ctx->update = calloc(1, sizeof *ctx->update)) != NULL) {
		struct web_update *u = ctx->update;
		u->ctx = ctx;
		u->look = (struct ask){.u = u, .fd = -1};
		u->main = (struct ask){.u = u, .fd = -1};
		u->body = u->leaving = -1;
	}
	return ctx->update;
}

/* The same for a call, which has its answer when it is NULL. */
static struct web_update *mine(struct web_call *c)
{
	struct web_update *u = own(c->ctx);
	if (u == NULL)
		web_fail(c, 500, safefile_errstr(ENOMEM));
	return u;
}

static void look(struct web_update *u)
{
	int64_t now = loop_now_ms(u->ctx->loop);
	if (u->main.op == OP_NONE && u->look.op == OP_NONE && !u->restarting &&
	    (u->looked == 0 || now - u->looked >= WEB_UPDATE_FRESH_MS)) {
		snprintf(u->look.line, sizeof u->look.line, "look\n");
		if (!begin(&u->look, OP_LOOK))
			ask_end(&u->look);
	}
}

/* ---- a mothership's ---- */

int web_update_ask(struct webd_ctx *ctx, enum web_update_what what, const char *line, int fd,
		   unsigned long long size, const struct web_update_job *j, char *err, size_t errlen)
{
	static const enum op ops[] = {OP_SEND, OP_TRY, OP_WRITE, OP_DROP, OP_HOLDS};
	struct web_update *u = own(ctx);
	if (u != NULL && (u->main.op != OP_NONE || u->restarting)) {
		snprintf(err, errlen, "%s", WEB_UPDATE_BUSY);
		return -1;
	}
	if (u == NULL || !begin(&u->main, ops[what])) {
		if (u != NULL)
			ask_end(&u->main);
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	if (what == WEB_UPDATE_TAKE)
		upsmgr_give_way(ctx->ups); /* before the helper looks at the memory */
	snprintf(u->main.line, sizeof u->main.line, "%s\n", line);
	u->job = j;
	u->went = false;
	u->body = fd;
	u->size = size;
	u->sent = 0;
	u->error[0] = '\0';
	if (what == WEB_UPDATE_TAKE)
		u->may = loop_timer(ctx->loop, WEB_UPDATE_LOOK_MS, false, on_may, u);
	return 0;
}

void web_update_go(struct webd_ctx *ctx)
{
	struct web_update *u = ctx->update;
	if (u == NULL || u->job == NULL || u->went || u->main.fd < 0)
		return;
	u->went = true;
	(void)!send(u->main.fd, "go\n", 3, MSG_DONTWAIT | MSG_NOSIGNAL); /* (gone: the loop tells its end) */
}

void web_update_give_up(struct webd_ctx *ctx)
{
	struct web_update *u = ctx->update;
	if (u == NULL || u->job == NULL || u->went)
		return;
	u->job = NULL;
	u->body = -1;
	loop_timer_cancel(ctx->loop, u->may);
	u->may = 0;
	ask_end(&u->main);
}

void web_update_look(struct webd_ctx *ctx)
{
	struct web_update *u = own(ctx);
	if (u != NULL)
		look(u);
}

bool web_update_looked(const struct webd_ctx *ctx)
{
	const struct web_update *u = ctx->update;
	return u != NULL && u->looked != 0 && !u->restarting && u->look.op == OP_NONE && u->main.op == OP_NONE;
}

static void get_update(struct web_call *c)
{
	struct web_update *u = mine(c);
	struct buf b = {0};
	if (u == NULL)
		return;
	look(u);
	put_state(&b, u);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* A new update by whoever calls. */
static void take(struct web_update *u, struct web_call *c, const char *sha)
{
	snprintf(u->user, sizeof u->user, "%s", c->user);
	snprintf(u->addr, sizeof u->addr, "%s", c->addr);
	snprintf(u->token, sizeof u->token, "%s", c->token != NULL ? c->token : "");
	snprintf(u->sha, sizeof u->sha, "%s", sha);
	u->error[0] = '\0';
	u->size = u->sent = 0;
}

static int have_body(int fd, const char *early, size_t n, void *arg)
{
	struct web_update *u = arg;
	u->early = malloc(n + 1);
	u->body = u->early != NULL ? fcntl(fd, F_DUPFD_CLOEXEC, 3) : -1;
	if (u->body < 0) {
		free(u->early);
		u->early = NULL;
		return -1;
	}
	memcpy(u->early, early, n);
	u->nearly = n;
	return 0;
}

static void put_update(struct web_call *c)
{
	struct web_update *u = mine(c);
	char sha[70] = "";
	unsigned long long size = web_length(c);
	if (u == NULL)
		return;
	if (c->req->query != NULL)
		http_form(c->req->query, strlen(c->req->query), "sha256", sha, sizeof sha);
	if (!fw_valid_sha(sha)) {
		web_fail(c, 400, "sha256: the image's SHA-256 is needed, 64 hexadecimal digits in lower case");
		return;
	}
	if (size < 1) {
		web_fail(c, 411, "the image's size (Content-Length) is needed");
		return;
	}
	if (size > FW_IMAGE_MAX) {
		web_fail(c, 413, "the image is too big for this unit's flash");
		return;
	}
	if (u->main.op != OP_NONE || u->restarting) {
		web_fail(c, 409, WEB_UPDATE_BUSY);
		return;
	}
	if (web_handoff(c, have_body, u) != 0) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	upsmgr_give_way(c->ctx->ups); /* before the helper looks at the memory */
	take(u, c, sha);
	u->size = size;
	snprintf(u->main.line, sizeof u->main.line, "send %llu %s %zu %s %s\n", size, sha, u->nearly, u->user, u->addr);
	audit_record(c->ctx->audit, AUDIT_ADMIN, u->user, u->addr, "update: an image is being sent, %llu bytes, SHA-256 %s", size, sha);
	if (!begin(&u->main, OP_SEND)) {
		refused(u, 500, safefile_errstr(ENOMEM));
		return;
	}
	u->may = loop_timer(c->ctx->loop, WEB_UPDATE_LOOK_MS, false, on_may, u);
}

static void call_gone(void *arg)
{
	((struct web_update *)arg)->call = NULL;
}

static void write_or_try(struct web_call *c, enum op op)
{
	struct web_update *u = mine(c);
	struct gjd_str sha = {false, "", 0};
	const struct gjd_field f[] = {{"sha256", GJD_STR, &sha}};
	struct gj *doc = NULL;
	char err[600] = "";
	if (u == NULL)
		return;
	int st = gjd_request(c->req->body, c->req->body_len, WEB_UPDATE_BODY_MAX, f, 1,
			     "struct { SHA256 string \"json:\\\"sha256\\\"\" }", "", &doc, err, sizeof err);
	if (st != 0) {
		web_fail(c, st, err);
	} else if (!fw_valid_sha(sha.s)) {
		web_fail(c, 400, "sha256: the SHA-256 of the image that is ready is needed");
	} else if (u->main.op != OP_NONE || u->restarting) {
		web_fail(c, 409, WEB_UPDATE_BUSY);
	} else if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
	} else {
		take(u, c, sha.s);
		snprintf(u->main.line, sizeof u->main.line, "%s %s %s %s\n", op == OP_TRY ? "try" : "write", u->sha, u->user, u->addr);
		if (begin(&u->main, op)) {
			u->call = c;
			web_defer_with(c, call_gone, u);
		} else {
			ask_end(&u->main);
			web_fail(c, 500, safefile_errstr(ENOMEM));
		}
	}
	gj_free(doc);
}

static void post_write(struct web_call *c)
{
	write_or_try(c, OP_WRITE);
}

static void post_try(struct web_call *c)
{
	write_or_try(c, OP_TRY);
}

static void drop_mothership(struct web_call *c)
{
	if (c->ctx->mupdate == NULL)
		web_fail(c, 404, "this unit is not updated from mothership");
	else
		mupdate_drop_here(c->ctx->mupdate, c);
}

void web_update_answer(struct web_call *c)
{
	struct buf b = {0};
	struct web_update *u = mine(c);
	if (u == NULL)
		return;
	put_state(&b, u);
	web_json(c, 200, &b);
	buf_free(&b);
}

bool web_update_busy(const struct webd_ctx *ctx)
{
	const struct web_update *u = ctx->update;
	return u != NULL && (u->main.op != OP_NONE || u->restarting);
}

void web_update_close(struct webd_ctx *ctx)
{
	struct web_update *u = ctx->update;
	if (u == NULL)
		return;
	ask_end(&u->look);
	ask_end(&u->main);
	loop_timer_cancel(ctx->loop, u->may);
	if (u->body >= 0 && u->job == NULL)
		close(u->body);
	left(u);
	free(u->early);
	explicit_bzero(u, sizeof *u);
	free(u);
	ctx->update = NULL;
}

const struct web_route web_update_routes[] = {
	{"GET", "/api/update/image", WRAP_ADMIN, false, 0, get_update, 0},
	{"PUT", "/api/update/image", WRAP_ADMIN, false, 0, put_update, 0},
	{"POST", "/api/update/image/write", WRAP_ADMIN, false, WEB_UPDATE_BODY_MAX, post_write, 0},
	{"POST", "/api/update/image/try", WRAP_ADMIN, false, WEB_UPDATE_BODY_MAX, post_try, 0},
	{"DELETE", "/api/update/mothership", WRAP_ADMIN, false, 0, drop_mothership, 0},
};
const int web_update_nroutes = (int)(sizeof web_update_routes / sizeof web_update_routes[0]);
