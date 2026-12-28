/* SPDX-License-Identifier: GPL-2.0-only */
/* web_save: see web_save.h. */
#include "web_save.h"

#include <stdio.h>
#include <string.h>

#include "users.h"

void web_save_init(struct web_save *s, const struct web_save_ops *op, struct web_call *c,
		   enum web_save_by by)
{
	s->op = op;
	s->ctx = c->ctx;
	s->call = c;
	s->by = by;
	s->port = c->port;
	s->status = 200;
	s->fail = 500;
	snprintf(s->user, sizeof s->user, "%s", c->user); /* a user's name: 32 bytes at most */
	snprintf(s->addr, sizeof s->addr, "%s", c->addr);
	snprintf(s->token, sizeof s->token, "%s", c->token != NULL ? c->token : "");
}

static void over(struct web_save *s)
{
	buf_free(&s->reply);
	explicit_bzero(s->token, sizeof s->token);
	s->op->free(s);
}

static void gone(void *arg)
{
	((struct web_save *)arg)->call = NULL;
}

static int refuse(struct web_save *s, int status, const char *text, char *err, size_t errlen)
{
	s->fail = status;
	snprintf(err, errlen, "%s", text);
	return -1;
}

/* What allowed the request must still hold: webd's wrappers and the route's own check, again.
 * The session's lookup compares the user's password hash with the one logged in with, so a
 * password changed or reset since, a user removed (and made again) and a logout all end here. */
int web_save_allowed(struct web_save *s, char *err, size_t errlen)
{
	struct webd_ctx *ctx = s->ctx;
	const char *name = ctx->session_user != NULL ? ctx->session_user(ctx, s->token) : NULL;
	if (name == NULL || strcmp(name, s->user) != 0)
		return refuse(s, 401, WEB_SAVE_ENDED, err, errlen);
	const struct user *u = store_lookup(ctx->store, s->user);
	if (u == NULL)
		return refuse(s, 401, WEB_SAVE_ENDED, err, errlen);
	if (s->by != WEB_SAVE_OWN && web_must_renew(ctx, u, s->token))
		return refuse(s, 403, "the password must be changed first", err, errlen);
	if (s->by == WEB_SAVE_ADMIN && u->role != ROLE_ADMIN)
		return refuse(s, 403, "only an administrator may manage users", err, errlen);
	if (s->by == WEB_SAVE_PORT && user_access(u, s->port) < LEVEL_MANAGE)
		return refuse(s, 403, WEB_NOT_MANAGER, err, errlen);
	return 0;
}

bool web_still_admin(struct web_call *c)
{
	struct web_save s = {0};
	char err[128] = "";
	web_save_init(&s, NULL, c, WEB_SAVE_ADMIN);
	bool ok = web_save_allowed(&s, err, sizeof err) == 0;
	explicit_bzero(s.token, sizeof s.token);
	if (!ok)
		web_fail(c, s.fail, err);
	return ok;
}

static int begin(void *arg, char *err, size_t errlen)
{
	struct web_save *s = arg;
	if (web_save_allowed(s, err, errlen) != 0)
		return -1;
	return s->op->begin != NULL ? s->op->begin(s, err, errlen) : 0;
}

static int write_it(void *arg, char *err, size_t errlen)
{
	struct web_save *s = arg;
	return s->op->write(s, err, errlen);
}

static void answer(struct web_call *c)
{
	struct web_save *s = c->arg;
	if (s->op->answer != NULL)
		s->op->answer(c, s, s->ok);
	else if (!s->ok)
		web_fail(c, s->fail, s->err);
	else if (s->status == 204)
		web_empty(c, 204);
	else
		web_json(c, s->status, &s->reply);
}

static void done(void *arg, int rc, const char *err)
{
	struct web_save *s = arg;
	s->ok = rc == 0;
	if (s->ok) {
		s->op->kept(s);
		if (s->ctx->saved != NULL)
			s->ctx->saved(s->ctx->saved_arg);
	} else {
		snprintf(s->err, sizeof s->err, "%s", err);
		if (s->op->failed != NULL)
			s->op->failed(s, s->err, sizeof s->err);
	}
	if (s->call != NULL)
		web_resume(s->call, answer);
	over(s);
}

void web_save(struct web_save *s)
{
	struct web_call *c = s->call;
	/* (With the call gone there is no one to tell: it is made all the same. There are never
	 * more of these than webauth's hashes at once.) */
	if (c != NULL && (!web_hold(c, WEB_HOLD_SAVE) || !saver_has_room(s->ctx->saver))) {
		if (s->op->answer != NULL) {
			s->fail = 429;
			snprintf(s->err, sizeof s->err, "%s", WEBD_BUSY_TEXT);
			s->op->answer(c, s, false);
		} else {
			web_fail(c, 429, WEBD_BUSY_TEXT);
		}
		over(s);
		return;
	}
	if (c != NULL) {
		web_defer_with(c, gone, s);
		c->late = WEB_SAVE_LATE;
	}
	s->job = (struct saver_job){.begin = begin, .write = write_it, .done = done, .arg = s};
	saver_put(s->ctx->saver, &s->job);
}
