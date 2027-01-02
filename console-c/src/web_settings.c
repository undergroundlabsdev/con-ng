/* SPDX-License-Identifier: GPL-2.0-only */
/* web_settings: see web_settings.h. The model is W/settings.go. */
#include "web_settings.h"

#include <errno.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#include "aaa.h"
#include "audit.h"
#include "logread.h"
#include "safefile.h"
#include "saver.h"
#include "session.h"
#include "settings.h"
#include "web_ports.h"
#include "web_save.h"

#define BUSY_TEXT WEBD_BUSY_TEXT

static void answer_over(void *reader)
{
	logread_release(reader);
}

/* ---- the backup ---- */

/* A backup on the reader's thread (owned by the job: freed by its done, which always runs;
 * the call's gone hook only lets go of the call). */
struct backup {
	struct web_call *call; /* NULL once the call is gone */
	struct webd_ctx *ctx;
	struct logread *reader;
	char state[PATH_MAX];
	char host[HOST_NAME_MAX + 1];
	char user[64], addr[64];
	struct timespec now;
	int rc;
	struct buf archive;
	char err[1024];
};

static int backup_run(void *arg, struct buf *text, char *err, size_t errlen)
{
	(void)text;
	(void)err;
	(void)errlen;
	struct backup *b = arg;
	b->rc = settings_backup(b->state, b->host, b->now, &b->archive, b->err, sizeof b->err);
	return 0;
}

static void backup_gone(void *arg)
{
	((struct backup *)arg)->call = NULL;
}

static void backup_reply(struct web_call *c)
{
	struct backup *b = c->arg;
	web_on_end(c, answer_over, b->reader);
	if (b->rc != 0) {
		web_fail(c, 500, b->err);
		return;
	}
	/* Go: time.Now().Format("20060102-150405"), local time; the name %q */
	struct tm tm;
	time_t t = b->now.tv_sec;
	localtime_r(&t, &tm);
	char name[HOST_NAME_MAX + 64];
	snprintf(name, sizeof name, "con-ng-settings-%s-%04d%02d%02d-%02d%02d%02d.tar.gz", b->host,
		 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
	struct buf h = {0};
	buf_adds(&h, "Content-Disposition: attachment; filename=");
	go_quote(&h, name, strlen(name));
	if (!h.oom)
		web_header(c, buf_str(&h));
	buf_free(&h);
	web_take(c, 200, "application/gzip", &b->archive); /* the archive once, not twice */
}

static void backup_done(void *arg, int rc, struct buf *text, const char *err)
{
	(void)text;
	struct backup *b = arg;
	if (rc != 0) { /* the unit is stopping: the job never ran */
		b->rc = -1;
		snprintf(b->err, sizeof b->err, "%s", err);
	}
	if (b->rc == 0)
		audit_record(b->ctx->audit, AUDIT_OTHER, b->user, b->addr, "settings backup downloaded");
	if (b->call != NULL)
		web_resume(b->call, backup_reply);
	else
		logread_release(b->reader);
	buf_free(&b->archive);
	free(b);
}

static void wall_now(const struct webd_ctx *ctx, struct timespec *ts)
{
	if (ctx->now != NULL) {
		ts->tv_sec = ctx->now();
		ts->tv_nsec = 0;
	} else {
		clock_gettime(CLOCK_REALTIME, ts);
	}
}

static void backup_settings(struct web_call *c)
{
	struct backup *b = calloc(1, sizeof *b);
	if (b == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	b->ctx = c->ctx;
	b->reader = c->ctx->reader;
	snprintf(b->state, sizeof b->state, "%s", c->ctx->state_dir);
	char hb[HOST_NAME_MAX + 1];
	snprintf(b->host, sizeof b->host, "%s", web_host_name(c->ctx, hb));
	snprintf(b->user, sizeof b->user, "%s", c->user);
	snprintf(b->addr, sizeof b->addr, "%s", c->addr);
	wall_now(c->ctx, &b->now);
	if (!web_hold(c, WEB_HOLD_READ) || logread_job(b->reader, backup_run, backup_done, b) != 0) {
		free(b);
		web_fail(c, 429, BUSY_TEXT);
		return;
	}
	b->call = c;
	web_defer_with(c, backup_gone, b);
	c->late = "the backup was not made in time: try again in a moment";
}

/* ---- the restore ---- */

struct restore {
	struct web_call *call; /* NULL once the call is gone */
	struct webd_ctx *ctx;
	struct logread *reader;
	char state[PATH_MAX];
	char offers[512];
	char openssl[PATH_MAX];
	struct settings_unit unit;
	char trial[17];
	char user[64], addr[64];
	char token[SESSION_TOKEN_LEN + 1];
	char stamp[USERS_STAMP_LEN]; /* the asker's (users_stamp), as they were logged in with it */
	bool pushed; /* the asker is of the users that mothership gave, and was an administrator */
	char *body; /* the upload: the job's own, freed by settings_restore */
	size_t len;
	bool big;   /* it holds ctx->big_held (over WEBD_BIG_BODY) */
	atomic_int cancel;
	struct settings_restored res;
	char err[2048];
};

/* Whether the asker may still restore, by the file itself: an administrator with the password
 * they were logged in with. 0, or the status to refuse with. (On the reader's thread: a store
 * of its own. The saver is held: no change of the users is half made.) */
static int still_admin(void *arg, char *err, size_t errlen)
{
	struct restore *r = arg;
	char path[PATH_MAX], e[256];
	safefile_join(path, sizeof path, r->state, "users.json");
	struct store st;
	struct store_opts o = {.root_is_user = r->unit.root_is_user};
	if (store_open(&st, path, &o, e, sizeof e) != 0) {
		snprintf(err, errlen, "%s", e);
		return 500;
	}
	const struct user *u = store_lookup(&st, r->user);
	int no = 0;
	char stamp[USERS_STAMP_LEN] = "";
	if (u != NULL)
		users_stamp(u, stamp);
	/* one that mothership gave is not in the file: only that the unit has none of the name since
	 * can be seen here (the session itself was looked at when the upload was in) */
	if (r->pushed && store_find(&st, r->user) == NULL) {
		;
	} else if (u == NULL || r->pushed || strcmp(stamp, r->stamp) != 0) {
		no = 401;
		snprintf(err, errlen, "%s", WEB_SAVE_ENDED);
	} else if (u->role != ROLE_ADMIN) {
		no = 403;
		snprintf(err, errlen, "only an administrator may manage users");
	}
	explicit_bzero(stamp, sizeof stamp);
	store_close(&st);
	return no;
}

/* Just before the first file is put in place. */
static int go_ahead(void *arg, char *err, size_t errlen)
{
	struct restore *r = arg;
	int no = still_admin(arg, err, errlen);
	if (no == 0)
		store_freeze(r->ctx->store, true);
	return no;
}

static int restore_run(void *arg, struct buf *text, char *err, size_t errlen)
{
	(void)text;
	(void)err;
	(void)errlen;
	struct restore *r = arg;
	char *body = r->body;
	r->body = NULL;
	/* No save is written meanwhile, nor after the files are replaced (what this process has
	 * in memory is out of date then, until it starts again). */
	saver_lock(r->ctx->saver);
	/* now, so that nothing is unpacked in vain, and again when con-users is held off too */
	int no = still_admin(r, r->err, sizeof r->err);
	if (no == 0) {
		settings_restore(r->state, body, r->len, &r->unit, r->trial, &r->cancel,
				 go_ahead, r, &r->res, r->err, sizeof r->err);
	} else {
		if (body != NULL)
			explicit_bzero(body, r->len);
		free(body);
		r->res.status = no;
	}
	if (!r->res.written)
		store_freeze(r->ctx->store, false);
	/* written: also when it failed after some of the files */
	saver_unlock(r->ctx->saver, r->res.written);
	return 0;
}

static void restore_gone(void *arg)
{
	struct restore *r = arg;
	r->call = NULL;
	atomic_store(&r->cancel, 1);
}

static void note_out(void *arg, const char *note)
{
	struct buf *b = arg;
	buf_adds(b, b->len > 0 && b->p[b->len - 1] == '[' ? "" : ",");
	gj_quote(b, note, strlen(note));
}

static void restore_reply(struct web_call *c)
{
	struct restore *r = c->arg;
	web_on_end(c, answer_over, r->reader);
	if (r->res.status == 0) { /* cancelled with its call still here: a logout */
		web_fail(c, 401, WEB_SAVE_ENDED);
		return;
	}
	if (r->res.status != 200) {
		char t[sizeof r->err + 64];
		snprintf(t, sizeof t, "%s%s", r->err, r->res.written ? "; the service starts again with what was written" : "");
		web_fail(c, r->res.status, t);
		return;
	}
	struct buf b = {0};
	buf_adds(&b, "{\"notes\":[");
	b.oom |= picked_notes(&r->res.picked, note_out, &b) != 0;
	buf_addf(&b, "],\"restart\":true,\"restored\":%d}", r->res.count);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* A note in the record: none leaves the unit, whatever it names. */
static void note_recorded(void *arg, const char *note)
{
	const struct restore *r = arg;
	audit_only(r->ctx->audit, AUDIT_RESTORE, r->user, r->addr, "settings restored: %s", note);
}

static void restart_now(struct loop *l, void *arg)
{
	(void)l;
	struct webd_ctx *ctx = arg;
	ctx->restart_timer = 0;
	if (ctx->restart != NULL)
		ctx->restart(ctx);
}

static void restore_done(void *arg, int rc, struct buf *text, const char *err)
{
	(void)text;
	struct restore *r = arg;
	if (rc != 0) { /* the unit is stopping: the job never ran */
		r->res.status = 500;
		snprintf(r->err, sizeof r->err, "%s", err);
	}
	if (r->res.written) { /* whole, or failed after some of the files: then too this process's
				 memory is out of date, and no save is made until it starts again */
		struct buf line = {0}, told = {0}; /* mothership's without what was skipped: the systems' files maybe */
		if (r->res.status == 200) {
			settings_audit_line(&line, r->res.count, r->res.skipped);
			settings_audit_line(&told, r->res.count, 0);
		} else {
			buf_adds(&line, "settings restore failed half way: some files were replaced; the "
					"service starts again");
			buf_add(&told, line.p, line.len);
		}
		audit_told(r->ctx->audit, AUDIT_RESTORE, told.oom ? "settings restored" : buf_str(&told), r->user, r->addr, "%s",
			   line.oom ? "settings restored" : buf_str(&line));
		buf_free(&line);
		buf_free(&told);
		if (r->res.status == 200)
			(void)picked_notes(&r->res.picked, note_recorded, r);
		/* the answer goes out first (Go's 1 s) */
		struct webd_ctx *ctx = r->ctx;
		if (ctx->restart_timer == 0 && ctx->loop != NULL) {
			ctx->restart_timer = loop_timer(ctx->loop, WEB_SETTINGS_RESTART_MS, false,
							restart_now, ctx);
			if (ctx->restart_timer < 0) {
				ctx->restart_timer = 0;
				restart_now(ctx->loop, ctx); /* no memory for a timer: now */
			}
		}
	}
	if (r->body != NULL) {
		explicit_bzero(r->body, r->len);
		free(r->body);
	}
	/* the upload is gone (freed by the job once read): the next large body may come (and
	 * so, at most one restore in hand: ruling D-11) */
	if (r->big)
		web_big_release(r->ctx);
	r->ctx->restores--;
	r->ctx->restore = NULL;
	explicit_bzero(r->token, sizeof r->token);
	explicit_bzero(r->stamp, sizeof r->stamp);
	if (r->call != NULL)
		web_resume(r->call, restore_reply);
	else
		logread_release(r->reader);
	picked_free(&r->res.picked);
	free(r);
}

/* The choices in the query, each "1", or "0", empty or missing, and at most once: NULL, or the first field (by
 * its name) that is not. */
static const char *choices(const char *query, unsigned *chosen)
{
	static const int by_name[PICK_N] = {1, 0, 3, 2};
	*chosen = 0;
	for (int i = 0; i < PICK_N; i++) {
		int k = by_name[i], seen = 0;
		for (const char *q = query != NULL ? query : ""; *q != '\0';) {
			size_t n = strcspn(q, "&");
			char v[8];
			int len = http_form(q, n, pick_fields[k], v, sizeof v);
			if (len >= 0 && (seen++ > 0 || len > 1 || (len == 1 && v[0] != '0' && v[0] != '1')))
				return pick_fields[k];
			*chosen |= len == 1 && v[0] == '1' ? 1u << k : 0;
			q += n + (q[n] == '&');
		}
	}
	return NULL;
}

/* Refused before the upload is looked at. */
static void refuse_upload(struct web_call *c, int status, const char *text)
{
	size_t n;
	char *body = web_body_take(c, &n);
	if (body != NULL)
		explicit_bzero(body, n);
	free(body);
	if (n > WEBD_BIG_BODY)
		web_big_release(c->ctx);
	web_fail(c, status, text);
}

static void restore_settings(struct web_call *c)
{
	unsigned chosen;
	const char *bad = choices(c->req->query, &chosen);
	if (bad != NULL) {
		char text[64];
		snprintf(text, sizeof text, "%s: 1 or 0", bad);
		refuse_upload(c, 400, text);
		return;
	}
	if (c->ctx->restores > 0) { /* one restore in hand at a time (ruling D-11) */
		refuse_upload(c, 429, BUSY_TEXT);
		return;
	}
	struct restore *r = calloc(1, sizeof *r);
	if (r == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	unsigned char raw[8];
	size_t got = 0;
	while (got < sizeof raw) {
		ssize_t k = getrandom(raw + got, sizeof raw - got, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0) {
			free(r);
			web_fail(c, 500, "no random bytes for the trial id");
			return;
		}
		got += (size_t)k;
	}
	for (size_t i = 0; i < sizeof raw; i++)
		snprintf(r->trial + 2 * i, 3, "%02x", raw[i]);
	r->ctx = c->ctx;
	r->reader = c->ctx->reader;
	snprintf(r->state, sizeof r->state, "%s", c->ctx->state_dir);
	snprintf(r->offers, sizeof r->offers, "%s", c->ctx->offers != NULL ? c->ctx->offers : "");
	snprintf(r->openssl, sizeof r->openssl, "%s",
		 c->ctx->openssl != NULL ? c->ctx->openssl : SETTINGS_OPENSSL);
	r->unit = (struct settings_unit){.nports = c->ctx->nhubs,
					 .offers = r->offers,
					 .root_is_user = c->ctx->store->opts.root_is_user,
					 .openssl = r->openssl,
					 .helpers = aaa_helpers(c->ctx->aaa),
					 .chosen = chosen,
					 .no_usb = c->ctx->usb == NULL};
	snprintf(r->user, sizeof r->user, "%s", c->user);
	snprintf(r->addr, sizeof r->addr, "%s", c->addr);
	snprintf(r->token, sizeof r->token, "%s", c->token != NULL ? c->token : "");
	/* the upload may have taken a minute since webd let it in: the session again */
	const char *name = c->ctx->session_user != NULL ? c->ctx->session_user(c->ctx, r->token) : NULL;
	const struct user *u = name != NULL ? store_lookup(c->ctx->store, r->user) : NULL;
	if (u == NULL) {
		free(r);
		web_fail(c, 401, WEB_SAVE_ENDED);
		return;
	}
	users_stamp(u, r->stamp);
	r->pushed = u->pushed_id[0] != '\0' && u->role == ROLE_ADMIN;
	r->body = web_body_take(c, &r->len);
	r->big = r->len > WEBD_BIG_BODY;
	if (!web_hold(c, WEB_HOLD_READ) || logread_job(r->reader, restore_run, restore_done, r) != 0) {
		if (r->body != NULL)
			explicit_bzero(r->body, r->len);
		free(r->body);
		if (r->big)
			web_big_release(r->ctx);
		free(r);
		web_fail(c, 429, BUSY_TEXT);
		return;
	}
	c->ctx->restores++;
	c->ctx->restore = r;
	r->call = c;
	web_defer_with(c, restore_gone, r);
	/* (it is cancelled then, unless its files are being moved already) */
	c->late = "the restore did not answer in time, and it is not known whether it was done: look again in a minute";
}

int web_settings_start_reason(const char *state, char *err, size_t errlen)
{
	char path[PATH_MAX];
	safefile_join(path, sizeof path, state, WEB_SETTINGS_REASON_FILE);
	return safefile_write(path, WEB_SETTINGS_REASON, strlen(WEB_SETTINGS_REASON), 0600, 1, err,
			      errlen);
}

void web_settings_recheck(struct webd_ctx *ctx)
{
	struct restore *r = ctx->restore;
	if (r != NULL && (ctx->session_user == NULL || ctx->session_user(ctx, r->token) == NULL))
		atomic_store(&r->cancel, 1);
}

void web_settings_close(struct webd_ctx *ctx)
{
	if (ctx->restart_timer > 0 && ctx->loop != NULL)
		loop_timer_cancel(ctx->loop, ctx->restart_timer);
	ctx->restart_timer = 0;
}

const struct web_route web_settings_routes[] = {
	{"GET", "/api/settings/backup", WRAP_ADMIN, false, 0, backup_settings, 0},
	{"POST", "/api/settings/restore", WRAP_ADMIN, false, SETTINGS_MAX_ARCHIVE, restore_settings,
	 WEB_SETTINGS_RESTORE_MS},
};
const int web_settings_nroutes = (int)(sizeof web_settings_routes / sizeof web_settings_routes[0]);
