/* SPDX-License-Identifier: GPL-2.0-only */
/* web_snapshots: see web_snapshots.h. */
#include "web_snapshots.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gjdecode.h"
#include "safefile.h"
#include "snapshot.h"
#include "syslabel.h"
#include "sysmgr.h"
#include "usbmgr.h"
#include "web_admin.h"
#include "web_ports.h"
#include "web_save.h"

static bool there_are(struct web_call *c)
{
	if (c->ctx->snaps == NULL)
		web_fail(c, 404, "this unit keeps no alert snapshots");
	return c->ctx->snaps != NULL;
}

/* ---- the list ---- */

struct who {
	struct webd_ctx *ctx;
	const char *name;
	const struct user *u;
};

static bool may(void *arg, int n)
{
	const struct who *w = arg;
	return web_hub(w->ctx, n) != NULL && !web_hidden(w->ctx, w->name, n) && w->u != NULL && user_access(w->u, n) >= LEVEL_WATCH &&
	       !web_log_held(w->ctx, n);
}

static void list_snapshots(struct web_call *c)
{
	struct who w = {c->ctx, c->user, store_lookup(c->ctx->store, c->user)};
	struct buf b = {0};
	if (!there_are(c))
		return;
	snapshot_list_json(c->ctx->snaps, &b, may, &w);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- one ---- */

static bool snapshot_asked(struct web_call *c)
{
	if (!there_are(c) || !web_log_port(c))
		return false;
	if (c->seg[0] == NULL || !snapshot_id_ok(c->seg[0])) {
		web_fail(c, 404, snapshot_err_text(SNAPSHOT_NONE));
		return false;
	}
	return true;
}

static void fail_snapshot(struct web_call *c, enum snapshot_err e)
{
	web_fail(c, e == SNAPSHOT_NONE ? 404 : e == SNAPSHOT_RUNNING ? 409 : e == SNAPSHOT_SLOW ? 503 : 500, snapshot_err_text(e));
}

/* A read under way: its done always runs, and frees it. */
struct get {
	struct web_call *call; /* NULL once it is gone */
	struct snapshots *k;
	enum snapshot_err e;
	struct buf text;
};

static void get_gone(void *arg)
{
	((struct get *)arg)->call = NULL;
}

/* The answer has been taken: the next may be read. */
static void get_over(void *k)
{
	snapshot_release(k);
}

static void get_reply(struct web_call *c)
{
	struct get *g = c->arg;
	web_on_end(c, get_over, g->k);
	if (g->e != SNAPSHOT_OK) {
		fail_snapshot(c, g->e);
		return;
	}
	char v[8], hb[HOST_NAME_MAX + 1], name[HOST_NAME_MAX + 96];
	const char *q = c->req->query != NULL ? c->req->query : "";
	if (http_form(q, strlen(q), "download", v, sizeof v) >= 0 && strcmp(v, "1") == 0) {
		struct buf h = {0};
		snprintf(name, sizeof name, "%s-port-%02d-%s.txt", web_host_name(c->ctx, hb), c->port, c->seg[0]);
		for (char *p = name; *p != '\0'; p++)
			if (!isascii((unsigned char)*p) || (!isalnum((unsigned char)*p) && *p != '-' && *p != '.'))
				*p = '-';
		buf_addf(&h, "Content-Disposition: attachment; filename=\"%s\"", name);
		if (!h.oom)
			web_header(c, buf_str(&h));
		buf_free(&h);
	}
	web_plain_take(c, 200, &g->text);
}

static void get_done(void *arg, enum snapshot_err e, struct buf *text)
{
	struct get *g = arg;
	if (g->call != NULL) {
		g->e = e;
		g->text = *text;
		*text = (struct buf){0};
		web_resume(g->call, get_reply);
	} else {
		snapshot_release(g->k);
	}
	buf_free(&g->text);
	free(g);
}

static void get_snapshot(struct web_call *c)
{
	if (!snapshot_asked(c))
		return;
	struct get *g = calloc(1, sizeof *g);
	if (g == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	if (!web_hold(c, WEB_HOLD_READ)) {
		free(g);
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	g->k = c->ctx->snaps;
	enum snapshot_err e = snapshot_read(g->k, c->port, c->seg[0], get_done, g);
	if (e != SNAPSHOT_OK) {
		free(g);
		fail_snapshot(c, e);
		return;
	}
	g->call = c;
	web_defer_with(c, get_gone, g);
}

static void delete_snapshot(struct web_call *c)
{
	char called[SYSLABEL_LEN];
	if (!snapshot_asked(c))
		return;
	enum snapshot_err e = snapshot_delete(c->ctx->snaps, c->port, c->seg[0]);
	if (e != SNAPSHOT_OK) {
		fail_snapshot(c, e);
		return;
	}
	audit_port_only(c->ctx->audit, c->port, c->user, c->addr, "alert snapshot %s of %s deleted", c->seg[0], sys_called(c->port, called));
	struct buf b = {0};
	buf_adds(&b, "{\"deleted\":true}");
	web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- the setting ---- */

static void automation_json(struct webd_ctx *ctx, struct buf *b)
{
	buf_adds(b, "{\"snapshots\":");
	snapshot_status_json(ctx->snaps, b);
	buf_adds(b, "}");
}

static void get_automation(struct web_call *c)
{
	struct buf b = {0};
	if (!there_are(c))
		return;
	automation_json(c->ctx, &b);
	web_json(c, 200, &b);
	buf_free(&b);
}

struct automation {
	struct web_save s;
	struct snapcfg cfg;
	char path[PATH_MAX];
};

static int automation_write(struct web_save *s, char *err, size_t errlen)
{
	const struct automation *a = (struct automation *)s;
	char e[512] = "";
	if (snapcfg_save(a->path, &a->cfg, e, sizeof e) == 0)
		return 0;
	snprintf(err, errlen, "the setting was not kept: %s", e);
	return -1;
}

static void automation_kept(struct web_save *s)
{
	const struct snapcfg *n = &((struct automation *)s)->cfg;
	snapshot_set(s->ctx->snaps, n);
	if (n->on)
		audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "alert snapshots: on, %d lines before, %d s after, %d kept",
			     n->lines, n->seconds, n->keep);
	else
		audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "alert snapshots: off");
	automation_json(s->ctx, &s->reply);
}

static void automation_free(struct web_save *s)
{
	free(s);
}

static const struct web_save_ops automation_ops = {NULL, automation_write, automation_kept, NULL, automation_free, NULL};

static void put_automation(struct web_call *c)
{
	if (!there_are(c))
		return;
	struct snapcfg n;
	snapshot_config(c->ctx->snaps, &n);
	struct gjd_bool on = {0};
	struct gjd_int lines = {0}, seconds = {0}, keep = {0};
	const struct gjd_field in[] = {{"on", GJD_BOOL, &on}, {"lines", GJD_INT, &lines}, {"seconds", GJD_INT, &seconds}, {"keep", GJD_INT, &keep}};
	struct gjd_obj o = {.fields = in, .n = 4, .gotype = "snapshot.Config"};
	const struct gjd_field f[] = {{"snapshots", GJD_OBJ, &o}};
	struct gj *doc = NULL;
	char err[1100] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_AUTOMATION_BODY_MAX, f, 1,
			     "struct { Snapshots snapshot.Config \"json:\\\"snapshots\\\"\" }", "", &doc, err, sizeof err);
	gj_free(doc);
	n = (struct snapcfg){.on = on.set ? on.v : n.on, .lines = lines.set ? lines.v : n.lines, .seconds = seconds.set ? seconds.v : n.seconds,
			     .keep = keep.set ? keep.v : n.keep};
	if (st == 0 && snapcfg_check(&n, err, sizeof err) != 0)
		st = 400;
	if (st != 0) {
		web_fail(c, st, err);
		return;
	}
	struct automation *a = calloc(1, sizeof *a);
	if (a == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	web_save_init(&a->s, &automation_ops, c, WEB_SAVE_ADMIN);
	a->cfg = n;
	safefile_join(a->path, sizeof a->path, c->ctx->state_dir, SNAPCFG_FILE);
	web_save(&a->s);
}

const struct web_route web_snapshots_routes[] = {
	{"GET", "/api/snapshots", WRAP_API, false, 0, list_snapshots, 0},
	{"GET", "/api/ports/{n}/snapshots/{id}", WRAP_API, false, 0, get_snapshot, 0},
	{"DELETE", "/api/ports/{n}/snapshots/{id}", WRAP_MANAGE, false, 0, delete_snapshot, 0},
	{"GET", "/api/automation", WRAP_ADMIN, false, 0, get_automation, 0},
	{"PUT", "/api/automation", WRAP_ADMIN, false, WEB_AUTOMATION_ROUTE_MAX, put_automation, 0},
};
const int web_snapshots_nroutes = (int)(sizeof web_snapshots_routes / sizeof web_snapshots_routes[0]);
