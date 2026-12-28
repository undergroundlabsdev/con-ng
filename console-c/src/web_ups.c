/* SPDX-License-Identifier: GPL-2.0-only */
/* web_ups: see web_ups.h. The model is console/internal/web/ups.go. */
#include "web_ups.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "gjdecode.h"
#include "safefile.h"
#include "upsmgr.h"
#include "web_admin.h"
#include "web_save.h"

static void no_memory(struct web_call *c)
{
	web_fail(c, 500, safefile_errstr(ENOMEM));
}

static bool have(struct web_call *c)
{
	if (c->ctx->ups == NULL)
		web_fail(c, 404, "this unit follows no UPS");
	return c->ctx->ups != NULL;
}

static void get_ups(struct web_call *c)
{
	struct buf b = {0};
	if (!have(c))
		return;
	upsmgr_page(c->ctx->ups, &b);
	if (b.oom)
		no_memory(c);
	else
		web_json(c, 200, &b);
	buf_free(&b);
}

/* The route's {ups}, from 1 (no port's number, so not {n}): 0 for one that no UPS has. */
static int number_of(const struct web_call *c)
{
	int n;
	return go_atoi(c->seg[0], &n) == 0 ? n : 0;
}

/* ---- the changes ---- */

enum what { SETTING, PASSWORD, ACCEPT };

struct change {
	struct web_save s;
	enum what what;
	struct upscfg cfg;
	int n;
	char *password;
	size_t len;
	char fingerprint[UPS_CERT_LEN + 3];
	struct upschange *ch;
};

static int change_begin(struct web_save *s, char *err, size_t errlen)
{
	struct change *m = (struct change *)s;
	struct upsmgr *u = s->ctx->ups;
	s->fail = 400;
	m->ch = m->what == SETTING ? upsmgr_set_begin(u, &m->cfg, err, errlen)
		: m->what == PASSWORD ? upsmgr_password_begin(u, m->n, m->password, m->len, err, errlen)
				      : upsmgr_accept_begin(u, m->n, m->fingerprint, err, errlen);
	return m->ch != NULL ? 0 : -1;
}

static int change_write(struct web_save *s, char *err, size_t errlen)
{
	return upsmgr_change_write(((struct change *)s)->ch, err, errlen);
}

static void change_kept(struct web_save *s)
{
	struct change *m = (struct change *)s;
	struct buf w = {0};
	upsmgr_change_end(m->ch, 0);
	m->ch = NULL;
	if (m->what == SETTING) {
		buf_adds(&w, "UPS: ");
		upscfg_words(&w, upsmgr_cfg(s->ctx->ups));
	} else if (m->what == PASSWORD) {
		buf_addf(&w, "UPS %d: password %s", m->n, m->len > 0 ? "set" : "removed");
	} else {
		buf_addf(&w, "UPS %d: the server's certificate accepted, SHA-384 %.16s...", m->n, m->fingerprint);
	}
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "%s", buf_str(&w));
	buf_free(&w);
	upsmgr_page(s->ctx->ups, &s->reply);
}

static void change_failed(struct web_save *s, char *err, size_t errlen)
{
	struct change *m = (struct change *)s;
	(void)err;
	(void)errlen;
	if (m->ch != NULL)
		upsmgr_change_end(m->ch, -1);
	m->ch = NULL;
}

static void change_free(struct web_save *s)
{
	struct change *m = (struct change *)s;
	if (m->password != NULL)
		explicit_bzero(m->password, m->len);
	free(m->password);
	explicit_bzero(s->token, sizeof s->token);
	free(m);
}

static const struct web_save_ops change_ops = {change_begin, change_write, change_kept, change_failed, change_free, NULL};

static struct change *change_new(struct web_call *c, enum what what)
{
	struct change *m = calloc(1, sizeof *m);
	if (m == NULL) {
		no_memory(c);
		return NULL;
	}
	m->what = what;
	m->n = what == SETTING ? 0 : number_of(c);
	web_save_init(&m->s, &change_ops, c, WEB_SAVE_ADMIN);
	return m;
}

static void put_ups(struct web_call *c)
{
	struct upscfg_in in;
	struct gj *doc = NULL;
	struct change *m;
	char err[1100] = "";
	if (!have(c) || (m = change_new(c, SETTING)) == NULL)
		return;
	upscfg_default(&m->cfg);
	upscfg_in_init(&in, &m->cfg);
	int st = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, in.fields, UPSCFG_FIELDS, "ups.Config", "Config", &doc,
			     err, sizeof err);
	if (st == 0) {
		upscfg_in_take(&in);
	} else {
		web_fail(c, st, err);
		change_free(&m->s);
		m = NULL;
	}
	gj_free(doc);
	if (m != NULL)
		web_save(&m->s);
}

static void put_password(struct web_call *c)
{
	struct gjd_str pw = {0};
	const struct gjd_field f[] = {{"password", GJD_PSTR, &pw}};
	struct gj *doc = NULL;
	char err[1100] = "";
	struct change *m = NULL;
	if (!have(c))
		return;
	int st = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, f, 1, "struct { Password *string \"json:\\\"password\\\"\" }",
			     "", &doc, err, sizeof err);
	if (st != 0) {
		web_fail(c, st, err);
	} else if (!pw.set) {
		web_fail(c, 400, "password: the server's, or \"\" to forget it");
	} else if ((m = change_new(c, PASSWORD)) != NULL) {
		m->len = pw.len;
		if ((m->password = calloc(1, pw.len + 1)) == NULL) {
			change_free(&m->s);
			m = NULL;
			no_memory(c);
		} else {
			memcpy(m->password, pw.s, pw.len);
		}
	}
	if (pw.set)
		gjd_wipe(&pw);
	gj_free(doc);
	if (m != NULL)
		web_save(&m->s);
}

static void accept_ups(struct web_call *c)
{
	struct gjd_str fp = {.s = ""};
	const struct gjd_field f[] = {{"fingerprint", GJD_STR, &fp}};
	struct gj *doc = NULL;
	char err[1100] = "";
	struct change *m = NULL;
	if (!have(c))
		return;
	int st = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, f, 1,
			     "struct { Fingerprint string \"json:\\\"fingerprint\\\"\" }", "", &doc, err, sizeof err);
	if (st != 0)
		web_fail(c, st, err);
	else if ((m = change_new(c, ACCEPT)) != NULL)
		snprintf(m->fingerprint, sizeof m->fingerprint, "%s", fp.s); /* one too long stays wrong */
	gj_free(doc);
	if (m != NULL)
		web_save(&m->s);
}

/* ---- a test ---- */

struct asked {
	struct web_call *call;
	struct upsmgr *ups;
	struct buf body;
};

static void asked_free(struct asked *a)
{
	buf_free(&a->body);
	free(a);
}

static void test_gone(void *arg)
{
	struct asked *a = arg;
	upsmgr_test_forget(a->ups);
	asked_free(a);
}

static void test_reply(struct web_call *c)
{
	struct asked *a = c->arg;
	if (a->body.oom)
		no_memory(c);
	else
		web_json(c, 200, &a->body);
	asked_free(a);
}

static void tested(void *arg, struct buf *json)
{
	struct asked *a = arg;
	a->body = *json;
	*json = (struct buf){0};
	web_resume(a->call, test_reply);
}

static void test_ups(struct web_call *c)
{
	char err[400] = "";
	struct asked *a;
	if (!have(c) || !web_still_admin(c))
		return;
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
	} else if ((a = calloc(1, sizeof *a)) == NULL) {
		no_memory(c);
	} else {
		a->call = c;
		a->ups = c->ctx->ups;
		if (upsmgr_test(a->ups, number_of(c), tested, a, err, sizeof err) == 0) {
			web_defer_with(c, test_gone, a);
		} else {
			web_fail(c, strcmp(err, UPS_TEST_BUSY) == 0 ? 409 : 400, err);
			asked_free(a);
		}
	}
}

/* ---- the safe shutdown ---- */

static void stop_ups(struct web_call *c)
{
	if (!have(c) || !web_still_admin(c))
		return;
	const char *why = upsmgr_no_shutdown(c->ctx->ups);
	if (why != NULL) {
		web_fail(c, 409, why);
		return;
	}
	audit_record(c->ctx->audit, AUDIT_ADMIN, c->user, c->addr, "UPS: the safe shutdown stopped");
	get_ups(c);
}

static void allow_ups(struct web_call *c)
{
	if (!have(c) || !web_still_admin(c))
		return;
	if (!upsmgr_allow(c->ctx->ups)) {
		web_fail(c, 409, "the safe shutdown is not stopped");
		return;
	}
	audit_record(c->ctx->audit, AUDIT_ADMIN, c->user, c->addr, "UPS: the safe shutdown allowed again");
	get_ups(c);
}

const struct web_route web_ups_routes[] = {
	{"GET", "/api/ups", WRAP_ADMIN, false, 0, get_ups, 0},
	{"PUT", "/api/ups", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, put_ups, 0},
	{"PUT", "/api/ups/{ups}/password", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, put_password, 0},
	{"POST", "/api/ups/{ups}/test", WRAP_ADMIN, false, 0, test_ups, 0},
	{"POST", "/api/ups/{ups}/accept", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, accept_ups, 0},
	{"POST", "/api/ups/shutdown/stop", WRAP_ADMIN, false, 0, stop_ups, 0},
	{"POST", "/api/ups/shutdown/allow", WRAP_ADMIN, false, 0, allow_ups, 0},
};
const int web_ups_nroutes = (int)(sizeof web_ups_routes / sizeof web_ups_routes[0]);
