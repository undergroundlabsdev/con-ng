/* SPDX-License-Identifier: GPL-2.0-only */
/* web_offbox: see web_offbox.h. The model is console/internal/web/offbox.go. */
#include "web_offbox.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "gjdecode.h"
#include "offbox.h"
#include "safefile.h"
#include "sysfetch.h"
#include "web_admin.h"
#include "web_save.h"

static void no_memory(struct web_call *c)
{
	web_fail(c, 500, safefile_errstr(ENOMEM));
}

static bool have(struct web_call *c)
{
	if (c->ctx->offbox == NULL)
		web_fail(c, 404, "this unit sends no off-box backups");
	return c->ctx->offbox != NULL;
}

static void get_offbox(struct web_call *c)
{
	struct buf b = {0};
	char err[900] = "";
	if (!have(c))
		return;
	if (offbox_view(c->ctx->offbox, &b, err, sizeof err) != 0)
		web_fail(c, 500, err);
	else if (b.oom)
		no_memory(c);
	else
		web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- the changes ---- */

enum what { SETTING, PASSWORD, KEY, NO_KEY };

struct change {
	struct web_save s;
	enum what what;
	struct offboxcfg cfg;
	char *password;
	size_t len;
	char *pem, *public, key_err[700];
	struct obchange *ch;
};

static void wipe(char *s)
{
	if (s != NULL)
		explicit_bzero(s, strlen(s));
	free(s);
}

static int change_begin(struct web_save *s, char *err, size_t errlen)
{
	struct change *m = (struct change *)s;
	struct offbox *o = s->ctx->offbox;
	s->fail = 400; /* Go's for all but a copy being sent */
	switch (m->what) {
	case SETTING:
		m->ch = offbox_set_begin(o, &m->cfg, err, errlen);
		break;
	case PASSWORD:
		m->ch = offbox_password_begin(o, m->password, m->len, err, errlen);
		break;
	default:
		m->ch = offbox_key_begin(o, m->pem, m->public, err, errlen);
	}
	if (m->ch == NULL && strcmp(err, OFFBOX_BUSY) == 0)
		s->fail = 409;
	return m->ch != NULL ? 0 : -1;
}

static int change_write(struct web_save *s, char *err, size_t errlen)
{
	return offbox_change_write(((struct change *)s)->ch, err, errlen);
}

static void change_kept(struct web_save *s)
{
	struct change *m = (struct change *)s;
	struct buf w = {0};
	char err[900];
	offbox_change_end(m->ch, 0);
	m->ch = NULL;
	if (m->what == SETTING)
		offboxcfg_words(&w, &m->cfg);
	else
		buf_adds(&w, m->what == PASSWORD ? (m->len > 0 ? "password set" : "password removed")
						 : m->what == KEY ? "login key made" : "login key removed");
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "off-box backup: %s", buf_str(&w));
	buf_free(&w);
	(void)offbox_view(s->ctx->offbox, &s->reply, err, sizeof err);
}

static void change_failed(struct web_save *s, char *err, size_t errlen)
{
	struct change *m = (struct change *)s;
	(void)err;
	(void)errlen;
	if (m->ch != NULL)
		offbox_change_end(m->ch, -1);
	m->ch = NULL;
}

static void change_free(struct web_save *s)
{
	struct change *m = (struct change *)s;
	offboxcfg_free(&m->cfg);
	wipe(m->password);
	wipe(m->pem);
	free(m->public);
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
	web_save_init(&m->s, &change_ops, c, WEB_SAVE_ADMIN);
	return m;
}

static void put_offbox(struct web_call *c)
{
	struct offboxcfg_in in;
	struct gj *doc = NULL;
	char err[1100] = "";
	if (!have(c))
		return;
	offboxcfg_in_init(&in);
	int st = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, in.fields, OFFBOXCFG_FIELDS,
			     "offboxcfg.Config", "Config", &doc, err, sizeof err);
	struct change *m = NULL;
	if (st != 0) {
		web_fail(c, st, err);
	} else if ((m = change_new(c, SETTING)) != NULL && offboxcfg_decoded(&in, NULL, &m->cfg) != 0) {
		change_free(&m->s);
		m = NULL;
		no_memory(c);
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
	if (!have(c))
		return;
	int st = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, f, 1,
			     "struct { Password *string \"json:\\\"password\\\"\" }", "", &doc, err, sizeof err);
	struct change *m = NULL;
	if (st != 0) {
		web_fail(c, st, err);
	} else if (!pw.set) {
		web_fail(c, 400, "password: the server's, or \"\" to forget it");
	} else if ((m = change_new(c, PASSWORD)) != NULL) {
		m->len = pw.len;
		if ((m->password = strdup(pw.s)) == NULL) {
			change_free(&m->s);
			m = NULL;
			no_memory(c);
		}
	}
	if (pw.set)
		gjd_wipe(&pw);
	gj_free(doc);
	if (m != NULL)
		web_save(&m->s);
}

static void remove_key(struct web_call *c)
{
	struct change *m;
	if (have(c) && (m = change_new(c, NO_KEY)) != NULL)
		web_save(&m->s);
}

/* ---- a login key made ---- */

static void key_gone(void *arg)
{
	((struct change *)arg)->s.call = NULL;
}

static void key_go_on(struct web_call *c)
{
	struct change *m = c->arg;
	if (m->pem != NULL) {
		web_save(&m->s);
		return;
	}
	web_fail(c, 400, m->key_err);
	change_free(&m->s);
}

/* Made, or not. With the call gone the key is kept all the same, as any change. */
static void key_made(void *arg, const char *pem, const char *public, const char *err)
{
	struct change *m = arg;
	if (err == NULL && ((m->pem = strdup(pem)) == NULL || (m->public = strdup(public)) == NULL)) {
		wipe(m->pem);
		m->pem = NULL;
		err = safefile_errstr(ENOMEM);
	}
	snprintf(m->key_err, sizeof m->key_err, "%s", err != NULL ? err : "");
	if (m->s.call != NULL)
		web_resume(m->s.call, key_go_on);
	else if (m->pem != NULL)
		web_save(&m->s);
	else
		change_free(&m->s);
}

static void make_key(struct web_call *c)
{
	char err[900] = "";
	struct change *m;
	if (!have(c) || !web_still_admin(c) || (m = change_new(c, KEY)) == NULL)
		return;
	/* the save's place at once: it is needed after the key */
	if (!web_hold(c, WEB_HOLD_SAVE)) {
		change_free(&m->s);
		web_fail(c, 429, WEBD_BUSY_TEXT);
	} else if (offbox_make_key(c->ctx->offbox, key_made, m, err, sizeof err) != 0) {
		change_free(&m->s);
		web_fail(c, strcmp(err, OFFBOX_KEY_BUSY) == 0 ? 409 : 400, err);
	} else {
		web_defer_with(c, key_gone, m);
	}
}

/* ---- the server's host key ---- */

struct ask {
	struct web_call *call;
	struct sysfetch *fetch;
	int status;
	struct buf body;
	char err[700];
};

static void ask_free(struct ask *a)
{
	buf_free(&a->body);
	free(a);
}

static void ask_gone(void *arg)
{
	struct ask *a = arg;
	sysfetch_destroy(a->fetch); /* nothing is told any more */
	ask_free(a);
}

static void ask_reply(struct web_call *c)
{
	struct ask *a = c->arg;
	if (a->err[0] != '\0')
		web_fail(c, 502, a->err);
	else if (a->body.oom)
		no_memory(c);
	else
		web_json(c, 200, &a->body);
	ask_free(a);
}

static void fetched(void *arg, const char *line, const char *err)
{
	struct ask *a = arg;
	char fp[SSHKEY_FP_LEN] = "";
	if (err == NULL)
		offbox_fingerprint(line, fp);
	if (fp[0] == '\0') {
		snprintf(a->err, sizeof a->err, "no host key: %s", err != NULL ? err : "what came is not one key");
	} else {
		buf_addf(&a->body, "{\"fingerprint\":\"%s\",\"host_key\":", fp);
		gj_quote(&a->body, line, strlen(line));
		buf_adds(&a->body, "}");
	}
	web_resume(a->call, ask_reply);
}

static void fetch_host_key(struct web_call *c)
{
	struct gjd_str host = {0};
	struct gjd_int port = {0};
	const struct gjd_field f[] = {{"host", GJD_STR, &host}, {"port", GJD_INT, &port}};
	struct gj *doc = NULL;
	char err[1100] = "";
	if (!have(c))
		return;
	int st = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, f, 2,
			     "struct { Host string \"json:\\\"host\\\"\"; Port int \"json:\\\"port\\\"\" }", "", &doc, err,
			     sizeof err);
	struct ask *a = NULL;
	if (st != 0) {
		web_fail(c, st, err);
	} else if (!host.set || host.s[0] == '\0') {
		web_fail(c, 400, "the server is needed");
	} else if (!web_still_admin(c)) {
		; /* answered */
	} else if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
	} else if ((a = calloc(1, sizeof *a)) == NULL) {
		no_memory(c);
	} else {
		a->call = c;
		a->fetch = offbox_fetch(c->ctx->offbox, host.s, port.v, fetched, a, err, sizeof err);
		if (a->fetch != NULL) {
			web_defer_with(c, ask_gone, a);
		} else {
			snprintf(a->err, sizeof a->err, "no host key: %.600s", err);
			web_fail(c, 502, a->err);
			ask_free(a);
		}
	}
	gj_free(doc);
}

/* ---- a copy now ---- */

static void run_offbox(struct web_call *c)
{
	char err[200] = "";
	if (!have(c) || !web_still_admin(c))
		return;
	if (offbox_send(c->ctx->offbox, c->user, err, sizeof err) != 0) {
		web_fail(c, strcmp(err, OFFBOX_BUSY) == 0 ? 409 : 429, err);
		return;
	}
	struct buf b = {0};
	buf_adds(&b, "{\"running\":true}");
	web_json(c, 202, &b);
	buf_free(&b);
}

const struct web_route web_offbox_routes[] = {
	{"GET", "/api/backup/offbox", WRAP_ADMIN, false, 0, get_offbox, 0},
	{"PUT", "/api/backup/offbox", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, put_offbox, 0},
	{"PUT", "/api/backup/offbox/password", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, put_password, 0},
	{"POST", "/api/backup/offbox/key", WRAP_ADMIN, false, 0, make_key, 0},
	{"DELETE", "/api/backup/offbox/key", WRAP_ADMIN, false, 0, remove_key, 0},
	{"POST", "/api/backup/offbox/hostkey", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, fetch_host_key, 0},
	{"POST", "/api/backup/offbox/run", WRAP_ADMIN, false, 0, run_offbox, 0},
};
const int web_offbox_nroutes = (int)(sizeof web_offbox_routes / sizeof web_offbox_routes[0]);
