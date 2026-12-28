/* SPDX-License-Identifier: GPL-2.0-only */
/* web_systems: see web_systems.h. The models are W/systems.go, W/keys.go and W/connect.go. */
#include "web_systems.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "gjdecode.h"
#include "gojson.h"
#include "loop.h"
#include "portmgr.h"
#include "safefile.h"
#include "sshkey.h"
#include "sysalgo.h"
#include "sysmgr.h"
#include "usbmgr.h"
#include "systems.h"
#include "telnet.h"
#include "users.h"
#include "web_admin.h"
#include "web_proxy.h"
#include "web_save.h"

#define NO_SYSTEM "no such system"
#define NOT_SHOWN "the system's host key is not the one shown: fetch it again"
#define CHANGED "this system was changed meanwhile, and nothing was done: look at it again"

/* A host key the outbound client got: for the address, the user and the algorithms it was
 * fetched with (at). */
struct fetched {
	char *at, *line; /* line: "TYPE BASE64" */
	char fp[SSHKEY_FP_LEN];
	int64_t when;
};

/* What the routes keep between requests. */
struct web_systems {
	struct fetched kept[SYS_MAX];
};

static struct web_systems *keep(struct webd_ctx *ctx)
{
	if (ctx->systems_web == NULL)
		ctx->systems_web = calloc(1, sizeof *ctx->systems_web);
	return ctx->systems_web;
}

static void fetched_free(struct fetched *f)
{
	free(f->at);
	free(f->line);
	*f = (struct fetched){0};
}

static void forget_key(struct webd_ctx *ctx, int n)
{
	if (ctx->systems_web != NULL)
		fetched_free(&ctx->systems_web->kept[n - SYS_FIRST]);
}

void web_systems_close(struct webd_ctx *ctx)
{
	for (int n = SYS_FIRST; n <= SYS_LAST; n++)
		forget_key(ctx, n);
	free(ctx->systems_web);
	ctx->systems_web = NULL;
}

/* ---- small things ---- */

static void no_memory(struct web_call *c)
{
	web_fail(c, 500, safefile_errstr(ENOMEM));
}

static void jstr(struct buf *b, const char *s)
{
	gj_quote(b, s, strlen(s));
}

/* 200 (or status) with the JSON in b, which is freed. */
static void reply(struct web_call *c, int status, struct buf *b)
{
	if (b->oom)
		no_memory(c);
	else
		web_json(c, status, b);
	buf_free(b);
}

static struct systems *store_of(const struct webd_ctx *ctx)
{
	return sysmgr_store(ctx->systems);
}

/* Go's withSystems: true to go on. */
bool web_systems_have(struct web_call *c)
{
	if (c->ctx->systems == NULL) {
		web_fail(c, 503, "the defined systems could not be read when the service started (see its log)");
		return false;
	}
	const char *why = systems_err(store_of(c->ctx));
	if (why != NULL) {
		struct buf b = {0};
		buf_addf(&b, "the defined systems could not be loaded: %s", why);
		web_fail(c, 503, buf_str(&b));
		buf_free(&b);
		return false;
	}
	return true;
}

/* The path's number as Go reads it (canonical decimal); 0 if it is not a system's. */
int web_systems_number(const struct web_call *c)
{
	int n;
	char canon[16];
	if (c->seg[0] == NULL || go_atoi(c->seg[0], &n) != 0 || !sys_is(n))
		return 0;
	snprintf(canon, sizeof canon, "%d", n);
	return strcmp(canon, c->seg[0]) == 0 ? n : 0;
}

/* The defined system the path names; NULL if it has answered. */
static const struct sysdef *system_of(struct web_call *c)
{
	int n = web_systems_number(c);
	const struct sysdef *d = n != 0 ? systems_def(store_of(c->ctx), n) : NULL;
	if (d == NULL)
		web_fail(c, 404, NO_SYSTEM);
	return d;
}

/* system_of for what only a system reached by SSH has: a host key, a login (Go's withLogin). */
static const struct sysdef *with_login(struct web_call *c)
{
	const struct sysdef *d = system_of(c);
	const char *no = d != NULL ? sysdef_no_login(d) : NULL;
	if (no == NULL)
		return d;
	web_fail(c, 400, no);
	return NULL;
}

/* A line of the activity record: an administrator changed system n. */
static void record_changed(struct webd_ctx *ctx, int n, const char *who, const char *addr, struct buf *line)
{
	audit_about(ctx->audit, AUDIT_ADMIN, n, NULL, who, addr, "%s", buf_str(line));
	buf_free(line);
}

/* OpenSSH's fingerprint of "TYPE BASE64", "" for none or for what is not one key. */
static void fingerprint(const char *line, char out[SSHKEY_FP_LEN])
{
	out[0] = '\0';
	unsigned char *blob = line[0] != '\0' ? malloc(SSHKEY_BLOB_MAX) : NULL;
	if (blob == NULL)
		return;
	long n = sshkey_line_blob(line, false, blob, SSHKEY_BLOB_MAX);
	if (n > 0)
		sshkey_fingerprint(blob, (size_t)n, out);
	free(blob);
}

/* A time as the API gives it; "" for none (-1). */
static const char *rfc3339(time_t at, char out[WEB_SYSTEMS_AT_LEN])
{
	struct tm tm;
	out[0] = '\0';
	if (at != -1 && gmtime_r(&at, &tm) != NULL)
		strftime(out, WEB_SYSTEMS_AT_LEN, "%Y-%m-%dT%H:%M:%SZ", &tm);
	return out;
}

const char *web_systems_refused(const struct webd_ctx *ctx, int n, char out[WEB_SYSTEMS_AT_LEN])
{
	time_t at;
	if (ctx->systems == NULL || !sysmgr_login_refused(ctx->systems, n, &at))
		at = -1;
	return rfc3339(at, out);
}

/* ---- the definitions ---- */

/* Go's showSystem: the store's view, and what the page adds. */
static void show(struct webd_ctx *ctx, const struct sysdef *d, struct buf *b)
{
	char fp[SSHKEY_FP_LEN], at[WEB_SYSTEMS_AT_LEN], why[PORTLOG_STOP_LEN];
	systems_view(store_of(ctx), d->n, b);
	if (b->oom || b->len == 0)
		return;
	b->len--; /* its closing brace */
	fingerprint(d->host_key, fp);
	buf_addf(b, ",\"host_key_fingerprint\":\"%s\"", fp);
	if (web_systems_refused(ctx, d->n, at)[0] != '\0')
		buf_addf(b, ",\"login_refused\":\"%s\"", at);
	time_t changed;
	if (sysmgr_key_changed(ctx->systems, d->n, &changed))
		buf_addf(b, ",\"key_changed\":\"%s\"", rfc3339(changed, at));
	if (sysmgr_log_stopped(ctx->systems, d->n, why))
		buf_addf(b, ",\"log_stopped\":\"%s\"", why);
	if (sysdef_proxied(d)) {
		char who[SYSTEMS_WHO_LEN];
		if (openings_another(ctx->openings, d->n)[0] != '\0')
			buf_addf(b, ",\"cert_other\":\"%s\"", openings_another(ctx->openings, d->n));
		if (systems_taken_by(store_of(ctx), d->n, sysdef_port_at(d), who)) {
			buf_adds(b, ",\"port_taken\":");
			jstr(b, who);
		}
	}
	buf_adds(b, "}");
}

void web_systems_show(struct webd_ctx *ctx, int n, struct buf *b)
{
	const struct sysdef *d = systems_def(store_of(ctx), n);
	if (d != NULL)
		show(ctx, d, b);
}

static void reply_system(struct web_call *c, int status, int n)
{
	const struct sysdef *d = systems_def(store_of(c->ctx), n);
	if (d == NULL) {
		web_fail(c, 404, NO_SYSTEM);
		return;
	}
	struct buf b = {0};
	show(c->ctx, d, &b);
	reply(c, status, &b);
}

static void list_systems(struct web_call *c)
{
	if (!web_systems_have(c))
		return;
	struct buf b = {0};
	const char *sep = "[";
	for (int n = SYS_FIRST; n <= SYS_LAST; n++) {
		const struct sysdef *d = systems_def(store_of(c->ctx), n);
		if (d == NULL)
			continue;
		buf_adds(&b, sep);
		show(c->ctx, d, &b);
		sep = ",";
	}
	buf_adds(&b, b.len == 0 ? "[]" : "]");
	reply(c, 200, &b);
}

static void catalogue(struct web_call *c)
{
	struct buf b = {0};
	sys_catalogue_json(&b);
	reply(c, 200, &b);
}

/* The definition a request gives; false if it has answered. d is the caller's to free. */
static bool read_def(struct web_call *c, struct sysdef *d)
{
	struct sysdef_in in;
	struct gj *doc = NULL;
	char err[1100] = "";
	sysdef_in_init(&in, true);
	int status = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, in.fields, in.nfields,
				 "web.systemReq", "systemReq", &doc, err, sizeof err);
	bool ok = status == 0;
	if (!ok) {
		web_fail(c, status, err);
		gjd_free(in.fields, in.nfields);
	} else {
		bool off_given = in.ssh_off.set;
		ok = sysdef_decoded(&in, d) == 0;
		if (!ok)
			no_memory(c);
		else {
			if (!off_given)
				d->ssh_off = true;
			if (d->tcp_port == 0)
				d->tcp_port = sysdef_default_port(d);
			if (sysdef_telnet(d) && !TELNET_HERE) {
				web_fail(c, 400, TELNET_LEFT_OUT);
				sysdef_free(d);
				ok = false;
		} else if (sysdef_proxied(d) && c->ctx->openings == NULL) {
				web_fail(c, 400, WEB_NO_PROXY);
				sysdef_free(d);
				ok = false;
			}
		}
	}
	gj_free(doc);
	return ok;
}

/* Go's clashWithSerial: whether d's SSH would be on a serial port's TCP port. */
static bool clashes(struct webd_ctx *ctx, const struct sysdef *d, char *err, size_t errlen)
{
	int at = sysdef_ssh_at(d);
	for (int n = 1; at != 0 && ctx->ports != NULL && n <= ctx->ports->n; n++) {
		const struct portcfg *p = &ctx->ports->cfg[n - 1];
		int theirs = p->ssh_off ? 0 : p->ssh_port != 0 ? p->ssh_port : PORTCFG_FIRST_SSH_PORT + n;
		if (theirs == at) {
			char both[2 * SYSLABEL_LEN + 8];
			snprintf(err, errlen, "SSH to %s would both be on TCP port %d", sys_pair(n, d->n, both), at);
			return true;
		}
	}
	int k;
	const struct usbdef *u = usbmgr_defs(ctx->usb, &k);
	return usbdefs_ssh_clash(u, k, d->n, at, err, errlen) != 0;
}

/* ---- a change on its way to the flash (web_save.h) ---- */

enum change_of { CHANGE_NEW, CHANGE_SET, CHANGE_REMOVE, CHANGE_SECRET, CHANGE_PIN, CHANGE_CHOICE, CHANGE_KEY };

struct ask;
struct change {
	struct web_save s;
	enum change_of what;
	int n;             /* the system, 0: a new one at the first free number */
	struct sysdef d;   /* the new definition */
	char *text;        /* the password, the host key's line, a key's name (wiped) */
	char *at;          /* what the host key was fetched with; what a password is for (shown_of) */
	char fp[SSHKEY_FP_LEN];
	struct ask *a;     /* a connection's choice */
	struct sysset set[SYS_LISTS];
	int nset;
	bool unpin;
	/* in hand */
	struct store_draft users; /* without the grants of the number */
	bool drafted, dropped;    /* begun; on the flash */
	struct syschange *ch;
};

static char *scan_at(const struct sysdef *d);
static char *shown_of(const struct sysdef *d);
static void choice_kept(struct change *m);
static int choice_begin(struct change *m, char *err, size_t errlen);
static void choice_answer(struct web_call *c, struct web_save *s, bool ok);
static void ask_free(struct ask *a);

static int refuse(struct change *m, int status, char *err, size_t errlen, const char *text)
{
	m->s.fail = status;
	snprintf(err, errlen, "%s", text);
	return -1;
}

/* The users without a grant of the number, on a draft: written before the systems' files. */
static int drop_grants(struct change *m, int n, const char *what, char *err, size_t errlen)
{
	char why[500] = "";
	m->drafted = true;
	if (store_draft_begin(m->s.ctx->store, &m->users, why, sizeof why) == 0 &&
	    store_drop_system(&m->users.d, n, why, sizeof why) == 0)
		return 0;
	snprintf(err, errlen, "%s: %s", what, why);
	return -1;
}

/* Go's setSystem, and what create_system chose. */
static int set_begin(struct change *m, char *err, size_t errlen)
{
	struct webd_ctx *ctx = m->s.ctx;
	struct systems *s = store_of(ctx);
	char l[SYSLABEL_LEN];
	if (m->what == CHANGE_NEW && m->n == 0) {
		m->d.n = 0;
		for (int n = SYS_FIRST; n <= SYS_LAST && m->d.n == 0; n++)
			if (systems_def(s, n) == NULL)
				m->d.n = n;
		if (m->d.n == 0) {
			m->s.fail = 409;
			snprintf(err, errlen, "all %d systems are defined", SYS_MAX);
			return -1;
		}
	}
	bool is_new = systems_def(s, m->d.n) == NULL;
	if (m->what == CHANGE_NEW && !is_new) {
		m->s.fail = 409;
		snprintf(err, errlen, "there is already a system %s", sys_label(m->d.n, l));
		return -1;
	}
	m->s.fail = 400;
	m->s.status = is_new ? 201 : 200;
	if (sysdef_validate(&m->d, false, err, errlen) != 0 || clashes(ctx, &m->d, err, errlen) ||
	    (m->ch = systems_set_begin(s, &m->d, false, m->s.user, err, errlen)) == NULL)
		return -1;
	/* one new at its number gets no grant left there (ruling E-14) */
	if (is_new && drop_grants(m, m->d.n, "the users' old grants of this number could not be taken away", err, errlen) != 0) {
		m->s.fail = 500;
		return -1;
	}
	return 0;
}

static int change_begin(struct web_save *w, char *err, size_t errlen)
{
	struct change *m = (struct change *)w;
	struct systems *s = store_of(w->ctx);
	w->fail = 500;
	systems_change_free(m->ch); /* begun again */
	m->ch = NULL;
	if (m->what == CHANGE_NEW || m->what == CHANGE_SET)
		return set_begin(m, err, errlen);
	if (m->what == CHANGE_KEY)
		return (m->ch = systems_remove_key_begin(s, m->text, w->user, err, errlen)) != NULL ? 0 : -1;
	const struct sysdef *now = systems_def(s, m->n);
	if (now == NULL)
		return refuse(m, 404, err, errlen, NO_SYSTEM);
	switch (m->what) {
	case CHANGE_REMOVE:
		if ((m->ch = systems_remove_begin(s, m->n, w->user, err, errlen)) == NULL)
			return -1;
		return drop_grants(m, m->n, "the users' grants of the system could not be taken away", err, errlen);
	case CHANGE_SECRET:
		w->fail = 400;
		/* a new password is for the system as the page showed it */
		if (m->at != NULL && m->text[0] != '\0' && sysdef_no_login(now) == NULL) {
			char *is = shown_of(now);
			bool same = is != NULL && strcmp(is, m->at) == 0;
			free(is);
			if (!same)
				return refuse(m, 409, err, errlen, CHANGED);
		}
		m->ch = systems_set_password_begin(s, m->n, m->text, err, errlen);
		break;
	case CHANGE_PIN: {
		/* the key was fetched for the definition as it is now */
		char *at = scan_at(now);
		bool same = at != NULL && strcmp(at, m->at) == 0;
		free(at);
		if (!same)
			return refuse(m, 409, err, errlen, NOT_SHOWN);
		m->ch = systems_pin_begin(s, m->n, m->text, err, errlen);
		break;
	}
	default:
		return choice_begin(m, err, errlen);
	}
	return m->ch != NULL ? 0 : -1;
}

static int change_write(struct web_save *w, char *err, size_t errlen)
{
	struct change *m = (struct change *)w;
	if (m->drafted && !m->dropped) {
		char why[500] = "";
		int rc = store_draft_write(&m->users, why, sizeof why);
		if (rc != 0) {
			if (rc < 0)
				snprintf(err, errlen, "%s: %s",
					 m->what == CHANGE_REMOVE ? "the users' grants of the system could not be taken away"
								  : "the users' old grants of this number could not be taken away", why);
			return rc < 0 ? -1 : SAVER_AGAIN;
		}
		m->dropped = true;
	}
	return systems_change_write(m->ch, err, errlen);
}

/* What was written is taken over: rc and err as systems_change_end's. */
static int change_over(struct change *m, int rc, char *err, size_t errlen)
{
	if (m->drafted)
		store_draft_end(m->s.ctx->store, &m->users, m->dropped);
	m->drafted = false;
	if (m->ch != NULL)
		rc = systems_change_end(m->ch, rc, err, errlen);
	m->ch = NULL;
	return rc;
}

static void change_kept(struct web_save *w)
{
	struct change *m = (struct change *)w;
	char err[SAVER_ERR] = "", l[SYSLABEL_LEN];
	struct buf b = {0};
	int n = m->what == CHANGE_NEW || m->what == CHANGE_SET ? m->d.n : m->n;
	change_over(m, 0, err, sizeof err);
	if (m->what == CHANGE_NEW || m->what == CHANGE_SET || m->what == CHANGE_REMOVE)
		openings_changed(w->ctx->openings, n);
	switch (m->what) {
	case CHANGE_KEY:
		w->status = 204;
		return;
	case CHANGE_REMOVE:
		w->status = 204;
		forget_key(w->ctx, n);
		return;
	case CHANGE_SECRET:
		buf_addf(&b, "system %s credentials changed: password %s", sys_label(n, l),
			 m->text[0] == '\0' ? "cleared" : "set");
		record_changed(w->ctx, n, w->user, w->addr, &b);
		break;
	case CHANGE_PIN:
		buf_addf(&b, "system %s host key accepted: %s", sys_label(n, l), m->fp);
		record_changed(w->ctx, n, w->user, w->addr, &b);
		break;
	case CHANGE_CHOICE:
		choice_kept(m);
		return;
	default:
		forget_key(w->ctx, n);
	}
	const struct sysdef *d = systems_def(store_of(w->ctx), n);
	if (d != NULL)
		show(w->ctx, d, &w->reply);
}

static void change_failed(struct web_save *w, char *err, size_t errlen)
{
	struct change *m = (struct change *)w;
	if (m->what == CHANGE_KEY)
		w->fail = strncmp(err, "there is no key ", 16) == 0 ? 404 : strstr(err, " is used by ") != NULL ? 409 : w->fail;
	change_over(m, -1, err, errlen);
}

static void change_free(struct web_save *w)
{
	struct change *m = (struct change *)w;
	systems_change_free(m->ch);
	sysdef_free(&m->d);
	if (m->text != NULL)
		explicit_bzero(m->text, strlen(m->text));
	free(m->text);
	free(m->at);
	if (m->a != NULL)
		ask_free(m->a);
	free(m);
}

static const struct web_save_ops change_ops = {
	change_begin, change_write, change_kept, change_failed, change_free, NULL,
};
static const struct web_save_ops choice_ops = {
	change_begin, change_write, change_kept, change_failed, change_free, choice_answer,
};

/* A change for c of system n; NULL if it has answered. */
static struct change *change_new(struct web_call *c, enum change_of what, int n, const char *text)
{
	struct change *m = calloc(1, sizeof *m);
	if (m != NULL && text != NULL && (m->text = strdup(text)) == NULL) {
		free(m);
		m = NULL;
	}
	if (m == NULL) {
		no_memory(c);
		return NULL;
	}
	m->what = what;
	m->n = n;
	web_save_init(&m->s, what == CHANGE_CHOICE ? &choice_ops : &change_ops, c, WEB_SAVE_ADMIN);
	return m;
}

/* d is taken over. */
static void set_system(struct web_call *c, struct sysdef *d, bool is_new)
{
	struct change *m = change_new(c, is_new ? CHANGE_NEW : CHANGE_SET, d->n, NULL);
	if (m == NULL) {
		sysdef_free(d);
		return;
	}
	m->d = *d;
	web_save(&m->s);
}

static void create_system(struct web_call *c)
{
	struct sysdef d;
	if (!web_systems_have(c) || !read_def(c, &d))
		return;
	set_system(c, &d, true);
}

static void change_system(struct web_call *c)
{
	if (!web_systems_have(c))
		return;
	int n = web_systems_number(c);
	struct sysdef d;
	if (n == 0) {
		web_fail(c, 404, NO_SYSTEM);
		return;
	}
	if (!read_def(c, &d))
		return;
	if (d.n != 0 && d.n != n) {
		char msg[100];
		snprintf(msg, sizeof msg, "the request is for system %d; the path's system is %d", d.n, n);
		web_fail(c, 400, msg);
		sysdef_free(&d);
	} else {
		d.n = n;
		set_system(c, &d, false);
	}
}

static void remove_system(struct web_call *c)
{
	const struct sysdef *d;
	struct change *m;
	if (web_systems_have(c) && (d = system_of(c)) != NULL && (m = change_new(c, CHANGE_REMOVE, d->n, NULL)) != NULL)
		web_save(&m->s);
}

/* ---- the password ---- */

/* The one value of a body, nothing but white space, "]" or "}" after it (Go's Decode and
 * More); NULL if it is not that. */
static struct gj *one_value(const char *body, size_t len)
{
	struct gj *v = NULL;
	char err[300];
	size_t used = 0;
	if (gj_parse_first(body, len, &v, &used, err, sizeof err) != 0) {
		gj_free(v);
		return NULL;
	}
	while (used < len && (body[used] == ' ' || body[used] == '\t' || body[used] == '\r' || body[used] == '\n'))
		used++;
	if (used < len && body[used] != ']' && body[used] != '}') {
		gj_free(v);
		return NULL;
	}
	return v;
}

/* What a password goes to, on one line: Go's systems.Shown. No member of it has a line's end. */
enum { SHOWN_PROTOCOL, SHOWN_HOST, SHOWN_USER, SHOWN_DOMAIN, SHOWN_SEC, SHOWN_TLS, SHOWN_PIN, SHOWN_TEXTS };
static const char *const shown_names[SHOWN_TEXTS] = {"protocol", "host", "user", "domain", "sec", "tls", "pin"};

static char *shown_text(const char *const t[SHOWN_TEXTS], long long tcp_port)
{
	struct buf b = {0};
	buf_addf(&b, "%lld", tcp_port);
	for (int i = 0; i < SHOWN_TEXTS; i++)
		buf_addf(&b, "\n%s", t[i] != NULL ? t[i] : "");
	if (b.oom) {
		buf_free(&b);
		return NULL;
	}
	return b.p;
}

/* The one of a system reached by SSH: no other has a password here. */
static char *shown_of(const struct sysdef *d)
{
	char fp[SSHKEY_FP_LEN];
	fingerprint(d->host_key, fp);
	const char *t[SHOWN_TEXTS] = {[SHOWN_PROTOCOL] = sysdef_proto(d), [SHOWN_HOST] = d->host, [SHOWN_USER] = d->username, [SHOWN_PIN] = fp};
	return shown_text(t, d->tcp_port);
}

/* The one that a request has as v: false if it is none, or there is no memory. */
static bool shown_read(const struct gj *v, char **out)
{
	const char *t[SHOWN_TEXTS] = {0};
	int64_t port = 0;
	if (v->type != GJ_OBJECT)
		return false;
	for (const struct gj *m = v->child; m != NULL; m = m->next) {
		int i = 0;
		while (i < SHOWN_TEXTS && !gj_field(m, shown_names[i]))
			i++;
		if (i < SHOWN_TEXTS && m->type == GJ_STRING) {
			/* no system has one with a NUL or a line's end: told apart from all that are */
			bool plain = strlen(m->s) == m->len && strchr(m->s, '\n') == NULL;
			t[i] = plain ? m->s : "\n";
		} else if (i == SHOWN_TEXTS && !(gj_field(m, "tcp_port") && (m->type == GJ_NULL || gj_int(m, INT32_MIN, INT32_MAX, &port) == 0))) {
			return false;
		} else if (i < SHOWN_TEXTS && m->type != GJ_NULL) {
			return false;
		}
	}
	return (*out = shown_text(t, port)) != NULL;
}

static void set_secret(struct web_call *c)
{
	const struct sysdef *d;
	if (!web_systems_have(c) || (d = system_of(c)) == NULL)
		return;
	if (c->req->body_len > WEB_USER_BODY_MAX + SSHKEY_MAX_PEM) {
		web_fail(c, 413, "too large");
		return;
	}
	struct gj *v = one_value(c->req->body, c->req->body_len), *pw = NULL;
	bool ok = v != NULL && (v->type == GJ_OBJECT || v->type == GJ_NULL), key = false;
	char *shown = NULL; /* what the password is for, if the request says so */
	for (struct gj *m = ok ? v->child : NULL; m != NULL; m = m->next) {
		if (gj_field(m, "password")) {
			if (m->type == GJ_STRING)
				pw = m;
			else if (m->type == GJ_NULL)
				pw = NULL;
			else
				ok = false;
		} else if (gj_field(m, "key")) {
			key = m->type != GJ_NULL;
		} else if (gj_field(m, "for")) {
			free(shown);
			shown = NULL;
			if (m->type != GJ_NULL && !shown_read(m, &shown))
				ok = false;
		} else {
			ok = false;
		}
	}
	/* no answer quotes what was sent */
	int n = d->n;
	struct change *m = NULL;
	if (!ok) {
		web_fail(c, 400, "not a request this takes: {\"password\": text, \"\" or null}");
	} else if (key) {
		web_fail(c, 400, "a key is not given here: add it under Keys (Settings › Systems), then choose it in the system's form");
	} else if (pw == NULL) {
		reply_system(c, 200, n);
	} else if (strlen(pw->s) != pw->len) { /* the text is the store's */
		web_fail(c, 400, "the password cannot hold a line break or a NUL");
	} else {
		m = change_new(c, CHANGE_SECRET, n, pw->s);
		if (m != NULL) {
			m->at = shown;
			shown = NULL;
		}
	}
	free(shown);
	for (struct gj *f = v != NULL ? v->child : NULL; f != NULL; f = f->next)
		if (f->type == GJ_STRING)
			explicit_bzero(f->s, f->len);
	gj_free(v);
	if (m != NULL)
		web_save(&m->s);
}

/* ---- asking a system: the answers that wait for a program ---- */

struct ask {
	struct web_save by; /* who asks, looked at again before a pasted key is kept (no save) */
	struct web_call *call; /* NULL: gone, a pasted key's only */
	struct webd_ctx *ctx;
	bool deferred, pasting;
	void (*fetched)(struct ask *a, const struct fetched *k, int status, const char *err);
	struct sysdef d; /* the definition as it was when the asking began (all NULL: none) */
	bool have_d;
	char fp[SSHKEY_FP_LEN]; /* an accept's */
	/* a connection's: what an administrator applies */
	bool applying, remove_key;
	struct sysset *apply;
	int napply;
	char base[17];
	struct buf offer, set; /* JSON: what the system offers, what was set */
	char *software;
	struct change *choice; /* on its way to web_save, which it then belongs to */
	/* the answer */
	int status;
	struct buf body;
};

static void ask_free(struct ask *a)
{
	explicit_bzero(a->by.token, sizeof a->by.token);
	if (a->have_d)
		sysdef_free(&a->d);
	free(a->apply);
	free(a->software);
	buf_free(&a->offer);
	buf_free(&a->set);
	buf_free(&a->body);
	free(a);
}

/* A new asking for c about d (NULL: none); NULL if it has answered. */
static struct ask *ask_new(struct web_call *c, const struct sysdef *d)
{
	if (!web_still_admin(c))
		return NULL;
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return NULL;
	}
	struct web_systems *k = keep(c->ctx);
	struct ask *a = k != NULL ? calloc(1, sizeof *a) : NULL;
	if (a == NULL) {
		no_memory(c);
		return NULL;
	}
	a->call = c;
	a->ctx = c->ctx;
	web_save_init(&a->by, NULL, c, WEB_SAVE_ADMIN);
	if (d != NULL && sysdef_copy(&a->d, d) != 0) {
		ask_free(a);
		no_memory(c);
		return NULL;
	}
	a->have_d = d != NULL;
	return a;
}

/* The call has gone: what it waits for ends. (A pasted key is kept all the same.) */
static void ask_gone(void *arg)
{
	struct ask *a = arg;
	if (a->pasting) {
		a->call = NULL;
		return;
	}
	sysmgr_forget(a->ctx->systems, a);
	ask_free(a);
}

static void ask_wait(struct ask *a)
{
	if (a->deferred)
		return;
	a->deferred = true;
	web_defer_with(a->call, ask_gone, a);
}

static void ask_reply(struct web_call *c)
{
	struct ask *a = c->arg;
	reply(c, a->status, &a->body);
}

/* Go on with fn, whose call's arg is a: from the route's own function, or its call resumed. */
static void ask_go(struct ask *a, web_fn fn)
{
	struct web_call *c = a->call;
	bool resumed = a->deferred;
	a->deferred = false;
	if (resumed) {
		web_resume(c, fn);
	} else {
		c->arg = a;
		fn(c);
	}
}

/* Answer with a's status and body, and be done with it. */
static void ask_done(struct ask *a)
{
	if (a->call != NULL)
		ask_go(a, ask_reply);
	ask_free(a);
}

static void ask_fail(struct ask *a, int status, const char *text)
{
	a->status = status;
	buf_free(&a->body);
	a->body = (struct buf){0};
	buf_adds(&a->body, "{\"error\":");
	jstr(&a->body, text);
	buf_adds(&a->body, "}");
	ask_done(a);
}

/* ---- host keys ---- */

/* Go's scanAt: where, as whom and with which algorithms d's host key is fetched. malloc'd. */
static char *scan_at(const struct sysdef *d)
{
	struct buf b = {0};
	buf_addf(&b, "%s %d %s", d->host, d->tcp_port, d->username);
	for (int l = 0; l < SYS_LISTS; l++) {
		buf_adds(&b, " ");
		for (int i = 0; i < d->alg[l].n; i++)
			buf_addf(&b, "%s%s", i > 0 ? "," : "", d->alg[l].v[i]);
	}
	if (b.oom) {
		buf_free(&b);
		return NULL;
	}
	return b.p;
}

static void on_key(void *arg, const char *line, const char *err)
{
	struct ask *a = arg;
	struct buf msg = {0};
	struct fetched *k = &a->ctx->systems_web->kept[a->d.n - SYS_FIRST], got = {0};
	if (err == NULL) {
		fingerprint(line, got.fp);
		if (got.fp[0] == '\0')
			err = "what came is not one key";
	}
	if (err != NULL) {
		buf_addf(&msg, "no host key from %s port %d: %s", a->d.host, a->d.tcp_port, err);
		a->fetched(a, NULL, 502, buf_str(&msg));
		buf_free(&msg);
		return;
	}
	got.at = scan_at(&a->d);
	got.line = strdup(line);
	got.when = loop_now_ms(a->ctx->loop);
	if (got.at == NULL || got.line == NULL) {
		fetched_free(&got);
		a->fetched(a, NULL, 500, safefile_errstr(ENOMEM));
		return;
	}
	fetched_free(k);
	*k = got;
	a->fetched(a, k, 0, NULL);
}

/* Go's keyNow: fetch a->d's host key, keep it for an accept, and go on with a->fetched. */
static void key_now(struct ask *a)
{
	bool busy;
	char err[600] = "";
	if (sysmgr_fetch(a->ctx->systems, &a->d, on_key, a, &busy, err, sizeof err) == 0)
		ask_wait(a);
	else if (busy)
		a->fetched(a, NULL, 429, err);
	else
		on_key(a, NULL, err);
}

static void fetch_shown(struct ask *a, const struct fetched *k, int status, const char *err)
{
	if (k == NULL) {
		ask_fail(a, status, err);
		return;
	}
	a->status = 200;
	buf_addf(&a->body, "{\"fingerprint\":\"%s\",\"line\":", k->fp);
	jstr(&a->body, k->line);
	buf_adds(&a->body, "}");
	ask_done(a);
}

static void fetch_key(struct web_call *c)
{
	const struct sysdef *d;
	struct ask *a;
	if (!web_systems_have(c) || (d = with_login(c)) == NULL || (a = ask_new(c, d)) == NULL)
		return;
	a->fetched = fetch_shown;
	key_now(a);
}

/* The key fetched is the one shown: kept, if it is still the definition's. */
static void accept_save(struct web_call *c)
{
	struct ask *a = c->arg;
	const struct fetched *k = &a->ctx->systems_web->kept[a->d.n - SYS_FIRST];
	struct change *m = change_new(c, CHANGE_PIN, a->d.n, k->line);
	if (m != NULL && (m->at = strdup(k->at)) == NULL) {
		change_free(&m->s);
		m = NULL;
		no_memory(c);
	}
	if (m == NULL)
		return;
	snprintf(m->fp, sizeof m->fp, "%s", k->fp);
	web_save(&m->s);
}

static void accept_it(struct ask *a, const struct fetched *k, int status, const char *err)
{
	if (k == NULL) {
		ask_fail(a, status, err);
	} else if (systems_def(store_of(a->ctx), a->d.n) == NULL) {
		ask_fail(a, 404, NO_SYSTEM);
	} else if (strcmp(k->fp, a->fp) != 0) {
		ask_fail(a, 409, NOT_SHOWN);
	} else {
		ask_go(a, accept_save);
		ask_free(a);
	}
}

static void accept_key(struct web_call *c)
{
	const struct sysdef *d;
	if (!web_systems_have(c) || (d = with_login(c)) == NULL)
		return;
	struct gjd_str fp = {false, "", 0};
	const struct gjd_field fields[] = {{"fingerprint", GJD_STR, &fp}};
	struct gj *doc = NULL;
	char err[1100] = "";
	int status = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, fields, 1,
				 "struct { Fingerprint string \"json:\\\"fingerprint\\\"\" }", "", &doc, err, sizeof err);
	struct ask *a = NULL;
	if (status != 0)
		web_fail(c, status, err);
	else if (strncmp(fp.s, "SHA256:", 7) != 0)
		web_fail(c, 400, "fingerprint: the one shown (SHA256:...)");
	else if ((a = ask_new(c, d)) != NULL)
		snprintf(a->fp, sizeof a->fp, "%s", strlen(fp.s) < sizeof a->fp ? fp.s : "not a fingerprint");
	gj_free(doc);
	if (a == NULL)
		return;
	a->fetched = accept_it;
	const struct fetched *k = &c->ctx->systems_web->kept[a->d.n - SYS_FIRST];
	char *at = scan_at(&a->d);
	bool kept = k->at != NULL && at != NULL && strcmp(k->at, at) == 0 && strcmp(k->fp, a->fp) == 0 &&
		    loop_now_ms(c->ctx->loop) - k->when <= WEB_SYSTEMS_KEY_KEPT_MS;
	free(at);
	if (kept)
		accept_it(a, k, 0, NULL);
	else
		key_now(a);
}

/* ---- the first connection ---- */

/* Go's base: names a definition as it is. */
static void base_of(const struct sysdef *d, char out[17])
{
	struct buf b = {0};
	unsigned char sum[32] = {0};
	buf_adds(&b, "{");
	sysdef_json(&b, d);
	buf_adds(&b, "}");
	if (!b.oom)
		sshkey_sha256(b.p, b.len, sum);
	buf_free(&b);
	for (int i = 0; i < 8; i++)
		snprintf(out + 2 * i, 3, "%02x", sum[i]);
}

static void sets_json(struct buf *b, const struct sysset *set, int n)
{
	buf_adds(b, "[");
	for (int i = 0; i < n; i++) {
		buf_addf(b, "%s{\"list\":\"%s\",\"name\":", i > 0 ? "," : "", sys_list_names[set[i].list]);
		jstr(b, set[i].name);
		buf_addf(b, ",\"legacy\":%s}", set[i].legacy ? "true" : "false");
	}
	buf_adds(b, "]");
}

/* The connection's last step: the key as the system shows it now. */
static void connected(struct ask *a, const struct fetched *k, int status, const char *err)
{
	struct buf *b = &a->body;
	a->status = k != NULL ? 200 : status;
	if (k == NULL) { /* what was saved is said all the same */
		buf_adds(b, "{\"error\":");
		jstr(b, err);
		buf_addf(b, ",\"set\":%s}", buf_str(&a->set));
		ask_done(a);
		return;
	}
	bool accepted = a->d.host_key[0] != '\0';
	buf_addf(b, "{\"accepted\":%s,\"fingerprint\":\"%s\",\"key_type\":", accepted ? "true" : "false", k->fp);
	gj_quote(b, k->line, strcspn(k->line, " "));
	buf_addf(b, ",\"offer\":%s,\"same\":%s,\"set\":%s,\"software\":", buf_str(&a->offer),
		 accepted && strcmp(a->d.host_key, k->line) == 0 ? "true" : "false", buf_str(&a->set));
	jstr(b, a->software);
	buf_adds(b, "}");
	ask_done(a);
}

static bool same_sets(const struct ask *a, const struct sysset *set, int n)
{
	if (a->napply != n)
		return false;
	for (int i = 0; i < n; i++)
		if (a->apply[i].name == NULL || a->apply[i].list != set[i].list ||
		    strcmp(a->apply[i].name, set[i].name) != 0)
			return false;
	return true;
}

/* Save what was chosen, if nobody changed the definition while the system was asked; then the
 * key is fetched. m->a is the asking. */
static int choice_begin(struct change *m, char *err, size_t errlen)
{
	struct systems *s = store_of(m->s.ctx);
	if (!sysdef_same(systems_def(s, m->n), &m->a->d))
		return refuse(m, 409, err, errlen, "the system's definition was changed meanwhile: try again");
	m->s.fail = 400;
	m->ch = systems_set_begin(s, &m->d, m->unpin, m->s.user, err, errlen);
	return m->ch != NULL ? 0 : -1;
}

static void choice_kept(struct change *m)
{
	struct buf b = {0};
	char l[SYSLABEL_LEN];
	sys_label(m->n, l);
	if (m->nset == 0) {
		buf_addf(&b, "system %s: the accepted host key removed: " SYSFETCH_KEY_GONE, l);
	} else {
		buf_addf(&b, "system %s algorithms set from what the system offers: ", l);
		for (int i = 0; i < m->nset; i++)
			buf_addf(&b, "%s%s %s%s", i > 0 ? ", " : "", sys_list_names[m->set[i].list], m->set[i].name,
				 m->set[i].legacy ? " (legacy)" : "");
		if (m->unpin)
			buf_adds(&b, "; the accepted host key removed: " SYSFETCH_KEY_GONE);
	}
	record_changed(m->s.ctx, m->n, m->s.user, m->s.addr, &b);
	forget_key(m->s.ctx, m->n);
	if (m->unpin)
		m->d.host_key[0] = '\0';
	struct sysdef was = m->a->d; /* go on with what was saved */
	m->a->d = m->d;
	m->d = was;
}

static void choice_answer(struct web_call *c, struct web_save *w, bool ok)
{
	struct change *m = (struct change *)w;
	struct ask *a = m->a;
	if (!ok) {
		web_fail(c, w->fail, w->err);
		return;
	}
	m->a = NULL;
	a->call = c;
	a->fetched = connected;
	if (web_hold(c, WEB_HOLD_JOB))
		key_now(a);
	else
		connected(a, NULL, 429, WEBD_BUSY_TEXT);
}

static void choice_save(struct web_call *c)
{
	struct ask *a = c->arg;
	struct change *m = a->choice;
	web_save_init(&m->s, &choice_ops, c, WEB_SAVE_ADMIN);
	web_save(&m->s);
}

static void offered(void *arg, const struct sysoffer *o, const char *why)
{
	struct ask *a = arg;
	struct buf msg = {0};
	if (o == NULL) {
		buf_addf(&msg, "no answer from %s port %d: %s", a->d.host, a->d.tcp_port, why);
		ask_fail(a, 502, buf_str(&msg));
		buf_free(&msg);
		return;
	}
	struct sysdef chosen;
	struct sysset set[SYS_LISTS];
	int nset = 0;
	if (sysdef_copy(&chosen, &a->d) != 0) {
		ask_fail(a, 500, safefile_errstr(ENOMEM));
		return;
	}
	if (sys_choose(&chosen, o, set, &nset, &msg) != 0) {
		sysdef_free(&chosen);
		ask_fail(a, 409, buf_str(&msg));
		buf_free(&msg);
		return;
	}
	buf_free(&msg);
	bool accepted = a->d.host_key[0] != '\0', gone = sys_key_gone(&a->d, o);
	char base[17];
	base_of(&a->d, base);
	sysoffer_json(&a->offer, o);
	sets_json(&a->set, set, nset);
	a->software = strdup(o->software != NULL ? o->software : "");
	if (a->software == NULL || a->offer.oom || a->set.oom) {
		sysdef_free(&chosen);
		ask_fail(a, 500, safefile_errstr(ENOMEM));
		return;
	}
	if (accepted && (nset > 0 || gone) && !a->applying) {
		/* only proposed: the probe is not authenticated */
		struct buf *b = &a->body;
		buf_addf(b, "{\"accepted\":true,\"base\":\"%s\",\"key_gone\":%s", base, gone ? "true" : "false");
		if (gone)
			buf_adds(b, ",\"key_note\":\"" SYSFETCH_KEY_GONE
				    ": applying removes the accepted key, and a new one must be accepted\"");
		buf_addf(b, ",\"offer\":%s,\"proposed\":%s,\"software\":", buf_str(&a->offer), buf_str(&a->set));
		jstr(b, a->software);
		buf_adds(b, "}");
		a->status = 200;
		ask_done(a);
	} else if (a->applying && !accepted) {
		ask_fail(a, 400, "nothing was proposed: with no host key accepted, the choices are set at once");
	} else if (a->applying && (strcmp(a->base, base) != 0 || a->remove_key != gone || !same_sets(a, set, nset))) {
		ask_fail(a, 409, "the system or its definition changed since the choices were shown: look again");
	} else if (nset == 0 && !(a->applying && gone)) {
		a->fetched = connected;
		key_now(a);
	} else {
		struct change *m = calloc(1, sizeof *m);
		if (m == NULL) {
			ask_fail(a, 500, safefile_errstr(ENOMEM));
		} else {
			m->what = CHANGE_CHOICE;
			m->n = a->d.n;
			m->d = chosen;
			chosen = (struct sysdef){0};
			memcpy(m->set, set, sizeof set);
			m->nset = nset;
			m->unpin = a->applying && gone;
			m->a = a;
			a->choice = m;
			ask_go(a, choice_save);
		}
	}
	sysdef_free(&chosen);
}

/* {"apply": [{"list","name","legacy"}], "remove_key": bool, "base": text} into a. */
static bool read_apply(struct ask *a, const char *body, size_t len)
{
	struct gj *v = one_value(body, len);
	bool ok = v != NULL && (v->type == GJ_OBJECT || v->type == GJ_NULL);
	for (struct gj *m = ok ? v->child : NULL; m != NULL && ok; m = m->next) {
		bool null = m->type == GJ_NULL;
		if (gj_field(m, "remove_key")) {
			if (m->type == GJ_TRUE || m->type == GJ_FALSE)
				a->remove_key = m->type == GJ_TRUE;
			else
				ok = null;
		} else if (gj_field(m, "base")) {
			if (m->type == GJ_STRING)
				snprintf(a->base, sizeof a->base, "%s", m->len == 16 ? m->s : "");
			else
				ok = null;
		} else if (gj_field(m, "apply")) {
			int n = 0;
			for (struct gj *e = m->child; e != NULL; e = e->next)
				n++;
			free(a->apply);
			a->napply = 0;
			a->apply = calloc((size_t)n + 1, sizeof *a->apply);
			ok = a->apply != NULL && (null || m->type == GJ_ARRAY);
			for (struct gj *e = ok ? m->child : NULL; e != NULL && ok; e = e->next) {
				struct sysset *s = &a->apply[a->napply++];
				const char *list = "", *name = "";
				ok = e->type == GJ_OBJECT || e->type == GJ_NULL;
				for (struct gj *f = ok ? e->child : NULL; f != NULL && ok; f = f->next) {
					bool isnull = f->type == GJ_NULL;
					if (gj_field(f, "list") && (f->type == GJ_STRING || isnull))
						list = isnull ? list : f->s;
					else if (gj_field(f, "name") && (f->type == GJ_STRING || isnull))
						name = isnull ? name : f->s;
					else
						ok = gj_field(f, "legacy") &&
						     (f->type == GJ_TRUE || f->type == GJ_FALSE || isnull);
				}
				/* one the catalogue does not have is not what was proposed: no name */
				for (int l = 0; l < SYS_LISTS; l++) {
					const struct syschoice *c = strcmp(sys_list_names[l], list) == 0 ? sys_choice(l, name) : NULL;
					if (c != NULL)
						*s = (struct sysset){c->list, c->name, c->legacy};
				}
			}
		} else {
			ok = false;
		}
	}
	gj_free(v);
	return ok;
}

static void connect_system(struct web_call *c)
{
	const struct sysdef *d;
	if (!web_systems_have(c) || (d = with_login(c)) == NULL)
		return;
	const char *body = c->req->body;
	size_t len = c->req->body_len, at = 0;
	if (len > WEB_USER_BODY_MAX) {
		web_fail(c, 413, "too large");
		return;
	}
	while (at < len && strchr(" \t\r\n\v\f", body[at]) != NULL && body[at] != '\0')
		at++;
	struct ask *a = ask_new(c, d);
	if (a == NULL)
		return;
	a->applying = at < len;
	if (a->applying && !read_apply(a, body, len)) {
		ask_fail(a, 400, "not a request this takes: {\"apply\": [...], \"remove_key\": true or false, \"base\": \"...\"}");
		return;
	}
	bool busy;
	char err[600] = "";
	if (sysmgr_probe(c->ctx->systems, &a->d, offered, a, &busy, err, sizeof err) == 0)
		ask_wait(a);
	else if (busy)
		ask_fail(a, 429, err);
	else
		offered(a, NULL, err);
}

/* ---- the login test ---- */

static void tested(void *arg, const struct syslogin *r)
{
	struct ask *a = arg;
	char l[SYSLABEL_LEN];
	struct buf b = {0}, safe = {0};
	buf_addf(&b, "system %s login test by %s: ", sys_label(a->d.n, l), a->by.user);
	/* safe: without a key's name, and without the client's words, which may name the host and the user */
	buf_adds(&safe, buf_str(&b));
	buf_adds(&safe, !r->ok ? "failed" : strcmp(r->how, "key") == 0 ? "ok (a key was offered)" : "ok (with the password)");
	bool all = false;
	if ((all = r->in_use))
		buf_adds(&b, "ok (in use)");
	else if ((all = r->ok && strcmp(r->how, "none") == 0))
		buf_adds(&b, "ok (no password or key was asked for)");
	else if (r->ok && strcmp(r->how, "key") == 0)
		buf_addf(&b, "ok (the unit offered the key %s; the system did not ask for the password)", r->key);
	else if (r->ok && r->key_refused)
		buf_addf(&b, "ok (with the password, asked for after the key %s)", r->key);
	else if ((all = r->ok))
		buf_adds(&b, "ok");
	else if ((all = strcmp(r->reason, "the system refused the login") == 0))
		buf_adds(&b, "refused");
	else
		buf_addf(&b, "failed: %s", r->reason);
	audit_port_safe(a->ctx->audit, a->d.n, all ? "" : safe.oom ? NULL : buf_str(&safe), a->by.user, a->by.addr, "%s",
			buf_str(&b));
	buf_free(&b);
	buf_free(&safe);
	a->status = 200;
	syslogin_json(&a->body, r);
	ask_done(a);
}

static void test_login(struct web_call *c)
{
	const struct sysdef *d;
	struct ask *a;
	struct syslogin now;
	if (!web_systems_have(c) || (d = with_login(c)) == NULL || (a = ask_new(c, d)) == NULL)
		return;
	if (sysmgr_test(c->ctx->systems, a->d.n, tested, a, &now))
		tested(a, &now);
	else
		ask_wait(a);
}

/* ---- the keys ---- */

static void list_keys(struct web_call *c)
{
	if (!web_systems_have(c))
		return;
	struct buf b = {0};
	buf_adds(&b, "{\"keys\":");
	systems_keys(store_of(c->ctx), &b);
	buf_adds(&b, ",\"job\":");
	systems_key_job(store_of(c->ctx), &b);
	buf_adds(&b, "}");
	reply(c, 200, &b);
}

static int may_paste(void *arg, char *err, size_t errlen)
{
	return web_save_allowed(&((struct ask *)arg)->by, err, errlen);
}

static void pasted(void *arg, const char *view, const char *err)
{
	struct ask *a = arg;
	if (err != NULL) {
		ask_fail(a, a->by.fail != 500 ? a->by.fail : 400, err);
		return;
	}
	a->status = 201;
	buf_adds(&a->body, view);
	ask_done(a);
}

static void add_key(struct web_call *c)
{
	if (!web_systems_have(c))
		return;
	struct gjd_str name = {false, "", 0}, type = name, pem = name;
	const struct gjd_field fields[] = {
		{"name", GJD_STR, &name}, {"type", GJD_PSTR, &type}, {"private_key", GJD_PSTR, &pem}};
	struct gj *doc = NULL;
	struct systems *s = store_of(c->ctx);
	char err[1100] = "";
	int status = gjd_request(c->req->body, c->req->body_len, WEB_SYSTEMS_IMPORT_MAX, fields, 3, "struct", "", &doc,
				 err, sizeof err);
	if (status == 413) {
		web_fail(c, 413, err);
	} else if (status != 0 || type.set == pem.set) {
		/* never Go's text: it may quote a piece of a private key */
		web_fail(c, 400, "not a request this takes: {\"name\": text, \"type\": \"ecdsa-p384\" (or another)} to make a key, or {\"name\": text, \"private_key\": text} to keep one");
	} else if (type.set && c->req->body_len > WEB_USER_BODY_MAX) {
		web_fail(c, 413, "too large");
	} else if (!web_still_admin(c)) {
		/* answered */
	} else if (type.set) {
		if (systems_make_key(s, name.s, type.s, c->user, err, sizeof err) != 0) {
			web_fail(c, strcmp(err, SYSTEMS_KEY_BUSY) == 0 ? 409 : 400, err);
		} else {
			struct buf b = {0};
			systems_key_job(s, &b);
			reply(c, 202, &b);
		}
	} else {
		struct ask *a = ask_new(c, NULL);
		if (a != NULL) {
			if (systems_import_key(s, name.s, pem.s, pem.len, a->by.user, may_paste, pasted, a, err, sizeof err) != 0)
				ask_fail(a, strcmp(err, SYSTEMS_IMPORT_BUSY) == 0 ? 429 : 400, err);
			else {
				a->pasting = true;
				ask_wait(a);
			}
		}
	}
	if (pem.set)
		gjd_wipe(&pem);
	gj_free(doc);
}

/* DELETE /api/system-keys/{name}, and /job: no key is named "job". */
static void remove_key(struct web_call *c)
{
	char err[600] = "";
	if (!web_systems_have(c))
		return;
	const char *name = c->seg[0] != NULL ? c->seg[0] : "";
	if (strcmp(name, "job") == 0) {
		if (systems_cancel_key(store_of(c->ctx), err, sizeof err) == 0)
			web_empty(c, 204);
		else /* already made: the key won, it is kept */
			web_fail(c, strcmp(err, SYSTEMS_KEY_ALREADY_MADE) == 0 ? 409 : 404, err);
		return;
	}
	struct change *m = change_new(c, CHANGE_KEY, 0, name);
	if (m != NULL)
		web_save(&m->s);
}

/* ---- the routes ({sys}: a system's number, read by the routes themselves) ---- */

const struct web_route web_systems_routes[] = {
	{"GET", "/api/systems", WRAP_ADMIN, false, 0, list_systems, 0},
	{"GET", "/api/systems/catalogue", WRAP_ADMIN, false, 0, catalogue, 0},
	{"POST", "/api/systems", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, create_system, 0},
	{"PUT", "/api/systems/{sys}", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, change_system, 0},
	{"DELETE", "/api/systems/{sys}", WRAP_ADMIN, false, 0, remove_system, 0},
	{"PUT", "/api/systems/{sys}/secret", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, set_secret, 0},
	{"POST", "/api/systems/{sys}/hostkey/fetch", WRAP_ADMIN, false, 0, fetch_key, 0},
	{"POST", "/api/systems/{sys}/hostkey/accept", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, accept_key, 0},
	{"POST", "/api/systems/{sys}/connect", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, connect_system, 0},
	{"POST", "/api/systems/{sys}/test", WRAP_ADMIN, false, 0, test_login, 0},
	{"GET", "/api/system-keys", WRAP_ADMIN, false, 0, list_keys, 0},
	{"POST", "/api/system-keys", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, add_key, 0},
	{"DELETE", "/api/system-keys/{name}", WRAP_ADMIN, false, 0, remove_key, 0},
};
const int web_systems_nroutes = (int)(sizeof web_systems_routes / sizeof web_systems_routes[0]);
