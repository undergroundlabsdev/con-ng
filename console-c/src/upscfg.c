/* SPDX-License-Identifier: GPL-2.0-only */
/* upscfg: see upscfg.h. */
#include "upscfg.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "safefile.h"
#include "sysdef.h"

#define READ_MAX 65536
#define NAME_MAX_LEN 63
#define WAIT_MAX 600 /* as long as a last "low" counts */

void upscfg_default(struct upscfg *c)
{
	*c = (struct upscfg){.alerts = {true, true, true, true, true, true, true}, .alert_percent = 30, .alert_minutes = 10, .wait = 120};
}

bool upsentry_same(const struct upsentry *a, const struct upsentry *b)
{
	return strcmp(a->server, b->server) == 0 && a->port == b->port && strcmp(a->name, b->name) == 0;
}

bool upsentry_tls(const struct upsentry *e)
{
	return strcmp(e->link, "tls") == 0;
}

/* ---- the rules ---- */

static bool plain(const char *s)
{
	for (; *s != '\0'; s++)
		if (*s < ' ' || *s > '~')
			return false;
	return true;
}

static const char *wrong(const struct upsentry *e)
{
	bool tls = upsentry_tls(e);
	if (!sysdef_valid_host(e->server))
		return "the server is an address or a host name";
	if (e->port < 1 || e->port > 65535)
		return "the TCP port is 1 to 65535";
	if (e->name[0] == '\0' || strlen(e->name) > NAME_MAX_LEN || !plain(e->name))
		return "the UPS's name at the server is 1 to 63 printable ASCII characters";
	if (!tls && strcmp(e->link, "clear") != 0)
		return "the link is tls or clear";
	if (e->cert[0] != '\0' && (strlen(e->cert) != UPS_CERT_LEN || strspn(e->cert, "0123456789abcdef") != UPS_CERT_LEN))
		return "the certificate's fingerprint is SHA-384, 96 hex digits";
	if (e->cert[0] != '\0' && !tls)
		return "a link in clear has no certificate";
	if (strlen(e->user) > NAME_MAX_LEN || !plain(e->user))
		return "the user has at most 63 printable ASCII characters";
	return NULL;
}

int upscfg_validate(const struct upscfg *c, char *err, size_t errlen)
{
	bool feeds = false;
	if (c->n > UPS_MOST) {
		snprintf(err, errlen, "there are at most %d UPSes", UPS_MOST);
		return -1;
	}
	for (int i = 0; i < c->n; i++) {
		const char *why = wrong(&c->e[i]);
		if (why != NULL) {
			snprintf(err, errlen, "UPS %d: %s", i + 1, why);
			return -1;
		}
		feeds = feeds || c->e[i].feeds;
	}
	if (c->n == 2 && upsentry_same(&c->e[0], &c->e[1])) {
		snprintf(err, errlen, "the two are the same UPS: a second one is the other supply's");
		return -1;
	}
	const struct {
		const char *what;
		int v, low, high;
	} f[] = {{"the percent for the alert are", c->alert_percent, 0, 95}, {"the minutes for the alert are", c->alert_minutes, 0, 240},
		 {"the percent for the shutdown are", c->percent, 0, 95}, {"the minutes for the shutdown are", c->minutes, 0, 240},
		 {"the wait before the shutdown is", c->wait, 30, WAIT_MAX}};
	for (size_t i = 0; i < sizeof f / sizeof f[0]; i++)
		if (f[i].v < f[i].low || f[i].v > f[i].high) {
			snprintf(err, errlen, "%s %d to %d", f[i].what, f[i].low, f[i].high);
			return -1;
		}
	if (c->shutdown && !feeds) {
		snprintf(err, errlen, "a safe shutdown needs a UPS that feeds this unit");
		return -1;
	}
	return 0;
}

/* ---- decoding ---- */

static void put(char *out, size_t size, const struct gjd_str *s)
{
	if (s->set)
		snprintf(out, size, "%s", s->s);
}

static int entry_dec(struct upsentry *e, const struct gj *v, const char *root, const char *path, bool strict, char *err, size_t errlen)
{
	struct gjd_str server = {0}, name = {0}, link = {0}, cert = {0}, user = {0};
	struct gjd_int port = {0};
	struct gjd_bool clear = {0}, feeds = {0};
	const struct gjd_field f[] = {{"server", GJD_STR, &server}, {"port", GJD_INT, &port}, {"name", GJD_STR, &name}, {"link", GJD_STR, &link},
				      {"cert", GJD_STR, &cert}, {"user", GJD_STR, &user}, {"clear_password", GJD_BOOL, &clear}, {"feeds", GJD_BOOL, &feeds}};
	if (gjd_members(v, f, sizeof f / sizeof f[0], root, path, strict, err, errlen) != 0)
		return -1;
	put(e->server, sizeof e->server, &server);
	put(e->name, sizeof e->name, &name);
	put(e->link, sizeof e->link, &link);
	put(e->cert, sizeof e->cert, &cert);
	put(e->user, sizeof e->user, &user);
	e->port = port.set ? port.v : 0;
	e->clear_password = clear.set && clear.v;
	e->feeds = feeds.set && feeds.v;
	return 0;
}

static int list_dec(void *arg, const struct gj *v, const char *root, const char *path, bool strict, char *err, size_t errlen)
{
	struct upscfg *c = arg;
	if (v->type != GJ_NULL && v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, root, path, false, "[]ups.Entry");
		return -1;
	}
	c->n = 0;
	memset(c->e, 0, sizeof c->e);
	int i = 0;
	for (const struct gj *m = v->type == GJ_ARRAY ? v->child : NULL; m != NULL; m = m->next, i++) {
		char ep[256];
		struct upsentry e = {0};
		snprintf(ep, sizeof ep, "%s.%d", path, i);
		if (m->type != GJ_OBJECT && m->type != GJ_NULL) {
			gj_type_error(err, errlen, m, false, root, ep, true, "ups.Entry");
			return -1;
		}
		if (m->type == GJ_OBJECT && entry_dec(&e, m, root, ep, strict, err, errlen) != 0)
			return -1;
		if (c->n <= UPS_MOST)
			c->e[c->n++] = e;
	}
	return 0;
}

static void list_reset(void *arg)
{
	(void)arg;
}

void upscfg_in_init(struct upscfg_in *in, struct upscfg *c)
{
	static const char *const names[] = {"battery", "mains", "low", "replace", "overload", "silent", "answers"};
	*in = (struct upscfg_in){.c = c, .list = {list_dec, list_reset, c}};
	for (int i = 0; i < 7; i++)
		in->alerts[i] = (struct gjd_field){names[i], GJD_BOOL, &in->al[i]};
	in->o = (struct gjd_obj){.fields = in->alerts, .n = 7, .gotype = "ups.Alerts"};
	const struct gjd_field f[UPSCFG_FIELDS] = {
		{"entries", GJD_FN, &in->list}, {"alerts", GJD_OBJ, &in->o}, {"alert_percent", GJD_INT, &in->i[0]},
		{"alert_minutes", GJD_INT, &in->i[1]}, {"shutdown", GJD_BOOL, &in->b[0]}, {"percent", GJD_INT, &in->i[2]},
		{"minutes", GJD_INT, &in->i[3]}, {"wait", GJD_INT, &in->i[4]}, {"again", GJD_BOOL, &in->b[1]}};
	memcpy(in->fields, f, sizeof f);
}

void upscfg_in_take(struct upscfg_in *in)
{
	struct upscfg *c = in->c;
	bool *const b[] = {&c->shutdown, &c->again};
	bool *const al[] = {&c->alerts.battery, &c->alerts.mains, &c->alerts.low, &c->alerts.replace, &c->alerts.overload, &c->alerts.silent, &c->alerts.answers};
	int *const n[] = {&c->alert_percent, &c->alert_minutes, &c->percent, &c->minutes, &c->wait};
	for (int i = 0; i < 2; i++)
		if (in->b[i].set)
			*b[i] = in->b[i].v;
	for (int i = 0; i < 7; i++)
		if (in->al[i].set)
			*al[i] = in->al[i].v;
	for (int i = 0; i < 5; i++)
		if (in->i[i].set)
			*n[i] = in->i[i].v;
}

int upscfg_parse(const char *data, size_t len, struct upscfg *c, char *err, size_t errlen)
{
	struct upscfg_in in;
	struct gj *doc = NULL;
	size_t used = 0;
	int rc = -1;
	upscfg_default(c);
	upscfg_in_init(&in, c);
	if (gj_parse_first(data, len, &doc, &used, err, errlen) != 0)
		goto out;
	if (doc->type != GJ_OBJECT && doc->type != GJ_NULL) {
		gj_type_error(err, errlen, doc, false, "", NULL, false, "ups.Config");
		goto out;
	}
	if (gjd_members(doc, in.fields, UPSCFG_FIELDS, "Config", NULL, true, err, errlen) != 0)
		goto out;
	upscfg_in_take(&in);
	if (c->wait > WAIT_MAX)
		c->wait = WAIT_MAX; /* as it was once allowed to be longer */
	used += strspn(data + used, " \t\r\n");
	if (used < len)
		snprintf(err, errlen, "more after the setting's end");
	else
		rc = upscfg_validate(c, err, errlen);
out:
	gj_free(doc);
	if (rc != 0)
		upscfg_default(c);
	return rc;
}

int upscfg_load(const char *dir, struct upscfg *c, char *err, size_t errlen)
{
	char path[PATH_MAX], *data = NULL;
	size_t len = 0;
	upscfg_default(c);
	safefile_join(path, sizeof path, dir, UPSCFG_FILE);
	if (safefile_read(path, READ_MAX, &data, &len, err, errlen) != 0)
		return errno == ENOENT ? 0 : -1;
	int rc = upscfg_parse(data, len, c, err, errlen);
	free(data);
	return rc;
}

/* ---- writing ---- */

static void quoted(struct buf *b, const char *name, const char *s)
{
	buf_addf(b, "\"%s\":", name);
	gj_quote(b, s, strlen(s));
	buf_adds(b, ",");
}

static const char *yes(bool v)
{
	return v ? "true" : "false";
}

void upsentry_json(struct buf *b, const struct upsentry *e)
{
	quoted(b, "server", e->server);
	buf_addf(b, "\"port\":%d,", e->port);
	quoted(b, "name", e->name);
	quoted(b, "link", e->link);
	quoted(b, "cert", e->cert);
	quoted(b, "user", e->user);
	buf_addf(b, "\"clear_password\":%s,\"feeds\":%s", yes(e->clear_password), yes(e->feeds));
}

void upscfg_rest_json(struct buf *b, const struct upscfg *c)
{
	const struct upsalerts *a = &c->alerts;
	buf_addf(b, "\"alerts\":{\"battery\":%s,\"mains\":%s,\"low\":%s,\"replace\":%s,\"overload\":%s,\"silent\":%s,\"answers\":%s}",
		 yes(a->battery), yes(a->mains), yes(a->low), yes(a->replace), yes(a->overload), yes(a->silent), yes(a->answers));
	buf_addf(b, ",\"alert_percent\":%d,\"alert_minutes\":%d,\"shutdown\":%s,\"percent\":%d,\"minutes\":%d,\"wait\":%d,\"again\":%s",
		 c->alert_percent, c->alert_minutes, yes(c->shutdown), c->percent, c->minutes, c->wait, yes(c->again));
}

int upscfg_encode(const struct upscfg *c, struct buf *b, char *err, size_t errlen)
{
	struct buf t = {0};
	if (upscfg_validate(c, err, errlen) != 0)
		return -1;
	buf_adds(&t, "{\"entries\":[");
	for (int i = 0; i < c->n; i++) {
		buf_adds(&t, i > 0 ? ",{" : "{");
		upsentry_json(&t, &c->e[i]);
		buf_adds(&t, "}");
	}
	buf_adds(&t, "],");
	upscfg_rest_json(&t, c);
	buf_adds(&t, "}");
	if (!t.oom)
		sys_json_indent(b, t.p, t.len);
	bool oom = t.oom || b->oom;
	buf_free(&t);
	if (oom)
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	return oom ? -1 : 0;
}

int upscfg_save(const char *dir, const struct upscfg *c, char *err, size_t errlen)
{
	struct buf b = {0};
	char path[PATH_MAX];
	safefile_join(path, sizeof path, dir, UPSCFG_FILE);
	int rc = upscfg_encode(c, &b, err, errlen);
	if (rc == 0)
		rc = safefile_write(path, b.p, b.len, 0600, 1, err, errlen);
	buf_free(&b);
	return rc;
}

void upscfg_words(struct buf *b, const struct upscfg *c)
{
	if (c->n == 0) {
		buf_adds(b, "none");
		return;
	}
	buf_adds(b, c->n == 2 ? "two" : "one");
	for (int i = 0; i < c->n; i++)
		buf_addf(b, ", UPS %d %s%s", i + 1, upsentry_tls(&c->e[i]) ? "encrypted" : "in clear", c->e[i].feeds ? " and feeding this unit" : "");
	if (!c->shutdown) {
		buf_adds(b, "; no safe shutdown");
		return;
	}
	buf_adds(b, "; safe shutdown at the server's own low");
	if (c->percent > 0)
		buf_addf(b, ", at %d %%", c->percent);
	if (c->minutes > 0)
		buf_addf(b, ", at %d min", c->minutes);
	buf_addf(b, ", after %d s%s", c->wait, c->again ? ", starting again after 30 minutes" : "");
}
