/* SPDX-License-Identifier: GPL-2.0-only */
/* web_proxy: see web_proxy.h. The model is console/internal/web/proxy.go. */
#include "web_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "audit.h"
#include "cryptocfg.h"
#include "gjdecode.h"
#include "safefile.h"
#include "session.h"
#include "sysmgr.h"
#include "systems.h"
#include "users.h"
#include "web_admin.h"
#include "web_login.h"
#include "web_save.h"
#include "web_systems.h"

#define NOT_SHOWN "the device's certificate is not the one that was shown, or it was shown too long ago: look at the device again"
#define USE_ONLY "only someone who may use the system may open it"
#define MANAGER_ONLY "only someone who manages the port may do that"
#define NO_SYSTEM "no such system"
#define PEM_MAX ((size_t)64 << 10)

/* What a device showed last: where, and with which strength; and what. */
struct shown {
	char *protocol, *host;
	int port;
	char sha384[97], tls[8], until[16];
	int64_t when;
};

struct web_proxy {
	struct web_proxy_opts o;
	struct shown *shown[SYS_MAX];
};

static struct systems *store_of(const struct webd_ctx *ctx)
{
	return sysmgr_store(ctx->systems);
}

static const struct sysdef *def_of(const struct webd_ctx *ctx, int n)
{
	return ctx->systems != NULL && sys_is(n) ? systems_def(store_of(ctx), n) : NULL;
}

static void jstr(struct buf *b, const char *s)
{
	gj_quote(b, s, strlen(s));
}

static void reply(struct web_call *c, int status, struct buf *b)
{
	if (b->oom)
		web_fail(c, 500, safefile_errstr(ENOMEM));
	else
		web_json(c, status, b);
	buf_free(b);
}

/* ---- the openings' questions ---- */

/* Go's HoldsOpening. */
static const char *holds(void *arg, const struct operson *who, int n)
{
	const struct webd_ctx *ctx = arg;
	const struct user *u = store_lookup(ctx->store, who->user);
	if (u == NULL)
		return "the user was removed";
	char stamp[USERS_STAMP_LEN];
	users_stamp(u, stamp);
	bool same = strcmp(stamp, who->stamp) == 0;
	explicit_bzero(stamp, sizeof stamp);
	if (!same)
		return "the password was changed";
	if (web_mono_s(ctx) >= who->end)
		return "the login's 24 hours are over";
	if (user_access(u, n) < LEVEL_USE)
		return "the right to use the system was taken away";
	return NULL;
}

static void crypto_now(struct webd_ctx *ctx, struct cryptocfg *cfg)
{
	char path[4096];
	safefile_join(path, sizeof path, ctx->state_dir, "crypto.json");
	cryptocfg_live_get(&ctx->crypto, path, cfg);
}

/* The web UI's certificate and its settings of TLS are the ports'. */
static void tls_stamp(void *arg, char *out, size_t len)
{
	struct webd_ctx *ctx = arg;
	struct cryptocfg cfg;
	char path[4096];
	size_t k = 0;
	out[0] = '\0';
	crypto_now(ctx, &cfg);
	for (int i = 0; i < 2; i++) {
		struct stat st;
		safefile_join(path, sizeof path, ctx->state_dir, i == 0 ? "tls-cert.pem" : "tls-key.pem");
		if (stat(path, &st) != 0) {
			out[0] = '\0';
			return;
		}
		k += (size_t)snprintf(out + k, len - k, "%llx.%llx.%llx.%lx ", (unsigned long long)st.st_ino, (unsigned long long)st.st_size,
				      (unsigned long long)st.st_mtim.tv_sec, (unsigned long)st.st_mtim.tv_nsec);
	}
	snprintf(out + k, len - k, "%d %x %x", cfg.tls12, cfg.set[CRYPTO_GROUPS], cfg.set[CRYPTO_TLS_CIPHERS]);
}

static bool pem_member(const struct webd_ctx *ctx, struct buf *b, const char *member, const char *name, char *err, size_t errlen)
{
	char path[4096], *pem = NULL;
	size_t len = 0;
	safefile_join(path, sizeof path, ctx->state_dir, name);
	if (safefile_read(path, PEM_MAX, &pem, &len, err, errlen) != 0)
		return false;
	buf_addf(b, "\"%s\":", member);
	gj_quote(b, pem, len);
	explicit_bzero(pem, len);
	free(pem);
	return true;
}

static int tls_members(void *arg, struct buf *b, char *err, size_t errlen)
{
	struct webd_ctx *ctx = arg;
	struct cryptocfg cfg;
	const struct crypto_catalog *g = &crypto_catalog[CRYPTO_GROUPS], *t = &crypto_catalog[CRYPTO_TLS_CIPHERS];
	const char *sep = "";
	bool aes128 = false;
	if (!pem_member(ctx, b, "cert", "tls-cert.pem", err, errlen))
		return -1;
	buf_adds(b, ",");
	if (!pem_member(ctx, b, "key", "tls-key.pem", err, errlen))
		return -1;
	crypto_now(ctx, &cfg);
	buf_adds(b, ",\"groups\":\"");
	for (int i = 0; i < g->n; i++)
		if ((cfg.set[CRYPTO_GROUPS] & 1u << i) != 0) {
			buf_addf(b, "%s%s", sep, g->c[i].name);
			sep = ":";
		}
	for (int i = 0; i < t->n; i++)
		aes128 = aes128 || ((cfg.set[CRYPTO_TLS_CIPHERS] & 1u << i) != 0 && strcmp(t->c[i].name, "AES-128-GCM") == 0);
	buf_addf(b, "\",\"aes128\":%s,\"tls12\":%s", aes128 ? "true" : "false", cfg.tls12 ? "true" : "false");
	return 0;
}

static void on_audit(void *arg, const char *by, const char *from, const char *text, int n)
{
	const struct webd_ctx *ctx = arg;
	audit_port_only(ctx->audit, n, by, from, "%s", text); /* as the systems' sessions (service.c): on the unit alone */
}

static void on_alert(void *arg, int n, const char *text)
{
	const struct web_proxy *p = ((struct webd_ctx *)arg)->proxy_web;
	if (p->o.alert != NULL)
		p->o.alert(p->o.alert_arg, n, text);
}

int web_proxy_start(struct webd_ctx *ctx, const struct web_proxy_opts *o)
{
	struct web_proxy *p = calloc(1, sizeof *p);
	if (p == NULL)
		return -1;
	p->o = *o;
	ctx->proxy_web = p;
	ctx->openings = openings_new(&(struct openings_opts){
		.l = ctx->loop, .dir = o->dir, .systems = store_of(ctx), .arg = ctx, .holds = holds, .tls_stamp = tls_stamp,
		.tls = tls_members, .audit = on_audit, .alert = on_alert, .log = o->log, .most = o->most,
		.most_systems = o->most_systems, .free_kb = o->free_kb});
	if (ctx->openings != NULL)
		return 0;
	web_proxy_close(ctx);
	return -1;
}

static void shown_drop(struct web_proxy *p, int n)
{
	struct shown *s = p->shown[n - SYS_FIRST];
	p->shown[n - SYS_FIRST] = NULL;
	if (s != NULL) {
		free(s->protocol);
		free(s->host);
		free(s);
	}
}

void web_proxy_close(struct webd_ctx *ctx)
{
	openings_free(ctx->openings);
	ctx->openings = NULL;
	for (int n = SYS_FIRST; ctx->proxy_web != NULL && n <= SYS_LAST; n++)
		shown_drop(ctx->proxy_web, n);
	free(ctx->proxy_web);
	ctx->proxy_web = NULL;
}

/* ---- whose request it is ---- */

/* The login of a call, for its openings; false if it has ended. */
static bool person(const struct web_call *c, struct operson *who)
{
	struct session_about a;
	*who = (struct operson){c->user != NULL ? c->user : "", c->token != NULL ? c->token : "", "", 0};
	if (c->user == NULL || c->token == NULL || !sessions_about(c->ctx->sessions, c->token, &a) || strcmp(a.user, c->user) != 0)
		return false;
	who->stamp = a.stamp;
	who->end = a.end;
	return true;
}

void web_proxy_seen(struct webd_ctx *ctx, const char *session, const char *addr)
{
	openings_seen(ctx->openings, session, addr);
}

void web_proxy_logout(struct webd_ctx *ctx, const char *session)
{
	openings_session_ended(ctx->openings, session, "logged out");
}

bool web_proxy_opened(struct web_call *c, int n)
{
	struct operson who;
	return c->ctx->openings != NULL && person(c, &who) && openings_mine(c->ctx->openings, &who, n);
}

/* ---- opening ---- */

static enum level access_now(const struct web_call *c, int n)
{
	const struct user *u = store_lookup(c->ctx->store, c->user);
	return u != NULL ? user_access(u, n) : LEVEL_NONE;
}

/* The system of a call's path, for somebody who may use it; 0 if it has answered. Whoever may only
 * watch sees that it is there; anybody else that it is not. */
static int openable(struct web_call *c)
{
	if (c->ctx->openings == NULL) {
		web_fail(c, 404, WEB_NO_PROXY);
		return 0;
	}
	if (strcmp(c->req->method, "GET") != 0 && strcmp(c->req->method, "HEAD") != 0 && !web_same_origin(c)) {
		web_fail(c, 403, "not from the SLC16's own pages");
		return 0;
	}
	const struct sysdef *d = def_of(c->ctx, c->port);
	enum level lv = access_now(c, c->port);
	if (d == NULL || !sysdef_proxied(d) || lv < LEVEL_WATCH) {
		web_fail(c, 404, NO_SYSTEM);
		return 0;
	}
	if (lv < LEVEL_USE) {
		web_fail(c, 403, USE_ONLY);
		return 0;
	}
	if (c->req->body_len > WEB_USER_BODY_MAX) {
		web_fail(c, 413, "too large");
		return 0;
	}
	/* the body took its time: whether the login is still there is looked at again */
	struct operson who;
	const char *name = c->ctx->session_user != NULL ? c->ctx->session_user(c->ctx, c->token) : NULL;
	if (name == NULL || strcmp(name, c->user) != 0 || !person(c, &who)) {
		web_fail(c, 401, WEB_SAVE_ENDED);
		return 0;
	}
	return c->port;
}

static void show_state(struct web_call *c, int n)
{
	struct operson who;
	struct buf b = {0};
	person(c, &who);
	openings_state(c->ctx->openings, &who, n, &b);
	reply(c, 200, &b);
}

static void get_open(struct web_call *c)
{
	int n = openable(c);
	if (n != 0)
		show_state(c, n);
}

static void open_failed(struct web_call *c, enum open_how how, const char *text)
{
	web_fail(c, how == OPEN_OFTEN ? 429 : how == OPEN_FULL ? 503 : how == OPEN_NOT ? 404 : 409, text);
}

/* A click that waits for the programs. */
struct opens {
	struct web_call *call;
	struct webd_ctx *ctx;
	int n;
	enum open_how how;
	char text[400];
};

static void opens_reply(struct web_call *c)
{
	const struct opens *o = c->arg;
	if (o->how == OPEN_OK)
		show_state(c, o->n);
	else
		open_failed(c, o->how, o->text);
}

static void opens_done(void *arg, enum open_how how, const char *text)
{
	struct opens *o = arg;
	o->how = how;
	snprintf(o->text, sizeof o->text, "%s", text != NULL ? text : "");
	web_resume(o->call, opens_reply);
	free(o);
}

static bool opens_left(const void *arg)
{
	return web_peer_gone(((const struct opens *)arg)->call);
}

static void opens_gone(void *arg)
{
	struct opens *o = arg;
	openings_forget(o->ctx->openings, o);
	free(o);
}

/* Ask for an opening of system n, or (allow: an address) for one more address of it. */
static void ask_open(struct web_call *c, int n, const char *allow)
{
	struct operson who;
	char err[400] = "";
	if (!person(c, &who)) {
		web_fail(c, 401, WEB_SAVE_ENDED);
		return;
	}
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	struct opens *o = calloc(1, sizeof *o);
	if (o == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	*o = (struct opens){.call = c, .ctx = c->ctx, .n = n};
	enum open_how how = allow != NULL ? openings_allow(c->ctx->openings, &who, n, allow, opens_done, opens_left, o, err, sizeof err)
					  : openings_open(c->ctx->openings, &who, n, c->addr, opens_done, opens_left, o, err, sizeof err);
	if (how != OPEN_OK) {
		free(o);
		open_failed(c, how, err);
		return;
	}
	c->late = "the connection program did not answer in time: try again";
	web_defer_with(c, opens_gone, o);
}

static void post_open(struct web_call *c)
{
	int n = openable(c);
	if (n != 0)
		ask_open(c, n, NULL);
}

static void allow_open(struct web_call *c)
{
	int n = openable(c);
	if (n == 0)
		return;
	struct gjd_str addr = {false, "", 0};
	const struct gjd_field fields[] = {{"address", GJD_STR, &addr}};
	struct gj *doc = NULL;
	char err[1100] = "";
	unsigned char b[16];
	int status = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, fields, 1,
				 "struct { Address string \"json:\\\"address\\\"\" }", "", &doc, err, sizeof err);
	if (status != 0)
		web_fail(c, status, err);
	else if (inet_pton(AF_INET, addr.s, b) != 1 && inet_pton(AF_INET6, addr.s, b) != 1)
		web_fail(c, 400, "address: the one shown");
	else
		ask_open(c, n, addr.s);
	gj_free(doc);
}

/* Whether the query has all=1 (Go's Query().Get: the first one counts). */
static bool wants_all(const char *q)
{
	while (*q != '\0') {
		size_t n = strcspn(q, "&");
		if (n >= 4 && memcmp(q, "all=", 4) == 0)
			return n == 5 && q[4] == '1';
		q += n + (q[n] == '&');
	}
	return false;
}

static void delete_open(struct web_call *c)
{
	struct operson who;
	int n = openable(c);
	if (n == 0)
		return;
	bool all = wants_all(c->req->query);
	if (all && access_now(c, n) < LEVEL_MANAGE) {
		web_fail(c, 403, MANAGER_ONLY);
		return;
	}
	person(c, &who);
	if (openings_close(c->ctx->openings, &who, n, all))
		show_state(c, n);
	else
		open_failed(c, OPEN_NOT, OPENINGS_NONE);
}

/* The page of the pop-out link: con-ng's own page, at con-ng's own address. */
static void open_page(struct web_call *c)
{
	int n = c->port;
	const struct sysdef *d = def_of(c->ctx, n);
	enum level lv = access_now(c, n);
	char l[SYSLABEL_LEN];
	if (c->ctx->openings == NULL || d == NULL || !sysdef_web(d) || lv < LEVEL_WATCH) {
		web_text(c, 404, "404 page not found");
		return;
	}
	const struct tmpl_val v[] = {
		{.name = "N", .kind = TV_INT, .i = n},
		{.name = "Label", .kind = TV_STR, .s = sys_label(n, l)},
		{.name = "Name", .kind = TV_STR, .s = d->name},
		{.name = "Use", .kind = TV_BOOL, .b = lv >= LEVEL_USE},
	};
	web_page(c, 200, TMPL_OPEN, v, 4);
}

/* ---- the device's certificate ---- */

/* The system a certificate's route is about; NULL if it has answered. */
static const struct sysdef *proxied(struct web_call *c)
{
	int n;
	if (!web_systems_have(c))
		return NULL;
	if (c->ctx->openings == NULL) {
		web_fail(c, 404, WEB_NO_PROXY);
		return NULL;
	}
	const struct sysdef *d = (n = web_systems_number(c)) != 0 ? def_of(c->ctx, n) : NULL;
	if (d == NULL)
		web_fail(c, 404, NO_SYSTEM);
	else if (!sysdef_proxied(d))
		web_fail(c, 400, "this system has no certificate");
	else
		return d;
	return NULL;
}

struct look {
	struct web_call *call;
	struct webd_ctx *ctx;
	struct sysdef d; /* as it was when it was looked at */
	struct openings_probe *p;
	int status;
	struct buf body;
};

static void look_free(struct look *k)
{
	sysdef_free(&k->d);
	buf_free(&k->body);
	free(k);
}

static void look_reply(struct web_call *c)
{
	struct look *k = c->arg;
	reply(c, k->status, &k->body);
}

static void look_gone(void *arg)
{
	struct look *k = arg;
	openings_probe_end(k->p);
	look_free(k);
}

static void place_json(struct buf *b, const struct sysdef *d)
{
	buf_adds(b, "{\"place\":{\"protocol\":");
	jstr(b, d->protocol);
	buf_adds(b, ",\"host\":");
	jstr(b, d->host);
	buf_addf(b, ",\"tcp_port\":%d}", d->tcp_port);
}

/* Keep what was shown, for an accept. */
static void shown_keep(struct look *k, const struct openings_offer *o)
{
	struct web_proxy *p = k->ctx->proxy_web;
	struct shown *s = calloc(1, sizeof *s);
	shown_drop(p, k->d.n);
	if (s == NULL)
		return; /* the accept says that it has to be looked at again */
	*s = (struct shown){.protocol = strdup(k->d.protocol), .host = strdup(k->d.host), .port = k->d.tcp_port,
			    .when = loop_now_ms(k->ctx->loop)};
	snprintf(s->sha384, sizeof s->sha384, "%s", strlen(o->sha384) < sizeof s->sha384 ? o->sha384 : "");
	snprintf(s->tls, sizeof s->tls, "%s", strlen(o->tls) < sizeof s->tls ? o->tls : "");
	snprintf(s->until, sizeof s->until, "%s", strlen(o->until) < sizeof s->until ? o->until : "");
	p->shown[k->d.n - SYS_FIRST] = s;
	if (s->protocol == NULL || s->host == NULL)
		shown_drop(p, k->d.n);
}

static void looked(void *arg, const struct openings_offer *o, const char *why)
{
	struct look *k = arg;
	struct buf *b = &k->body;
	const struct syscert *c = k->d.cert;
	k->p = NULL;
	if (o == NULL) {
		k->status = 502;
		buf_adds(b, "{\"error\":");
		jstr(b, why);
		buf_adds(b, "}");
	} else {
		bool tls = strcmp(sysdef_device_tls(&k->d), "none") != 0;
		k->status = 200;
		place_json(b, &k->d);
		buf_adds(b, ",\"shown\":");
		if (tls) {
			const char *const v[] = {o->sha384, o->tls, o->cipher, o->subject, o->issuer, o->from, o->until, o->key};
			static const char *const names[] = {"sha384", "tls", "cipher", "subject", "issuer", "from", "until", "key"};
			for (int i = 0; i < 8; i++) {
				buf_addf(b, "%s\"%s\":", i == 0 ? "{" : ",", names[i]);
				jstr(b, v[i]);
			}
			buf_adds(b, "}");
			openings_looked(k->ctx->openings, k->d.n, o->sha384);
			shown_keep(k, o);
		} else { /* plain TCP: the device answered */
			buf_adds(b, "null");
		}
		buf_adds(b, ",\"accepted\":");
		if (c != NULL)
			syscert_json(b, c);
		else
			buf_adds(b, "null");
		buf_addf(b, ",\"same\":%s}",
			 tls && c != NULL && strcmp(c->sha384, o->sha384) == 0 && strcmp(c->tls, o->tls) == 0 ? "true" : "false");
	}
	web_resume(k->call, look_reply);
	look_free(k);
}

/* Look at the device: the first connection, and each test after it. */
static void fetch_cert(struct web_call *c)
{
	const struct sysdef *d = proxied(c);
	char err[300] = "";
	if (d == NULL)
		return;
	if (d->cert != NULL && d->cert->via[0] != '\0') {
		web_fail(c, 409, "through mothership only: this unit cannot speak with the device itself");
		return;
	}
	if (!web_still_admin(c))
		return;
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	struct look *k = calloc(1, sizeof *k);
	if (k == NULL || sysdef_copy(&k->d, d) != 0) {
		free(k);
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	k->call = c;
	k->ctx = c->ctx;
	if ((k->p = openings_probe(c->ctx->openings, &k->d, looked, k, err, sizeof err)) == NULL) {
		web_fail(c, 502, err);
		look_free(k);
		return;
	}
	c->late = "the connection program did not answer in time: try again";
	c->late_ms = WEB_PROBE_LATE_MS; /* a device may be asked with one version of SSL and TLS after the other */
	web_defer_with(c, look_gone, k);
}

/* The certificate that the administrator was shown, on its way to the flash. */
struct accepts {
	struct web_save s;
	int n;
	char *protocol, *host;
	int port;
	char sha384[97], tls[8], until[16];
	struct syschange *ch;
};

static int accepts_begin(struct web_save *w, char *err, size_t errlen)
{
	struct accepts *a = (struct accepts *)w;
	const struct sysplace at = {a->protocol, a->host, a->port};
	char day[16] = "";
	struct tm tm;
	time_t now = w->ctx->now != NULL ? w->ctx->now() : time(NULL);
	if (localtime_r(&now, &tm) != NULL)
		strftime(day, sizeof day, "%Y-%m-%d", &tm);
	const struct syscert cert = {.sha384 = a->sha384, .tls = a->tls, .at = day, .until = a->until, .via = day + strlen(day)};
	systems_change_free(a->ch); /* begun again */
	a->ch = systems_accept_cert_begin(store_of(w->ctx), a->n, &at, &cert, w->user, err, errlen);
	if (a->ch != NULL)
		return 0;
	w->fail = strcmp(err, SYSTEMS_CHANGED) == 0 ? 409 : 400;
	return -1;
}

static int accepts_write(struct web_save *w, char *err, size_t errlen)
{
	return systems_change_write(((struct accepts *)w)->ch, err, errlen);
}

static void accepts_kept(struct web_save *w)
{
	struct accepts *a = (struct accepts *)w;
	char err[SAVER_ERR] = "";
	systems_change_end(a->ch, 0, err, sizeof err);
	a->ch = NULL;
	if (w->ctx->openings != NULL) {
		shown_drop(w->ctx->proxy_web, a->n);
		openings_accepted(w->ctx->openings, a->n);
		openings_changed(w->ctx->openings, a->n);
	}
	web_systems_show(w->ctx, a->n, &w->reply);
}

static void accepts_failed(struct web_save *w, char *err, size_t errlen)
{
	struct accepts *a = (struct accepts *)w;
	if (a->ch != NULL)
		systems_change_end(a->ch, -1, err, errlen);
	a->ch = NULL;
}

static void accepts_free(struct web_save *w)
{
	struct accepts *a = (struct accepts *)w;
	systems_change_free(a->ch);
	free(a->protocol);
	free(a->host);
	free(a);
}

static const struct web_save_ops accepts_ops = {accepts_begin, accepts_write, accepts_kept, accepts_failed, accepts_free, NULL};

/* Keep the certificate that the administrator was shown. The request names all that was decided on: the
 * certificate, the version of SSL or TLS, and where and with which strength the device was looked at.
 * If one of them is another by now, nothing is accepted. */
static void accept_cert(struct web_call *c)
{
	const struct sysdef *d = proxied(c);
	if (d == NULL)
		return;
	struct gjd_str sha = {false, "", 0}, tls = sha, protocol = sha, host = sha;
	struct gjd_int port = {0};
	const struct gjd_field placef[] = {{"protocol", GJD_STR, &protocol}, {"host", GJD_STR, &host}, {"tcp_port", GJD_INT, &port}};
	struct gjd_obj place = {placef, 3, "systems.Place", false};
	const struct gjd_field fields[] = {{"sha384", GJD_STR, &sha}, {"tls", GJD_STR, &tls}, {"place", GJD_OBJ, &place}};
	struct gj *doc = NULL;
	char err[1100] = "";
	int status = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, fields, 3,
				 "struct { SHA384 string \"json:\\\"sha384\\\"\"; TLS string \"json:\\\"tls\\\"\"; Place systems.Place \"json:\\\"place\\\"\" }",
				 "", &doc, err, sizeof err);
	const struct shown *s = c->ctx->proxy_web->shown[d->n - SYS_FIRST];
	struct accepts *a = NULL;
	if (status != 0) {
		web_fail(c, status, err);
	} else if (s == NULL || loop_now_ms(c->ctx->loop) - s->when > WEB_CERT_KEPT_MS || strcmp(sha.s, s->sha384) != 0 ||
		   strcmp(tls.s, s->tls) != 0 || strcmp(protocol.s, s->protocol) != 0 || strcmp(host.s, s->host) != 0 ||
		   port.v != s->port) {
		web_fail(c, 409, NOT_SHOWN);
	} else if ((a = calloc(1, sizeof *a)) == NULL || (a->protocol = strdup(s->protocol)) == NULL ||
		   (a->host = strdup(s->host)) == NULL) {
		if (a != NULL)
			free(a->protocol);
		free(a);
		a = NULL;
		web_fail(c, 500, safefile_errstr(ENOMEM));
	} else {
		a->n = d->n;
		a->port = s->port;
		memcpy(a->sha384, s->sha384, sizeof a->sha384);
		memcpy(a->tls, s->tls, sizeof a->tls);
		memcpy(a->until, s->until, sizeof a->until);
		web_save_init(&a->s, &accepts_ops, c, WEB_SAVE_ADMIN);
	}
	gjd_free(fields, 3);
	gj_free(doc);
	if (a != NULL)
		web_save(&a->s);
}

const struct web_route web_proxy_routes[] = {
	{"GET", "/open/{n}", WRAP_PAGE, false, 0, open_page, 0},
	{"GET", "/api/ports/{n}/open", WRAP_API, false, 0, get_open, 0},
	{"POST", "/api/ports/{n}/open", WRAP_API, false, WEB_USER_ROUTE_MAX, post_open, 0},
	{"DELETE", "/api/ports/{n}/open", WRAP_API, false, 0, delete_open, 0},
	{"POST", "/api/ports/{n}/open/allow", WRAP_API, false, WEB_USER_ROUTE_MAX, allow_open, 0},
	{"POST", "/api/systems/{sys}/cert/fetch", WRAP_ADMIN, false, 0, fetch_cert, 0},
	{"POST", "/api/systems/{sys}/cert/accept", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, accept_cert, 0},
};
const int web_proxy_nroutes = (int)(sizeof web_proxy_routes / sizeof web_proxy_routes[0]);
