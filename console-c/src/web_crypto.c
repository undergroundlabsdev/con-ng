/* SPDX-License-Identifier: GPL-2.0-only */
/* web_crypto: see web_crypto.h. The model is W/crypto.go. */
#include "web_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "cryptocfg.h"
#include "gjdecode.h"
#include "safefile.h"
#include "web_save.h"

static void crypto_path(const struct webd_ctx *ctx, char *out, size_t outlen)
{
	safefile_join(out, outlen, ctx->state_dir, "crypto.json");
}

/* The names of a list chosen, joined by sep, each in quote's quotes. */
static void names(struct buf *b, int l, unsigned set, const char *sep, const char *quote)
{
	const char *s = "";
	for (int i = 0; i < crypto_catalog[l].n; i++)
		if (set & 1u << i) {
			buf_addf(b, "%s%s%s%s", s, quote, crypto_catalog[l].c[i].name, quote);
			s = sep;
		}
}

/* What lighttpd says of the browser's connection; false: nothing (Go's r.TLS nil). */
static bool client_of(const struct web_call *c, struct cryptocfg_client *who)
{
	return cryptocfg_client_of(http_header_last(c->req, "X-Con-Ng-Tls"), who) == 0;
}

/* "not_in_force": why the servers do not have the choice, as console-sync says; nothing when
 * they have it. (The Go service's own TLS has every choice at once: not in its answer.) */
static void not_in_force(struct buf *b, const struct webd_ctx *ctx)
{
	static const char *const files[] = {"tls-crypto.failed", "sshd-crypto.failed"};
	struct buf why = {0};
	for (int i = 0; i < 2; i++) {
		char path[4096], *text;
		size_t n;
		safefile_join(path, sizeof path, ctx->crypto_run != NULL ? ctx->crypto_run : WEB_CRYPTO_RUN, files[i]);
		if (safefile_read(path, 4096, &text, &n, NULL, 0) != 0)
			continue;
		while (n > 0 && text[n - 1] == '\n')
			text[--n] = '\0';
		if (n > 0)
			buf_addf(&why, "%s%s", why.len > 0 ? "; " : "", text);
		free(text);
	}
	if (why.len > 0 && !why.oom) {
		buf_adds(b, ",\"not_in_force\":");
		gj_quote(b, why.p, why.len);
	}
	buf_free(&why);
}

/* Go's cryptoJSON: map keys sorted. who: this browser, NULL if not known. */
static void crypto_json(struct buf *b, const struct webd_ctx *ctx, const struct cryptocfg *cfg,
			const struct cryptocfg_client *who)
{
	buf_adds(b, "{\"catalog\":");
	cryptocfg_catalog_json(b);
	buf_adds(b, ",\"config\":");
	cryptocfg_json(b, cfg);
	if (ctx != NULL)
		not_in_force(b, ctx);
	buf_addf(b, ",\"pq_only\":%s,\"this\":{\"cipher\":\"%s\",\"ciphers\":[",
		 cryptocfg_pq_only(cfg) ? "true" : "false",
		 who != NULL && who->cipher >= 0 ? crypto_catalog[CRYPTO_TLS_CIPHERS].c[who->cipher].name : "");
	names(b, CRYPTO_TLS_CIPHERS, who != NULL ? who->ciphers : 0, ",", "\"");
	buf_addf(b, "],\"group\":\"%s\",\"groups\":[",
		 who != NULL && who->group >= 0 ? crypto_catalog[CRYPTO_GROUPS].c[who->group].name : "");
	names(b, CRYPTO_GROUPS, who != NULL ? who->groups : 0, ",", "\"");
	buf_addf(b, "],\"version\":\"%s\"}}", who == NULL ? "" : who->tls12 ? "TLS 1.2" : "TLS 1.3");
}

static void get_crypto(struct web_call *c)
{
	char path[4096];
	crypto_path(c->ctx, path, sizeof path);
	struct cryptocfg cfg;
	cryptocfg_live_get(&c->ctx->crypto, path, &cfg);
	struct cryptocfg_client who;
	bool known = client_of(c, &who);
	struct buf b = {0};
	crypto_json(&b, c->ctx, &cfg, known ? &who : NULL);
	web_json(c, 200, &b);
	buf_free(&b);
}

struct crypto_save {
	struct web_save s;
	struct cryptocfg cfg;
	struct cryptocfg_live made;
	bool known; /* who: the browser that asked */
	struct cryptocfg_client who;
	char path[4096];
};

static int crypto_write(struct web_save *s, char *err, size_t errlen)
{
	struct crypto_save *k = (struct crypto_save *)s;
	return cryptocfg_live_save(k->path, &k->cfg, &k->made, err, errlen);
}

static void crypto_kept(struct web_save *s)
{
	const struct crypto_save *k = (struct crypto_save *)s;
	const struct cryptocfg *cfg = &k->cfg;
	cryptocfg_live_take(&s->ctx->crypto, &k->made);
	struct buf rec = {0};
	buf_addf(&rec, "crypto: %s, groups ", cfg->tls12 ? "TLS 1.2 and 1.3" : "TLS 1.3");
	names(&rec, CRYPTO_GROUPS, cfg->set[CRYPTO_GROUPS], ",", "");
	buf_adds(&rec, ", ciphers ");
	names(&rec, CRYPTO_TLS_CIPHERS, cfg->set[CRYPTO_TLS_CIPHERS], ",", "");
	buf_adds(&rec, "; SSH kex ");
	names(&rec, CRYPTO_KEX, cfg->set[CRYPTO_KEX], ",", "");
	buf_adds(&rec, ", ciphers ");
	names(&rec, CRYPTO_CIPHERS, cfg->set[CRYPTO_CIPHERS], ",", "");
	buf_adds(&rec, ", MACs ");
	names(&rec, CRYPTO_MACS, cfg->set[CRYPTO_MACS], ",", "");
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "%s", buf_str(&rec));
	buf_free(&rec);
	/* (what is said of the choice before is not about this one) */
	crypto_json(&s->reply, NULL, cfg, k->known ? &k->who : NULL);
}

static void crypto_free(struct web_save *s)
{
	free(s);
}

static const struct web_save_ops crypto_ops = {NULL, crypto_write, crypto_kept, NULL, crypto_free, NULL};

static void put_crypto(struct web_call *c)
{
	struct gjd_bool tls12 = {0};
	struct gjd_strs l[CRYPTO_NLISTS] = {{0}};
	struct gjd_field f[1 + CRYPTO_NLISTS] = {{"tls12", GJD_BOOL, &tls12}};
	for (int i = 0; i < CRYPTO_NLISTS; i++)
		f[1 + i] = (struct gjd_field){crypto_catalog[i].key, GJD_STRS, &l[i]};
	struct gj *doc = NULL;
	char err[4096] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_CRYPTO_BODY_MAX, f,
			     1 + CRYPTO_NLISTS, "cryptocfg.Config", "Config", &doc, err, sizeof err);
	if (st != 0) {
		web_fail(c, st, err);
		goto out;
	}
	struct cryptocfg_in in = {.tls12 = tls12.v};
	for (int i = 0; i < CRYPTO_NLISTS; i++) {
		in.names[i] = l[i].v;
		in.n[i] = l[i].n;
	}
	struct cryptocfg cfg;
	if (cryptocfg_validate(&in, &cfg, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	/* Go's guard: a choice with which this browser could not connect again is refused. Not
	 * told its connection by lighttpd, one that no browser could use (ruling R3). */
	struct cryptocfg_client who;
	bool known = client_of(c, &who);
	if (known && !cryptocfg_takes(&cfg, &who)) {
		struct buf b = {0};
		buf_addf(&b, "this browser could not connect any more: keep %sone of its groups (", who.tls12 ? "TLS 1.2, " : "");
		names(&b, CRYPTO_GROUPS, who.groups, ", ", "");
		buf_adds(&b, ") and one of its ciphers (");
		names(&b, CRYPTO_TLS_CIPHERS, who.ciphers, ", ", "");
		buf_adds(&b, "), or change from a browser that has the ones chosen");
		web_fail(c, 409, buf_str(&b));
		buf_free(&b);
		goto out;
	}
	if (!known && !cryptocfg_browsers(&cfg)) {
		web_fail(c, 409, WEB_CRYPTO_R3);
		goto out;
	}
	struct crypto_save *k = calloc(1, sizeof *k);
	if (k == NULL) {
		web_fail(c, 500, "cannot allocate memory");
		goto out;
	}
	web_save_init(&k->s, &crypto_ops, c, WEB_SAVE_ADMIN);
	k->cfg = cfg;
	k->known = known;
	k->who = who;
	crypto_path(c->ctx, k->path, sizeof k->path);
	web_save(&k->s);
out:
	gjd_free(f, 1 + CRYPTO_NLISTS);
	gj_free(doc);
}

const struct web_route web_crypto_routes[] = {
	{"GET", "/api/crypto", WRAP_ADMIN, false, 0, get_crypto, 0},
	{"PUT", "/api/crypto", WRAP_ADMIN, false, WEB_CRYPTO_ROUTE_MAX, put_crypto, 0},
};
const int web_crypto_nroutes = (int)(sizeof web_crypto_routes / sizeof web_crypto_routes[0]);
