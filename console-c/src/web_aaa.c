/* SPDX-License-Identifier: GPL-2.0-only */
/* web_aaa: see web_aaa.h. The model is W/aaa.go. */
#include "web_aaa.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "aaa.h"
#include "gjdecode.h"
#ifndef CON_NG_NO_LDAP
#include "ldapside.h"
#include "limiter.h"
#endif
#include "safefile.h"
#include "web_login.h"
#include "web_ports.h"
#include "web_save.h"

/* Go's TLSInfo with none of the files there. */
#define NO_FILES "{\"cas\":[],\"pending\":false,\"key_lost\":\"\",\"cert\":\"\",\"names\":[],\"expires\":\"\"}"
#define MAX_ADDRS 32
#ifdef CON_NG_NO_LDAP
#define NFIELDS AAACFG_NFIELDS
#define SECRET_OF(in) (&(in)->secret)
#define LDAP_PUT false
#else
#define NFIELDS (AAACFG_NFIELDS + 2) /* "ca" and "untested" too */
#define SECRET_OF(in) (wants_ldap(in) ? &(in)->password : &(in)->secret)
#define LDAP_PUT ldap
#endif

/* A call waiting for a helper, and what is to be recorded when the call has gone. */
struct job {
	struct webd_ctx *ctx;
	struct web_call *call; /* NULL once it has ended */
	char user[128], addr[64];
	struct aaacfg cfg;     /* a setting to show, keep or test */
	bool given;            /* a test: the request had a setting */
	struct put *put;       /* a setting to keep */
	struct buf who;        /* a test: the login asked about, as %q */
	int status;
	struct buf reply; /* the answer: JSON, or with an error's status its text */
	bool json;        /* JSON with an error's status too */
#ifndef CON_NG_NO_LDAP
	char ltest[LDAPW_USER_MAX + 1], mark[80]; /* a directory's test: whose login, and the setting's mark */
	bool untested;  /* a setting to keep: only when tested, and it was not */
#endif
};

/* The record of a call that is to wait for a helper: with a place among the calls that wait, and
 * its asker still allowed (a body may have been held back until after a password's reset).
 * NULL: the call has been answered. */
static struct job *job_new(struct web_call *c)
{
	if (!web_still_admin(c))
		return NULL;
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return NULL;
	}
	struct job *j = calloc(1, sizeof *j);
	if (j == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return NULL;
	}
	j->ctx = c->ctx;
	snprintf(j->user, sizeof j->user, "%s", c->user);
	snprintf(j->addr, sizeof j->addr, "%s", c->addr);
	return j;
}

static void put_free(struct web_save *s);

static void job_free(struct job *j)
{
	if (j->put != NULL)
		put_free((struct web_save *)j->put);
	aaacfg_wipe(&j->cfg);
	buf_free(&j->who);
	buf_free(&j->reply);
	free(j);
}

static void gone(void *arg)
{
	((struct job *)arg)->call = NULL;
}

static void record_changed(struct job *j, const char *text)
{
	audit_record(j->ctx->audit, AUDIT_ADMIN, j->user, j->addr, "%s", text);
}

static void record_tested(struct job *j, const char *text)
{
	audit_record(j->ctx->audit, AUDIT_OTHER, j->user, j->addr, "%s", text);
}

static void reply(struct web_call *c)
{
	struct job *j = c->arg;
	if (j->status == 200 || j->json)
		web_json(c, j->status, &j->reply);
	else
		web_fail(c, j->status, buf_str(&j->reply));
}

/* The job is over: its answer to the call, if that is still there. */
static void finish(struct job *j, int status)
{
	j->status = status;
	if (j->call != NULL)
		web_resume(j->call, reply);
	job_free(j);
}

static void finish_text(struct job *j, int status, const char *text)
{
	j->reply.len = 0;
	buf_adds(&j->reply, text);
	finish(j, status);
}

/* The helper was started (rc 0): the call waits; else there was no room for it. */
static void wait_for(struct web_call *c, struct job *j, int rc)
{
	if (rc != 0) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		job_free(j);
		return;
	}
	j->call = c;
	web_defer_with(c, gone, j);
}

/* A helper's failure to a call: 1, its reason (400); -1, it did not work (500). */
static bool failed(struct job *j, int rc, int refused, const char *text)
{
	if (rc == 0)
		return false;
	finish_text(j, rc > 0 ? refused : 500, text);
	return true;
}

/* ---- the setting ---- */

static bool any_files(const struct aaa *a)
{
	static const char *const names[] = {AAA_CA_FILE, AAA_CLIENT_FILE, AAA_PENDING_FILE};
	for (int i = 0; i < 3; i++) {
		char path[PATH_MAX];
		struct stat st;
		safefile_join(path, sizeof path, aaa_dir(a), names[i]);
		if (lstat(path, &st) == 0)
			return true;
	}
	return false;
}

/* aaacfg_json with the unit's own warning about c, or more (NULL: none). */
static void put_json(struct buf *b, struct webd_ctx *ctx, const struct aaacfg *c, const char *tls, const char *more)
{
	char warning[400];
	const char *own_void = NULL;
	aaacfg_left_out(c, aaa_shake(ctx->aaa), warning, sizeof warning);
#ifndef CON_NG_NO_LDAP
	if (ctx->ldap != NULL)
		own_void = aaa_own_void(c->own, c->own_uid, store_find(ctx->store, c->own));
#endif
	aaacfg_json(b, c, tls, more != NULL && more[0] != '\0' ? more : warning, own_void);
}

static void shown(void *arg, int rc, const char *text, size_t len)
{
	struct job *j = arg;
	(void)len;
	if (failed(j, rc, 500, text))
		return;
	put_json(&j->reply, j->ctx, &j->cfg, text, NULL);
	finish(j, 200);
}

static void get_aaa(struct web_call *c)
{
	struct aaa *a = c->ctx->aaa;
	struct aaacfg cfg;
	char err[PATH_MAX + 1024];
	if (aaacfg_load(aaa_path(a), &cfg, err, sizeof err) != 0 && !aaacfg_pending(&cfg)) {
		web_fail(c, 500, err);
		return;
	}
	if (!any_files(a)) {
		struct buf b = {0};
		put_json(&b, c->ctx, &cfg, NO_FILES, NULL);
		web_json(c, 200, &b);
		buf_free(&b);
	} else {
		struct job *j = job_new(c);
		if (j != NULL) {
			j->cfg = cfg;
			wait_for(c, j, aaa_job(a, "info", NULL, 0, shown, j));
		}
	}
	aaacfg_wipe(&cfg);
}

/* A setting on its way to the flash. */
struct put {
	struct web_save s;
	struct aaacfg cfg;
	bool keep;   /* no secret was given: the one set when its turn comes */
	char *tls;   /* the TLS files' description; NULL: there are none */
#ifndef CON_NG_NO_LDAP
	char *ca;    /* another CA, saved with it (NULL: none) */
	size_t calen;
	bool untested, in_force; /* saved without a test; as far as logins go, it is the one before */
	bool tested_self;        /* who saves it was the one tested */
	char own_hash[128];      /* of the one chosen always to log in with the unit's password */
#endif
};

#ifndef CON_NG_NO_LDAP
static int no_own(struct web_save *s, const struct aaacfg *c, const char *why, char *err, size_t errlen)
{
	struct buf b = {0};
	aaacfg_clean(&b, c->own);
	snprintf(err, errlen, "%s cannot always log in with the unit's own password: %s", buf_str(&b), why);
	buf_free(&b);
	s->fail = 400;
	return -1;
}

/* What a setting to keep needs of the unit as it is now. */
static int put_own(struct put *p, char *err, size_t errlen)
{
	const struct aaacfg *c = &p->cfg;
	const struct user *u = store_find(p->s.ctx->store, c->own);
	const char *why = aaa_own_void(c->own, c->own_uid, u);
	if (why[0] != '\0')
		return no_own(&p->s, c, why, err, errlen);
	if (c->own[0] != '\0')
		snprintf(p->own_hash, sizeof p->own_hash, "%s", u->hash);
	return 0;
}
#endif

static int put_begin(struct web_save *s, char *err, size_t errlen)
{
	struct put *p = (struct put *)s;
#ifndef CON_NG_NO_LDAP
	if (put_own(p, err, errlen) != 0)
		return -1;
#endif
	if (!p->keep)
		return 0;
	/* a setting that cannot be read keeps nothing (old is then all zero) */
	struct aaacfg old;
	(void)aaacfg_load(aaa_path(s->ctx->aaa), &old, NULL, 0);
	if (aaacfg_pending(&old)) {
		aaacfg_wipe(&old);
		s->fail = 503;
		snprintf(err, errlen, "%s", AAACFG_PENDING);
		return -1;
	}
#ifndef CON_NG_NO_LDAP
	if (p->cfg.mode == AAA_LDAP && (!aaacfg_same_bind(&p->cfg, &old) || old.secret[0] == '\0')) {
		aaacfg_wipe(&old);
		s->fail = 400;
		snprintf(err, errlen, "%s", AAACFG_BIND);
		return -1;
	}
	if (old.mode == AAA_LDAP && p->cfg.mode != AAA_LDAP)
		aaacfg_wipe(&old); /* the one's password is not the other's secret */
#endif
	snprintf(p->cfg.secret, sizeof p->cfg.secret, "%s", old.secret);
	memcpy(p->cfg.sealed, old.sealed, sizeof p->cfg.sealed);
	p->cfg.lost = old.lost;
	aaacfg_wipe(&old);
	if (p->cfg.mode == AAA_OFF || p->cfg.tls || p->cfg.secret[0] != '\0')
		return 0;
	s->fail = 400;
	snprintf(err, errlen, "%s", AAACFG_NO_SECRET);
	return -1;
}

static int put_write(struct web_save *s, char *err, size_t errlen)
{
#ifndef CON_NG_NO_LDAP
	struct put *p = (struct put *)s;
	/* the factory password could stand there without the order to change it (a second's work: not the loop's) */
	if (p->own_hash[0] != '\0' && store_maybe_factory(s->ctx->store, p->own_hash))
		return no_own(s, &p->cfg, "it is the factory password", err, errlen);
#endif
	/* (a change of the form and a change of a value never cross: sealing.h) */
	int lock = safefile_lock(aaa_path(s->ctx->aaa), 20000, err, errlen);
	int rc = lock == -1 ? -1 : 0;
#ifndef CON_NG_NO_LDAP
	/* the setting is never in force with the CA of another */
	char ca[PATH_MAX], *was = NULL;
	bool unread = true;
	size_t n = 0;
	safefile_join(ca, sizeof ca, aaa_dir(s->ctx->aaa), AAA_CA_FILE);
	if (rc == 0 && p->ca != NULL) {
		was = aaacfg_read_ca(aaa_dir(s->ctx->aaa), &n, &unread);
		if (unread) { /* it could not be put back */
			snprintf(err, errlen, "%s cannot be read", ca);
			rc = -1;
		} else {
			rc = safefile_write(ca, p->ca, p->calen, 0600, 1, err, errlen);
		}
	}
#endif
	if (rc == 0)
		rc = aaacfg_save(aaa_path(s->ctx->aaa), &((struct put *)s)->cfg, err, errlen);
#ifndef CON_NG_NO_LDAP
	if (rc != 0 && was != NULL)
		(void)safefile_write(ca, was, n, 0600, 1, NULL, 0);
	else if (rc != 0 && !unread)
		(void)unlink(ca); /* there was none before */
	free(was);
#endif
	safefile_unlock(lock);
	return rc;
}

static void put_cas(struct buf *b, const struct gj *v)
{
	for (const struct gj *m = v != NULL ? v->child : NULL; m != NULL; m = m->next)
		if (strcmp(m->key, "cas") == 0)
			for (const struct gj *s = m->child; s != NULL; s = s->next)
				buf_addf(b, "%s%s", s->s, s->next != NULL ? "; " : "");
}

#ifndef CON_NG_NO_LDAP
#define HOW_LDAP(c) ((c)->mode != AAA_LDAP ? "" : (c)->ldap.starttls ? " (starttls)" : " (ldaps)")

/* The rest of the record of a setting that was kept, and what who saved it is told ("": nothing). */
static void put_said(struct buf *b, const struct put *p, char *warning, size_t len)
{
	const struct aaacfg *cfg = &p->cfg;
	struct gj *v = NULL;
	warning[0] = '\0';
	if (cfg->mode == AAA_LDAP && cfg->ldap.keys)
		buf_addf(b, "; the users' SSH keys too, kept for %d hours without a server", cfg->ldap.keep_hours);
	if (cfg->own[0] != '\0' && cfg->mode != AAA_OFF)
		buf_addf(b, "; %s always with the unit's own password", cfg->own);
	if (p->ca != NULL && p->tls != NULL && gj_parse(p->tls, strlen(p->tls), &v, NULL, 0) == 0) {
		buf_adds(b, "; the servers' CA ");
		put_cas(b, v);
	}
	gj_free(v);
	if (p->untested)
		buf_adds(b, "; saved without a test that went well");
	if (cfg->mode == AAA_LDAP && !p->in_force && !p->tested_self && strcmp(cfg->own, p->s.user) != 0)
		snprintf(warning, len, "your own password was not tested with this setting. If the directory refuses %s, it does not "
				       "work over the network. One administrator can always log in with the unit's own password: choose "
				       "one above", p->s.user);
}
#else
#define HOW_LDAP(c) ""
#endif

static void put_kept(struct web_save *s)
{
	struct put *p = (struct put *)s;
	const struct aaacfg *cfg = &p->cfg;
	struct buf b = {0};
	const char *more = NULL;
	aaa_saved(s->ctx->aaa, cfg);
	buf_addf(&b, "outside password check: %s%s ", aaacfg_name(cfg), cfg->tls ? " over TLS" : HOW_LDAP(cfg));
	for (int i = 0; i < cfg->nservers; i++)
		buf_addf(&b, "%s%s", i > 0 ? ", " : "", cfg->server[i]);
#ifndef CON_NG_NO_LDAP
	char warning[600];
	put_said(&b, p, warning, sizeof warning);
	more = warning;
#endif
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "%s", buf_str(&b));
	buf_free(&b);
	put_json(&s->reply, s->ctx, cfg, p->tls != NULL ? p->tls : NO_FILES, more);
}

static void put_free(struct web_save *s)
{
	struct put *p = (struct put *)s;
	aaacfg_wipe(&p->cfg);
	explicit_bzero(s->token, sizeof s->token);
	free(p->tls);
#ifndef CON_NG_NO_LDAP
	free(p->ca);
	explicit_bzero(p->own_hash, sizeof p->own_hash);
#endif
	free(p);
}

static const struct web_save_ops put_ops = {put_begin, put_write, put_kept, NULL, put_free, NULL};

static void put_save(struct web_call *c)
{
	struct job *j = c->arg;
	struct put *p = j->put;
	j->put = NULL;
	web_save(&p->s);
}

#ifndef CON_NG_NO_LDAP
#define UNTESTED_TEXT "In the last 10 minutes no test of this setting went well for an administrator of this unit, password included. " \
	"While a server answers, nobody may be able to log in with a password. Ways in are then: an SSH key on the unit, and the serial console."
#define TEST_HOLDS_S 600
#define ALL_SERVERS ((1u << AAA_MAX_SERVERS) - 1)

/* What a request has for a directory beside the setting. */
struct extra {
	struct gjd_str ca;
	struct gjd_bool untested;
};
#define EXTRA_FIELDS(x) {"ca", GJD_STR, &(x)->ca}, {"untested", GJD_BOOL, &(x)->untested}

static bool wants_ldap(const struct aaacfg_in *in)
{
	return in->mode.len == 4 && memcmp(in->mode.s, "ldap", 4) == 0;
}

static size_t trimmed(const char **s, size_t n)
{
	while (n > 0 && strchr(" \t\r\n", (*s)[0]) != NULL) {
		(*s)++;
		n--;
	}
	while (n > 0 && strchr(" \t\r\n", (*s)[n - 1]) != NULL)
		n--;
	return n;
}

/* Go's withLDAP: the request's setting for a directory made ready for aaacfg_check. *ca: the CA to use with
 * it (malloc'd), *sent: it came with the request. 0, or the status to answer with. */
static int ldap_ready(const struct aaa *a, struct aaacfg_in *in, const struct extra *x, char sum[65], char **ca, size_t *calen,
		      bool *sent, char *err, size_t errlen)
{
	bool unread;
	const char *s = x->ca.s, *old;
	*sent = false;
	*ca = NULL;
	*calen = 0;
	if (!in->ldap.set) {
		snprintf(err, errlen, "the directory's setting is missing");
		return 400;
	}
	*ca = aaacfg_read_ca(aaa_dir(a), calen, &unread);
	old = *ca != NULL ? *ca : "";
	const size_t n = trimmed(&s, x->ca.len), m = trimmed(&old, *calen);
	if (n > 0 && (n != m || memcmp(s, old, n) != 0)) {
		free(*ca);
		*sent = true;
		*calen = x->ca.len;
		if ((*ca = strdup(x->ca.s)) == NULL) {
			snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
			return 500;
		}
		if (strstr(*ca, "-----BEGIN CERTIFICATE-----") == NULL) { /* (the helper reads it whole) */
			snprintf(err, errlen, "the CA: no certificate in it (PEM, -----BEGIN CERTIFICATE-----)");
			return 400;
		}
	}
	if (*ca == NULL || *calen == 0) {
		snprintf(err, errlen, "the CA of the servers' certificates is needed (or the server's own certificate)");
		return 400;
	}
	aaacfg_ca_sum(*ca, *calen, sum);
	in->ca_sha256 = (struct gjd_str){true, sum, 64};
	gjd_wipe(&in->secret);
	in->secret = in->transport = (struct gjd_str){false, "", 0};
	return 0;
}

/* cfg, just checked, was given no password, and the kept one cannot be read. */
static int no_password(const struct aaacfg *cfg, char *err, size_t errlen)
{
	char why[300];
	if (cfg->mode != AAA_LDAP || cfg->secret[0] != '\0')
		return 0;
	aaacfg_lost_text(cfg, why, sizeof why);
	snprintf(err, errlen, "%s: enter it again", why);
	return 400;
}

/* Go's takeOwn: the page sends a name, and "" for nobody; without him the one there is stays. */
static int take_own(struct webd_ctx *ctx, const struct aaacfg_in *in, const struct aaacfg *old, struct aaacfg *c, char *err, size_t errlen)
{
	if (!in->own.set && c->mode == AAA_LDAP && old->mode != AAA_LDAP) {
		snprintf(err, errlen, "say who always logs in with the unit's own password: one administrator, or nobody");
		return 400;
	}
	if (!in->own.set) {
		memcpy(c->own, old->own, sizeof c->own);
		c->own_uid = old->own_uid;
		return 0;
	}
	const struct user *u = in->own_name.len > 0 ? store_find(ctx->store, c->own) : NULL;
	c->own_uid = u != NULL ? (int)u->uid : 0;
	if (in->own_name.len > 0 && u == NULL) {
		struct buf b = {0};
		aaacfg_clean(&b, in->own_name.s);
		snprintf(err, errlen, "%s cannot always log in with the unit's own password: the unit has no such user any more", buf_str(&b));
		buf_free(&b);
		return 400;
	}
	return 0;
}

/* The setting with this mark is the one in force, as far as logins go. */
static bool in_force(const struct aaa *a, const struct aaacfg *old, const char *mark)
{
	char was[80];
	size_t n;
	if (old->mode != AAA_LDAP || old->secret[0] == '\0')
		return false;
	char *ca = aaacfg_read_ca(aaa_dir(a), &n, NULL);
	ldapd_login_mark(old, ca != NULL ? ca : "", n, was);
	free(ca);
	return strcmp(was, mark) == 0;
}

/* Who was tested with it, and what follows for keeping p's setting. The CA goes to p, if it was sent. */
static void put_directory(struct put *p, struct job *j, const struct aaacfg *old, char **ca, size_t calen, bool sent, bool untested)
{
	struct webd_ctx *ctx = p->s.ctx;
	char mark[80];
	ldapd_login_mark(&p->cfg, *ca, calen, mark);
	p->in_force = in_force(ctx->aaa, old, mark);
	const bool tested = strcmp(ctx->ldap_tested.mark, mark) == 0 && web_mono_s(ctx) - ctx->ldap_tested.at < TEST_HOLDS_S;
	p->tested_self = tested && strcmp(ctx->ldap_tested.user, p->s.user) == 0;
	p->untested = !tested && !p->in_force;
	j->untested = p->untested && !untested;
	if (sent) {
		p->ca = *ca;
		p->calen = calen;
		*ca = NULL;
	}
}
#endif

/* The TLS files are described (and with a setting that uses them, found good): now the
 * setting is kept. If the browser has gone meanwhile, it is not. */
static void put_ready(void *arg, int rc, const char *text, size_t len)
{
	struct job *j = arg;
	(void)len;
	if (j->call == NULL) {
		job_free(j);
		return;
	}
	const struct aaacfg *cfg = &j->put->cfg;
	if (cfg->mode != AAA_OFF && cfg->tls && failed(j, rc, 400, text))
		return;
#ifndef CON_NG_NO_LDAP
	if (j->put->ca != NULL && failed(j, rc, 400, text))
		return;
	if (j->untested) {
		buf_adds(&j->reply, "{\"error\":");
		gj_quote(&j->reply, UNTESTED_TEXT, strlen(UNTESTED_TEXT));
		buf_adds(&j->reply, ",\"untested\":true}");
		j->json = true;
		finish(j, 409);
		return;
	}
#endif
	/* a setting without TLS does not depend on the files' description */
	if (rc == 0 && (j->put->tls = strdup(text)) == NULL) {
		finish_text(j, 500, safefile_errstr(ENOMEM));
		return;
	}
	web_resume(j->call, put_save);
	job_free(j);
}

static void put_aaa(struct web_call *c)
{
	struct aaa *a = c->ctx->aaa;
	struct aaacfg_in in;
	struct gjd_field f[NFIELDS];
	struct aaacfg old, cfg = {0};
	struct gj *doc = NULL;
	char err[4096] = "";
	aaacfg_fields(&in, f);
#ifndef CON_NG_NO_LDAP
	struct extra x = {{false, "", 0}, {0}};
	memcpy(f + AAACFG_NFIELDS, (const struct gjd_field[]){EXTRA_FIELDS(&x)}, 2 * sizeof *f);
	char *ca = NULL, sum[65];
	size_t calen = 0;
	bool sent = false, ldap = false, untested = false;
#endif
	int st = gjd_request(c->req->body, c->req->body_len, WEB_AAA_BODY_MAX, f, NFIELDS,
			     "aaa.Config", "Config", &doc, err, sizeof err);
	/* a setting that cannot be read keeps nothing (old is then all zero) */
	(void)aaacfg_load(aaa_path(a), &old, NULL, 0);
	bool keep = in.secret.len == 0;
#ifndef CON_NG_NO_LDAP
	if (st == 0 && wants_ldap(&in)) {
		ldap = true;
		keep = in.password.len == 0;
		if (!keep || !aaacfg_pending(&old))
			st = ldap_ready(a, &in, &x, sum, &ca, &calen, &sent, err, sizeof err);
	}
#endif
	if (st == 0 && keep && aaacfg_pending(&old)) { /* (it is there: nothing is taken for it) */
		snprintf(err, sizeof err, "%s", AAACFG_PENDING);
		st = 503;
	}
	if (st == 0 && aaacfg_check(&in, &old, &cfg, NULL, err, sizeof err) != 0)
		st = 400;
#ifndef CON_NG_NO_LDAP
	if (st == 0)
		st = no_password(&cfg, err, sizeof err);
	if (st == 0)
		st = take_own(c->ctx, &in, &old, &cfg, err, sizeof err);
	gjd_wipe(&in.password);
	untested = x.untested.v;
#endif
	gjd_wipe(&in.secret);
	gjd_free(f, NFIELDS);
	gj_free(doc);
	bool uses = cfg.mode != AAA_OFF && cfg.tls;
	struct put *p = NULL;
	if (st != 0) {
		web_fail(c, st, err);
	} else if ((p = calloc(1, sizeof *p)) == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
	} else {
		web_save_init(&p->s, &put_ops, c, WEB_SAVE_ADMIN);
		p->cfg = cfg;
		p->keep = keep;
		if (uses || any_files(a) || LDAP_PUT) {
			struct job *j = job_new(c);
			if (j != NULL) {
				j->put = p;
#ifndef CON_NG_NO_LDAP
				if (ldap)
					put_directory(p, j, &old, &ca, calen, sent, untested);
				const struct aaa_field look = {p->ca, p->calen};
				if (p->ca != NULL)
					wait_for(c, j, aaa_job(a, "look", &look, 1, put_ready, j));
				else
#endif
				wait_for(c, j, aaa_job(a, uses ? "load" : "info", NULL, 0, put_ready, j));
			} else {
				put_free(&p->s);
			}
		} else {
			web_save(&p->s);
		}
	}
	aaacfg_wipe(&old);
	aaacfg_wipe(&cfg);
#ifndef CON_NG_NO_LDAP
	free(ca);
#endif
}

/* ---- a test ---- */

#ifndef CON_NG_NO_LDAP
static void step(struct buf *b, const char *mark, const char *text)
{
	buf_addf(b, "%s{\"mark\":\"%s\",\"text\":", b->len > 0 ? "," : "", mark);
	gj_quote(b, text, strlen(text));
	buf_adds(b, "}");
}

/* Each line of text as a step; the mark is the line's first word, if mark is NULL. */
static void step_lines(struct buf *b, struct buf *text, const char *mark, const char *before)
{
	for (const char *s = buf_str(text), *e; (e = strchr(s, '\n')) != NULL; s = e + 1) {
		const char m[2] = {s[0] == '.' ? '\0' : s[0], '\0'};
		struct buf t = {0};
		buf_adds(&t, before);
		if (mark == NULL)
			s += 2;
		buf_add(&t, s, (size_t)(e - s));
		step(b, mark != NULL ? mark : m, buf_str(&t));
		buf_free(&t);
	}
}

/* Go's LDAP.Test, after the answer: every step. */
static void steps(struct buf *b, struct ldap_answer *a, const struct aaacfg *cfg)
{
	for (int i = 0; i < a->nservers; i++) {
		const struct ldap_heard *h = &a->heard[i];
		struct buf t = {0}, clean = {0};
		buf_addf(&t, "%s: %s%s", cfg->server[h->server], h->word == SW_SILENT ? "no answer: " : "",
			 h->word == SW_OK ? "the certificate is right, the search account was accepted" : h->text);
		aaacfg_clean(&clean, buf_str(&t));
		step(b, h->word == SW_OK ? "+" : "-", buf_str(&clean));
		buf_free(&t);
		buf_free(&clean);
	}
	step_lines(b, &a->steps, NULL, "");
	if (a->npeople == 0)
		return;
	const struct ldap_person *p = a->person;
	if (a->dn.len > 0) {
		struct buf t = {0};
		buf_addf(&t, "the entry: %s", buf_str(&a->dn));
		step(b, "", buf_str(&t));
		buf_free(&t);
	}
	if (!cfg->ldap.keys)
		return;
	for (int i = 0; i < p->nkeys; i++) {
		struct buf t = {0};
		buf_adds(&t, "SSH key that works: ");
		ldap_key_text(&t, p->keys[i]);
		step(b, "+", buf_str(&t));
		buf_free(&t);
	}
	step_lines(b, &a->refused, "-", "SSH key refused: ");
	if (a->kind == 'Y' && p->nkeys + p->nrefused == 0) { /* who is shut out or unknown is not asked about keys */
		char t[LDAPFIELD_MAX + 60];
		snprintf(t, sizeof t, "no SSH key seen in the field %s", cfg->ldap.key_field);
		step(b, "", t);
	}
}

#define NOT_ASKED "the directory could not be asked: "

static void ldap_tested(void *arg, const char *err, const char *text, size_t len)
{
	struct job *j = arg;
	struct webd_ctx *ctx = j->ctx;
	struct ldap_answer a = {0};
	if (err == NULL && ldapwire_answer(&a, (const uint8_t *)text, len, -1, &j->cfg, ALL_SERVERS) != 0)
		err = LDAPWIRE_BAD;
	if (err != NULL) {
		char t[300];
		snprintf(t, sizeof t, NOT_ASKED "%s", err);
		finish_text(j, 502, t);
		return;
	}
	const bool ok = a.kind == 'Y', reached = ok || a.kind == 'N';
	const struct user *u = store_lookup(ctx->store, j->ltest);
	const bool counts = ok && u != NULL && u->role == ROLE_ADMIN;
	struct buf b = {0}, st = {0};
	buf_addf(&b, "outside password check (LDAP) tested for %s: reached %s, accepted %s", buf_str(&j->who), reached ? "true" : "false",
		 ok ? "true" : "false");
	record_tested(j, buf_str(&b));
	buf_free(&b);
	if (counts) {
		snprintf(ctx->ldap_tested.mark, sizeof ctx->ldap_tested.mark, "%s", j->mark);
		snprintf(ctx->ldap_tested.user, sizeof ctx->ldap_tested.user, "%s", j->ltest);
		ctx->ldap_tested.at = web_mono_s(ctx);
	}
	if (ok) {
		struct aaacfg old;
		(void)aaacfg_load(aaa_path(ctx->aaa), &old, NULL, 0);
		if (in_force(ctx->aaa, &old, j->mark)) {
			/* the directory that decides here knows the password: only then is it a login that went well */
			limiter_success(ctx->limiter, j->ltest, j->addr);
			ldapd_retry(ldapside_d(ctx->ldap)); /* it works: nothing waits any more */
		}
		aaacfg_wipe(&old);
	}
	steps(&st, &a, &j->cfg);
	buf_addf(&j->reply, "{\"counts\":%s,\"drops\":%d,", counts ? "true" : "false", ldapd_would_drop(ldapside_d(ctx->ldap), &j->cfg));
	if (a.shake > 0)
		buf_addf(&j->reply, "\"handshake_ms\":%ld,", a.shake);
	buf_adds(&j->reply, "\"message\":");
	gj_quote(&j->reply, a.text, strlen(a.text));
	buf_addf(&j->reply, ",\"ok\":%s,\"reached\":%s,\"server\":", ok ? "true" : "false", reached ? "true" : "false");
	gj_quote(&j->reply, a.server, strlen(a.server));
	buf_addf(&j->reply, ",\"steps\":[%s]}", buf_str(&st));
	if (st.oom)
		j->reply.oom = true;
	buf_free(&st);
	ldap_answer_free(&a);
	finish(j, 200);
}

/* A test of a directory, with cfg and this CA. */
static void test_ldap(struct web_call *c, const struct aaacfg *cfg, const char *ca, size_t calen, const struct gjd_str *user, const struct gjd_str *pw)
{
	struct webd_ctx *ctx = c->ctx;
	char err[300] = "", text[400];
	struct buf q = {0};
	if (pw->len > 0 && !limiter_try(ctx->limiter, user->s, c->addr, web_mono_s(ctx))) {
		web_fail(c, 429, "Too many attempts. Wait half a minute.");
		return;
	}
	if (ldapwire_login(&q, cfg, ALL_SERVERS >> (AAA_MAX_SERVERS - cfg->nservers), user->s, pw->s, store_lookup(ctx->store, user->s) != NULL, true, ca, calen, err, sizeof err) != 0) {
		buf_free(&q);
		snprintf(text, sizeof text, NOT_ASKED "%s", err);
		web_fail(c, 502, text);
		return;
	}
	struct job *j = job_new(c);
	if (j != NULL) {
		j->cfg = *cfg;
		snprintf(j->ltest, sizeof j->ltest, "%s", user->s);
		ldapd_login_mark(cfg, ca, calen, j->mark);
		go_quote(&j->who, user->s, user->len);
		const int rc = aaa_ldap_test(ctx->aaa, &q, ldap_tested, j);
		if (rc == -2) {
			web_fail(c, 502, NOT_ASKED "another test is under way: try again in a moment");
			job_free(j);
		} else {
			wait_for(c, j, rc);
		}
	}
	buf_free(&q);
}

/* How the background stands, and what each user has from the directory. */
static void get_ldap(struct web_call *c)
{
	struct buf b = {0};
	if (c->ctx->ldap == NULL) {
		web_fail(c, 404, "this unit has no LDAP");
		return;
	}
	ldapd_state(ldapside_d(c->ctx->ldap), &b);
	web_json(c, 200, &b);
	buf_free(&b);
}

static void post_ldap(struct web_call *c)
{
	struct gjd_str what = {false, "", 0}, user = {false, "", 0};
	struct gjd_strs names = {0};
	struct gjd_field f[] = {{"do", GJD_STR, &what}, {"user", GJD_STR, &user}, {"names", GJD_STRS, &names}};
	struct gj *doc = NULL;
	char err[1024] = "";
	struct ldapd *d = ldapside_d(c->ctx->ldap);
	if (d == NULL) {
		web_fail(c, 404, "this unit has no LDAP");
		return;
	}
	int st = gjd_request(c->req->body, c->req->body_len, 16384, f, 3,
			     "struct { Do string \"json:\\\"do\\\"\"; User string \"json:\\\"user\\\"\"; Names []string "
			     "\"json:\\\"names\\\"\" }", "", &doc, err, sizeof err);
	if (st == 0 && strcmp(what.s, "fetch") == 0) {
		st = ldapd_fetch(d, user.s, err, sizeof err) != 0 ? 409 : 0;
	} else if (st == 0 && strcmp(what.s, "gone") == 0) {
		struct buf gone = {0};
		if (names.n == 0) {
			snprintf(err, sizeof err, "names: who is really gone");
			st = 400;
		} else if (ldapd_gone(d, names.v, names.n, &gone) > 0) {
			audit_record(c->ctx->audit, AUDIT_ADMIN, c->user, c->addr, "LDAP: they are really gone: %s", buf_str(&gone));
		}
		buf_free(&gone);
	} else if (st == 0 && strcmp(what.s, "forget") == 0) {
		if (ldapd_forget(d, user.s, err, sizeof err) != 0)
			st = 409;
		else
			audit_record(c->ctx->audit, AUDIT_ADMIN, c->user, c->addr, "LDAP: what was known of %s is forgotten", user.s);
	} else if (st == 0) {
		snprintf(err, sizeof err, "do: fetch, gone or forget");
		st = 400;
	}
	gjd_free(f, 3);
	gj_free(doc);
	if (st != 0)
		web_fail(c, st, err);
	else
		get_ldap(c);
}
#endif

/* handshake_ms and warning are the C port's own, and only there when there is something to say. */
static void test_reply(struct buf *b, const struct aaa_result *r, const struct aaacfg *cfg)
{
	char warning[400];
	buf_adds(b, "{");
	if (r->shake > 0)
		buf_addf(b, "\"handshake_ms\":%ld,", r->shake);
	buf_adds(b, "\"message\":");
	gj_quote(b, r->message, strlen(r->message));
	buf_addf(b, ",\"ok\":%s,\"reached\":%s,\"server\":", r->ok ? "true" : "false",
		 r->reached ? "true" : "false");
	gj_quote(b, r->server, strlen(r->server));
	if (aaacfg_left_out(cfg, r->shake, warning, sizeof warning)) {
		buf_adds(b, ",\"warning\":");
		gj_quote(b, warning, strlen(warning));
	}
	buf_adds(b, "}");
}

static void tested(void *arg, const struct aaa_result *r)
{
	struct job *j = arg;
	if (r->unusable) {
		finish_text(j, j->given ? 400 : 500, r->message);
		return;
	}
	struct buf b = {0};
	buf_addf(&b, "outside password check tested for %s: reached %s, accepted %s", buf_str(&j->who),
		 r->reached ? "true" : "false", r->ok ? "true" : "false");
	record_tested(j, buf_str(&b));
	buf_free(&b);
	test_reply(&j->reply, r, &j->cfg);
	finish(j, 200);
}

static void test_aaa(struct web_call *c)
{
	struct aaa *a = c->ctx->aaa;
	struct gjd_str user = {false, "", 0}, pw = {false, "", 0};
	struct aaacfg_in in;
	struct gjd_field cf[NFIELDS];
	aaacfg_fields(&in, cf);
#ifndef CON_NG_NO_LDAP
	struct extra x = {{false, "", 0}, {0}};
	memcpy(cf + AAACFG_NFIELDS, (const struct gjd_field[]){EXTRA_FIELDS(&x)}, 2 * sizeof *cf);
	char *ca = NULL, sum[65];
	size_t calen = 0;
	bool sent;
#endif
	struct gjd_obj config = {.fields = cf, .n = NFIELDS, .gotype = "aaa.Config"};
	struct gjd_field f[] = {{"user", GJD_STR, &user}, {"password", GJD_STR, &pw},
				{"config", GJD_POBJ, &config}};
	struct aaacfg kept = {0}, cfg = {0};
	struct gj *doc = NULL;
	char err[PATH_MAX + 1024] = "";
	bool mode_given = true;
	int st = gjd_request(c->req->body, c->req->body_len, WEB_AAA_BODY_MAX, f, 3,
			     "struct { User string \"json:\\\"user\\\"\"; Password string "
			     "\"json:\\\"password\\\"\"; Config *aaa.Config \"json:\\\"config\\\"\" }",
			     "", &doc, err, sizeof err);
	if (st == 0 && aaacfg_load(aaa_path(a), &kept, err, sizeof err) != 0)
		st = !aaacfg_pending(&kept) ? 500 : config.set && SECRET_OF(&in)->len > 0 ? 0 : 503;
#ifndef CON_NG_NO_LDAP
	if (st == 0 && config.set && wants_ldap(&in))
		st = ldap_ready(a, &in, &x, sum, &ca, &calen, &sent, err, sizeof err);
	else if (st == 0 && !config.set && kept.mode == AAA_LDAP)
		ca = aaacfg_read_ca(aaa_dir(a), &calen, NULL);
#endif
	if (st == 0 && !config.set)
		cfg = kept;
	else if (st == 0 && aaacfg_check(&in, &kept, &cfg, &mode_given, err, sizeof err) != 0)
		st = 400;
	if (st == 0 && cfg.mode == AAA_OFF && mode_given) {
		snprintf(err, sizeof err, "no outside password check is set");
		st = 400;
	}
	if (st == 0 && (user.len > AAA_FIELD_MAX || pw.len > AAA_FIELD_MAX || gjd_has_nul(&user) ||
			gjd_has_nul(&pw))) {
		/* nobody's name and password; never sent (the C port's own) */
		snprintf(err, sizeof err, "a user name or password no login can have");
		st = 400;
	}
	struct job *j = NULL;
#ifndef CON_NG_NO_LDAP
	if (st == 0)
		st = no_password(&cfg, err, sizeof err);
	if (st == 0 && cfg.mode == AAA_LDAP)
		test_ldap(c, &cfg, ca != NULL ? ca : "", calen, &user, &pw);
	else
#endif
	if (st != 0)
		web_fail(c, st, err);
	else if ((j = job_new(c)) != NULL) {
		j->cfg = cfg;
		j->given = config.set;
		go_quote(&j->who, user.s, user.len);
		if (cfg.mode == AAA_OFF) { /* Go's Check of a setting without a mode */
			const struct aaa_result r = {.server = "", .message = "no outside password check is set"};
			struct buf b = {0};
			buf_addf(&b, "outside password check tested for %s: reached false, accepted false",
				 buf_str(&j->who));
			record_tested(j, buf_str(&b));
			buf_free(&b);
			test_reply(&j->reply, &r, &cfg);
			web_json(c, 200, &j->reply);
			job_free(j);
		} else {
			wait_for(c, j, aaa_test(a, &cfg, user.s, pw.s, tested, j));
		}
	}
	gjd_wipe(&pw);
	gjd_wipe(&in.secret);
#ifndef CON_NG_NO_LDAP
	gjd_wipe(&in.password);
	free(ca);
#endif
	gjd_free(f, 3);
	gj_free(doc);
	aaacfg_wipe(&kept);
	aaacfg_wipe(&cfg);
}

/* ---- the certificates ---- */

/* The string member name of the object v ("" when it is not there). */
static const char *member(const struct gj *v, const char *name)
{
	for (const struct gj *m = v != NULL ? v->child : NULL; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0 && m->type == GJ_STRING)
			return m->s;
	return "";
}

static void requested(void *arg, int rc, const char *text, size_t len)
{
	struct job *j = arg;
	if (failed(j, rc, 500, text))
		return;
	record_changed(j, "outside password check: a new key and certificate request for TLS (the "
		  "certificate in use stays until the new one is given)");
	buf_add(&j->reply, text, len);
	finish(j, 200);
}

/* Go's unitAddrs: the unit's own addresses (for the SAN of its certificate request). */
static int unit_addrs(struct webd_ctx *ctx, char out[MAX_ADDRS][INET6_ADDRSTRLEN])
{
	int (*get)(struct ifaddrs **) = ctx->ifaddrs_get != NULL ? ctx->ifaddrs_get : getifaddrs;
	void (*put)(struct ifaddrs *) = ctx->ifaddrs_free != NULL ? ctx->ifaddrs_free : freeifaddrs;
	struct ifaddrs *all = NULL;
	int n = 0;
	if (get(&all) != 0)
		return 0;
	for (const struct ifaddrs *i = all; i != NULL && n < MAX_ADDRS; i = i->ifa_next) {
		if (i->ifa_addr == NULL)
			continue;
		if (i->ifa_addr->sa_family == AF_INET) {
			const struct sockaddr_in *s = (const void *)i->ifa_addr;
			uint32_t a = ntohl(s->sin_addr.s_addr);
			if (a >> 24 != 127 && a >> 16 != 0xa9fe)
				inet_ntop(AF_INET, &s->sin_addr, out[n++], INET6_ADDRSTRLEN);
		} else if (i->ifa_addr->sa_family == AF_INET6) {
			const struct sockaddr_in6 *s = (const void *)i->ifa_addr;
			if (!IN6_IS_ADDR_LOOPBACK(&s->sin6_addr) && !IN6_IS_ADDR_LINKLOCAL(&s->sin6_addr))
				inet_ntop(AF_INET6, &s->sin6_addr, out[n++], INET6_ADDRSTRLEN);
		}
	}
	if (all != NULL)
		put(all);
	return n;
}

static void post_request(struct web_call *c)
{
	char host[HOST_NAME_MAX + 1], ip[MAX_ADDRS][INET6_ADDRSTRLEN];
	struct aaa_field f[1 + MAX_ADDRS];
	const char *h = web_host_name(c->ctx, host);
	int n = unit_addrs(c->ctx, ip);
	f[0] = (struct aaa_field){h, strlen(h)};
	for (int i = 0; i < n; i++)
		f[1 + i] = (struct aaa_field){ip[i], strlen(ip[i])};
	struct job *j = job_new(c);
	if (j != NULL)
		wait_for(c, j, aaa_job(c->ctx->aaa, "request", f, 1 + n, requested, j));
}

static void cert_set(void *arg, int rc, const char *text, size_t len)
{
	struct job *j = arg;
	if (failed(j, rc, 400, text))
		return;
	struct gj *v = NULL;
	if (gj_parse(text, len, &v, NULL, 0) != 0)
		v = NULL;
	const struct gj *tls = NULL;
	for (const struct gj *m = v != NULL ? v->child : NULL; m != NULL; m = m->next)
		if (strcmp(m->key, "tls") == 0)
			tls = m;
	struct buf b = {0};
	buf_addf(&b, "outside password check: the unit's TLS certificate %s, to %s", member(tls, "cert"),
		 member(tls, "expires"));
	record_changed(j, buf_str(&b));
	buf_free(&b);
	gj_free(v);
	buf_add(&j->reply, text, len);
	finish(j, 200);
}

static void ca_set(void *arg, int rc, const char *text, size_t len)
{
	struct job *j = arg;
	if (failed(j, rc, 400, text))
		return;
	struct gj *v = NULL;
	if (gj_parse(text, len, &v, NULL, 0) != 0)
		v = NULL;
	struct buf b = {0};
	buf_adds(&b, "outside password check: the servers' CA ");
	put_cas(&b, v);
	record_changed(j, buf_str(&b));
	buf_free(&b);
	gj_free(v);
	buf_add(&j->reply, text, len);
	finish(j, 200);
}

/* A decoded string's bytes for the helper: U+0000 as a NUL (in place). */
static struct aaa_field bytes_of(const struct gjd_str *s)
{
	char *p = (char *)(uintptr_t)s->s;
	return (struct aaa_field){p, s->len == 0 ? 0 : aaacfg_bytes(p, p)};
}

static void put_cert(struct web_call *c)
{
	struct gjd_str cert = {false, "", 0}, key = {false, "", 0};
	struct gjd_field f[] = {{"cert", GJD_STR, &cert}, {"key", GJD_STR, &key}};
	struct gj *doc = NULL;
	char err[4096] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_AAA_PEM_MAX, f, 2,
			     "struct { Cert string \"json:\\\"cert\\\"\"; Key string "
			     "\"json:\\\"key\\\"\" }",
			     "", &doc, err, sizeof err);
	struct job *j = NULL;
	if (st != 0)
		web_fail(c, st, err);
	else if ((j = job_new(c)) != NULL) {
		const struct aaa_field in[] = {bytes_of(&cert), bytes_of(&key)};
		wait_for(c, j, aaa_job(c->ctx->aaa, "cert", in, 2, cert_set, j));
	}
	gjd_wipe(&key);
	gjd_wipe(&cert); /* a key pasted into the wrong field */
	gj_free(doc);
}

static void put_ca(struct web_call *c)
{
	struct gjd_str ca = {false, "", 0};
	struct gjd_field f[] = {{"ca", GJD_STR, &ca}};
	struct gj *doc = NULL;
	char err[4096] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_AAA_PEM_MAX, f, 1,
			     "struct { CA string \"json:\\\"ca\\\"\" }", "", &doc, err, sizeof err);
	struct job *j = NULL;
#ifndef CON_NG_NO_LDAP
	struct aaacfg old;
	(void)aaacfg_load(aaa_path(c->ctx->aaa), &old, NULL, 0);
	if (st == 0 && old.mode == AAA_LDAP) {
		snprintf(err, sizeof err, "with LDAP the CA is saved with the rest of the setting");
		st = 409;
	}
	aaacfg_wipe(&old);
#endif
	if (st != 0)
		web_fail(c, st, err);
	else if ((j = job_new(c)) != NULL) {
		const struct aaa_field in[] = {bytes_of(&ca)};
		wait_for(c, j, aaa_job(c->ctx->aaa, "ca", in, 1, ca_set, j));
	}
	gj_free(doc);
}

const struct web_route web_aaa_routes[] = {
	{"GET", "/api/aaa", WRAP_ADMIN, false, 0, get_aaa, 0},
	{"PUT", "/api/aaa", WRAP_ADMIN, false, WEB_AAA_ROUTE_MAX, put_aaa, 0},
	{"POST", "/api/aaa/test", WRAP_ADMIN, false, WEB_AAA_ROUTE_MAX, test_aaa, 0},
#ifndef CON_NG_NO_LDAP
	{"GET", "/api/aaa/ldap", WRAP_ADMIN, false, 0, get_ldap, 0},
	{"POST", "/api/aaa/ldap", WRAP_ADMIN, false, 65536, post_ldap, 0},
#endif
	{"POST", "/api/aaa/request", WRAP_ADMIN, false, 0, post_request, 0},
	{"PUT", "/api/aaa/cert", WRAP_ADMIN, false, WEB_AAA_PEM_ROUTE_MAX, put_cert, 0},
	{"PUT", "/api/aaa/ca", WRAP_ADMIN, false, WEB_AAA_PEM_ROUTE_MAX, put_ca, 0},
};
const int web_aaa_nroutes = (int)(sizeof web_aaa_routes / sizeof web_aaa_routes[0]);
