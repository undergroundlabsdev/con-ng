/* SPDX-License-Identifier: GPL-2.0-only */
/* aaacfg: see aaacfg.h. The model is console/internal/aaa/checker.go and web/aaa.go's
 * aaaJSON. */
#include "aaacfg.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "safefile.h"
#include "sha256.h"

/* The most of aaa.json that is read (Go: 16 MiB; the file is under 2 KiB). */
#define READ_MAX ((size_t)256 << 10)

static int fail(char *err, size_t errlen, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* fail with one %s: s as Go's %q. */
static int fail_q(char *err, size_t errlen, const char *fmt, const struct gjd_str *s)
	__attribute__((format(printf, 3, 0)));
static int fail_q(char *err, size_t errlen, const char *fmt, const struct gjd_str *s)
{
	struct buf q = {0};
	go_quote(&q, s->s, s->len);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
	fail(err, errlen, fmt, buf_str(&q));
#pragma GCC diagnostic pop
	buf_free(&q);
	return -1;
}

void aaacfg_fields(struct aaacfg_in *in, struct gjd_field f[AAACFG_NFIELDS])
{
	const struct gjd_str none = {false, "", 0};
	memset(in, 0, sizeof *in);
	in->mode = in->secret = in->transport = in->server_name = none;
	f[0] = (struct gjd_field){"mode", GJD_STR, &in->mode};
	f[1] = (struct gjd_field){"servers", GJD_STRS, &in->servers};
	f[2] = (struct gjd_field){"secret", GJD_STR, &in->secret};
	f[3] = (struct gjd_field){"timeout_s", GJD_INT, &in->timeout_s};
	f[4] = (struct gjd_field){"transport", GJD_STR, &in->transport};
	f[5] = (struct gjd_field){"server_name", GJD_STR, &in->server_name};
	f[6] = (struct gjd_field){"ma_optional", GJD_BOOL, &in->ma_optional};
#ifndef CON_NG_NO_LDAP
	in->kind = in->encryption = in->account = in->password = in->password_sealed = in->ca_sha256 = none;
	in->base = in->filter = in->group = in->key_field = in->own_name = none;
	const struct gjd_field l[] = {
		{"kind", GJD_STR, &in->kind}, {"encryption", GJD_STR, &in->encryption}, {"account", GJD_STR, &in->account},
		{"password", GJD_STR, &in->password}, {"password_sealed", GJD_STR, &in->password_sealed},
		{"ca_sha256", GJD_STR, &in->ca_sha256}, {"base", GJD_STR, &in->base}, {"filter", GJD_STR, &in->filter},
		{"group", GJD_STR, &in->group}, {"keys", GJD_BOOL, &in->keys}, {"key_field", GJD_STR, &in->key_field},
		{"keep_hours", GJD_INT, &in->keep_hours}};
	const struct gjd_field o[] = {{"name", GJD_STR, &in->own_name}, {"uid", GJD_INT, &in->own_uid}};
	memcpy(in->ldap_f, l, sizeof l);
	memcpy(in->own_f, o, sizeof o);
	in->ldap = (struct gjd_obj){.fields = in->ldap_f, .n = 12, .gotype = "aaa.LDAPConfig"};
	in->own = (struct gjd_obj){.fields = in->own_f, .n = 2, .gotype = "aaa.Own"};
	f[7] = (struct gjd_field){"ldap", GJD_POBJ, &in->ldap};
	f[8] = (struct gjd_field){"own", GJD_POBJ, &in->own};
#endif
}

static bool is(const struct gjd_str *s, const char *want)
{
	return s->len == strlen(want) && memcmp(s->s, want, s->len) == 0;
}

/* The fields as they are, those that fit (what Go keeps with the mode "off"). */
static void keep_fields(const struct aaacfg_in *in, struct aaacfg *c)
{
	c->servers_null = !in->servers.set;
	for (int i = 0; i < in->servers.n && c->nservers < AAA_MAX_SERVERS; i++)
		if (strlen(in->servers.v[i]) <= AAA_SERVER_MAX)
			strcpy(c->server[c->nservers++], in->servers.v[i]);
	if (c->secret[0] == '\0' && in->secret.len < sizeof c->secret)
		memcpy(c->secret, in->secret.s, in->secret.len + 1);
	c->timeout_s = in->timeout_s.v;
	c->tls = is(&in->transport, "tls");
	if (in->server_name.len < sizeof c->server_name)
		memcpy(c->server_name, in->server_name.s, in->server_name.len + 1);
	c->ma_optional = in->ma_optional.v;
}

#ifndef CON_NG_NO_LDAP
/* s for ldapcfg_check, whose texts are C's: with a NUL inside it is as with a line's end. */
static const char *whole(const struct gjd_str *s)
{
	return gjd_has_nul(s) ? "\n" : s->s;
}

/* Go's LDAPConfig.Validate, and the fields into c. lost: the password is there, but cannot be read. */
static int check_ldap(const struct aaacfg_in *in, const struct gjd_str *secret, bool lost, struct aaacfg *c, char *err, size_t errlen)
{
	char why[LDAP_ERR_MAX], many[LDAPCFG_PASS_MAX + 2];
	size_t n = lost ? 1 : gjd_go_len(secret);
	snprintf(many, sizeof many, "%*s", (int)(n > LDAPCFG_PASS_MAX ? LDAPCFG_PASS_MAX + 1 : n), "");
	const struct ldapcfg l = {.kind = in->kind.s, .encryption = in->encryption.s, .account = whole(&in->account),
				  .password = many, .base = whole(&in->base), .filter = whole(&in->filter), .group = whole(&in->group),
				  .key_field = whole(&in->key_field), .keys = in->keys.v, .keep_hours = in->keep_hours.v};
	if (in->secret.len > 0 || in->transport.len > 0)
		return fail(err, errlen, "the shared secret and the transport are RADIUS's and TACACS+'s");
	if (ldapcfg_check(&l, why) != 0)
		return fail(err, errlen, "%s", why);
	struct aaaldap *d = &c->ldap;
	strcpy(d->kind, l.kind); /* (each fits: just checked) */
	d->starttls = is(&in->encryption, "starttls");
	d->keys = l.keys;
	d->keep_hours = l.keep_hours;
	strcpy(d->account, l.account);
	strcpy(d->base, l.base);
	strcpy(d->filter, l.filter);
	strcpy(d->group, l.group);
	strcpy(d->key_field, l.key_field);
	snprintf(d->ca, sizeof d->ca, "%s", in->ca_sha256.s);
	return 0;
}

static void keep_own(const struct aaacfg_in *in, struct aaacfg *c)
{
	if (in->own.set && in->own_name.len < sizeof c->own && !gjd_has_nul(&in->own_name))
		strcpy(c->own, in->own_name.s);
	c->own_uid = in->own_uid.v;
}

void aaacfg_ca_sum(const char *ca, size_t len, char out[65])
{
	out[0] = '\0';
	if (len > 0)
		sha256_hex(ca, len, out);
}

bool aaacfg_same_ca(const struct aaacfg *c, const char *ca, size_t len)
{
	char sum[65];
	aaacfg_ca_sum(ca, len, sum);
	return strcmp(sum, c->ldap.ca) == 0;
}

void aaacfg_besides(struct aaacfg *c, const char *ca, size_t len)
{
	if (c->mode != AAA_LDAP || (c->secret[0] == '\0' && c->sealed[0] == '\0') || aaacfg_same_ca(c, ca, len))
		return;
	if (c->secret[0] != '\0')
		strcpy(c->sealed, "-"); /* as one that does not open: there is one, but not for this CA */
	explicit_bzero(c->secret, sizeof c->secret);
	c->lost = SEALING_OTHER_KEY;
	c->other_ca = true;
}

char *aaacfg_read_ca(const char *dir, size_t *len, bool *unread)
{
	char path[4400], *ca = NULL;
	struct stat st;
	safefile_join(path, sizeof path, dir, AAA_CA_FILE);
	*len = 0;
	bool bad = safefile_read(path, READ_MAX, &ca, len, NULL, 0) != 0 && !(lstat(path, &st) != 0 && errno == ENOENT);
	if (unread != NULL)
		*unread = bad;
	return ca;
}

bool aaacfg_same_bind(const struct aaacfg *c, const struct aaacfg *old)
{
	bool same = old->mode == AAA_LDAP && c->mode == AAA_LDAP && c->ldap.starttls == old->ldap.starttls &&
		    c->nservers == old->nservers && strcmp(c->server_name, old->server_name) == 0 &&
		    strcmp(c->ldap.account, old->ldap.account) == 0 && strcmp(c->ldap.ca, old->ldap.ca) == 0;
	for (int i = 0; same && i < c->nservers; i++)
		same = strcmp(c->server[i], old->server[i]) == 0;
	return same;
}
#endif

void aaacfg_lost_text(const struct aaacfg *c, char *out, size_t outlen)
{
	const char *what = "shared secret of the login servers", *why = sealing_text(c->lost);
#ifndef CON_NG_NO_LDAP
	if (c->mode == AAA_LDAP)
		what = "password of the search account";
	if (c->other_ca)
		why = "it was entered for another CA of the servers";
#endif
	snprintf(out, outlen, "the saved %s cannot be read (%s)", what, why);
}

int aaacfg_check(const struct aaacfg_in *in, const struct aaacfg *keep, struct aaacfg *c,
		 bool *given, char *err, size_t errlen)
{
	memset(c, 0, sizeof *c);
	if (given != NULL)
		*given = in->mode.len > 0;
	const struct gjd_str *secret = &in->secret;
	struct gjd_str old = {false, "", 0};
	bool ldap = false;
#ifndef CON_NG_NO_LDAP
	ldap = in->ldap.set && is(&in->mode, "ldap");
	if (ldap)
		secret = &in->password;
	if (keep != NULL && (keep->mode == AAA_LDAP) != ldap)
		keep = NULL; /* the one's password is not the other's secret */
	keep_own(in, c);
#endif
	if (secret->len == 0 && keep != NULL) {
		old.s = keep->secret;
		old.len = strlen(keep->secret);
		secret = &old;
	}
	if (is(&in->mode, "tacacs"))
		c->mode = AAA_TACACS;
	else if (is(&in->mode, "radius"))
		c->mode = AAA_RADIUS;
	else if (ldap)
		c->mode = AAA_LDAP;
	else if (!is(&in->mode, "") && !is(&in->mode, "off"))
		return fail_q(err, errlen, "unknown mode %s (off, tacacs, radius)", &in->mode);
	if (c->mode != AAA_OFF) {
		if (in->servers.n < 1 || in->servers.n > AAA_MAX_SERVERS)
			return fail(err, errlen, "1 to %d servers", AAA_MAX_SERVERS);
		for (int i = 0; i < in->servers.n; i++) {
			const char *s = in->servers.v[i], *port;
			char host[AAA_SERVER_MAX + 1];
			struct gjd_str q = {true, s, strlen(s)};
			if (q.len > AAA_SERVER_MAX || !aaa_split(s, host, &port) ||
			    host[0] == '\0' || port[0] == '\0' || strpbrk(s, " \t\r\n") != NULL ||
			    gjd_has_nul(&q))
				return fail_q(err, errlen, "server %s: an address or name with its port, "
							   "such as 10.0.0.9:49", &q);
		}
		if (ldap) {
#ifndef CON_NG_NO_LDAP
			const bool lost = secret->len == 0 && keep != NULL && keep->sealed[0] != '\0';
			if (check_ldap(in, secret, lost, c, err, errlen) != 0)
				return -1;
#endif
		} else if (is(&in->transport, "")) {
			if (secret->len == 0 || gjd_go_len(secret) > AAA_SECRET_MAX ||
			    strpbrk(secret->s, "\r\n") != NULL)
				return fail(err, errlen, "%s", AAACFG_NO_SECRET);
		} else if (is(&in->transport, "tls")) {
			if (in->ma_optional.v)
				return fail(err, errlen, "over TLS no Message-Authenticator is "
							 "required anyway");
		} else {
			return fail_q(err, errlen, "unknown transport %s (classic, or tls)", &in->transport);
		}
		if (in->ma_optional.v && c->mode != AAA_RADIUS)
			return fail(err, errlen, "the Message-Authenticator is RADIUS's");
		if (in->server_name.len > AAA_NAME_MAX || gjd_has_nul(&in->server_name) ||
		    strpbrk(in->server_name.s, " \t\r\n/") != NULL)
			return fail_q(err, errlen, "the server name %s: a DNS name or an address",
				      &in->server_name);
		if (in->timeout_s.v < 0 || in->timeout_s.v > 10)
			return fail(err, errlen,
				    "the time to wait for a server: 1 to 10 seconds (0: 3)");
	}
	if (secret->len < sizeof c->secret)
		memcpy(c->secret, secret->s, secret->len + 1);
	if (secret->len == 0 && keep != NULL) { /* one that cannot be read is kept too, not taken for none */
		memcpy(c->sealed, keep->sealed, sizeof c->sealed);
		c->lost = keep->lost;
	}
	keep_fields(in, c);
#ifndef CON_NG_NO_LDAP
	/* it goes only to whom it was entered for, so that nobody can have it sent to a server of his own */
	if (ldap && keep != NULL && in->password.len == 0 && !aaacfg_same_bind(c, keep))
		return fail(err, errlen, AAACFG_BIND);
#endif
	return 0;
}

const char *aaacfg_name(const struct aaacfg *c)
{
	return c->mode == AAA_TACACS ? "TACACS+" : c->mode == AAA_RADIUS ? "RADIUS" : c->mode == AAA_LDAP ? "LDAP" : "none";
}

int aaacfg_timeout(const struct aaacfg *c)
{
	return c->timeout_s <= 0 ? 3 : c->timeout_s;
}

static const char *mode_word(const struct aaacfg *c)
{
	return c->mode == AAA_TACACS ? "tacacs" : c->mode == AAA_RADIUS ? "radius" : c->mode == AAA_LDAP ? "ldap" : "off";
}

/* ---- the sealed secret ---- */

#define BIND_MAX (AAA_MAX_SERVERS * (AAA_SERVER_MAX + 2))

/* What a sealed secret is and belongs to: Go's Config.bind, or its ldapBind. With another server it does
 * not open. */
#define BIND_MAX_N 5
struct belongs {
	const char *kind, *bind[BIND_MAX_N + 1];
	struct buf servers;
};

/* A setting is read at each login: con-key is asked once for each sealed secret, and its answer kept,
 * a refusal too for as long as the unit has the key it was asked with. The service's main loop never
 * waits for con-key: there a thread asks, one at a time, and until it has the answer the secret is one
 * that nobody knows (SEALING_FAILED). */
struct question {
	char *of;       /* the sealed text and what it is bound to */
	const char *kind;
	char *sealed, *bind[BIND_MAX_N + 1];
	struct stat key;
};
static struct {
	pthread_mutex_t lock;
	char *of, *text; /* the last one answered; text NULL: refused, why */
	enum sealing_why why;
	struct stat key;
	bool asking;     /* a thread is */
	bool has_loop;
	pthread_t loop;
} opened = {.lock = PTHREAD_MUTEX_INITIALIZER};

void aaacfg_on_loop(bool yes)
{
	pthread_mutex_lock(&opened.lock);
	opened.has_loop = yes;
	opened.loop = pthread_self();
	pthread_mutex_unlock(&opened.lock);
}

static bool same_key(const struct stat *a, const struct stat *b)
{
	return a->st_ino == b->st_ino && a->st_dev == b->st_dev && a->st_size == b->st_size &&
	       a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static void question_free(struct question *q)
{
	free(q->of);
	free(q->sealed);
	for (int i = 0; i < BIND_MAX_N; i++)
		free(q->bind[i]);
	free(q);
}

static struct question *question_new(const struct belongs *to, const char *sealed)
{
	struct question *q = calloc(1, sizeof *q);
	if (q == NULL)
		return NULL;
	struct buf of = {0};
	bool ok = (q->sealed = strdup(sealed)) != NULL;
	q->kind = to->kind;
	buf_addf(&of, "%s\n%s", sealed, to->kind);
	for (int i = 0; to->bind[i] != NULL; i++) {
		ok &= (q->bind[i] = strdup(to->bind[i])) != NULL;
		buf_addf(&of, "\n%s", to->bind[i]);
	}
	ok &= !of.oom;
	q->of = of.p;
	if (ok)
		return q;
	question_free(q);
	return NULL;
}

/* The answer to q, kept in the place of the one before it. */
static void remember(struct question *q, const char *text, enum sealing_why why)
{
	char *keep = text != NULL ? strdup(text) : NULL;
	if (text != NULL ? keep == NULL : why == SEALING_FAILED || why == SEALING_NO_KEY)
		return;
	pthread_mutex_lock(&opened.lock);
	if (opened.text != NULL)
		explicit_bzero(opened.text, strlen(opened.text));
	free(opened.text);
	free(opened.of);
	opened.of = q->of;
	q->of = NULL;
	opened.text = keep;
	opened.why = why;
	opened.key = q->key;
	pthread_mutex_unlock(&opened.lock);
}

/* con-key asked, and its answer kept: the secret, as gojson's text (malloc'd); NULL, and *why. */
static char *ask_key(struct question *q, enum sealing_why *why)
{
	struct sealing sl = {0};
	size_t len;
	char *out = NULL, *b = sealing_open(&sl, q->kind, (const char *const *)q->bind, q->sealed, &len, why);
	sealing_end(&sl);
	if (b != NULL && (out = malloc(2 * len + 1)) != NULL) { /* (a NUL is C0 80 there) */
		size_t n = 0;
		for (size_t i = 0; i < len; i++) {
			if (b[i] == '\0')
				out[n++] = (char)0xc0;
			out[n++] = b[i] == '\0' ? (char)0x80 : b[i];
		}
		out[n] = '\0';
	}
	if (b != NULL)
		explicit_bzero(b, len);
	free(b);
	if (out == NULL && *why == SEALING_OK)
		*why = SEALING_FAILED;
	remember(q, out, *why);
	return out;
}

static void *ask_thread(void *arg)
{
	enum sealing_why why;
	char *t = ask_key(arg, &why);
	if (t != NULL)
		explicit_bzero(t, strlen(t));
	free(t);
	question_free(arg);
	pthread_mutex_lock(&opened.lock);
	opened.asking = false;
	pthread_mutex_unlock(&opened.lock);
	return NULL;
}

/* q (taken) asked by a thread of its own, if none is at it. */
static void ask_later(struct question *q)
{
	pthread_attr_t at;
	pthread_t th;
	sigset_t all, old;
	pthread_mutex_lock(&opened.lock);
	bool mine = !opened.asking;
	opened.asking = true;
	pthread_mutex_unlock(&opened.lock);
	if (!mine) {
		question_free(q);
		return;
	}
	int rc = pthread_attr_init(&at);
	if (rc == 0) {
		(void)pthread_attr_setstacksize(&at, 64 * 1024);
		(void)pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
		sigfillset(&all); /* the signals are the loop's */
		pthread_sigmask(SIG_SETMASK, &all, &old);
		rc = pthread_create(&th, &at, ask_thread, q);
		pthread_sigmask(SIG_SETMASK, &old, NULL);
		pthread_attr_destroy(&at);
	}
	if (rc != 0) {
		question_free(q);
		pthread_mutex_lock(&opened.lock);
		opened.asking = false;
		pthread_mutex_unlock(&opened.lock);
	}
}

/* The secret, as gojson's text (malloc'd); NULL, and *why. */
static char *open_secret(const struct belongs *to, const char *sealed, enum sealing_why *why)
{
	char *out = NULL;
	struct question *q = question_new(to, sealed);
	*why = SEALING_FAILED;
	if (q == NULL)
		return NULL;
	enum sealing_why key = sealing_key(&q->key);
	pthread_mutex_lock(&opened.lock);
	bool same = opened.of != NULL && strcmp(opened.of, q->of) == 0, on_loop = opened.has_loop && pthread_equal(opened.loop, pthread_self());
	bool known = same && (opened.text != NULL || (key == SEALING_OK && same_key(&q->key, &opened.key)));
	if (known && opened.text == NULL)
		*why = opened.why;
	else if (known && (out = strdup(opened.text)) != NULL)
		*why = SEALING_OK;
	pthread_mutex_unlock(&opened.lock);
	if (known)
		;
	else if (key != SEALING_OK)
		*why = key;
	else if (on_loop) {
		ask_later(q);
		return NULL;
	} else {
		out = ask_key(q, why);
	}
	question_free(q);
	return out;
}

bool aaacfg_lost(const struct aaacfg *c)
{
	return c->mode != AAA_OFF && !c->tls && c->secret[0] == '\0' && c->sealed[0] != '\0' && c->lost != SEALING_FAILED;
}

bool aaacfg_pending(const struct aaacfg *c)
{
	return c->secret[0] == '\0' && c->sealed[0] != '\0' && c->lost == SEALING_FAILED;
}

int aaacfg_load(const char *path, struct aaacfg *c, char *err, size_t errlen)
{
	memset(c, 0, sizeof *c);
	c->servers_null = true;
	char *data = NULL, e[1024] = "";
	size_t len = 0;
	if (safefile_read(path, READ_MAX, &data, &len, e, sizeof e) != 0) {
		struct stat st;
		if (errno == ENOENT || (lstat(path, &st) != 0 && errno == ENOENT))
			return 0;
		fail(err, errlen, "there, but it cannot be read: %s", e);
		return AAACFG_UNREAD;
	}
	struct aaacfg_in in;
	struct gjd_field f[AAACFG_FILE_NFIELDS];
	aaacfg_fields(&in, f);
	struct gjd_bool on = {0};
	struct gjd_field rf[] = {{"on", GJD_BOOL, &on}};
	struct gjd_obj rights = {.fields = rf, .n = 1, .gotype = "auth.Rule"};
	f[AAACFG_NFIELDS] = (struct gjd_field){"rights", GJD_POBJ, &rights};
	struct gjd_str sealed = {false, "", 0};
	f[AAACFG_NFIELDS + 1] = (struct gjd_field){"secret_sealed", GJD_STR, &sealed};
	struct gj *doc = NULL;
	int rc = gjd_unmarshal(data, len, f, AAACFG_FILE_NFIELDS, "aaa.Config", "Config", &doc, e, sizeof e);
	char *text = NULL;
	enum sealing_why why = SEALING_OK;
	struct gjd_str *secret = &in.secret;
#ifndef CON_NG_NO_LDAP
	if (in.ldap.set && is(&in.mode, "ldap")) {
		secret = &in.password;
		sealed = in.password_sealed;
	}
#endif
	if (rc == 0 && secret->len == 0 && sealed.len > 0) { /* (in clear too: that is the later one) */
		struct belongs to = {.kind = "aaa-secret"};
		for (int i = 0; i < in.servers.n; i++)
			buf_addf(&to.servers, "%s%s", i > 0 ? "," : "", in.servers.v[i]);
		const char *all = buf_str(&to.servers);
#ifndef CON_NG_NO_LDAP
		if (secret != &in.secret)
			to = (struct belongs){"ldap-bind", {in.encryption.s, all, in.server_name.s, in.account.s, in.ca_sha256.s}, to.servers};
		else
#endif
			to = (struct belongs){"aaa-secret", {in.mode.len > 0 ? in.mode.s : "off", in.transport.s, all, in.server_name.s}, to.servers};
		text = open_secret(&to, sealed.s, &why);
		buf_free(&to.servers);
		secret->s = text != NULL ? text : "-"; /* (the rest is checked all the same) */
		secret->len = strlen(secret->s);
		if (sealed.len >= sizeof c->sealed)
			rc = fail(e, sizeof e, "the encrypted secret is too long");
	}
	if (rc == 0)
		rc = aaacfg_check(&in, NULL, c, NULL, e, sizeof e);
	if (rc == 0 && why != SEALING_OK) {
		memset(c->secret, 0, sizeof c->secret);
		memcpy(c->sealed, sealed.s, sealed.len + 1);
		c->lost = why;
	}
	if (text != NULL)
		explicit_bzero(text, strlen(text));
	if (rc == 0 && c->mode != AAA_OFF && rights.set && on.v)
		rc = fail(e, sizeof e, "this unit does not take users' rights from the login server");
	if (why == SEALING_OK && text == NULL)
		gjd_wipe(secret);
#ifndef CON_NG_NO_LDAP
	if (rc == 0 && c->mode == AAA_LDAP) { /* (a CA that cannot be read just now is none to ask with: aaa.c) */
		char dir[4400];
		size_t n;
		bool unread;
		snprintf(dir, sizeof dir, "%s", path);
		char *slash = strrchr(dir, '/');
		*(slash != NULL ? slash : strcpy(dir, ".") + 1) = '\0';
		char *ca = aaacfg_read_ca(dir, &n, &unread);
		if (!unread)
			aaacfg_besides(c, ca, n);
		free(ca);
	}
#endif
	free(text);
	gjd_free(f, AAACFG_FILE_NFIELDS);
	gj_free(doc);
	explicit_bzero(data, len);
	free(data);
	if (rc != 0) {
		aaacfg_wipe(c);
		return fail(err, errlen, "%s: %s", path, e);
	}
	if (aaacfg_pending(c) && c->mode != AAA_OFF && !c->tls) {
		fail(err, errlen, AAACFG_PENDING);
		return AAACFG_UNREAD;
	}
	return 0;
}

static void quote(struct buf *b, const char *s)
{
	gj_quote(b, s, strlen(s));
}

/* The secret sealed (malloc'd). */
static char *seal_secret(const struct aaacfg *c)
{
	char text[sizeof c->secret], *out;
	struct sealing sl = {0};
	struct belongs to = {.kind = "aaa-secret"};
	for (int i = 0; i < c->nservers; i++)
		buf_addf(&to.servers, "%s%s", i > 0 ? "," : "", c->server[i]);
	const char *all = buf_str(&to.servers);
#ifndef CON_NG_NO_LDAP
	if (c->mode == AAA_LDAP)
		to = (struct belongs){"ldap-bind", {c->ldap.starttls ? "starttls" : "ldaps", all, c->server_name, c->ldap.account, c->ldap.ca}, to.servers};
	else
#endif
		to = (struct belongs){"aaa-secret", {mode_word(c), c->tls ? "tls" : "", all, c->server_name}, to.servers};
	size_t n = aaacfg_bytes(c->secret, text);
	out = to.servers.oom ? NULL : sealing_seal(&sl, to.kind, to.bind, text, n);
	sealing_end(&sl);
	struct question *q = out != NULL ? question_new(&to, out) : NULL;
	if (q != NULL) { /* the next login need not ask */
		if (sealing_key(&q->key) == SEALING_OK)
			remember(q, c->secret, SEALING_OK);
		question_free(q);
	}
	buf_free(&to.servers);
	explicit_bzero(text, sizeof text);
	return out;
}

static int save(bool wanted, const char *path, const struct aaacfg *c, char *err, size_t errlen);

int aaacfg_reform_file(const char *path, bool *lost, char *err, size_t errlen)
{
	struct aaacfg c;
	char *data = NULL;
	size_t len = 0;
	struct stat st;
	*lost = false;
	if (lstat(path, &st) != 0 && errno == ENOENT)
		return 0;
	int rc = aaacfg_load(path, &c, err, errlen);
	if (rc == AAACFG_UNREAD || (rc == 0 && aaacfg_pending(&c))) { /* (nothing is known to be lost) */
		aaacfg_wipe(&c);
		return rc == 0 ? fail(err, errlen, AAACFG_PENDING) : -1;
	}
	if (rc != 0) /* a damaged one is left alone */
		return 0;
	*lost = c.sealed[0] != '\0';
	const bool wanted = sealing_wanted();
	rc = safefile_read(path, READ_MAX, &data, &len, err, errlen);
	if (rc == 0) {
		bool sealed = strstr(data, "_sealed\"") != NULL;
		if (!*lost && c.secret[0] != '\0' && sealed != wanted)
			rc = save(wanted, path, &c, err, errlen);
		explicit_bzero(data, len);
	}
	free(data);
	aaacfg_wipe(&c);
	return rc;
}

int aaacfg_reform(const char *dir, bool *lost, char *err, size_t errlen)
{
	char path[4400];
	safefile_join(path, sizeof path, dir, AAA_FILE);
	int lock = safefile_lock(path, 20000, err, errlen);
	int rc = lock == -1 ? -1 : aaacfg_reform_file(path, lost, err, errlen);
	safefile_unlock(lock);
	return rc;
}

int aaacfg_save(const char *path, const struct aaacfg *c, char *err, size_t errlen)
{
	return save(sealing_wanted(), path, c, err, errlen);
}

#ifndef CON_NG_NO_LDAP
static void save_ldap(struct buf *b, const struct aaacfg *c, const char *sealed, const char *password)
{
	const struct aaaldap *l = &c->ldap;
	const struct {
		const char *name, *value;
		bool omit;
	} f[] = {{"kind", l->kind, false}, {"encryption", l->starttls ? "starttls" : "ldaps", false}, {"account", l->account, false},
		 {"password", password, false}, {"password_sealed", sealed, true}, {"ca_sha256", l->ca, true}, {"base", l->base, false},
		 {"filter", l->filter, false}, {"group", l->group, false}};
	buf_adds(b, ",\n  \"ldap\": {");
	for (size_t i = 0; i < sizeof f / sizeof f[0]; i++)
		if (!f[i].omit || f[i].value[0] != '\0') {
			buf_addf(b, "%s\n    \"%s\": ", i > 0 ? "," : "", f[i].name);
			quote(b, f[i].value);
		}
	buf_addf(b, ",\n    \"keys\": %s,\n    \"key_field\": ", l->keys ? "true" : "false");
	quote(b, l->key_field);
	buf_addf(b, ",\n    \"keep_hours\": %d\n  }", l->keep_hours);
}
#endif

static int save(bool wanted, const char *path, const struct aaacfg *c, char *err, size_t errlen)
{
	char *sealed = NULL;
	if (aaacfg_pending(c)) /* sealed for the setting as it was: with this one it would be lost */
		return fail(err, errlen, AAACFG_PENDING);
	if (c->secret[0] != '\0' && wanted && (sealed = seal_secret(c)) == NULL)
		return fail(err, errlen, "the %s could not be encrypted (con-key status)",
			    c->mode == AAA_LDAP ? "search account's password" : "shared secret");
	/* one allocation, so that no copy of the secret is left behind by a growing buffer */
	struct buf b = {.secret = true};
	buf_room(&b, 16384);
	buf_addf(&b, "{\n  \"mode\": \"%s\",\n  \"servers\": ", mode_word(c));
	if (c->servers_null) {
		buf_adds(&b, "null");
	} else if (c->nservers == 0) {
		buf_adds(&b, "[]");
	} else {
		for (int i = 0; i < c->nservers; i++) {
			buf_adds(&b, i == 0 ? "[\n    " : ",\n    ");
			quote(&b, c->server[i]);
		}
		buf_adds(&b, "\n  ]");
	}
	buf_adds(&b, ",\n  \"secret\": ");
	const bool ldap = c->mode == AAA_LDAP;
	quote(&b, ldap || sealed != NULL ? "" : c->secret);
	const char *form = sealed != NULL ? sealed : c->secret[0] == '\0' ? c->sealed : "";
	if (!ldap && form[0] != '\0') {
		buf_adds(&b, ",\n  \"secret_sealed\": ");
		quote(&b, form);
	}
	buf_addf(&b, ",\n  \"timeout_s\": %d", c->timeout_s);
	if (c->tls)
		buf_adds(&b, ",\n  \"transport\": \"tls\"");
	if (c->server_name[0] != '\0') {
		buf_adds(&b, ",\n  \"server_name\": ");
		quote(&b, c->server_name);
	}
	if (c->ma_optional)
		buf_adds(&b, ",\n  \"ma_optional\": true");
#ifndef CON_NG_NO_LDAP
	if (ldap)
		save_ldap(&b, c, form, sealed != NULL ? "" : c->secret);
	if (c->own[0] != '\0') {
		buf_adds(&b, ",\n  \"own\": {\n    \"name\": ");
		quote(&b, c->own);
		buf_addf(&b, ",\n    \"uid\": %d\n  }", c->own_uid);
	}
#endif
	free(sealed);
	buf_adds(&b, "\n}\n");
	int rc = b.oom ? fail(err, errlen, "%s", safefile_errstr(ENOMEM))
		       : sealing_put(path, &b, err, errlen);
	buf_free(&b);
	return rc;
}

#ifndef CON_NG_NO_LDAP
/* Go's ldapJSON; without LDAP the ready-made setting. */
static void ldap_json(struct buf *b, const struct aaacfg *c, bool set)
{
	const struct aaaldap none = {.key_field = "sshPublicKey", .keep_hours = 24}, *l = c->mode == AAA_LDAP ? &c->ldap : &none;
	buf_adds(b, "\"ldap\":{\"account\":");
	quote(b, l->account);
	buf_adds(b, ",\"base\":");
	quote(b, l->base);
	buf_addf(b, ",\"encryption\":\"%s\",\"filter\":", l->starttls ? "starttls" : "ldaps");
	quote(b, l->filter);
	buf_adds(b, ",\"group\":");
	quote(b, l->group);
	buf_addf(b, ",\"keep_hours\":%d,\"key_field\":", l->keep_hours);
	quote(b, l->key_field);
	buf_addf(b, ",\"keys\":%s,\"kind\":\"%s\",\"password_set\":%s},", l->keys ? "true" : "false", l->kind,
		 set && c->mode == AAA_LDAP ? "true" : "false");
}
#endif

void aaacfg_json(struct buf *b, const struct aaacfg *c, const char *tls, const char *warning, const char *own_void)
{
	const bool set = c->secret[0] != '\0' || aaacfg_pending(c);
	buf_adds(b, "{");
#ifndef CON_NG_NO_LDAP
	if (own_void != NULL)
		ldap_json(b, c, set);
#endif
	buf_addf(b, "\"ma_optional\":%s,\"mode\":\"%s\",", c->ma_optional ? "true" : "false", mode_word(c));
#ifndef CON_NG_NO_LDAP
	if (own_void != NULL) {
		buf_adds(b, "\"own\":");
		quote(b, c->own);
		buf_adds(b, ",\"own_void\":");
		quote(b, own_void);
		buf_adds(b, ",");
	}
#endif
	(void)own_void;
	buf_adds(b, "\"secret_lost\":");
	char lost[256] = "";
	if (c->secret[0] == '\0' && c->sealed[0] != '\0' && !aaacfg_pending(c))
		aaacfg_lost_text(c, lost, sizeof lost);
	quote(b, lost);
	buf_addf(b, ",\"secret_set\":%s,\"server_name\":", set && c->mode != AAA_LDAP ? "true" : "false");
	quote(b, c->server_name);
	buf_adds(b, ",\"servers\":[");
	for (int i = 0; i < c->nservers; i++) {
		if (i > 0)
			buf_adds(b, ",");
		quote(b, c->server[i]);
	}
	buf_addf(b, "],\"timeout_s\":%d,\"tls\":%s,\"transport\":\"%s\"", c->timeout_s, tls,
		 c->tls ? "tls" : "");
	if (warning[0] != '\0') {
		buf_adds(b, ",\"warning\":");
		quote(b, warning);
	}
	buf_adds(b, "}");
}

bool aaacfg_left_out(const struct aaacfg *c, long work, char *out, size_t outlen)
{
	const long all = AAA_LOGIN_MS + AAA_WORK_MS;
	long left = AAA_LOGIN_MS;
	out[0] = '\0';
	if (c->mode == AAA_OFF || !c->tls || c->nservers < 2)
		return false;
	for (int i = 0; i < c->nservers - 1; i++)
		left -= aaa_share(left, aaacfg_timeout(c) * 1000L, c->nservers - 1 - i);
	if (c->nservers * work + AAA_SHORT_MS <= all - all / 20 - (AAA_LOGIN_MS - left))
		return false;
	snprintf(out, outlen, "if the servers before it hang, a login may not wait for the last server (a TLS "
			      "handshake takes this unit %ld.%ld s), and this unit's own password then decides "
			      "without it: set a shorter wait or fewer servers", work / 1000, work % 1000 / 100);
	return true;
}

size_t aaacfg_bytes(const char *s, char *out)
{
	size_t n = 0;
	for (; *s != '\0'; s++) {
		if ((unsigned char)s[0] == 0xc0 && (unsigned char)s[1] == 0x80) {
			out[n++] = '\0';
			s++;
		} else {
			out[n++] = *s;
		}
	}
	return n;
}

void aaacfg_clean(struct buf *b, const char *s)
{
	size_t len = strlen(s), at = 0;
	for (int k = 0; at < len && k < 200; k++) {
		size_t size;
		int32_t r = go_utf8_rune((const unsigned char *)s + at, len - at, &size);
		at += size;
		go_put_rune(b, go_is_print(r) ? r : ' '); /* (also what turns the direction of a line, or ends it) */
	}
}

void aaacfg_wipe(struct aaacfg *c)
{
	explicit_bzero(c, sizeof *c);
	c->servers_null = true;
}

#ifndef CON_NG_NO_LDAP
/* v as json.MarshalIndent(v, "", "  ") has it, depth levels down. The file is the unit's own: no deep one. */
static void write_value(struct buf *b, const struct gj *v, int depth)
{
	const bool list = v->type == GJ_ARRAY;
	if (v->type == GJ_STRING) {
		gj_quote(b, v->s, v->len);
	} else if (v->type == GJ_NUMBER) {
		buf_add(b, v->s, v->len);
	} else if (!list && v->type != GJ_OBJECT) {
		buf_adds(b, v->type == GJ_NULL ? "null" : v->type == GJ_TRUE ? "true" : "false");
	} else if (v->child == NULL || depth > 8) {
		buf_adds(b, list ? "[]" : "{}");
	} else {
		for (const struct gj *m = v->child; m != NULL; m = m->next) {
			buf_addf(b, "%s\n%*s", m != v->child ? "," : list ? "[" : "{", 2 * depth + 2, "");
			if (!list) {
				gj_quote(b, m->key, m->keylen);
				buf_adds(b, ": ");
			}
			write_value(b, m, depth + 1);
		}
		buf_addf(b, "\n%*s%s", 2 * depth, "", list ? "]" : "}");
	}
}

static const struct gj *member_of(const struct gj *o, const char *name, enum gj_type type)
{
	for (const struct gj *m = o != NULL && o->type == GJ_OBJECT ? o->child : NULL; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0)
			return m->type == type ? m : NULL;
	return NULL;
}

int aaacfg_peek(const char *path, bool *keys, char own[33], int *own_uid, char *err, size_t errlen)
{
	struct stat st;
	struct gj *doc = NULL;
	char *data = NULL, e[1024];
	size_t len = 0;
	*keys = false;
	own[0] = '\0';
	*own_uid = 0;
	if (lstat(path, &st) != 0 && errno == ENOENT)
		return 0;
	int rc = safefile_read(path, READ_MAX, &data, &len, err, errlen);
	if (rc == 0 && (gj_parse(data, len, &doc, e, sizeof e) != 0 || doc->type != GJ_OBJECT))
		rc = fail(err, errlen, "%s: %s", path, doc == NULL ? e : "it is no setting");
	const struct gj *mode = member_of(doc, "mode", GJ_STRING), *o = member_of(doc, "own", GJ_OBJECT);
	const struct gj *name = member_of(o, "name", GJ_STRING), *uid = member_of(o, "uid", GJ_NUMBER);
	*keys = mode != NULL && strcmp(mode->s, "ldap") == 0 && member_of(member_of(doc, "ldap", GJ_OBJECT), "keys", GJ_TRUE) != NULL;
	if (name != NULL && uid != NULL && strlen(name->s) < 33) {
		strcpy(own, name->s);
		*own_uid = (int)strtol(uid->s, NULL, 10);
	}
	gj_free(doc);
	if (data != NULL)
		explicit_bzero(data, len);
	free(data);
	return rc;
}

char *aaacfg_without_own(const char *data, size_t len)
{
	struct gj *doc = NULL;
	bool had = false, first = true;
	if (gj_parse(data, len, &doc, NULL, 0) != 0 || doc->type != GJ_OBJECT) {
		gj_free(doc);
		return NULL;
	}
	struct buf b = {.secret = true};
	buf_room(&b, 4 * len + 64);
	buf_adds(&b, "{");
	for (const struct gj *m = doc->child; m != NULL; m = m->next) {
		if (strcmp(m->key, "own") == 0) {
			had = true;
			continue;
		}
		buf_adds(&b, first ? "\n  " : ",\n  ");
		first = false;
		gj_quote(&b, m->key, m->keylen);
		buf_adds(&b, ": ");
		write_value(&b, m, 1);
	}
	buf_adds(&b, "\n}\n");
	gj_free(doc);
	if (had && !b.oom)
		return b.p;
	buf_free(&b);
	return NULL;
}

int aaacfg_drop_own(const char *path, char *err, size_t errlen)
{
	struct stat st;
	char *data = NULL;
	size_t len = 0;
	if (lstat(path, &st) != 0 && errno == ENOENT)
		return 0;
	int lock = safefile_lock(path, 20000, err, errlen);
	int rc = lock == -1 ? -1 : safefile_read(path, READ_MAX, &data, &len, err, errlen);
	char *without = rc == 0 ? aaacfg_without_own(data, len) : NULL;
	if (without != NULL) {
		const struct buf b = {.p = without, .len = strlen(without)};
		rc = sealing_put(path, &b, err, errlen) == 0 ? 1 : -1;
		explicit_bzero(without, b.len);
	}
	safefile_unlock(lock);
	free(without);
	if (data != NULL)
		explicit_bzero(data, len);
	free(data);
	return rc;
}
#endif
