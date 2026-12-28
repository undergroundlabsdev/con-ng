/* SPDX-License-Identifier: GPL-2.0-only */
/* offbox: see offbox.h. */
#include "offbox.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "obtalk.h"
#include "safefile.h"
#include "sealing.h"
#include "settings.h"
#include "sysfetch.h"
#include "sysmgr.h"
#include "sysproc.h"
#include "sysremote.h"
#include "systems.h"

#define NO_MEMORY "cannot allocate memory"
#define CLOCK_SET 1767225600 /* 2026-01-01: a clock before it was never set, and starts no scheduled copy */
#define SLACK 3600           /* a time this much ahead is a clock that was set right by as much */
#define TICK_MS 60000L
#define KEY_TYPE "ecdsa-sha2-nistp384"
#define FILE_MAX (256 << 10)
#define NAME_LEN 128

#define LOCK_MS 20000        /* for another program that changes the state */

/* What logs in: OFFBOX_SECRET_FILE, or OFFBOX_SEALED_FILE. */
struct secret {
	char *password, *bound; /* bound: the server it was entered for */
	char *key, *public;     /* PEM, and its public line */
	/* What this unit's master key does not open, as the sealed file has it (NULL: nothing), and
	 * why: kept there until it is entered or made again, never taken for "none". */
	char *lost_password, *lost_bound, *lost_key, *lost_public;
	enum sealing_why why;
};

/* OFFBOX_STATUS_FILE. Times are Unix times, 0 for never. */
struct names {
	char **v;
	int n;
};
struct status {
	int64_t changed;  /* when the setting was last saved: times before it do not count */
	int64_t last_try, last_ok;
	char error[SYSREMOTE_ERR];
	char *where;      /* the server and folder sent is about */
	struct names sent, partial; /* the copies on the server, oldest first; names that may be there
				       from a copy that failed. Only these are ever removed. */
	struct names named; /* those of partial (NAME.part), whole on the server, whose renaming was
			       about to be asked for and is not known to have been refused: the link
			       broke, or the unit stopped. If NAME.part is gone at the next copy by
			       SFTP, NAME is a copy of this unit's. SCP cannot tell, and leaves them. */
};

struct run;

struct offbox {
	struct offbox_opts o; /* its texts are copies */
	int64_t timer;
	bool stopped;
	const char *broken;   /* why the files cannot be used; NULL: they can */
	char broken_why[800]; /* (its text: there is one even without memory) */
	struct offboxcfg cfg;
	struct secret sec;
	struct status st;
	struct run *run;      /* the copy being sent */
	int waits;            /* looks at which a scheduled copy found no room */
	/* the key being made */
	struct sysproc *making;
	char key_file[300];
	unsigned keys;
	offbox_key_fn key_done;
	void *key_arg;
};

static int fail(char *err, size_t errlen, const char *text)
{
	snprintf(err, errlen, "%s", text);
	return -1;
}

static int64_t now_of(const struct offbox *o)
{
	return o->o.now != NULL ? o->o.now() : (int64_t)time(NULL);
}

/* ---- texts, secrets, lists ---- */

static void wipe(char **s)
{
	if (*s != NULL)
		explicit_bzero(*s, strlen(*s));
	free(*s);
	*s = NULL;
}

static void secret_free(struct secret *s)
{
	wipe(&s->password);
	wipe(&s->bound);
	wipe(&s->key);
	wipe(&s->public);
	wipe(&s->lost_password);
	wipe(&s->lost_bound);
	wipe(&s->lost_key);
	wipe(&s->lost_public);
}

static char *text(const char *s)
{
	return strdup(s != NULL ? s : "");
}

/* 0, -1: no memory (to is empty then). */
static int secret_make(struct secret *to, const char *password, const char *bound, const char *key, const char *public)
{
	*to = (struct secret){.password = text(password), .bound = text(bound), .key = text(key), .public = text(public)};
	if (to->password != NULL && to->bound != NULL && to->key != NULL && to->public != NULL)
		return 0;
	secret_free(to);
	return -1;
}

static bool secret_lost(const struct secret *s)
{
	return s->lost_password != NULL || s->lost_key != NULL;
}

/* to keeps what from could not open: its password, its key. */
static int keep_lost(struct secret *to, const struct secret *from, bool password, bool key)
{
	to->why = from->why;
	if (password && from->lost_password != NULL &&
	    ((to->lost_password = strdup(from->lost_password)) == NULL || (to->lost_bound = strdup(from->lost_bound)) == NULL))
		return -1;
	if (key && from->lost_key != NULL &&
	    ((to->lost_key = strdup(from->lost_key)) == NULL || (to->lost_public = strdup(from->lost_public)) == NULL))
		return -1;
	return 0;
}

static bool secret_same(const struct secret *a, const struct secret *b)
{
	return (a->lost_password == NULL) == (b->lost_password == NULL) && (a->lost_key == NULL) == (b->lost_key == NULL) &&
	       strcmp(a->password, b->password) == 0 && strcmp(a->bound, b->bound) == 0 &&
	       strcmp(a->key, b->key) == 0 && strcmp(a->public, b->public) == 0;
}

static void names_free(struct names *l)
{
	for (int i = 0; i < l->n; i++)
		free(l->v[i]);
	free(l->v);
	*l = (struct names){0};
}

/* At the end; of more than max the oldest go. */
static int names_add(struct names *l, const char *s, int max)
{
	char **v = realloc(l->v, (size_t)(l->n + 1) * sizeof *v), *c;
	if (v == NULL)
		return -1;
	l->v = v;
	if ((c = strdup(s)) == NULL)
		return -1;
	v[l->n++] = c;
	if (l->n > max) {
		free(v[0]);
		memmove(v, v + 1, (size_t)--l->n * sizeof *v);
	}
	return 0;
}

static bool names_drop(struct names *l, const char *s)
{
	for (int i = 0; i < l->n; i++)
		if (strcmp(l->v[i], s) == 0) {
			free(l->v[i]);
			memmove(l->v + i, l->v + i + 1, (size_t)(--l->n - i) * sizeof *l->v);
			return true;
		}
	return false;
}

static bool names_have(const struct names *l, const char *s)
{
	for (int i = 0; i < l->n; i++)
		if (strcmp(l->v[i], s) == 0)
			return true;
	return false;
}

/* The end of a copy's name, from the time in it. */
static const char *stamp(const char *name)
{
	size_t n = strlen(name), k = strlen("20060102-150405.tar.gz");
	return n > k ? name + n - k : name;
}

/* At the end, but before copies of a later time (sent by SCP since). */
static int names_add_sent(struct names *l, const char *s, int max)
{
	if (names_add(l, s, max) != 0)
		return -1;
	char *c = l->v[l->n - 1];
	int i = l->n - 1;
	for (; i > 0 && strcmp(stamp(l->v[i - 1]), stamp(c)) > 0; i--)
		l->v[i] = l->v[i - 1];
	l->v[i] = c;
	return 0;
}

static int names_copy(struct names *to, const struct names *from)
{
	*to = (struct names){0};
	for (int i = 0; i < from->n; i++)
		if (names_add(to, from->v[i], from->n) != 0) {
			names_free(to);
			return -1;
		}
	return 0;
}

static void status_free(struct status *s)
{
	names_free(&s->sent);
	names_free(&s->partial);
	names_free(&s->named);
	free(s->where);
	*s = (struct status){0};
}

static int status_copy(struct status *to, const struct status *from)
{
	*to = *from;
	to->sent = to->partial = to->named = (struct names){0};
	to->where = text(from->where);
	if (to->where != NULL && names_copy(&to->sent, &from->sent) == 0 &&
	    names_copy(&to->partial, &from->partial) == 0 && names_copy(&to->named, &from->named) == 0)
		return 0;
	status_free(to);
	return -1;
}

void offbox_fingerprint(const char *line, char out[SSHKEY_FP_LEN])
{
	out[0] = '\0';
	unsigned char *blob = line[0] != '\0' ? malloc(SSHKEY_BLOB_MAX) : NULL;
	long n = blob != NULL ? sshkey_line_blob(line, false, blob, SSHKEY_BLOB_MAX) : -1;
	if (n > 0)
		sshkey_fingerprint(blob, (size_t)n, out);
	free(blob);
}

/* The server a password was entered for. malloc'd, NULL: no memory. */
static char *binding(const struct offboxcfg *c)
{
	char fp[SSHKEY_FP_LEN], *s;
	offbox_fingerprint(c->host_key, fp);
	return asprintf(&s, "%s@%s port %d, %s", c->user, c->host, c->port, fp) < 0 ? NULL : s;
}

/* The server and folder a list of copies is about. malloc'd. */
static char *where_of(const struct offboxcfg *c)
{
	struct buf b = {0};
	buf_addf(&b, "%s@%s port %d ", c->user, c->host, c->port);
	go_quote(&b, c->dir, strlen(c->dir));
	if (!b.oom)
		return b.p;
	buf_free(&b);
	return NULL;
}

/* ---- the files ---- */

static void member(struct buf *b, const char *name, const char *s)
{
	if (b->len > 1)
		buf_adds(b, ",");
	buf_addf(b, "\"%s\":", name);
	gj_quote(b, s, strlen(s));
}

/* A file's JSON object, indented as Go's, and a newline; the compact text freed. */
static int write_json(const char *dir, const char *name, struct buf *compact, char *err, size_t errlen)
{
	char path[4400];
	struct buf b = {.secret = true};
	int rc = -1;
	snprintf(path, sizeof path, "%s/%s", dir, name);
	if (!compact->oom)
		sys_json_indent(&b, compact->p, compact->len);
	if (compact->oom || b.oom)
		fail(err, errlen, NO_MEMORY);
	else
		rc = safefile_write(path, b.p, b.len, 0600, 1, err, errlen);
	buf_free(&b);
	buf_free(compact);
	return rc;
}

/* One of the secret's two files: false when there is nothing for it. */
static bool secret_json(struct buf *out, const char *const v[4])
{
	static const char *const name[] = {"password", "password_for", "key", "public"};
	struct buf b = {.secret = true};
	buf_adds(&b, "{");
	for (int i = 0; i < 4; i++)
		if (v[i] != NULL && v[i][0] != '\0')
			member(&b, name[i], v[i]);
	bool any = b.len > 1;
	buf_adds(&b, "}");
	sys_json_indent(out, buf_str(&b), b.len);
	out->oom |= b.oom;
	buf_free(&b);
	return any;
}

/* The secret in the form wanted (asked for once), and what cannot be opened as it is. With the folder's lock held. */
static int put_secret(const char *dir, bool wanted, const struct secret *s, char *err, size_t errlen)
{
	const char *plain[4] = {s->password, s->bound, s->key, s->public}, *sealed[4] = {NULL};
	char *made[2] = {NULL};
	struct sealing sl = {0};
	struct buf p = {.secret = true}, q = {0};
	bool ok = true;
	if (wanted) {
		const char *const bp[] = {s->bound, NULL}, *const bk[] = {s->public, NULL};
		made[0] = sealing_seal(&sl, "offbox-password", bp, s->password, strlen(s->password));
		made[1] = sealing_seal(&sl, "offbox-key", bk, s->key, strlen(s->key));
		ok = made[0] != NULL && made[1] != NULL;
		sealing_end(&sl);
		sealed[0] = made[0];
		sealed[1] = s->bound;
		sealed[2] = made[1];
		sealed[3] = s->public;
		memset(plain, 0, sizeof plain);
	}
	if (s->password[0] == '\0' && s->lost_password != NULL) {
		sealed[0] = s->lost_password;
		sealed[1] = s->lost_bound;
	}
	if (s->key[0] == '\0' && s->lost_key != NULL) {
		sealed[2] = s->lost_key;
		sealed[3] = s->lost_public;
	}
	int rc = -1;
	if (!ok) {
		fail(err, errlen, "the off-box backup's secret could not be encrypted (con-key status)");
	} else {
		bool has_p = secret_json(&p, plain), has_q = secret_json(&q, sealed);
		char path[4400];
		struct stat st;
		snprintf(path, sizeof path, "%s/" OFFBOX_SECRET_FILE, dir);
		has_p |= !wanted && lstat(path, &st) == 0; /* (it stays, empty) */
		rc = p.oom || q.oom ? fail(err, errlen, NO_MEMORY)
				    : sealing_put_both(dir, wanted, OFFBOX_SECRET_FILE, has_p ? &p : NULL, OFFBOX_SEALED_FILE,
						       has_q ? &q : NULL, err, errlen);
	}
	buf_free(&p);
	buf_free(&q);
	free(made[0]);
	free(made[1]);
	return rc;
}

static int write_secret(const char *dir, const struct secret *s, char *err, size_t errlen)
{
	char path[4400];
	snprintf(path, sizeof path, "%s/" OFFBOX_SECRET_FILE, dir);
	int lock = safefile_lock(path, LOCK_MS, err, errlen);
	int rc = lock == -1 ? -1 : put_secret(dir, sealing_wanted(), s, err, errlen);
	safefile_unlock(lock);
	return rc;
}

static void put_names(struct buf *b, const char *name, const struct names *l)
{
	buf_addf(b, ",\"%s\":[", name);
	for (int i = 0; i < l->n; i++) {
		buf_adds(b, i > 0 ? "," : "");
		gj_quote(b, l->v[i], strlen(l->v[i]));
	}
	buf_adds(b, "]");
}

static int write_status(const char *dir, const struct status *s, char *err, size_t errlen)
{
	struct buf b = {0};
	buf_addf(&b, "{\"changed\":%lld,\"last_try\":%lld,\"last_ok\":%lld", (long long)s->changed, (long long)s->last_try,
		 (long long)s->last_ok);
	member(&b, "error", s->error);
	member(&b, "where", s->where);
	put_names(&b, "sent", &s->sent);
	put_names(&b, "partial", &s->partial);
	if (s->named.n > 0)
		put_names(&b, "named", &s->named);
	buf_adds(&b, "}");
	return write_json(dir, OFFBOX_STATUS_FILE, &b, err, errlen);
}

/* The object in a file of the state directory: 0 with *doc NULL when there is none. */
static int read_json(const struct offbox *o, const char *name, struct gj **doc, char *err, size_t errlen)
{
	char path[4400], *data = NULL;
	size_t len = 0;
	*doc = NULL;
	snprintf(path, sizeof path, "%s/%s", o->o.state, name);
	if (safefile_read(path, FILE_MAX, &data, &len, err, errlen) != 0)
		return errno == ENOENT ? 0 : -1;
	int rc = gj_parse(data, len, doc, NULL, 0);
	explicit_bzero(data, len);
	free(data);
	if (rc != 0 || ((*doc)->type != GJ_OBJECT && (*doc)->type != GJ_NULL)) {
		gj_free(*doc);
		*doc = NULL;
		snprintf(err, errlen, "%s cannot be read", name); /* never its content */
		return -1;
	}
	return 0;
}

/* The member's text ("" for none), and whether it is one. */
static bool text_of(const struct gj *doc, const char *name, const char **s)
{
	*s = "";
	for (const struct gj *m = doc != NULL ? doc->child : NULL; m != NULL; m = m->next)
		if (gj_field(m, name)) {
			if (m->type != GJ_STRING && m->type != GJ_NULL)
				return false;
			if (m->type == GJ_STRING)
				*s = m->s;
		}
	return true;
}

/* A name this module gave a copy, or one like it: nothing a server's shell would read as more. */
static bool name_ok(const char *s)
{
	size_t n = strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-");
	return n > 0 && n < NAME_LEN && s[n] == '\0' && s[0] != '-' && s[0] != '.';
}

static bool names_of(const struct gj *v, struct names *l, int max)
{
	names_free(l);
	for (const struct gj *e = v->type == GJ_ARRAY ? v->child : NULL; e != NULL; e = e->next)
		if (e->type != GJ_STRING || !name_ok(e->s) || names_add(l, e->s, max) != 0)
			return false;
	return v->type == GJ_ARRAY || v->type == GJ_NULL;
}

/* A damaged status loses the list of copies, and stops nothing. */
static int read_status(const struct offbox *o, struct status *st)
{
	struct gj *doc;
	const char *s = "", *w = "";
	*st = (struct status){0};
	bool ok = read_json(o, OFFBOX_STATUS_FILE, &doc, NULL, 0) == 0 && text_of(doc, "error", &s) && text_of(doc, "where", &w);
	for (const struct gj *m = ok && doc != NULL ? doc->child : NULL; m != NULL && ok; m = m->next) {
		int64_t *n = gj_field(m, "changed") ? &st->changed : gj_field(m, "last_try") ? &st->last_try
			   : gj_field(m, "last_ok") ? &st->last_ok : NULL;
		if (n != NULL)
			ok = m->type == GJ_NULL || (m->type == GJ_NUMBER && gj_int(m, INT64_MIN, INT64_MAX, n) == 0);
		else if (gj_field(m, "sent"))
			ok = names_of(m, &st->sent, OFFBOX_SENT_MAX);
		else if (gj_field(m, "partial"))
			ok = names_of(m, &st->partial, OFFBOX_PARTIAL_MAX);
		else if (gj_field(m, "named"))
			ok = names_of(m, &st->named, OFFBOX_PARTIAL_MAX);
	}
	if (!ok)
		status_free(st);
	snprintf(st->error, sizeof st->error, "%s", ok ? s : "");
	st->where = text(ok ? w : "");
	gj_free(doc);
	return st->where != NULL ? 0 : -1;
}

/* The status is about c's server and folder: copies elsewhere are forgotten. */
static int status_at(struct status *st, const struct offboxcfg *c)
{
	char *w = where_of(c);
	if (w == NULL)
		return -1;
	if (strcmp(w, st->where) != 0) {
		names_free(&st->sent);
		names_free(&st->partial);
		names_free(&st->named);
	}
	free(st->where);
	st->where = w;
	return 0;
}

static void wipe_doc(struct gj *doc)
{
	for (struct gj *m = doc != NULL ? doc->child : NULL; m != NULL; m = m->next)
		if (m->type == GJ_STRING)
			explicit_bzero(m->s, m->len);
	gj_free(doc);
}

/* The secret from its two files (freed first). What is in clear is the later one: an image that does
 * not know the sealed file wrote it. With the folder's lock held. -1: no memory, or with why one that cannot be read. */
static int read_held(const struct offbox *o, struct secret *s, char *why, size_t whylen)
{
	static const char *const names[] = {OFFBOX_SECRET_FILE, OFFBOX_SEALED_FILE};
	struct gj *doc[2] = {NULL, NULL};
	const char *v[2][4], *t[4];
	char *opened[2] = {NULL, NULL};
	struct sealing sl = {0};
	int rc = 0;
	secret_free(s);
	for (int i = 0; i < 2; i++) {
		if (rc == 0)
			rc = read_json(o, names[i], &doc[i], why, whylen);
		if (!(text_of(doc[i], "password", &v[i][0]) & text_of(doc[i], "password_for", &v[i][1]) &
		      text_of(doc[i], "key", &v[i][2]) & text_of(doc[i], "public", &v[i][3]))) {
			snprintf(why, whylen, "%s cannot be read", names[i]);
			rc = -1;
		}
	}
	for (int k = 0; k < 4; k++)
		t[k] = rc == 0 ? v[0][k] : "";
	struct secret lost = {0};
	for (int k = 0; k < 4 && rc == 0; k += 2) {
		if (v[0][k][0] != '\0' || v[1][k][0] == '\0')
			continue;
		const char *const bind[] = {v[1][k + 1], NULL};
		size_t len;
		enum sealing_why w;
		opened[k / 2] = sealing_open(&sl, k == 0 ? "offbox-password" : "offbox-key", bind, v[1][k], &len, &w);
		if (opened[k / 2] != NULL) {
			t[k] = opened[k / 2];
			t[k + 1] = v[1][k + 1];
			continue;
		}
		lost.why = w;
		*(k == 0 ? &lost.lost_password : &lost.lost_key) = (char *)(uintptr_t)v[1][k];
		*(k == 0 ? &lost.lost_bound : &lost.lost_public) = (char *)(uintptr_t)v[1][k + 1];
	}
	sealing_end(&sl);
	if (secret_make(s, t[0], t[1], t[2], t[3]) != 0 || keep_lost(s, &lost, true, true) != 0) {
		snprintf(why, whylen, NO_MEMORY);
		rc = -1;
	}
	wipe(&opened[0]);
	wipe(&opened[1]);
	wipe_doc(doc[0]);
	wipe_doc(doc[1]);
	return rc;
}

static int folder_lock(const char *state, char *err, size_t errlen)
{
	char path[4400];
	snprintf(path, sizeof path, "%s/" OFFBOX_SECRET_FILE, state);
	return safefile_lock(path, LOCK_MS, err, errlen);
}

static int read_secret(const struct offbox *o, struct secret *s, char *why, size_t whylen)
{
	int lock = folder_lock(o->o.state, why, whylen);
	int rc = lock == -1 ? -1 : read_held(o, s, why, whylen);
	if (lock == -1 && secret_make(s, "", "", "", "") != 0)
		snprintf(why, whylen, NO_MEMORY);
	safefile_unlock(lock);
	return rc;
}

int offbox_reform(const char *state, bool *lost, char *err, size_t errlen)
{
	struct offbox o = {.o = {.state = state}};
	struct stat st;
	char path[4400];
	int lock = folder_lock(state, err, errlen);
	int rc = lock == -1 ? -1 : read_held(&o, &o.sec, err, errlen);
	const bool wanted = sealing_wanted();
	*lost = false;
	if (rc == 0 && secret_lost(&o.sec) && o.sec.why == SEALING_FAILED) /* (nothing is known to be lost) */
		rc = (snprintf(err, errlen, "the off-box backup's login cannot be read: %s", sealing_text(SEALING_FAILED)), -1);
	else
		*lost = secret_lost(&o.sec);
	snprintf(path, sizeof path, "%s/%s", state, wanted ? OFFBOX_SECRET_FILE : OFFBOX_SEALED_FILE);
	if (rc == 0 && lstat(path, &st) == 0)
		rc = put_secret(state, wanted, &o.sec, err, errlen);
	safefile_unlock(lock);
	secret_free(&o.sec);
	return rc;
}

/* Everything from the files. -1: no memory. */
static int load(struct offbox *o)
{
	char path[4400], err[700], *why = o->broken_why;
	why[0] = '\0';
	o->broken = NULL;
	offboxcfg_free(&o->cfg);
	secret_free(&o->sec);
	status_free(&o->st);
	snprintf(path, sizeof path, "%s/" OFFBOXCFG_FILE, o->o.state);
	if (offboxcfg_load(path, &o->cfg, err, sizeof err) != 0)
		snprintf(why, sizeof o->broken_why, "the off-box backup's setting: %s", err);
	struct secret all = {0};
	if (read_secret(o, &all, err, sizeof err) != 0 && why[0] == '\0')
		snprintf(why, sizeof o->broken_why, "%s", err);
	char *want = o->cfg.host != NULL ? binding(&o->cfg) : NULL;
	bool there = all.password != NULL; /* (no memory: none) */
	bool ours = want != NULL && there && all.password[0] != '\0' && strcmp(all.bound, want) == 0;
	int rc = want == NULL || !there ||
				 secret_make(&o->sec, ours ? all.password : "", ours ? all.bound : "", all.key, all.public) != 0 ||
				 keep_lost(&o->sec, &all, all.lost_bound != NULL && strcmp(all.lost_bound, want) == 0, true) != 0 ||
				 read_status(o, &o->st) != 0
			 ? -1
			 : 0;
	/* (another server's copies are not looked at, nor forgotten before there is a new status) */
	char *w = rc == 0 ? where_of(&o->cfg) : NULL;
	if (rc == 0 && w == NULL)
		rc = -1;
	if (rc == 0 && strcmp(w, o->st.where) != 0) {
		names_free(&o->st.sent);
		names_free(&o->st.partial);
	}
	free(w);
	free(want);
	secret_free(&all);
	if (rc != 0)
		snprintf(why, sizeof o->broken_why, NO_MEMORY);
	if (why[0] != '\0')
		o->broken = why;
	return rc;
}

/* ---- the view ---- */

int offbox_view(const struct offbox *o, struct buf *b, char *err, size_t errlen)
{
	char fp[SSHKEY_FP_LEN];
	if (o->broken != NULL)
		return fail(err, errlen, o->broken);
	offbox_fingerprint(o->cfg.host_key, fp);
	buf_adds(b, "{");
	offboxcfg_json(b, &o->cfg);
	member(b, "fingerprint", fp);
	buf_addf(b, ",\"password_set\":%s", o->sec.password[0] != '\0' ? "true" : "false");
	member(b, "public_key", o->sec.public);
	buf_addf(b, ",\"running\":%s,\"last_try\":%lld,\"last_ok\":%lld", o->run != NULL ? "true" : "false",
		 (long long)o->st.last_try, (long long)o->st.last_ok);
	member(b, "error", o->st.error);
	buf_addf(b, ",\"copies\":%d,\"left_out\":", o->st.sent.n);
	settings_left_out_json(b);
	member(b, "login_lost", secret_lost(&o->sec) ? sealing_text(o->sec.why) : "");
	buf_adds(b, "}");
	return 0;
}

/* ---- changes ---- */

struct obchange {
	struct offbox *o;
	char *state;
	bool has_cfg, has_sec;  /* which are written (the status with the setting) */
	struct offboxcfg cfg;
	struct secret sec;
	struct status st;
};

static void change_free(struct obchange *ch)
{
	offboxcfg_free(&ch->cfg);
	secret_free(&ch->sec);
	status_free(&ch->st);
	free(ch->state);
	free(ch);
}

static struct obchange *change_new(struct offbox *o)
{
	struct obchange *ch = calloc(1, sizeof *ch);
	if (ch != NULL && (ch->state = strdup(o->o.state)) == NULL) {
		free(ch);
		return NULL;
	}
	if (ch != NULL)
		ch->o = o;
	return ch;
}

struct obchange *offbox_set_begin(struct offbox *o, const struct offboxcfg *c, char *err, size_t errlen)
{
	if (o->run != NULL) {
		fail(err, errlen, OFFBOX_BUSY);
		return NULL;
	}
	if (offboxcfg_validate(c, err, errlen) != 0)
		return NULL;
	struct obchange *ch = change_new(o);
	char *bound = binding(c);
	bool ok = ch != NULL && bound != NULL;
	if (ok) {
		/* a setting that cannot be read is replaced; its password's server is not known */
		bool same = o->broken == NULL && strcmp(o->cfg.host, c->host) == 0 && o->cfg.port == c->port &&
			    strcmp(o->cfg.user, c->user) == 0;
		bool keep = same && o->sec.password[0] != '\0';
		const struct secret *s = &o->sec;
		ch->has_cfg = true;
		ok = secret_make(&ch->sec, keep ? s->password : "", keep ? bound : "", s->key, s->public) == 0 &&
		     (o->broken != NULL || keep_lost(&ch->sec, s, s->lost_bound != NULL && strcmp(s->lost_bound, bound) == 0, true) == 0) &&
		     offboxcfg_copy(&ch->cfg, c) == 0;
		char *w = ok ? where_of(c) : NULL;
		if (w == NULL) {
			ok = false;
		} else if (o->st.where == NULL || strcmp(w, o->st.where) != 0) { /* another server: nothing is known of it */
			ch->st.where = w;
		} else {
			ok = status_copy(&ch->st, &o->st) == 0;
			free(w);
		}
		if (ok) {
			ch->st.changed = now_of(o);
			ch->has_sec = o->broken != NULL || !secret_same(&ch->sec, s);
		}
	}
	free(bound);
	if (!ok) {
		if (ch != NULL)
			change_free(ch);
		fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	return ch;
}

/* new_key: the key is the one that changes, else the password: what was kept of it goes. */
static struct obchange *secret_begin(struct offbox *o, const char *password, const char *bound, const char *key,
				     const char *public, bool new_key, char *err, size_t errlen)
{
	struct obchange *ch = change_new(o);
	if (ch == NULL || secret_make(&ch->sec, password, bound, key, public) != 0 ||
	    keep_lost(&ch->sec, &o->sec, new_key, !new_key) != 0) {
		if (ch != NULL)
			change_free(ch);
		fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	ch->has_sec = !secret_same(&ch->sec, &o->sec);
	return ch;
}

struct obchange *offbox_password_begin(struct offbox *o, const char *pw, size_t len, char *err, size_t errlen)
{
	if (len > SYSTEMS_MAX_PASSWORD || strlen(pw) != len || strpbrk(pw, "\r\n") != NULL ||
	    strstr(pw, "\xc0\x80") != NULL) { /* (gojson's NUL) */
		snprintf(err, errlen, "the password: at most %d bytes, without a line break", SYSTEMS_MAX_PASSWORD);
		return NULL;
	}
	if (o->broken != NULL) {
		fail(err, errlen, o->broken);
		return NULL;
	}
	if (len > 0 && o->cfg.host[0] == '\0') {
		fail(err, errlen, "set the server first: the password is kept for it alone");
		return NULL;
	}
	char *bound = len > 0 ? binding(&o->cfg) : strdup("");
	struct obchange *ch = NULL;
	if (bound == NULL)
		fail(err, errlen, NO_MEMORY);
	else
		ch = secret_begin(o, pw, bound, o->sec.key, o->sec.public, false, err, errlen);
	free(bound);
	return ch;
}

struct obchange *offbox_key_begin(struct offbox *o, const char *pem, const char *public, char *err, size_t errlen)
{
	if (o->broken != NULL) {
		fail(err, errlen, o->broken);
		return NULL;
	}
	return secret_begin(o, o->sec.password, o->sec.bound, pem, public, true, err, errlen);
}

int offbox_change_write(struct obchange *ch, char *err, size_t errlen)
{
	if (ch->has_sec) {
		if (write_secret(ch->state, &ch->sec, err, errlen) != 0)
			return -1;
	}
	if (!ch->has_cfg)
		return 0;
	struct buf b = {0};
	buf_adds(&b, "{");
	offboxcfg_json(&b, &ch->cfg);
	buf_adds(&b, "}");
	return write_json(ch->state, OFFBOXCFG_FILE, &b, err, errlen) != 0 ? -1 : write_status(ch->state, &ch->st, err, errlen);
}

void offbox_change_end(struct obchange *ch, int rc)
{
	struct offbox *o = ch->o;
	if (rc != 0) { /* some of the files may be written */
		load(o);
		change_free(ch);
		return;
	}
	secret_free(&o->sec);
	o->sec = ch->sec;
	ch->sec = (struct secret){0};
	if (ch->has_cfg) {
		offboxcfg_free(&o->cfg);
		o->cfg = ch->cfg;
		ch->cfg = (struct offboxcfg){0};
		status_free(&o->st);
		o->st = ch->st;
		ch->st = (struct status){0};
		o->broken = NULL;
		o->waits = 0;
	}
	change_free(ch);
}

/* ---- the login key ---- */

static void key_over(struct offbox *o, const char *pem, const char *public, const char *err)
{
	char pub[310];
	snprintf(pub, sizeof pub, "%s.pub", o->key_file);
	unlink(o->key_file);
	unlink(pub);
	o->making = NULL;
	o->key_done(o->key_arg, pem, public, err);
}

static void on_keygen(struct sysproc *p, void *arg)
{
	struct offbox *o = arg;
	char err[700] = "", pub[310], *pem = NULL, *line = NULL, *kept = NULL;
	size_t len = 0, n = 0, bl = 0;
	unsigned char *blob = malloc(SSHKEY_BLOB_MAX);
	bool ok = false;
	snprintf(pub, sizeof pub, "%s.pub", o->key_file);
	if (blob == NULL)
		snprintf(err, sizeof err, NO_MEMORY);
	else if (sysproc_timed_out(p))
		snprintf(err, sizeof err, SYSTEMS_KEY_TOO_LONG);
	else if (!WIFEXITED(sysproc_status(p)) || WEXITSTATUS(sysproc_status(p)) != 0) {
		obtalk_printable(buf_str(sysproc_output(p)), sysproc_output(p)->len, pub, 204);
		snprintf(err, sizeof err, "ssh-keygen failed: %s", pub);
	} else if (safefile_read(o->key_file, SSHKEY_MAX_PEM, &pem, &len, err, sizeof err) == 0 &&
		   safefile_read(pub, 4096, &line, &n, err, sizeof err) == 0 &&
		   sshkey_private(pem, len, blob, SSHKEY_BLOB_MAX, &bl, err, sizeof err) == 0) {
		line[strcspn(line, "\r\n")] = '\0';
		/* "TYPE BASE64 con-ng-backup": one key of the type asked for */
		char *sp = strchr(line, ' '), *end = sp != NULL ? strchr(sp + 1, ' ') : NULL;
		if (end != NULL)
			*end = '\0';
		ok = sp != NULL && strncmp(line, KEY_TYPE " ", sizeof KEY_TYPE) == 0 &&
		     sshkey_line_blob(line, true, blob, SSHKEY_BLOB_MAX) > 0;
		if (end != NULL)
			*end = ' ';
		if (!ok)
			snprintf(err, sizeof err, "the public key ssh-keygen wrote is not one SSH key");
		else if ((kept = sshkey_text(pem, len)) == NULL) {
			ok = false;
			snprintf(err, sizeof err, NO_MEMORY);
		}
	}
	free(blob);
	if (pem != NULL)
		explicit_bzero(pem, len);
	free(pem);
	key_over(o, ok ? kept : NULL, ok ? line : NULL, ok ? NULL : err);
	wipe(&kept);
	free(line);
}

int offbox_make_key(struct offbox *o, offbox_key_fn done, void *arg, char *err, size_t errlen)
{
	if (o->stopped || o->making != NULL)
		return fail(err, errlen, OFFBOX_KEY_BUSY);
	if (o->broken != NULL)
		return fail(err, errlen, o->broken);
	if (!sysproc_room())
		return fail(err, errlen, SYSPROC_NO_ROOM);
	char pub[310];
	snprintf(o->key_file, sizeof o->key_file, "%.280s/keygen-%u", o->o.run, ++o->keys);
	snprintf(pub, sizeof pub, "%s.pub", o->key_file);
	unlink(o->key_file); /* never asked to overwrite */
	unlink(pub);
	/* PKCS #8, as the systems' keys: the client reads it, and Go's own PEM (EC PRIVATE KEY) too */
	char *argv[] = {"ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-m", "PKCS8", "-N", "", "-C", "con-ng-backup", "-f", o->key_file, NULL};
	static char *const env[] = {"PATH=/usr/bin:/bin", NULL};
	const struct sysproc_spec spec = {.path = o->o.keygen, .argv = argv, .envp = env, .in = -1, .out = SYSPROC_KEEP,
					  .err = SYSPROC_KEEP, .max_out = 1024, .timeout_ms = o->o.keygen_ms, .ended = on_keygen,
					  .arg = o, .nice = 19};
	if ((o->making = sysproc_start(o->o.l, &spec)) == NULL) {
		snprintf(err, errlen, "ssh-keygen: %s", safefile_errstr(errno));
		return -1;
	}
	o->key_done = done;
	o->key_arg = arg;
	return 0;
}

/* ---- the server's host key ---- */

struct sysfetch *offbox_fetch(struct offbox *o, const char *host, int port,
			      void (*done)(void *arg, const char *line, const char *err), void *arg, char *err,
			      size_t errlen)
{
	struct offboxcfg c;
	struct sysdef d;
	struct sysfetch *f = NULL;
	if (offboxcfg_default(&c) != 0) {
		fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	free(c.host);
	free(c.user);
	c.host = strdup(host);
	c.user = strdup("con-ng"); /* no login is made: any user will do */
	c.port = port;
	if (c.host == NULL || c.user == NULL) {
		fail(err, errlen, NO_MEMORY);
	} else if (offboxcfg_validate(&c, err, errlen) == 0) {
		if (offboxcfg_def(&c, &d) != 0) {
			fail(err, errlen, NO_MEMORY);
		} else {
			f = sysfetch_start(o->o.l, &d, o->o.client, o->o.run, NULL, done, arg, err, errlen);
			sysdef_free(&d);
		}
	}
	offboxcfg_free(&c);
	return f;
}

/* ---- a copy ---- */

struct run {
	struct offbox *o;
	struct saver_job job;
	char *who;
	struct offboxcfg cfg;
	struct sysdef def;
	struct secret sec;
	struct status st; /* as it is to be written */
	struct timespec now;
	int64_t begun;    /* on the loop's clock */
	char host[64], name[NAME_LEN], part[NAME_LEN], *part_path, *name_path;
	struct buf archive;
	char err[SYSREMOTE_ERR]; /* why it was not sent, or the older ones not removed */
	bool failed, arrived;
	bool noting;      /* job, and st, are the saver's: the renaming is being noted */
	int removed;
	struct sysremote *rem;
	struct obtalk talk;
	bool pruning;     /* SCP: the second client, which removes */
	int asked;        /* SFTP: how often on_arrived was asked what is to go */
	char other[OFFBOXCFG_DIR_MAX + NAME_LEN + 8]; /* other_name's */
	char **rm;        /* paths to be removed, of the names in gone */
	struct names gone;
};

static void gone_free(struct run *r)
{
	for (int i = 0; r->rm != NULL && i < r->gone.n; i++)
		free(r->rm[i]);
	free(r->rm);
	r->rm = NULL;
	names_free(&r->gone);
}

static void run_free(struct run *r)
{
	offboxcfg_free(&r->cfg);
	sysdef_free(&r->def);
	secret_free(&r->sec);
	status_free(&r->st);
	gone_free(r);
	buf_free(&r->archive);
	free(r->part_path);
	free(r->name_path);
	free(r->who);
	free(r);
}

/* The copy's end is known, and is told. */
static void report(struct run *r, const char *err)
{
	struct offbox *o = r->o;
	struct buf what = {0}, text = {0};
	if (r->who[0] != '\0')
		buf_addf(&what, "settings backup asked for by %s", r->who);
	else
		buf_adds(&what, "scheduled settings backup");
	if (!r->arrived || err != NULL) {
		buf_addf(&text, r->arrived ? "the %s was sent, but older copies could not be removed" : "the %s was not sent",
			 buf_str(&what));
		if (!o->stopped)
			o->o.alert(o->o.arg, buf_str(&text), err != NULL ? err : "");
	} else {
		buf_addf(&text, "%s sent: %s", buf_str(&what), r->name);
		if (r->removed > 0)
			buf_addf(&text, " (%d older removed)", r->removed);
		if (!o->stopped)
			o->o.record(o->o.arg, buf_str(&text));
	}
	buf_free(&what);
	buf_free(&text);
	o->run = NULL;
	run_free(r);
}

static int end_write(void *arg, char *err, size_t errlen)
{
	struct run *r = arg;
	return write_status(r->o->o.state, &r->st, err, errlen);
}

static void end_done(void *arg, int rc, const char *err)
{
	struct run *r = arg;
	char why[SYSREMOTE_ERR];
	snprintf(why, sizeof why, "%s", r->err[0] != '\0' ? r->err : rc != 0 ? err : "");
	/* what the server has is known, whether or not it could be written down */
	status_free(&r->o->st);
	r->o->st = r->st;
	r->st = (struct status){0};
	report(r, why[0] != '\0' ? why : NULL);
}

/* The outcome is kept, then told. (The saver's room is not asked for: this is one at most.) */
static void end(struct run *r)
{
	snprintf(r->st.error, sizeof r->st.error, "%s", r->err);
	r->job = (struct saver_job){.write = end_write, .done = end_done, .arg = r};
	saver_put(r->o->o.saver, &r->job);
}

static void set_err(struct run *r, const char *err)
{
	if (r->err[0] == '\0' && err != NULL)
		snprintf(r->err, sizeof r->err, "%s", err[0] != '\0' ? err : "no reason was given");
}

static char *path_of(const struct run *r, const char *name)
{
	char p[OFFBOXCFG_DIR_MAX + NAME_LEN + 8];
	safefile_join(p, sizeof p, r->cfg.dir, name);
	return strdup(p);
}

/* The new copy is there: what is to be removed now. SFTP: first what failed ones left, then, asked
 * again, the copies there are too many of; SCP, asked once: both, but for those that may have got
 * their names. */
static int on_arrived(void *arg, char *const **paths)
{
	struct run *r = arg;
	bool oom = false;
	gone_free(r);
	*paths = NULL;
	if (!r->arrived) {
		r->arrived = true;
		names_drop(&r->st.partial, r->part);
		names_drop(&r->st.named, r->part);
		names_drop(&r->st.sent, r->name); /* sent before: the clock was set back */
		oom = names_add(&r->st.sent, r->name, OFFBOX_SENT_MAX) != 0;
		r->st.last_ok = r->now.tv_sec;
		for (int i = 0; i < r->st.partial.n && !oom; i++)
			if (!r->talk.scp || !names_have(&r->st.named, r->st.partial.v[i]))
				oom = names_add(&r->gone, r->st.partial.v[i], INT32_MAX) != 0;
		if (!r->talk.scp && !oom && r->gone.n == 0)
			r->asked = 1;
	} else if (++r->asked > 1) {
		return 0;
	}
	for (int i = 0; (r->talk.scp || r->asked == 1) && i < r->st.sent.n - r->cfg.keep && !oom; i++)
		oom = names_add(&r->gone, r->st.sent.v[i], INT32_MAX) != 0;
	r->rm = !oom && r->gone.n > 0 ? calloc((size_t)r->gone.n, sizeof *r->rm) : NULL;
	oom |= r->gone.n > 0 && r->rm == NULL;
	for (int i = 0; i < r->gone.n && !oom; i++)
		oom = (r->rm[i] = path_of(r, r->gone.v[i])) == NULL;
	*paths = r->rm;
	if (oom) {
		set_err(r, NO_MEMORY); /* the next copy tries again */
		return 0;
	}
	return r->gone.n;
}

static void name_of(char name[NAME_LEN], const char *part)
{
	snprintf(name, NAME_LEN, "%.*s", (int)(strlen(part) - strlen(".part")), part);
}

/* A rest that is not there got its name after all, or an earlier copy removed it and the power went
 * before that was on file. */
static const char *other_name(void *arg, int i)
{
	struct run *r = arg;
	char was[NAME_LEN];
	if (!names_have(&r->st.named, r->gone.v[i]))
		return NULL;
	name_of(was, r->gone.v[i]);
	safefile_join(r->other, sizeof r->other, r->cfg.dir, was);
	return r->other;
}

static void on_removed(void *arg, int i, const char *err, bool named)
{
	struct run *r = arg;
	if (err != NULL) { /* the next copy tries again */
		if (r->err[0] != '\0')
			r->err[0] = '\0'; /* the last one's, as Go's */
		set_err(r, err);
		return;
	}
	if (named) { /* it is a copy, before the new one */
		char was[NAME_LEN];
		name_of(was, r->gone.v[i]);
		names_drop(&r->st.sent, was);
		names_drop(&r->st.sent, r->name);
		if (names_add_sent(&r->st.sent, was, OFFBOX_SENT_MAX) != 0 || names_add(&r->st.sent, r->name, OFFBOX_SENT_MAX) != 0)
			set_err(r, NO_MEMORY);
	}
	if (names_drop(&r->st.sent, r->gone.v[i]))
		r->removed++;
	names_drop(&r->st.partial, r->gone.v[i]);
	names_drop(&r->st.named, r->gone.v[i]);
}

static void talk_send(void *arg, const void *p, size_t n)
{
	sysremote_send(((struct run *)arg)->rem, p, n);
}

static void talk_done(void *arg, const char *err)
{
	struct run *r = arg;
	sysremote_done(r->rem, r->arrived ? NULL : err);
}

/* The note is on the flash (or could not be: the copy matters more, and the end says so). */
static void noted(void *arg, int rc, const char *err)
{
	struct run *r = arg;
	(void)rc;
	(void)err;
	r->noting = false;
	if (r->o->stopped) { /* the client has been ended */
		r->o->run = NULL;
		run_free(r);
	} else if (r->rem == NULL) { /* the link broke meanwhile: nothing was asked for */
		names_drop(&r->st.named, r->part);
		end(r);
	} else {
		obtalk_name(&r->talk);
	}
}

/* On file before it is asked for: the power may go, or the service end, before the answer. */
static void talk_naming(void *arg)
{
	struct run *r = arg;
	if (names_add(&r->st.named, r->part, OFFBOX_PARTIAL_MAX) != 0) {
		talk_done(r, NO_MEMORY);
		return;
	}
	r->noting = true;
	r->job = (struct saver_job){.write = end_write, .done = noted, .arg = r};
	saver_put(r->o->o.saver, &r->job);
}

static const struct obtalk_ops talk_ops = {talk_send, talk_naming, on_arrived, other_name, on_removed, talk_done};

static void rem_got(void *arg, const char *p, size_t n)
{
	struct run *r = arg;
	if (!r->pruning)
		obtalk_got(&r->talk, p, n);
}

static void rem_sent(void *arg)
{
	struct run *r = arg;
	if (!r->pruning)
		obtalk_sent(&r->talk);
}

static void rem_eof(void *arg)
{
	struct run *r = arg;
	if (!r->pruning)
		obtalk_eof(&r->talk);
}

static void rem_ended(void *arg, const char *err);

static int start_client(struct run *r, const char *what, bool subsystem, char *err, size_t errlen)
{
	struct offbox *o = r->o;
	long ms = o->o.run_ms - (long)(loop_now_ms(o->o.l) - r->begun);
	if (ms <= 0)
		return fail(err, errlen, SYSREMOTE_TOO_LONG);
	const struct sysremote_spec s = {.l = o->o.l, .def = &r->def, .password = r->sec.password, .key = r->sec.key,
					 .key_type = KEY_TYPE, .run = o->o.run, .client = o->o.client,
					 .askpass = o->o.askpass, .what = what, .subsystem = subsystem,
					 .timeout_ms = ms, .got = rem_got, .sent = rem_sent, .eof = rem_eof,
					 .ended = rem_ended, .arg = r};
	return (r->rem = sysremote_start(&s, err, errlen)) != NULL ? 0 : -1;
}

/* SCP has no way to remove: a second run of the client does. */
static void prune(struct run *r)
{
	char *const *paths, err[SYSREMOTE_ERR] = "";
	int n = on_arrived(r, &paths);
	if (n == 0) {
		end(r);
		return;
	}
	struct buf cmd = {0};
	buf_adds(&cmd, "rm -f");
	for (int i = 0; i < n; i++)
		buf_addf(&cmd, " %s", paths[i]);
	r->pruning = true;
	if (cmd.oom)
		set_err(r, NO_MEMORY);
	else if (start_client(r, buf_str(&cmd), false, err, sizeof err) != 0)
		set_err(r, err);
	else
		sysremote_done(r->rem, NULL); /* nothing is said to it */
	buf_free(&cmd);
	if (r->rem == NULL)
		end(r);
}

static void rem_ended(void *arg, const char *err)
{
	struct run *r = arg;
	r->rem = NULL;
	if (r->pruning) {
		for (int i = 0; i < r->gone.n && err == NULL; i++)
			on_removed(r, i, NULL, false);
		set_err(r, err);
		end(r);
	} else if (r->talk.scp && err == NULL) {
		buf_free(&r->archive);
		r->archive = (struct buf){0};
		prune(r);
	} else {
		/* What the client says once the copy has its name does not undo that it is there. */
		if (!r->arrived)
			set_err(r, err != NULL ? err : "the server ended the session");
		if (r->noting)
			return; /* noted ends it */
		if (!r->arrived && !obtalk_maybe_named(&r->talk))
			names_drop(&r->st.named, r->part);
		end(r);
	}
}

static int run_begin(void *arg, char *err, size_t errlen)
{
	struct run *r = arg;
	struct offbox *o = r->o;
	char host[256] = "";
	if (o->stopped)
		return fail(err, errlen, "the service is stopping");
	if (o->broken != NULL)
		return fail(err, errlen, o->broken);
	r->now = (struct timespec){.tv_sec = (time_t)now_of(o)};
	r->begun = loop_now_ms(o->o.l);
	if (offboxcfg_copy(&r->cfg, &o->cfg) != 0 || offboxcfg_def(&r->cfg, &r->def) != 0 ||
	    secret_make(&r->sec, o->sec.password, "", o->sec.key, "") != 0 || status_copy(&r->st, &o->st) != 0 ||
	    status_at(&r->st, &r->cfg) != 0)
		return fail(err, errlen, NO_MEMORY);
	r->st.last_try = r->now.tv_sec;
	if (r->cfg.host[0] == '\0')
		set_err(r, "no server is set");
	else if (r->cfg.host_key[0] == '\0')
		set_err(r, "the server's host key has not been accepted");
	else if (r->sec.password[0] == '\0' && r->sec.key[0] == '\0' && secret_lost(&o->sec))
		snprintf(r->err, sizeof r->err, "the saved login cannot be read (%s): enter the password again, or make a new key",
			 sealing_text(o->sec.why));
	else if (r->sec.password[0] == '\0' && r->sec.key[0] == '\0')
		set_err(r, "there is no password and no key to log in with (a restored setting comes without them)");
	else if (!sysproc_room())
		set_err(r, OFFBOX_NO_ROOM);
	r->failed = r->err[0] != '\0';
	snprintf(r->st.error, sizeof r->st.error, "%s", r->err);
	if (r->failed)
		return 0;
	/* the unit's name as part of a file name */
	o->o.host(o->o.arg, host, sizeof host);
	size_t k = 0;
	for (size_t i = 0, n = strlen(host), w; i < n && k < sizeof r->host - 1; i += w) {
		int32_t c = go_utf8_rune((const unsigned char *)host + i, n - i, &w);
		bool plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
		r->host[k++] = plain ? (char)c : '-';
	}
	r->host[k] = '\0';
	if (k == 0)
		snprintf(r->host, sizeof r->host, "con-ng");
	struct tm tm;
	char at[32] = "";
	time_t t = r->now.tv_sec;
	if (localtime_r(&t, &tm) != NULL)
		strftime(at, sizeof at, "%Y%m%d-%H%M%S", &tm);
	snprintf(r->name, sizeof r->name, "con-ng-settings-%s-%.15s.tar.gz", r->host, at);
	snprintf(r->part, sizeof r->part, "%.120s%s", r->name, strcmp(r->cfg.method, "sftp") == 0 ? ".part" : "");
	r->part_path = path_of(r, r->part);
	r->name_path = path_of(r, r->name);
	/* Written down before it is begun, so that what a cut-off copy left is removed later. */
	if (r->part_path == NULL || r->name_path == NULL || names_add(&r->st.partial, r->part, OFFBOX_PARTIAL_MAX) != 0)
		return fail(err, errlen, NO_MEMORY);
	names_drop(&r->st.named, r->part); /* (the clock was set back) */
	return 0;
}

static int run_write(void *arg, char *err, size_t errlen)
{
	struct run *r = arg;
	char why[SYSREMOTE_ERR - 40];
	if (!r->failed && settings_backup(r->o->o.state, r->host, r->now, &r->archive, why, sizeof why) != 0) {
		r->failed = true;
		names_drop(&r->st.partial, r->part);
		snprintf(r->err, sizeof r->err, "the backup could not be made: %s", why);
		snprintf(r->st.error, sizeof r->st.error, "%s", r->err);
	}
	return write_status(r->o->o.state, &r->st, err, errlen);
}

static void run_ready(void *arg, int rc, const char *err)
{
	struct run *r = arg;
	struct offbox *o = r->o;
	char why[SYSREMOTE_ERR], cmd[OFFBOXCFG_DIR_MAX + NAME_LEN + 32];
	if (rc != 0) {
		/* Not written down: remembered here all the same, or a scheduled copy would be begun,
		 * and its alert raised, every minute. */
		o->st.last_try = now_of(o);
		snprintf(o->st.error, sizeof o->st.error, "%s", err);
		report(r, err);
		return;
	}
	struct status st;
	if (status_copy(&st, &r->st) == 0) {
		status_free(&o->st);
		o->st = st;
	}
	if (r->failed) {
		snprintf(why, sizeof why, "%s", r->err);
		report(r, why);
		return;
	}
	if (o->stopped) {
		report(r, "the service is stopping");
		return;
	}
	bool sftp = strcmp(r->cfg.method, "sftp") == 0;
	snprintf(cmd, sizeof cmd, "scp -t %s", r->name_path);
	if (start_client(r, sftp ? "sftp" : cmd, sftp, why, sizeof why) != 0) {
		set_err(r, why);
		end(r);
	} else if (sftp) {
		obtalk_sftp(&r->talk, &talk_ops, r, r->part_path, r->name_path, r->archive.p, r->archive.len);
	} else {
		obtalk_scp(&r->talk, &talk_ops, r, r->name, r->archive.p, r->archive.len);
	}
}

int offbox_send(struct offbox *o, const char *who, char *err, size_t errlen)
{
	if (o->run != NULL || o->stopped)
		return fail(err, errlen, OFFBOX_BUSY);
	if (!saver_has_room(o->o.saver))
		return fail(err, errlen, "the unit is busy: try again in a moment");
	struct run *r = calloc(1, sizeof *r);
	if (r == NULL || (r->who = strdup(who)) == NULL) {
		free(r);
		return fail(err, errlen, NO_MEMORY);
	}
	r->o = o;
	r->job = (struct saver_job){.begin = run_begin, .write = run_write, .done = run_ready, .arg = r};
	o->run = r;
	saver_put(o->o.saver, &r->job);
	return 0;
}

bool offbox_running(const struct offbox *o)
{
	return o->run != NULL;
}

bool offbox_due(const struct offbox *o)
{
	int64_t now = now_of(o), last = 0;
	if (o->broken != NULL || o->run != NULL || strcmp(o->cfg.schedule, "off") == 0 || now < CLOCK_SET)
		return false;
	/* One well in the future is from a clock that was wrong; one by a little is a clock that was
	 * set right by as much, and must not have the same copy sent twice. */
	if (o->st.changed <= now + SLACK && o->st.changed > last)
		last = o->st.changed;
	if (o->st.last_try <= now + SLACK && o->st.last_try > last)
		last = o->st.last_try;
	return offboxcfg_due(&o->cfg, now) > last;
}

static void on_tick(struct loop *l, void *arg)
{
	struct offbox *o = arg;
	char err[200];
	(void)l;
	if (!offbox_due(o)) {
		o->waits = 0;
		return;
	}
	/* no room now: the consoles come first, and a minute later there may be some */
	if (!sysproc_room() && ++o->waits < OFFBOX_WAIT_MIN)
		return;
	o->waits = 0;
	(void)offbox_send(o, "", err, sizeof err); /* (no room for a save: at the next tick) */
}

/* ---- starting, stopping ---- */

static void free_opts(struct offbox *o)
{
	free((char *)o->o.state);
	free((char *)o->o.run);
	free((char *)o->o.client);
	free((char *)o->o.askpass);
	free((char *)o->o.keygen);
}

struct offbox *offbox_open(const struct offbox_opts *opts, char *err, size_t errlen)
{
	if (sysmgr_prepare_run(opts->run, err, errlen) != 0)
		return NULL;
	struct offbox *o = calloc(1, sizeof *o);
	if (o == NULL) {
		fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	o->o = *opts;
	o->o.state = strdup(opts->state);
	o->o.run = strdup(opts->run);
	o->o.client = strdup(opts->client);
	o->o.askpass = strdup(opts->askpass);
	o->o.keygen = strdup(opts->keygen);
	if (o->o.run_ms == 0)
		o->o.run_ms = OFFBOX_RUN_MS;
	if (o->o.keygen_ms == 0)
		o->o.keygen_ms = OFFBOX_KEYGEN_MS;
	if (o->o.state == NULL || o->o.run == NULL || o->o.client == NULL || o->o.askpass == NULL || o->o.keygen == NULL ||
	    load(o) != 0 || (o->timer = loop_timer(opts->l, opts->tick_ms > 0 ? opts->tick_ms : TICK_MS, true, on_tick, o)) < 0) {
		o->timer = 0;
		o->stopped = true;
		offbox_free(o);
		fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	if (o->broken != NULL && o->o.log != NULL) {
		struct buf b = {0};
		buf_addf(&b, "the off-box backup: %s", o->broken);
		o->o.log(o->o.arg, buf_str(&b));
		buf_free(&b);
	}
	return o;
}

void offbox_stop(struct offbox *o)
{
	if (o == NULL || o->stopped)
		return;
	o->stopped = true;
	loop_timer_cancel(o->o.l, o->timer);
	if (o->making != NULL) {
		sysproc_destroy(o->making);
		key_over(o, NULL, NULL, "the service is stopping");
	}
	/* A copy on its way: what it may have left is on the flash, and is removed later. */
	if (o->run != NULL && o->run->rem != NULL) {
		sysremote_destroy(o->run->rem);
		o->run->rem = NULL;
		if (!o->run->noting) { /* else noted does it */
			run_free(o->run);
			o->run = NULL;
		}
	}
}

void offbox_free(struct offbox *o)
{
	if (o == NULL)
		return;
	offboxcfg_free(&o->cfg);
	secret_free(&o->sec);
	status_free(&o->st);
	free_opts(o);
	free(o);
}
