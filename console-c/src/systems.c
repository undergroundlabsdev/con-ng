/* SPDX-License-Identifier: GPL-2.0-only */
/* systems: see systems.h. The models are console/internal/systems/systems.go, keys.go and
 * keygen.go. A change is made on a copy of the store (struct syschange), whose files are then
 * written, on the saver's thread; what has been written the store takes over. */
#include "systems.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "safefile.h"
#include "sealing.h"
#include "sysid.h"
#include "sysproc.h"
#include "unitid.h"

#define DERIVE_MS 60000L /* ssh-keygen -y: a second or two on the unit */
#define ERRLEN 512
#define SYSTEMS_LOCK_MS 20000 /* for another program that changes the state */

struct secret {
	bool set; /* there is a password */
	enum sealing_why lost; /* not SEALING_OK: password is the sealed text, which this unit cannot open; kept until it is entered again */
	char *password, *host, *username, *fp, *protocol; /* protocol: "" is SSH */
	int tcp_port;
};

struct key {
	char *name, *type, *public, *fp, *made, *by;
	char *pem; /* its private half; NULL: not on this unit */
	enum sealing_why lost; /* as a secret's: pem is the sealed text */
};

/* A key being made or pasted: ssh-keygen running on its file. */
struct keyrun {
	struct systems *s;
	struct sysproc *proc;
	char name[33], type[16], by[256], file[300];
	bool made;                                  /* made here, else pasted */
	unsigned char blob[SSHKEY_BLOB_MAX];        /* the public half it must have (len 0: any) */
	size_t bloblen;
	char *pem;                                  /* as it will be kept */
	unsigned char got[SSHKEY_BLOB_MAX];         /* the public half ssh-keygen says it has */
	size_t gotlen;
	struct saver_job job;                       /* its save, once ssh-keygen has ended */
	bool saving;
	struct syschange *ch;
	const char *end;                            /* why it is being ended, NULL if it is not */
	systems_may_fn may;                         /* a paste's asker */
	systems_import_fn done;
	void *arg;
};

struct systems {
	char *dir, *keygen, *run;
	struct loop *l;
	struct saver *saver;
	struct syschange *to; /* a copy's: its files go there */
	systems_audit_fn audit;
	void *audit_arg;
	void (*log)(const char *);
	systems_taken_fn taken;
	void *taken_arg;
	long keygen_ms;
	char *broken;
	bool unformed; /* the secrets are not in the form wanted: writing them failed */
	bool has[SYS_MAX];
	struct sysdef defs[SYS_MAX];
	struct secret secrets[SYS_MAX];
	unsigned pw_gen[SYS_MAX];
	struct key keys[SYSTEMS_MAX_KEYS]; /* by name, the letter case aside */
	int nkeys;
	struct keyrun *making, *pasting;
	unsigned files;
	struct {
		bool any, done;
		char name[33], type[16], by[256], started[40], error[ERRLEN];
	} job;
	void (*changed)(void *);
	void *changed_arg;
};

__attribute__((format(printf, 3, 4)))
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

#define NO_MEMORY "cannot allocate memory"

static int at(int n)
{
	return sys_is(n) ? n - SYS_FIRST : -1;
}

static void wipe(char **s)
{
	if (*s != NULL)
		explicit_bzero(*s, strlen(*s));
	free(*s);
	*s = NULL;
}

static void secret_free(struct secret *c)
{
	wipe(&c->password);
	free(c->host);
	free(c->username);
	free(c->fp);
	free(c->protocol);
	*c = (struct secret){0};
}

static void key_free(struct key *k)
{
	free(k->name);
	free(k->type);
	free(k->public);
	free(k->fp);
	free(k->made);
	free(k->by);
	wipe(&k->pem);
	*k = (struct key){0};
}

__attribute__((format(printf, 5, 6)))
static void tell(struct systems *s, const char *by, int system, const char *safe, const char *fmt, ...)
{
	struct buf b = {0};
	va_list ap;
	char *t = NULL;
	if (s->audit == NULL)
		return;
	va_start(ap, fmt);
	if (vasprintf(&t, fmt, ap) >= 0)
		buf_adds(&b, t);
	va_end(ap);
	free(t);
	struct sysmark m = {.system = system, .safe = safe, .unit_only = system == 0};
	s->audit(s->audit_arg, by, buf_str(&b), &m);
	buf_free(&b);
}

static void changed(struct systems *s)
{
	if (s->changed != NULL)
		s->changed(s->changed_arg);
}

void systems_on_change(struct systems *s, void (*fn)(void *), void *arg)
{
	s->changed = fn;
	s->changed_arg = arg;
}

const char *systems_err(const struct systems *s)
{
	return s->broken;
}

/* A change on its way: the store as it will be, and the files that make it so, in their
 * order. The first need of them make the change; one after those that cannot be written leaves
 * it made, and is said (late). */
struct syschange {
	struct systems *s;
	struct systems next; /* s's own five lists copied, the rest shared */
	struct {
		const char *file;
		struct buf out;
	} w[3], undo; /* undo: written if the second of two needed cannot be */
	int nw, need, wrote;
	const char *late; /* "...: %s", or NULL */
	char late_name[40];
	int drop;         /* the system whose secret goes if the late file fails, 0 for none */
	int dropped;      /* the system whose password, one that cannot be read, goes, 0 for none; and why */
	const char *dropped_why;
	int gen;          /* the system whose password was set or cleared, 0 for none */
	/* the record's line */
	char by[256], safe[128], *line;
	int about;
	bool line_whole;  /* only if every file was written */
	char ids_why[256]; /* why the second copy of the ids was not written: for the log */
};

static int refused(const struct systems *s, char *err, size_t errlen)
{
	if (s->broken == NULL)
		return 0;
	return fail(err, errlen, "the defined systems could not be loaded, and cannot be changed: %s", s->broken);
}

/* ---- the secrets' record ---- */

/* The record's fingerprint of an accepted host key; "none" for none. */
static void host_key_fp(const char *host_key, char out[SSHKEY_FP_LEN])
{
	if (host_key[0] == '\0') {
		snprintf(out, SSHKEY_FP_LEN, "none");
		return;
	}
	const char *b64 = strrchr(host_key, ' ');
	b64 = b64 != NULL ? b64 + 1 : host_key;
	size_t n = strlen(b64);
	unsigned char *blob = malloc(n + 1);
	long len = blob != NULL ? sshkey_b64_decode(b64, n, blob, n) : -1;
	if (len < 0)
		snprintf(out, SSHKEY_FP_LEN, "unreadable");
	else
		sshkey_fingerprint(blob, (size_t)len, out);
	free(blob);
}

/* The protocol a login is sent by, as a record has it: "" is SSH; what it is sealed for has the name. */
static const char *protocol_of(const struct sysdef *d)
{
	return strcmp(d->protocol, SYS_SSH) == 0 ? "" : d->protocol;
}

/* Never, for a system people log in to by hand, nor for a screen: its login is typed on mothership, and a
 * record with a domain is not even read (read_secrets). */
static bool saved_for(const struct secret *c, const struct sysdef *d)
{
	return !sysdef_telnet(d) && !sysdef_screen(d) && strcmp(c->protocol, protocol_of(d)) == 0 && strcmp(c->host, d->host) == 0 &&
	       c->tcp_port == d->tcp_port && strcmp(c->username, d->username) == 0;
}

/* A secret of password, saved for d as it is. */
static int record_of(struct secret *c, const char *password, const struct sysdef *d)
{
	char fp[SSHKEY_FP_LEN];
	host_key_fp(d->host_key, fp);
	*c = (struct secret){.set = true, .password = strdup(password), .host = strdup(d->host),
			     .username = strdup(d->username), .fp = strdup(fp), .tcp_port = d->tcp_port,
			     .protocol = strdup(protocol_of(d))};
	if (c->protocol != NULL && c->password != NULL && c->host != NULL && c->username != NULL && c->fp != NULL)
		return 0;
	secret_free(c);
	return -1;
}

/* ---- the files ---- */

static void quoted(struct buf *b, const char *before, const char *s)
{
	buf_adds(b, before);
	gj_quote(b, s, strlen(s));
}

static void wiped(struct buf *b)
{
	b->secret = true;
	buf_free(b);
	*b = (struct buf){0};
}

/* The secrets as write_secrets_as made them, split into what the two files hold: in the form wanted,
 * and what this unit cannot open ("lost") sealed as it was. */
static int split(const struct buf *all, const bool want, struct sealing *sl, struct buf *plain, struct buf *sealed,
		 int *nplain, int *nsealed)
{
	struct gj *doc = NULL;
	bool ok = gj_parse(all->p, all->len, &doc, NULL, 0) == 0;
	buf_adds(plain, "{");
	buf_adds(sealed, "{");
	for (const struct gj *m = ok ? doc->child : NULL; m != NULL; m = m->next) {
		const bool systems = strcmp(m->key, "systems") == 0;
		const char *sep[2] = {"", ""};
		if (!systems) {
			buf_adds(plain, ",");
			buf_adds(sealed, ",");
		}
		buf_addf(plain, "\"%s\":{", m->key);
		buf_addf(sealed, "\"%s\":{", m->key);
		for (const struct gj *v = m->child; v != NULL && ok; v = v->next) {
			const char *text = "", *host = "", *user = "", *fp = "", *proto = "";
			char port[16] = "0";
			int64_t n = 0;
			bool lost = false;
			for (const struct gj *f = v->child; f != NULL; f = f->next) {
				if (strcmp(f->key, "password") == 0 || strcmp(f->key, "private_key") == 0)
					text = f->s;
				else if (strcmp(f->key, "host") == 0)
					host = f->s;
				else if (strcmp(f->key, "username") == 0)
					user = f->s;
				else if (strcmp(f->key, "host_key_fingerprint") == 0 || strcmp(f->key, "fingerprint") == 0)
					fp = f->s;
				else if (strcmp(f->key, "protocol") == 0)
					proto = f->s;
				else if (strcmp(f->key, "tcp_port") == 0 && gj_int(f, 0, 65535, &n) == 0)
					snprintf(port, sizeof port, "%d", (int)n);
				else if (strcmp(f->key, "lost") == 0)
					lost = true;
			}
			const char *const bs[] = {v->key, host, port, user, fp, proto[0] != '\0' ? proto : SYS_SSH, NULL},
					  *const bk[] = {v->key, fp, NULL};
			char *made = want && !lost ? sealing_seal(sl, systems ? "system-password" : "system-key",
								  systems ? bs : bk, text, strlen(text)) : NULL;
			ok = lost || !want || made != NULL;
			struct buf *b = want || lost ? sealed : plain;
			++*(want || lost ? nsealed : nplain);
			quoted(b, sep[b == sealed], v->key);
			sep[b == sealed] = ",";
			quoted(b, systems ? ":{\"password\":" : ":{\"private_key\":", made != NULL ? made : text);
			if (host[0] != '\0')
				quoted(b, ",\"host\":", host);
			if (n != 0)
				buf_addf(b, ",\"tcp_port\":%s", port);
			if (user[0] != '\0')
				quoted(b, ",\"username\":", user);
			if (proto[0] != '\0')
				quoted(b, ",\"protocol\":", proto);
			if (fp[0] != '\0')
				quoted(b, systems ? ",\"host_key_fingerprint\":" : ",\"fingerprint\":", fp);
			buf_adds(b, "}");
			free(made);
			if (!lost && *text != '\0')
				explicit_bzero((char *)(uintptr_t)text, strlen(text));
		}
		buf_adds(plain, "}");
		buf_adds(sealed, "}");
	}
	buf_adds(plain, "}");
	buf_adds(sealed, "}");
	gj_free(doc);
	return ok ? 0 : -1;
}

static int put_secrets(const char *dir, const struct buf *all, char *err, size_t errlen)
{
	struct sealing sl = {0};
	struct buf b[2] = {{.secret = true}, {0}}, out[2] = {{.secret = true}, {0}};
	int n[2] = {0, 0}, rc = -1;
	const bool want = sealing_wanted(); /* once: what is written is of one form */
	char path[4096];
	struct stat st;
	if (split(all, want, &sl, &b[0], &b[1], &n[0], &n[1]) != 0) {
		fail(err, errlen, "the systems' secrets could not be encrypted (con-key status)");
		goto out;
	}
	for (int i = 0; i < 2; i++)
		sys_json_indent(&out[i], buf_str(&b[i]), b[i].len);
	if (b[0].oom || b[1].oom || out[0].oom || out[1].oom) {
		fail(err, errlen, NO_MEMORY);
		goto out;
	}
	/* one with nothing in it goes; the plain one stays, empty, where that is the form */
	safefile_join(path, sizeof path, dir, SYSTEMS_SECRETS_FILE);
	bool keep = n[0] > 0 || (!want && (lstat(path, &st) == 0 || n[1] == 0));
	rc = sealing_put_both(dir, want, SYSTEMS_SECRETS_FILE, keep ? &out[0] : NULL, SYSTEMS_SEALED_FILE,
			      n[1] > 0 ? &out[1] : NULL, err, errlen);
out:
	sealing_end(&sl);
	for (int i = 0; i < 2; i++) {
		buf_free(&b[i]);
		buf_free(&out[i]);
	}
	return rc;
}

static int write_file(const struct systems *s, const char *file, const struct buf *b, char *err, size_t errlen)
{
	char path[4096];
	if (sealing_not_whole(err, errlen)) /* the definitions neither: a login belongs to one */
		return -1;
	if (strcmp(file, SYSTEMS_SECRETS_FILE) == 0)
		return put_secrets(s->dir, b, err, errlen);
	safefile_join(path, sizeof path, s->dir, file);
	return safefile_write(path, b->p, b->len, 0600, 1, err, errlen);
}

/* A file of s's, from the JSON in b (freed, wiped): written, or put with the change s is the
 * copy of. */
static int write_json(struct systems *s, const char *file, struct buf *b, char *err, size_t errlen)
{
	struct buf out = {.secret = true};
	int rc = 0;
	sys_json_indent(&out, buf_str(b), b->len);
	if (b->oom || out.oom) {
		rc = fail(err, errlen, NO_MEMORY);
	} else if (s->to != NULL) { /* a change's: written later */
		s->to->w[s->to->nw].file = file;
		s->to->w[s->to->nw++].out = out;
		out = (struct buf){0};
	} else {
		rc = write_file(s, file, &out, err, errlen);
	}
	wiped(b);
	wiped(&out);
	return rc;
}

static int write_defs(struct systems *s, char *err, size_t errlen)
{
	struct buf b = {0};
	const char *sep = "";
	buf_adds(&b, "{\"systems\":[");
	for (int i = 0; i < SYS_MAX; i++)
		if (s->has[i]) {
			buf_addf(&b, "%s{", sep);
			sysdef_json_file(&b, &s->defs[i]);
			buf_adds(&b, "}");
			sep = ",";
		}
	buf_adds(&b, "]}");
	return write_json(s, SYSTEMS_FILE, &b, err, errlen);
}

static void log_line(const struct systems *s, const char *text, const char *why)
{
	char l[ERRLEN + 128];
	snprintf(l, sizeof l, "%s%s", text, why);
	if (s->log != NULL)
		s->log(l);
}

#define IDS_NOT_WRITTEN "the second copy of the systems' ids could not be written: "

/* Go's takeIDs: every system of the store its id, and both files saying so. What cannot be written holds all the
 * same. 0, or -1: no random numbers. */
static int take_ids(struct systems *s, char *err, size_t errlen)
{
	struct keptid kept[SYS_MAX];
	char unit[UNITID_LEN], had[SYS_MAX][SYSID_LEN], l[SYSLABEL_LEN], why[ERRLEN] = "";
	(void)unitid_read(s->dir, unit);
	for (int i = 0; i < SYS_MAX; i++)
		memcpy(had[i], s->defs[i].id, SYSID_LEN);
	int rc = sysids_take(s->defs, s->has, kept, sysids_read(s->dir, kept), unit, false, err, errlen);
	if (rc < 0)
		return -1;
	for (int i = 0; i < SYS_MAX; i++)
		if (s->has[i] && had[i][0] != '\0' && strcmp(had[i], s->defs[i].id) != 0) {
			snprintf(why, sizeof why, "%s had an id that cannot be used, and has a new one: a mothership takes it for another system",
				 sys_label(SYS_FIRST + i, l));
			log_line(s, "system ", why);
		}
	if (rc > 0 && write_defs(s, why, sizeof why) != 0) /* in the other file alone they would be of systems that do not have them */
		log_line(s, "the systems' ids could not be written: ", why);
	else if (sysids_write(s->dir, s->defs, s->has, why, sizeof why) != 0)
		log_line(s, IDS_NOT_WRITTEN, why);
	return 0;
}

static void key_json(struct buf *b, const struct key *k)
{
	quoted(b, "\"name\":", k->name);
	quoted(b, ",\"type\":", k->type);
	quoted(b, ",\"public\":", k->public);
	quoted(b, ",\"fingerprint\":", k->fp);
	quoted(b, ",\"made\":", k->made);
	quoted(b, ",\"by\":", k->by);
}

static int write_keys(struct systems *s, char *err, size_t errlen)
{
	struct buf b = {0};
	buf_adds(&b, s->nkeys > 0 ? "{\"keys\":[" : "{\"keys\":null"); /* Go's, once the last has gone */
	for (int i = 0; i < s->nkeys; i++) {
		buf_adds(&b, i > 0 ? ",{" : "{");
		key_json(&b, &s->keys[i]);
		buf_adds(&b, "}");
	}
	buf_adds(&b, s->nkeys > 0 ? "]}" : "}");
	return write_json(s, SYSTEMS_KEYS_FILE, &b, err, errlen);
}

/* The secrets whole, for write_file, which puts them in the form wanted when it writes; its errors
 * never quote a secret. With none to keep, none is made (unless always). */
static int write_secrets_as(struct systems *s, bool always, char *err, size_t errlen)
{
	char path[4096];
	struct stat st;
	bool any = false;
	for (int i = 0; i < SYS_MAX; i++)
		any |= s->secrets[i].set;
	for (int i = 0; i < s->nkeys; i++)
		any |= s->keys[i].pem != NULL;
	safefile_join(path, sizeof path, s->dir, SYSTEMS_SECRETS_FILE);
	if (!any && !always && lstat(path, &st) != 0 && errno == ENOENT) {
		safefile_join(path, sizeof path, s->dir, SYSTEMS_SEALED_FILE);
		if (lstat(path, &st) != 0 && errno == ENOENT)
			return 0;
	}
	struct buf b = {.secret = true};
	const char *sep = "";
	buf_adds(&b, "{\"systems\":{");
	for (int i = 0; i < SYS_MAX; i++) {
		const struct secret *c = &s->secrets[i];
		if (!c->set)
			continue;
		buf_addf(&b, "%s\"%d\":{", sep, SYS_FIRST + i);
		quoted(&b, "\"password\":", c->password);
		if (c->host[0] != '\0')
			quoted(&b, ",\"host\":", c->host);
		if (c->tcp_port != 0)
			buf_addf(&b, ",\"tcp_port\":%d", c->tcp_port);
		if (c->username[0] != '\0')
			quoted(&b, ",\"username\":", c->username);
		if (c->protocol[0] != '\0')
			quoted(&b, ",\"protocol\":", c->protocol);
		if (c->fp[0] != '\0')
			quoted(&b, ",\"host_key_fingerprint\":", c->fp);
		buf_adds(&b, c->lost ? ",\"lost\":true}" : "}");
		sep = ",";
	}
	buf_adds(&b, "}");
	/* the private halves by name, as Go writes a map: in the names' byte order */
	const char *last = "";
	sep = ",\"keys\":{";
	for (;;) {
		const struct key *next = NULL;
		for (int i = 0; i < s->nkeys; i++) {
			const struct key *k = &s->keys[i];
			if (k->pem != NULL && strcmp(k->name, last) > 0 && (next == NULL || strcmp(k->name, next->name) < 0))
				next = k;
		}
		if (next == NULL)
			break;
		quoted(&b, sep, next->name);
		quoted(&b, ":{\"private_key\":", next->pem);
		quoted(&b, ",\"fingerprint\":", next->fp);
		buf_adds(&b, next->lost ? ",\"lost\":true}" : "}");
		last = next->name;
		sep = ",";
	}
	buf_adds(&b, last[0] != '\0' ? "}}" : "}");
	return write_json(s, SYSTEMS_SECRETS_FILE, &b, err, errlen);
}

static int write_secrets(struct systems *s, char *err, size_t errlen)
{
	return write_secrets_as(s, false, err, errlen);
}

/* A private file of the state directory read: 0 and its bytes, 1 for none, -1 with the text. */
static int read_file(const char *dir, const char *file, char *path, size_t pathlen, char **data, size_t *len,
		     char *err, size_t errlen)
{
	safefile_join(path, pathlen, dir, file);
	if (safefile_read_private(path, 0, NULL, data, len, err, errlen) == 0)
		return 0;
	struct stat st;
	return lstat(path, &st) != 0 && errno == ENOENT ? 1 : -1;
}

/* No two systems with one name, nor SSH to two on one TCP port (defs by number, their n 0
 * where there is none). */
static int check_unique(const struct sysdef *defs, const bool *has, char *err, size_t errlen)
{
	char a[SYSLABEL_LEN], b[SYSLABEL_LEN];
	for (int i = 0; i < SYS_MAX; i++)
		for (int k = 0; has[i] && k < i; k++) {
			if (!has[k])
				continue;
			sys_label(SYS_FIRST + k, a);
			sys_label(SYS_FIRST + i, b);
			if (strcmp(defs[i].name, defs[k].name) == 0)
				return fail(err, errlen, "systems %s and %s are both named \"%s\"", a, b, defs[i].name);
		}
	for (int i = 0; i < SYS_MAX; i++)
		for (int k = 0; has[i] && k < i; k++)
			if (has[k] && sysdef_ssh_at(&defs[i]) != 0 && sysdef_ssh_at(&defs[i]) == sysdef_ssh_at(&defs[k]))
				return fail(err, errlen, "SSH to systems %s and %s would both be on TCP port %d",
					    sys_label(SYS_FIRST + k, a), sys_label(SYS_FIRST + i, b),
					    sysdef_ssh_at(&defs[i]));
	return 0;
}

/* The top value of a file: an object or null, else Go's error for it. */
static int top_object(const struct gj *v, const char *gotype, char *err, size_t errlen)
{
	if (v->type == GJ_OBJECT || v->type == GJ_NULL)
		return 0;
	return fail(err, errlen, "json: cannot unmarshal %s into Go value of type %s", gj_kind(v), gotype);
}

/* A member's list of objects, each given to one(ctx, element, its path). */
static int each(const struct gj *doc, const char *member, const char *top, const char *gotype,
		int (*one)(void *ctx, const struct gj *v, const char *path, char *err, size_t errlen), void *ctx,
		char *err, size_t errlen)
{
	for (const struct gj *m = doc->child; m != NULL; m = m->next) {
		if (!gj_field(m, member) || m->type == GJ_NULL)
			continue;
		if (m->type != GJ_ARRAY)
			return fail(err, errlen, "json: cannot unmarshal %s into Go struct field %s.%s of type []%s",
				    gj_kind(m), top, m->key, gotype);
		int i = 0;
		for (const struct gj *v = m->child; v != NULL; v = v->next, i++) {
			char path[64];
			snprintf(path, sizeof path, "%.40s.%d", m->key, i);
			if (v->type != GJ_OBJECT && v->type != GJ_NULL)
				return fail(err, errlen, "json: cannot unmarshal %s into %s.%s of type %s",
					    gj_kind(v), top, path, gotype);
			if (one(ctx, v, path, err, errlen) != 0)
				return -1;
		}
	}
	return 0;
}

struct defs_ctx {
	struct sysdef defs[SYS_MAX];
	bool has[SYS_MAX];
	struct sysdef read[SYS_MAX + 1]; /* in the file's order: checked once all is decoded */
	int nread;
};

static int one_def(void *arg, const struct gj *v, const char *path, char *err, size_t errlen)
{
	struct defs_ctx *c = arg;
	struct sysdef_in in;
	struct sysdef d;
	sysdef_in_init(&in, false);
	if (gjd_members(v, in.fields, in.nfields, "defsFile", path, false, err, errlen) != 0) {
		gjd_free(in.fields, in.nfields);
		return -1;
	}
	if (sysdef_decoded(&in, &d) != 0)
		return fail(err, errlen, NO_MEMORY);
	if (sysdef_loaded(&d) != 0) {
		sysdef_free(&d);
		return fail(err, errlen, NO_MEMORY);
	}
	if (c->nread == SYS_MAX + 1) { /* one more than can be is enough to be refused */
		sysdef_free(&d);
		return 0;
	}
	c->read[c->nread++] = d;
	return 0;
}

/* Read the definitions' bytes; name begins the errors. */
static int parse_defs(const char *name, const char *data, size_t len, struct defs_ctx *c, char *err, size_t errlen)
{
	struct gj *doc = NULL;
	char why[1500], l[SYSLABEL_LEN];
	int rc = gj_parse(data, len, &doc, why, sizeof why);
	if (rc == 0)
		rc = top_object(doc, "systems.defsFile", why, sizeof why);
	if (rc == 0)
		rc = each(doc, "systems", "defsFile", "systems.Def", one_def, c, why, sizeof why);
	gj_free(doc);
	if (rc != 0)
		fail(err, errlen, "%s: %s", name, why);
	for (int i = 0; i < c->nread; i++) {
		struct sysdef *d = &c->read[i];
		int k = at(d->n);
		if (rc == 0 && sysdef_validate(d, true, why, sizeof why) != 0)
			rc = fail(err, errlen, "%s: system %s: %s", name, sys_label(d->n, l), why);
		if (rc == 0 && c->has[k])
			rc = fail(err, errlen, "%s: system %s is there twice", name, sys_label(d->n, l));
		if (rc != 0) {
			sysdef_free(d);
			continue;
		}
		c->defs[k] = *d;
		c->has[k] = true;
	}
	c->nread = 0;
	if (rc == 0 && check_unique(c->defs, c->has, why, sizeof why) != 0)
		rc = fail(err, errlen, "%s: %s", name, why);
	for (int i = 0; rc != 0 && i < SYS_MAX; i++) {
		if (c->has[i])
			sysdef_free(&c->defs[i]);
		c->has[i] = false;
	}
	return rc;
}

/* ---- keys ---- */

static struct key *find_key(struct key *keys, int n, const char *name)
{
	for (int i = 0; i < n; i++)
		if (strcasecmp(keys[i].name, name) == 0)
			return &keys[i];
	return NULL;
}

/* The key named name whose private half is here, NULL if there is none. */
static const struct key *usable(const struct systems *s, const char *name)
{
	const struct key *k = find_key((struct key *)s->keys, s->nkeys, name);
	return k != NULL && k->pem != NULL && !k->lost ? k : NULL;
}

static int check_key_name(const char *name, char *err, size_t errlen)
{
	if (sys_valid_name(name))
		return 0;
	struct buf q = {0};
	go_quote(&q, name, strlen(name));
	fail(err, errlen, "the key's name: 1 to 32 letters, digits, '.', '-' and '_' (not %s)", buf_str(&q));
	buf_free(&q);
	return -1;
}

static const struct {
	const char *type, *ssh, *t, *b;
	int rsa_bits;
} made_types[] = {
	{"ecdsa-p384", "ecdsa-sha2-nistp384", "ecdsa", "384", 0},
	{"ecdsa-p521", "ecdsa-sha2-nistp521", "ecdsa", "521", 0},
	{"rsa-4096", "ssh-rsa", "rsa", "4096", 4096},
	{"rsa-3072", "ssh-rsa", "rsa", "3072", 3072},
	{"rsa-2048", "ssh-rsa", "rsa", "2048", 2048},
};
#define NMADE ((int)(sizeof made_types / sizeof made_types[0]))

static int made_type(const char *type)
{
	for (int i = 0; i < NMADE; i++)
		if (strcmp(made_types[i].type, type) == 0)
			return i;
	return -1;
}

/* RFC 3339, as Go's time.Time reads it from JSON. */
static bool is_time(const char *s)
{
	static const char form[] = "dddd-dd-ddTdd:dd:dd";
	for (int i = 0; form[i] != '\0'; i++, s++)
		if (form[i] == 'd' ? *s < '0' || *s > '9' : *s != form[i])
			return false;
	if (*s == '.')
		s += 1 + strspn(s + 1, "0123456789");
	if (strcmp(s, "Z") == 0)
		return true;
	return (*s == '+' || *s == '-') && strlen(s) == 6 && s[3] == ':' && strspn(s + 1, "0123456789") == 2 &&
	       strspn(s + 4, "0123456789") == 2;
}

/* Check one key's public description as read. */
static int check_key(const struct key *k, char *err, size_t errlen)
{
	if (check_key_name(k->name, err, errlen) != 0)
		return -1;
	char *copy = strdup(k->public), *f[4] = {0}, *save = NULL;
	unsigned char *blob = malloc(strlen(k->public) + 1);
	int n = 0, rc = -1;
	char type[SSHKEY_TYPE_LEN] = "", fp[SSHKEY_FP_LEN];
	for (char *w = copy ? strtok_r(copy, " \t\r\n\v\f", &save) : NULL; w != NULL && n < 4;
	     w = strtok_r(NULL, " \t\r\n\v\f", &save))
		f[n++] = w;
	long len;
	int t = made_type(k->type);
	if (copy == NULL || blob == NULL)
		fail(err, errlen, NO_MEMORY);
	else if (n != 3 || strcmp(f[2], k->name) != 0)
		fail(err, errlen, "key %s: its public line is not TYPE KEY NAME", k->name);
	else if ((len = sshkey_b64_decode(f[1], strlen(f[1]), blob, strlen(f[1]))) < 0)
		fail(err, errlen, "key %s: its public line is not base64", k->name);
	else if (sshkey_blob_type(blob, (size_t)len, type, NULL, 0) != 0 || strcmp(type, f[0]) != 0)
		fail(err, errlen, "key %s: its public line is not one SSH key", k->name);
	else if (t >= 0 ? strcmp(made_types[t].ssh, type) != 0 : strcmp(k->type, "imported") != 0) {
		struct buf q = {0};
		go_quote(&q, k->type, strlen(k->type));
		fail(err, errlen, "key %s: type %s does not match its key (%s)", k->name, buf_str(&q), type);
		buf_free(&q);
	} else {
		sshkey_fingerprint(blob, (size_t)len, fp);
		if (strcmp(fp, k->fp) != 0)
			fail(err, errlen, "key %s: its fingerprint is not its key's", k->name);
		else if (strlen(k->by) > 64 || sys_has_control(k->by))
			fail(err, errlen, "key %s: who made it is not a user name", k->name);
		else
			rc = 0;
	}
	free(blob);
	free(copy);
	return rc;
}

struct keys_ctx {
	struct key keys[SYSTEMS_MAX_KEYS];
	int n, seen;
};

static int one_key(void *arg, const struct gj *v, const char *path, char *err, size_t errlen)
{
	struct keys_ctx *c = arg;
	struct gjd_str s[6];
	for (int i = 0; i < 6; i++)
		s[i] = (struct gjd_str){.s = ""};
	s[4].s = "0001-01-01T00:00:00Z";
	const struct gjd_field f[] = {{"name", GJD_STR, &s[0]}, {"type", GJD_STR, &s[1]}, {"public", GJD_STR, &s[2]},
				      {"fingerprint", GJD_STR, &s[3]}, {"made", GJD_STR, &s[4]}, {"by", GJD_STR, &s[5]}};
	if (gjd_members(v, f, 6, "keysFile", path, false, err, errlen) != 0)
		return -1;
	if (!is_time(s[4].s)) {
		struct buf q = {0};
		go_quote(&q, s[4].s, strlen(s[4].s));
		fail(err, errlen, "parsing time %s as \"2006-01-02T15:04:05Z07:00\": cannot parse it", buf_str(&q));
		buf_free(&q);
		return -1;
	}
	if (++c->seen > SYSTEMS_MAX_KEYS)
		return 0;
	struct key k = {.name = strdup(s[0].s), .type = strdup(s[1].s), .public = strdup(s[2].s),
			.fp = strdup(s[3].s), .made = strdup(s[4].s), .by = strdup(s[5].s)};
	if (!k.name || !k.type || !k.public || !k.fp || !k.made || !k.by) {
		key_free(&k);
		return fail(err, errlen, NO_MEMORY);
	}
	c->keys[c->n++] = k;
	return 0;
}

static void keys_ctx_free(struct keys_ctx *c)
{
	for (int i = 0; i < c->n; i++)
		key_free(&c->keys[i]);
	c->n = 0;
}

static int parse_keys(const char *name, const char *data, size_t len, struct keys_ctx *c, char *err, size_t errlen)
{
	struct gj *doc = NULL;
	char why[1500];
	int rc = gj_parse(data, len, &doc, why, sizeof why);
	if (rc == 0)
		rc = top_object(doc, "systems.keysFile", why, sizeof why);
	if (rc == 0)
		rc = each(doc, "keys", "keysFile", "systems.Key", one_key, c, why, sizeof why);
	gj_free(doc);
	if (rc == 0 && c->seen > SYSTEMS_MAX_KEYS)
		rc = fail(why, sizeof why, "%d keys; at most %d", c->seen, SYSTEMS_MAX_KEYS);
	for (int i = 0; rc == 0 && i < c->n; i++) {
		rc = check_key(&c->keys[i], why, sizeof why);
		const struct key *o = rc == 0 ? find_key(c->keys, i, c->keys[i].name) : NULL;
		if (o != NULL)
			rc = fail(why, sizeof why, "keys %s and %s have one name", o->name, c->keys[i].name);
	}
	if (rc != 0) {
		fail(err, errlen, "%s: %s", name, why);
		keys_ctx_free(c);
		return -1;
	}
	/* by name, the letter case aside */
	for (int i = 1; i < c->n; i++)
		for (int k = i; k > 0 && strcasecmp(c->keys[k].name, c->keys[k - 1].name) < 0; k--) {
			struct key t = c->keys[k];
			c->keys[k] = c->keys[k - 1];
			c->keys[k - 1] = t;
		}
	return 0;
}

/* ---- opening ---- */

/* What reading the secrets file found that must be written away, and said. */
struct found {
	bool rewrite;
	bool opened; /* what the sealed file has could be in clear, or is: of some of it */
	bool unread; /* of some of it nobody knows (SEALING_FAILED) */
	bool pin_dropped[SYS_MAX], pasted[SYS_MAX];
	struct sealing con_key;
	struct syslist unpaired;
};

/* A private half of the file: kept with the key it pairs with, else its name noted. */
static int take_private(struct systems *s, struct found *f, const char *name, const char *pem, const char *fp, bool sealed)
{
	struct key *k = find_key(s->keys, s->nkeys, name);
	if (k != NULL && strcmp(k->name, name) == 0 && strcmp(k->fp, fp) == 0) {
		if (sealed) {
			if (k->pem != NULL) /* in clear too: written later, by an image that does not know the other */
				return (f->opened = true), 0;
			const char *const bind[] = {name, fp, NULL};
			size_t n;
			k->pem = sealing_open(&f->con_key, "system-key", bind, pem, &n, &k->lost);
			if (k->pem != NULL)
				return (f->opened = true), 0;
			f->unread |= k->lost == SEALING_FAILED;
		}
		wipe(&k->pem);
		return (k->pem = strdup(pem)) != NULL ? 0 : -1;
	}
	return syslist_has(&f->unpaired, name) ? 0 : syslist_add(&f->unpaired, name, strlen(name));
}

/* A system's secret of the file, checked against its definition (Go's Load). */
static int take_secret(struct systems *s, struct found *f, int n, const struct gjd_str *v, int tcp_port)
{
	int i = at(n);
	const char *password = v[0].s, *pasted = v[1].s;
	struct sysdef *d = &s->defs[i];
	secret_free(&s->secrets[i]);
	f->pin_dropped[i] = f->pasted[i] = false;
	if (password[0] == '\0' && pasted[0] == '\0')
		return 0;
	struct secret c = {.set = true, .password = strdup(password), .host = strdup(v[2].s),
			   .username = strdup(v[3].s), .fp = strdup(v[4].s), .tcp_port = tcp_port, .protocol = strdup(v[5].s)};
	if (!c.protocol || !c.password || !c.host || !c.username || !c.fp) {
		secret_free(&c);
		return -1;
	}
	if (!s->has[i] || !saved_for(&c, d)) {
		f->rewrite = true;
		secret_free(&c);
		return 0;
	}
	if (pasted[0] != '\0') {
		/* From before the key store: no build of this service wrote one (Go's moveKeys
		 * moves it; a card or a backup never brings one here). It is not used. */
		f->pasted[i] = f->rewrite = true;
	}
	char now[SSHKEY_FP_LEN];
	host_key_fp(d->host_key, now);
	if (password[0] == '\0') {
		secret_free(&c);
		return 0;
	}
	if (c.fp[0] == '\0') { /* a record from before the fingerprint: taken with the key accepted now */
		free(c.fp);
		c.fp = strdup(now);
		f->rewrite = true;
		if (c.fp == NULL) {
			secret_free(&c);
			return -1;
		}
	} else if (strcmp(c.fp, now) != 0) {
		/* a restore brought another accepted key: the password is never sent to it */
		f->pin_dropped[i] = f->rewrite = true;
		secret_free(&c);
		return 0;
	}
	s->secrets[i] = c;
	return 0;
}

/* A system's sealed password: as take_secret, but for one that is there in clear too. One that
 * this unit cannot open is kept as it is. */
static int take_sealed(struct systems *s, struct found *f, int n, const struct gjd_str *v, int tcp_port)
{
	int i = at(n);
	const struct sysdef *d = &s->defs[i];
	struct secret *c = &s->secrets[i];
	if (v[0].s[0] == '\0')
		return 0;
	if (c->set)
		return (f->opened = true), 0;
	*c = (struct secret){.set = true, .host = strdup(v[2].s), .username = strdup(v[3].s), .fp = strdup(v[4].s),
			     .tcp_port = tcp_port, .protocol = strdup(v[5].s)};
	if (c->protocol == NULL || c->host == NULL || c->username == NULL || c->fp == NULL)
		return -1;
	char now[SSHKEY_FP_LEN], num[16], port[16];
	if (s->has[i])
		host_key_fp(d->host_key, now);
	if (!s->has[i] || !saved_for(c, d) || strcmp(c->fp, now) != 0) {
		f->pin_dropped[i] = s->has[i] && saved_for(c, d);
		f->rewrite = true;
		secret_free(c);
		return 0;
	}
	snprintf(num, sizeof num, "%d", n);
	snprintf(port, sizeof port, "%d", tcp_port);
	const char *const bind[] = {num, c->host, port, c->username, c->fp,
				    c->protocol[0] != '\0' ? c->protocol : SYS_SSH, NULL};
	size_t len;
	c->password = sealing_open(&f->con_key, "system-password", bind, v[0].s, &len, &c->lost);
	f->opened |= c->password != NULL;
	f->unread |= c->lost == SEALING_FAILED;
	return c->password != NULL || (c->password = strdup(v[0].s)) != NULL ? 0 : -1;
}

/* One of the secrets files; its errors never quote it. */
static int load_secrets(struct systems *s, struct found *f, bool sealed, char *err, size_t errlen)
{
	char path[4096], *data = NULL;
	size_t len = 0;
	struct stat st;
	struct gj *doc = NULL;
	safefile_join(path, sizeof path, s->dir, sealed ? SYSTEMS_SEALED_FILE : SYSTEMS_SECRETS_FILE);
	if (lstat(path, &st) != 0)
		return errno == ENOENT ? 0 : fail(err, errlen, "lstat %s: %s", path, safefile_errstr(errno));
	if (S_ISLNK(st.st_mode))
		return fail(err, errlen, "%s is a link: the systems' secrets are read only from the file itself", path);
	if (st.st_mode & 077)
		return fail(err, errlen,
			    "%s can be read by others (mode %04o): it holds the systems' passwords and keys; want 0600",
			    path, (unsigned)(st.st_mode & 0777));
	if (geteuid() != 0 && st.st_uid != geteuid())
		return fail(err, errlen, "%s belongs to another account", path);
	if (safefile_read_alone(path, 0, &data, &len, err, errlen) != 0)
		return -1;
	int rc = -1;
	bool good = gj_parse(data, len, &doc, NULL, 0) == 0 && (doc->type == GJ_OBJECT || doc->type == GJ_NULL);
	/* the whole file's shape first, as Go decodes it before it looks */
	for (const struct gj *m = good ? doc->child : NULL; m != NULL; m = m->next) {
		bool systems = gj_field(m, "systems");
		if (!systems && !gj_field(m, "keys"))
			continue;
		good &= m->type == GJ_OBJECT || m->type == GJ_NULL;
		for (const struct gj *v = m->type == GJ_OBJECT ? m->child : NULL; v != NULL; v = v->next) {
			struct gjd_str x[7];
			struct gjd_int port = {0};
			const struct gjd_field fs[] = {{"password", GJD_STR, &x[0]}, {"key", GJD_STR, &x[1]},
						       {"host", GJD_STR, &x[2]}, {"username", GJD_STR, &x[3]},
						       {"host_key_fingerprint", GJD_STR, &x[4]}, {"tcp_port", GJD_INT, &port},
						       {"protocol", GJD_STR, &x[5]}, {"domain", GJD_STR, &x[6]}};
			const struct gjd_field fk[] = {{"private_key", GJD_STR, &x[0]}, {"fingerprint", GJD_STR, &x[1]}};
			for (int i = 0; i < 7; i++)
				x[i] = (struct gjd_str){.s = ""};
			good &= (v->type == GJ_OBJECT || v->type == GJ_NULL) &&
				gjd_members(v, systems ? fs : fk, systems ? 8 : 2, "", NULL, false, NULL, 0) == 0;
		}
	}
	if (!good) {
		fail(err, errlen, "%s: not the systems' secrets as the service writes them", path);
		goto out;
	}
	for (const struct gj *m = doc->child; m != NULL; m = m->next) {
		bool systems = gj_field(m, "systems");
		if (!systems && !gj_field(m, "keys"))
			continue;
		for (const struct gj *v = m->child; v != NULL; v = v->next) {
			struct gjd_str x[7];
			struct gjd_int port = {0};
			for (int i = 0; i < 7; i++)
				x[i] = (struct gjd_str){.s = ""};
			if (systems) {
				const struct gjd_field fs[] = {{"password", GJD_STR, &x[0]}, {"key", GJD_STR, &x[1]},
							       {"host", GJD_STR, &x[2]}, {"username", GJD_STR, &x[3]},
							       {"host_key_fingerprint", GJD_STR, &x[4]},
							       {"tcp_port", GJD_INT, &port}, {"protocol", GJD_STR, &x[5]}, {"domain", GJD_STR, &x[6]}};
				gjd_members(v, fs, 8, "", NULL, false, NULL, 0);
				int n = 0;
				char back[16];
				if (go_atoi(v->key, &n) == 0)
					snprintf(back, sizeof back, "%d", n);
				if (!sys_is(n) || strcmp(back, v->key) != 0) {
					struct buf q = {0};
					go_quote(&q, v->key, v->keylen);
					fail(err, errlen, "%s: no system %s", path, buf_str(&q));
					buf_free(&q);
					goto out;
				}
				if (x[6].s[0] != '\0') { /* a login with a domain, for a screen: no system here has one */
					f->rewrite = true;
					continue;
				}
				if ((sealed ? take_sealed : take_secret)(s, f, n, x, port.v) != 0)
					goto oom;
			} else {
				const struct gjd_field fk[] = {{"private_key", GJD_STR, &x[0]},
							       {"fingerprint", GJD_STR, &x[1]}};
				gjd_members(v, fk, 2, "", NULL, false, NULL, 0);
				if (!sys_valid_name(v->key) || x[0].s[0] == '\0' || strncmp(x[1].s, "SHA256:", 7) != 0) {
					fail(err, errlen, "%s: a key's private half that is not as the service writes it", path);
					goto out;
				}
				if (take_private(s, f, v->key, x[0].s, x[1].s, sealed) != 0)
					goto oom;
			}
		}
	}
	rc = 0;
	goto out;
oom:
	fail(err, errlen, NO_MEMORY);
out:
	gj_free(doc);
	explicit_bzero(data, len);
	free(data);
	return rc;
}

static struct systems *new_store(const struct systems_opts *o)
{
	struct systems *s = calloc(1, sizeof *s);
	if (s == NULL)
		return NULL;
	s->l = o->l;
	s->audit = o->audit;
	s->audit_arg = o->audit_arg;
	s->log = o->log;
	s->saver = o->saver;
	s->keygen_ms = o->keygen_ms > 0 ? o->keygen_ms : SYSTEMS_KEYGEN_MS;
	s->dir = strdup(o->dir);
	s->keygen = o->keygen != NULL ? strdup(o->keygen) : NULL;
	s->run = o->run != NULL ? strdup(o->run) : NULL;
	if (s->dir == NULL || (o->keygen != NULL && s->keygen == NULL) || (o->run != NULL && s->run == NULL)) {
		systems_free(s);
		return NULL;
	}
	return s;
}

struct systems *systems_broken(const struct systems_opts *o, const char *why)
{
	struct systems *s = new_store(o);
	if (s != NULL && (s->broken = strdup(why)) == NULL) {
		systems_free(s);
		return NULL;
	}
	return s;
}

/* Whether no secret is in the file of the form not wanted, but for those that cannot be opened. */
static bool in_form(const struct systems *s, const struct found *f)
{
	char path[4096];
	struct stat st;
	bool sealed = sealing_wanted();
	safefile_join(path, sizeof path, s->dir, sealed ? SYSTEMS_SECRETS_FILE : SYSTEMS_SEALED_FILE);
	return lstat(path, &st) != 0 || (!sealed && !f->opened);
}

struct systems *systems_open(const struct systems_opts *o, char *err, size_t errlen)
{
	struct systems *s = new_store(o);
	struct found f = {0};
	char path[4096], e[256], *data = NULL;
	size_t len = 0;
	if (s == NULL) {
		fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	struct defs_ctx *defs = calloc(1, sizeof *defs);
	struct keys_ctx *keys = calloc(1, sizeof *keys);
	int rc = defs != NULL && keys != NULL ? 0 : fail(err, errlen, NO_MEMORY);
	/* the files as they are at one moment, and as written again */
	safefile_join(path, sizeof path, s->dir, SYSTEMS_FILE);
	int lock = rc == 0 ? safefile_lock(path, SYSTEMS_LOCK_MS, err, errlen) : -1;
	if (lock == -1)
		rc = -1;
	if (rc == 0 && (rc = read_file(s->dir, SYSTEMS_FILE, path, sizeof path, &data, &len, err, errlen)) == 0) {
		rc = parse_defs(path, data, len, defs, err, errlen);
		free(data);
	}
	if (rc >= 0) {
		memcpy(s->defs, defs->defs, sizeof s->defs);
		memcpy(s->has, defs->has, sizeof s->has);
		if ((rc = read_file(s->dir, SYSTEMS_KEYS_FILE, path, sizeof path, &data, &len, err, errlen)) == 0) {
			rc = parse_keys(path, data, len, keys, err, errlen);
			free(data);
		}
	}
	if (rc >= 0) {
		memcpy(s->keys, keys->keys, sizeof s->keys);
		s->nkeys = keys->n;
		rc = load_secrets(s, &f, false, err, errlen);
		if (rc == 0)
			rc = load_secrets(s, &f, true, err, errlen);
		sealing_end(&f.con_key);
		if (rc != 0 || sealing_not_whole(NULL, 0))
			; /* used as they are */
		else if (f.rewrite || f.unpaired.n > 0)
			rc = write_secrets(s, err, errlen);
		else if (!f.unread && !in_form(s, &f)) /* no reason to do without the systems: said by reform */
			s->unformed = write_secrets(s, e, sizeof e) != 0;
		if (rc == 0)
			rc = take_ids(s, err, errlen);
	}
	safefile_unlock(lock);
	free(defs);
	free(keys);
	if (rc != 0) {
		syslist_free(&f.unpaired);
		systems_free(s);
		return NULL;
	}
	char l[SYSLABEL_LEN];
	for (int i = 0; i < SYS_MAX; i++)
		if (f.pasted[i])
			tell(s, "-", 0, NULL, "system %s's saved key was not moved to the keys, and is removed: paste it again under Keys",
			     sys_label(SYS_FIRST + i, l));
	const char *last = "";
	for (int k = 0; k < f.unpaired.n; k++) { /* by name */
		const char *next = NULL;
		for (int i = 0; i < f.unpaired.n; i++)
			if (strcmp(f.unpaired.v[i], last) > 0 && (next == NULL || strcmp(f.unpaired.v[i], next) < 0))
				next = f.unpaired.v[i];
		if (next == NULL)
			break;
		tell(s, "-", 0, NULL, "key %s: its private half no longer matches a key in the list and is removed", next);
		last = next;
	}
	for (int i = 0; i < SYS_MAX; i++)
		if (f.pin_dropped[i])
			tell(s, "-", SYS_FIRST + i, NULL,
			     "system %s: its saved password is removed: the accepted host key is not the one it was saved under",
			     sys_label(SYS_FIRST + i, l));
	syslist_free(&f.unpaired);
	return s;
}

static void keyrun_free(struct keyrun *r)
{
	char pub[310];
	if (r == NULL)
		return;
	if (r->proc != NULL)
		sysproc_destroy(r->proc);
	unlink(r->file);
	snprintf(pub, sizeof pub, "%s.pub", r->file);
	unlink(pub);
	wipe(&r->pem);
	free(r);
}

/* What a change replaces: the definitions, the secrets, the keys. */
static void lists_free(struct systems *s)
{
	for (int i = 0; i < SYS_MAX; i++) {
		if (s->has[i])
			sysdef_free(&s->defs[i]);
		s->has[i] = false;
		s->defs[i] = (struct sysdef){0};
		secret_free(&s->secrets[i]);
	}
	for (int i = 0; i < s->nkeys; i++)
		key_free(&s->keys[i]);
	s->nkeys = 0;
}

void systems_free(struct systems *s)
{
	if (s == NULL)
		return;
	if (s->saver != NULL)
		saver_drain(s->saver); /* a key's save in hand is of s */
	keyrun_free(s->making);
	if (s->pasting != NULL && s->pasting->done != NULL) /* its asker waits to be told */
		s->pasting->done(s->pasting->arg, NULL, "the unit's service is stopping");
	keyrun_free(s->pasting);
	lists_free(s);
	free(s->dir);
	free(s->keygen);
	free(s->run);
	free(s->broken);
	free(s);
}

/* ---- the systems ---- */

const struct sysdef *systems_def(const struct systems *s, int n)
{
	int i = at(n);
	return s != NULL && i >= 0 && s->has[i] ? &s->defs[i] : NULL;
}

int systems_count(const struct systems *s)
{
	int n = 0;
	for (int i = 0; i < SYS_MAX; i++)
		n += s->has[i];
	return n;
}

/* Why the saved login of d cannot be read, "" if it can or there is none (Go's whyLost). */
static const char *why_lost(const struct systems *s, const struct sysdef *d)
{
	const struct secret *c = &s->secrets[at(d->n)];
	const struct key *k = d->key[0] != '\0' ? find_key((struct key *)s->keys, s->nkeys, d->key) : NULL;
	return c->set && c->lost ? sealing_text(c->lost) : k != NULL && k->pem != NULL && k->lost ? sealing_text(k->lost) : "";
}

int systems_reform(struct systems *s, void (*lost)(void *arg, const char *what), void *arg, char *err, size_t errlen)
{
	char what[160], l[SYSLABEL_LEN];
	if (s->unformed)
		return fail(err, errlen, "the systems' secrets could not be written in the form wanted (con-key status)");
	bool unread = false;
	for (int i = 0; i < SYS_MAX; i++)
		unread |= s->secrets[i].set && s->secrets[i].lost == SEALING_FAILED;
	for (int i = 0; i < s->nkeys; i++)
		unread |= s->keys[i].pem != NULL && s->keys[i].lost == SEALING_FAILED;
	if (unread) /* (nothing is known to be lost) */
		return fail(err, errlen, "the systems' secrets cannot be read: %s", sealing_text(SEALING_FAILED));
	for (int i = 0; i < SYS_MAX; i++)
		if (s->secrets[i].set && s->secrets[i].lost) {
			snprintf(what, sizeof what, "the password of %s (%.64s)", sys_label(SYS_FIRST + i, l), s->defs[i].name);
			lost(arg, what);
		}
	for (int i = 0; i < s->nkeys; i++)
		if (s->keys[i].pem != NULL && s->keys[i].lost) {
			snprintf(what, sizeof what, "the key %.40s", s->keys[i].name);
			lost(arg, what);
		}
	return 0;
}

void systems_view(struct systems *s, int n, struct buf *b)
{
	const struct sysdef *d = systems_def(s, n);
	if (d == NULL)
		return;
	const char *why = why_lost(s, d);
	bool pw = s->secrets[at(n)].set && !s->secrets[at(n)].lost, key = d->key[0] != '\0' && usable(s, d->key) != NULL;
	buf_adds(b, "{");
	sysdef_json_view(b, d);
	buf_addf(b, ",\"password_set\":%s,\"key_missing\":%s,\"needs_credentials\":%s", pw ? "true" : "false",
		 d->key[0] != '\0' && !key ? "true" : "false", !pw && !key && sysdef_no_login(d) == NULL ? "true" : "false");
	if (why[0] != '\0')
		quoted(b, ",\"login_lost\":", why);
	quoted(b, ",\"protocol\":", sysdef_proto(d));
	buf_adds(b, "}");
}

void systems_views(struct systems *s, struct buf *b)
{
	const char *sep = "[";
	for (int i = 0; i < SYS_MAX; i++)
		if (s->has[i]) {
			buf_adds(b, sep);
			systems_view(s, SYS_FIRST + i, b);
			sep = ",";
		}
	buf_adds(b, sep[0] == '[' ? "[]" : "]");
}

/* ---- a change ---- */

static char *dup_or_null(const char *t)
{
	return t != NULL ? strdup(t) : NULL;
}

static bool lists_copy(struct systems *to, const struct systems *s)
{
	bool ok = true;
	for (int i = 0; i < SYS_MAX; i++) {
		const struct secret *c = &s->secrets[i];
		if (s->has[i]) {
			ok &= sysdef_copy(&to->defs[i], &s->defs[i]) == 0;
			to->has[i] = true;
		}
		if (!c->set)
			continue;
		struct secret *n = &to->secrets[i];
		*n = (struct secret){.set = true, .lost = c->lost, .password = strdup(c->password), .host = strdup(c->host),
				     .username = strdup(c->username), .fp = strdup(c->fp), .tcp_port = c->tcp_port,
				     .protocol = strdup(c->protocol)};
		ok &= n->protocol != NULL && n->password != NULL && n->host != NULL && n->username != NULL && n->fp != NULL;
	}
	for (int i = 0; i < s->nkeys; i++) {
		const struct key *k = &s->keys[i];
		struct key *n = &to->keys[to->nkeys++];
		*n = (struct key){.name = strdup(k->name), .type = strdup(k->type), .public = strdup(k->public),
				  .fp = strdup(k->fp), .made = strdup(k->made), .by = strdup(k->by), .pem = dup_or_null(k->pem), .lost = k->lost};
		ok &= n->name != NULL && n->type != NULL && n->public != NULL && n->fp != NULL && n->made != NULL &&
		      n->by != NULL && (k->pem == NULL || n->pem != NULL);
	}
	return ok;
}

void systems_change_free(struct syschange *ch)
{
	if (ch == NULL)
		return;
	lists_free(&ch->next);
	for (int i = 0; i < ch->nw; i++)
		wiped(&ch->w[i].out);
	wiped(&ch->undo.out);
	free(ch->line);
	free(ch);
}

static struct syschange *change_new(struct systems *s, const char *by, char *err, size_t errlen)
{
	if (refused(s, err, errlen) != 0)
		return NULL;
	struct syschange *ch = calloc(1, sizeof *ch);
	if (ch == NULL) {
		fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	ch->s = s;
	ch->next = *s;
	memset(ch->next.has, 0, sizeof ch->next.has);
	memset(ch->next.defs, 0, sizeof ch->next.defs);
	memset(ch->next.secrets, 0, sizeof ch->next.secrets);
	memset(ch->next.keys, 0, sizeof ch->next.keys);
	ch->next.nkeys = 0;
	ch->next.to = ch;
	snprintf(ch->by, sizeof ch->by, "%s", by != NULL ? by : "-");
	if (!lists_copy(&ch->next, s)) {
		fail(err, errlen, NO_MEMORY);
		systems_change_free(ch);
		return NULL;
	}
	return ch;
}

/* The change's line for the record; false without memory. */
__attribute__((format(printf, 3, 4)))
static bool line(struct syschange *ch, int about, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	if (vasprintf(&ch->line, fmt, ap) < 0)
		ch->line = NULL;
	va_end(ap);
	ch->about = about;
	return ch->line != NULL;
}

/* ch if ok, else freed; the text in err is the caller's. */
static struct syschange *ready(struct syschange *ch, bool ok)
{
	if (ok)
		return ch;
	systems_change_free(ch);
	return NULL;
}

static int write_all(struct syschange *ch, char *err, size_t errlen)
{
	for (; ch->wrote < ch->nw; ch->wrote++) {
		if (write_file(ch->s, ch->w[ch->wrote].file, &ch->w[ch->wrote].out, err, errlen) == 0)
			continue;
		if (ch->wrote == 1 && ch->undo.file != NULL) /* the first written alone, out again */
			write_file(ch->s, ch->undo.file, &ch->undo.out, NULL, 0);
		return -1;
	}
	return 0;
}

int systems_change_write(struct syschange *ch, char *err, size_t errlen)
{
	char path[4096];
	safefile_join(path, sizeof path, ch->s->dir, SYSTEMS_FILE);
	/* held over all of them: a copy of the settings has them from one moment (consoled-folder) */
	int lock = safefile_lock(path, SYSTEMS_LOCK_MS, err, errlen);
	if (lock == -1)
		return -1;
	int rc = write_all(ch, err, errlen);
	/* (the definitions are what counts: made up at the next start, if it cannot be written) */
	for (int i = 0; i < ch->wrote; i++)
		if (strcmp(ch->w[i].file, SYSTEMS_FILE) == 0 &&
		    sysids_write(ch->s->dir, ch->next.defs, ch->next.has, ch->ids_why, sizeof ch->ids_why) != 0 && ch->ids_why[0] == '\0')
			snprintf(ch->ids_why, sizeof ch->ids_why, "?");
	safefile_unlock(lock);
	return rc;
}

int systems_change_end(struct syschange *ch, int rc, char *err, size_t errlen)
{
	struct systems *s = ch->s;
	if (rc != 0 && (ch->wrote < ch->need || ch->wrote == ch->nw)) { /* as it was */
		systems_change_free(ch);
		return -1;
	}
	if (rc != 0) {
		char why[ERRLEN];
		snprintf(why, sizeof why, "%s", err);
		if (ch->drop != 0) /* as a load would find it: saved for the old definition */
			secret_free(&ch->next.secrets[at(ch->drop)]);
		fail(err, errlen, "%s%s%s", ch->late_name, ch->late, why);
	}
	if (ch->ids_why[0] != '\0')
		log_line(s, IDS_NOT_WRITTEN, ch->ids_why);
	lists_free(s);
	memcpy(s->has, ch->next.has, sizeof s->has);
	memcpy(s->defs, ch->next.defs, sizeof s->defs);
	memcpy(s->secrets, ch->next.secrets, sizeof s->secrets);
	memcpy(s->keys, ch->next.keys, sizeof s->keys);
	s->nkeys = ch->next.nkeys;
	memset(ch->next.has, 0, sizeof ch->next.has); /* the store's now */
	memset(ch->next.secrets, 0, sizeof ch->next.secrets);
	ch->next.nkeys = 0;
	if (ch->gen != 0)
		s->pw_gen[at(ch->gen)]++;
	if (ch->line != NULL && (rc == 0 || !ch->line_whole))
		tell(s, ch->by, ch->about, ch->safe[0] != '\0' ? ch->safe : NULL, "%s", ch->line);
	if (ch->dropped != 0) {
		char l[SYSLABEL_LEN];
		tell(s, ch->by[0] != '\0' ? ch->by : "-", ch->dropped, NULL,
		     "system %s: its saved password, which could not be read, is removed: %s", sys_label(ch->dropped, l), ch->dropped_why);
	}
	systems_change_free(ch);
	changed(s);
	return rc;
}

/* A change made whole at once. */
static int at_once(struct syschange *ch, char *err, size_t errlen)
{
	return ch == NULL ? -1 : systems_change_end(ch, systems_change_write(ch, err, errlen), err, errlen);
}

static int no_system(int n, char *err, size_t errlen)
{
	char l[SYSLABEL_LEN];
	return fail(err, errlen, "there is no system %s", sys_label(n, l));
}

/* ---- the ports of the systems reached through one ---- */

void systems_set_taken(struct systems *s, systems_taken_fn fn, void *arg)
{
	s->taken = fn;
	s->taken_arg = arg;
}

bool systems_taken_by(const struct systems *s, int n, int port, char who[SYSTEMS_WHO_LEN])
{
	who[0] = '\0';
	for (int i = 0; port != 0 && i < SYS_MAX; i++) {
		if (!s->has[i] || SYS_FIRST + i == n)
			continue;
		if (sysdef_ssh_at(&s->defs[i]) == port || sysdef_port_at(&s->defs[i]) == port) {
			sys_label(SYS_FIRST + i, who);
			return true;
		}
	}
	if (s->taken != NULL)
		s->taken(s->taken_arg, n, port, who);
	return who[0] != '\0';
}

struct pick {
	const struct systems *s;
	int n;
};

static bool pick_taken(void *arg, int port)
{
	const struct pick *p = arg;
	char who[SYSTEMS_WHO_LEN];
	return systems_taken_by(p->s, p->n, port, who);
}

static int pick(const struct systems *s, int n, char *err, size_t errlen)
{
	struct pick p = {s, n};
	return sys_pick_port(pick_taken, &p, err, errlen);
}

static int port_taken(int port, const char *who, char *err, size_t errlen)
{
	return fail(err, errlen, "TCP port %d is used by %s", port, who);
}

/* Go's settlePort: give d its port and keep what is accepted for its device, as long as it is the
 * same one and the same way to it. A link's port is con-ng's to choose, once; any other is
 * checked. old: the definition there was, NULL for none. */
static int settle_port(const struct systems *s, struct sysdef *d, const struct sysdef *old, bool unpin, char *err,
		       size_t errlen)
{
	char who[SYSTEMS_WHO_LEN];
	if (!sysdef_proxied(d)) {
		int p = sysdef_ssh_at(d);
		for (int i = 0; p != 0 && i < SYS_MAX; i++)
			if (s->has[i] && SYS_FIRST + i != d->n && sysdef_port_at(&s->defs[i]) == p)
				return port_taken(p, sys_label(SYS_FIRST + i, who), err, errlen);
		return 0;
	}
	d->ssh_off = true; /* it has no SSH server, in no version */
	if (strcmp(d->present, "link") == 0)
		d->present[0] = '\0'; /* the default is not written */
	if (d->open_min == SYS_DEFAULT_OPEN)
		d->open_min = 0;
	int has = old != NULL ? sysdef_port_at(old) : 0;
	if (strcmp(sysdef_shows(d), "link") == 0)
		d->ssh_port = has;
	if (d->ssh_port == 0) {
		if ((d->ssh_port = pick(s, d->n, err, errlen)) == 0)
			return -1;
	} else if (d->ssh_port != has && systems_taken_by(s, d->n, d->ssh_port, who)) {
		return port_taken(d->ssh_port, who, err, errlen);
	}
	if (!unpin && old != NULL && old->cert != NULL && strcmp(sysdef_device_tls(old), sysdef_device_tls(d)) == 0 &&
	    strcmp(old->host, d->host) == 0 && old->tcp_port == d->tcp_port &&
	    (d->cert = syscert_copy(old->cert)) == NULL)
		return fail(err, errlen, NO_MEMORY);
	return 0;
}

int systems_mend_ports(struct systems *s, char *err, size_t errlen)
{
	if (s->broken != NULL)
		return 0;
	struct {
		int was, now;
		char who[SYSTEMS_WHO_LEN];
	} mended[SYS_MAX] = {0};
	bool any = false;
	struct syschange *ch = change_new(s, "-", err, errlen);
	if (ch == NULL)
		return -1;
	for (int i = 0; i < SYS_MAX; i++) { /* each beside those picked before it */
		struct sysdef *d = &ch->next.defs[i];
		if (!ch->next.has[i] || !sysdef_proxied(d) || strcmp(sysdef_shows(d), "link") != 0)
			continue;
		if (!systems_taken_by(&ch->next, d->n, d->ssh_port, mended[i].who) && d->ssh_port != 0)
			continue;
		mended[i].was = d->ssh_port;
		if ((mended[i].now = pick(&ch->next, d->n, err, errlen)) == 0) {
			systems_change_free(ch);
			return -1;
		}
		d->ssh_port = mended[i].now;
		any = true;
	}
	if (!any || write_defs(&ch->next, err, errlen) != 0) {
		systems_change_free(ch);
		return any ? -1 : 0;
	}
	ch->need = ch->nw;
	if (at_once(ch, err, errlen) != 0)
		return -1;
	for (int i = 0; i < SYS_MAX; i++) {
		char l[SYSLABEL_LEN];
		sys_label(SYS_FIRST + i, l);
		if (mended[i].now != 0 && mended[i].who[0] == '\0')
			tell(s, "-", SYS_FIRST + i, NULL, "system %s: it has TCP port %d now", l, mended[i].now);
		else if (mended[i].now != 0)
			tell(s, "-", SYS_FIRST + i, NULL, "system %s: TCP port %d is used by %s: it has TCP port %d now", l,
			     mended[i].was, mended[i].who, mended[i].now);
	}
	return 0;
}

struct syschange *systems_accept_cert_begin(struct systems *s, int n, const struct sysplace *place,
					    const struct syscert *cert, const char *by, char *err, size_t errlen)
{
	char l[SYSLABEL_LEN];
	if (refused(s, err, errlen) != 0)
		return NULL;
	const struct sysdef *d = systems_def(s, n);
	int rc = 0;
	if (d == NULL)
		rc = no_system(n, err, errlen);
	else if (!sysdef_proxied(d))
		rc = fail(err, errlen, "this system has no certificate");
	else if (strcmp(sysdef_proto(d), place->protocol) != 0 || strcmp(d->host, place->host) != 0 ||
		 d->tcp_port != place->tcp_port)
		rc = fail(err, errlen, SYSTEMS_CHANGED);
	else if (cert != NULL)
		rc = sysdef_check_cert(d, cert, err, errlen);
	struct syschange *ch = rc == 0 ? change_new(s, by, err, errlen) : NULL;
	if (ch == NULL)
		return NULL;
	struct sysdef *to = &ch->next.defs[at(n)];
	syscert_free(to->cert);
	to->cert = cert != NULL ? syscert_copy(cert) : NULL;
	sys_label(n, l);
	bool ok;
	if (cert == NULL)
		ok = line(ch, n, "system %s: no certificate is accepted any more", l);
	else
		ok = to->cert != NULL &&
		     line(ch, n, "system %s: certificate accepted for %s, version %s: SHA-384 %s%s", l,
			  strcmp(sysdef_device_tls(to), "old") == 0 ? "old SSL/TLS (insecure)" : "TLS", cert->tls,
			  cert->sha384, cert->via[0] != '\0' ? ", seen by mothership, not by this unit" : "");
	if (!ok)
		fail(err, errlen, NO_MEMORY);
	if (!ok || write_defs(&ch->next, err, errlen) != 0)
		return ready(ch, false);
	ch->need = ch->nw;
	return ch;
}

struct syschange *systems_set_begin(struct systems *s, const struct sysdef *def, bool unpin, const char *by, char *err,
				    size_t errlen)
{
	char l[SYSLABEL_LEN];
	struct syschange *ch = change_new(s, by, err, errlen);
	if (ch == NULL)
		return NULL;
	struct sysdef d;
	bool copied = sysdef_copy(&d, def) == 0;
	syscert_free(d.cert);
	d.cert = NULL;
	if (!copied || sysdef_text(&d.host_key, "") != 0 ||
	    (strcmp(d.protocol, SYS_SSH) == 0 && sysdef_text(&d.protocol, "") != 0)) {
		sysdef_free(&d);
		fail(err, errlen, NO_MEMORY);
		return ready(ch, false);
	}
	if (sysdef_validate(&d, false, err, errlen) != 0) {
		sysdef_free(&d);
		return ready(ch, false);
	}
	struct systems *n = &ch->next;
	int i = at(d.n), rc = 0;
	bool had = n->has[i];
	const struct sysdef *old = &n->defs[i];
	struct secret *c = &n->secrets[i];
	if (had) {
		memcpy(d.id, old->id, sizeof d.id);
	} else if (unitid_new(d.id, err, errlen) != 0) {
		sysdef_free(&d);
		return ready(ch, false);
	}
	const bool by_hand = sysdef_telnet(&d) || sysdef_proxied(&d), screen = sysdef_screen(&d), alone = by_hand || screen;
	const bool from_by_hand = had && !by_hand && (sysdef_telnet(old) || sysdef_proxied(old));
	const char *gone = "";
	if (screen && sysdef_accept_as(&d, had && !unpin ? old : NULL) != 0)
		rc = fail(err, errlen, NO_MEMORY);
	if (had && sysdef_accepted(old) && !sysdef_accepted(&d))
		gone = "; its accepted login is removed";
	else if (alone && had)
		gone = old->host_key[0] != '\0' ? c->set ? "; its accepted host key and saved password are removed"
							 : "; its accepted host key is removed"
		       : c->set			? "; its saved password is removed"
						: "";
	if (rc == 0 && had && !unpin && !alone && sysdef_text(&d.host_key, old->host_key) != 0)
		rc = fail(err, errlen, NO_MEMORY);
	if (rc == 0 && d.key[0] != '\0') {
		/* a key of the store, by its own name: one whose private half is here, or the one the
		 * definition names already, though it is not here */
		const struct key *k = usable(n, d.key);
		const char *own = k != NULL ? k->name
				  : had && old->key[0] != '\0' && strcasecmp(old->key, d.key) == 0 ? old->key : NULL;
		if (own == NULL)
			rc = fail(err, errlen, "the key %s is not on this unit: make it or paste it under Keys", d.key);
		else if (sysdef_text(&d.key, own) != 0)
			rc = fail(err, errlen, NO_MEMORY);
	}
	if (rc != 0) {
		sysdef_free(&d);
		return ready(ch, false);
	}
	if (had)
		sysdef_free(&n->defs[i]);
	n->defs[i] = d;
	n->has[i] = true;
	if (check_unique(n->defs, n->has, err, errlen) != 0 ||
	    settle_port(s, &n->defs[i], systems_def(s, d.n), unpin, err, errlen) != 0)
		return ready(ch, false);
	d = n->defs[i]; /* (its texts are the store's) */
	/* The secrets file may still hold one for this number, from a system a restore took away, or from
	 * before Telnet, if it could not be removed then: written again without it before the system exists. */
	if (((!had || from_by_hand) && write_secrets(n, err, errlen) != 0) ||
	    write_defs(n, err, errlen) != 0)
		return ready(ch, false);
	ch->need = ch->nw;
	sys_label(d.n, l);
	snprintf(ch->safe, sizeof ch->safe, "system %s %s: %s", l, had ? "changed" : "defined", d.name);
	if (!line(ch, d.n, "%s, %s, %s%s%s%s", ch->safe, d.host, sysdef_how(&d), d.key[0] != '\0' ? ", key " : "", d.key, gone)) {
		fail(err, errlen, NO_MEMORY);
		return ready(ch, false);
	}
	if (alone) {
		size_t k = strlen(ch->safe);
		if (by_hand)
			snprintf(ch->safe + k, sizeof ch->safe - k, ", %s", sysdef_how(&d));
		if (!c->set)
			return ch;
		/* Nothing is saved for a system people log in to by hand, nor kept that could not be
		 * read; a load leaves it out too: it was not saved for this definition. */
		secret_free(c);
		if (write_secrets(n, err, errlen) != 0)
			return ready(ch, false);
		snprintf(ch->late_name, sizeof ch->late_name, "system %s", l);
		ch->late = " changed, but its old password could not be removed: ";
		return ch;
	}
	if (c->set && c->lost && !saved_for(c, &d)) { /* it cannot be moved: it is asked for again */
		secret_free(c);
		if (write_secrets(n, err, errlen) != 0)
			return ready(ch, false);
		snprintf(ch->late_name, sizeof ch->late_name, "system %s", l);
		ch->late = " changed, but its secrets file was not written again: ";
		ch->dropped = d.n;
		ch->dropped_why = "its address or user name was changed";
	} else if (c->set && !c->lost && (!saved_for(c, &d) || unpin)) {
		/* An administrator moved the system: its secret goes with it (the pinned key still
		 * refuses a new host until its key is accepted). */
		struct secret was = *c;
		rc = record_of(c, was.password, &d);
		secret_free(&was);
		if (rc != 0) {
			fail(err, errlen, NO_MEMORY);
			return ready(ch, false);
		}
		if (write_secrets(n, err, errlen) != 0)
			return ready(ch, false);
		snprintf(ch->late_name, sizeof ch->late_name, "system %s", l);
		ch->late = " changed, but its password could not be kept: ";
		ch->drop = d.n;
	}
	return ch;
}

int systems_set(struct systems *s, const struct sysdef *def, const char *by, char *err, size_t errlen)
{
	return at_once(systems_set_begin(s, def, false, by, err, errlen), err, errlen);
}

struct syschange *systems_remove_begin(struct systems *s, int n, const char *by, char *err, size_t errlen)
{
	char l[SYSLABEL_LEN];
	int i = at(n);
	struct syschange *ch = change_new(s, by, err, errlen);
	if (ch == NULL)
		return NULL;
	const struct sysdef *d = systems_def(&ch->next, n);
	if (d == NULL) {
		no_system(n, err, errlen);
		return ready(ch, false);
	}
	sys_label(n, l);
	snprintf(ch->safe, sizeof ch->safe, "system %s removed: %s", l, d->name);
	ch->line_whole = true;
	if (!line(ch, n, "%s, %s, %s", ch->safe, d->host, sysdef_how(d))) {
		fail(err, errlen, NO_MEMORY);
		return ready(ch, false);
	}
	sysdef_free(&ch->next.defs[i]);
	ch->next.defs[i] = (struct sysdef){0};
	ch->next.has[i] = false;
	if (write_defs(&ch->next, err, errlen) != 0)
		return ready(ch, false);
	ch->need = ch->nw;
	if (ch->next.secrets[i].set) {
		secret_free(&ch->next.secrets[i]);
		/* Not lost if it fails: a load leaves out a secret without its system, and
		 * systems_set writes the file again before a system is defined at this number. */
		if (write_secrets(&ch->next, err, errlen) != 0)
			return ready(ch, false);
		snprintf(ch->late_name, sizeof ch->late_name, "system %s", l);
		ch->late = " removed, but its secrets file was not written again: ";
	}
	return ch;
}

int systems_remove(struct systems *s, int n, const char *by, bool *gone, char *err, size_t errlen)
{
	bool had = systems_def(s, n) != NULL;
	int rc = at_once(systems_remove_begin(s, n, by, err, errlen), err, errlen);
	if (gone != NULL)
		*gone = had && systems_def(s, n) == NULL;
	return rc;
}

struct syschange *systems_set_password_begin(struct systems *s, int n, const char *password, char *err, size_t errlen)
{
	if (refused(s, err, errlen) != 0)
		return NULL;
	if (strlen(password) > SYSTEMS_MAX_PASSWORD) {
		fail(err, errlen, "the password is too long (at most %d bytes)", SYSTEMS_MAX_PASSWORD);
		return NULL;
	}
	if (strpbrk(password, "\r\n") != NULL || strstr(password, "\xc0\x80") != NULL) {
		fail(err, errlen, "the password cannot hold a line break or a NUL");
		return NULL;
	}
	if (systems_def(s, n) == NULL) {
		no_system(n, err, errlen);
		return NULL;
	}
	const char *no = sysdef_screen(systems_def(s, n)) ? SYSTEMS_SCREEN_PASSWORD : sysdef_no_login(systems_def(s, n));
	if (no != NULL && password[0] != '\0') {
		fail(err, errlen, "%s", no);
		return NULL;
	}
	struct syschange *ch = change_new(s, NULL, err, errlen);
	if (ch == NULL)
		return NULL;
	struct secret *c = &ch->next.secrets[at(n)];
	secret_free(c);
	if (password[0] != '\0' && record_of(c, password, &ch->next.defs[at(n)]) != 0) {
		fail(err, errlen, NO_MEMORY);
		return ready(ch, false);
	}
	ch->gen = n;
	if (write_secrets(&ch->next, err, errlen) != 0)
		return ready(ch, false);
	ch->need = ch->nw;
	return ch;
}

int systems_set_password(struct systems *s, int n, const char *password, char *err, size_t errlen)
{
	return at_once(systems_set_password_begin(s, n, password, err, errlen), err, errlen);
}

struct syschange *systems_pin_begin(struct systems *s, int n, const char *host_key, char *err, size_t errlen)
{
	int i = at(n);
	if (refused(s, err, errlen) != 0)
		return NULL;
	char *key = host_key[0] == '\0' ? strdup("") : sys_clean_host_key(host_key, true, err, errlen);
	if (key == NULL) {
		if (host_key[0] == '\0')
			fail(err, errlen, NO_MEMORY);
		return NULL;
	}
	struct syschange *ch = NULL;
	if (systems_def(s, n) == NULL)
		no_system(n, err, errlen);
	else if (key[0] != '\0' && sysdef_no_login(systems_def(s, n)) != NULL)
		fail(err, errlen, "%s", sysdef_no_login(systems_def(s, n)));
	else
		ch = change_new(s, NULL, err, errlen);
	if (ch == NULL) {
		free(key);
		return NULL;
	}
	struct sysdef *d = &ch->next.defs[i];
	free(d->host_key);
	d->host_key = key;
	if (write_defs(&ch->next, err, errlen) != 0)
		return ready(ch, false);
	ch->need = ch->nw;
	struct secret *c = &ch->next.secrets[i], was = *c;
	if (c->set && c->lost) {
		char now[SSHKEY_FP_LEN];
		host_key_fp(d->host_key, now);
		if (strcmp(now, c->fp) != 0) { /* sealed for the key before: of no use for this one */
			secret_free(c);
			if (write_secrets(&ch->next, err, errlen) != 0)
				return ready(ch, false);
			ch->late = "the host key is accepted, but the secrets file was not written again: ";
			ch->dropped = n;
			ch->dropped_why = "another host key was accepted";
		}
	} else if (c->set) { /* an administrator's decision: the password stays, now under this key */
		int rc = record_of(c, was.password, d);
		secret_free(&was);
		if (rc != 0) {
			fail(err, errlen, NO_MEMORY);
			return ready(ch, false);
		}
		if (write_secrets(&ch->next, err, errlen) != 0)
			return ready(ch, false);
		ch->late = "the host key is accepted, but the password's record could not be written (the password is asked for again after a restart): ";
	}
	return ch;
}

int systems_pin(struct systems *s, int n, const char *host_key, char *err, size_t errlen)
{
	return at_once(systems_pin_begin(s, n, host_key, err, errlen), err, errlen);
}

unsigned systems_password_gen(const struct systems *s, int n)
{
	return at(n) >= 0 ? s->pw_gen[at(n)] : 0;
}

const char *systems_key_fingerprint(const struct systems *s, const char *name)
{
	const struct key *k = usable(s, name);
	return k != NULL ? k->fp : "";
}

int systems_credentials(const struct systems *s, int n, struct syscreds *c, char *err, size_t errlen)
{
	const struct sysdef *d = systems_def(s, n);
	*c = (struct syscreds){.password = "", .key = ""};
	if (d == NULL)
		return no_system(n, err, errlen);
	if (d->key[0] != '\0') {
		const struct key *k = usable(s, d->key);
		if (k == NULL && why_lost(s, d)[0] != '\0')
			return fail(err, errlen, SYSTEMS_LOGIN_LOST " (%s): enter it again", why_lost(s, d));
		if (k == NULL)
			return fail(err, errlen, "the key %s is not on this unit", d->key);
		c->key = k->pem;
		snprintf(c->key_type, sizeof c->key_type, "%.*s", (int)strcspn(k->public, " "), k->public);
	}
	if (s->secrets[at(n)].set && !s->secrets[at(n)].lost)
		c->password = s->secrets[at(n)].password;
	else if (s->secrets[at(n)].set && c->key[0] == '\0')
		return fail(err, errlen, SYSTEMS_LOGIN_LOST " (%s): enter it again", why_lost(s, d));
	return c->password[0] != '\0' || c->key[0] != '\0';
}

/* ---- the key store ---- */

/* The systems that name key name: how many, and (labels) "NET-A, NET-C" or (else) "101,103". */
static int used_by(const struct systems *s, const char *name, bool labels, struct buf *b)
{
	int n = 0;
	char l[SYSLABEL_LEN];
	for (int i = 0; i < SYS_MAX; i++) {
		if (!s->has[i] || s->defs[i].key[0] == '\0' || strcasecmp(s->defs[i].key, name) != 0)
			continue;
		if (n++ > 0)
			buf_adds(b, labels ? ", " : ",");
		if (labels)
			buf_adds(b, sys_label(SYS_FIRST + i, l));
		else
			buf_addf(b, "%d", SYS_FIRST + i);
	}
	return n;
}

static void key_view(const struct systems *s, const struct key *k, struct buf *b)
{
	buf_adds(b, "{");
	key_json(b, k);
	buf_addf(b, ",\"private\":%s,\"used_by\":[", k->pem != NULL && !k->lost ? "true" : "false");
	used_by(s, k->name, false, b);
	buf_adds(b, "]}");
}

void systems_keys(struct systems *s, struct buf *b)
{
	buf_adds(b, "[");
	for (int i = 0; i < s->nkeys; i++) {
		if (i > 0)
			buf_adds(b, ",");
		key_view(s, &s->keys[i], b);
	}
	buf_adds(b, "]");
}

void systems_key_job(struct systems *s, struct buf *b)
{
	if (!s->job.any) {
		buf_adds(b, "null");
		return;
	}
	quoted(b, "{\"name\":", s->job.name);
	quoted(b, ",\"type\":", s->job.type);
	quoted(b, ",\"by\":", s->job.by);
	quoted(b, ",\"started\":", s->job.started);
	buf_addf(b, ",\"done\":%s", s->job.done ? "true" : "false");
	if (s->job.error[0] != '\0')
		quoted(b, ",\"error\":", s->job.error);
	buf_adds(b, "}");
}

bool systems_key_making(const struct systems *s)
{
	return s->making != NULL;
}

/* Whether a key named name may be added; self: the run asking, which does not count. */
static int key_free_name(struct systems *s, const char *name, const struct keyrun *self, char *err, size_t errlen)
{
	if (check_key_name(name, err, errlen) != 0)
		return -1;
	bool running = s->making != NULL && s->making != self;
	if (running && strcasecmp(s->making->name, name) == 0)
		return fail(err, errlen, "a key %s is being made", s->making->name);
	if (strcasecmp(name, "job") == 0)
		return fail(err, errlen, "the name \"job\" is kept for the key being made");
	const struct key *old = find_key(s->keys, s->nkeys, name);
	if (old != NULL && old->pem != NULL && !old->lost)
		return fail(err, errlen, "there is already a key %s", old->name);
	int count = s->nkeys + (running && find_key(s->keys, s->nkeys, s->making->name) == NULL);
	if (old == NULL && count >= SYSTEMS_MAX_KEYS)
		return fail(err, errlen, "the unit has %d keys already: remove one first", SYSTEMS_MAX_KEYS);
	return 0;
}

static void now_text(struct systems *s, char out[40])
{
	struct timespec ts;
	struct tm tm;
	loop_wall(s->l, &ts);
	gmtime_r(&ts.tv_sec, &tm);
	size_t n = strftime(out, 24, "%Y-%m-%dT%H:%M:%S", &tm);
	if (ts.tv_nsec != 0) {
		n += (size_t)snprintf(out + n, 12, ".%09ld", ts.tv_nsec);
		while (out[n - 1] == '0')
			n--;
	}
	snprintf(out + n, 2, "Z");
}

/* The change that keeps r's key, whose public half is r->got: its private half first (alone, it
 * pairs with nothing and is never used), then its public half, replacing one of the same name
 * without a private half. NULL with the text. */
static struct syschange *add_key(struct systems *s, struct keyrun *r, char *err, size_t errlen)
{
	char type[SSHKEY_TYPE_LEN] = "", fp[SSHKEY_FP_LEN], made[40];
	if (key_free_name(s, r->name, r, err, errlen) != 0)
		return NULL;
	struct syschange *ch = change_new(s, r->by, err, errlen);
	if (ch == NULL)
		return NULL;
	struct systems *n = &ch->next;
	if (write_secrets_as(n, true, err, errlen) != 0) /* as they are, should the second file fail */
		return ready(ch, false);
	ch->undo.file = ch->w[0].file;
	ch->undo.out = ch->w[0].out;
	ch->w[0].out = (struct buf){0};
	ch->nw = 0;
	struct buf pub = {0};
	sshkey_blob_type(r->got, r->gotlen, type, NULL, 0);
	buf_addf(&pub, "%s ", type);
	sshkey_b64_encode(&pub, r->got, r->gotlen, true);
	buf_addf(&pub, " %s", r->name);
	sshkey_fingerprint(r->got, r->gotlen, fp);
	now_text(s, made);
	struct key k = {.name = strdup(r->name), .type = strdup(r->made ? r->type : "imported"),
			.public = pub.oom ? NULL : strdup(buf_str(&pub)), .fp = strdup(fp), .made = strdup(made),
			.by = strdup(r->by), .pem = strdup(r->pem)};
	buf_free(&pub);
	bool ok = k.name && k.type && k.public && k.fp && k.made && k.by && k.pem;
	if (ok)
		ok = r->made ? line(ch, 0, "key %s made (%s, %s) by %s", k.name, k.type, k.fp, r->by)
			     : line(ch, 0, "key %s added (imported, %s)", k.name, k.fp);
	if (!ok) {
		key_free(&k);
		fail(err, errlen, NO_MEMORY);
		return ready(ch, false);
	}
	struct key *old = find_key(n->keys, n->nkeys, r->name);
	int i;
	if (old != NULL) {
		key_free(old);
		i = (int)(old - n->keys);
		memmove(old, old + 1, (size_t)(--n->nkeys - i) * sizeof *old);
	}
	for (i = n->nkeys++; i > 0 && strcasecmp(n->keys[i - 1].name, k.name) > 0; i--)
		n->keys[i] = n->keys[i - 1];
	n->keys[i] = k;
	if (write_secrets(n, err, errlen) != 0 || write_keys(n, err, errlen) != 0)
		return ready(ch, false);
	ch->need = ch->nw;
	return ch;
}

/* Whether ssh-keygen can be run now, and r's file's name. */
static int keygen_ready(struct systems *s, struct keyrun *r, char *err, size_t errlen)
{
	struct stat st;
	if (!sysproc_room())
		return fail(err, errlen, "%s", SYSPROC_NO_ROOM);
	if (lstat(s->run, &st) != 0)
		return fail(err, errlen, "lstat %s: %s", s->run, safefile_errstr(errno));
	if (!S_ISDIR(st.st_mode) || (st.st_mode & 0777) != 0700 || st.st_uid != geteuid())
		return fail(err, errlen, "%s is not the service's own folder (0700)", s->run);
	snprintf(r->file, sizeof r->file, "%.280s/keygen-%u", s->run, ++s->files);
	char pub[310];
	snprintf(pub, sizeof pub, "%s.pub", r->file);
	unlink(r->file); /* never asked to overwrite */
	unlink(pub);
	return 0;
}

static void on_keygen(struct sysproc *p, void *arg);

static int run_keygen(struct keyrun *r, char *const *argv, bool keep_err, long ms, size_t max)
{
	static char *const env[] = {"PATH=/usr/bin:/bin", NULL};
	const struct sysproc_spec spec = {.path = r->s->keygen, .argv = argv, .envp = env, .in = -1,
					  .out = SYSPROC_KEEP, .err = keep_err ? SYSPROC_KEEP : -1, .max_out = max,
					  .timeout_ms = ms, .ended = on_keygen, .arg = r, .nice = 19};
	r->proc = sysproc_start(r->s->l, &spec);
	return r->proc != NULL ? 0 : -1;
}

/* Have ssh-keygen say the public half of the key in r's file. */
static int derive(struct keyrun *r)
{
	char *argv[] = {"ssh-keygen", "-y", "-P", "", "-f", r->file, NULL};
	return run_keygen(r, argv, false, DERIVE_MS, 4096);
}

/* A file ssh-keygen wrote: a plain one, at most max bytes. 0 with *out NULL if there is none. */
static int read_made(const char *path, size_t max, char **out, char *err, size_t errlen)
{
	struct stat st;
	size_t len;
	*out = NULL;
	if (lstat(path, &st) != 0)
		return errno == ENOENT ? 0 : fail(err, errlen, "lstat %s: %s", path, safefile_errstr(errno));
	if (!S_ISREG(st.st_mode) || (size_t)st.st_size > max)
		return fail(err, errlen, "ssh-keygen wrote something other than a key file");
	return safefile_read(path, max, out, &len, err, errlen);
}

/* The first line of what a program said, without control bytes, at most 200 bytes. */
static void first_line(const char *s, char out[201])
{
	size_t n = 0;
	s += strspn(s, " \t\r\n\v\f");
	for (; *s != '\0' && *s != '\n' && n < 200; s++)
		if ((unsigned char)*s >= 0x20 && *s != 0x7f)
			out[n++] = *s;
	while (n > 0 && ((unsigned char)out[n - 1] & 0xc0) == 0x80 && *s != '\0' && *s != '\n')
		n--; /* a character cut in two */
	out[n] = '\0';
}

/* The blob of "TYPE BASE64 ..." as ssh-keygen writes it; -1 if it is not one key. */
static long line_key(const char *line, unsigned char *blob, size_t cap)
{
	size_t t = strcspn(line, " \n"), b = line[t] == ' ' ? strcspn(line + t + 1, " \r\n") : 0;
	char *two = b > 0 ? strndup(line, t + 1 + b) : NULL;
	long n = two != NULL ? sshkey_line_blob(two, true, blob, cap) : -1;
	free(two);
	return n;
}

/* The key made by ssh-keygen -t: its two files read, and its public half asked for. */
static int made_files(struct keyrun *r, char *err, size_t errlen)
{
	char pub[310], *private = NULL, *line = NULL;
	int rc = -1;
	snprintf(pub, sizeof pub, "%s.pub", r->file);
	if (read_made(r->file, SSHKEY_MAX_PEM, &private, err, errlen) != 0)
		return -1;
	size_t bloblen;
	if (private == NULL || private[0] == '\0')
		fail(err, errlen, "ssh-keygen wrote no key");
	else if (read_made(pub, 4096, &line, err, errlen) == 0) {
		long n;
		if (line == NULL || line[strspn(line, " \t\r\n")] == '\0')
			fail(err, errlen, "ssh-keygen wrote no public key");
		else if (sshkey_private(private, strlen(private), r->blob, sizeof r->blob, &bloblen, err, errlen) != 0)
			; /* its text */
		else if ((n = line_key(line, r->blob, sizeof r->blob)) < 0)
			fail(err, errlen, "the public key ssh-keygen wrote is not one SSH key");
		else if ((r->pem = sshkey_text(private, strlen(private))) == NULL)
			fail(err, errlen, NO_MEMORY);
		else {
			r->bloblen = (size_t)n;
			rc = 0;
		}
	}
	wipe(&private);
	free(line);
	return rc;
}

/* The public half ssh-keygen says a made key has, checked against the line it wrote. */
static int check_made(const struct keyrun *r, const unsigned char *blob, size_t len, char *err, size_t errlen)
{
	char got[SSHKEY_TYPE_LEN] = "";
	int t = made_type(r->type), bits;
	sshkey_blob_type(blob, len, got, NULL, 0);
	if (strcmp(got, made_types[t].ssh) != 0)
		return fail(err, errlen, "ssh-keygen made a %s key, not %s", got, made_types[t].ssh);
	if (len != r->bloblen || memcmp(blob, r->blob, len) != 0)
		return fail(err, errlen, "the public key ssh-keygen wrote is not its private key's");
	bits = sshkey_rsa_bits(blob, len);
	if (made_types[t].rsa_bits != 0 && bits != made_types[t].rsa_bits)
		return fail(err, errlen, "ssh-keygen made a %d-bit RSA key, not a %d-bit one", bits, made_types[t].rsa_bits);
	return 0;
}

/* The same key on the unit under another name. */
static int check_twice(struct systems *s, const char *name, const unsigned char *blob, size_t len, char *err,
		       size_t errlen)
{
	char fp[SSHKEY_FP_LEN];
	sshkey_fingerprint(blob, len, fp);
	for (int i = 0; i < s->nkeys; i++)
		if (strcmp(s->keys[i].fp, fp) == 0 && strcasecmp(s->keys[i].name, name) != 0)
			return fail(err, errlen, "this key is on the unit already, as %s", s->keys[i].name);
	return 0;
}

/* r is over: its key kept (k), or why not. */
static void finish(struct keyrun *r, const struct key *k, const char *why)
{
	struct systems *s = r->s;
	r->proc = NULL; /* it has ended, and frees itself */
	if (r->made) {
		s->making = NULL;
		s->job.done = true;
		if (k == NULL)
			snprintf(s->job.error, sizeof s->job.error, "%s%s",
				 why == r->end || strcmp(why, SYSTEMS_KEY_TOO_LONG) == 0 ? "" : "the key was not made: ", why);
	} else {
		s->pasting = NULL;
		struct buf b = {0};
		if (k != NULL)
			key_view(s, k, &b);
		if (r->done != NULL)
			r->done(r->arg, k != NULL ? buf_str(&b) : NULL, k != NULL ? NULL : why);
		buf_free(&b);
	}
	keyrun_free(r);
}

/* ---- a key's save, by the saver ---- */

static int key_begin(void *arg, char *err, size_t errlen)
{
	struct keyrun *r = arg;
	systems_change_free(r->ch);
	r->ch = NULL;
	if (r->may != NULL && r->may(r->arg, err, errlen) != 0)
		return -1;
	if (!r->made && check_twice(r->s, r->name, r->got, r->gotlen, err, errlen) != 0)
		return -1;
	return (r->ch = add_key(r->s, r, err, errlen)) != NULL ? 0 : -1;
}

static int key_write(void *arg, char *err, size_t errlen)
{
	return systems_change_write(((struct keyrun *)arg)->ch, err, errlen);
}

static void key_done(void *arg, int rc, const char *why)
{
	struct keyrun *r = arg;
	struct systems *s = r->s;
	char err[SAVER_ERR];
	snprintf(err, sizeof err, "%s", why != NULL ? why : "");
	r->saving = false;
	if (r->ch != NULL)
		rc = systems_change_end(r->ch, rc, err, sizeof err);
	r->ch = NULL;
	finish(r, rc == 0 ? find_key(s->keys, s->nkeys, r->name) : NULL, err);
}

/* (The saver's room is not asked for: these are two at most, and a key may have taken this
 * unit twenty minutes.) */
static void keep_key(struct keyrun *r)
{
	r->saving = true;
	r->job = (struct saver_job){.begin = key_begin, .write = key_write, .done = key_done, .arg = r};
	if (r->s->saver != NULL) {
		saver_put(r->s->saver, &r->job);
		return;
	}
	int rc = key_begin(r, r->job.err, sizeof r->job.err);
	if (rc == 0)
		rc = key_write(r, r->job.err, sizeof r->job.err);
	key_done(r, rc, r->job.err);
}

static void on_keygen(struct sysproc *p, void *arg)
{
	struct keyrun *r = arg;
	char err[ERRLEN] = "", said[201];
	const char *out = buf_str(sysproc_output(p));
	bool ok = WIFEXITED(sysproc_status(p)) && WEXITSTATUS(sysproc_status(p)) == 0;
	r->proc = NULL;
	if (r->end != NULL) {
		finish(r, NULL, r->end);
		return;
	}
	if (r->made && r->pem == NULL) { /* ssh-keygen -t has ended */
		first_line(out, said);
		if (sysproc_timed_out(p))
			fail(err, sizeof err, SYSTEMS_KEY_TOO_LONG);
		else if (!ok)
			fail(err, sizeof err, "ssh-keygen failed: %s", said);
		else if (made_files(r, err, sizeof err) == 0) {
			if (derive(r) == 0)
				return;
			fail(err, sizeof err, "ssh-keygen: %s", safefile_errstr(errno));
		}
		finish(r, NULL, err);
		return;
	}
	long n = ok ? line_key(out, r->got, sizeof r->got) : -1;
	r->gotlen = n > 0 ? (size_t)n : 0;
	if (n < 0)
		fail(err, sizeof err, SSHKEY_ERR_UNREADABLE);
	else if (r->made)
		ok = check_made(r, r->got, r->gotlen, err, sizeof err) == 0;
	else if (r->bloblen > 0 && (r->gotlen != r->bloblen || memcmp(r->got, r->blob, r->bloblen) != 0))
		ok = fail(err, sizeof err, "the key's two halves do not match: it is damaged") == 0;
	if (n < 0 || !ok)
		finish(r, NULL, err);
	else
		keep_key(r);
}

static struct keyrun *new_run(struct systems *s, const char *name, const char *type, const char *by)
{
	struct keyrun *r = calloc(1, sizeof *r);
	if (r == NULL)
		return NULL;
	r->s = s;
	snprintf(r->name, sizeof r->name, "%s", name);
	snprintf(r->type, sizeof r->type, "%s", type);
	snprintf(r->by, sizeof r->by, "%s", by);
	return r;
}

#define NO_KEYGEN "keys cannot be made on this unit"

int systems_make_key(struct systems *s, const char *name, const char *type, const char *by, char *err,
		     size_t errlen)
{
	if (refused(s, err, errlen) != 0)
		return -1;
	int t = made_type(type);
	if (t < 0)
		return fail(err, errlen, "the type: one of ecdsa-p384, ecdsa-p521, rsa-4096, rsa-3072, rsa-2048");
	if (s->keygen == NULL || s->run == NULL)
		return fail(err, errlen, NO_KEYGEN);
	if (s->making != NULL)
		return fail(err, errlen, SYSTEMS_KEY_BUSY);
	if (key_free_name(s, name, NULL, err, errlen) != 0)
		return -1;
	struct keyrun *r = new_run(s, name, type, by);
	if (r == NULL)
		return fail(err, errlen, NO_MEMORY);
	r->made = true;
	if (keygen_ready(s, r, err, errlen) != 0) {
		keyrun_free(r);
		return -1;
	}
	char *argv[] = {"ssh-keygen", "-q", "-t", (char *)made_types[t].t, "-b", (char *)made_types[t].b, "-m", "PKCS8",
			"-N", "", "-C", "", "-f", r->file, NULL};
	if (run_keygen(r, argv, true, s->keygen_ms, 2048) != 0) {
		fail(err, errlen, "the key was not made: ssh-keygen: %s", safefile_errstr(errno));
		keyrun_free(r);
		return -1;
	}
	s->making = r;
	s->job.any = true;
	s->job.done = false;
	s->job.error[0] = '\0';
	snprintf(s->job.name, sizeof s->job.name, "%s", name);
	snprintf(s->job.type, sizeof s->job.type, "%s", type);
	snprintf(s->job.by, sizeof s->job.by, "%s", by);
	now_text(s, s->job.started);
	return 0;
}

int systems_cancel_key(struct systems *s, char *err, size_t errlen)
{
	if (s->making == NULL || s->making->saving) /* on its way to the flash: it won */
		return fail(err, errlen, "%s", s->making != NULL || (s->job.any && s->job.error[0] == '\0') ? SYSTEMS_KEY_ALREADY_MADE
											: "no key is being made");
	s->making->end = SYSTEMS_KEY_CANCELLED;
	sysproc_stop(s->making->proc, 0);
	return 0;
}

int systems_import_key(struct systems *s, const char *name, const char *pem, size_t len, const char *by,
		       systems_may_fn may, systems_import_fn done, void *arg, char *err, size_t errlen)
{
	if (refused(s, err, errlen) != 0 || check_key_name(name, err, errlen) != 0)
		return -1;
	if (s->keygen == NULL || s->run == NULL)
		return fail(err, errlen, "keys cannot be read on this unit");
	struct keyrun *r = new_run(s, name, "imported", by);
	if (r == NULL)
		return fail(err, errlen, NO_MEMORY);
	r->may = may;
	r->arg = arg;
	if (sshkey_private(pem, len, r->blob, sizeof r->blob, &r->bloblen, err, errlen) != 0 ||
	    (r->bloblen > 0 && check_twice(s, name, r->blob, r->bloblen, err, errlen) != 0))
		goto fail;
	if (s->pasting != NULL) {
		fail(err, errlen, SYSTEMS_IMPORT_BUSY);
		goto fail;
	}
	if (key_free_name(s, name, NULL, err, errlen) != 0 || keygen_ready(s, r, err, errlen) != 0)
		goto fail;
	if ((r->pem = sshkey_text(pem, len)) == NULL) {
		fail(err, errlen, NO_MEMORY);
		goto fail;
	}
	size_t n = strlen(r->pem);
	int fd = open(r->file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	bool wrote = fd >= 0 && write(fd, r->pem, n) == (ssize_t)n;
	if (fd >= 0)
		close(fd);
	if (!wrote || derive(r) != 0) {
		fail(err, errlen, "ssh-keygen: %s", safefile_errstr(errno));
		goto fail;
	}
	r->done = done;
	s->pasting = r;
	return 0;
fail:
	keyrun_free(r);
	return -1;
}

struct syschange *systems_remove_key_begin(struct systems *s, const char *name, const char *by, char *err,
					   size_t errlen)
{
	struct syschange *ch = change_new(s, by, err, errlen);
	if (ch == NULL)
		return NULL;
	struct systems *n = &ch->next;
	struct key *k = find_key(n->keys, n->nkeys, name);
	if (k == NULL) {
		fail(err, errlen, "there is no key %s", name);
		return ready(ch, false);
	}
	struct buf used = {0};
	if (used_by(n, k->name, true, &used) > 0) {
		fail(err, errlen, "key %s is used by %s", k->name, buf_str(&used));
		buf_free(&used);
		return ready(ch, false);
	}
	if (!line(ch, 0, "key %s removed", k->name)) {
		fail(err, errlen, NO_MEMORY);
		return ready(ch, false);
	}
	snprintf(ch->late_name, sizeof ch->late_name, "key %.32s", k->name);
	bool private = k->pem != NULL;
	key_free(k);
	memmove(k, k + 1, (size_t)(--n->nkeys - (k - n->keys)) * sizeof *k);
	if (write_keys(n, err, errlen) != 0)
		return ready(ch, false);
	ch->need = ch->nw;
	/* Not used if it fails: a private half without its public half pairs with nothing, and
	 * the next write leaves it out. */
	ch->late = " removed, but the secrets file was not written again: ";
	return ready(ch, !private || write_secrets(n, err, errlen) == 0);
}

int systems_remove_key(struct systems *s, const char *name, const char *by, char *err, size_t errlen)
{
	return at_once(systems_remove_key_begin(s, name, by, err, errlen), err, errlen);
}

/* ---- without a store ---- */

/* The systems file DIR/systems.json, to be restored to state: a system that is there now, and is the same, keeps the id
 * it has there (Go's RestoredIDs). */
int systems_restored_ids(const char *state, const char *dir, char *err, size_t errlen)
{
	struct systems_opts o = {.dir = dir};
	struct systems *s = new_store(&o); /* for its definitions alone */
	struct sysdef *defs = NULL;
	struct keptid kept[SYS_MAX];
	char unit[UNITID_LEN];
	int n = 0;
	if (s == NULL)
		return fail(err, errlen, NO_MEMORY);
	int rc = sysdefs_load(dir, &defs, &n, err, errlen);
	for (int i = 0; i < n; i++) {
		int k = at(defs[i].n);
		s->defs[k] = defs[i];
		s->has[k] = true;
	}
	free(defs); /* (what they hold is s's now) */
	if (rc == 0) {
		(void)unitid_read(state, unit);
		rc = sysids_take(s->defs, s->has, kept, sysids_read(state, kept), unit, true, err, errlen);
	}
	if (rc > 0)
		rc = write_defs(s, err, errlen);
	systems_free(s);
	return rc;
}

void sysdefs_free(struct sysdef *defs, int n)
{
	for (int i = 0; i < n; i++)
		sysdef_free(&defs[i]);
	free(defs);
}

int sysdefs_parse(const char *name, const char *data, size_t len, struct sysdef **defs, int *n, char *err,
		  size_t errlen)
{
	struct defs_ctx *c = calloc(1, sizeof *c);
	struct sysdef *out = calloc(SYS_MAX, sizeof *out);
	int rc = -1;
	*defs = NULL;
	*n = 0;
	if (c == NULL || out == NULL) {
		fail(err, errlen, NO_MEMORY);
	} else if ((rc = parse_defs(name, data, len, c, err, errlen)) == 0) {
		for (int i = 0; i < SYS_MAX; i++)
			if (c->has[i])
				out[(*n)++] = c->defs[i];
		*defs = out;
		out = NULL;
	}
	free(out);
	free(c);
	return rc;
}

int sysdefs_load(const char *dir, struct sysdef **defs, int *n, char *err, size_t errlen)
{
	char path[4096], *data = NULL;
	size_t len = 0;
	*defs = NULL;
	*n = 0;
	int rc = read_file(dir, SYSTEMS_FILE, path, sizeof path, &data, &len, err, errlen);
	if (rc != 0)
		return rc > 0 ? 0 : -1;
	rc = sysdefs_parse(path, data, len, defs, n, err, errlen);
	free(data);
	return rc;
}

int syskeys_check(const char *name, const char *data, size_t len, char *err, size_t errlen)
{
	struct keys_ctx *c = calloc(1, sizeof *c);
	if (c == NULL)
		return fail(err, errlen, NO_MEMORY);
	int rc = parse_keys(name, data, len, c, err, errlen);
	keys_ctx_free(c);
	free(c);
	return rc;
}

static int clash(const struct sysdef *d, int n, int tcp, char *err, size_t errlen)
{
	char pair[2 * SYSLABEL_LEN + 8];
	if (tcp != 0 && sysdef_port_at(d) == tcp)
		return port_taken(tcp, sys_label(d->n, pair), err, errlen);
	if (tcp == 0 || sysdef_ssh_at(d) != tcp)
		return 0;
	return fail(err, errlen, "SSH to %s would both be on TCP port %d", sys_pair(n, d->n, pair), tcp);
}

int systems_ssh_clash(const struct systems *s, const char *dir, int n, int tcp, char *err, size_t errlen)
{
	struct sysdef *defs = NULL;
	int count = 0, rc = 0;
	if (s != NULL && s->broken == NULL) {
		for (int i = 0; i < SYS_MAX && rc == 0; i++)
			if (s->has[i])
				rc = clash(&s->defs[i], n, tcp, err, errlen);
		return rc;
	}
	sysdefs_load(dir, &defs, &count, NULL, 0);
	for (int i = 0; i < count && rc == 0; i++)
		rc = clash(&defs[i], n, tcp, err, errlen);
	sysdefs_free(defs, count);
	return rc;
}
