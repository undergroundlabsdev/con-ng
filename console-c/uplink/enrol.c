/* SPDX-License-Identifier: GPL-2.0-only */
/* enrol: see enrol.h. */
#include "enrol.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "msgs.h"
#include "net.h"
#include "safefile.h"
#include "sha256.h"

#define RENEW_RETRY_MS (86400 * (int64_t)1000) /* at most one renewal asked for unasked in this time */
#define JOINED "mothership.json"
#define CA "mothership-ca.pem"
#define KEY "mothership-key.pem"
#define CERT "mothership-cert.pem"
#define BEFORE "mothership-cert-before.pem"
#define DB TAGS_UNIT_FILE
#define TAGS TAGS_LIST_FILE

#define FILE_MAX ((size_t)64 << 10)
#define NOT_JOINED "this unit has not joined a mothership"
#define DAMAGED JOINED " is damaged: join again"

__attribute__((format(printf, 3, 4))) static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

static bool there(const char *dir, const char *name)
{
	char p[PATH_MAX];
	struct stat st;
	safefile_join(p, sizeof p, dir, name);
	return lstat(p, &st) == 0;
}

/* A file whole: 0, 1 when it is not there, -1. */
static int load(const char *dir, const char *name, size_t max, char **b, size_t *n, char *err, size_t errlen)
{
	char p[PATH_MAX];
	safefile_join(p, sizeof p, dir, name);
	if (safefile_read(p, max, b, n, err, errlen) == 0)
		return 0;
	return errno == ENOENT ? 1 : -1;
}

static int store_as(const char *dir, const char *name, const struct buf *b, mode_t mode, char *err, size_t errlen)
{
	char p[PATH_MAX];
	if (b->oom)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	safefile_join(p, sizeof p, dir, name);
	return safefile_write(p, b->p, b->len, mode, 1, err, errlen);
}

static int store(const char *dir, const char *name, const struct buf *b, char *err, size_t errlen)
{
	return store_as(dir, name, b, 0600, err, errlen);
}

/* 0 removed, 1 not there, -1. */
static int drop(const char *dir, const char *name, char *err, size_t errlen)
{
	char p[PATH_MAX];
	safefile_join(p, sizeof p, dir, name);
	if (unlink(p) == 0)
		return 0;
	return errno == ENOENT ? 1 : fail(err, errlen, "remove %s: %s", p, safefile_errstr(errno));
}

static void wipe(struct buf *b)
{
	if (b->p != NULL)
		explicit_bzero(b->p, b->cap);
	buf_free(b);
}

static void free_secret(char *p, size_t n)
{
	if (p != NULL)
		explicit_bzero(p, n);
	free(p);
}

/* ---- mothership.json ---- */

static int read_joined(const char *s, size_t n, struct joined *j)
{
	static const char *const names[] = {"address", "name", "internet", "mothership_id"};
	struct js v[4];
	memset(j, 0, sizeof *j);
	return js_object(s, n, names, v, 4) == 0 && js_str(v[0], j->address, sizeof j->address) == 0 &&
			       js_str(v[1], j->name, sizeof j->name) == 0 && js_bool(v[2], &j->internet) == 0 &&
			       js_str(v[3], j->id, sizeof j->id) == 0 && j->address[0] != '\0'
		       ? 0
		       : -1;
}

#define FIELDS 32
struct fields {
	struct js key[FIELDS], val[FIELDS];
	int n;
};

static int field(void *arg, struct js key, struct js val)
{
	struct fields *f = arg;
	int i = 0;
	while (i < f->n && !(f->key[i].n == key.n && memcmp(f->key[i].s, key.s, key.n) == 0))
		i++;
	if (i == FIELDS)
		return -1;
	f->key[i] = key;
	f->val[i] = val;
	f->n += i == f->n;
	return 0;
}

static int cmp_key(const struct js *a, const struct js *b)
{
	int c = memcmp(a->s, b->s, a->n < b->n ? a->n : b->n);
	return c != 0 ? c : (int)a->n - (int)b->n;
}

/* mothership.json (was) with key (in its quotes) as value, or without it (NULL): the others
 * kept, in the order of their names as Go writes a map. */
static int rewrite(const char *dir, const char *was, size_t n, const char *key, const char *value, char *err,
		   size_t errlen)
{
	struct fields f = {.n = 0};
	struct buf b = {0};
	if (js_each(was, n, field, &f) != 0 ||
	    field(&f, (struct js){key, strlen(key)}, (struct js){value, value != NULL ? strlen(value) : 0}) != 0)
		return fail(err, errlen, DAMAGED);
	for (int i = 1; i < f.n; i++)
		for (int k = i; k > 0 && cmp_key(&f.key[k - 1], &f.key[k]) > 0; k--) {
			struct js t = f.key[k];
			f.key[k] = f.key[k - 1];
			f.key[k - 1] = t;
			t = f.val[k];
			f.val[k] = f.val[k - 1];
			f.val[k - 1] = t;
		}
	buf_adds(&b, "{");
	for (int i = 0; i < f.n; i++) {
		if (f.val[i].s == NULL)
			continue;
		if (b.len > 1)
			buf_adds(&b, ",");
		buf_add(&b, f.key[i].s, f.key[i].n);
		buf_adds(&b, ":");
		buf_add(&b, f.val[i].s, f.val[i].n);
	}
	buf_adds(&b, "}\n");
	int rc = store(dir, JOINED, &b, err, errlen);
	buf_free(&b);
	return rc;
}

/* mothership.json for a change: *b to free. */
static int to_change(const char *dir, char **b, size_t *n, struct joined *j, char *err, size_t errlen)
{
	int rc = load(dir, JOINED, FILE_MAX, b, n, err, errlen);
	if (rc != 0)
		return rc > 0 ? fail(err, errlen, NOT_JOINED) : -1;
	if (read_joined(*b, *n, j) == 0)
		return 0;
	free(*b);
	return fail(err, errlen, DAMAGED);
}

/* dir held while its mothership.json is read, changed and written back (safefile_lock): con-mothership
 * and con-uplink both do that, and the one that wrote last would undo the other's change. */
static int hold(const char *dir, char *err, size_t errlen)
{
	char p[PATH_MAX];
	safefile_join(p, sizeof p, dir, JOINED);
	return safefile_lock(p, 2000, err, errlen);
}

static int set_internet(const char *dir, bool on, char *err, size_t errlen)
{
	char *b;
	size_t n;
	struct joined j;
	if (to_change(dir, &b, &n, &j, err, errlen) != 0)
		return -1;
	int rc = j.internet == on ? 0 : rewrite(dir, b, n, "\"internet\"", on ? "true" : NULL, err, errlen);
	free(b);
	return rc;
}

int enrol_internet(const char *dir, bool on, char *err, size_t errlen)
{
	int lock = hold(dir, err, errlen);
	if (lock == -1)
		return -1;
	int rc = set_internet(dir, on, err, errlen);
	safefile_unlock(lock);
	return rc;
}

static int rewrite_text(const char *dir, const char *b, size_t n, const char *key, const char *text, char *err,
			size_t errlen)
{
	struct buf q = {0};
	gj_quote(&q, text, strlen(text));
	int rc = q.oom ? fail(err, errlen, "%s", safefile_errstr(ENOMEM)) : rewrite(dir, b, n, key, buf_str(&q), err, errlen);
	buf_free(&q);
	return rc;
}

static int set_address(const char *dir, const char *out, char *err, size_t errlen)
{
	char *b;
	size_t n;
	struct joined j;
	if (to_change(dir, &b, &n, &j, err, errlen) != 0)
		return -1;
	int rc = j.id[0] == '\0' ? fail(err, errlen, "this unit has not seen mothership's ID yet: let it link once at "
						     "its current address first")
				 : rewrite_text(dir, b, n, "\"address\"", out, err, errlen);
	free(b);
	return rc;
}

int enrol_address(const char *dir, const char *address, char out[LNK_ADDR_MAX], char *err, size_t errlen)
{
	int lock;
	if (lnk_address(address, out, LNK_ADDR_MAX, err, errlen) != 0 || (lock = hold(dir, err, errlen)) == -1)
		return -1;
	int rc = set_address(dir, out, err, errlen);
	safefile_unlock(lock);
	return rc;
}

static int set_pin(const char *dir, const char *id, char *err, size_t errlen)
{
	char *b;
	size_t n;
	struct joined j;
	if (to_change(dir, &b, &n, &j, err, errlen) != 0)
		return 1;
	int rc = 0;
	if (j.id[0] != '\0' && strcmp(j.id, id) != 0)
		rc = fail(err, errlen, "mothership's certificate names mothership %s; this unit joined %s", id, j.id);
	else if (rewrite_text(dir, b, n, "\"mothership_id\"", id, err, errlen) != 0)
		rc = 1;
	free(b);
	return rc;
}

int enrol_pin(const char *dir, const char *id, char *err, size_t errlen)
{
	int lock = hold(dir, err, errlen);
	if (lock == -1)
		return 1;
	int rc = set_pin(dir, id, err, errlen);
	safefile_unlock(lock);
	return rc;
}

/* ---- the enrolment on file ---- */

struct files {
	char *ca, *key;
	size_t nca, nkey;
};

static void files_free(struct files *f)
{
	free(f->ca);
	free_secret(f->key, f->nkey);
}

static int read_files(const char *dir, unsigned char ident[ENROL_IDENT], struct joined *j, struct files *f, char *err,
		      size_t errlen)
{
	char *b;
	size_t n;
	memset(f, 0, sizeof *f);
	int rc = load(dir, JOINED, FILE_MAX, &b, &n, err, errlen);
	if (rc != 0)
		return rc;
	rc = read_joined(b, n, j);
	free(b);
	if (rc != 0)
		return fail(err, errlen, JOINED ": no address");
	if ((rc = load(dir, CA, FILE_MAX, &f->ca, &f->nca, err, errlen)) != 0)
		return rc > 0 ? fail(err, errlen, CA " is missing") : -1;
	if ((rc = load(dir, KEY, FILE_MAX, &f->key, &f->nkey, err, errlen)) != 0) {
		files_free(f);
		return rc > 0 ? fail(err, errlen, KEY " is missing") : -1;
	}
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	unsigned len = 0;
	const uint64_t sizes[] = {strlen(j->address), strlen(j->name), f->nca, f->nkey};
	bool ok = c != NULL && EVP_DigestInit_ex(c, EVP_sha512(), NULL) == 1 &&
		  EVP_DigestUpdate(c, sizes, sizeof sizes) == 1 && EVP_DigestUpdate(c, j->address, sizes[0]) == 1 &&
		  EVP_DigestUpdate(c, j->name, sizes[1]) == 1 && EVP_DigestUpdate(c, f->ca, f->nca) == 1 &&
		  EVP_DigestUpdate(c, f->key, f->nkey) == 1 && EVP_DigestFinal_ex(c, ident, &len) == 1 && len == ENROL_IDENT;
	EVP_MD_CTX_free(c);
	if (ok)
		return 0;
	files_free(f);
	return fail(err, errlen, "the enrolment's digest could not be made");
}

int enrol_ident(const char *dir, unsigned char ident[ENROL_IDENT], struct joined *j, char *err, size_t errlen)
{
	struct files f;
	int rc = read_files(dir, ident, j, &f, err, errlen);
	if (rc == 0)
		files_free(&f);
	return rc;
}

bool enrol_current(const char *dir, const struct enrolment *en)
{
	unsigned char ident[ENROL_IDENT];
	struct joined j;
	char err[300];
	return enrol_ident(dir, ident, &j, err, sizeof err) == 0 && memcmp(ident, en->ident, ENROL_IDENT) == 0;
}

void enrol_free(struct enrolment *en)
{
	if (en == NULL)
		return;
	X509_free(en->ca);
	X509_free(en->leaf);
	X509_free(en->last);
	EVP_PKEY_free(en->key);
	free(en->db);
	free(en->tags);
	free(en);
}

int enrol_load(const char *dir, struct enrolment **out, char *err, size_t errlen)
{
	struct files f;
	struct enrolment *en = calloc(1, sizeof *en);
	char why[300], *b = NULL, port[LNK_ADDR_MAX];
	size_t n = 0;
	*out = NULL;
	if (en == NULL)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	int rc = read_files(dir, en->ident, &en->joined, &f, err, errlen);
	if (rc != 0) {
		enrol_free(en);
		return rc;
	}
	const char *file = NULL;
	if (lnk_with_port(en->joined.address, port, sizeof port) != 0) {
		snprintf(why, sizeof why, "the address is too long");
		file = JOINED;
	} else if ((en->ca = tlsx_cert_read(f.ca, f.nca, why, sizeof why)) == NULL) {
		file = CA;
	} else if ((en->key = tlsx_key_read(f.key, f.nkey, why, sizeof why)) == NULL) {
		file = KEY;
	} else {
		strcpy(en->joined.address, port);
	}
	files_free(&f);
	if (file != NULL) {
		fail(err, errlen, "%s: %s", file, why);
	} else if (load(dir, CERT, FILE_MAX, &b, &n, err, errlen) == 0) {
		en->leaf = tlsx_cert_read(b, n, why, sizeof why);
		if (en->leaf == NULL)
			fail(err, errlen, CERT ": %s", why);
		else if (X509_get0_pubkey(en->leaf) == NULL || EVP_PKEY_eq(X509_get0_pubkey(en->leaf), en->key) != 1)
			fail(err, errlen, CERT " is not for the key in " KEY);
		else
			*out = en;
	}
	free(b);
	if (*out == NULL) {
		enrol_free(en);
		return -1;
	}
	char device[TLSX_ID_MAX], other[TLSX_ID_MAX];
	tlsx_unit_id(en->leaf, device);
	if (load(dir, BEFORE, FILE_MAX, &b, &n, why, sizeof why) == 0) {
		X509 *c = tlsx_cert_read(b, n, why, sizeof why);
		if (c != NULL && X509_cmp(c, en->leaf) != 0 && tlsx_issued(c, en->ca, en->key, why, sizeof why) == 0 &&
		    tlsx_until(c) <= tlsx_until(en->leaf)) {
			tlsx_unit_id(c, other);
			if (strcmp(other, device) == 0) {
				en->last = c;
				c = NULL;
			}
		}
		X509_free(c);
		free(b);
	}
	/* a database that does not check is none: mothership sends it again */
	if (load(dir, DB, ENROL_DB_MAX, &b, &n, why, sizeof why) == 0) {
		en->db = calloc(1, sizeof *en->db);
		if (en->db != NULL && enrol_db(en->ca, device, b, n, en->db, why, sizeof why) != 0) {
			free(en->db);
			en->db = NULL;
		}
		free(b);
	}
	if (load(dir, TAGS, ENROL_TAGS_MAX, &b, &n, why, sizeof why) == 0) {
		en->tags = calloc(1, sizeof *en->tags);
		if (en->tags != NULL && enrol_tags(en->ca, b, n, en->tags, why, sizeof why) != 0) {
			free(en->tags);
			en->tags = NULL;
		}
		free(b);
	}
	return 0;
}

/* ---- the databases ---- */

/* A name for the log and the status: no control characters. */
static void plain(char *s)
{
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f)
			*s = '?';
}

static int entry(void *arg, struct js el)
{
	static const char *const names[] = {"id", "name", "address", "role"};
	struct unitdb *db = arg;
	struct js v[4];
	struct mothership m;
	char role[16] = "";
	memset(&m, 0, sizeof m);
	int rc = js_object(el.s, el.n, names, v, 4);
	if (rc < 0 || (rc == 0 && (js_str(v[0], m.id, sizeof m.id) != 0 || js_str(v[1], m.name, sizeof m.name) != 0 ||
				   js_str(v[2], m.address, sizeof m.address) != 0)))
		return -1;
	if (rc == 0 && js_str(v[3], role, sizeof role) != 0)
		role[0] = '\0';
	m.primary = strcmp(role, "primary") == 0;
	plain(m.id);
	plain(m.name);
	plain(m.address);
	db->listed++;
	if (db->n < ENROL_MOTHERSHIPS)
		db->m[db->n++] = m;
	return 0;
}

/* The signed document in {"db":...,"sig":...}, its signature checked: *db to free. */
static int signed_doc(X509 *ca, const char *context, const char *s, size_t n, unsigned char **db, size_t *ndb, char *err,
		      size_t errlen)
{
	static const char *const outer[] = {"db", "sig"};
	struct js o[2];
	unsigned char *sig = NULL;
	size_t nsig = 0;
	int rc = 0;
	*db = NULL;
	if (js_object(s, n, outer, o, 2) != 0 || js_base64(o[0], db, ndb) != 0 || js_base64(o[1], &sig, &nsig) != 0)
		rc = fail(err, errlen, "unreadable: not a signed database");
	else if (!tlsx_db_signed(ca, context, *db, *ndb, sig, nsig))
		rc = fail(err, errlen, "bad signature: not signed by mothership's CA for a %s",
			  strcmp(context, TLSX_DB_CONTEXT) == 0 ? "unit's database" : "tag database");
	free(sig);
	return rc;
}

int enrol_tags(X509 *ca, const char *s, size_t n, struct tagsdb *out, char *err, size_t errlen)
{
	static const char *const names[] = {"version", "generation", "content_hash"};
	struct js v[3];
	unsigned char *db;
	size_t ndb = 0;
	memset(out, 0, sizeof *out);
	int rc = signed_doc(ca, TLSX_TAGS_CONTEXT, s, n, &db, &ndb, err, errlen);
	if (rc == 0 && (js_object((char *)db, ndb, names, v, 3) != 0 || js_u64(v[0], &out->version) != 0 ||
			js_u64(v[1], &out->generation) != 0 || js_str(v[2], out->hash, sizeof out->hash) != 0))
		rc = fail(err, errlen, "unreadable: not a tag database");
	free(db);
	return rc;
}

int enrol_db(X509 *ca, const char *device, const char *s, size_t n, struct unitdb *out, char *err, size_t errlen)
{
	static const char *const names[] = {"version", "generation", "device", "motherships", "content_hash"};
	struct js v[5];
	unsigned char *db;
	size_t ndb = 0;
	char dev[TLSX_ID_MAX] = "", q1[4 * TLSX_ID_MAX], q2[4 * TLSX_ID_MAX];
	int rc = -1;
	memset(out, 0, sizeof *out);
	if (signed_doc(ca, TLSX_DB_CONTEXT, s, n, &db, &ndb, err, errlen) != 0)
		rc = -1;
	else if (js_object((char *)db, ndb, names, v, 5) != 0 || js_u64(v[0], &out->version) != 0 ||
		 js_u64(v[1], &out->generation) != 0 || js_str(v[2], dev, sizeof dev) != 0 ||
		 js_str(v[4], out->hash, sizeof out->hash) != 0 ||
		 (v[3].s != NULL && js_elements(v[3], entry, out) != 0))
		fail(err, errlen, "unreadable: not a unit's database");
	else if (device[0] == '\0' || strcmp(dev, device) != 0)
		fail(err, errlen, "for another device (%s; this unit is %s)", go_quotes(dev, q1, sizeof q1),
		     go_quotes(device, q2, sizeof q2));
	else
		rc = 0;
	free(db);
	return rc;
}

static int doc_store(const char *dir, const char *name, const char *s, size_t n, mode_t mode, char *err, size_t errlen)
{
	static const char *const outer[] = {"db", "sig"};
	struct js o[2];
	struct buf b = {0};
	if (js_object(s, n, outer, o, 2) != 0 || o[0].s == NULL || o[1].s == NULL)
		return fail(err, errlen, "not a signed database");
	buf_adds(&b, "{\"db\":");
	buf_add(&b, o[0].s, o[0].n);
	buf_adds(&b, ",\"sig\":");
	buf_add(&b, o[1].s, o[1].n);
	buf_adds(&b, "}");
	int rc = store_as(dir, name, &b, mode, err, errlen);
	buf_free(&b);
	return rc;
}

int enrol_db_store(const char *dir, const char *s, size_t n, mode_t mode, char *err, size_t errlen)
{
	return doc_store(dir, DB, s, n, mode, err, errlen);
}

int enrol_tags_store(const char *dir, const char *s, size_t n, mode_t mode, char *err, size_t errlen)
{
	return doc_store(dir, TAGS, s, n, mode, err, errlen);
}

static int cert_as(const char *dir, const char *name, X509 *c, char *err, size_t errlen)
{
	struct buf b = {0};
	int rc = tlsx_cert_pem(c, &b) != 0 ? fail(err, errlen, "the certificate could not be encoded")
					   : store(dir, name, &b, err, errlen);
	buf_free(&b);
	return rc;
}

int enrol_cert_store(const char *dir, X509 *c, char *err, size_t errlen)
{
	return cert_as(dir, CERT, c, err, errlen);
}

int enrol_cert_renew(const char *dir, X509 *c, X509 *now, char *err, size_t errlen)
{
	return cert_as(dir, BEFORE, now, err, errlen) != 0 ? -1 : cert_as(dir, CERT, c, err, errlen);
}

bool enrol_cert_is(const char *dir, const char sum[64])
{
	char *b = NULL, hex[65], err[600];
	size_t n = 0;
	if (load(dir, CERT, FILE_MAX, &b, &n, err, sizeof err) != 0)
		return false;
	sha256_hex(b, n, hex);
	free(b);
	return memcmp(hex, sum, 64) == 0;
}

int enrol_before_drop(const char *dir, char *err, size_t errlen)
{
	return drop(dir, BEFORE, err, errlen) < 0 ? -1 : 0;
}

bool enrol_shows_last(const struct enrolment *en)
{
	return en->last != NULL && (en->back || en->wait);
}

X509 *enrol_shown(const struct enrolment *en)
{
	return enrol_shows_last(en) ? en->last : en->leaf;
}

/* ---- leaving ---- */

/* What a write cut short (a power cut) left: safefile's ".mothership-...-XXXXXX". The new key
 * may be in one. */
static int drop_leftovers(const char *dir, char *err, size_t errlen)
{
	DIR *d = opendir(dir);
	if (d == NULL)
		return fail(err, errlen, "open %s: %s", dir, safefile_errstr(errno));
	int rc = 0;
	for (struct dirent *e; rc == 0 && (e = readdir(d)) != NULL;)
		if (strncmp(e->d_name, ".mothership", 11) == 0 && drop(dir, e->d_name, err, errlen) < 0)
			rc = -1;
	closedir(d);
	return rc;
}

bool enrol_renew_due(time_t now, time_t from, time_t until, int64_t mono_ms, int64_t last_ms)
{
	return now >= from + (until - from) / 2 && (last_ms < 0 || mono_ms - last_ms >= RENEW_RETRY_MS);
}

int enrol_leave(const char *dir, char *err, size_t errlen)
{
	static const char *const names[] = {JOINED, KEY, CERT, BEFORE, CA, DB, TAGS};
	bool found = false;
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		int rc = drop(dir, names[i], err, errlen);
		if (rc < 0)
			return -1;
		found = found || rc == 0;
	}
	if (!found)
		return fail(err, errlen, NOT_JOINED);
	if (drop_leftovers(dir, err, errlen) != 0)
		return -1;
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int rc = fd < 0 || fsync(fd) != 0 ? fail(err, errlen, "sync %s: %s", dir, safefile_errstr(errno)) : 0;
	if (fd >= 0)
		close(fd);
	return rc;
}

/* ---- joining ---- */

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait for fd until the deadline: 0 when it is ready, -1 when the time is up. */
static int wait_fd(int fd, short events, int64_t until)
{
	for (;;) {
		int64_t left = until - mono_ms();
		if (left <= 0)
			return -1;
		struct pollfd p = {.fd = fd, .events = events};
		int n = poll(&p, 1, (int)left);
		if (n > 0)
			return 0;
		if (n < 0 && errno != EINTR)
			return -1;
	}
}

static int dial(const char *address, char *err, size_t errlen)
{
	struct net_addrs a;
	int64_t until = mono_ms() + ENROL_JOIN_MS;
	if (net_resolve(address, false, &a, err, errlen) != 0)
		return -1;
	for (int i = 0; i < a.n; i++) {
		int fd = net_start(&a, i, err, errlen);
		if (fd < 0)
			continue;
		/* each address its part of the time left */
		int64_t now = mono_ms();
		if (wait_fd(fd, POLLOUT, now + (until - now) / (a.n - i)) != 0)
			net_timeout(&a, i, err, errlen);
		else if (net_done(fd, &a, i, err, errlen) == 0)
			return fd;
		close(fd);
	}
	return -1;
}

/* A step of the connection: what an SSL call gave, waited out. 1: done; 0: again; -1. */
static int step(SSL *s, int fd, int rc, int64_t until, const struct tlsx_peer *p, char *err, size_t errlen)
{
	int e = errno, alert;
	if (rc > 0)
		return 1;
	int kind = SSL_get_error(s, rc);
	if (kind != SSL_ERROR_WANT_READ && kind != SSL_ERROR_WANT_WRITE) {
		tlsx_why(s, rc, e, p, &alert, err, errlen);
		return -1;
	}
	if (wait_fd(fd, kind == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, until) == 0)
		return 0;
	return fail(err, errlen, "i/o timeout");
}

/* The enrolment's one line each way. The answer is in rep, without its newline. */
static int exchange(SSL *s, int fd, const struct tlsx_peer *p, const struct buf *req, struct buf *rep, int64_t until,
		    const char *address, char *err, size_t errlen)
{
	char why[600];
	int st;
	for (size_t at = 0; at < req->len;) {
		errno = 0;
		int n = SSL_write(s, req->p + at, (int)(req->len - at));
		if ((st = step(s, fd, n, until, p, why, sizeof why)) < 0)
			return fail(err, errlen, "mothership at %s: %s", address, why);
		at += st > 0 ? (size_t)n : 0;
	}
	for (;;) {
		char chunk[2048];
		errno = 0;
		int n = SSL_read(s, chunk, sizeof chunk);
		if ((st = step(s, fd, n, until, p, why, sizeof why)) < 0)
			return fail(err, errlen, "mothership at %s gave no answer: %s", address, why);
		if (st == 0)
			continue;
		char *nl = memchr(chunk, '\n', (size_t)n);
		buf_add(rep, chunk, nl != NULL ? (size_t)(nl - chunk) : (size_t)n);
		if (rep->oom || rep->len >= LNK_LINE_MAX)
			return fail(err, errlen, "mothership at %s gave no answer: it is too long", address);
		if (nl != NULL)
			return 0;
	}
}

/* mothership's answer: the certificate for this unit. */
static X509 *issued(const struct buf *rep, X509 *ca, EVP_PKEY *key, char *err, size_t errlen)
{
	static const char *const names[] = {"cert", "error"};
	struct js v[2];
	char said[400] = "", clean[401];
	unsigned char *der = NULL;
	size_t n = 0;
	if (js_object(rep->p, rep->len, names, v, 2) != 0) {
		fail(err, errlen, "mothership's answer: it cannot be read");
		return NULL;
	}
	if (v[1].s != NULL && js_str(v[1], said, sizeof said) != 0)
		snprintf(said, sizeof said, "refused, with a reason that cannot be shown");
	if (said[0] != '\0') {
		snprintf(clean, sizeof clean, "%s", said);
		plain(clean);
		fail(err, errlen, "mothership: %s", clean);
		return NULL;
	}
	X509 *c = js_base64(v[0], &der, &n) == 0 ? tlsx_cert_der(der, n) : NULL;
	free(der);
	char why[300] = "it is not a certificate";
	if (c != NULL && tlsx_issued(c, ca, key, why, sizeof why) == 0)
		return c;
	X509_free(c);
	fail(err, errlen, "the certificate mothership sent: %s", why);
	return NULL;
}

static int write_all(const char *dir, const struct joined *j, X509 *ca, X509 *c, EVP_PKEY *key, bool replace, char *err,
		     size_t errlen)
{
	static const char *const names[] = {KEY, CERT, CA, JOINED}; /* the last: the mark of a whole enrolment */
	struct buf b[4] = {{0}, {0}, {0}, {0}};
	char ignore[300];
	int rc = -1;
	if (tlsx_key_pem(key, &b[0]) != 0 || tlsx_cert_pem(c, &b[1]) != 0 || tlsx_cert_pem(ca, &b[2]) != 0) {
		fail(err, errlen, "the key could not be encoded");
		goto out;
	}
	buf_adds(&b[3], "{\"address\":");
	gj_quote(&b[3], j->address, strlen(j->address));
	buf_adds(&b[3], ",\"name\":");
	gj_quote(&b[3], j->name, strlen(j->name));
	if (j->internet)
		buf_adds(&b[3], ",\"internet\":true");
	if (j->id[0] != '\0') {
		buf_adds(&b[3], ",\"mothership_id\":");
		gj_quote(&b[3], j->id, strlen(j->id));
	}
	buf_adds(&b[3], "}\n");
	if (replace && enrol_leave(dir, err, errlen) != 0)
		goto out;
	/* the databases and the certificate left from an earlier enrolment are not this one's */
	if (drop(dir, BEFORE, err, errlen) < 0 || drop(dir, DB, err, errlen) < 0 || drop(dir, TAGS, err, errlen) < 0)
		goto out;
	for (int i = 0; i < 4; i++) {
		if (store(dir, names[i], &b[i], err, errlen) == 0)
			continue;
		while (--i >= 0)
			drop(dir, names[i], ignore, sizeof ignore);
		goto out;
	}
	rc = 0;
out:
	for (int i = 0; i < 4; i++)
		wipe(&b[i]);
	return rc;
}

/* Whether the enrolment's certificate has expired; false if it cannot be read. */
static bool expired(const char *dir)
{
	char *b, err[300];
	size_t n;
	if (load(dir, CERT, FILE_MAX, &b, &n, err, sizeof err) != 0)
		return false;
	X509 *c = tlsx_cert_read(b, n, err, sizeof err);
	free(b);
	bool yes = c != NULL && time(NULL) > tlsx_until(c);
	X509_free(c);
	return yes;
}

int enrol_join(const char *dir, const char *address, const char *name, const char *code, const char *fingerprint,
	       bool internet, char *err, size_t errlen)
{
	char want[65], host[LNK_ADDR_MAX], why[600];
	struct joined j;
	memset(&j, 0, sizeof j);
	if (lnk_fingerprint(fingerprint, want, err, errlen) != 0)
		return -1;
	if (name[0] == '\0' || code[0] == '\0')
		return fail(err, errlen, "a name and an enrolment code are needed");
	if (strlen(name) >= sizeof j.name || strlen(code) > 1024)
		return fail(err, errlen, "the name or the enrolment code is too long");
	if (lnk_with_port(address, j.address, sizeof j.address) != 0)
		return fail(err, errlen, "the address is too long");
	lnk_host(j.address, host, sizeof host);
	strcpy(j.name, name);
	j.internet = internet;
	bool replace = there(dir, JOINED);
	if (replace && !expired(dir))
		return fail(err, errlen, "this unit has joined a mothership already: leave first");
	if (mkdir(dir, 0700) != 0 && errno != EEXIST)
		return fail(err, errlen, "mkdir %s: %s", dir, safefile_errstr(errno));

	int rc = -1, fd = -1, st = 0;
	struct tlsx_peer peer = {.fingerprint = want, .host = host, .pinned = ""};
	struct buf csr = {0}, req = {0}, rep = {0};
	EVP_PKEY *key = NULL;
	X509 *cert = NULL;
	SSL *s = NULL;
	SSL_CTX *ctx = tlsx_ctx(err, errlen);
	if (ctx == NULL)
		goto out;
	if ((fd = dial(j.address, why, sizeof why)) < 0) {
		fail(err, errlen, "mothership at %s: %s", j.address, why);
		goto out;
	}
	int64_t until = mono_ms() + ENROL_JOIN_MS;
	if ((s = tlsx_new(ctx, fd, &peer, NULL, NULL, err, errlen)) == NULL)
		goto out;
	while (st == 0) {
		errno = 0;
		st = step(s, fd, SSL_do_handshake(s), until, &peer, why, sizeof why);
	}
	if (st < 0) {
		fail(err, errlen, strncmp(why, "clock: ", 7) == 0 ? "%.0s%s" : "mothership at %s: %s", j.address, why);
		goto out;
	}
	if (tlsx_agreed(s, &peer, err, errlen) != 0)
		goto out;
	/* Only now, with mothership known by the fingerprint, the code. */
	key = tlsx_key();
	if (key == NULL || tlsx_csr(key, name, &csr) != 0) {
		fail(err, errlen, "this unit's key could not be made");
		goto out;
	}
	msg_enrol(&req, code, name, &csr);
	if (req.oom) {
		fail(err, errlen, "%s", safefile_errstr(ENOMEM));
		goto out;
	}
	if (exchange(s, fd, &peer, &req, &rep, until, j.address, err, errlen) != 0 ||
	    (cert = issued(&rep, peer.found_ca, key, err, errlen)) == NULL)
		goto out;
	strcpy(j.id, peer.id);
	rc = write_all(dir, &j, peer.found_ca, cert, key, replace, err, errlen);
out:
	wipe(&req);
	buf_free(&csr);
	buf_free(&rep);
	X509_free(cert);
	EVP_PKEY_free(key);
	SSL_free(s);
	SSL_CTX_free(ctx);
	tlsx_peer_free(&peer);
	if (fd >= 0)
		close(fd);
	return rc;
}
