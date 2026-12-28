/* SPDX-License-Identifier: GPL-2.0-only */
/* pushed: see pushed.h. The model is console/internal/pushed/list.go. */
#include "pushed.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gjdecode.h"
#include "gojson.h"
#include "safefile.h"
#include "users.h"

static const char *const level_names[] = {"viewer", "operator", "manager", "admin"};

#define UNKNOWN "has something that this version does not know"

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

static bool hex_only(const char *s, size_t len)
{
	return strlen(s) == len && strspn(s, "0123456789abcdef") == len;
}

/* ^\$6\$rounds=N\$SALT\$HASH$ with 1000 to 10000 rounds: with more each login of that person would
 * hold the unit's processor. */
static bool good_hash(const char *h)
{
	static const char b64[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	if (strncmp(h, "$6$rounds=", 10) != 0)
		return false;
	h += 10;
	size_t d = strspn(h, "0123456789");
	if (d < 4 || d > 5 || h[0] == '0' || h[d] != '$' || atoi(h) > 10000)
		return false;
	h += d + 1;
	size_t s = strspn(h, b64);
	if (s < 1 || s > 16 || h[s] != '$')
		return false;
	h += s + 1;
	return strspn(h, b64) == 86 && h[86] == '\0';
}

/* s, n bytes and a NUL, at the end of the text: its place. */
static uint32_t put(struct buf *t, const char *s, size_t n)
{
	uint32_t at = (uint32_t)t->len;
	buf_add(t, s, n);
	buf_add(t, "", 1);
	return at;
}

/* Go's readUser, and whether an earlier entry has its id, number or name: why the entry is not used,
 * or NULL and it is in *u, its strings in t. name: what it is called when it is not used. */
static const char *read_user(const struct gj *v, const struct pushed_list *l, struct buf *t, struct pushed_user *u,
			     const char **name, pushed_left_fn left, void *arg)
{
	struct gjd_str id = {0}, nm = {0}, level = {0}, hash = {0};
	struct gjd_int number = {0};
	struct gjd_strs keys = {0};
	const struct gjd_field f[] = {{"id", GJD_STR, &id}, {"n", GJD_INT, &number}, {"name", GJD_STR, &nm},
				      {"level", GJD_STR, &level}, {"hash", GJD_PSTR, &hash}, {"keys", GJD_STRS, &keys}};
	const char *why = NULL;
	char err[256];
	*name = "";
	memset(u, 0, sizeof *u);
	if (v->type != GJ_OBJECT && v->type != GJ_NULL)
		return UNKNOWN;
	if (gjd_members(v, f, 6, "", NULL, true, err, sizeof err) != 0) {
		const struct gjd_field only[] = {{"name", GJD_STR, &nm}};
		nm = (struct gjd_str){0};
		if (gjd_members(v, only, 1, "", NULL, false, err, sizeof err) == 0 && nm.s != NULL)
			*name = nm.s;
		gjd_free(f, 6);
		return UNKNOWN;
	}
	*name = nm.s != NULL ? nm.s : "";
	int lv = 0;
	while (lv < 4 && strcmp(level.s != NULL ? level.s : "", level_names[lv]) != 0)
		lv++;
	if (!users_valid_name(*name))
		why = "not a user name";
	else if (users_reserved_name(*name))
		why = "the name of one of the unit's own accounts";
	else if (id.s == NULL || !hex_only(id.s, PUSHED_ID_LEN))
		why = "its id is wrong";
	else if (number.v < 1 || number.v > PUSHED_NUMBER_MAX)
		why = "its number is wrong";
	else if (lv == 4)
		why = "a level that this version does not know";
	else if (keys.n > PUSHED_KEYS)
		why = "too many SSH keys";
	if (why != NULL)
		goto out;
	for (int i = 0; i < PUSHED_ID_LEN; i++) {
		int d = id.s[i] <= '9' ? id.s[i] - '0' : id.s[i] - 'a' + 10;
		u->id[i / 2] = (unsigned char)(u->id[i / 2] << 4 | d);
	}
	u->number = (uint16_t)number.v;
	u->level = (uint8_t)lv;
	for (int i = 0; i < l->n && why == NULL; i++) /* (in Go's order: any id first) */
		if (memcmp(l->u[i].id, u->id, sizeof u->id) == 0)
			why = "its id is there twice";
	for (int i = 0; i < l->n && why == NULL; i++)
		if (l->u[i].number == u->number)
			why = "its number is there twice";
	for (int i = 0; i < l->n && why == NULL; i++)
		if (strcmp(buf_str(t) + l->u[i].name, *name) == 0)
			why = "its name is there twice";
	if (why != NULL)
		goto out;
	u->name = put(t, *name, strlen(*name));
	if (hash.set && good_hash(hash.s))
		u->hash = put(t, hash.s, strlen(hash.s));
	else if (hash.set && left != NULL)
		left(arg, *name, "its password hash has a form that is not taken");
	u->keys = (uint32_t)t->len;
	for (int i = 0; i < keys.n; i++) {
		char *clean = NULL;
		if (strlen(keys.v[i]) > PUSHED_KEY_MAX || users_clean_key(keys.v[i], &clean, NULL, 0) != 0) {
			char text[64];
			snprintf(text, sizeof text, "SSH key %d is not one that this unit takes", i + 1);
			if (left != NULL)
				left(arg, *name, text);
			continue;
		}
		size_t type = strcspn(clean, " "); /* type and key, no comment */
		put(t, clean, clean[type] == '\0' ? type : type + 1 + strcspn(clean + type + 1, " "));
		free(clean);
		u->nkeys++;
	}
out:
	gjd_free(f, 6);
	return why;
}

/* The entries of v into l; at most users of them were allowed already. l->text is made. 0, or -1:
 * no memory. */
static int read_users(struct pushed_list *l, const struct gj *v, pushed_left_fn left, void *arg)
{
	int n = 0;
	for (const struct gj *e = v->child; e != NULL; e = e->next)
		n++;
	struct buf t = {.secret = true}; /* (hashes) */
	buf_add(&t, "", 1);
	l->u = calloc((size_t)n + 1, sizeof *l->u);
	int i = 0;
	for (const struct gj *e = v->child; e != NULL && l->u != NULL && !t.oom; e = e->next) {
		const char *name, *why = read_user(e, l, &t, &l->u[l->n], &name, left, arg);
		i++;
		if (why == NULL) {
			l->n++;
			continue;
		}
		char entry[24];
		snprintf(entry, sizeof entry, "entry %d", i);
		if (left != NULL)
			left(arg, users_valid_name(name) ? name : entry, why);
	}
	if (l->u == NULL || t.oom || (l->text = malloc(t.len)) == NULL) {
		buf_free(&t);
		return -1;
	}
	memcpy(l->text, t.p, t.len);
	l->len = t.len;
	buf_free(&t);
	return 0;
}

/* The members of the object v, each at most of the given names, once decoded: at[i] is the value of
 * names[i], NULL for none or null. false for another member (more: those are passed over), a value of
 * another type, or no object. */
static bool members(const struct gj *v, const char *const *names, const enum gj_type *types, int n, bool more, const struct gj **at)
{
	if (v->type != GJ_OBJECT)
		return false;
	for (const struct gj *m = v->child; m != NULL; m = m->next) {
		int i = 0;
		while (i < n && !gj_field(m, names[i]))
			i++;
		if (i == n && more)
			continue;
		if (i == n || (m->type != GJ_NULL && m->type != types[i]))
			return false;
		at[i] = m->type == GJ_NULL ? NULL : m;
	}
	return true;
}

/* Go's shownName: 1 to 64 characters (of UTF-8, as the decoder leaves it), no control character. */
static bool a_name(const struct gj *v)
{
	size_t chars = 0;
	for (size_t i = 0; i < v->len; i++) {
		unsigned char c = (unsigned char)v->s[i];
		/* (0xc0 begins gojson's NUL) */
		if (c < 0x20 || c == 0x7f || c == 0xc0 || (c == 0xc2 && (unsigned char)v->s[i + 1] < 0xa0))
			return false;
		chars += (c & 0xc0) != 0x80;
	}
	return chars >= 1 && chars <= 64;
}

/* A time as mothership writes it: 2026-12-25T20:00:00Z. */
static bool a_time(const struct gj *v)
{
	static const char form[] = "0000-00-00T00:00:00Z";
	if (v->len != sizeof form - 1)
		return false;
	for (size_t i = 0; i < v->len; i++)
		if (form[i] == '0' ? v->s[i] < '0' || v->s[i] > '9' : v->s[i] != form[i])
			return false;
	return true;
}

int pushed_read(struct pushed_list *l, const char *data, size_t len, int users, size_t bytes, pushed_left_fn left,
		void *arg, char *err, size_t errlen)
{
	static const char *const names[] = {"mothership", "made", "hash", "users"};
	static const enum gj_type types[] = {GJ_STRING, GJ_STRING, GJ_STRING, GJ_ARRAY};
	const struct gj *at[4] = {0};
	struct gj *doc = NULL;
	char e[256];
	int rc = -1, n = 0;
	memset(l, 0, sizeof *l);
	if (len > bytes)
		return fail(err, errlen, "the list has %zu bytes, this unit takes %zu", len, bytes);
	if (gj_parse(data, len, &doc, e, sizeof e) != 0)
		return fail(err, errlen, PUSHED_ERR_LIST);
	if (!members(doc, names, types, 4, true, at) || at[0] == NULL || at[1] == NULL || at[2] == NULL || at[3] == NULL ||
	    !hex_only(at[2]->s, PUSHED_HASH_LEN)) {
		fail(err, errlen, PUSHED_ERR_LIST);
		goto out;
	}
	for (const struct gj *u = at[3]->child; u != NULL; u = u->next)
		n++;
	if (n > users) {
		fail(err, errlen, "the list has %d users, this unit takes %d", n, users);
		goto out;
	}
	if (a_time(at[1]))
		memcpy(l->made, at[1]->s, at[1]->len + 1);
	memcpy(l->hash, at[2]->s, sizeof l->hash);
	l->from = strdup(a_name(at[0]) ? at[0]->s : "mothership");
	if (l->from == NULL || read_users(l, at[3], left, arg) != 0)
		fail(err, errlen, "cannot allocate memory");
	else
		rc = 0;
out:
	gj_free(doc);
	if (rc != 0)
		pushed_free(l);
	return rc;
}

int pushed_write(const char *path, const struct pushed_list *l, char *err, size_t errlen)
{
	struct buf b = {.secret = true};
	buf_adds(&b, "{\"mothership\":");
	gj_quote(&b, l->from, strlen(l->from));
	buf_addf(&b, ",\"admins\":%s,\"users\":[", l->admins ? "true" : "false");
	for (int i = 0; i < l->n; i++) {
		const struct pushed_user *u = &l->u[i];
		char id[PUSHED_ID_LEN + 1];
		pushed_id(u, id);
		buf_addf(&b, "%s{\"id\":\"%s\",\"n\":%d,\"name\":\"%s\",\"level\":\"%s\"", i > 0 ? "," : "", id, u->number,
			 pushed_name(l, u), level_names[u->level]);
		if (*pushed_hash(l, u) != '\0')
			buf_addf(&b, ",\"hash\":\"%s\"", pushed_hash(l, u));
		for (int k = 0; k < u->nkeys; k++) {
			buf_adds(&b, k == 0 ? ",\"keys\":[" : ",");
			gj_quote(&b, pushed_key(l, u, k), strlen(pushed_key(l, u, k)));
		}
		buf_adds(&b, u->nkeys > 0 ? "]}" : "}");
	}
	buf_adds(&b, "]");
	if (l->at.key[0] != '\0') {
		buf_addf(&b, ",\"list\":{\"key\":\"%s\",\"generation\":%" PRIu64 ",\"epoch\":%" PRIu64 ",\"run\":\"%s\",\"position\":%" PRIu64 ",\"hash\":\"%s\"",
			 l->at.key, l->at.generation, l->at.epoch, l->at.run, l->at.position, l->hash);
		if (l->made[0] != '\0')
			buf_addf(&b, ",\"made\":\"%s\"", l->made);
		buf_addf(&b, ",\"stored\":%s}", l->at.stored ? "true" : "false");
	}
	buf_adds(&b, "}\n");
	int rc = b.oom ? fail(err, errlen, "cannot allocate memory")
		       : safefile_replace(path, ".pushed-", b.p, b.len, 0600, 0, err, errlen);
	buf_free(&b);
	return rc;
}

/* A number of 64 bits, digits only. */
static bool a_u64(const struct gj *v, uint64_t *out)
{
	if (v == NULL || v->len == 0 || v->len > 20 || strspn(v->s, "0123456789") != v->len)
		return false;
	errno = 0;
	*out = strtoull(v->s, NULL, 10);
	return errno == 0;
}

/* The file's "list". */
static bool read_at(struct pushed_list *l, struct gj *v)
{
	static const char *const names[] = {"key", "generation", "epoch", "run", "position", "hash", "made", "stored"};
	static const enum gj_type types[] = {GJ_STRING, GJ_NUMBER, GJ_NUMBER, GJ_STRING, GJ_NUMBER, GJ_STRING, GJ_STRING, GJ_TRUE};
	const struct gj *at[8] = {0};
	for (struct gj *m = v->child; m != NULL; m = m->next)
		if (m->type == GJ_FALSE)
			m->type = GJ_NULL;
	if (!members(v, names, types, 8, false, at) || at[0] == NULL || !hex_only(at[0]->s, PUSHED_HASH_LEN) || at[3] == NULL ||
	    !hex_only(at[3]->s, PUSHED_ID_LEN) || at[5] == NULL || !hex_only(at[5]->s, PUSHED_HASH_LEN) ||
	    !a_u64(at[1], &l->at.generation) || !a_u64(at[2], &l->at.epoch) || !a_u64(at[4], &l->at.position))
		return false;
	memcpy(l->at.key, at[0]->s, sizeof l->at.key);
	memcpy(l->at.run, at[3]->s, sizeof l->at.run);
	memcpy(l->hash, at[5]->s, sizeof l->hash);
	if (at[6] != NULL && a_time(at[6]))
		memcpy(l->made, at[6]->s, at[6]->len + 1);
	l->at.stored = at[7] != NULL;
	return true;
}

int pushed_load(struct pushed_list *l, const char *path, pushed_left_fn left, void *arg, char *err, size_t errlen)
{
	static const char *const names[] = {"mothership", "admins", "users", "list"};
	static const enum gj_type types[] = {GJ_STRING, GJ_TRUE, GJ_ARRAY, GJ_OBJECT};
	const struct gj *at[4] = {0};
	struct gj *doc = NULL;
	char *data = NULL, e[256];
	size_t len = 0;
	memset(l, 0, sizeof *l);
	if (safefile_read(path, PUSHED_FILE_MAX, &data, &len, err, errlen) != 0)
		return errno == ENOENT ? 0 : -1;
	int rc = gj_parse(data, len, &doc, e, sizeof e);
	explicit_bzero(data, len);
	free(data);
	if (rc != 0)
		return fail(err, errlen, "%s: %s", path, e);
	for (struct gj *m = doc->child; m != NULL; m = m->next) /* one type for both of its values */
		if (m->type == GJ_FALSE)
			m->type = GJ_NULL;
	if (!members(doc, names, types, 4, false, at) || at[0] == NULL || at[2] == NULL ||
	    (at[3] != NULL && !read_at(l, (struct gj *)(uintptr_t)at[3])))
		rc = fail(err, errlen, "%s: " PUSHED_ERR_LIST, path);
	else if ((l->from = strdup(at[0]->s)) == NULL || read_users(l, at[2], left, arg) != 0)
		rc = fail(err, errlen, "cannot allocate memory");
	l->admins = at[1] != NULL;
	gj_free(doc);
	if (rc != 0)
		pushed_free(l);
	return rc == 0 ? 1 : -1;
}

int pushed_copy(struct pushed_list *to, const struct pushed_list *from)
{
	struct buf t = {.secret = true};
	*to = *from;
	to->from = strdup(from->from != NULL ? from->from : "");
	to->u = calloc((size_t)from->n + 1, sizeof *to->u);
	to->text = NULL;
	buf_add(&t, "", 1);
	for (int i = 0; to->u != NULL && i < from->n; i++) {
		struct pushed_user *u = &to->u[i];
		const char *name = pushed_name(from, &from->u[i]), *hash = pushed_hash(from, &from->u[i]);
		*u = from->u[i];
		u->nkeys = 0;
		u->keys = 0;
		u->name = put(&t, name, strlen(name));
		if (*hash != '\0')
			u->hash = put(&t, hash, strlen(hash));
	}
	if (!t.oom)
		to->text = malloc(t.len);
	if (to->from == NULL || to->u == NULL || to->text == NULL) {
		buf_free(&t);
		to->len = 0;
		pushed_free(to);
		return -1;
	}
	memcpy(to->text, t.p, t.len);
	to->len = t.len;
	buf_free(&t);
	return 0;
}

void pushed_free(struct pushed_list *l)
{
	if (l->text != NULL)
		explicit_bzero(l->text, l->len);
	free(l->text);
	free(l->from);
	free(l->u);
	memset(l, 0, sizeof *l);
}

const char *pushed_name(const struct pushed_list *l, const struct pushed_user *u)
{
	return l->text + u->name;
}

const char *pushed_hash(const struct pushed_list *l, const struct pushed_user *u)
{
	return l->text + u->hash;
}

const char *pushed_key(const struct pushed_list *l, const struct pushed_user *u, int i)
{
	const char *k = l->text + u->keys;
	while (i-- > 0)
		k += strlen(k) + 1;
	return k;
}

void pushed_id(const struct pushed_user *u, char out[PUSHED_ID_LEN + 1])
{
	for (size_t i = 0; i < sizeof u->id; i++)
		snprintf(out + 2 * i, 3, "%02x", u->id[i]);
}

const struct pushed_user *pushed_find(const struct pushed_list *l, const char *name)
{
	for (int i = 0; l != NULL && i < l->n; i++)
		if (strcmp(pushed_name(l, &l->u[i]), name) == 0)
			return &l->u[i];
	return NULL;
}

size_t pushed_size(const struct pushed_list *l)
{
	return l->len + ((size_t)l->n + 1) * sizeof *l->u + (l->from != NULL ? strlen(l->from) + 1 : 0);
}
