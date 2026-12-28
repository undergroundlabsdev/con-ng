/* SPDX-License-Identifier: GPL-2.0-only */
/* tags: see tags.h. The model is console/internal/web/tags.go (tagCache, readSigned,
 * readUnitTags, inkOn). */
#include "tags.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <wctype.h>

#include "safefile.h"

/* ---- walking JSON without a tree ---- */

/* A database can be 1 MiB: gj_parse's tree of it would take many times that. So a document
 * is walked: skip checks a value's syntax and finds its end, and only small parts (a member's
 * name, one tag, one port's list) go to gj_parse. */
struct walk {
	const char *p, *e;
	unsigned char *deep; /* skip's stack, a byte a level: '{' or '[' */
};

#define DEEP 10000 /* encoding/json's limit */

static void blanks(struct walk *w)
{
	while (w->p < w->e && (*w->p == ' ' || *w->p == '\t' || *w->p == '\r' || *w->p == '\n'))
		w->p++;
}

static bool eat(struct walk *w, char c)
{
	blanks(w);
	if (w->p == w->e || *w->p != c)
		return false;
	w->p++;
	return true;
}

static bool hex(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static bool skip_string(struct walk *w)
{
	if (!eat(w, '"'))
		return false;
	while (w->p < w->e) {
		unsigned char c = (unsigned char)*w->p++;
		if (c == '"')
			return true;
		if (c < 0x20)
			return false;
		if (c != '\\')
			continue;
		if (w->p == w->e)
			return false;
		c = (unsigned char)*w->p++;
		if (c == 'u') {
			for (int i = 0; i < 4; i++)
				if (w->p == w->e || !hex(*w->p++))
					return false;
		} else if (c == 0 || strchr("\"\\/bfnrt", c) == NULL) {
			return false;
		}
	}
	return false;
}

static bool digits(struct walk *w)
{
	const char *from = w->p;
	while (w->p < w->e && *w->p >= '0' && *w->p <= '9')
		w->p++;
	return w->p > from;
}

static bool skip_scalar(struct walk *w)
{
	if (w->p == w->e)
		return false;
	char c = *w->p;
	if (c == '"')
		return skip_string(w);
	if (c == '-' || (c >= '0' && c <= '9')) {
		w->p += c == '-';
		if (w->p < w->e && *w->p == '0')
			w->p++;
		else if (!digits(w))
			return false;
		if (w->p < w->e && *w->p == '.') {
			w->p++;
			if (!digits(w))
				return false;
		}
		if (w->p < w->e && (*w->p == 'e' || *w->p == 'E')) {
			w->p++;
			if (w->p < w->e && (*w->p == '+' || *w->p == '-'))
				w->p++;
			return digits(w);
		}
		return true;
	}
	static const char *const words[] = {"true", "false", "null"};
	for (int i = 0; i < 3; i++) {
		size_t n = strlen(words[i]);
		if ((size_t)(w->e - w->p) >= n && memcmp(w->p, words[i], n) == 0) {
			w->p += n;
			return true;
		}
	}
	return false;
}

/* Go past one value; false if it is not JSON. */
static bool skip(struct walk *w)
{
	int d = 0;
	for (;;) { /* a value begins here */
		blanks(w);
		if (w->p < w->e && (*w->p == '{' || *w->p == '[')) {
			if (d == DEEP)
				return false;
			char open = *w->p++;
			if (!eat(w, open == '{' ? '}' : ']')) {
				w->deep[d++] = (unsigned char)open;
				if (open == '{' && !(skip_string(w) && eat(w, ':')))
					return false;
				continue;
			}
		} else if (!skip_scalar(w)) {
			return false;
		}
		/* and has ended here */
		for (;;) {
			if (d == 0)
				return true;
			bool obj = w->deep[d - 1] == '{';
			if (eat(w, ',')) {
				if (obj && !(skip_string(w) && eat(w, ':')))
					return false;
				break;
			}
			if (!eat(w, obj ? '}' : ']'))
				return false;
			d--;
		}
	}
}

/* One value, parsed. NULL if it is not JSON (or no memory). */
static struct gj *value(struct walk *w)
{
	blanks(w);
	const char *from = w->p;
	struct gj *v = NULL;
	char err[8];
	if (!skip(w) || gj_parse(from, (size_t)(w->p - from), &v, err, sizeof err) != 0)
		return NULL;
	return v;
}

/* Takes the value w is at, name its member's name as gj_field takes it; false: not such a
 * document. */
typedef bool (*member_fn)(struct walk *w, const struct gj *name, void *arg);

/* The object (or null) w is at, each member given to member. */
static bool members(struct walk *w, member_fn member, void *arg)
{
	blanks(w);
	if (w->p < w->e && *w->p == 'n')
		return skip(w);
	if (!eat(w, '{'))
		return false;
	if (eat(w, '}'))
		return true;
	do {
		blanks(w);
		if (w->p == w->e || *w->p != '"')
			return false;
		struct gj *name = value(w);
		if (name == NULL)
			return false;
		struct gj m = {.key = name->s, .keylen = name->len};
		bool ok = eat(w, ':') && member(w, &m, arg);
		gj_free(name);
		if (!ok)
			return false;
	} while (eat(w, ','));
	return eat(w, '}');
}

/* A whole document. */
static bool document(const char *doc, size_t len, unsigned char *deep, member_fn member, void *arg)
{
	struct walk w = {doc, doc + len, deep};
	if (!members(&w, member, arg))
		return false;
	blanks(&w);
	return w.p == w.e;
}

/* ---- the signed files ---- */

static int b64(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* base64.StdEncoding.Decode over s itself (CR and LF skipped): the count, or -1. */
static long decode64(char *s, size_t n)
{
	size_t out = 0;
	unsigned acc = 0;
	int have = 0, pad = 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '\r' || c == '\n')
			continue;
		int v = 0;
		if (c == '=') {
			if (have < 2)
				return -1;
			pad++;
		} else if (pad > 0 || (v = b64(c)) < 0) {
			return -1;
		}
		acc = acc << 6 | (unsigned)v;
		if (++have < 4)
			continue;
		for (int k = 0; k < 3 - pad; k++)
			s[out++] = (char)(acc >> (16 - 8 * k));
		have = 0;
		acc = 0;
		if (pad > 0) { /* nothing but line ends may follow */
			for (i++; i < n; i++)
				if (s[i] != '\r' && s[i] != '\n')
					return -1;
			return (long)out;
		}
	}
	return have == 0 ? (long)out : -1;
}

/* A signed file: its bytes, and where in them the document is. */
struct db {
	char *file;
	char *p; /* NULL: none */
	size_t len;
};

static bool db_member(struct walk *w, const struct gj *name, void *arg)
{
	struct db *d = arg;
	blanks(w);
	const char *from = w->p;
	if (!skip(w))
		return false;
	if (!gj_field(name, "db"))
		return true;
	d->p = NULL;
	if (*from == 'n') /* null */
		return true;
	/* (a list of numbers is a []byte to Go too; con-uplink writes none) */
	if (*from != '"')
		return false;
	d->p = d->file + (from + 1 - d->file);
	d->len = (size_t)(w->p - from - 2);
	return true;
}

/* Read the file at path and decode its document in place: the caller frees d->file. */
static bool unsign(const char *path, unsigned char *deep, struct db *d)
{
	size_t len = 0;
	*d = (struct db){0};
	if (safefile_read_alone(path, TAGS_FILE_MAX, &d->file, &len, NULL, 0) != 0) {
		d->file = NULL;
		return false;
	}
	if (!document(d->file, len, deep, db_member, d) || d->p == NULL)
		return false;
	if (memchr(d->p, '\\', d->len) != NULL) { /* base64 needs no escape, but may have them */
		struct gj *v = NULL;
		char err[8];
		if (gj_parse(d->p - 1, d->len + 2, &v, err, sizeof err) != 0)
			return false;
		memcpy(d->p, v->s, v->len); /* never longer than it was written */
		d->len = v->len;
		gj_free(v);
	}
	long n = decode64(d->p, d->len);
	if (n < 0)
		return false;
	d->len = (size_t)n;
	return true;
}

/* ---- the table ---- */

struct made {
	struct tag_table t; /* first: the table's address is this one's */
	struct tag *tags;
	size_t *text_at; /* where each tag's name is in text (its comment follows it) */
	uint16_t *on;
	struct buf text; /* the names and comments, each with its NUL */
	struct buf json;
	int cap;
	bool oom;
};

/* What reading needs only meanwhile. */
struct reading {
	struct made *m;
	uint64_t version, generation;
	uint8_t seen[65536 / 8]; /* ids */
	uint16_t rank[65536];    /* an id's tag's index + 1; 0: no such tag */
	unsigned char deep[DEEP];
	uint8_t *bits[TAGS_PORTS]; /* each port's tags, a bit an index */
};

static bool u64(struct walk *w, uint64_t *out)
{
	struct gj *v = value(w);
	bool ok = v != NULL && (v->type == GJ_NULL || v->type == GJ_NUMBER);
	if (ok && v->type == GJ_NUMBER) {
		uint64_t x = 0;
		for (const char *s = v->s; ok && *s != '\0'; s++) {
			unsigned d = (unsigned)(*s - '0');
			ok = d < 10 && x <= (UINT64_MAX - d) / 10;
			x = x * 10 + d;
		}
		if (ok)
			*out = x;
	}
	gj_free(v);
	return ok;
}

/* Whether black has the more contrast with the colour (WCAG's relative luminance). */
static bool dark_ink(const char *c)
{
	double sum = 0;
	static const double part[3] = {0.2126, 0.7152, 0.0722};
	for (int i = 0; i < 3; i++) {
		char h[3] = {c[1 + 2 * i], c[2 + 2 * i], '\0'};
		double s = (double)strtol(h, NULL, 16) / 255;
		sum += part[i] * (s <= 0.04045 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4));
	}
	return sum > 0.179;
}

static bool one_tag(struct reading *r, const struct gj *v)
{
	struct made *m = r->m;
	int64_t id = 0;
	static const char *const names[3] = {"name", "comment", "color"};
	const char *text[3] = {"", "", ""};
	if (v->type != GJ_OBJECT && v->type != GJ_NULL)
		return false;
	for (const struct gj *f = v->type == GJ_OBJECT ? v->child : NULL; f != NULL; f = f->next) {
		if (gj_field(f, "id")) {
			if (f->type == GJ_NULL)
				continue;
			if (f->type != GJ_NUMBER || gj_int(f, 0, UINT16_MAX, &id) != 0)
				return false;
			continue;
		}
		for (int i = 0; i < 3; i++)
			if (gj_field(f, names[i])) {
				if (f->type == GJ_STRING)
					text[i] = f->s;
				else if (f->type != GJ_NULL)
					return false;
			}
	}
	if (id == 0 || (r->seen[id / 8] >> (id % 8) & 1))
		return true;
	r->seen[id / 8] |= (uint8_t)(1u << (id % 8));
	if (m->t.n == TAGS_MAX)
		return false;
	if (m->t.n == m->cap) {
		int cap = m->cap == 0 ? 32 : m->cap * 2;
		struct tag *p = realloc(m->tags, (size_t)cap * sizeof *p);
		if (p != NULL)
			m->tags = p;
		size_t *q = realloc(m->text_at, (size_t)cap * sizeof *q);
		if (q != NULL)
			m->text_at = q;
		if (p == NULL || q == NULL) {
			m->oom = true;
			return false;
		}
		m->cap = cap;
	}
	struct tag *g = &m->tags[m->t.n];
	*g = (struct tag){.id = (uint16_t)id, .color = "#4a5262"};
	const char *c = text[2];
	if (strlen(c) == 7 && c[0] == '#' && strspn(c + 1, "0123456789abcdefABCDEF") == 6)
		for (int i = 1; i < 7; i++)
			g->color[i] = (char)(c[i] >= 'A' && c[i] <= 'F' ? c[i] + 32 : c[i]);
	g->dark_ink = dark_ink(g->color);
	m->text_at[m->t.n++] = m->text.len;
	buf_add(&m->text, text[0], strlen(text[0]) + 1);
	buf_add(&m->text, text[1], strlen(text[1]) + 1);
	return true;
}

static bool tag_list(struct walk *w, struct reading *r)
{
	r->m->t.n = 0;
	r->m->text.len = 0;
	memset(r->seen, 0, sizeof r->seen);
	blanks(w);
	if (w->p < w->e && *w->p == 'n')
		return skip(w);
	if (!eat(w, '['))
		return false;
	if (eat(w, ']'))
		return true;
	do {
		struct gj *v = value(w);
		bool ok = v != NULL && one_tag(r, v);
		gj_free(v);
		if (!ok)
			return false;
	} while (eat(w, ','));
	return eat(w, ']');
}

static bool list_member(struct walk *w, const struct gj *name, void *arg)
{
	struct reading *r = arg;
	if (gj_field(name, "version"))
		return u64(w, &r->version);
	if (gj_field(name, "generation"))
		return u64(w, &r->generation);
	if (gj_field(name, "tag_list"))
		return tag_list(w, r);
	return skip(w);
}

/* One port's ids, each read by itself: a long list takes no more memory than a short one. */
static bool port_member(struct walk *w, const struct gj *name, void *arg)
{
	struct reading *r = arg;
	int port = 0;
	char plain[16];
	if (name->keylen < 4 && go_atoi(name->key, &port) == 0) {
		snprintf(plain, sizeof plain, "%d", port);
		if (strcmp(plain, name->key) != 0)
			port = 0;
	}
	uint8_t *bits = NULL;
	if (port >= 1 && port <= TAGS_PORTS) {
		size_t n = (size_t)r->m->t.n / 8 + 1;
		if (r->bits[port - 1] == NULL)
			r->bits[port - 1] = malloc(n);
		bits = r->bits[port - 1];
		if (bits == NULL)
			r->m->oom = true;
		else
			memset(bits, 0, n);
	}
	blanks(w);
	if (w->p < w->e && *w->p == 'n')
		return skip(w);
	if (!eat(w, '['))
		return false;
	if (eat(w, ']'))
		return true;
	do {
		struct gj *e = value(w);
		int64_t id = 0;
		bool ok = e != NULL && (e->type == GJ_NULL ||
					(e->type == GJ_NUMBER && gj_int(e, 0, UINT16_MAX, &id) == 0));
		gj_free(e);
		if (!ok)
			return false;
		if (bits != NULL && r->rank[id] != 0)
			bits[(r->rank[id] - 1) / 8] |= (uint8_t)(1u << ((r->rank[id] - 1) % 8));
	} while (eat(w, ','));
	return eat(w, ']');
}

static void no_ports(struct reading *r)
{
	for (int i = 0; i < TAGS_PORTS; i++) {
		free(r->bits[i]);
		r->bits[i] = NULL;
	}
}

static bool unit_member(struct walk *w, const struct gj *name, void *arg)
{
	if (!gj_field(name, "port_tags"))
		return skip(w);
	no_ports(arg);
	return members(w, port_member, arg);
}

/* The next rune, in lower case (Go's strings.ToLower); -1 at the end. */
static int32_t lower_rune(const char **s)
{
	const unsigned char *p = (const unsigned char *)*s;
	size_t n = strnlen(*s, 4), w = 0;
	if (n == 0)
		return -1;
	int32_t r = go_decode_rune(p, n, &w);
	*s += w;
	return (int32_t)towlower((wint_t)r);
}

/* Go's cmpTags. (UTF-8 sorts as its runes do.) */
static int by_name(const void *a, const void *b)
{
	const struct tag *x = a, *y = b;
	const char *p = x->name, *q = y->name;
	for (;;) {
		int32_t c = lower_rune(&p), d = lower_rune(&q);
		if (c != d)
			return c < d ? -1 : 1;
		if (c < 0)
			return (x->id > y->id) - (x->id < y->id);
	}
}

const char *tag_ink(const struct tag *g)
{
	return g->dark_ink ? "#000000" : "#ffffff";
}

static void make_json(struct made *m)
{
	struct buf *b = &m->json;
	buf_adds(b, "{\"tags\":[");
	for (int i = 0; i < m->t.n; i++) {
		const struct tag *g = &m->tags[i];
		buf_addf(b, "%s{\"id\":%u,\"name\":", i > 0 ? "," : "", g->id);
		gj_quote(b, g->name, strlen(g->name));
		buf_addf(b, ",\"color\":\"%s\",\"ink\":\"%s\",\"comment\":", g->color, tag_ink(g));
		gj_quote(b, g->comment, strlen(g->comment));
		buf_adds(b, "}");
	}
	buf_addf(b, "],\"version\":\"%s\"}\n", m->t.version);
}

static void table_free(struct tag_table *t)
{
	struct made *m = (struct made *)t;
	if (m == NULL)
		return;
	free(m->tags);
	free(m->text_at);
	free(m->on);
	buf_free(&m->text);
	buf_free(&m->json);
	free(m);
}

/* The ports' bits as the table's lists. */
static bool port_lists(struct reading *r)
{
	struct made *m = r->m;
	for (int pass = 0; pass < 2; pass++) {
		int total = 0;
		for (int p = 0; p < TAGS_PORTS; p++) {
			for (int i = 0; r->bits[p] != NULL && i < m->t.n; i++)
				if (r->bits[p][i / 8] >> (i % 8) & 1) {
					if (pass == 1)
						m->on[total] = (uint16_t)i;
					total++;
				}
			m->t.at[p + 1] = total;
		}
		if (pass == 0) {
			m->on = malloc(((size_t)total + 1) * sizeof *m->on);
			if (m->on == NULL)
				return false;
		}
	}
	m->t.on = m->on;
	return true;
}

/* The table the two files make; NULL: no memory. */
static struct tag_table *table_read(const char *list_path, const char *unit_path)
{
	struct made *m = calloc(1, sizeof *m);
	struct reading *r = calloc(1, sizeof *r);
	bool ok = false;
	if (m == NULL || r == NULL)
		goto out;
	r->m = m;
	struct db d;
	bool have = unsign(list_path, r->deep, &d) && document(d.p, d.len, r->deep, list_member, r);
	free(d.file);
	if (m->oom || m->text.oom)
		goto out;
	if (have) {
		snprintf(m->t.version, sizeof m->t.version, "%llu.%llu", (unsigned long long)r->generation,
			 (unsigned long long)r->version);
	} else {
		snprintf(m->t.version, sizeof m->t.version, "0");
		m->t.n = 0;
	}
	for (int i = 0; i < m->t.n; i++) {
		m->tags[i].name = m->text.p + m->text_at[i];
		m->tags[i].comment = m->tags[i].name + strlen(m->tags[i].name) + 1;
	}
	if (m->t.n > 0)
		qsort(m->tags, (size_t)m->t.n, sizeof *m->tags, by_name);
	m->t.list = m->tags;
	for (int i = 0; i < m->t.n; i++)
		r->rank[m->tags[i].id] = (uint16_t)(i + 1);
	if (m->t.n > 0) {
		if (!unsign(unit_path, r->deep, &d) || !document(d.p, d.len, r->deep, unit_member, r))
			no_ports(r);
		free(d.file);
	}
	if (m->oom || !port_lists(r))
		goto out;
	make_json(m);
	if (m->json.oom)
		goto out;
	m->t.json = m->json.p;
	m->t.json_len = m->json.len;
	ok = true;
out:
	if (r != NULL)
		no_ports(r);
	free(r);
	if (!ok) {
		table_free(m != NULL ? &m->t : NULL);
		return NULL;
	}
	return &m->t;
}

const struct tag *tags_find(const struct tag_table *t, int id)
{
	for (int i = 0; i < t->n; i++)
		if (t->list[i].id == id)
			return &t->list[i];
	return NULL;
}

/* ---- the files, looked at and read ---- */

/* Which file it was (Go's os.SameFile, ModTime and Size). */
struct stamp {
	bool there;
	dev_t dev;
	ino_t ino;
	off_t size;
	struct timespec mtime;
};

struct tags {
	char list_path[PATH_MAX], unit_path[PATH_MAX], enrolled_path[PATH_MAX], leaving[PATH_MAX]; /* "": none */
	struct stamp list_was, unit_was; /* of what is read, or being read */
	struct tag_table *now;
	bool running;
	pthread_t thread;
	atomic_bool done;
	struct tag_table *fresh; /* the thread's, once done */
};

static struct stamp stamp_of(const char *path)
{
	struct stat st;
	if (lstat(path, &st) != 0)
		return (struct stamp){0};
	return (struct stamp){true, st.st_dev, st.st_ino, st.st_size, st.st_mtim};
}

static bool same(const struct stamp *a, const struct stamp *b)
{
	if (!a->there || !b->there)
		return a->there == b->there;
	return a->dev == b->dev && a->ino == b->ino && a->size == b->size &&
	       a->mtime.tv_sec == b->mtime.tv_sec && a->mtime.tv_nsec == b->mtime.tv_nsec;
}

static void *reader(void *arg)
{
	struct tags *t = arg;
	t->fresh = table_read(t->list_path, t->unit_path);
	atomic_store(&t->done, true);
	return NULL;
}

struct tags *tags_new(const char *dir, const char *joined, const char *leaving)
{
	struct tags *t = calloc(1, sizeof *t);
	if (t == NULL)
		return NULL;
	t->now = table_read("", ""); /* no files: the empty table */
	if (t->now == NULL) {
		free(t);
		return NULL;
	}
	safefile_join(t->list_path, sizeof t->list_path, dir, TAGS_LIST_FILE);
	safefile_join(t->unit_path, sizeof t->unit_path, dir, TAGS_UNIT_FILE);
	if (joined != NULL)
		snprintf(t->enrolled_path, sizeof t->enrolled_path, "%s", joined);
	else
		safefile_join(t->enrolled_path, sizeof t->enrolled_path, dir, "mothership.json");
	snprintf(t->leaving, sizeof t->leaving, "%s", leaving != NULL ? leaving : "");
	(void)tags_get(t); /* so that the first page has them */
	return t;
}

/* Take what the thread made. Without memory for it: what there was stays, until a file
 * changes again. */
static void collect(struct tags *t)
{
	pthread_join(t->thread, NULL);
	t->running = false;
	if (t->fresh != NULL) {
		table_free(t->now);
		t->now = t->fresh;
		t->fresh = NULL;
	}
}

void tags_free(struct tags *t)
{
	if (t == NULL)
		return;
	if (t->running)
		collect(t);
	table_free(t->now);
	free(t);
}

bool tags_enrolled(const struct tags *t)
{
	struct stat st;
	if (t == NULL || (t->leaving[0] != '\0' && !(lstat(t->leaving, &st) != 0 && errno == ENOENT)))
		return false;
	return lstat(t->enrolled_path, &st) == 0;
}

const struct tag_table *tags_get(struct tags *t)
{
	if (!tags_enrolled(t))
		return NULL;
	if (t->running && atomic_load(&t->done))
		collect(t);
	if (t->running)
		return t->now;
	struct stamp list = stamp_of(t->list_path), unit = stamp_of(t->unit_path);
	if (same(&list, &t->list_was) && same(&unit, &t->unit_was))
		return t->now;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	(void)pthread_attr_setstacksize(&attr, 128 * 1024);
	atomic_store(&t->done, false);
	if (pthread_create(&t->thread, &attr, reader, t) == 0) {
		t->running = true;
		t->list_was = list;
		t->unit_was = unit;
	}
	pthread_attr_destroy(&attr);
	return t->now;
}

void tags_settle(struct tags *t)
{
	if (t != NULL && t->running)
		collect(t);
}
