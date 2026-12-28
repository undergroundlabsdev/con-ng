/* SPDX-License-Identifier: GPL-2.0-only */
/* gjdecode: see gjdecode.h. The model is Go 1.27's encoding/json decode.go (object, array,
 * literalStore, the saved first error) and W/users.go's decode; the layer was web_admin's
 * (plan 2), moved here unchanged and given the struct, int and bool kinds. */
#include "gjdecode.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "safefile.h"

static void quote_into(char *err, size_t errlen, const char *before, const char *s, size_t n)
{
	struct buf b = {0};
	go_quote(&b, s, n);
	snprintf(err, errlen, "%s%s", before, b.oom ? "\"?\"" : buf_str(&b));
	buf_free(&b);
}

/* path.key, or key at the top (path NULL): the member's name as the body writes it, as Go's
 * errors name it ({"E":{"MODE":5}} is "C.E.MODE"); cut if very long. */
static void sub_path(char *out, size_t outlen, const char *path, const char *key, size_t keylen)
{
	if (snprintf(out, outlen, "%s%s%.*s", path != NULL ? path : "", path != NULL ? "." : "",
		     (int)keylen, key) < 0)
		out[0] = '\0';
}

/* A list of ints (Go's []int; u16: []uint16), decoded into what f holds already, as Go's v1 decoder reuses
 * a slice: an element's null keeps its value (0 for a new one), the length is the array's.
 * path is the member's for the errors ("watch", ".0" for portsField's own list: root ""). */
static int dec_ints(const struct gj *v, struct gjd_ints *f, const char *root, const char *path,
		    bool alone, bool u16, char *err, size_t errlen)
{
	if (v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, alone ? "" : root, alone ? NULL : path, false,
			      u16 ? "[]uint16" : "[]int");
		return -1;
	}
	int m = 0;
	for (const struct gj *e = v->child; e != NULL; e = e->next)
		m++;
	if (m > f->n) {
		int *nv = realloc(f->v, (size_t)m * sizeof *nv);
		if (nv == NULL) {
			snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
			return -1;
		}
		memset(nv + f->n, 0, (size_t)(m - f->n) * sizeof *nv);
		f->v = nv;
	}
	f->n = m;
	f->set = true;
	int i = 0;
	for (const struct gj *e = v->child; e != NULL; e = e->next, i++) {
		if (e->type == GJ_NULL)
			continue;
		int64_t x;
		if (e->type != GJ_NUMBER || gj_int(e, u16 ? 0 : INT32_MIN, u16 ? UINT16_MAX : INT32_MAX, &x) != 0) {
			char p[1024];
			snprintf(p, sizeof p, "%s%s%d", alone ? "" : path, alone ? "" : ".", i);
			gj_type_error(err, errlen, e, true, alone ? "" : root, p, true, u16 ? "uint16" : "int");
			return -1;
		}
		f->v[i] = (int)x;
	}
	return 0;
}

static int dec_strs(const struct gj *v, struct gjd_strs *f, const char *root, const char *path,
		    char *err, size_t errlen)
{
	if (v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, root, path, false, "[]string");
		return -1;
	}
	int m = 0;
	for (const struct gj *e = v->child; e != NULL; e = e->next)
		m++;
	if (m > f->n) {
		const char **nv = realloc(f->v, (size_t)m * sizeof *nv);
		if (nv == NULL) {
			snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
			return -1;
		}
		for (int i = f->n; i < m; i++)
			nv[i] = "";
		f->v = nv;
	}
	f->n = m;
	f->set = true;
	int i = 0;
	for (const struct gj *e = v->child; e != NULL; e = e->next, i++) {
		if (e->type == GJ_NULL)
			continue;
		if (e->type != GJ_STRING) {
			char p[1040];
			snprintf(p, sizeof p, "%s.%d", path, i);
			gj_type_error(err, errlen, e, false, root, p, true, "string");
			return -1;
		}
		f->v[i] = e->s;
	}
	return 0;
}

/* The fields zero again (a struct pointer made nil, or a new one). */
int gjd_map(const struct gj *v, struct gjd_map *f, const char *root, const char *path, char *err,
	    size_t errlen)
{
	if (v->type != GJ_OBJECT) {
		gj_type_error(err, errlen, v, false, root, path, false, "map[string]string");
		return -1;
	}
	int m = f->n;
	for (const struct gj *e = v->child; e != NULL; e = e->next)
		m++;
	struct gjd_pair *nv = realloc(f->v, (size_t)(m > 0 ? m : 1) * sizeof *nv);
	if (nv == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	f->v = nv;
	f->set = true;
	for (const struct gj *e = v->child; e != NULL; e = e->next) {
		if (e->type != GJ_NULL && e->type != GJ_STRING) {
			char p[1024];
			snprintf(p, sizeof p, "%s.%s", path, e->key);
			gj_type_error(err, errlen, e, false, root, p, true, "string");
			return -1;
		}
		int at = f->n, c = -1;
		while (at > 0 && (c = strcmp(nv[at - 1].key, e->key)) > 0)
			at--;
		if (at > 0 && c == 0) { /* the last of two alike counts */
			at--;
		} else {
			memmove(&nv[at + 1], &nv[at], (size_t)(f->n - at) * sizeof *nv);
			f->n++;
		}
		nv[at] = (struct gjd_pair){e->key, e->type == GJ_STRING ? e->s : ""};
	}
	return 0;
}

static void reset(const struct gjd_field *fields, int n)
{
	for (int i = 0; i < n; i++) {
		void *s = fields[i].slot;
		switch (fields[i].kind) {
		case GJD_STR:
		case GJD_PSTR:
			*(struct gjd_str *)s = (struct gjd_str){false, "", 0};
			break;
		case GJD_BOOL:
		case GJD_PBOOL:
			*(struct gjd_bool *)s = (struct gjd_bool){0};
			break;
		case GJD_INT:
			*(struct gjd_int *)s = (struct gjd_int){0};
			break;
		case GJD_PINTS:
		case GJD_U16S:
		case GJD_PORTS:
			free(((struct gjd_ints *)s)->v);
			*(struct gjd_ints *)s = (struct gjd_ints){0};
			break;
		case GJD_STRS:
		case GJD_PSTRS:
			free(((struct gjd_strs *)s)->v);
			*(struct gjd_strs *)s = (struct gjd_strs){0};
			break;
		case GJD_MAP:
		case GJD_PMAP:
			free(((struct gjd_map *)s)->v);
			*(struct gjd_map *)s = (struct gjd_map){0};
			break;
		case GJD_OBJ:
		case GJD_POBJ: {
			struct gjd_obj *o = s;
			reset(o->fields, o->n);
			o->set = false;
			break;
		}
		case GJD_FN: {
			const struct gjd_fn *f = s;
			f->reset(f->arg);
			break;
		}
		}
	}
}

void gjd_free(const struct gjd_field *fields, int n)
{
	reset(fields, n);
}

/* One member into its field; path is the member's own. */
static int dec_member(const struct gj *m, const struct gjd_field *f, const char *root,
		      const char *path, bool strict, char *err, size_t errlen)
{
	bool null = m->type == GJ_NULL;
	switch (f->kind) {
	case GJD_STR:
	case GJD_PSTR: {
		struct gjd_str *s = f->slot;
		if (null) {
			if (f->kind == GJD_PSTR)
				*s = (struct gjd_str){false, "", 0};
			return 0;
		}
		if (m->type != GJ_STRING) {
			gj_type_error(err, errlen, m, false, root, path, false, "string");
			return -1;
		}
		*s = (struct gjd_str){true, m->s, m->len};
		return 0;
	}
	case GJD_BOOL:
	case GJD_PBOOL: {
		struct gjd_bool *b = f->slot;
		if (null) {
			if (f->kind == GJD_PBOOL)
				b->set = false;
			return 0;
		}
		if (m->type != GJ_TRUE && m->type != GJ_FALSE) {
			gj_type_error(err, errlen, m, false, root, path, false, "bool");
			return -1;
		}
		*b = (struct gjd_bool){true, m->type == GJ_TRUE};
		return 0;
	}
	case GJD_INT: {
		struct gjd_int *x = f->slot;
		if (null)
			return 0;
		int64_t v;
		if (m->type != GJ_NUMBER || gj_int(m, INT32_MIN, INT32_MAX, &v) != 0) {
			gj_type_error(err, errlen, m, true, root, path, false, "int");
			return -1;
		}
		*x = (struct gjd_int){true, (int)v};
		return 0;
	}
	case GJD_PINTS:
	case GJD_U16S: {
		struct gjd_ints *l = f->slot;
		if (null) {
			free(l->v);
			*l = (struct gjd_ints){0};
			return 0;
		}
		return dec_ints(m, l, root, path, false, f->kind == GJD_U16S, err, errlen);
	}
	case GJD_PORTS: {
		struct gjd_ints *l = f->slot;
		free(l->v);
		*l = (struct gjd_ints){.set = true, .all = null}; /* a new list each time */
		return null ? 0 : dec_ints(m, l, root, path, true, false, err, errlen);
	}
	case GJD_STRS:
	case GJD_PSTRS: {
		struct gjd_strs *l = f->slot;
		if (null) {
			free(l->v);
			*l = (struct gjd_strs){0};
			return 0;
		}
		return dec_strs(m, l, root, path, err, errlen);
	}
	case GJD_MAP:
	case GJD_PMAP: {
		struct gjd_map *l = f->slot;
		if (null) {
			free(l->v);
			*l = (struct gjd_map){0};
			return 0;
		}
		return gjd_map(m, l, root, path, err, errlen);
	}
	case GJD_OBJ:
	case GJD_POBJ: {
		struct gjd_obj *o = f->slot;
		if (null) {
			if (f->kind == GJD_POBJ) {
				reset(o->fields, o->n);
				o->set = false;
			}
			return 0;
		}
		if (m->type != GJ_OBJECT) {
			gj_type_error(err, errlen, m, false, root, path, false, o->gotype);
			return -1;
		}
		if (!o->set) {
			reset(o->fields, o->n);
			o->set = true;
		}
		return gjd_members(m, o->fields, o->n, root, path, strict, err, errlen);
	}
	case GJD_FN: {
		const struct gjd_fn *fn = f->slot;
		return fn->dec(fn->arg, m, root, path, strict, err, errlen);
	}
	}
	return 0;
}

int gjd_members(const struct gj *v, const struct gjd_field *fields, int n, const char *root,
		const char *path, bool strict, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	for (const struct gj *m = v->child; m != NULL; m = m->next) {
		const struct gjd_field *f = NULL;
		for (int i = 0; i < n && f == NULL; i++)
			if (gj_field(m, fields[i].name))
				f = &fields[i];
		if (f == NULL) {
			if (!strict)
				continue;
			quote_into(err, errlen, "json: unknown field ", m->key, m->keylen);
			return -1;
		}
		char p[1024];
		sub_path(p, sizeof p, path, m->key, m->keylen);
		if (dec_member(m, f, root, p, strict, err, errlen) != 0)
			return -1;
	}
	return 0;
}

/* The top value: an object or null, else Go's type error naming gotype. */
static int top(const struct gj *doc, const char *gotype, char *err, size_t errlen)
{
	if (doc->type != GJ_OBJECT && doc->type != GJ_NULL) {
		gj_type_error(err, errlen, doc, false, "", NULL, false, gotype);
		return -1;
	}
	return 0;
}

int gjd_request(const char *body, size_t len, size_t max, const struct gjd_field *fields, int n,
		const char *gotype, const char *root, struct gj **doc, char *err, size_t errlen)
{
	*doc = NULL;
	if (len > max) { /* Go's MaxBytesReader (ruling C-10) */
		snprintf(err, errlen, "too large");
		return 413;
	}
	char msg[1024] = "";
	size_t used = 0;
	if (body == NULL)
		body = "";
	if (gj_parse_first(body, len, doc, &used, msg, sizeof msg) != 0 ||
	    top(*doc, gotype, msg, sizeof msg) != 0 ||
	    gjd_members(*doc, fields, n, root, NULL, true, msg, sizeof msg) != 0)
		goto bad;
	/* dec.More(): anything after the value but white space, "]" or "}" */
	for (size_t i = used; i < len; i++) {
		char ch = body[i];
		if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r')
			continue;
		if (ch != ']' && ch != '}') {
			snprintf(msg, sizeof msg, "more after the request");
			goto bad;
		}
		break;
	}
	return 0;
bad:
	snprintf(err, errlen, "not a request this takes: %s", msg);
	return 400;
}

int gjd_unmarshal(const char *data, size_t len, const struct gjd_field *fields, int n,
		  const char *gotype, const char *root, struct gj **doc, char *err, size_t errlen)
{
	*doc = NULL;
	if (gj_parse(data, len, doc, err, errlen) != 0 || top(*doc, gotype, err, errlen) != 0 ||
	    gjd_members(*doc, fields, n, root, NULL, false, err, errlen) != 0)
		return -1;
	return 0;
}

size_t gjd_go_len(const struct gjd_str *s)
{
	size_t n = s->len;
	for (size_t i = 0; i + 1 < s->len; i++)
		if ((unsigned char)s->s[i] == 0xc0 && (unsigned char)s->s[i + 1] == 0x80)
			n--;
	return n;
}

bool gjd_has_nul(const struct gjd_str *s)
{
	return memmem(s->s, s->len, "\xc0\x80", 2) != NULL;
}

void gjd_wipe(struct gjd_str *s)
{
	if (s->set && s->len > 0)
		explicit_bzero((char *)s->s, s->len);
}
