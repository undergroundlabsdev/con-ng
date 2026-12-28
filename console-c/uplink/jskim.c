/* SPDX-License-Identifier: GPL-2.0-only */
/* jskim: see jskim.h. */
#include "jskim.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "gojson.h"

struct cur {
	const char *p, *end;
};

static void ws(struct cur *c)
{
	while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n'))
		c->p++;
}

static bool hex(char h)
{
	return (h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F');
}

static int string(struct cur *c)
{
	if (c->p >= c->end || *c->p != '"')
		return -1;
	for (c->p++; c->p < c->end; c->p++) {
		unsigned char ch = (unsigned char)*c->p;
		if (ch == '"') {
			c->p++;
			return 0;
		}
		if (ch < 0x20)
			return -1;
		if (ch != '\\')
			continue;
		if (++c->p >= c->end)
			return -1;
		if (*c->p == 'u') {
			if (c->end - c->p < 5 || !hex(c->p[1]) || !hex(c->p[2]) || !hex(c->p[3]) || !hex(c->p[4]))
				return -1;
			c->p += 4;
		} else if (*c->p == '\0' || strchr("\"\\/bfnrt", *c->p) == NULL) {
			return -1;
		}
	}
	return -1;
}

static int digits(struct cur *c)
{
	const char *from = c->p;
	while (c->p < c->end && *c->p >= '0' && *c->p <= '9')
		c->p++;
	return c->p > from ? 0 : -1;
}

static int number(struct cur *c)
{
	if (c->p < c->end && *c->p == '-')
		c->p++;
	if (c->p < c->end && *c->p == '0')
		c->p++;
	else if (digits(c) != 0)
		return -1;
	if (c->p < c->end && *c->p == '.') {
		c->p++;
		if (digits(c) != 0)
			return -1;
	}
	if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
		c->p++;
		if (c->p < c->end && (*c->p == '+' || *c->p == '-'))
			c->p++;
		if (digits(c) != 0)
			return -1;
	}
	return 0;
}

static int word(struct cur *c, const char *w)
{
	size_t n = strlen(w);
	if ((size_t)(c->end - c->p) < n || memcmp(c->p, w, n) != 0)
		return -1;
	c->p += n;
	return 0;
}

struct each {
	int (*member)(void *arg, struct js key, struct js val);
	int (*element)(void *arg, struct js el);
	void *arg;
	int rc; /* what a function gave */
};

/* One value; e is told of the members or elements of this one only. */
static int value(struct cur *c, int depth, struct each *e)
{
	if (c->p >= c->end)
		return -1;
	switch (*c->p) {
	case '"':
		return string(c);
	case 't':
		return word(c, "true");
	case 'f':
		return word(c, "false");
	case 'n':
		return word(c, "null");
	case '{':
	case '[':
		break;
	default:
		return number(c);
	}
	if (depth == 0)
		return -1;
	bool object = *c->p == '{';
	char close = object ? '}' : ']';
	c->p++;
	ws(c);
	if (c->p < c->end && *c->p == close) {
		c->p++;
		return 0;
	}
	for (;;) {
		struct js key = {c->p, 0}, val;
		if (object) {
			if (string(c) != 0)
				return -1;
			key.n = (size_t)(c->p - key.s);
			ws(c);
			if (c->p >= c->end || *c->p++ != ':')
				return -1;
			ws(c);
		}
		val.s = c->p;
		if (value(c, depth - 1, NULL) != 0)
			return -1;
		val.n = (size_t)(c->p - val.s);
		if (e != NULL && e->rc == 0) {
			if (object && e->member != NULL)
				e->rc = e->member(e->arg, key, val);
			else if (!object && e->element != NULL)
				e->rc = e->element(e->arg, val);
		}
		ws(c);
		if (c->p >= c->end)
			return -1;
		char next = *c->p++;
		if (next == close)
			return 0;
		if (next != ',')
			return -1;
		ws(c);
	}
}

/* The whole text, one value: its first byte, or 0 when it is not JSON. */
static char whole(const char *s, size_t n, struct each *e)
{
	struct cur c = {s, s + n};
	ws(&c);
	const char *from = c.p;
	if (value(&c, JS_DEPTH, e) != 0)
		return 0;
	ws(&c);
	return c.p == c.end ? *from : 0;
}

int js_each(const char *s, size_t n, int (*fn)(void *arg, struct js key, struct js val), void *arg)
{
	struct each e = {.member = fn, .arg = arg};
	char k = whole(s, n, &e);
	if (k == 'n')
		return 1;
	return k == '{' ? e.rc : -1;
}

int js_elements(struct js v, int (*fn)(void *arg, struct js el), void *arg)
{
	struct each e = {.element = fn, .arg = arg};
	if (v.s == NULL || whole(v.s, v.n, &e) != '[')
		return -1;
	return e.rc;
}

struct wanted {
	const char *const *names;
	struct js *v;
	int n;
};

/* The string's value, malloc'd; NULL if it is none or memory runs out. */
static char *decoded(struct js v, size_t *n)
{
	struct gj *d = NULL;
	char err[128];
	char *out = NULL;
	if (gj_parse(v.s, v.n, &d, err, sizeof err) == 0 && d->type == GJ_STRING) {
		out = malloc(d->len + 1);
		if (out != NULL) {
			memcpy(out, d->s, d->len);
			out[d->len] = '\0';
			*n = d->len;
		}
	}
	gj_free(d);
	return out;
}

static int want(void *arg, struct js key, struct js val)
{
	struct wanted *w = arg;
	const char *k = key.s + 1;
	size_t n = key.n - 2;
	char *plain = NULL;
	if (memchr(k, '\\', n) != NULL) {
		plain = decoded(key, &n);
		if (plain == NULL)
			return -1;
		k = plain;
	}
	for (int i = 0; i < w->n; i++) {
		if (strlen(w->names[i]) != n || strncasecmp(w->names[i], k, n) != 0)
			continue;
		if (val.n != 4 || val.s[0] != 'n')
			w->v[i] = val;
		break;
	}
	free(plain);
	return 0;
}

int js_object(const char *s, size_t n, const char *const *names, struct js *v, int nv)
{
	struct wanted w = {names, v, nv};
	memset(v, 0, (size_t)nv * sizeof *v);
	return js_each(s, n, want, &w);
}

static bool utf8_ok(const char *s, size_t n)
{
	for (size_t i = 0, k; i < n; i += k)
		if (go_utf8_rune((const unsigned char *)s + i, n - i, &k) == 0xfffd && k == 1)
			return false;
	return true;
}

int js_str(struct js v, char *out, size_t outlen)
{
	if (v.s == NULL)
		return 0;
	if (v.n < 2 || v.s[0] != '"')
		return -1;
	if (memchr(v.s, '\\', v.n) == NULL && utf8_ok(v.s, v.n)) {
		if (v.n - 2 >= outlen)
			return -1;
		memcpy(out, v.s + 1, v.n - 2);
		out[v.n - 2] = '\0';
		return 0;
	}
	size_t n = 0;
	char *d = decoded(v, &n);
	int rc = -1;
	if (d != NULL && n < outlen && memmem(d, n, "\xc0\x80", 2) == NULL) {
		memcpy(out, d, n + 1);
		rc = 0;
	}
	free(d);
	return rc;
}

int js_u64(struct js v, uint64_t *out)
{
	char b[24];
	if (v.s == NULL)
		return 0;
	if (v.n >= sizeof b || strspn(v.s, "0123456789") < v.n)
		return -1;
	memcpy(b, v.s, v.n);
	b[v.n] = '\0';
	errno = 0;
	unsigned long long x = strtoull(b, NULL, 10);
	if (errno != 0)
		return -1;
	*out = x;
	return 0;
}

int js_int(struct js v, int *out)
{
	uint64_t x = 0;
	bool neg = v.s != NULL && v.n > 1 && v.s[0] == '-';
	if (neg) {
		v.s++;
		v.n--;
	}
	if (v.s == NULL)
		return 0;
	if (js_u64(v, &x) != 0 || x > (uint64_t)INT32_MAX + neg)
		return -1;
	*out = neg ? (int)-(int64_t)x : (int)x;
	return 0;
}

int js_bool(struct js v, bool *out)
{
	if (v.s == NULL)
		return 0;
	if (v.s[0] != 't' && v.s[0] != 'f')
		return -1;
	*out = v.s[0] == 't';
	return 0;
}

static int b64(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	return c == '+' ? 62 : c == '/' ? 63 : -1;
}

int js_base64(struct js v, unsigned char **out, size_t *n)
{
	*out = NULL;
	*n = 0;
	if (v.s == NULL)
		return 0;
	if (v.n < 2 || v.s[0] != '"' || (v.n - 2) % 4 != 0)
		return -1;
	const char *s = v.s + 1;
	size_t len = v.n - 2, pad = 0;
	if (len == 0)
		return 0;
	while (pad < 2 && s[len - 1 - pad] == '=')
		pad++;
	unsigned char *b = malloc(len / 4 * 3);
	if (b == NULL)
		return -1;
	size_t w = 0;
	unsigned acc = 0;
	int bits = 0;
	for (size_t i = 0; i < len - pad; i++) {
		int d = b64(s[i]);
		if (d < 0) {
			free(b);
			return -1;
		}
		acc = (acc << 6 | (unsigned)d) & 0xffffff;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			b[w++] = (unsigned char)(acc >> bits);
		}
	}
	*out = b;
	*n = w;
	return 0;
}
