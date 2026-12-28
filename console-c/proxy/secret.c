/* SPDX-License-Identifier: GPL-2.0-only */
#include "secret.h"

#include <stdint.h>
#include <string.h>

void wipe(void *p, size_t n)
{
	volatile unsigned char *v = p;
	while (n--)
		*v++ = 0;
}

/* The JSON is read here and not by gojson, which keeps copies in memory that nobody wipes. */
struct at {
	const char *p, *end;
};

static void space(struct at *a)
{
	while (a->p < a->end && (*a->p == ' ' || *a->p == '\t' || *a->p == '\n' || *a->p == '\r'))
		a->p++;
}

static bool is(struct at *a, char c)
{
	space(a);
	if (a->p == a->end || *a->p != c)
		return false;
	a->p++;
	return true;
}

static int hex4(struct at *a)
{
	int v = 0;
	if (a->end - a->p < 4)
		return -1;
	for (int i = 0; i < 4; i++) {
		char c = *a->p++;
		int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
		if (d < 0)
			return -1;
		v = v << 4 | d;
	}
	return v;
}

/* A string into out (max bytes), as UTF-8. Its length, or -1. */
static int text(struct at *a, char *out, size_t max)
{
	size_t n = 0;
	if (!is(a, '"'))
		return -1;
	while (a->p < a->end && *a->p != '"') {
		unsigned char c = (unsigned char)*a->p++;
		uint32_t r = c;
		if (c < 0x20)
			return -1;
		if (c != '\\') {
			if (n == max)
				return -1;
			out[n++] = (char)c;
			continue;
		}
		if (a->p == a->end)
			return -1;
		switch (*a->p++) {
		case '"': r = '"'; break;
		case '\\': r = '\\'; break;
		case '/': r = '/'; break;
		case 'b': r = '\b'; break;
		case 'f': r = '\f'; break;
		case 'n': r = '\n'; break;
		case 'r': r = '\r'; break;
		case 't': r = '\t'; break;
		case 'u': {
			int v = hex4(a);
			if (v <= 0) /* no NUL: it would end the password early at some devices */
				return -1;
			r = (uint32_t)v;
			if (r >= 0xdc00 && r < 0xe000)
				return -1;
			if (r >= 0xd800 && r < 0xdc00) {
				if (a->end - a->p < 6 || a->p[0] != '\\' || a->p[1] != 'u')
					return -1;
				a->p += 2;
				int low = hex4(a);
				if (low < 0xdc00 || low > 0xdfff)
					return -1;
				r = 0x10000 + ((r - 0xd800) << 10) + ((uint32_t)low - 0xdc00);
			}
			break;
		}
		default: return -1;
		}
		char u[4];
		size_t k = r < 0x80 ? 1 : r < 0x800 ? 2 : r < 0x10000 ? 3 : 4;
		static const unsigned char lead[] = { 0, 0, 0xc0, 0xe0, 0xf0 };
		for (size_t i = k; i-- > 1; r >>= 6)
			u[i] = (char)(0x80 | (r & 0x3f));
		u[0] = (char)(lead[k] | r);
		if (max - n < k)
			return -1;
		memcpy(out + n, u, k);
		n += k;
	}
	if (a->p == a->end)
		return -1;
	a->p++;
	return (int)n;
}

int login_read(struct login *l, const char *json, size_t len)
{
	struct at a = { json, json + len };
	struct {
		const char *name;
		char *to;
		size_t *n;
		bool had;
	} m[] = { { "user", l->user, &l->userlen, false }, { "domain", l->domain, &l->domainlen, false },
		  { "password", l->password, &l->passwordlen, false } };

	login_wipe(l);
	if (len > LOGIN_MAX || !is(&a, '{'))
		return -1;
	bool none = is(&a, '}');
	while (!none) {
		char name[16];
		int n = text(&a, name, sizeof name - 1), i;
		if (n < 0 || !is(&a, ':'))
			goto bad;
		name[n] = 0;
		for (i = 0; i < 3 && strcmp(m[i].name, name) != 0; i++)
			;
		if (i == 3 || m[i].had)
			goto bad;
		space(&a);
		int v = text(&a, m[i].to, LOGIN_MAX);
		if (v < 0)
			goto bad;
		*m[i].n = (size_t)v;
		m[i].had = true;
		if (is(&a, '}'))
			break;
		if (!is(&a, ','))
			goto bad;
	}
	space(&a);
	if (a.p != a.end)
		goto bad;
	l->given = true;
	return 0;
bad:
	login_wipe(l);
	return -1;
}

void login_wipe(struct login *l)
{
	wipe(l, sizeof *l);
}
