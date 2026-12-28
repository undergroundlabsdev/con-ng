/* SPDX-License-Identifier: GPL-2.0-only */
/* aaawire: see aaawire.h. */
#include "aaawire.h"

#include <stdio.h>
#include <string.h>

void wire_put(struct wire_out *w, const void *data, size_t n)
{
	if (w->bad || n > 65535 || w->cap - w->len < n + 2) {
		w->bad = true;
		return;
	}
	w->p[w->len] = (uint8_t)(n >> 8);
	w->p[w->len + 1] = (uint8_t)n;
	if (n > 0)
		memcpy(w->p + w->len + 2, data, n);
	w->len += n + 2;
}

void wire_puts(struct wire_out *w, const char *s)
{
	wire_put(w, s, strlen(s));
}

void wire_putn(struct wire_out *w, unsigned long n)
{
	char t[24];
	snprintf(t, sizeof t, "%lu", n);
	wire_puts(w, t);
}

const uint8_t *wire_get(struct wire_in *w, size_t max, size_t *n)
{
	*n = 0;
	if (w->bad || w->len - w->at < 2) {
		w->bad = true;
		return (const uint8_t *)"";
	}
	size_t k = (size_t)w->p[w->at] << 8 | w->p[w->at + 1];
	if (k > max || w->len - w->at - 2 < k) {
		w->bad = true;
		return (const uint8_t *)"";
	}
	const uint8_t *p = w->p + w->at + 2;
	w->at += k + 2;
	*n = k;
	return p;
}

void wire_gets(struct wire_in *w, char *out, size_t max)
{
	size_t n;
	const uint8_t *p = wire_get(w, max, &n);
	if (n > 0 && memchr(p, '\0', n) != NULL) {
		w->bad = true;
		n = 0;
	}
	memcpy(out, p, n);
	out[n] = '\0';
}

unsigned long wire_getn(struct wire_in *w, unsigned long limit)
{
	char t[12];
	wire_gets(w, t, sizeof t - 1);
	unsigned long v = 0;
	if (t[0] == '\0')
		w->bad = true;
	for (const char *s = t; *s != '\0'; s++) {
		if (*s < '0' || *s > '9' || v > limit) {
			w->bad = true;
			return 0;
		}
		v = v * 10 + (unsigned long)(*s - '0');
	}
	if (v > limit) {
		w->bad = true;
		return 0;
	}
	return v;
}

bool wire_end(const struct wire_in *w)
{
	return !w->bad && w->at == w->len;
}

long aaa_share(long left, long timeout, int after)
{
	long most = left - (long)after * AAA_SHORT_MS, equal = left / (after + 1);
	if (most < equal)
		most = equal;
	if (most < 0)
		most = 0;
	return timeout < most ? timeout : most;
}

bool aaa_split(const char *s, char *host, const char **port)
{
	const char *colon = strrchr(s, ':');
	host[0] = '\0';
	*port = "";
	if (colon == NULL)
		return false;
	size_t from = 0, rest = 0; /* where '[' and ']' may not be any more */
	if (s[0] == '[') {
		const char *end = strchr(s, ']');
		if (end == NULL || end + 1 != colon)
			return false;
		memcpy(host, s + 1, (size_t)(end - s - 1));
		host[end - s - 1] = '\0';
		from = 1;
		rest = (size_t)(end - s) + 1;
	} else {
		memcpy(host, s, (size_t)(colon - s));
		host[colon - s] = '\0';
		if (strchr(host, ':') != NULL)
			return false;
	}
	if (strchr(s + from, '[') != NULL || strchr(s + rest, ']') != NULL)
		return false;
	*port = colon + 1;
	return true;
}
