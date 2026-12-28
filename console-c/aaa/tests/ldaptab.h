/* SPDX-License-Identifier: GPL-2.0-only */
/* ldaptab: the tables that Go's tests read too (console/internal/aaa/testdata/ldap). */
#ifndef CON_AAA_TESTS_LDAPTAB_H
#define CON_AAA_TESTS_LDAPTAB_H

#include "t.h"

#include <stdint.h>

#include "gojson.h"

/* The tables are not freed (a test's process ends), so nobody looks for leaks here. */
int __lsan_is_turned_off(void);
int __lsan_is_turned_off(void)
{
	return 1;
}

#define TAB(name) "../console/internal/aaa/testdata/ldap/" name

/* The table's rows (never freed: a test's process ends). */
T_FN const struct gj *tab_rows(const char *path)
{
	FILE *f = fopen(path, "rb");
	if (f == NULL) {
		fprintf(stderr, "%s: %s (the tests run in console-c)\n", path, strerror(errno));
		exit(1);
	}
	struct buf b = {0};
	char part[4096];
	size_t k;
	while ((k = fread(part, 1, sizeof part, f)) > 0)
		buf_add(&b, part, k);
	fclose(f);
	struct gj *doc;
	char err[256];
	if (gj_parse(buf_str(&b), b.len, &doc, err, sizeof err) != 0 || doc->type != GJ_ARRAY) {
		fprintf(stderr, "%s: %s\n", path, err);
		exit(1);
	}
	return doc->child;
}

T_FN const struct gj *tab_get(const struct gj *row, const char *key)
{
	for (const struct gj *m = row->child; m != NULL; m = m->next)
		if (strcmp(m->key, key) == 0)
			return m;
	return NULL;
}

T_FN const char *tab_str(const struct gj *row, const char *key)
{
	const struct gj *m = tab_get(row, key);
	return m != NULL && m->type == GJ_STRING ? m->s : "";
}

T_FN long long tab_int(const struct gj *row, const char *key)
{
	const struct gj *m = tab_get(row, key);
	return m != NULL && m->type == GJ_NUMBER ? atoll(m->s) : 0;
}

T_FN bool tab_true(const struct gj *row, const char *key)
{
	const struct gj *m = tab_get(row, key);
	return m != NULL && m->type == GJ_TRUE;
}

/* Hexadecimal text into bytes of their own allocation (so that a sanitizer sees one read too
 * far). */
T_FN uint8_t *tab_unhex(const char *h, size_t *n)
{
	*n = strlen(h) / 2;
	uint8_t *p = malloc(*n > 0 ? *n : 1);
	for (size_t i = 0; p != NULL && i < *n; i++) {
		unsigned v = 0;
		sscanf(h + 2 * i, "%2x", &v);
		p[i] = (uint8_t)v;
	}
	return p;
}

T_FN void tab_hex(struct buf *b, const void *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		buf_addf(b, "%02x", ((const uint8_t *)p)[i]);
}

/* A decoded JSON string's bytes: gojson keeps a NUL as C0 80. */
T_FN uint8_t *tab_bytes(const struct gj *s, size_t *n)
{
	uint8_t *p = malloc(s->len > 0 ? s->len : 1);
	*n = 0;
	for (size_t i = 0; p != NULL && i < s->len; i++) {
		if ((uint8_t)s->s[i] == 0xc0 && i + 1 < s->len && (uint8_t)s->s[i + 1] == 0x80) {
			p[(*n)++] = 0;
			i++;
		} else {
			p[(*n)++] = (uint8_t)s->s[i];
		}
	}
	return p;
}

#endif
