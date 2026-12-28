/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapfile: see ldapfile.h. */
#include "ldapfile.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "safefile.h"

bool ldapfile_name_ok(const char *s)
{
	static const char first[] = "abcdefghijklmnopqrstuvwxyz_", more[] = "abcdefghijklmnopqrstuvwxyz_0123456789-";
	return s[0] != '\0' && strchr(first, s[0]) != NULL && s[strspn(s, more)] == '\0';
}

static int put(const char *path, const struct ldapfile_person *p, int n, char *err, size_t errlen)
{
	struct buf b = {0};
	int k = 0, rc;
	buf_adds(&b, "{\"people\":[");
	for (int i = 0; i < n; i++) {
		if (!ldapfile_name_ok(p[i].name))
			continue;
		char id[LDAP_ID_TEXT];
		ldap_id_text(&p[i].id, id);
		buf_addf(&b, "%s{\"name\":\"%s\",\"id\":\"%s\",\"keys\":[", k++ > 0 ? "," : "", p[i].name, id);
		for (int j = 0; j < p[i].nkeys; j++)
			buf_addf(&b, "%s\"%s\"", j > 0 ? "," : "", p[i].keys[j]);
		buf_adds(&b, "]}");
	}
	buf_adds(&b, "]}\n");
	char *old = NULL;
	size_t len = 0;
	if (b.oom || b.len > LDAPFILE_MAX) {
		snprintf(err, errlen, "%s", b.oom ? safefile_errstr(ENOMEM) : "too many keys");
		rc = -1;
	} else if (safefile_read(path, LDAPFILE_MAX, &old, &len, NULL, 0) == 0 && len == b.len && memcmp(old, b.p, len) == 0) {
		rc = 0;
	} else {
		rc = safefile_write(path, b.p, b.len, 0600, 1, err, errlen);
	}
	free(old);
	buf_free(&b);
	return rc;
}

/* Whether the file at path has a key that is not among these any more. */
static bool withdrawn(const char *path, const struct ldapfile_person *p, int n)
{
	struct ldapfile old;
	bool gone = ldapfile_read(path, &old, NULL, 0) != 0;
	for (int i = 0; i < old.n; i++) {
		int who = 0;
		while (who < n && (!ldap_id_same(&p[who].id, &old.p[i].id) || strcmp(p[who].name, old.p[i].name) != 0))
			who++;
		for (int j = 0; j < old.p[i].nkeys; j++) {
			bool still = false;
			for (int k = 0; who < n && k < p[who].nkeys; k++)
				still |= strcmp(p[who].keys[k], old.p[i].keys[j]) == 0;
			gone |= !still;
		}
	}
	ldapfile_free(&old);
	return gone;
}

int ldapfile_write(const char *path, const struct ldapfile_person *p, int n, char *err, size_t errlen)
{
	char why[1024];
	struct stat st;
	if (put(path, p, n, why, sizeof why) == 0)
		return 0;
	if ((lstat(path, &st) == 0 || errno != ENOENT) && withdrawn(path, p, n)) {
		if (unlink(path) != 0)
			snprintf(err, errlen, "%s\nremove %s: %s", why, path, safefile_errstr(errno));
		else
			snprintf(err, errlen, "%s; nobody has keys from LDAP until it can be", why);
		return -1;
	}
	snprintf(err, errlen, "%s", why);
	return -1;
}

/* ---- the reader ---- */

static bool person(const struct gj *v, struct ldapfile *f)
{
	struct ldapfile_person *p = &f->p[f->n];
	const char *name = NULL, *id = NULL;
	const struct gj *keys = NULL;
	if (v->type != GJ_OBJECT)
		return false;
	for (const struct gj *m = v->child; m != NULL; m = m->next)
		if (strcmp(m->key, "name") == 0 && m->type == GJ_STRING)
			name = m->s;
		else if (strcmp(m->key, "id") == 0 && m->type == GJ_STRING)
			id = m->s;
		else if (strcmp(m->key, "keys") == 0 && m->type == GJ_ARRAY)
			keys = m->child;
	if (name == NULL || id == NULL || !ldap_id_of(id, &p->id))
		return false;
	for (int i = 0; i < f->n; i++)
		if (ldap_id_same(&f->p[i].id, &p->id))
			return false;
	int n = 0;
	for (const struct gj *k = keys; k != NULL; k = k->next)
		if (++n > LDAPW_KEYS_MAX || k->type != GJ_STRING || !ldap_key_ok(k->s))
			return false;
	if (n > 0 && (p->keys = malloc((size_t)n * sizeof *p->keys)) == NULL)
		return false;
	for (const struct gj *k = keys; k != NULL; k = k->next)
		strcpy(p->keys[p->nkeys++], k->s);
	/* (with a name that cannot be he alone has none: "" is nobody's) */
	if (strlen(name) < sizeof p->name && ldapfile_name_ok(name))
		strcpy(p->name, name);
	f->n++;
	return true;
}

int ldapfile_read(const char *path, struct ldapfile *f, char *err, size_t errlen)
{
	char *data = NULL, why[1024] = "a person or a key that cannot be";
	size_t len = 0;
	struct stat st;
	*f = (struct ldapfile){0};
	if (lstat(path, &st) != 0 && errno == ENOENT)
		return 0;
	if (safefile_read(path, LDAPFILE_MAX, &data, &len, err, errlen) != 0)
		return -1;
	struct gj *doc = NULL;
	const struct gj *people = NULL;
	int n = 0;
	bool ok = gj_parse(data, len, &doc, why, sizeof why) == 0 && doc->type == GJ_OBJECT;
	free(data);
	for (const struct gj *m = ok ? doc->child : NULL; m != NULL; m = m->next)
		if (strcmp(m->key, "people") == 0 && m->type == GJ_ARRAY)
			people = m->child;
	for (const struct gj *m = people; m != NULL; m = m->next)
		n++;
	ok = ok && n <= LDAPW_PEOPLE_MAX && (n == 0 || (f->p = calloc((size_t)n, sizeof *f->p)) != NULL);
	for (const struct gj *m = people; m != NULL && ok; m = m->next)
		ok = person(m, f);
	gj_free(doc);
	if (ok)
		return 0;
	if (f->p != NULL && f->n < n)
		free(f->p[f->n].keys); /* the one it broke at */
	ldapfile_free(f);
	if (err != NULL)
		snprintf(err, errlen, "%s: %s", path, why);
	return -1;
}

void ldapfile_free(struct ldapfile *f)
{
	for (int i = 0; i < f->n; i++)
		free(f->p[i].keys);
	free(f->p);
	*f = (struct ldapfile){0};
}

const struct ldapfile_person *ldapfile_for(const struct ldapfile *f, const char *name, const struct ldap_id *id)
{
	if (strcmp(name, "root") == 0 || strcmp(name, "recovery") == 0 || ldap_id_root(id) || name[0] == '\0')
		return NULL;
	for (int i = 0; i < f->n; i++)
		if (ldap_id_same(&f->p[i].id, id) && strcmp(f->p[i].name, name) == 0)
			return &f->p[i];
	return NULL;
}
