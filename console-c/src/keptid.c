/* SPDX-License-Identifier: GPL-2.0-only */
#include "keptid.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gjdecode.h"
#include "safefile.h"
#include "sha384.h"
#include "unitid.h"

_Static_assert(KEPTID_LEN == UNITID_LEN, "an id is made as the unit's is");

bool keptid_valid(const char *id)
{
	return strlen(id) == KEPTID_LEN - 1 && strspn(id, "0123456789abcdef") == KEPTID_LEN - 1;
}

void keptid_mark(const char *unit, const char *const *facts, int nfacts, char out[KEPTID_MARK_LEN])
{
	unsigned char key[SHA384_LEN] = {0}, mac[SHA384_LEN]; /* (HMAC fills a short key up with zeros itself) */
	char text[KEPTID_FACTS];
	const char *part = text;
	size_t len = 0;
	memcpy(key, unit, strnlen(unit, sizeof key));
	text[0] = '\0';
	for (int i = 0; i < nfacts && len < sizeof text; i++)
		len += (size_t)snprintf(text + len, sizeof text - len, "%zu:%s", strlen(facts[i]), facts[i]);
	hmac_sha384(key, &part, 1, mac);
	for (int i = 0; i < SHA384_LEN; i++)
		snprintf(out + 2 * i, 3, "%02x", mac[i]);
}

static bool one_kept(const struct gj *v, const char *member, int first, struct keptid *kept, int n)
{
	struct gjd_int slot = {0};
	struct gjd_str id = {.s = ""}, mark = {.s = ""};
	const struct gjd_field f[] = {{"n", GJD_INT, &slot}, {"id", GJD_STR, &id}, {"is", GJD_STR, &mark}};
	bool ok = v->type == GJ_OBJECT && gjd_members(v, f, 3, "idsFile", member, false, NULL, 0) == 0 && n < KEPTID_MAX &&
		  slot.v >= first && slot.v < first + KEPTID_MAX && keptid_valid(id.s);
	for (int i = 0; ok && i < n; i++)
		ok = kept[i].n != slot.v && strcmp(kept[i].id, id.s) != 0;
	if (ok) {
		kept[n].n = slot.v;
		snprintf(kept[n].id, sizeof kept[n].id, "%s", id.s);
		snprintf(kept[n].mark, sizeof kept[n].mark, "%s", strlen(mark.s) == KEPTID_MARK_LEN - 1 ? mark.s : "");
	}
	gjd_free(f, 3);
	return ok;
}

/* dir/file: its bytes (free them), or NULL. */
static char *file_of(const char *dir, const char *file, char path[4096], size_t *len)
{
	char *data = NULL;
	safefile_join(path, 4096, dir, file);
	return safefile_read(path, 0, &data, len, NULL, 0) == 0 ? data : NULL;
}

int keptids_read(const char *dir, const char *file, const char *member, int first, struct keptid kept[KEPTID_MAX])
{
	char path[4096];
	size_t len = 0;
	char *data = file_of(dir, file, path, &len);
	struct gj *doc = NULL;
	int n = 0;
	bool ok = data != NULL && gj_parse(data, len, &doc, NULL, 0) == 0 && doc->type == GJ_OBJECT;
	for (const struct gj *m = ok ? doc->child : NULL; ok && m != NULL; m = m->next) {
		if (!gj_field(m, member))
			continue;
		ok = m->type == GJ_ARRAY;
		n = 0;
		for (const struct gj *v = ok ? m->child : NULL; ok && v != NULL; v = v->next)
			if ((ok = one_kept(v, member, first, kept, n)))
				n++;
	}
	gj_free(doc);
	free(data);
	return ok ? n : 0;
}

/* id for item i, if it can be used and is no other's. */
static void take(char got[KEPTID_MAX][KEPTID_LEN], int i, const char *id)
{
	if (got[i][0] != '\0' || !keptid_valid(id))
		return;
	for (int k = 0; k < KEPTID_MAX; k++)
		if (strcmp(got[k], id) == 0)
			return;
	memcpy(got[i], id, KEPTID_LEN);
}

int keptids_take(struct keptid *v, int n, const struct keptid *kept, int nkept, bool restore, char *err, size_t errlen)
{
	char got[KEPTID_MAX][KEPTID_LEN] = {{0}};
	int changed = 0;
	for (int pass = 0; pass < 2; pass++) {
		bool own = (pass == 0) != restore;
		for (int i = 0; own && i < n; i++)
			take(got, i, v[i].id);
		for (int k = 0; !own && k < nkept; k++)
			for (int i = 0; i < n; i++)
				if (v[i].n == kept[k].n && v[i].mark[0] != '\0' && strcmp(v[i].mark, kept[k].mark) == 0)
					take(got, i, kept[k].id);
	}
	for (int i = 0; i < n; i++) {
		if (got[i][0] == '\0' && !restore && unitid_new(got[i], err, errlen) != 0)
			return -1;
		if (strcmp(v[i].id, got[i]) != 0) {
			memcpy(v[i].id, got[i], KEPTID_LEN);
			changed = 1;
		}
	}
	return changed;
}

void keptids_encode(struct buf *b, const char *member, const struct keptid *v, int n)
{
	const char *sep = "";
	buf_addf(b, "{\"%s\":[", member);
	for (int i = 0; i < n; i++) {
		if (!keptid_valid(v[i].id) || v[i].mark[0] == '\0')
			continue;
		buf_addf(b, "%s{\"n\":%d,\"id\":\"%s\",\"is\":\"%s\"}", sep, v[i].n, v[i].id, v[i].mark);
		sep = ",";
	}
	buf_adds(b, "]}\n");
}

int keptids_write(const char *dir, const char *file, const struct buf *text, char *err, size_t errlen)
{
	char path[4096];
	size_t len = 0;
	int rc = 0;
	if (text->oom) {
		if (errlen > 0)
			snprintf(err, errlen, "cannot allocate memory");
		return -1;
	}
	char *now = file_of(dir, file, path, &len);
	if (now == NULL || len != text->len || memcmp(now, text->p, len) != 0)
		rc = safefile_write(path, text->p, text->len, 0600, 1, err, errlen);
	free(now);
	return rc;
}
