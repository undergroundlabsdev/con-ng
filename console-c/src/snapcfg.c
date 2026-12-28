/* SPDX-License-Identifier: GPL-2.0-only */
/* snapcfg: see snapcfg.h. */
#include "snapcfg.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "gjdecode.h"
#include "safefile.h"

#define READ_MAX 65536

void snapcfg_default(struct snapcfg *c)
{
	*c = (struct snapcfg){.on = true, .lines = 200, .seconds = 60, .keep = 100};
}

int snapcfg_check(const struct snapcfg *c, char *err, size_t errlen)
{
	const struct {
		const char *what;
		int v, low, high;
	} f[] = {{"the lines before an alert", c->lines, 10, 500},
		 {"the seconds after an alert", c->seconds, 10, 600},
		 {"the snapshots kept", c->keep, 10, 200}};
	for (int i = 0; i < 3; i++)
		if (f[i].v < f[i].low || f[i].v > f[i].high) {
			snprintf(err, errlen, "%s are %d to %d", f[i].what, f[i].low, f[i].high);
			return -1;
		}
	return 0;
}

int snapcfg_parse(const char *data, size_t len, struct snapcfg *c, char *err, size_t errlen)
{
	struct gjd_bool on = {.v = true};
	struct gjd_int lines, seconds, keep;
	struct gj *doc = NULL;
	size_t used = 0;
	int rc = -1;
	snapcfg_default(c);
	lines = (struct gjd_int){.v = c->lines};
	seconds = (struct gjd_int){.v = c->seconds};
	keep = (struct gjd_int){.v = c->keep};
	const struct gjd_field f[] = {{"on", GJD_BOOL, &on}, {"lines", GJD_INT, &lines}, {"seconds", GJD_INT, &seconds}, {"keep", GJD_INT, &keep}};
	if (gj_parse_first(data, len, &doc, &used, err, errlen) != 0)
		goto out;
	if (doc->type != GJ_OBJECT && doc->type != GJ_NULL) {
		gj_type_error(err, errlen, doc, false, "", NULL, false, "snapshot.Config");
		goto out;
	}
	if (gjd_members(doc, f, 4, "Config", NULL, true, err, errlen) != 0)
		goto out;
	for (; used < len; used++)
		if (data[used] != ' ' && data[used] != '\t' && data[used] != '\n' && data[used] != '\r') {
			snprintf(err, errlen, "more after the setting's end");
			goto out;
		}
	const struct snapcfg got = {.on = on.v, .lines = lines.v, .seconds = seconds.v, .keep = keep.v};
	if ((rc = snapcfg_check(&got, err, errlen)) == 0)
		*c = got;
out:
	gj_free(doc);
	return rc;
}

int snapcfg_load(const char *path, struct snapcfg *c, char *err, size_t errlen)
{
	char *data = NULL;
	size_t len = 0;
	snapcfg_default(c);
	if (safefile_read(path, READ_MAX, &data, &len, err, errlen) != 0)
		return errno == ENOENT ? 0 : -1;
	int rc = snapcfg_parse(data, len, c, err, errlen);
	free(data);
	return rc;
}

int snapcfg_save(const char *path, const struct snapcfg *c, char *err, size_t errlen)
{
	char text[128];
	if (snapcfg_check(c, err, errlen) != 0)
		return -1;
	int n = snprintf(text, sizeof text, "{\n  \"on\": %s,\n  \"lines\": %d,\n  \"seconds\": %d,\n  \"keep\": %d\n}\n",
			 c->on ? "true" : "false", c->lines, c->seconds, c->keep);
	return safefile_write(path, text, (size_t)n, 0600, 1, err, errlen);
}
