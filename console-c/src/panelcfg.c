/* SPDX-License-Identifier: GPL-2.0-only */
/* panelcfg: see panelcfg.h. The model is console/internal/panelcfg/panelcfg.go. */
#include "panelcfg.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "gjdecode.h"
#include "safefile.h"

#define READ_MAX 65536 /* Go's takes 16 MiB; the file is under 100 bytes */

void panelcfg_default(struct panelcfg *c)
{
	*c = (struct panelcfg){.factory_reset = true, .reset_users = true};
}

int panelcfg_parse(const char *data, size_t len, struct panelcfg *c, char *err, size_t errlen)
{
	struct gjd_bool fr = {0}, ru = {0};
	const struct gjd_field f[] = {{"factory_reset", GJD_PBOOL, &fr}, {"reset_users", GJD_PBOOL, &ru}};
	struct gj *doc = NULL;
	size_t used = 0;
	int rc = -1;
	if (gj_parse_first(data, len, &doc, &used, err, errlen) != 0)
		goto out;
	if (doc->type != GJ_OBJECT && doc->type != GJ_NULL) {
		gj_type_error(err, errlen, doc, false, "", NULL, false,
			      "struct { FactoryReset *bool \"json:\\\"factory_reset\\\"\"; ResetUsers *bool "
			      "\"json:\\\"reset_users\\\"\" }");
		goto out;
	}
	if (gjd_members(doc, f, 2, "", NULL, true, err, errlen) != 0)
		goto out;
	for (; used < len; used++)
		if (data[used] != ' ' && data[used] != '\t' && data[used] != '\n' && data[used] != '\r') {
			snprintf(err, errlen, "more after the settings");
			goto out;
		}
	if (!fr.set || !ru.set) {
		snprintf(err, errlen, "factory_reset and reset_users are both needed, each true or false");
		goto out;
	}
	*c = (struct panelcfg){.factory_reset = fr.v, .reset_users = ru.v};
	rc = 0;
out:
	gj_free(doc);
	return rc;
}

int panelcfg_load(const char *path, struct panelcfg *c, char *err, size_t errlen)
{
	char *data = NULL, why[512] = "";
	size_t len = 0;
	panelcfg_default(c);
	if (safefile_read_alone(path, READ_MAX, &data, &len, err, errlen) != 0)
		return errno == ENOENT ? 0 : -1;
	int rc = panelcfg_parse(data, len, c, why, sizeof why);
	free(data);
	if (rc != 0) {
		panelcfg_default(c);
		snprintf(err, errlen, "%s: %s", path, why);
		errno = 0;
	}
	return rc;
}

int panelcfg_save(const char *path, const struct panelcfg *c, char *err, size_t errlen)
{
	char text[128];
	int n = snprintf(text, sizeof text, "{\n  \"factory_reset\": %s,\n  \"reset_users\": %s\n}\n",
			 c->factory_reset ? "true" : "false", c->reset_users ? "true" : "false");
	return safefile_write(path, text, (size_t)n, 0600, 1, err, errlen);
}

void panelcfg_words(struct buf *b, const struct panelcfg *c)
{
	buf_addf(b, "factory reset %s, reset users %s", c->factory_reset ? "allowed" : "not allowed",
		 c->reset_users ? "allowed" : "not allowed");
}
