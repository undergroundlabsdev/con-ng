/* SPDX-License-Identifier: GPL-2.0-only */
/* upscfg against Go's own answers (fixtures/ups/parse.txt, written by console/internal/ups/config_test.go). */
#include "t.h"
#define TFIX_DIR "ups"
#include "tfix.h"

#include "upscfg.h"

TEST(parse_matches_go)
{
	FILE *f = fopen(fixture("parse.txt"), "r");
	REQUIRE(f != NULL);
	static char line[20000];
	int n = 0;
	while (fgets(line, sizeof line, f) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		char *t1 = strchr(line, '\t'), *t2 = t1 != NULL ? strchr(t1 + 1, '\t') : NULL;
		REQUIRE(t2 != NULL);
		*t1 = *t2 = '\0';
		size_t len = 0;
		char *data = unhex_alloc(line, &len), err[600] = "";
		struct upscfg c;
		int rc = upscfg_parse(data != NULL ? data : "", len, &c, err, sizeof err);
		bool ok;
		if (strcmp(t1 + 1, "-") == 0) {
			ok = CHECK_INT(rc, -1);
			ok &= CHECK_STR(err, t2 + 1);
			ok &= CHECK_INT(c.n, 0);
			ok &= CHECK_INT(c.wait, 120);
		} else {
			char *want = unhex_alloc(t1 + 1, NULL);
			struct buf b = {0}, w = {0};
			ok = CHECK_INT(rc, 0);
			ok &= CHECK_INT(upscfg_encode(&c, &b, err, sizeof err), 0);
			upscfg_words(&w, &c);
			ok &= CHECK_STR(buf_str(&b), want);
			ok &= CHECK_STR(buf_str(&w), t2 + 1);
			buf_free(&b);
			buf_free(&w);
			free(want);
		}
		if (!ok)
			fprintf(stderr, "  %.300s (%s)\n", data, err);
		free(data);
		n++;
	}
	fclose(f);
	CHECK(n > 90);
}

TEST(load_and_save)
{
	const char *d = t_tmpdir();
	struct upscfg c, back;
	char err[300] = "";
	REQUIRE(d != NULL);
	CHECK_INT(upscfg_load(d, &c, err, sizeof err), 0); /* none: the default */
	CHECK_INT(c.n, 0);
	CHECK_INT(c.alert_percent, 30);
	c.n = 1;
	c.e[0] = (struct upsentry){.server = "192.0.2.9", .port = 3493, .name = "ups", .link = "clear"};
	CHECK_INT(upscfg_save(d, &c, err, sizeof err), 0);
	CHECK_INT(upscfg_load(d, &back, err, sizeof err), 0);
	CHECK(back.n == 1 && upsentry_same(&back.e[0], &c.e[0]));
	c.e[0].port = 0;
	CHECK_INT(upscfg_save(d, &c, err, sizeof err), -1);
	CHECK_STR(err, "UPS 1: the TCP port is 1 to 65535");
}
