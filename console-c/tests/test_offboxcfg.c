/* SPDX-License-Identifier: GPL-2.0-only */
/* offboxcfg: the off-box backup's setting against Go's own answers (fixtures/offbox, made by
 * tools/opengear/fixture-gen/offbox): what a file may hold, its refusals, the file written, the
 * words, and when a copy is due, over changes of the clocks in four time zones. */
#include "t.h"
#define TFIX_DIR "offbox"
#include "tfix.h"

#include <time.h>

#include "offboxcfg.h"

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
		struct offboxcfg c;
		int rc = offboxcfg_parse(data != NULL ? data : "", len, &c, err, sizeof err);
		bool ok;
		if (strcmp(t1 + 1, "-") == 0) {
			ok = CHECK_INT(rc, -1);
			ok &= CHECK_STR(err, t2 + 1);
			ok &= CHECK_STR(c.schedule, "off"); /* the default in its place */
			ok &= CHECK_STR(c.host, "");
		} else {
			char *want = unhex_alloc(t1 + 1, NULL);
			struct buf b = {0}, w = {0};
			ok = CHECK_INT(rc, 0);
			offboxcfg_file(&b, &c);
			offboxcfg_words(&w, &c);
			ok &= CHECK_STR(buf_str(&b), want);
			ok &= CHECK_STR(buf_str(&w), t2 + 1);
			buf_free(&b);
			buf_free(&w);
			free(want);
		}
		if (!ok)
			fprintf(stderr, "  %.300s (%s)\n", data, err);
		offboxcfg_free(&c);
		free(data);
		n++;
	}
	fclose(f);
	CHECK(n > 100);
}

TEST(due_matches_go)
{
	FILE *f = fopen(fixture("due.txt"), "r");
	REQUIRE(f != NULL);
	char line[300], zone[64] = "";
	int n = 0;
	while (fgets(line, sizeof line, f) != NULL) {
		char z[64], js[128];
		long long now, want;
		REQUIRE(sscanf(line, "%63[^\t]\t%127[^\t]\t%lld\t%lld", z, js, &now, &want) == 4);
		if (strcmp(z, zone) != 0) {
			snprintf(zone, sizeof zone, "%s", z);
			setenv("TZ", zone, 1);
			tzset();
		}
		struct offboxcfg c, d;
		char *k = strstr(js, "\"schedule\":\"");
		REQUIRE(k != NULL && offboxcfg_default(&c) == 0);
		/* (a schedule without a server is no setting: put together here) */
		REQUIRE(offboxcfg_copy(&d, &c) == 0);
		free(d.schedule);
		free(d.at);
		d.schedule = strndup(k + 12, strcspn(k + 12, "\""));
		k = strstr(js, "\"at\":\"");
		d.at = strndup(k + 6, 5);
		d.weekday = atoi(strstr(js, "\"weekday\":") + 10);
		if (!CHECK_INT(offboxcfg_due(&d, now), want))
			fprintf(stderr, "  %s", line);
		offboxcfg_free(&c);
		offboxcfg_free(&d);
		n++;
	}
	fclose(f);
	unsetenv("TZ");
	tzset();
	CHECK(n > 300);
}

TEST(load)
{
	const char *d = t_tmpdir();
	REQUIRE(d != NULL);
	char p[4200], err[600];
	struct offboxcfg c;
	snprintf(p, sizeof p, "%s/" OFFBOXCFG_FILE, d);
	CHECK_INT(offboxcfg_load(p, &c, err, sizeof err), 0);
	CHECK_STR(c.at, "02:30");
	CHECK_INT(c.keep, 14);
	offboxcfg_free(&c);
	put(p, "{\"keep\":3}", 10, 0600);
	CHECK_INT(offboxcfg_load(p, &c, err, sizeof err), 0);
	CHECK_INT(c.keep, 3);
	offboxcfg_free(&c);
	put(p, "{\"keep\":300}", 12, 0600);
	CHECK_INT(offboxcfg_load(p, &c, err, sizeof err), -1);
	CHECK_INT(c.keep, 14);
	offboxcfg_free(&c);
}
