/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-announce's frames against the Go code's own: every line of fixtures/neigh/frames.txt
 * (console/internal/neigh/vectors_test.go makes it and says what a line is). The program itself:
 * tests/opengear/test_announce.sh.
 */
#include "t.h"

#define TFIX_DIR "neigh"
#include "tfix.h"

#include <arpa/inet.h>

#include "frame.h"

/* A field in hex as a text; "-" is "". */
static char *hex_text(const char *f)
{
	size_t n;
	return strcmp(f, "-") == 0 ? calloc(1, 1) : unhex_alloc(f, &n);
}

TEST(frames_match_go)
{
	char *all = slurp(fixture("frames.txt"), NULL);
	REQUIRE(all != NULL);
	int lines = 0, bad = 0;
	bool sent240 = false, cdp = false;
	char *save = NULL;
	for (char *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char *f[10], *s2 = NULL;
		int n = 0;
		lines++;
		for (char *w = strtok_r(l, " ", &s2); w != NULL && n < 10; w = strtok_r(NULL, " ", &s2))
			f[n++] = w;
		REQUIRE(n == 10);
		struct self s = {0};
		size_t len;
		char *mac = unhex_alloc(f[3], &len);
		REQUIRE(mac != NULL && len == 6);
		memcpy(s.mac, mac, 6);
		char *port = hex_text(f[4]), *name = hex_text(f[5]), *model = hex_text(f[6]), *version = hex_text(f[7]);
		REQUIRE(port != NULL && name != NULL && model != NULL && version != NULL);
		s.port = port;
		s.name = name;
		s.model = model;
		s.version = version;
		char *s3 = NULL;
		for (char *a = strtok_r(f[8], ",", &s3); a != NULL && strcmp(a, "-") != 0; a = strtok_r(NULL, ",", &s3)) {
			if (strchr(a, ':') == NULL) {
				if (!s.has4)
					REQUIRE(inet_pton(AF_INET, a, s.v4) == 1);
				s.has4 = true;
			} else {
				if (!s.has6)
					REQUIRE(inet_pton(AF_INET6, a, s.v6) == 1);
				s.six_first = s.six_first || !s.has4;
				s.has6 = true;
			}
		}
		uint8_t out[FRAME_MAX];
		bool bye = strcmp(f[1], "bye") == 0, is_cdp = strcmp(f[0], "CDP") == 0;
		unsigned hold = (unsigned)atoi(f[2]);
		size_t got = is_cdp ? cdp_frame(out, &s, bye) : lldp_frame(out, &s, hold, bye);
		char *want = unhex_alloc(f[9], &len);
		REQUIRE(want != NULL);
		if (got != len || memcmp(out, want, len) != 0) {
			fprintf(stderr, "  line %d differs (%zu bytes, want %zu)\n", lines, got, len);
			bad++;
		}
		/* the holds this program sends are among the vectors */
		sent240 = sent240 || (!is_cdp && hold == LLDP_HOLD);
		cdp = cdp || (is_cdp && hold == CDP_HOLD);
		free(want);
		free(mac);
		free(port);
		free(name);
		free(model);
		free(version);
	}
	free(all);
	CHECK_INT(bad, 0);
	CHECK(lines > 150);
	CHECK(sent240 && cdp);
}
