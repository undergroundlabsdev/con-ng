/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * aaacfg, aaawire: the setting as Go checks, reads and writes it (fixtures/aaa/config.txt,
 * made by tools/opengear/fixture-gen/aaa), and the helpers' field framing.
 */
#include "t.h"
#define TFIX_DIR "aaa"
#include "tfix.h"

#include "aaacfg.h"

static size_t unhex(const char *h, char *out)
{
	size_t n = 0;
	for (; h[0] != '\0' && h[1] != '\0' && h[0] != '-'; h += 2) {
		unsigned v;
		sscanf(h, "%2x", &v);
		out[n++] = (char)v;
	}
	out[n] = '\0';
	return n;
}

/* Every line: NAME FILE ok SAVED | NAME FILE err TEXT (hex): FILE loaded as LoadPlain does;
 * what Save writes of it, 0600. */
TEST(loads_and_saves_as_go)
{
	FILE *fx = fopen(fixture("config.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[70000], file[35000], want[35000];
	const char *d = t_tmpdir();
	int n = 0;
	while (fgets(line, sizeof line, fx) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		char *name = strtok(line, " "), *in = strtok(NULL, " "), *kind = strtok(NULL, " "),
		     *res = strtok(NULL, " ");
		REQUIRE(res != NULL);
		n++;
		size_t len = unhex(in, file), wl = unhex(res, want);
		char *p = path_in(d, "aaa.json");
		put(p, file, len, 0600);
		struct aaacfg c;
		char err[8192] = "";
		int rc = aaacfg_load(p, &c, err, sizeof err);
		bool ok;
		if (strcmp(kind, "err") == 0) {
			size_t dl = strlen(p);
			ok = CHECK_INT(rc, -1) & CHECK(strncmp(err, p, dl) == 0) &
			     CHECK_STR(err + (strncmp(err, p, dl) == 0 ? dl : 0), want);
		} else {
			ok = CHECK_INT(rc, 0);
			if (!ok)
				fprintf(stderr, "  %s\n", err);
			char *q = path_in(d, "saved.json");
			ok &= CHECK_INT(aaacfg_save(q, &c, err, sizeof err), 0);
			size_t gl = 0;
			char *got = slurp(q, &gl);
			ok &= CHECK(got != NULL && gl == wl && memcmp(got, want, wl) == 0);
			if (!ok && got != NULL)
				fprintf(stderr, "  got %s  want %s", got, want);
			struct stat st;
			ok &= CHECK(stat(q, &st) == 0 && (st.st_mode & 07777) == 0600);
			free(got);
		}
		if (!ok)
			fprintf(stderr, "  %s\n", name);
	}
	fclose(fx);
	CHECK(n > 40);
}

/* No file is "off"; a link and a file that is none are refused. */
TEST(no_file_is_off)
{
	const char *d = t_tmpdir();
	struct aaacfg c;
	char err[512] = "";
	CHECK_INT(aaacfg_load(path_in(d, "none.json"), &c, err, sizeof err), 0);
	CHECK_INT(c.mode, AAA_OFF);
	CHECK(c.servers_null);
	put(path_in(d, "a"), "{}", 2, 0600);
	CHECK(symlink("a", path_in(d, "b")) == 0);
	CHECK_INT(aaacfg_load(path_in(d, "b"), &c, err, sizeof err), AAACFG_UNREAD);
	CHECK_INT(aaacfg_load(d, &c, err, sizeof err), AAACFG_UNREAD);
	CHECK(strncmp(err, "there, but it cannot be read: ", 30) == 0);
}

/* Rights from the servers, which an SLC's setting can have: refused while they are on, with
 * nothing read of it; off, or with no check at all, they are nothing. */
TEST(rights_are_not_taken)
{
	static const struct {
		const char *mode, *rights;
		int rc;
	} t[] = {{"radius", "{\"on\":true,\"level\":\"use\",\"ports\":\"all\",\"except\":[\"admin\"]}", -1},
		 {"radius", "{\"on\":false}", 0}, {"radius", "null", 0}, {"off", "{\"on\":true}", 0}, {"radius", "5", -1}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		char s[400], err[512] = "", *p = path_in(t_tmpdir(), "r.json");
		struct aaacfg c;
		snprintf(s, sizeof s, "{\"mode\":\"%s\",\"servers\":[\"a:1\"],\"secret\":\"s\",\"rights\":%s}", t[i].mode,
			 t[i].rights);
		put(p, s, strlen(s), 0600);
		CHECK_INT(aaacfg_load(p, &c, err, sizeof err), t[i].rc);
		if (i == 0) {
			CHECK(strstr(err, ": this unit does not take users' rights from the login server") != NULL);
			CHECK_INT(c.mode, AAA_OFF);
			CHECK_STR(c.secret, "");
		}
	}
}

/* When the last server may be left out: the reviewer's cases (opengear-aaa-review.md, the
 * fourth review) and the limits beside them. */
/* The table that the Go service's test reads too. */
TEST(shares)
{
	FILE *f = fopen("../console/internal/aaa/testdata/shares.txt", "r");
	char line[256];
	int rows = 0;
	REQUIRE(f != NULL);
	while (fgets(line, sizeof line, f) != NULL) {
		long left, timeout, used[AAA_MAX_SERVERS], want[AAA_MAX_SERVERS];
		char us[64], ws[64];
		if (line[0] == '#' || line[0] == '\n')
			continue;
		if (!CHECK_INT(sscanf(line, "%ld %ld %63s %63s", &left, &timeout, us, ws), 4))
			continue;
		int n = 0, m = 0;
		for (char *s = strtok(us, ","); s != NULL && n < AAA_MAX_SERVERS; s = strtok(NULL, ","))
			used[n++] = strcmp(s, "-") == 0 ? -1 : strtol(s, NULL, 10);
		for (char *s = strtok(ws, ","); s != NULL && m < AAA_MAX_SERVERS; s = strtok(NULL, ","))
			want[m++] = strtol(s, NULL, 10);
		CHECK_INT(n, m);
		for (int i = 0; i < n && i < m; i++) {
			long got = aaa_share(left, timeout, n - 1 - i);
			if (!CHECK_INT(got, want[i]))
				fprintf(stderr, "  server %d of %s", i, line);
			left -= used[i] < 0 ? got : used[i];
		}
		rows++;
	}
	fclose(f);
	CHECK(rows >= 15);
	CHECK_INT(aaa_share(-20, 1000, 0), 0);
	CHECK_INT(aaa_share(-20, 1000, 2), 0);
}

TEST(left_out)
{
	static const struct {
		enum aaa_mode mode;
		bool tls;
		int servers, timeout;
		long work;
		bool out;
	} t[] = {
		{AAA_TACACS, true, 1, 10, 9000, false}, /* none before it */
		{AAA_TACACS, true, 2, 3, 8100, false},
		{AAA_TACACS, true, 2, 3, 8300, true},
		{AAA_TACACS, true, 2, 10, 0, false}, /* 1.5 s are kept for it */
		{AAA_TACACS, true, 2, 10, 4600, false},
		{AAA_TACACS, true, 2, 10, 4800, true},
		{AAA_RADIUS, true, 3, 3, 4400, false},
		{AAA_RADIUS, true, 3, 3, 4500, true},
		{AAA_RADIUS, true, 3, 0, 4500, true}, /* 0: 3 s */
		{AAA_RADIUS, true, 3, 10, 1900, false},
		{AAA_RADIUS, true, 3, 10, 2000, true},
		{AAA_TACACS, false, 3, 10, 9000, false}, /* no handshake */
		{AAA_RADIUS, false, 3, 10, 9000, false},
		{AAA_OFF, true, 3, 10, 9000, false},
	};
	char why[400];
	struct aaacfg c;
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		memset(&c, 0, sizeof c);
		c.mode = t[i].mode;
		c.tls = t[i].tls;
		c.nservers = t[i].servers;
		c.timeout_s = t[i].timeout;
		if (!(CHECK_INT(aaacfg_left_out(&c, t[i].work, why, sizeof why), t[i].out) &
		      CHECK_INT(why[0] != '\0', t[i].out)))
			fprintf(stderr, "  row %d\n", (int)i);
	}
	c = (struct aaacfg){.mode = AAA_RADIUS, .tls = true, .nservers = 3, .timeout_s = 3};
	CHECK(aaacfg_left_out(&c, 4587, why, sizeof why));
	CHECK_STR(why, "if the servers before it hang, a login may not wait for the last server (a TLS "
		       "handshake takes this unit 4.5 s), and this unit's own password then decides without "
		       "it: set a shorter wait or fewer servers");
}

/* A request without a secret keeps the one set; what the browser is shown never has it. */
TEST(the_secret_is_kept_and_not_shown)
{
	struct aaacfg_in in;
	struct gjd_field f[AAACFG_NFIELDS];
	aaacfg_fields(&in, f);
	struct gj *doc = NULL;
	char err[512] = "";
	static const char body[] = "{\"mode\":\"tacacs\",\"servers\":[\"a:49\",\"[2001:db8::1]:49\"],"
				   "\"secret\":\"\",\"timeout_s\":4}";
	REQUIRE(gjd_request(body, strlen(body), 1000, f, AAACFG_NFIELDS, "aaa.Config", "Config", &doc,
			    err, sizeof err) == 0);
	struct aaacfg old = {0}, c;
	strcpy(old.secret, "k3y-of-old");
	bool given;
	CHECK_INT(aaacfg_check(&in, NULL, &c, &given, err, sizeof err), -1);
	CHECK_STR(err, "the shared secret: 1 to 128 characters, on one line");
	CHECK_INT(aaacfg_check(&in, &old, &c, &given, err, sizeof err), 0);
	CHECK(given);
	CHECK_STR(c.secret, "k3y-of-old");
	struct buf b = {0};
	aaacfg_json(&b, &c, "{}", "", NULL);
	CHECK_STR(buf_str(&b), "{\"ma_optional\":false,\"mode\":\"tacacs\",\"secret_lost\":\"\",\"secret_set\":true,"
			       "\"server_name\":\"\",\"servers\":[\"a:49\",\"[2001:db8::1]:49\"],"
			       "\"timeout_s\":4,\"tls\":{},\"transport\":\"\"}");
	buf_free(&b);
	gjd_free(f, AAACFG_NFIELDS);
	gj_free(doc);
	aaacfg_wipe(&c);
	CHECK_STR(c.secret, "");
}

TEST(clean_is_one_printable_line)
{
	struct buf b = {0};
	aaacfg_clean(&b, "bad\nINJECTED line\x1b[2J\x7f\xff");
	CHECK_STR(buf_str(&b), "bad INJECTED line [2J \xef\xbf\xbd");
	b.len = 0; /* the line turned round (U+202E), ended (U+2028, U+0085), a blank that is none (U+00A0), and letters */
	aaacfg_clean(&b, "a\xe2\x80\xae" "b\xe2\x80\xa8" "c\xc2\x85" "d\xc2\xa0" "e\xc3\xa9");
	CHECK_STR(buf_str(&b), "a b c d e\xc3\xa9");
	b.len = 0;
	char s[1000];
	memset(s, 'x', 999);
	s[999] = '\0';
	aaacfg_clean(&b, s);
	CHECK_INT(b.len, 200);
	buf_free(&b);
}

TEST(wire)
{
	uint8_t p[32];
	struct wire_out w = {.p = p, .cap = sizeof p};
	wire_puts(&w, "ab");
	wire_putn(&w, 150);
	wire_put(&w, "x\0y", 3);
	CHECK(!w.bad && w.len == 4 + 5 + 5);
	struct wire_in r = {.p = p, .len = w.len};
	char s[8];
	wire_gets(&r, s, 7);
	CHECK_STR(s, "ab");
	CHECK_INT(wire_getn(&r, 200), 150);
	size_t n;
	const uint8_t *q = wire_get(&r, 3, &n);
	CHECK(n == 3 && memcmp(q, "x\0y", 3) == 0 && wire_end(&r));
	/* too long for the reader, a NUL in a string, a number over its limit, cut short */
	r = (struct wire_in){.p = p, .len = w.len};
	wire_gets(&r, s, 1);
	CHECK(r.bad && !wire_end(&r));
	r = (struct wire_in){.p = p + 9, .len = 5};
	wire_gets(&r, s, 7);
	CHECK(r.bad);
	r = (struct wire_in){.p = p + 4, .len = 5};
	wire_getn(&r, 149);
	CHECK(r.bad);
	for (size_t k = 0; k < 14; k++) {
		r = (struct wire_in){.p = p, .len = k};
		wire_get(&r, 100, &n);
		wire_get(&r, 100, &n);
		wire_get(&r, 100, &n);
		CHECK(!wire_end(&r));
	}
	/* no room: bad, and stays so */
	w = (struct wire_out){.p = p, .cap = 5};
	wire_puts(&w, "abcd");
	wire_puts(&w, "a");
	CHECK(w.bad);
}

/* Go's net.SplitHostPort (the cases of its own tests). */
TEST(split)
{
	static const struct {
		const char *s, *host, *port;
	} t[] = {{"a:1", "a", "1"}, {"[2001:db8::9]:49", "2001:db8::9", "49"}, {"[::1%lo]:80", "::1%lo", "80"},
		 {":80", "", "80"}, {"a:", "a", ""}, {"[]:1", "", "1"}, {"a", NULL, NULL},
		 {"[::1]", NULL, NULL}, {"::1", NULL, NULL}, {"[::1", NULL, NULL}, {"[::1]80", NULL, NULL},
		 {"a]:1", NULL, NULL}, {"[a]b:1", NULL, NULL}, {"[[a]]:1", NULL, NULL}, {"[a:1", NULL, NULL},
		 {"", NULL, NULL}, {"a:b:c", NULL, NULL}, {"[a]:1:2", NULL, NULL}, {"b[a]:1", NULL, NULL}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		char host[64] = "";
		const char *port = "";
		bool ok = aaa_split(t[i].s, host, &port);
		if (!CHECK_INT(ok, t[i].host != NULL) || (ok && !(CHECK_STR(host, t[i].host) & CHECK_STR(port, t[i].port))))
			fprintf(stderr, "  %s\n", t[i].s);
	}
}
