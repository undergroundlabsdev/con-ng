/* SPDX-License-Identifier: GPL-2.0-only */
/* jskim and lnk: the link's words against Go's (fixtures/mship), and bytes at random. */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include "jskim.h"
#include "lnk.h"
#include "refusal.h"

/* Each line of the fixture, its tab-separated fields. */
#define LINES(file, f, nf)                                                               \
	for (char *all_ = slurp(fixture(file), NULL), *save_, *f[nf],                    \
	     *l_ = strtok_r(all_, "\n", &save_);                                        \
	     (l_ != NULL && fields(l_, f, nf) == (nf)) || (free(all_), 0); l_ = strtok_r(NULL, "\n", &save_))

static int fields(char *l, char **f, int max)
{
	int n = 0;
	for (char *p = l; p != NULL && n < max; n++) {
		f[n] = p;
		p = strchr(p, '\t');
		if (p != NULL)
			*p++ = '\0';
	}
	return n;
}

static char *unhex(const char *h)
{
	return strcmp(h, "-") == 0 ? strdup("") : unhex_alloc(h, NULL);
}

static void hexed(struct buf *b, const char *s)
{
	if (*s == '\0')
		buf_adds(b, "-");
	for (; *s != '\0'; s++)
		buf_addf(b, "%02x", (unsigned char)*s);
}

TEST(fingerprints_as_go)
{
	int n = 0;
	LINES("fingerprints.txt", f, 2) {
		char *in = unhex(f[0]), out[65], err[200], got[210];
		if (lnk_fingerprint(in, out, err, sizeof err) == 0)
			CHECK_STR(out, f[1]);
		else {
			snprintf(got, sizeof got, "err %s", err);
			CHECK_STR(got, f[1]);
		}
		free(in);
		n++;
	}
	CHECK_INT(n, 7);
}

TEST(addresses_as_go)
{
	int n = 0;
	LINES("addresses.txt", f, 4) {
		char *in = unhex(f[0]), out[400] = "", err[400] = "", got[410];
		CHECK(lnk_with_port(in, out, sizeof out) == 0);
		CHECK_STR(out, f[1]);
		lnk_host(out, got, sizeof got);
		CHECK_STR(got, f[2]);
		if (lnk_address(in, out, sizeof out, err, sizeof err) == 0)
			CHECK_STR(out, f[3]);
		else {
			snprintf(got, sizeof got, "err %s", err);
			CHECK_STR(got, f[3]);
		}
		free(in);
		n++;
	}
	CHECK_INT(n, 25);
}

TEST(clip_as_go)
{
	LINES("clip.txt", f, 2) {
		char *in = unhex(f[0]), *want = unhex(f[1]), out[REFUSAL_MOST + 1];
		CHECK_STR(refusal_clip(in, out), want);
		free(in);
		free(want);
	}
}

/* "ok type kind run from can port user access". */
TEST(headers_as_go)
{
	int n = 0;
	LINES("headers.txt", f, 2) {
		char *in = unhex(f[0]);
		struct lnk_header h;
		struct buf got = {0}, want = {0};
		if (lnk_header(in, strlen(in), &h) != 0) {
			buf_adds(&got, "bad");
			buf_adds(&want, f[1]);
		} else {
			const char *p[] = {h.type, h.kind, h.run, NULL, h.can, NULL, h.user, h.access};
			char *w = f[1], *t;
			CHECK(strncmp(w, "ok ", 3) == 0);
			strtok_r(w, " ", &w);
			for (int i = 0; i < 8 && (t = strtok_r(NULL, " ", &w)) != NULL; i++) {
				buf_addf(&want, " %s", t);
				buf_adds(&got, " ");
				if (i == 3)
					buf_addf(&got, "%llu", (unsigned long long)h.from);
				else if (i == 5)
					buf_addf(&got, "%d", h.port);
				else
					hexed(&got, p[i]);
			}
		}
		if (!CHECK_STR(buf_str(&got), buf_str(&want)))
			fprintf(stderr, "  %s\n", in);
		buf_free(&got);
		buf_free(&want);
		free(in);
		n++;
	}
	CHECK(n > 18);
}

TEST(words_of_can)
{
	static const struct {
		const char *can;
		bool has;
	} t[] = {{"", false}, {"systems", true}, {"usb systems", true}, {" \t systems\n", true}, {"systems usb", true},
		 {"system", false}, {"systemsx", false}, {"xsystems", false}, {"systems,usb", false}, {"Systems", false}, {"?", false},
		 {"\xff\xfe systems", true}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++)
		if (!CHECK_INT(lnk_can(t[i].can, LNK_CAN_SYSTEMS), t[i].has))
			fprintf(stderr, "  %s\n", t[i].can);
	/* the same word as often as a line holds it; and a line that is longer is none */
	struct lnk_header h;
	struct buf b = {0};
	buf_adds(&b, "{\"type\":\"control\",\"can\":\"");
	while (b.len < LNK_HEADER_MAX - 20)
		buf_adds(&b, "systems ");
	size_t at = b.len;
	buf_adds(&b, "\"}");
	CHECK_INT(lnk_header(b.p, b.len, &h), 0);
	CHECK(lnk_can(h.can, LNK_CAN_SYSTEMS) && !lnk_can(h.can, "usb"));
	b.len = at;
	for (int i = 0; i < 1000; i++)
		buf_adds(&b, "systems ");
	buf_adds(&b, "\"}");
	CHECK_INT(lnk_header(b.p, b.len, &h), -1);
	buf_free(&b);
	static const char *const bad[] = {"{\"type\":\"control\",\"can\":[\"systems\"]}", "{\"type\":\"control\",\"can\":7}"};
	for (int i = 0; i < 2; i++)
		CHECK_INT(lnk_header(bad[i], strlen(bad[i]), &h), -1);
}

TEST(persons)
{
	CHECK(lnk_bad_person("bob", "use") == NULL);
	CHECK_STR(lnk_bad_person("bob", "none"), "the access is watch, use or manage");
	CHECK_STR(lnk_bad_person("b b", "use"), "the user is not a name mothership gives");
	CHECK_STR(lnk_bad_person("", "use"), "the user is not a name mothership gives");
}

TEST(base64)
{
	for (size_t n = 0; n < 70; n++) {
		unsigned char in[70], *out;
		for (size_t i = 0; i < n; i++)
			in[i] = (unsigned char)(i * 37 + n);
		struct buf b = {0};
		buf_adds(&b, "\"");
		lnk_base64(&b, in, n);
		buf_adds(&b, "\"");
		size_t k;
		REQUIRE(js_base64((struct js){b.p, b.len}, &out, &k) == 0);
		CHECK(k == n && (n == 0 || memcmp(in, out, n) == 0));
		free(out);
		buf_free(&b);
	}
	unsigned char *out;
	size_t k;
	static const char *const bad[] = {"\"a\"", "\"a=b=\"", "\"====\"", "\"ab c\"", "7", "\"\\u0041AAA\""};
	for (size_t i = 0; i < 6; i++)
		CHECK_INT(js_base64((struct js){bad[i], strlen(bad[i])}, &out, &k), -1);
}

static int count(void *arg, struct js el)
{
	(void)el;
	++*(int *)arg;
	return 0;
}

TEST(members)
{
	static const char s[] = " {\"a\" : {\"b\":[1,2,{\"a\":3}]}, \"B\":\"x\\u0041\\\"}\",\"b\":null, \"\\u0063\": -1.5e+3 ,\"d\":[true, []]} ";
	static const char *const names[] = {"a", "b", "c", "d", "e"};
	struct js v[5];
	REQUIRE(js_object(s, strlen(s), names, v, 5) == 0);
	CHECK(v[0].n == 19 && memcmp(v[0].s, "{\"b\":[1,2,{\"a\":3}]}", 19) == 0);
	char t[16];
	CHECK_INT(js_str(v[1], t, sizeof t), 0);
	CHECK_STR(t, "xA\"}");
	CHECK(v[2].n == 7 && v[4].s == NULL);
	int n = 0;
	CHECK_INT(js_elements(v[3], count, &n), 0);
	CHECK_INT(n, 2);
	static const char *const bad[] = {"", "{", "{}x", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "{a:1}", "[1,]", "{\"a\":01}",
					  "{\"a\":\"\n\"}", "{\"a\":\"\\x\"}", "{\"a\":tru}", "{\"a\":1.}", "{\"a\":\"\\u12g4\"}", "{\"a\":-}"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		if (!CHECK_INT(js_object(bad[i], strlen(bad[i]), names, v, 5), -1))
			fprintf(stderr, "  %s\n", bad[i]);
	CHECK_INT(js_object("null", 4, names, v, 5), 1);
	struct buf deep = {0};
	buf_adds(&deep, "{\"a\":");
	for (int i = 0; i < 40000; i++)
		buf_adds(&deep, "[");
	CHECK_INT(js_object(deep.p, deep.len, names, v, 5), -1);
	buf_free(&deep);
}

/* What the skimmer takes, the full parser takes, and the other way round. */
TEST(fuzz)
{
	static const char *const seeds[] = {
		"{\"id\":3,\"op\":\"port-set\",\"user\":\"bob\",\"level\":\"manage\",\"port\":2,\"settings\":{\"name\":\"a\\\"b\",\"n\":[1,-2.5e3,null,true]}}",
		"{\"type\":\"port\",\"port\":3,\"user\":\"b\\u00e9\",\"access\":\"use\",\"from\":18446744073709551615}"};
	static const char bits[] = "{}[]\",:\\u0019.-+eEtfn \n\x80\xc0\xff";
	static const char *const names[] = {"id", "op", "user", "level", "port", "settings", "type"};
	srand(11);
	for (int i = 0; i < 200000; i++) {
		char b[256];
		size_t n = strlen(seeds[i & 1]);
		memcpy(b, seeds[i & 1], n);
		for (int k = 1 + rand() % 4; k > 0 && n > 1; k--) {
			size_t at = (size_t)rand() % n;
			switch (rand() % 3) {
			case 0:
				b[at] = bits[(size_t)rand() % (sizeof bits - 1)];
				break;
			case 1:
				memmove(b + at, b + at + 1, n - at - 1);
				n--;
				break;
			default:
				n = at + 1;
			}
		}
		char *exact = malloc(n); /* so that a read past the end is seen */
		memcpy(exact, b, n);
		struct js v[7];
		struct gj *d = NULL;
		char err[200], s[64];
		int rc = js_object(exact, n, names, v, 7);
		bool obj = gj_parse(exact, n, &d, err, sizeof err) == 0 && (d->type == GJ_OBJECT || d->type == GJ_NULL);
		if (!CHECK_INT(rc >= 0, obj))
			fprintf(stderr, "  %.*s\n", (int)n, exact);
		gj_free(d);
		if (rc == 0)
			for (int k = 0; k < 7; k++) {
				unsigned char *o;
				size_t on;
				int x = 0;
				js_str(v[k], s, sizeof s);
				js_int(v[k], &x);
				js_base64(v[k], &o, &on);
				free(o);
			}
		struct lnk_header h;
		lnk_header(exact, n, &h);
		free(exact);
		if (t_failed)
			return;
	}
}

/* One refusal line in 5 s, the next one counting those held back. */
TEST(refusals_counted)
{
	struct refusal r = {0};
	char more[64];
	CHECK(refusal_let(&r, 1000, more, sizeof more));
	CHECK_STR(more, "");
	for (int i = 0; i < 19; i++)
		CHECK(!refusal_let(&r, 1000 + i, more, sizeof more));
	CHECK(!refusal_let(&r, 5999, more, sizeof more));
	CHECK(refusal_let(&r, 6000, more, sizeof more));
	CHECK_STR(more, " (and 20 more refused)");
	CHECK(refusal_let(&r, 11000, more, sizeof more));
	CHECK_STR(more, "");
}

/* The lines of the mothership round, Go's and those of designs still to come (link.go names them): each is read. */
TEST(round_lines)
{
	static const char *const files[] = {"headers.txt", "reserved/headers.txt", "messages.txt", "reserved/messages.txt"};
	static const char *const names[] = {"id", "op", "error", "db", "cert", "user", "level", "port", "session", "seen", "settings", "ok",
					    "usb", "update", "can"};
	for (int k = 0; k < 4; k++) {
		char path[200], *save;
		snprintf(path, sizeof path, "../console/internal/mship/link/testdata/round/%s", files[k]);
		char *all = slurp(path, NULL);
		REQUIRE(all != NULL);
		int n = 0;
		for (char *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save), n++) {
			char *f[2];
			REQUIRE(fields(l, f, 2) == 2);
			struct lnk_header h;
			struct js v[15];
			int id = 0, port = 0;
			bool ok = false;
			if (k < 2 ? !CHECK(lnk_header(f[1], strlen(f[1]), &h) == 0)
				  : !CHECK(js_object(f[1], strlen(f[1]), names, v, 15) == 0 && js_int(v[0], &id) == 0 &&
					   js_int(v[7], &port) == 0 && js_bool(v[11], &ok) == 0))
				fprintf(stderr, "  %s: %s\n", files[k], f[0]);
		}
		CHECK(n >= 4);
		free(all);
	}
}
