/* SPDX-License-Identifier: GPL-2.0-only */
/* gojson: Go's texts, from the Go code (go1.27) when these tests were written; the bulk of the
 * parser's cases is test_users.c's load_cases_as_go (tests/fixtures/users/load.txt, and
 * src/goprint.h: generator tools/opengear/fixture-gen/users). */
#include "t.h"

#include <stdint.h>

#include "gojson.h"

static const char *q(const char *s, size_t n)
{
	static char out[8][512];
	static int next;
	char *o = out[next++ % 8];
	struct buf b = {0};
	go_quote(&b, s, n);
	snprintf(o, sizeof out[0], "%s", buf_str(&b));
	buf_free(&b);
	return o;
}

static const char *jq(const char *s, size_t n)
{
	static char out[8][512];
	static int next;
	char *o = out[next++ % 8];
	struct buf b = {0};
	gj_quote(&b, s, n);
	snprintf(o, sizeof out[0], "%s", buf_str(&b));
	buf_free(&b);
	return o;
}

#define Q(lit) q(lit, sizeof lit - 1)
#define JQ(lit) jq(lit, sizeof lit - 1)

/* strconv.Quote */
/* buf_room: room for n more bytes, allocated to that size exactly when it must grow (a 1 MiB
 * read is one allocation of 1 MiB + 1, not a doubling to 2 MiB); buf_commit adds what was
 * written there, the NUL after it. */
TEST(buf_room_exact)
{
	struct buf b = {0};
	char *r = buf_room(&b, 1 << 20);
	REQUIRE(r != NULL);
	CHECK(b.cap == (1 << 20) + 1);
	CHECK_INT((long long)b.len, 0);
	CHECK_STR(buf_str(&b), ""); /* NUL-terminated while nothing is committed */
	memcpy(r, "hello", 5);
	buf_commit(&b, 5);
	CHECK_STR(buf_str(&b), "hello");
	CHECK(b.cap == (1 << 20) + 1);
	/* room that is there already: no change */
	r = buf_room(&b, 10);
	CHECK(r == b.p + 5 && b.cap == (1 << 20) + 1);
	buf_free(&b);
	/* after what is there */
	buf_adds(&b, "ab");
	r = buf_room(&b, 1000);
	REQUIRE(r != NULL);
	CHECK(r == b.p + 2 && b.cap >= 1003);
	memcpy(r, "cd", 2);
	buf_commit(&b, 2);
	CHECK_STR(buf_str(&b), "abcd");
	buf_free(&b);
	/* out of memory: NULL, and the buffer records it */
	b.oom = true;
	CHECK(buf_room(&b, 1) == NULL);
	buf_free(&b);
	CHECK(buf_room(&b, SIZE_MAX) == NULL && b.oom);
	buf_free(&b);
}

TEST(go_quote_as_strconv)
{
	CHECK_STR(Q("a\xc3\xa9"), "\"a\xc3\xa9\"");
	CHECK_STR(Q("a\xc0\x80"), "\"a\\x00\""); /* gj_parse's U+0000 */
	CHECK_STR(Q("x\xc2\xad"), "\"x\\u00ad\"");
	CHECK_STR(Q("x\xc2\xa0"), "\"x\\u00a0\"");
	CHECK_STR(Q("x\xe2\x80\xa8"), "\"x\\u2028\"");
	CHECK_STR(Q("x\xee\x80\x80"), "\"x\\ue000\"");
	CHECK_STR(Q("x\xcd\xb8"), "\"x\\u0378\"");
	CHECK_STR(Q("x\xf0\x9f\x98\x80\xe1\x9a\x80\xe3\x80\x80"), "\"x\xf0\x9f\x98\x80\\u1680\\u3000\"");
	CHECK_STR(Q("x\x7f\xc2\x85"), "\"x\\x7f\\u0085\"");
	CHECK_STR(Q("\a\b\f\n\r\t\v'\"\\"), "\"\\a\\b\\f\\n\\r\\t\\v'\\\"\\\\\"");
	CHECK_STR(Q("\x01\x1b"), "\"\\x01\\x1b\"");
	CHECK_STR(Q("\xff" "a\xe2\x82"), "\"\\xffa\\xe2\\x82\"");
	CHECK_STR(Q("\xf4\x8f\xbf\xbf"), "\"\\U0010ffff\"");
	CHECK_STR(Q("x\xef\xbf\xbf\xef\xbf\xbe\xef\xbf\xbd"), "\"x\\uffff\\ufffe\xef\xbf\xbd\"");
	CHECK_STR(Q(""), "\"\"");
	char small[8];
	CHECK_STR(go_quotes("abcdefghij", small, sizeof small), "\"abcdef");
}

/* encoding/json's string encoding */
TEST(gj_quote_as_encoding_json)
{
	CHECK_STR(JQ("h <&> \xe2\x80\xa8\xe2\x80\xa9 \xc0\x80 \x01\b\f\t\n\r \" \\ / \xc3\xa9 \x7f"),
		  "\"h \\u003c\\u0026\\u003e \\u2028\\u2029 \\u0000 \\u0001\\b\\f\\t\\n\\r \\\" \\\\ / \xc3\xa9 \x7f\"");
	CHECK_STR(JQ("raw \xff\xc3( \xe2\x82 bytes"), "\"raw \xef\xbf\xbd\xef\xbf\xbd( \xef\xbf\xbd\xef\xbf\xbd bytes\"");
	CHECK_STR(JQ("\x1f\x0b"), "\"\\u001f\\u000b\"");
	CHECK_STR(JQ("\xf0\x9f\x98\x80"), "\"\xf0\x9f\x98\x80\"");
}

static const char *perr(const char *doc, size_t n)
{
	static char err[8][256];
	static int next;
	char *e = err[next++ % 8];
	struct gj *v = NULL;
	e[0] = '\0';
	if (gj_parse(doc, n, &v, e, sizeof err[0]) == 0) {
		gj_free(v);
		return "ok";
	}
	return e;
}
#define PERR(lit) perr(lit, sizeof lit - 1)

TEST(syntax_errors_as_go)
{
	CHECK_STR(PERR(""), "unexpected end of JSON input");
	CHECK_STR(PERR("{\"a\" 1}"), "invalid character '1' after object key");
	CHECK_STR(PERR("{\"a\":1 x"), "invalid character 'x' after object key:value pair");
	CHECK_STR(PERR("[1 x"), "invalid character 'x' after array element");
	CHECK_STR(PERR("{x"), "invalid character 'x' looking for beginning of object key string");
	CHECK_STR(PERR("\"\\x\""), "invalid escape sequence `\\x` in string");
	CHECK_STR(PERR("\"\\u12g\""), "invalid escape sequence `\\u12g\"` in string");
	CHECK_STR(PERR("\"\\\xc3\xa9\""), "invalid escape sequence \"\\\\\\xc3\" in string");
	CHECK_STR(PERR("\"a\x01\""), "invalid character '\\x01' in string");
	CHECK_STR(PERR("1.x"), "invalid character 'x' in numeric literal");
	CHECK_STR(PERR("fax"), "invalid character 'x' in literal false (expecting 'l')");
	CHECK_STR(PERR("1 2"), "invalid character '2' after top-level value");
	CHECK_STR(PERR("\xff"), "invalid character '\\xff' looking for beginning of value");
	CHECK_STR(PERR("'"), "invalid character '\\'' looking for beginning of value");
	CHECK_STR(PERR("\xef\xbb\xbf{}"), "invalid character '\\ufeff' looking for beginning of value");
	CHECK_STR(PERR(" \t\r\n{\"a\":[1,-2.5e+3,true,false,null,\"\"]}\n"), "ok");
}

/* gj_parse_first: json.Decoder.Decode's reading of one value: "EOF" with nothing but
 * white space, "unexpected EOF" for a value cut short, the syntax texts within the value,
 * and nothing after it looked at. "ok USED TYPE" for a value. */
static const char *pfirst(const char *doc, size_t n)
{
	static char out[8][256];
	static int next;
	char *e = out[next++ % 8];
	struct gj *v = NULL;
	size_t used = 99;
	e[0] = '\0';
	if (gj_parse_first(doc, n, &v, &used, e, sizeof out[0]) == 0) {
		snprintf(e, sizeof out[0], "ok %zu %d", used, (int)v->type);
		gj_free(v);
	} else if (!CHECK(v == NULL)) {
		gj_free(v);
	}
	return e;
}
#define PFIRST(lit) pfirst(lit, sizeof lit - 1)

TEST(parse_first_as_decoder)
{
	CHECK_STR(PFIRST(""), "EOF");
	CHECK_STR(PFIRST(" \t\r\n"), "EOF");
	CHECK_STR(PFIRST("{\"a\""), "unexpected EOF");
	CHECK_STR(PFIRST("{\"a\":1,"), "unexpected EOF");
	CHECK_STR(PFIRST("tru"), "unexpected EOF");
	CHECK_STR(PFIRST("-"), "unexpected EOF");
	CHECK_STR(PFIRST("trux"), "invalid character 'x' in literal true (expecting 'e')");
	CHECK_STR(PFIRST("{\"a\" 1}"), "invalid character '1' after object key");
	CHECK_STR(PFIRST("{\"a\":1} xyz"), "ok 7 6");
	CHECK_STR(PFIRST(" {\"a\":1}]"), "ok 8 6");
	CHECK_STR(PFIRST("[1] [2]"), "ok 3 5");
	CHECK_STR(PFIRST("5x"), "ok 1 3");
	CHECK_STR(PFIRST("5"), "ok 1 3");
	CHECK_STR(PFIRST("\"s\"\"t\""), "ok 3 4");
	CHECK_STR(PFIRST("null,"), "ok 4 0");
	/* gj_parse keeps its own texts */
	CHECK_STR(PERR("{\"a\""), "unexpected end of JSON input");
	CHECK_STR(PERR("{\"a\":1} x"), "invalid character 'x' after top-level value");
}

TEST(values_as_go_decodes_them)
{
	static const char doc[] = "{\"s\":\"a\\u0000b\\ud800c\xff\\ud83d\\ude00\",\"n\":-1.50e3,\"a\":[],\"o\":{}}";
	struct gj *v = NULL;
	char err[128];
	REQUIRE(gj_parse(doc, sizeof doc - 1, &v, err, sizeof err) == 0);
	REQUIRE(v->type == GJ_OBJECT);
	struct gj *s = v->child, *n = s->next, *a = n->next, *o = a->next;
	CHECK_STR(s->key, "s");
	CHECK(s->type == GJ_STRING);
	CHECK_INT(s->len, 15);
	CHECK(memcmp(s->s, "a\xc0\x80" "b\xef\xbf\xbd" "c\xef\xbf\xbd\xf0\x9f\x98\x80", 15) == 0);
	CHECK(n->type == GJ_NUMBER);
	CHECK_STR(n->s, "-1.50e3");
	CHECK(a->type == GJ_ARRAY && a->child == NULL);
	CHECK(o->type == GJ_OBJECT && o->child == NULL && o->next == NULL);
	CHECK_STR(gj_kind(s), "string");
	CHECK_STR(gj_kind(n), "number");
	CHECK_STR(gj_kind(a), "array");
	CHECK_STR(gj_kind(o), "object");
	int64_t i;
	CHECK_INT(gj_int(n, INT32_MIN, INT32_MAX, &i), -1);
	gj_free(v);

	static const char nums[] = "[5,-0,1e3,2147483647,2147483648,-2147483648,-2147483649,007]";
	REQUIRE(gj_parse(nums, 6, &v, err, sizeof err) == -1); /* "[5,-0," cut short */
	CHECK_STR(err, "unexpected end of JSON input");
	CHECK_STR(PERR("[007]"), "invalid character '0' after array element");
	REQUIRE(gj_parse("[5,-0,1e3,2147483647,2147483648,-2147483648,-2147483649]", 56, &v, err, sizeof err) == 0);
	struct gj *e = v->child;
	CHECK(gj_int(e, INT32_MIN, INT32_MAX, &i) == 0 && i == 5);
	e = e->next;
	CHECK(gj_int(e, INT32_MIN, INT32_MAX, &i) == 0 && i == 0);
	e = e->next;
	CHECK_INT(gj_int(e, INT32_MIN, INT32_MAX, &i), -1);
	e = e->next;
	CHECK(gj_int(e, INT32_MIN, INT32_MAX, &i) == 0 && i == INT32_MAX);
	e = e->next;
	CHECK_INT(gj_int(e, INT32_MIN, INT32_MAX, &i), -1);
	e = e->next;
	CHECK(gj_int(e, INT32_MIN, INT32_MAX, &i) == 0 && i == INT32_MIN);
	e = e->next;
	CHECK_INT(gj_int(e, INT32_MIN, INT32_MAX, &i), -1);
	gj_free(v);
}

TEST(field_match_as_go)
{
	static const char doc[] = "{\"users\":1,\"USERS\":2,\"u\\u017Fers\":3,\"user\":4,\"users_\":5,\"\\u212Aeys\":6}";
	struct gj *v = NULL;
	char err[128];
	REQUIRE(gj_parse(doc, sizeof doc - 1, &v, err, sizeof err) == 0);
	struct gj *m = v->child;
	CHECK(gj_field(m, "users"));
	m = m->next;
	CHECK(gj_field(m, "users"));
	m = m->next;
	CHECK(gj_field(m, "users"));
	m = m->next;
	CHECK(!gj_field(m, "users"));
	m = m->next;
	CHECK(!gj_field(m, "users"));
	m = m->next;
	CHECK(gj_field(m, "keys"));
	CHECK(!gj_field(m, "users"));
	gj_free(v);
}

TEST(type_errors_as_go)
{
	struct gj *v = NULL;
	char err[256];
	REQUIRE(gj_parse("5.5", 3, &v, err, sizeof err) == 0);
	gj_type_error(err, sizeof err, v, false, "storeFile", NULL, false, "auth.storeFile");
	CHECK_STR(err, "json: cannot unmarshal number into Go value of type auth.storeFile");
	gj_type_error(err, sizeof err, v, true, "storeFile", "users.0.uid", false, "int");
	CHECK_STR(err, "json: cannot unmarshal number 5.5 into Go struct field storeFile.users.0.uid of type int");
	gj_type_error(err, sizeof err, v, true, "storeFile", "users.0.ports.1", true, "int");
	CHECK_STR(err, "json: cannot unmarshal number 5.5 into storeFile.users.0.ports.1 of type int");
	gj_free(v);
}

/* 10000 nested arrays are taken, 10001 are not, and neither uses the C stack. */
TEST(depth_as_go)
{
	size_t n = 10001;
	char *doc = malloc(2 * n);
	REQUIRE(doc != NULL);
	memset(doc, '[', n);
	memset(doc + n, ']', n);
	CHECK_STR(perr(doc, 2 * n), "exceeded max depth");
	CHECK_STR(perr(doc + 1, 2 * n - 2), "ok");
	free(doc);
}

TEST(utf8_clean)
{
	size_t n;
	char *c = gj_utf8_clean("a\xff\0b\xe2\x82", 6, &n);
	REQUIRE(c != NULL);
	CHECK_INT(n, 13);
	CHECK(memcmp(c, "a\xef\xbf\xbd\xc0\x80" "b\xef\xbf\xbd\xef\xbf\xbd", 13) == 0);
	free(c);
}

/* Of nothing: an empty text that ends, not what the memory held before (a blank line of an SSH
 * client's went into the logs so, with whatever was there). */
TEST(utf8_clean_of_nothing)
{
	size_t n = 1;
	char *was = malloc(64);
	REQUIRE(was != NULL);
	memset(was, 'x', 64);
	free(was);
	char *c = gj_utf8_clean("", 0, &n);
	REQUIRE(c != NULL);
	CHECK_INT(n, 0);
	CHECK_INT(c[0], 0);
	free(c);
}

/* How often key, each byte XOR 0x55, is in the memory this program can write; freed memory too. */
__attribute__((no_sanitize("address", "undefined"))) static int in_memory(const unsigned char *key, size_t n)
{
	FILE *f = fopen("/proc/self/maps", "r");
	char line[600], perm[8];
	unsigned long a, z;
	int found = 0;
	if (f == NULL)
		return -1;
	while (fgets(line, sizeof line, f) != NULL) {
		if (sscanf(line, "%lx-%lx %7s", &a, &z, perm) != 3 || strncmp(perm, "rw", 2) != 0 ||
		    z - a > (64UL << 20) || strstr(line, "[v") != NULL)
			continue; /* (the sanitizer's shadow is larger) */
		for (const volatile unsigned char *p = (const unsigned char *)a; p + n <= (const unsigned char *)z; p++) {
			size_t i = 0;
			while (i < n && (p[i] ^ 0x55) == key[i])
				i++;
			found += i == n;
		}
	}
	fclose(f);
	return found;
}

/* The sanitizer would overwrite freed memory itself: then nothing could be found there. */
const char *__asan_default_options(void);
const char *__asan_default_options(void)
{
	return "max_free_fill_size=0";
}

/* A buffer of a secret leaves no piece of it behind as it grows, nor when it is freed. (The secret is not
 * at the start of the allocation, where free itself writes.) */
TEST(secret_buf_leaves_nothing)
{
	unsigned char key[24];
	struct buf b = {.secret = true};
	for (size_t i = 0; i < sizeof key; i++)
		key[i] = (unsigned char)(('A' + i * 7 % 26) ^ 0x55);
	CHECK_INT(in_memory(key, sizeof key), 0);
	buf_adds(&b, "................................");
	for (size_t i = 0; i < sizeof key; i++) {
		char c = (char)(key[i] ^ 0x55);
		buf_add(&b, &c, 1);
	}
	CHECK_INT(in_memory(key, sizeof key), 1);
	char *held[40]; /* (so that no allocation can grow where it is) */
	for (int i = 0; i < 40; i++) {
		held[i] = malloc(64);
		buf_adds(&b, "................................................................");
	}
	CHECK(buf_room(&b, 100000) != NULL);
	CHECK_INT(b.len, 56 + 40 * 64);
	CHECK_INT(in_memory(key, sizeof key), 1);
	buf_free(&b);
	CHECK_INT(in_memory(key, sizeof key), 0);
	for (int i = 0; i < 40; i++)
		free(held[i]);
}

/* Nor does a string that is read: not as it grows, not when its document is freed, not when the text turns out
 * to be broken in it or after it. */
TEST(parsed_secret_leaves_nothing)
{
	static const char *const end[] = {"\"}", "", "\\q\"}", "\",}", "\x01"};
	unsigned char key[24];
	for (size_t i = 0; i < sizeof key; i++)
		key[i] = (unsigned char)(('a' + i * 7 % 26) ^ 0x55);
	for (size_t t = 0; t < sizeof end / sizeof end[0]; t++) {
		struct buf b = {.secret = true};
		struct gj *doc = NULL;
		char err[200];
		buf_adds(&b, "{\"a\":\"................................");
		for (size_t i = 0; i < sizeof key; i++) {
			char c = (char)(key[i] ^ 0x55);
			buf_add(&b, &c, 1);
		}
		for (int i = 0; i < 100; i++)
			buf_adds(&b, "........\\n");
		buf_adds(&b, end[t]);
		CHECK_INT(gj_parse(b.p, b.len, &doc, err, sizeof err), t == 0 ? 0 : -1);
		buf_free(&b);
		CHECK_INT(in_memory(key, sizeof key), t == 0);
		gj_free(doc);
		CHECK_INT(in_memory(key, sizeof key), 0);
	}
}

/* strconv.Quote of outside text: C0 80 is two invalid bytes there, not gj_parse's NUL. */
TEST(go_quote_bytes_as_strconv)
{
	struct buf b = {0};
	go_quote_bytes(&b, "a\xc0\x80\"\x01" "\xc3\xa9", 7);
	CHECK_STR(buf_str(&b), "\"a\\xc0\\x80\\\"\\x01\xc3\xa9\"");
	buf_free(&b);
	size_t w;
	CHECK_INT(go_utf8_rune((const unsigned char *)"\xc0\x80", 2, &w), 0xFFFD);
	CHECK_INT(w, 1);
	CHECK_INT(go_utf8_rune((const unsigned char *)"\xe2\x80\xa8", 3, &w), 0x2028);
	CHECK_INT(w, 3);
	go_put_rune(&b, 0x2028);
	go_put_rune(&b, 'x');
	CHECK_STR(buf_str(&b), "\xe2\x80\xa8x");
	buf_free(&b);
}

/* strconv.Atoi with a 32-bit int (the SLC's Go). */
TEST(go_atoi_as_strconv)
{
	static const struct {
		const char *s;
		int ok, v;
	} cases[] = {
		{"0", 1, 0}, {"1", 1, 1}, {"+5", 1, 5}, {"-1", 1, -1}, {"007", 1, 7},
		{"2147483647", 1, 2147483647}, {"-2147483648", 1, -2147483647 - 1},
		{"0000000000000000000000001", 1, 1},
		{"2147483648", 0, 0}, {"-2147483649", 0, 0}, {"99999999999", 0, 0},
		{"", 0, 0}, {"+", 0, 0}, {"-", 0, 0}, {"x", 0, 0}, {"1x", 0, 0}, {" 1", 0, 0},
		{"1 ", 0, 0}, {"1_0", 0, 0}, {"0x10", 0, 0}, {"1\r", 0, 0}, {"++1", 0, 0},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		int v = 12345;
		int rc = go_atoi(cases[i].s, &v);
		if (!CHECK_INT(rc, cases[i].ok ? 0 : -1))
			fprintf(stderr, "  for \"%s\"\n", cases[i].s);
		if (cases[i].ok)
			CHECK_INT(v, cases[i].v);
	}
}
