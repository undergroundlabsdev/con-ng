/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * http: request heads as Go's net/http reads them, ServeMux's path cleaning, form values as
 * url.ParseQuery, the response head with W §2.6's headers, the client's address (ruling R3)
 * and the session cookie as Go's r.Cookie finds it.
 */
#include "t.h"

#include "gojson.h"
#include "http.h"

/* A head as lighttpd forwards one (W §10 backend-head). */
static const char lighttpd_head[] =
	"GET /api/me?q=1 HTTP/1.1\r\n"
	"Host: con-ng.example\r\n"
	"Origin: https://con-ng.example\r\n"
	"Cookie: __Host-con-ng=abc\r\n"
	"Forwarded: for=127.0.0.1\r\n"
	"X-Forwarded-For: 127.0.0.1\r\n"
	"X-Forwarded-Proto: https\r\n"
	"Connection: close\r\n"
	"\r\n";

static int parse(const char *s, struct http_req *r, size_t *hl)
{
	static char buf[4][HTTP_HEADER_MAX * 2];
	static int next;
	char *b = buf[next++ % 4];
	size_t n = strlen(s);
	memcpy(b, s, n + 1);
	size_t dummy;
	return http_parse_head(b, n, r, hl != NULL ? hl : &dummy);
}

TEST(parse_basic)
{
	static struct http_req r;
	char buf[1024];
	size_t n = strlen(lighttpd_head);
	memcpy(buf, lighttpd_head, n);
	memcpy(buf + n, "BODY", 4);
	size_t hl = 0;
	CHECK_INT(http_parse_head(buf, n + 4, &r, &hl), 0);
	CHECK_INT(hl, n);
	CHECK_STR(r.method, "GET");
	CHECK_STR(r.target, "/api/me?q=1");
	CHECK_STR(r.path, "/api/me");
	CHECK_STR(r.query, "q=1");
	CHECK_INT(r.minor, 1);
	CHECK_INT(r.nhdr, 7);
	CHECK_STR(http_get(&r, "host"), "con-ng.example");
	CHECK_STR(http_get(&r, "X-FORWARDED-FOR"), "127.0.0.1");
	CHECK_STR(r.hdr[0].name, "Host");
	CHECK(http_get(&r, "Content-Length") == NULL);
	CHECK(r.body == NULL && r.body_len == 0);

	/* the path decoded once, the target and query as sent; blanks around values dropped;
	 * the first of two headers; LF alone ends a line too */
	CHECK_INT(parse("PUT /port/%33/a%2fb%2541?x=%41&y HTTP/1.0\n"
			"X-A: \t one two \t\n"
			"x-a: second\n"
			"\n", &r, &hl), 0);
	CHECK_STR(r.method, "PUT");
	CHECK_STR(r.target, "/port/%33/a%2fb%2541?x=%41&y");
	CHECK_STR(r.path, "/port/3/a/b%41");
	CHECK_STR(r.query, "x=%41&y");
	CHECK_INT(r.minor, 0);
	CHECK_STR(http_get(&r, "x-a"), "one two");
	CHECK_INT(r.nhdr, 2);

	CHECK_INT(parse("GET / HTTP/1.1\r\nHost: h\r\n\r\n", &r, NULL), 0);
	CHECK_STR(r.query, "");
	CHECK_STR(r.path, "/");
	/* a "?" with nothing after it */
	CHECK_INT(parse("GET /a? HTTP/1.1\r\nHost: h\r\n\r\n", &r, NULL), 0);
	CHECK_STR(r.path, "/a");
	CHECK_STR(r.query, "");
	/* a value that is empty */
	CHECK_INT(parse("GET /a HTTP/1.1\r\nHost: h\r\nX-E:\r\n\r\n", &r, NULL), 0);
	CHECK_STR(http_get(&r, "x-e"), "");
}

/* The head one byte at a time: "more" until its blank line, the buffer untouched meanwhile. */
TEST(parse_split)
{
	static struct http_req r;
	const char *full = lighttpd_head;
	size_t n = strlen(full);
	char buf[1024], copy[1024];
	for (size_t i = 0; i < n; i++) {
		memcpy(buf, full, i);
		memcpy(copy, full, i);
		size_t hl = 0;
		int rc = http_parse_head(buf, i, &r, &hl);
		if (!CHECK_INT(rc, 1)) {
			fprintf(stderr, "  at %zu bytes\n", i);
			break;
		}
		CHECK(memcmp(buf, copy, i) == 0);
	}
	memcpy(buf, full, n);
	size_t hl = 0;
	CHECK_INT(http_parse_head(buf, n, &r, &hl), 0);
	CHECK_INT(hl, n);
	CHECK_STR(r.path, "/api/me");
}

TEST(header_too_big)
{
	static struct http_req r;
	static char big[HTTP_HEADER_MAX * 2];
	/* no blank line within HTTP_HEADER_MAX bytes */
	int n = snprintf(big, sizeof big, "GET / HTTP/1.1\r\nHost: h\r\nX-Big: ");
	memset(big + n, 'a', sizeof big - (size_t)n);
	size_t hl;
	CHECK_INT(http_parse_head(big, HTTP_HEADER_MAX - 1, &r, &hl), 1);
	CHECK_INT(http_parse_head(big, HTTP_HEADER_MAX, &r, &hl), 431);
	CHECK_INT(http_parse_head(big, HTTP_HEADER_MAX + 100, &r, &hl), 431);

	/* a whole head of exactly HTTP_HEADER_MAX bytes is taken, one more is not */
	for (int extra = 0; extra <= 1; extra++) {
		char *b = big;
		size_t want = HTTP_HEADER_MAX + (size_t)extra;
		n = snprintf(b, sizeof big, "GET / HTTP/1.1\r\nHost: h\r\nX-Big: ");
		size_t fill = want - (size_t)n - 4;
		memset(b + n, 'a', fill);
		memcpy(b + n + fill, "\r\n\r\n", 4);
		CHECK_INT(http_parse_head(b, want, &r, &hl), extra ? 431 : 0);
	}

	/* more than HTTP_MAX_HEADERS lines */
	struct buf h = {0};
	buf_adds(&h, "GET / HTTP/1.1\r\nHost: h\r\n");
	for (int i = 1; i < HTTP_MAX_HEADERS; i++)
		buf_addf(&h, "X-%d: v\r\n", i);
	buf_adds(&h, "\r\n");
	CHECK_INT(parse(buf_str(&h), &r, NULL), 0);
	CHECK_INT(r.nhdr, HTTP_MAX_HEADERS);
	h.len -= 2;
	buf_adds(&h, "X-One-Too-Many: v\r\n\r\n");
	CHECK_INT(parse(buf_str(&h), &r, NULL), 431);
	buf_free(&h);
}

TEST(bad_request_line)
{
	static struct http_req r;
	static const char *const bad[] = {
		"GET /x\r\nHost: h\r\n\r\n",              /* no version */
		"GET  /x HTTP/1.1\r\nHost: h\r\n\r\n",    /* an empty target */
		"G@T /x HTTP/1.1\r\nHost: h\r\n\r\n",     /* a method that is not a token */
		" GET /x HTTP/1.1\r\nHost: h\r\n\r\n",    /* an empty method */
		"VERYLONGMETHODNAME / HTTP/1.1\r\nHost: h\r\n\r\n",
		"GET x HTTP/1.1\r\nHost: h\r\n\r\n",      /* not from "/" */
		"GET * HTTP/1.1\r\nHost: h\r\n\r\n",
		"GET http://h/x HTTP/1.1\r\nHost: h\r\n\r\n",
		"GET /x HTTP/1.1x\r\nHost: h\r\n\r\n",    /* a version Go cannot read */
		"GET /x HTTP/1.1 \r\nHost: h\r\n\r\n",
		"GET /x HTTPS/1.1\r\nHost: h\r\n\r\n",
		"GET /x\tHTTP/1.1\r\nHost: h\r\n\r\n",
		"GET /a\x01 HTTP/1.1\r\nHost: h\r\n\r\n", /* a control byte in the target */
		"GET /a\x7f HTTP/1.1\r\nHost: h\r\n\r\n",
		"GET /a%zz HTTP/1.1\r\nHost: h\r\n\r\n",  /* a bad escape */
		"GET /a%4 HTTP/1.1\r\nHost: h\r\n\r\n",
		"GET /a%00b HTTP/1.1\r\nHost: h\r\n\r\n", /* a NUL in the path */
		"GET /x HTTP/1.1\r\nHost h\r\n\r\n",      /* no colon */
		"GET /x HTTP/1.1\r\nHost: h\r\nBad Name: v\r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: h\r\nName : v\r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: h\r\n: v\r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: h\r\nX: a\x01b\r\n\r\n", /* a control byte in a value */
		"GET /x HTTP/1.1\r\nHost: h\r\nX: a\rb\r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: h\r\nX: a\r\n folded\r\n\r\n",
		"GET /x HTTP/1.1\r\n\r\n",                 /* HTTP/1.1 without Host */
		"GET /x HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
		"\r\nGET /x HTTP/1.1\r\nHost: h\r\n\r\n", /* an empty request line */
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		if (!CHECK_INT(parse(bad[i], &r, NULL), 400))
			fprintf(stderr, "  case %zu\n", i);

	/* HTTP/1.0 needs no Host */
	CHECK_INT(parse("GET /x HTTP/1.0\r\n\r\n", &r, NULL), 0);
	/* a request line that is wrong is answered before the head ends */
	CHECK_INT(parse("GET /x FOO\r\n", &r, NULL), 400);
	CHECK_INT(parse("GET /x HTTP/1.1\r\n", &r, NULL), 1);
}

TEST(http2_preface)
{
	static struct http_req r;
	CHECK_INT(parse("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &r, NULL), 505);
	CHECK_INT(parse("PRI * HTTP/2.0\r\n", &r, NULL), 505);
	CHECK_INT(parse("GET / HTTP/2.0\r\nHost: h\r\n\r\n", &r, NULL), 505);
	CHECK_INT(parse("GET / HTTP/0.9\r\nHost: h\r\n\r\n", &r, NULL), 505);
	CHECK_INT(parse("GET / HTTP/3.1\r\n", &r, NULL), 505);
	CHECK_INT(parse("GET / HTTP/1.9\r\nHost: h\r\n\r\n", &r, NULL), 0);
	CHECK_INT(r.minor, 9);
}

TEST(clean_paths)
{
	static const struct {
		const char *in, *out;
	} t[] = {
		{"//api/me", "/api/me"},
		{"/api/../api/me", "/api/me"},
		{"/api/./me", "/api/me"},
		{"/static/", "/static/"},
		{"/a/b/", "/a/b/"},
		{"/", "/"},
		{"", "/"},
		{"a/b", "/a/b"},
		{"/a//b/", "/a/b/"},
		{"/a/b/../", "/a/"},
		{"/a/b/..", "/a"},
		{"/..", "/"},
		{"/../x/", "/x/"},
		{"/a/./", "/a/"},
		{"/.", "/"},
		{"/./", "/"},
		{"/a/..b/c", "/a/..b/c"},
		{"/a/%2e%2e/b", "/a/%2e%2e/b"},
		{"/api/me", "/api/me"},
		{"/port/3", "/port/3"},
		{"///", "/"},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		char out[64];
		bool changed = http_clean(t[i].in, out, sizeof out);
		CHECK_STR(out, t[i].out);
		if (!CHECK_INT(changed, strcmp(t[i].in, t[i].out) != 0))
			fprintf(stderr, "  case %s\n", t[i].in);
	}
	char small[4];
	CHECK(http_clean("/abcdef", small, sizeof small));
	CHECK_STR(small, "");
}

TEST(form_values)
{
	const char *body = "a=1&name=b%20c+d";
	char out[64];
	CHECK_INT(http_form(body, strlen(body), "name", out, sizeof out), 5);
	CHECK_STR(out, "b c d");
	CHECK_INT(http_form(body, strlen(body), "a", out, sizeof out), 1);
	CHECK_STR(out, "1");
	CHECK_INT(http_form(body, strlen(body), "nope", out, sizeof out), -1);
	CHECK_STR(out, "");
	/* only len bytes are read */
	CHECK_INT(http_form(body, 3, "a", out, sizeof out), 1);
	CHECK_INT(http_form(body, 3, "name", out, sizeof out), -1);
	/* a pair holding ";" or a bad escape is skipped; the first value wins */
	const char *b2 = "x;y=1&x=2&k=%zz&k=ok&k=later&na%6De=v&e=&f&=nokey&&p=a%3Db";
	CHECK_INT(http_form(b2, strlen(b2), "x", out, sizeof out), 1);
	CHECK_STR(out, "2");
	CHECK_INT(http_form(b2, strlen(b2), "x;y", out, sizeof out), -1);
	CHECK_INT(http_form(b2, strlen(b2), "k", out, sizeof out), 2);
	CHECK_STR(out, "ok");
	CHECK_INT(http_form(b2, strlen(b2), "name", out, sizeof out), 1);
	CHECK_STR(out, "v");
	CHECK_INT(http_form(b2, strlen(b2), "e", out, sizeof out), 0);
	CHECK_STR(out, "");
	CHECK_INT(http_form(b2, strlen(b2), "f", out, sizeof out), 0);
	CHECK_INT(http_form(b2, strlen(b2), "", out, sizeof out), 5);
	CHECK_STR(out, "nokey");
	CHECK_INT(http_form(b2, strlen(b2), "p", out, sizeof out), 3);
	CHECK_STR(out, "a=b");
	/* cut to fit, the whole length told */
	char small[3];
	CHECK_INT(http_form(body, strlen(body), "name", small, sizeof small), 5);
	CHECK_STR(small, "b ");
}

#define CSP "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; " \
	    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n"

TEST(head_common_headers)
{
	struct buf b = {0};
	http_head(&b, 200, "/api/me", "application/json", 3, NULL);
	CHECK_STR(buf_str(&b), "HTTP/1.1 200 OK\r\n" CSP
		  "X-Content-Type-Options: nosniff\r\n"
		  "Referrer-Policy: same-origin\r\n" HTTP_GUARD_HEADERS
		  "Cache-Control: no-store\r\n"
		  "Content-Type: application/json\r\n"
		  "Content-Length: 3\r\n"
		  "Connection: close\r\n"
		  "\r\n");
	buf_free(&b);

	http_head(&b, 404, "/static/x.js", NULL, 0, "Set-Cookie: a=b\r\nX-B: c\r\n");
	CHECK_STR(buf_str(&b), "HTTP/1.1 404 Not Found\r\n" CSP
		  "X-Content-Type-Options: nosniff\r\n"
		  "Referrer-Policy: same-origin\r\n" HTTP_GUARD_HEADERS
		  "Content-Length: 0\r\n"
		  "Connection: close\r\n"
		  "Set-Cookie: a=b\r\nX-B: c\r\n"
		  "\r\n");
	buf_free(&b);

	/* "/static" and NULL are not under /static/ */
	http_head(&b, 413, "/static", NULL, 0, NULL);
	CHECK(strstr(buf_str(&b), "Cache-Control: no-store\r\n") != NULL);
	CHECK(strncmp(buf_str(&b), "HTTP/1.1 413 Request Entity Too Large\r\n", 39) == 0);
	buf_free(&b);
	http_head(&b, 431, NULL, NULL, 0, NULL);
	CHECK(strstr(buf_str(&b), "Cache-Control: no-store\r\n") != NULL);
	buf_free(&b);

	CHECK_STR(http_status_text(303), "See Other");
	CHECK_STR(http_status_text(307), "Temporary Redirect");
	CHECK_STR(http_status_text(411), "Length Required");
	CHECK_STR(http_status_text(429), "Too Many Requests");
	CHECK_STR(http_status_text(431), "Request Header Fields Too Large");
	CHECK_STR(http_status_text(505), "HTTP Version Not Supported");
	CHECK_STR(http_status_text(299), "");
}

/* Ruling R3 (controller's C-3): the last element of X-Forwarded-For. */
TEST(forwarded_for)
{
	static const struct {
		const char *head, *want;
	} t[] = {
		{"X-Forwarded-For: 127.0.0.1\r\n", "127.0.0.1"},
		{"X-Forwarded-For: 192.0.2.99, 127.0.0.1\r\n", "127.0.0.1"},
		{"X-Forwarded-For: 192.0.2.1, 192.0.2.2,\t198.51.100.7 \r\n", "198.51.100.7"},
		{"X-Forwarded-For: ::1\r\n", "::1"},
		{"X-Forwarded-For: 192.0.2.9, 2001:db8::7\r\n", "2001:db8::7"},
		{"X-Forwarded-For: ::ffff:192.0.2.5\r\n", "192.0.2.5"},
		{"X-Forwarded-For: ::FFFF:192.0.2.5\r\n", "192.0.2.5"},
		{"X-Forwarded-For: 1.2.3.4,::ffff:10.0.0.1\r\n", "10.0.0.1"},
		{"X-Forwarded-For: fe80::1%eth0\r\n", "fe80::1%eth0"},
		{"", "-"},
		{"X-Forwarded-For:\r\n", "-"},
		{"X-Forwarded-For: 1.2.3.4, \r\n", "-"},
		{"X-Forwarded-For: 1.2.3.4, evil\r\n", "-"},
		{"X-Forwarded-For: 1.2.3.4, 1.2.3.4.5\r\n", "-"},
		{"X-Forwarded-For: <script>\r\n", "-"},
		/* two headers (lighttpd sends one): the last one's last element */
		{"X-Forwarded-For: 192.0.2.1\r\nX-Forwarded-For: 192.0.2.2, 10.1.1.1\r\n", "10.1.1.1"},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		static struct http_req r;
		char head[512];
		snprintf(head, sizeof head, "GET / HTTP/1.1\r\nHost: h\r\n%s\r\n", t[i].head);
		REQUIRE(parse(head, &r, NULL) == 0);
		char addr[64];
		http_forwarded_for(&r, addr, sizeof addr);
		if (!CHECK_STR(addr, t[i].want))
			fprintf(stderr, "  case %zu\n", i);
	}
	/* too long for out */
	static struct http_req r;
	REQUIRE(parse("GET / HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 2001:db8::7\r\n\r\n", &r,
		      NULL) == 0);
	char small[6];
	http_forwarded_for(&r, small, sizeof small);
	CHECK_STR(small, "-");
}

TEST(cookie_as_go)
{
	static const struct {
		const char *head, *want;
	} t[] = {
		{"Cookie: __Host-con-ng=abc\r\n", "abc"},
		{"Cookie: a=1; __Host-con-ng=abc; b=2\r\n", "abc"},
		{"Cookie: a=1;__Host-con-ng=\"abc\"\r\n", "abc"},
		{"Cookie: __host-con-ng=abc\r\n", NULL},
		{"Cookie: __Host-con-ng=a\\bc; __Host-con-ng=good\r\n", "good"},
		{"Cookie: x=1\r\nCookie: __Host-con-ng=second\r\n", "second"},
		{"Cookie: __Host-con-ng=first; __Host-con-ng=second\r\n", "first"},
		{"Cookie: __Host-con-ng=\r\n", ""},
		{"", NULL},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		static struct http_req r;
		char head[512];
		snprintf(head, sizeof head, "GET / HTTP/1.1\r\nHost: h\r\n%s\r\n", t[i].head);
		REQUIRE(parse(head, &r, NULL) == 0);
		char v[128];
		bool ok = http_cookie(&r, "__Host-con-ng", v, sizeof v);
		if (!CHECK_STR(ok ? v : NULL, t[i].want))
			fprintf(stderr, "  case %zu\n", i);
	}
	static struct http_req r;
	REQUIRE(parse("GET / HTTP/1.1\r\nHost: h\r\nCookie: __Host-con-ng=abcdef\r\n\r\n", &r,
		      NULL) == 0);
	char small[4];
	CHECK(!http_cookie(&r, "__Host-con-ng", small, sizeof small));
}

TEST(escaped_path_as_go)
{
	struct buf b = {0};
	http_escaped_path(&b, "/port/%33", 9, "/port/3");
	CHECK_STR(buf_str(&b), "/port/%33");
	buf_free(&b);
	/* not a valid encoding (a quote, a byte over 0x7f): the path escaped again */
	const char raw[] = "/a\"b/\xc3\xa9%41";
	http_escaped_path(&b, raw, strlen(raw), "/a\"b/\xc3\xa9" "A");
	CHECK_STR(buf_str(&b), "/a%22b/%C3%A9A");
	buf_free(&b);
	/* what Go keeps in a path */
	const char keep[] = "/a-_.~!$&'()*+,;=:@[]/x";
	http_escaped_path(&b, keep, strlen(keep), keep);
	CHECK_STR(buf_str(&b), keep);
	buf_free(&b);
	http_escaped_path(&b, "/a<b", 4, "/a<b");
	CHECK_STR(buf_str(&b), "/a%3Cb");
	buf_free(&b);

	char out[16];
	CHECK_INT(http_path_unescape("a%2Fb+c", 7, out), 0);
	CHECK_STR(out, "a/b+c");
	CHECK_INT(http_path_unescape("a%zz", 4, out), -1);
	CHECK_STR(out, "a%zz");
}
