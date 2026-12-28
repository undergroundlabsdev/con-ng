/* SPDX-License-Identifier: GPL-2.0-only */
/* The iLO 4 session's readers by themselves: HTTP answers and WebSocket frames, their limits, and
 * what a hostile iLO may try with them. */
#include "il.h"

static ilo4http_parser H;

/* -1 refused, 0 more is needed, else the status; the same in one piece and byte by byte. */
static int http(const char *s, size_t n)
{
	int r[2];
	for (int one = 0; one < 2; one++) {
		ilo4http_init(&H);
		for (size_t i = 0; i < n && !H.done && !H.error; i += one ? 1 : n)
			ilo4http_feed(&H, (const uint8_t *)s + i, one ? 1 : n);
		r[one] = H.error ? -1 : H.done ? H.status : 0;
	}
	CHECK_INT(r[0], r[1]);
	return r[0];
}
#define HTTP(s) http(s, strlen(s))
#define CH "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"

TEST(answers_taken)
{
	CHECK_INT(HTTP("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"), 200);
	CHECK(H.body_len == 2 && memcmp(H.body, "ab", 2) == 0 && !H.close);
	CHECK_INT(HTTP("HTTP/1.1 200\r\ncontent-length:0\r\nconnection:\tClose\r\n\r\n"), 200);
	CHECK(H.close);
	CHECK_INT(HTTP("HTTP/1.0 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab"), 200);
	CHECK(H.close);
	CHECK_INT(HTTP(CH "2\r\nab\r\nA;q=1\r\n0123456789\r\n000\r\nX: y\r\n\r\n"), 200);
	CHECK(H.body_len == 12 && memcmp(H.body, "ab0123456789", 12) == 0);
	CHECK_INT(HTTP("HTTP/1.1 101 X\r\nA: b\r\n\r\nmore"), 101);
	CHECK_INT(HTTP("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab"), 0);
	ilo4http_eof(&H);
	CHECK(!H.done);
	CHECK_INT(HTTP("HTTP/1.1 200 OK\r\n\r\nab"), 0);
	ilo4http_eof(&H);
	CHECK(H.done && H.body_len == 2 && H.close);
	/* it takes nothing of what comes behind */
	ilo4http_init(&H);
	CHECK_INT(ilo4http_feed(&H, (const uint8_t *)"HTTP/1.1 101 X\r\n\r\n\x82\x01P", 21), 18);
}

TEST(answers_refused)
{
	static const char *const bad[] = {
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 16385\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2x\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
		"HTTP/1.1 200 OK\r\nno colon\r\n\r\n", "HTTP/1.1 200 OK\r\n: x\r\n\r\n", "HTTP/1.1 2x0 OK\r\n\r\n",
		"HTTP/2 200 OK\r\n\r\n", "SSH-2.0-x\r\n\r\n", "HTTP/1.1 100 Continue\r\n\r\n",
		CH "4001\r\n", CH "ffffffffffffffff\r\n", CH "10000000000000002\r\n", CH "\r\n", CH "g\r\n", CH "-1\r\n",
		CH "2\r\nabc\r\n", CH "2\n", CH "00000000000000000000000000000000000000002\r\n"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		if (!CHECK_INT(HTTP(bad[i]), -1))
			fprintf(stderr, "  %s\n", bad[i]);
}

TEST(answers_too_long)
{
	static char b[60000];
	/* the headers: 8 KB and no more */
	int n = snprintf(b, sizeof b, "HTTP/1.1 200 OK\r\nX: ");
	memset(b + n, 'x', 30000);
	CHECK_INT(http(b, 30000), -1);
	CHECK(H.hdr_len <= ILO4HTTP_HDR_MAX);
	/* the chunks together: 16 KB and no more */
	n = snprintf(b, sizeof b, CH);
	for (int i = 0; i < 5; i++) {
		n += snprintf(b + n, 10, "1000\r\n");
		memset(b + n, 'x', 4096);
		n += 4096;
		n += snprintf(b + n, 10, "\r\n");
	}
	CHECK_INT(http(b, (size_t)n), -1);
	CHECK(H.body_len <= ILO4HTTP_BODY_MAX && H.status == 200);
	/* a body to the end of the connection */
	n = snprintf(b, sizeof b, "HTTP/1.1 200 OK\r\n\r\n");
	memset(b + n, 'x', 20000);
	CHECK_INT(http(b, 20000), -1);
	/* a trailer */
	n = snprintf(b, sizeof b, CH "0\r\n");
	memset(b + n, 'x', 1000);
	CHECK_INT(http(b, 1000), -1);
}

TEST(json_members)
{
	static const struct {
		const char *body;
		bool ok, twice;
	} t[] = {{"{\"k\":1}", true, false}, {"{\"K\":1,\"k\":2}", true, false}, {"{\"k\":1,\"\\u006b\":2}", true, true},
		 {"{\"a\":\"\n\",\"k\":1}", false, false}, {"{\"k\":1},", false, false}, {"\"k\"", false, false}, {"", false, false}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		bool twice = false;
		ilo4http_init(&H);
		H.body_len = strlen(t[i].body);
		memcpy(H.body, t[i].body, H.body_len);
		struct gj *o = ilo4http_json(&H);
		CHECK_INT(o != NULL, t[i].ok);
		if (o != NULL) {
			const struct gj *m = ilo4_member(o, "k", &twice);
			CHECK(m != NULL && m->type == GJ_NUMBER);
			CHECK_INT(twice, t[i].twice);
			CHECK(ilo4_member(o, "none", &twice) == NULL);
		}
		gj_free(o);
	}
	/* deep nesting does not use up the stack */
	ilo4http_init(&H);
	memset(H.body, '[', sizeof H.body);
	H.body_len = sizeof H.body;
	CHECK(ilo4http_json(&H) == NULL);
}

/* The data of all frames, "P" before a ping's, "C" for a close, "!" at an error. */
static const char *frames(const void *d, size_t n)
{
	static char out[2][3000];
	for (int one = 0; one < 2; one++) {
		ilo4ws_parser w;
		size_t o = 0, i = 0;
		ilo4ws_init(&w);
		while (i < n) {
			uint8_t b[512];
			size_t len = 0;
			int kind = 0;
			size_t c = ilo4ws_feed(&w, (const uint8_t *)d + i, one ? 1 : n - i, &kind, b, sizeof b, &len);
			if (c == (size_t)-1) {
				out[one][o++] = '!';
				break;
			}
			if (!CHECK(c > 0 && c <= n - i && len <= sizeof b))
				break;
			i += c;
			if (kind == ILO4WS_PING)
				out[one][o++] = 'P';
			if (kind == ILO4WS_CLOSE)
				out[one][o++] = 'C';
			memcpy(out[one] + o, b, len);
			o += len;
		}
		out[one][o] = '\0';
	}
	CHECK_STR(out[0], out[1]);
	return out[0];
}
#define FRAMES(s) frames(s, sizeof s - 1)

TEST(frames_taken)
{
	CHECK_STR(FRAMES("\x82\x02" "ab" "\x82\x00" "\x02\x01" "c" "\x89\x02" "hi" "\x8a\x01" "x" "\x00\x00" "\x80\x01" "d" "\x88\x00"),
		  "abcPhidC");
	static char b[1100] = "\x82\x7e\x04";
	memset(b + 4, 'z', 1024);
	memcpy(b + 1028, "\x82\x01" "e", 3);
	const char *r = frames(b, 1031);
	CHECK(strlen(r) == 1025 && r[1023] == 'z' && r[1024] == 'e');
	/* a length that nobody sends: only counted */
	CHECK_STR(FRAMES("\x82\x7f\x7f\xff\xff\xff\xff\xff\xff\xff" "ab"), "ab");
}

TEST(frames_refused)
{
	CHECK_STR(FRAMES("\x82\x81" "1234a"), "!");             /* masked */
	CHECK_STR(FRAMES("\xc2\x01" "a"), "!");                 /* a reserved bit */
	CHECK_STR(FRAMES("\x81\x01" "a"), "!");                 /* text */
	CHECK_STR(FRAMES("\x83\x00"), "!");                     /* no such opcodes */
	CHECK_STR(FRAMES("\x8b\x00"), "!");
	CHECK_STR(FRAMES("\x80\x01" "a"), "!");                 /* goes on with nothing */
	CHECK_STR(FRAMES("\x02\x01" "a" "\x82\x01" "b"), "a!"); /* a new one inside another */
	CHECK_STR(FRAMES("\x09\x00"), "!");                     /* a ping in pieces */
	CHECK_STR(FRAMES("\x89\x7e\x00\x7e"), "!");             /* a ping too long */
	CHECK_STR(FRAMES("\x82\x7e\x00\x01" "a"), "!");         /* a length in too many bytes */
	CHECK_STR(FRAMES("\x82\x7f\x00\x00\x00\x00\x00\x00\xff\xff"), "!");
	CHECK_STR(FRAMES("\x82\x7f\x80\x00\x00\x00\x00\x00\x00\x00"), "!");
}
