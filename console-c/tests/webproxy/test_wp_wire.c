/* SPDX-License-Identifier: GPL-2.0-only */
/* wire: lines, sockets beside them, and what a device's words are turned into. */
#include "t.h"

#include <errno.h>
#include <sys/socket.h>

#include "wire.h"

static void two(int s[2], int type)
{
	REQUIRE(socketpair(AF_UNIX, type | SOCK_NONBLOCK, 0, s) == 0);
}

TEST(lines_in_pieces)
{
	int s[2];
	struct lines l = { .most = 4096 };
	size_t n;
	two(s, SOCK_STREAM);
	CHECK_INT(lines_read(&l, s[0]), 0);
	CHECK(write(s[1], "{\"a\"", 4) == 4);
	CHECK_INT(lines_read(&l, s[0]), 1);
	CHECK(!lines_next(&l, &n));
	CHECK(write(s[1], ":1}\nzwei\n\ndr", 12) == 12);
	CHECK_INT(lines_read(&l, s[0]), 1);
	CHECK_STR(lines_next(&l, &n), "{\"a\":1}");
	CHECK_INT(n, 7);
	CHECK_STR(lines_next(&l, &n), "zwei");
	CHECK_STR(lines_next(&l, &n), "");
	CHECK(!lines_next(&l, &n));
	CHECK(write(s[1], "ei\n", 3) == 3);
	CHECK_INT(lines_read(&l, s[0]), 1);
	CHECK_STR(lines_next(&l, &n), "drei");
	/* what was used is not left in the memory */
	CHECK(!lines_next(&l, &n));
	CHECK(!memmem(l.p, l.cap, "ei", 2) && !memmem(l.p, l.cap, "\"a\"", 3));
	close(s[1]);
	CHECK_INT(lines_read(&l, s[0]), -1);
	lines_free(&l);
}

TEST(a_line_too_long)
{
	int s[2], r = 0;
	struct lines l = { .most = 3000 };
	char big[4000];
	memset(big, 'x', sizeof big);
	two(s, SOCK_STREAM);
	CHECK(write(s[1], big, sizeof big) == (ssize_t)sizeof big);
	for (int i = 0; i < 10 && (r = lines_read(&l, s[0])) == 1; i++)
		;
	CHECK_INT(r, -1);
	lines_free(&l);
}

TEST(with_descriptors)
{
	int s[2], p[2], q[2], got[2];
	char b[16];
	two(s, SOCK_SEQPACKET);
	REQUIRE(pipe(p) == 0 && pipe(q) == 0);
	CHECK_INT(send_with(s[0], "abc", 3, p[1], q[1]), 0);
	CHECK_INT(send_with(s[0], "de", 2, p[1], -1), 0);
	CHECK_INT(send_with(s[0], "f", 1, -1, -1), 0);
	CHECK_INT(recv_with(s[1], b, sizeof b, got), 3);
	CHECK(got[0] >= 0 && got[1] >= 0 && write(got[0], "1", 1) == 1 && write(got[1], "2", 1) == 1);
	CHECK(read(p[0], b, 9) == 1 && b[0] == '1' && read(q[0], b, 9) == 1 && b[0] == '2');
	CHECK_INT(recv_with(s[1], b, sizeof b, got), 2);
	CHECK(got[0] >= 0 && got[1] == -1);
	CHECK_INT(recv_with(s[1], b, sizeof b, got), 1);
	CHECK(got[0] == -1 && got[1] == -1);
	CHECK(recv_with(s[1], b, sizeof b, got) == -1 && errno == EAGAIN);
	close(s[0]);
	CHECK_INT(recv_with(s[1], b, sizeof b, got), 0);
}

TEST(members)
{
	static const char line[] = "{\"op\":\"x\",\"n\":103,\"t\":true,\"long\":\"0123456789\",\"f\":1.5}";
	static const char *const all[] = { "op", "n", "t", "long", "f", NULL }, *const some[] = { "op", "n", NULL };
	struct gj *o = NULL;
	char err[64], t[8];
	int n = 0;
	REQUIRE(gj_parse(line, strlen(line), &o, err, sizeof err) == 0);
	CHECK(text_of(o, "op", t, sizeof t));
	CHECK_STR(t, "x");
	CHECK(text_of(o, "none", t, sizeof t));
	CHECK_STR(t, "");
	CHECK(!text_of(o, "n", t, sizeof t) && !text_of(o, "long", t, sizeof t));
	CHECK(number_of(o, "n", 1, 9999, &n));
	CHECK_INT(n, 103);
	CHECK(!number_of(o, "n", 1, 102, &n) && !number_of(o, "f", 0, 9, &n) && !number_of(o, "op", 0, 9, &n) && !number_of(o, "none", 0, 9, &n));
	CHECK(only(o, all) && !only(o, some));
	gj_wipe(o);
}

TEST(a_devices_words)
{
	struct buf b = { 0 };
	add_text(&b, "x", "a\nb\"c\x1b[2J\\\x7f</script>\xff");
	CHECK(b.p && !strchr(b.p, '\n') && !strchr(b.p, 0x1b) && !strchr(b.p, 0x7f) && strstr(b.p, "a?b\\\"c?[2J\\\\?"));
	buf_free(&b);
}

/* Anything at all, in any pieces: lines come whole or not at all, and the parser stands it. (With the
 * sanitizers of make check; a fixed row of numbers, so that a failure comes again.) */
TEST(rubbish)
{
	uint32_t r = 2463534242u;
	static const char some[] = "{}[]\",:\\ntruefalse0123456789.-eE\n\n\n opsystemlist";
	for (int round = 0; round < 3000; round++) {
		int s[2];
		struct lines l = { .most = 512 };
		char b[1200];
		two(s, SOCK_STREAM);
		size_t len = 0;
		for (; len < sizeof b; len++) {
			r ^= r << 13, r ^= r >> 17, r ^= r << 5;
			b[len] = r % 8 ? some[(r >> 8) % (sizeof some - 1)] : (char)(r >> 16);
			if (r % 1000 == 7)
				break;
		}
		CHECK(write(s[1], b, len) == (ssize_t)len);
		close(s[1]);
		while (lines_read(&l, s[0]) >= 0) {
			char *line;
			size_t n;
			while ((line = lines_next(&l, &n))) {
				struct gj *o = NULL;
				char err[64], t[16];
				int k;
				if (gj_parse(line, n, &o, err, sizeof err) == 0 && o->type == GJ_OBJECT) {
					text_of(o, "op", t, sizeof t);
					number_of(o, "n", 0, 99, &k);
				}
				gj_wipe(o);
			}
		}
		lines_free(&l);
		close(s[0]);
	}
}
