/* SPDX-License-Identifier: GPL-2.0-only */
/* yamux: the accepting side against the bytes a Go client sent (fixtures/mship/yamux.bin),
 * the limits, and bytes at random. */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include "yamux.h"

struct owner {
	struct ymx_stream *st;
	struct buf got;
	bool hold, eof, gone, wrote;
};

struct side {
	struct owner o[64];
	int n;
	bool hold;
};

static void on(struct ymx_stream *st, int what, void *arg)
{
	struct owner *o = arg;
	size_t n;
	bool eof;
	if (what & YMX_WRITE)
		o->wrote = true;
	if (what & YMX_GONE) {
		o->gone = true;
		o->st = NULL;
		ymx_close(st);
		return;
	}
	const char *p = ymx_peek(st, &n, &eof);
	if (o->hold)
		return;
	buf_add(&o->got, p, n);
	ymx_consume(st, n);
	if (eof) {
		o->eof = true;
		o->st = NULL;
		ymx_close(st);
	}
}

static void accepted(struct ymx_stream *st, void *arg)
{
	struct side *s = arg;
	struct owner *o = &s->o[s->n++ % 64];
	memset(o, 0, sizeof *o);
	o->st = st;
	o->hold = s->hold;
	ymx_owner(st, on, o);
}

static void done(struct ymx *y, struct side *s)
{
	ymx_free(y);
	for (int i = 0; i < 64; i++)
		buf_free(&s->o[i].got);
}

static void f(unsigned char h[12], int type, int flags, uint32_t id, uint32_t len)
{
	const unsigned char x[12] = {0, (unsigned char)type, 0, (unsigned char)flags, 0, 0, (unsigned char)(id >> 8),
				     (unsigned char)id, (unsigned char)(len >> 24), (unsigned char)(len >> 16),
				     (unsigned char)(len >> 8), (unsigned char)len};
	memcpy(h, x, 12);
}

/* The next frame sent, taken off: "TYPE FLAGS ID LEN", its data skipped. */
static const char *sent(struct ymx *y)
{
	static char out[80];
	size_t n;
	const unsigned char *p = (const unsigned char *)ymx_out(y, &n);
	if (n < 12)
		return "";
	unsigned len = (unsigned)p[8] << 24 | (unsigned)p[9] << 16 | (unsigned)p[10] << 8 | p[11];
	snprintf(out, sizeof out, "%d %d %d %u", p[1], p[3], p[6] << 8 | p[7], len);
	ymx_sent(y, 12 + (p[1] == 0 ? len : 0));
	return out;
}

static int give(struct ymx *y, int type, int flags, uint32_t id, uint32_t len, const char *data)
{
	unsigned char h[12];
	f(h, type, flags, id, len);
	int rc = ymx_input(y, h, 12, 0);
	return data != NULL && rc == 0 ? ymx_input(y, data, len, 0) : rc;
}

TEST(what_go_sent)
{
	size_t n;
	char *b = slurp(fixture("yamux.bin"), &n);
	REQUIRE(b != NULL);
	static const size_t steps[] = {1, 7, 4096, 1 << 20};
	for (int k = 0; k < 4; k++) {
		static struct side s;
		memset(&s, 0, sizeof s);
		struct ymx *y = ymx_new(accepted, &s);
		for (size_t i = 0; i < n; i += steps[k])
			REQUIRE(ymx_input(y, b + i, n - i < steps[k] ? n - i : steps[k], 0) == 0);
		CHECK_INT(s.n, 2);
		CHECK_INT(s.o[0].got.len, 307200);
		bool same = true;
		for (size_t i = 0; i < s.o[0].got.len; i++)
			same = same && s.o[0].got.p[i] == "0123456789abcdef"[i % 16];
		CHECK(same && s.o[0].eof && s.o[1].eof);
		CHECK_STR(buf_str(&s.o[1].got), "second\n");
		CHECK_INT(ymx_streams(y), 0);
		CHECK_STR(sent(y), "1 2 1 0");
		done(y, &s);
	}
	free(b);
}

TEST(windows)
{
	static struct side s;
	memset(&s, 0, sizeof s);
	s.hold = true;
	struct ymx *y = ymx_new(accepted, &s);
	static char big[YMX_WINDOW + 1];
	CHECK_INT(give(y, 1, 1, 1, 0, NULL), 0);
	CHECK_STR(sent(y), "1 2 1 0");
	CHECK_INT(give(y, 0, 0, 1, YMX_WINDOW, big), 0);
	CHECK_STR(sent(y), "");
	ymx_consume(s.o[0].st, YMX_WINDOW / 2);
	CHECK_STR(sent(y), "1 0 1 131072");
	/* what may be sent: the peer's window, and YMX_OUT_ROOM waiting */
	CHECK_INT(ymx_room(s.o[0].st), YMX_WINDOW);
	CHECK_INT(ymx_write(s.o[0].st, big, 100000), 0);
	CHECK_INT(ymx_room(s.o[0].st), 0);
	CHECK_INT(ymx_write(s.o[0].st, big, 1), -1);
	CHECK(!s.o[0].wrote);
	CHECK_STR(sent(y), "0 0 1 100000");
	CHECK(s.o[0].wrote);
	CHECK_INT(ymx_write(s.o[0].st, big, 162144), 0);
	sent(y);
	s.o[0].wrote = false;
	CHECK_INT(ymx_write(s.o[0].st, big, 1), -1);
	CHECK_INT(give(y, 1, 0, 1, 5, NULL), 0);
	CHECK(s.o[0].wrote);
	CHECK_INT(ymx_room(s.o[0].st), 5);
	/* one byte past the window */
	CHECK_INT(give(y, 0, 0, 1, 131073, NULL), -1);
	CHECK_STR(ymx_error(y), "more data than the window");
	done(y, &s);
}

TEST(limits)
{
	static struct side s;
	static char big[YMX_WINDOW];
	memset(&s, 0, sizeof s);
	s.hold = true;
	struct ymx *y = ymx_new(accepted, &s);
	for (int i = 0; i < 5; i++) {
		CHECK_INT(give(y, 1, 1, (uint32_t)(2 * i + 1), 0, NULL), 0);
		sent(y);
		CHECK_INT(give(y, 0, 0, (uint32_t)(2 * i + 1), YMX_WINDOW, big), 0);
	}
	CHECK(!s.o[3].gone && s.o[4].gone); /* 1 MiB held: the fifth is reset */
	CHECK_STR(sent(y), "1 8 9 0");
	done(y, &s);
	memset(&s, 0, sizeof s);
	y = ymx_new(accepted, &s);
	for (int i = 0; i < YMX_STREAMS; i++)
		CHECK_INT(give(y, 1, 1, (uint32_t)(2 * i + 1), 0, NULL), 0);
	for (int i = 0; i < YMX_STREAMS; i++)
		CHECK(strncmp(sent(y), "1 2 ", 4) == 0);
	CHECK_INT(give(y, 1, 1, 201, 0, NULL), 0);
	CHECK_STR(sent(y), "1 8 201 0");
	CHECK_INT(give(y, 0, 0, 201, 3, "abc"), 0); /* data for a stream that is not */
	CHECK_INT(s.n, YMX_STREAMS);
	done(y, &s);
	static const struct {
		int type, flags;
		uint32_t id, len;
		const char *why;
	} bad[] = {{1, 1, 2, 0, "a stream opened with a wrong number"}, {1, 1, 1, 0, "a stream opened with a wrong number"},
		   {4, 0, 0, 0, "a frame of an unknown type"}, {3, 0, 0, 1, "mothership ended the link: a protocol error"},
		   {1, 0, 1, UINT32_MAX, "a window past its limit"}};
	for (int i = 0; i < 5; i++) {
		memset(&s, 0, sizeof s);
		y = ymx_new(accepted, &s);
		CHECK_INT(give(y, 1, 1, 1, 0, NULL), 0);
		CHECK_INT(give(y, bad[i].type, bad[i].flags, bad[i].id, bad[i].len, NULL), -1);
		CHECK_STR(ymx_error(y), bad[i].why);
		done(y, &s);
		CHECK(s.o[0].gone);
	}
}

/* All sessions together hold YMX_TOTAL_MAX: many motherships cannot fill the unit's memory. */
TEST(the_total)
{
	static struct side s[4];
	static char big[YMX_WINDOW];
	struct ymx *y[4];
	memset(s, 0, sizeof s);
	for (int k = 0; k < 4; k++) {
		s[k].hold = true;
		y[k] = ymx_new(accepted, &s[k]);
	}
	for (int k = 0; k < 3; k++)
		for (int i = 0; i < 4; i++) {
			CHECK_INT(give(y[k], 1, 1, (uint32_t)(2 * i + 1), 0, NULL), 0);
			CHECK_INT(give(y[k], 0, 0, (uint32_t)(2 * i + 1), YMX_WINDOW, big), 0);
		}
	CHECK_INT(YMX_TOTAL_MAX, 2 << 20);
	CHECK(!s[0].o[3].gone && !s[1].o[3].gone); /* 2 MiB held */
	CHECK(s[2].o[0].gone && s[2].o[3].gone);
	done(y[0], &s[0]); /* what a session held is free again at its end */
	CHECK_INT(give(y[3], 1, 1, 1, 0, NULL), 0);
	CHECK_INT(give(y[3], 0, 0, 1, YMX_WINDOW, big), 0);
	CHECK(!s[3].o[0].gone);
	for (int k = 1; k < 4; k++)
		done(y[k], &s[k]);
}

TEST(time_and_pings)
{
	static struct side s;
	memset(&s, 0, sizeof s);
	struct ymx *y = ymx_new(accepted, &s);
	CHECK_INT(give(y, 2, 1, 0, 77, NULL), 0);
	CHECK_STR(sent(y), "2 2 0 77");
	CHECK_INT(ymx_tick(y, 1000), 0);
	CHECK_INT(ymx_tick(y, 31000), 0);
	CHECK_STR(sent(y), "2 1 0 1");
	CHECK_INT(give(y, 2, 2, 0, 1, NULL), 0);
	CHECK_INT(ymx_tick(y, 61000), 0);
	CHECK_STR(sent(y), "2 1 0 2");
	CHECK_INT(give(y, 1, 1, 1, 0, NULL), 0); /* gives the time 0 */
	sent(y);
	ymx_close(s.o[0].st);
	CHECK_STR(sent(y), "1 4 1 0");
	CHECK_INT(give(y, 0, 0, 1, 3, "abc"), 0);
	CHECK_INT(ymx_streams(y), 1);
	CHECK_INT(ymx_tick(y, 62000), 0);
	CHECK_STR(sent(y), "1 8 1 0");
	CHECK_INT(ymx_streams(y), 0);
	CHECK_INT(ymx_tick(y, 121000), -1);
	CHECK_STR(ymx_error(y), "mothership does not answer (keepalive timeout)");
	done(y, &s);
}

TEST(fuzz)
{
	srand(5);
	for (int i = 0; i < 20000; i++) {
		static struct side s;
		memset(&s, 0, sizeof s);
		struct ymx *y = ymx_new(accepted, &s);
		for (int k = 0; k < 40; k++) {
			unsigned char h[12 + 64];
			uint32_t len = (uint32_t)(rand() % 60);
			int type = rand() % 100 < 98 ? rand() % 3 : rand() % 6;
			f(h, type, rand() % 16, (uint32_t)(rand() % 12), rand() % 50 == 0 ? (uint32_t)rand() * 2u : len);
			for (int j = 0; j < 64; j++)
				h[12 + j] = (unsigned char)rand();
			s.hold = rand() % 2;
			if (ymx_input(y, h, 12 + (type == 0 ? len : 0), k * 5000) != 0)
				break;
			struct owner *o = &s.o[rand() % 8];
			if (o->st != NULL && rand() % 3 == 0) {
				size_t n;
				bool eof;
				ymx_peek(o->st, &n, &eof);
				ymx_consume(o->st, n > 0 ? (size_t)rand() % (n + 1) : 0);
				ymx_write(o->st, h, (size_t)rand() % 64);
				if (rand() % 3 == 0) {
					ymx_close(o->st);
					o->st = NULL;
				}
			}
			if (rand() % 4 == 0)
				sent(y);
			if (rand() % 8 == 0 && ymx_tick(y, k * 5000) != 0)
				break;
		}
		done(y, &s);
	}
}
