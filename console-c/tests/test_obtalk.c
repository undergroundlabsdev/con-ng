/* SPDX-License-Identifier: GPL-2.0-only */
/* obtalk: the conversations with a server, SFTP and SCP: Go's TestSFTPNonsense
 * (console/internal/offbox/offbox_test.go), answers that come in any pieces, and what a failure
 * at each step says. */
#include "t.h"

#include "gojson.h"
#include "obtalk.h"

struct rig {
	struct obtalk t;
	struct buf sent, told;
	char *rm[4];
	int nrm, dones, asked;
	bool ok;
	char err[300];
};

static void on_send(void *arg, const void *p, size_t n)
{
	buf_add(&((struct rig *)arg)->sent, p, n);
}

static int on_arrived(void *arg, char *const **names)
{
	struct rig *r = arg;
	if (r->asked++ == 0)
		buf_adds(&r->told, "arrived;");
	*names = r->rm;
	return r->asked == 1 ? r->nrm : 0;
}

/* b.part may have got the name b */
static const char *other_name(void *arg, int i)
{
	return strcmp(((struct rig *)arg)->rm[i], "b.part") == 0 ? "b" : NULL;
}

static void on_removed(void *arg, int i, const char *err, bool named)
{
	buf_addf(&((struct rig *)arg)->told, "%d %s;", i, err != NULL ? err : named ? "got its name" : "gone");
}

static void on_done(void *arg, const char *err)
{
	struct rig *r = arg;
	r->dones++;
	r->ok = err == NULL;
	snprintf(r->err, sizeof r->err, "%s", err != NULL ? err : "");
}

static const struct obtalk_ops ops = {on_send, NULL, on_arrived, other_name, on_removed, on_done};

static void clear(struct rig *r)
{
	buf_free(&r->sent);
	buf_free(&r->told);
	*r = (struct rig){0};
}

/* The answer, step bytes at a time, then the end. */
static void answer(struct rig *r, const char *p, size_t n, size_t step)
{
	for (size_t i = 0; i < n; i += step)
		obtalk_got(&r->t, p + i, n - i < step ? n - i : step);
}

#define A(s) s, sizeof s - 1
#define VERSION "\0\0\0\5\2\0\0\0\3"
#define STATUS(id, code) "\0\0\0\x11\x65\0\0\0" id "\0\0\0" code "\0\0\0\0\0\0\0\0"
#define HANDLE "\0\0\0\x0b\x66\0\0\0\1\0\0\0\2hh"

TEST(sftp_nonsense)
{
	static const struct {
		const char *p;
		size_t n;
		const char *want;
	} c[] = {
		{A(""), "the server ended the SFTP session"},
		{A("\0"), "the server ended the SFTP session"},
		{A("\0\0\0\0"), "the server does not speak SFTP"},
		{A("\xff\xff\xff\xff"), "the server does not speak SFTP"},
		{A("Welcome!\r\n"), "the server does not speak SFTP"},
		{A("\0\0\0\5\2\0\0\0\2"), "the server does not speak SFTP version 3"},
		{A("\0\0\0\1\2"), "the server does not speak SFTP version 3"},
		{A(VERSION "\0\0\0\2\x66\0"), "the file could not be made on the server: the server's SFTP answer makes no sense"},
		{A(VERSION "\0\0\0\x0d\x66\0\0\0\1\xff\xff\xff\xff\0\0\0\0"),
		 "the file could not be made on the server: the server's SFTP answer makes no sense"},
		{A(VERSION STATUS("\1", "\3")), "the file could not be made on the server: permission denied"},
		{A(VERSION STATUS("\2", "\0")), "the file could not be made on the server: the server's SFTP answer makes no sense"},
		{A(VERSION HANDLE STATUS("\2", "\4")), "the file could not be written on the server: failure"},
		{A(VERSION HANDLE STATUS("\2", "\0")), "the file could not be written on the server: the server ended the SFTP session"},
		{A(VERSION HANDLE STATUS("\2", "\0") STATUS("\3", "\0") STATUS("\4", "\x0b")),
		 "the file could not be given its name on the server: error 11"},
		{A(VERSION HANDLE STATUS("\2", "\0") STATUS("\3", "\0")),
		 "the file could not be given its name on the server: the server ended the SFTP session"},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++)
		for (size_t step = 1; step <= 64; step += 63) {
			struct rig r = {0};
			obtalk_sftp(&r.t, &ops, &r, "x.part", "x", "y", 1);
			answer(&r, c[i].p, c[i].n, step);
			obtalk_eof(&r.t);
			obtalk_eof(&r.t);
			CHECK_INT(r.dones, 1);
			CHECK(!r.ok);
			CHECK_STR(r.err, c[i].want);
			CHECK_STR(buf_str(&r.told), "");
			CHECK(obtalk_maybe_named(&r.t) == (i == sizeof c / sizeof c[0] - 1));
			clear(&r);
		}
}

/* Once the copy has its name nothing undoes that: what is not removed is told, one by one. */
TEST(sftp_whole)
{
	static const char good[] = VERSION HANDLE STATUS("\2", "\0") STATUS("\3", "\0") STATUS("\4", "\0");
	static const char rest[] = STATUS("\5", "\0") STATUS("\6", "\2") STATUS("\7", "\3");
	static const struct {
		size_t n;
		const char *want;
	} c[] = {
		{sizeof rest - 1, "arrived;0 gone;1 gone;2 permission denied;"},
		{21, "arrived;0 gone;1 the server ended the SFTP session;2 the server ended the SFTP session;"},
	};
	for (size_t i = 0; i < 2; i++) {
		struct rig r = {.rm = {(char *)"a", (char *)"b", (char *)"c"}, .nrm = 3};
		obtalk_sftp(&r.t, &ops, &r, "x.part", "x", "y", 1);
		answer(&r, good, sizeof good - 1, 3);
		answer(&r, rest, c[i].n, 3);
		obtalk_eof(&r.t);
		CHECK_INT(r.dones, 1);
		CHECK(r.ok);
		CHECK_STR(buf_str(&r.told), c[i].want);
		/* made new (never written over) and private */
		static const char open[] = "\3\0\0\0\1\0\0\0\6x.part\0\0\0\x2a\0\0\0\4\0\0\1\x80";
		CHECK(memmem(r.sent.p, r.sent.len, open, sizeof open - 1) != NULL);
		clear(&r);
	}
	struct rig r = {0};
	obtalk_sftp(&r.t, &ops, &r, "x.part", "x", "y", 1);
	answer(&r, good, sizeof good - 1, 1000);
	CHECK(r.ok && r.dones == 1);
	clear(&r);
}

/* One that was not there: whether it got its name is asked of the server, not guessed. */
TEST(sftp_other_name)
{
	static const char good[] = VERSION HANDLE STATUS("\2", "\0") STATUS("\3", "\0") STATUS("\4", "\0") STATUS("\5", "\2");
	static const struct {
		const char *p;
		size_t n;
		const char *want;
	} c[] = {
		{A("\0\0\0\x09\x69\0\0\0\6\0\0\0\0" STATUS("\7", "\0")), "arrived;0 got its name;1 gone;"},
		{A(STATUS("\6", "\2") STATUS("\7", "\0")), "arrived;0 gone;1 gone;"},
		{A(STATUS("\6", "\x08") STATUS("\7", "\0")), "arrived;0 got its name;1 gone;"},
		{A(""), "arrived;0 the server ended the SFTP session;1 the server ended the SFTP session;"},
		{A("\0\0\0\x09\x68\0\0\0\6\0\0\0\0"), "arrived;0 the server's SFTP answer makes no sense;1 the server's SFTP answer makes no sense;"},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct rig r = {.rm = {(char *)"b.part", (char *)"c"}, .nrm = 2};
		obtalk_sftp(&r.t, &ops, &r, "x.part", "x", "y", 1);
		answer(&r, good, sizeof good - 1, 3);
		answer(&r, c[i].p, c[i].n, 3);
		obtalk_eof(&r.t);
		CHECK_INT(r.dones, 1);
		CHECK(r.ok);
		CHECK_STR(buf_str(&r.told), c[i].want);
		CHECK(memmem(r.sent.p, r.sent.len, "\x11\0\0\0\6\0\0\0\1b", 10) != NULL);
		clear(&r);
	}
}

/* A long answer is read past, not kept. */
TEST(long_answers)
{
	static char big[4 + OBTALK_PACKET_MAX];
	struct rig r = {0};
	obtalk_sftp(&r.t, &ops, &r, "x.part", "x", "y", 1);
	big[1] = 1; /* 64 KiB of version extensions */
	big[4] = 2;
	big[8] = 3;
	answer(&r, big, sizeof big, 1000);
	CHECK_INT(r.dones, 0);
	answer(&r, A(HANDLE), 1000);
	answer(&r, A(STATUS("\2", "\0")), 1000);
	CHECK_INT(r.dones, 0);
	big[3] = 1;
	answer(&r, big, 4, 4);
	CHECK_STR(r.err, "the file could not be written on the server: the server does not speak SFTP");
	clear(&r);
}

TEST(scp)
{
	static const struct {
		const char *p;
		size_t n;
		const char *want;
	} c[] = {
		{A(""), "the server ended the SCP session"},
		{A("x"), "the server does not speak SCP"},
		{A("\1no\n"), "the server said: no"},
		{A("\0\1no \x1b[1mspace\n"), "the server said: no  [1mspace"},
		{A("\0\0\2"), "the server said: "},
		{A("\0\0"), "the server ended the SCP session"},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct rig r = {0};
		obtalk_scp(&r.t, &ops, &r, "n", "y", 1);
		for (size_t k = 0; k < c[i].n; k++) {
			obtalk_got(&r.t, c[i].p + k, 1);
			obtalk_sent(&r.t);
		}
		obtalk_eof(&r.t);
		CHECK_INT(r.dones, 1);
		CHECK(!r.ok);
		CHECK_STR(r.err, c[i].want);
		clear(&r);
	}
	static char big[OBTALK_PIECE * 2 + 5];
	memset(big, 'b', sizeof big);
	struct rig r = {0};
	obtalk_scp(&r.t, &ops, &r, "n", big, sizeof big);
	obtalk_sent(&r.t); /* nothing before the server is ready */
	CHECK_INT((long long)r.sent.len, 0);
	obtalk_got(&r.t, "", 1);
	CHECK_STR(buf_str(&r.sent), "C0600 65541 n\n");
	obtalk_sent(&r.t);
	obtalk_got(&r.t, "", 1);
	CHECK_INT((long long)r.sent.len, 14 + OBTALK_PIECE); /* a piece at a time */
	for (int i = 0; i < 5; i++)
		obtalk_sent(&r.t);
	CHECK_INT((long long)r.sent.len, 14 + (long long)sizeof big + 1);
	CHECK_INT(r.dones, 0);
	obtalk_got(&r.t, "", 1);
	CHECK(r.dones == 1 && r.ok);
	clear(&r);
}
