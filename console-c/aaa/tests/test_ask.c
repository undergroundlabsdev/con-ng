/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ask_check: how the time is shared out when the unit's own work for a server (a TLS
 * handshake) is a large part of it. The servers are stand-ins: a "handshake" that computes,
 * or only takes long; then silence, or (the last one) a no after a while, or an answer that
 * comes a byte at a time.
 */
#include "t.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>

#include "ask.h"
#include "tacacs.h"

enum last { SILENT, REFUSES, DRIPS };

static int dials, work_ms, nap_ms, delay_ms, hold_ms; /* hold: silent before the connection stands */
static int64_t began[AAA_MAX_SERVERS], ends[AAA_MAX_SERVERS]; /* each dial's time and its deadline */
static enum last last;
static pid_t kid;

/* The last server, on s: a TACACS+ no to what it is asked (inside TLS: in clear). */
static _Noreturn void server(int s)
{
	uint8_t q[TACACS_START_MAX], r[18] = {0xc1, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 6, 2};
	if (recv(s, q, sizeof q, 0) < 12)
		_exit(1);
	memcpy(r + 4, q + 4, 4);
	usleep((useconds_t)delay_ms * 1000);
	for (size_t i = 0; i < sizeof r; i += last == DRIPS ? 1 : sizeof r) {
		if (last == DRIPS)
			usleep(400000);
		if (send(s, r + i, last == DRIPS ? 1 : sizeof r, MSG_NOSIGNAL) <= 0)
			_exit(1);
	}
	_exit(0);
}

static int dial(struct conn *c, const struct question *q, const char *name, int64_t deadline,
		char err[CONN_ERR_MAX])
{
	(void)name;
	(void)err;
	began[dials] = conn_now();
	ends[dials++] = deadline;
	struct timespec t0, t;
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
	do
		clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
	while ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000 < work_ms);
	usleep((useconds_t)nap_ms * 1000);
	int s[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, s) != 0 || fcntl(s[0], F_SETFL, O_NONBLOCK) != 0)
		return -1;
	if (last != SILENT && dials == q->nservers && (kid = fork()) == 0)
		server(s[1]);
	if (hold_ms > 0)
		conn_wait(s[0], POLLIN, conn_now() + hold_ms);
	conn_plain(c, s[0]); /* s[1] stays open: silent */
	return 0;
}

static const struct ask_tls tls = {NULL, dial};
static struct answer a;

/* n servers of timeout ms, silence ms for all of their silence, 9 s for everything. */
static void run(int n, int timeout, int silence, int work, int nap, enum last what)
{
	static struct question q;
	memset(&q, 0, sizeof q);
	q = (struct question){.tacacs = true, .tls = true, .nservers = n, .timeout = timeout,
			      .server = {"a:1", "b:1", "c:1"}};
	q.user = q.pw = q.from = (struct bytes){"x", 1};
	dials = 0;
	kid = 0;
	work_ms = work;
	nap_ms = nap;
	last = what;
	conn_start(9000);
	q.deadline = conn_now() + silence;
	ask_check(&q, &tls, &a);
	if (kid > 0) {
		kill(kid, SIGKILL);
		waitpid(kid, NULL, 0);
	}
}

#define LEFT_OUT "no answer: i/o timeout; no time for the servers after it"

/* Little work: all are asked. */
TEST(all_asked)
{
	run(3, 1000, 5000, 20, 0, SILENT);
	CHECK_INT(dials, 3);
	CHECK(!a.reached && !conn_late());
	CHECK_STR(a.text, "no answer: i/o timeout");
	CHECK_STR(a.server, "c:1");
}

/* A later server for which there is no whole time-out any more, but time for the work and a
 * short wait: it is asked, and its no is final; also when it holds a no back for a second, as
 * FreeRADIUS does. */
TEST(short_wait_is_enough)
{
	delay_ms = 1100;
	run(2, 4000, 8000, 1000, 0, REFUSES);
	CHECK_INT(dials, 2);
	CHECK(a.reached && !a.ok);
	CHECK_STR(a.server, "b:1");
	delay_ms = 0;
}

/* The same with a server that stays silent for that shorter time, with nothing coming: silent,
 * or the unit's own password would never be heard while all are down. */
TEST(short_wait_silent)
{
	run(2, 4000, 8000, 1000, 0, SILENT);
	CHECK_INT(dials, 2);
	CHECK(!a.reached && !conn_late());
}

/* The same with one that is answering when the time ends: it is there, so that is no silence. */
TEST(short_wait_unfinished)
{
	run(2, 4000, 8000, 1000, 0, DRIPS);
	CHECK_INT(dials, 2);
	CHECK(!a.reached && conn_late());
}

/* The work of three would not fit, even with nothing else to do: the third is left out, and
 * the silence of the two counts as such, in time for the unit's own password. */
TEST(as_many_as_fit)
{
	run(3, 1000, 5000, 2500, 0, SILENT);
	CHECK_INT(dials, 2);
	CHECK(!a.reached && !conn_late());
	CHECK_STR(a.text, LEFT_OUT);
	CHECK_STR(a.server, "b:1");
}

/* Work that alone is most of the time: one is asked all the same, and waited for as long as
 * there is time. */
TEST(one_at_least)
{
	run(3, 4000, 8000, 6500, 0, SILENT);
	CHECK_INT(dials, 1);
	CHECK(!a.reached && !conn_late());
}

/* The same time gone, but not in this process's work (others had the processor): no server is
 * left out for that, or load would bring the unit's own passwords back while the last server
 * answers; the end is "no time". */
TEST(load_leaves_none_out)
{
	run(3, 1000, 5000, 20, 3700, SILENT);
	CHECK(!a.reached && conn_late());
}

/* The servers' silence is used up: said, not blamed on one that was not asked. */
TEST(shared_out)
{
	run(3, 1000, 1500, 0, 0, SILENT);
	CHECK_INT(dials, 3);
	CHECK(!conn_late());
	CHECK_STR(a.server, "c:1");
	CHECK_STR(a.text, "no answer: i/o timeout");
}

/* A server has its time-out once, for the connection and the answer together. */
TEST(one_timeout_for_both)
{
	hold_ms = 700;
	run(2, 1000, 8000, 0, 0, SILENT);
	hold_ms = 0;
	CHECK_INT(dials, 2);
	long took = (long)(began[1] - began[0]);
	if (!CHECK(took >= 900 && took < 1400))
		fprintf(stderr, "  the first took %ld ms\n", took);
}

/* Servers that hang do not take the time kept for those behind them. */
TEST(kept_for_the_others)
{
	static const long want[] = {2000, 1500, 1500};
	run(3, 4000, 5000, 0, 0, SILENT);
	CHECK_INT(dials, 3);
	CHECK(!a.reached && !conn_late());
	for (int i = 0; i < 3; i++) {
		long got = (long)(ends[i] - began[i]);
		if (!CHECK(got > want[i] - 150 && got < want[i] + 150))
			fprintf(stderr, "  server %d: %ld ms\n", i, got);
	}
}
