/* SPDX-License-Identifier: GPL-2.0-only */
/* logq: a log that takes nothing stops nothing: the socket of a syslogd that does not read, a
 * full pipe, a reader that has gone. */
#include "t.h"

#define TFIX_DIR "logq"
#include "tfix.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>

#include "logq.h"
#include "loop.h"

static long ms_now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* A syslogd's socket at path, which nobody reads. */
static int syslogd(const char *path)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	snprintf(a.sun_path, sizeof a.sun_path, "%.99s", path);
	unlink(path);
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	return bind(fd, (struct sockaddr *)&a, sizeof a) == 0 ? fd : -1;
}

/* What comes after a line's head, or "" when nothing has come. */
static const char *next(int fd)
{
	static char l[LOGQ_LINE + 1];
	ssize_t n = recv(fd, l, sizeof l - 1, 0);
	l[n > 0 ? n : 0] = '\0';
	const char *p = strstr(l, "test: ");
	return p != NULL ? p + 6 : l;
}

static char sock[100];

static int test_syslogd(void)
{
	snprintf(sock, sizeof sock, "/tmp/logq-%ld", (long)getpid());
	int fd = syslogd(sock);
	logq_path(sock);
	logq_syslog("test", LOG_DAEMON | LOG_INFO);
	return fd;
}

/* Lines "line N" from from on until n of them are kept: the first that is not said. */
static int fill(int from, int n)
{
	while (n > 0) {
		logq_printf("line %d", from++);
		n -= logq_wait(-1) != -1;
	}
	return from;
}

#define LOST 500

TEST(syslogd_reads_nothing)
{
	int fd = test_syslogd();
	REQUIRE(fd >= 0);
	CHECK(logq_wait(-1) == -1);
	long t = ms_now();
	errno = EBADF;
	int n = fill(0, LOGQ_LINES + LOST);
	CHECK(errno == EBADF);
	CHECK(ms_now() - t < 2000);
	CHECK(logq_wait(-1) == LOGQ_AGAIN && logq_wait(5) == 5);

	/* it reads again: those it had, those kept, in order, and then what is missing */
	int got = 0;
	char want[80];
	const char *l;
	for (; l = next(fd), snprintf(want, sizeof want, "line %d", got), strcmp(l, want) == 0; got++)
		logq_tick();
	CHECK_INT(n - got, LOST);
	snprintf(want, sizeof want, "%d lines are missing here: the system's log took none", LOST);
	CHECK_STR(l, want);
	CHECK(logq_wait(-1) == -1);
	logq_line("after");
	CHECK_STR(next(fd), "after");
	CHECK_STR(next(fd), "");

	/* room again before all is written: the missing ones have their place in between */
	fill(0, LOGQ_LINES + LOST);
	for (int i = 0; i < 40; i++) {
		next(fd);
		logq_tick();
	}
	logq_line("later");
	bool missing = false, later = false;
	for (l = next(fd); *l != '\0'; l = next(fd)) {
		missing |= strstr(l, "are missing here") != NULL;
		later |= strcmp(l, "later") == 0 && missing;
		logq_tick();
	}
	CHECK(missing && later && logq_wait(-1) == -1);

	/* long lines: the bytes are bounded too, and a line longer than any is cut */
	static char big[2 * LOGQ_LINE];
	memset(big, 'b', sizeof big - 1);
	fill(0, 1);
	for (int i = 0; i < 100; i++)
		logq_line(big);
	int bigs = 0;
	for (l = next(fd); *l != '\0'; l = next(fd)) {
		bigs += l[0] == 'b';
		logq_tick();
	}
	CHECK_INT(bigs, 1);
	close(fd);
	unlink(sock);
}

/* A warning is one also when it was kept; the lines after it are not. */
TEST(a_warning)
{
	int fd = test_syslogd();
	int from = fill(0, 1);
	logq_warn("warn %d", 1);
	while (strncmp(next(fd), "line", 4) == 0)
		;
	logq_tick();
	char l[200], *want[] = {"<30>", "<28>", "<30>"};
	for (int i = 0; i < 3; i++) {
		if (i == 2)
			logq_printf("line %d", from);
		ssize_t n = recv(fd, l, sizeof l - 1, 0);
		REQUIRE(n > 4);
		l[n] = '\0';
		CHECK(strncmp(l, want[i], 4) == 0);
	}
	CHECK(logq_wait(-1) == -1);
	close(fd);
	unlink(sock);
}

/* syslogd ends, and one is started again: a new socket. What was said meanwhile is not lost. */
TEST(syslogd_started_again)
{
	int fd = test_syslogd();
	logq_line("one");
	CHECK_STR(next(fd), "one");
	close(fd);
	logq_line("two");
	unlink(sock);
	logq_line("three");
	fd = syslogd(sock);
	logq_tick();
	CHECK_STR(next(fd), "two");
	CHECK_STR(next(fd), "three");
	CHECK(logq_wait(-1) == -1);
	close(fd);
	unlink(sock);
}

/* The end waits for the log, but not for ever. */
TEST(the_end)
{
	int fd = test_syslogd();
	fill(0, 1);
	long t = ms_now();
	logq_end(200);
	t = ms_now() - t;
	CHECK(t >= 200 && t < 2000);
	close(fd);
	unlink(sock);
}

static struct loop *lp;
static int rd;
static void reads(struct loop *l, void *arg)
{
	(void)arg;
	while (*next(rd) != '\0')
		;
	if (logq_wait(-1) == -1)
		loop_stop(l);
}

/* A loop with nothing else to do writes what is kept by itself. */
TEST(the_loop_tries_again)
{
	rd = test_syslogd();
	fill(0, 5);
	CHECK(logq_wait(-1) == LOGQ_AGAIN);
	while (*next(rd) != '\0')
		;
	lp = loop_new(NULL);
	REQUIRE(lp != NULL);
	long t = ms_now();
	CHECK_INT(loop_once(lp, -1), 0); /* it would wait for ever */
	CHECK(ms_now() - t < 2000);
	CHECK(*next(rd) != '\0');
	loop_timer(lp, 10, true, reads, NULL);
	CHECK_INT(loop_run(lp), 0);
	loop_free(lp);
	close(rd);
	unlink(sock);
}

/* stderr is a pipe to logger, which hangs, and then goes. */
TEST(a_pipe)
{
	int p[2], was = dup(2);
	REQUIRE(pipe2(p, O_CLOEXEC) == 0);
	fcntl(p[0], F_SETFL, O_NONBLOCK);
	int room = fcntl(p[1], F_GETPIPE_SZ); /* less than 64 KiB for an account with many pipes */
	REQUIRE(room > 0);
	dup2(p[1], 2);
	close(p[1]);
	logq_stderr("test", "me: ", false);
	long t = ms_now();
	for (int i = 0; i < 20000; i++)
		logq_printf("line %d", i);
	t = ms_now() - t;
	bool waits = logq_wait(-1) == LOGQ_AGAIN;
	int fl = fcntl(2, F_GETFL);
	static char all[1 << 20];
	size_t n = 0;
	for (int i = 0; i < 100; i++) {
		ssize_t r = read(p[0], all + n, sizeof all - 1 - n);
		if (r > 0)
			n += (size_t)r;
		logq_tick();
	}
	all[n] = '\0';
	bool over = logq_wait(-1) == -1;
	/* the reader goes: syslogd has the lines from then on */
	signal(SIGPIPE, SIG_IGN);
	snprintf(sock, sizeof sock, "/tmp/logq-%ld", (long)getpid());
	int fd = syslogd(sock);
	logq_path(sock);
	close(p[0]);
	logq_line("to syslogd");
	char l[LOGQ_LINE + 1];
	snprintf(l, sizeof l, "%s", next(fd));
	logq_end(0);
	dup2(was, 2);
	close(was);
	logq_stderr("test", "", false);
	CHECK(t < 1000 && waits && over);
	CHECK((fl & O_NONBLOCK) == 0); /* the other programs' too */
	int i = 0;
	char *s = all, want[100];
	for (;; i++) {
		int k = snprintf(want, sizeof want, "me: line %d\n", i);
		if (strncmp(s, want, (size_t)k) != 0)
			break;
		s += k;
	}
	CHECK(i > room / 20 && i < 20000); /* (a line has 11 to 15 bytes) */
	snprintf(want, sizeof want, "me: %d lines are missing here: the system's log took none\n", 20000 - i);
	CHECK_STR(s, want);
	CHECK_STR(l, "me: to syslogd");
	close(fd);
	unlink(sock);
}
