/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * conn: what counts as a server's silence, and what does not: this process's own work, the
 * time it is not running (SIGSTOP here, a busy processor on the unit), an answer that is
 * already there.
 */
#include "t.h"

#include <dirent.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>

#include "conn.h"

static long ms_now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void nap(int ms)
{
	usleep((useconds_t)ms * 1000);
}

TEST(silence)
{
	int s[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	conn_start(10000);
	long t = ms_now();
	int64_t end = conn_now() + 300;
	CHECK_INT(conn_wait(s[0], POLLIN, end), -1);
	t = ms_now() - t;
	CHECK(t >= 300 && t < 3000);
	CHECK(conn_now() >= end);
	CHECK(!conn_late());
	/* over, but what is there is looked at */
	CHECK_INT(conn_wait(s[0], POLLIN, end), -1);
	CHECK(write(s[1], "x", 1) == 1);
	CHECK_INT(conn_wait(s[0], POLLIN, end), 0);
	CHECK(!conn_late());
}

/* Work between the waits takes nothing from them. */
TEST(own_work)
{
	int s[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	conn_start(10000);
	int64_t end = conn_now() + 500;
	nap(800);
	if (fork() == 0) {
		nap(100);
		_exit(write(s[1], "x", 1) != 1);
	}
	CHECK_INT(conn_wait(s[0], POLLIN, end), 0);
	CHECK(conn_now() < end);
	wait(NULL);
}

/* Not running for longer than the wait: what comes after it is still waited for. */
TEST(held_up)
{
	int s[2], status;
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	pid_t pid = fork();
	if (pid == 0) {
		conn_start(10000);
		_exit(conn_wait(s[0], POLLIN, conn_now() + 1000) == 0 ? 0 : 1);
	}
	nap(100);
	kill(pid, SIGSTOP);
	nap(1500);
	kill(pid, SIGCONT);
	nap(200);
	CHECK(write(s[1], "x", 1) == 1);
	REQUIRE(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* The bound of all of it together ends a wait, and says that it was that. */
TEST(all_of_it)
{
	int s[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	conn_start(300);
	long t = ms_now();
	CHECK_INT(conn_wait(s[0], POLLIN, conn_now() + 60000), -1);
	/* a twentieth less: conn_fits */
	CHECK(ms_now() - t >= 280 && ms_now() - t < 3000);
	CHECK(conn_late());
	CHECK(write(s[1], "x", 1) == 1);
	CHECK_INT(conn_wait(s[0], POLLIN, conn_now() + 60000), 0);
}

/* No descriptors left: neither a name that cannot be looked up nor an address that gets no
 * socket is a server that does not answer (Go's noRoom). A name nobody knows is. */
/* The threads there are, but those in the kernel's hands already, to be taken away (PF_EXITING). */
static int threads(void)
{
	int n = 0;
	DIR *d = opendir("/proc/self/task");
	if (d == NULL)
		return -1;
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		char f[300], b[512] = "";
		unsigned flags = 4;
		snprintf(f, sizeof f, "/proc/self/task/%s/stat", e->d_name);
		int t = e->d_name[0] != '.' ? open(f, O_RDONLY) : -1;
		if (t >= 0 && read(t, b, sizeof b - 1) > 0 && strrchr(b, ')') != NULL)
			sscanf(strrchr(b, ')') + 1, " %*c %*d %*d %*d %*d %*d %u", &flags);
		if (t >= 0)
			close(t);
		n += (flags & 4) == 0;
	}
	closedir(d);
	return n;
}

/* The lookup's thread is gone with its answer: ldap.c's fence is for the threads there are.
 * (qemu-user has a thread of its own from the start, and takes an ended one away a moment after the
 * program was told: there, and only there, it is given a second.) */
TEST(no_thread_left)
{
	int before = threads();
	REQUIRE(before >= 1);
	for (int i = 0; i < 100; i++) {
		char err[CONN_ERR_MAX];
		conn_start(5000);
		int fd = conn_dial("localhost:9", SOCK_STREAM, conn_now() + 2000, err);
		if (fd >= 0)
			close(fd);
		int n = threads();
		for (int64_t end = ms_now() + 1000; before > 1 && n > before && ms_now() < end; n = threads())
			usleep(5000);
		if (!CHECK_INT(n, before))
			return;
	}
}

TEST(no_descriptors)
{
	static const struct {
		const char *server;
		bool none, late;
	} t[] = {{"localhost:9", true, true}, {"127.0.0.1:9", true, true}, {"no-such-name.invalid:9", false, false}};
	struct rlimit old, none;
	REQUIRE(getrlimit(RLIMIT_NOFILE, &old) == 0);
	none = old;
	none.rlim_cur = 0;
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		pid_t p = fork(); /* the clock is one process's */
		REQUIRE(p >= 0);
		if (p == 0) {
			char err[CONN_ERR_MAX];
			conn_start(5000);
			if (t[i].none)
				setrlimit(RLIMIT_NOFILE, &none);
			int fd = conn_dial(t[i].server, SOCK_STREAM, conn_now() + 2000, err);
			_exit(fd >= 0 ? 2 : conn_late());
		}
		int st;
		REQUIRE(waitpid(p, &st, 0) == p);
		if (!CHECK(WIFEXITED(st) && WEXITSTATUS(st) == t[i].late))
			fprintf(stderr, "  %s: status %x\n", t[i].server, st);
	}
}
