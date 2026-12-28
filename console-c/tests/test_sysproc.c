/* SPDX-License-Identifier: GPL-2.0-only */
/* test_sysproc: programs run beside the loop: their output bounded, their end told once, a
 * time limit, a stop, no zombie, and nothing started when memory is short. */
#include "t.h"
#include "tpty.h"

#include <sys/prctl.h>
#include <signal.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "sysproc.h"
#include "portlog.h"

static char *const no_env[] = {"PATH=/usr/bin:/bin", NULL};

struct end {
	int n, status;
	bool timed_out;
	char out[300];
	size_t len;
};

static void on_end(struct sysproc *p, void *arg)
{
	struct end *e = arg;
	e->n++;
	e->status = sysproc_status(p);
	e->timed_out = sysproc_timed_out(p);
	e->len = sysproc_output(p)->len;
	snprintf(e->out, sizeof e->out, "%s", buf_str(sysproc_output(p)));
}

static struct sysproc *sh(struct loop *l, const char *script, struct end *e, struct sysproc_spec s)
{
	char *argv[] = {"sh", "-c", (char *)script, NULL};
	s.path = "/bin/sh";
	s.argv = argv;
	s.envp = no_env;
	s.ended = on_end;
	s.arg = e;
	return sysproc_start(l, &s);
}

static void until(struct loop *l, struct end *e)
{
	for (int i = 0; i < 50000 && e->n == 0; i++)
		loop_once(l, 10);
	CHECK_INT(e->n, 1);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
}

#define KEEP {.in = -1, .out = SYSPROC_KEEP, .err = SYSPROC_KEEP, .max_out = 200}

/* A program that computes for minutes gives way to the ports. */
TEST(nice)
{
	struct loop *l = loop_new(NULL);
	struct end e = {0};
	struct sysproc_spec s = KEEP;
	s.nice = 19;
	REQUIRE(sh(l, "nice", &e, s) != NULL);
	until(l, &e);
	CHECK_STR(e.out, "19\n");
	loop_free(l);
}

TEST(output_and_status)
{
	struct loop *l = loop_new(NULL);
	struct end e = {0};
	struct sysproc_spec s = KEEP;
	REQUIRE(sh(l, "echo out; echo err >&2; cat; pwd; echo $PATH$HOME; exit 3", &e, s) != NULL);
	CHECK_INT(e.n, 0);
	until(l, &e);
	CHECK(WIFEXITED(e.status) && WEXITSTATUS(e.status) == 3);
	CHECK_STR(e.out, "out\nerr\n/\n/usr/bin:/bin\n");
	/* a lot of output: the program is not held up, the bound kept */
	e = (struct end){0};
	REQUIRE(sh(l, "i=0; while [ $i -lt 5000 ]; do echo 0123456789012345678901234567890123456789; i=$((i+1)); done; exit 4", &e, s) != NULL);
	until(l, &e);
	CHECK_INT(WEXITSTATUS(e.status), 4);
	CHECK_INT((int)e.len, 200);
	loop_free(l);
}

TEST(limit_and_stop)
{
	struct loop *l = loop_new(NULL);
	struct end e = {0};
	struct sysproc_spec s = KEEP;
	s.timeout_ms = 100;
	REQUIRE(sh(l, "sleep 60 & wait", &e, s) != NULL);
	until(l, &e);
	CHECK(e.timed_out && WIFSIGNALED(e.status));
	s.timeout_ms = 0;
	e = (struct end){0};
	struct sysproc *p = sh(l, "exec sleep 60", &e, s);
	REQUIRE(p != NULL);
	sysproc_stop(p, 5000);
	until(l, &e);
	CHECK(WIFSIGNALED(e.status) && WTERMSIG(e.status) == SIGTERM);
	/* one that will not end when asked */
	e = (struct end){0};
	p = sh(l, "trap '' TERM; echo ready; while :; do sleep 1; done", &e, s);
	REQUIRE(p != NULL);
	for (int i = 0; i < 500 && sysproc_output(p)->len == 0; i++)
		loop_once(l, 10);
	sysproc_stop(p, 50);
	sysproc_stop(p, 50);
	until(l, &e);
	CHECK(WIFSIGNALED(e.status) && WTERMSIG(e.status) == SIGKILL && !e.timed_out);
	/* the service stopping: gone when it returns, nothing told */
	e = (struct end){0};
	p = sh(l, "exec sleep 60", &e, s);
	REQUIRE(p != NULL);
	pid_t pid = sysproc_pid(p);
	sysproc_destroy(p);
	CHECK(kill(pid, 0) < 0 && errno == ESRCH);
	loop_once(l, 0);
	CHECK_INT(e.n, 0);
	loop_free(l);
}

TEST(not_started)
{
	struct loop *l = loop_new(NULL);
	struct end e = {0};
	char *argv[] = {"x", NULL};
	struct sysproc_spec s = {.path = "/nonexistent/program", .argv = argv, .envp = no_env, .in = -1, .out = -1,
				 .err = SYSPROC_KEEP, .ended = on_end, .arg = &e};
	errno = 0;
	CHECK(sysproc_start(l, &s) == NULL);
	CHECK_INT(errno, ENOENT);
	loop_once(l, 10);
	CHECK_INT(e.n, 0);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
	loop_free(l);
}

/* A terminal of its own, and what the child is given: no signals blocked or ignored, a bound
 * on its memory, first to be ended when memory runs out. */
TEST(terminal_and_limits)
{
	struct loop *l = loop_new(NULL);
	struct tpty t;
	struct end e = {0};
	REQUIRE(l != NULL && tpty_open(&t) == 0);
	signal(SIGPIPE, SIG_IGN);
	struct sysproc_spec s = {.in = t.s, .out = t.s, .err = SYSPROC_KEEP, .tty = true, .max_out = 250};
	REQUIRE(sh(l, "(echo tty > /dev/tty) 2>/dev/null && echo has >&2; cat /proc/self/oom_score_adj >&2; ulimit -d >&2; "
		   "grep SigIgn /proc/self/status >&2", &e, s) != NULL);
	until(l, &e);
	CHECK(strncmp(e.out, "has\n1000\n", 9) == 0);
	/* qemu-user leaves this limit out for its own sake */
	if (getenv("T_RUNNER") == NULL)
		CHECK(strncmp(e.out + 9, "8192\n", 5) == 0);
	CHECK(strstr(e.out, "SigIgn:\t0000000000000000") != NULL);
	tpty_close(&t);
	loop_free(l);
}

/* The service has given up root's rights: its /proc/self is root's until an exec, and so is
 * its child's. The child is the first to be ended all the same. */
TEST(first_to_end_without_rights)
{
	struct loop *l = loop_new(NULL);
	struct end e = {0};
	struct sysproc_spec s = KEEP;
	prctl(PR_SET_DUMPABLE, 0);
	struct sysproc *p = sh(l, "sleep 0.3; cat /proc/self/oom_score_adj", &e, s);
	prctl(PR_SET_DUMPABLE, 1);
	REQUIRE(p != NULL);
	until(l, &e);
	CHECK_STR(e.out, "1000\n");
	loop_free(l);
}

/* ---- who has not logged in ---- */

static char proc_state = 'S';

static void proc_dir(const char *root, int pid, const char *comm, int ppid, const char *title, long rss, long shared)
{
	char d[5000], p[5100];
	snprintf(d, sizeof d, "%s/%d", root, pid);
	mkdir(d, 0755);
	snprintf(p, sizeof p, "%s/stat", d);
	FILE *f = fopen(p, "w");
	if (f == NULL)
		return;
	fprintf(f, "%d (%s) %c %d 1 1 0 -1 0 0\n", pid, comm, proc_state, ppid);
	fclose(f);
	snprintf(p, sizeof p, "%s/cmdline", d);
	if ((f = fopen(p, "w")) == NULL)
		return;
	fputs(title, f);
	fwrite("\0\0\0", 1, 3, f); /* a title set leaves NULs, or spaces */
	fclose(f);
	snprintf(p, sizeof p, "%s/statm", d);
	if ((f = fopen(p, "w")) == NULL)
		return;
	fprintf(f, "900 %ld %ld 1 0 1 0\n", rss, shared);
	fclose(f);
}

TEST(strangers_are_told_apart)
{
	long least = 7;
	const char *was = sysproc_proc, *root = t_tmpdir();
	const long page = sysconf(_SC_PAGESIZE) / 1024;
	sysproc_proc = "/nonexistent";
	CHECK_INT(sysproc_strangers_kb(&least), -1);
	sysproc_proc = root;
	CHECK_INT(sysproc_strangers_kb(&least), -1); /* not one process: no such table */
	proc_dir(root, 1, "init", 0, "init", 300, 200);
	proc_dir(root, 20, "sshd", 1, "sshd: /usr/sbin/sshd [listener] 1 of 3-6 startups", 300, 200);
	proc_dir(root, 21, "inetd", 1, "inetd -R 60 /run/con-ng/inetd.conf", 300, 200);
	proc_dir(root, 22, "lighttpd", 1, "/usr/sbin/lighttpd -f /etc/lighttpd/lighttpd.conf", SYSPROC_WEB_KB / page + 100, 100);
	CHECK_INT(sysproc_strangers_kb(&least), 0);
	/* logged in: the monitor says so, and the user's own side is its child */
	proc_dir(root, 30, "sshd-session", 20, "sshd-session: root [postauth]", 300, 200);
	proc_dir(root, 31, "sshd-session", 30, "sshd-session: root@pts/3      ", 300, 200);
	proc_dir(root, 32, "con-attach", 31, "/usr/bin/con-attach 101", 300, 200);
	proc_dir(root, 33, "ssh", 9, "ssh -F /dev/null", 300, 200);
	proc_state = 'Z'; /* what each login over the ports' SSH leaves until it ends */
	proc_dir(root, 34, "sshd", 30, "", 0, 0);
	proc_state = 'S';
	CHECK_INT(sysproc_strangers_kb(&least), 0);
	/* waiting, at each stage; by port 22 and by the ports' SSH */
	proc_dir(root, 40, "sshd-session", 20, "sshd-session: root [priv]", 300, 200);
	CHECK_INT(sysproc_strangers_kb(&least), SYSPROC_STRANGER_KB);
	proc_dir(root, 41, "sshd-auth", 40, "sshd-auth: root [net]", 300, 200);
	CHECK_INT(sysproc_strangers_kb(&least), 2 * SYSPROC_STRANGER_KB);
	proc_dir(root, 42, "sshd-session", 40, "sshd-session: root [priv]", 300, 200); /* the same, before its exec */
	proc_dir(root, 43, "sshd", 20, "sshd: /usr/sbin/sshd [listener] 1 of 3-6 startups", 300, 200); /* the listener's child, before its */
	proc_dir(root, 44, "sshd", 21, "/usr/sbin/sshd -i", 300, 200);
	proc_dir(root, 45, "ssh-gate", 21, "/bin/sh /usr/lib/con-ng/ssh-gate 1", 300, 200);
	proc_dir(root, 46, "con-aaa-tls", 10, "con-aaa-tls ask", 300, 200);
	proc_dir(root, 47, "con-recovery", 1, "con-recovery tftp", 300, 200);
	CHECK_INT(sysproc_strangers_kb(&least), 8 * SYSPROC_STRANGER_KB);
	/* the web server's share beyond what it takes for people's own pages */
	proc_dir(root, 22, "lighttpd", 1, "/usr/sbin/lighttpd -f /etc/lighttpd/lighttpd.conf", SYSPROC_WEB_KB / page + 200, 100);
	CHECK_INT(sysproc_strangers_kb(&least), 8 * SYSPROC_STRANGER_KB + 100 * page);
	CHECK_INT(least, 8 * SYSPROC_STRANGER_LEAST_KB + 100 * page);
	sysproc_proc = was;
}

TEST(the_logs_give_way_first)
{
	CHECK(SYSPROC_SESSION_KB < PORTLOG_RAM_LOW_KB && SYSPROC_ADMIN_KB < SYSPROC_SESSION_KB);
}

TEST(memory)
{
	char path[5000];
	const char *was = sysproc_meminfo;
	snprintf(path, sizeof path, "%s/meminfo", t_tmpdir());
	sysproc_meminfo = path;
	CHECK(!sysproc_room()); /* it cannot be told */
	static const struct { const char *text; bool room; } v[] = {
		{"MemTotal: 48000 kB\nMemFree: 100 kB\nMemAvailable:    6144 kB\n", true},
		{"MemTotal: 48000 kB\nMemFree: 9000 kB\nMemAvailable:    6143 kB\n", false},
		{"MemTotal: 48000 kB\n", false},
	};
	for (size_t i = 0; i < 3; i++) {
		FILE *f = fopen(path, "w");
		REQUIRE(f != NULL);
		fputs(v[i].text, f);
		fclose(f);
		CHECK_INT(sysproc_room(), v[i].room);
	}
	/* what was started a moment ago is counted before it has taken its memory */
	FILE *f = fopen(path, "w");
	REQUIRE(f != NULL);
	fprintf(f, "MemAvailable: %d kB\n", 6144 + 2 * SYSPROC_EACH_KB - 1);
	fclose(f);
	struct loop *l = loop_new(NULL);
	struct end a = {0}, b = {0};
	struct sysproc_spec s = KEEP;
	REQUIRE(sh(l, "sleep 0.2", &a, s) != NULL);
	CHECK(sysproc_room());
	REQUIRE(sh(l, "sleep 0.4", &b, s) != NULL);
	CHECK(!sysproc_room());
	while (a.n == 0)
		loop_once(l, 10);
	CHECK(sysproc_room()); /* and no longer once it has ended */
	until(l, &b);
	loop_free(l);
	sysproc_meminfo = was;
	CHECK(sysproc_room());
}
