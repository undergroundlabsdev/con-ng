/* SPDX-License-Identifier: GPL-2.0-only */
/* fence: what it lets through and what ends the process. */
#include "t.h"

#include <poll.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>

#include "fence.h"

static int fds[2];

static void files(void)
{
	(void)!open("/etc/passwd", O_RDONLY);
}
static void sockets(void)
{
	socket(AF_INET, SOCK_STREAM, 0);
}
static void connecting(void)
{
	struct sockaddr a = {.sa_family = AF_UNSPEC};
	connect(fds[0], &a, sizeof a);
}
static void programs(void)
{
	char *const av[] = {"true", NULL};
	execv("/bin/true", av);
}
static void children(void)
{
	(void)!fork();
}
static void signals(void)
{
	kill(getppid(), 0);
}
static void executable(void)
{
	mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
static void made_executable(void)
{
	void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	mprotect(p, 4096, PROT_READ | PROT_EXEC);
}
static void tracing(void)
{
	syscall(SYS_ptrace, 0, 0, 0, 0);
}
static void unlinking(void)
{
	unlink("/nowhere/at/all");
}

/* Everything the talk needs (ldap.c, OpenSSL). */
static void allowed(void)
{
	char c = 'x', r[32];
	struct timespec ts;
	struct pollfd p = {.fd = fds[0], .events = POLLIN};
	if (write(fds[1], &c, 1) != 1 || poll(&p, 1, 1000) != 1 || recv(fds[0], &c, 1, 0) != 1 ||
	    send(fds[1], &c, 1, MSG_NOSIGNAL) != 1 || read(fds[0], &c, 1) != 1)
		_exit(2);
	if (getrandom(r, sizeof r, 0) != sizeof r || clock_gettime(CLOCK_MONOTONIC, &ts) != 0 ||
	    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0 || time(NULL) == 0)
		_exit(3);
	for (size_t n = 1; n < 4u << 20; n *= 2) {
		char *m = malloc(n);
		if (m == NULL || (m = realloc(m, 3 * n)) == NULL)
			_exit(4);
		m[3 * n - 1] = 1;
		free(m);
	}
	close(fds[0]);
}

static int run(void (*what)(void))
{
	int st;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
		return -1;
	pid_t pid = fork();
	if (pid == 0) {
		if (fence() != 0)
			_exit(errno == EINVAL || errno == ENOSYS ? T_SKIPPED : 1);
		what();
		_exit(0);
	}
	close(fds[0]);
	close(fds[1]);
	return pid > 0 && waitpid(pid, &st, 0) == pid ? st : -1;
}

TEST(fence)
{
	static const struct {
		const char *name;
		void (*fn)(void);
	} v[] = {{"a file", files}, {"a socket", sockets}, {"a connection", connecting}, {"a program", programs},
		 {"a child", children}, {"a signal", signals}, {"memory to execute", executable},
		 {"memory made executable", made_executable}, {"tracing", tracing}, {"a file's end", unlinking}};
	int st = run(allowed);
	if (WIFEXITED(st) && WEXITSTATUS(st) == T_SKIPPED)
		t_skip("this kernel (or qemu-user) sets no filter: nothing would be asked");
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	if (WIFSIGNALED(st))
		fprintf(stderr, "  signal %d\n", WTERMSIG(st));
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
		st = run(v[i].fn);
		if (!CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS))
			fprintf(stderr, "  %s: status %x\n", v[i].name, st);
	}
}
