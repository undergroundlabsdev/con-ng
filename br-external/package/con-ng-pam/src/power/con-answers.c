/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-answers PORT SOCKET: whether the unit's two ways in answer, for boot-confirm (both makes):
 *
 *   ssh      sshd greets a connection to 127.0.0.1:PORT ("SSH-2.0-"), or says that it has no place free
 *            ("Not allowed at this time": connections from the network may have taken them all. It
 *            works; one that hangs says nothing)
 *   console  the console service answers a line on its attach socket SOCKET. (An answer, not only a
 *            connection taken: the kernel takes connections for a program that hangs.) Asked is how
 *            many people are on the ports; a refusal is an answer too. Nothing is recorded.
 *
 * Prints "ssh=yes|no console=yes|no people=M pid=N": M people on the device ports (0 if not known), N the
 * process that listens on SOCKET, 0 if not known.
 * Exit status 0 if both answer. Each has LIMIT seconds in all, whatever the other side does.
 */
#define _GNU_SOURCE /* struct ucred */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef LIMIT /* (a test's is shorter) */
#define LIMIT 20
#endif

static long long now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static bool wait_for(int fd, short events, long long end)
{
	for (;;) {
		long long left = end - now_ms();
		struct pollfd p = {.fd = fd, .events = events};
		if (left <= 0)
			return false;
		int n = poll(&p, 1, (int)left);
		if (n > 0)
			return true;
		if (n < 0 && errno != EINTR)
			return false;
	}
}

static bool connects(int fd, const struct sockaddr *a, socklen_t len, long long end)
{
	if (connect(fd, a, len) == 0)
		return true;
	int e = 0;
	socklen_t el = sizeof e;
	return errno == EINPROGRESS && wait_for(fd, POLLOUT, end) &&
	       getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el) == 0 && e == 0;
}

/* The first len bytes that come on fd. */
static bool gets_bytes(int fd, char *b, size_t len, long long end)
{
	size_t n = 0;
	while (n < len) {
		if (!wait_for(fd, POLLIN, end))
			return false;
		ssize_t r = read(fd, b + n, len - n);
		if (r < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (r <= 0)
			return false;
		n += (size_t)r;
	}
	return true;
}

static bool ssh_greets(int port)
{
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	long long end = now_ms() + LIMIT * 1000;
	static const char hello[] = "SSH-2.0-", full[] = "Not allowed at this time";
	char b[sizeof full - 1];
	const size_t n = sizeof hello - 1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;
	bool ok = connects(fd, (struct sockaddr *)&a, sizeof a, end) && gets_bytes(fd, b, n, end) &&
		  (memcmp(b, hello, n) == 0 ||
		   (memcmp(b, full, n) == 0 && gets_bytes(fd, b + n, sizeof b - n, end) && memcmp(b, full, sizeof b) == 0));
	close(fd);
	return ok;
}

/* The number in the rest of "OK N\n", 0 if it is none. */
static int number(int fd, long long end)
{
	int n = 0;
	char c;
	for (int i = 0; i < 6 && gets_bytes(fd, &c, 1, end); i++) {
		if (c == '\n')
			return n;
		if (c < '0' || c > '9')
			break;
		n = n * 10 + (c - '0');
	}
	return 0;
}

static bool service_answers(const char *path, int *people, int *pid)
{
	static const char ask[] = "PEOPLE\n";
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	long long end = now_ms() + LIMIT * 1000;
	char b[3];
	if (strlen(path) >= sizeof a.sun_path)
		return false;
	memcpy(a.sun_path, path, strlen(path) + 1);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;
	/* (a queue of connections nobody takes is full: EAGAIN, no service) */
	bool ok = connects(fd, (struct sockaddr *)&a, sizeof a, end) &&
		  send(fd, ask, sizeof ask - 1, MSG_NOSIGNAL) == (ssize_t)(sizeof ask - 1) &&
		  gets_bytes(fd, b, sizeof b, end) && (memcmp(b, "ERR", 3) == 0 || memcmp(b, "OK ", 3) == 0);
	struct ucred c;
	socklen_t cl = sizeof c;
	if (ok && getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &cl) == 0)
		*pid = c.pid;
	if (ok && b[0] == 'O')
		*people = number(fd, end);
	close(fd);
	return ok;
}

int main(int argc, char **argv)
{
	char *end = NULL;
	long port = argc == 3 ? strtol(argv[1], &end, 10) : 0;
	if (argc != 3 || end == argv[1] || *end != '\0' || port < 1 || port > 65535) {
		fputs("usage: con-answers PORT SOCKET\n", stderr);
		return 2;
	}
	int people = 0, pid = 0;
	bool ssh = ssh_greets((int)port), con = service_answers(argv[2], &people, &pid);
	printf("ssh=%s console=%s people=%d pid=%d\n", ssh ? "yes" : "no", con ? "yes" : "no", people, pid);
	return ssh && con ? 0 : 1;
}
