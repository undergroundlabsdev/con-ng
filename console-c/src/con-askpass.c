/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-askpass gives a defined system's password to the outbound SSH client
 * (/usr/libexec/con-ng/ssh), which runs it as its SSH_ASKPASS: it connects to the console
 * service's one-use socket named in CON_NG_ASKPASS and prints what it is given, one line
 * (Go's cmd/con-askpass and internal/askpass, with their texts). The prompt (its argument) is
 * not looked at. Nothing given is exit status 1, which OpenSSH takes as a cancelled prompt.
 *
 * It is a program of its own, with nothing of the service's in it.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX 1024 /* the most a password may be (systems.h) */

static int no(const char *what, const char *why)
{
	fprintf(stderr, "con-askpass: %s%s\n", what, why);
	return 1;
}

int main(void)
{
	const char *path = getenv("CON_NG_ASKPASS");
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	struct timeval tv = {.tv_sec = 10}; /* the service answers at once or not at all */
	static char buf[MAX + 2];
	size_t got = 0;
	if (path == NULL || path[0] == '\0')
		return no("CON_NG_ASKPASS is not set", "");
	if (strlen(path) >= sizeof sa.sun_path)
		return no("the service's socket: ", strerror(ENAMETOOLONG));
	memcpy(sa.sun_path, path, strlen(path) + 1);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return no(strerror(errno), "");
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0)
		return no("the service's socket: ", strerror(errno));
	while (got <= MAX) {
		ssize_t n = read(fd, buf + got, MAX + 1 - got);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return no(strerror(errno), "");
		if (n == 0)
			break;
		got += (size_t)n;
	}
	if (got == 0)
		return no("the service gave nothing", "");
	if (got > MAX)
		return no("the service gave too much", "");
	buf[got++] = '\n';
	return write(STDOUT_FILENO, buf, got) == (ssize_t)got ? 0 : 1;
}
