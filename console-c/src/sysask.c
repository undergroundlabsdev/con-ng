/* SPDX-License-Identifier: GPL-2.0-only */
/* sysask: see sysask.h. */
#include "sysask.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

void sysask_init(struct sysask *a, struct loop *l, const char *path)
{
	*a = (struct sysask){.l = l, .fd = -1};
	snprintf(a->path, sizeof a->path, "%s", path);
}

void sysask_close(struct sysask *a)
{
	if (a->fd >= 0) {
		loop_del_fd(a->l, a->fd);
		close(a->fd);
		a->fd = -1;
	}
	if (a->password != NULL) {
		explicit_bzero(a->password, strlen(a->password));
		free(a->password);
		a->password = NULL;
	}
	if (a->path[0] != '\0')
		unlink(a->path);
}

/* Process pid's parent, 0 if it cannot be told. */
static pid_t parent_of(pid_t pid)
{
	char path[40], b[512];
	snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, b, sizeof b - 1);
	close(fd);
	if (n <= 0)
		return 0;
	b[n] = '\0';
	/* "PID (COMM) STATE PPID ...": the name may hold anything, ")" too; it ends at the last */
	const char *at = strrchr(b, ')');
	char state;
	int ppid;
	return at != NULL && sscanf(at + 1, " %c %d", &state, &ppid) == 2 ? (pid_t)ppid : 0;
}

/* The first to connect to the socket: given the password if it is of this account and a child
 * of the client. One use: no other connection is ever taken. */
static void on_ask(struct loop *l, int fd, short revents, void *arg)
{
	struct sysask *a = arg;
	(void)l, (void)revents;
	int c = accept4(fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (c < 0 && (errno == EAGAIN || errno == EINTR || errno == ECONNABORTED))
		return;
	struct ucred cred;
	socklen_t len = sizeof cred;
	/* at most 1024 bytes: a new socket's buffer takes them whole */
	if (c >= 0 && a->client != 0 && getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 &&
	    cred.uid == geteuid() && parent_of(cred.pid) == a->client &&
	    send(c, a->password, strlen(a->password), MSG_NOSIGNAL) == (ssize_t)strlen(a->password))
		a->asked = true;
	if (c >= 0)
		close(c);
	sysask_close(a);
}

int sysask_open(struct sysask *a, const char *password)
{
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	if (strlen(a->path) >= sizeof sa.sun_path) {
		errno = ENAMETOOLONG;
		return -1;
	}
	memcpy(sa.sun_path, a->path, strlen(a->path) + 1);
	if ((a->password = strdup(password)) == NULL || (unlink(a->path) != 0 && errno != ENOENT))
		return -1;
	a->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (a->fd < 0)
		return -1;
	/* (no umask here: other threads make files; the folder is this account's alone) */
	if (bind(a->fd, (struct sockaddr *)&sa, sizeof sa) != 0 || chmod(a->path, 0600) != 0 ||
	    listen(a->fd, 1) != 0)
		return -1;
	return loop_add_fd(a->l, a->fd, POLLIN, on_ask, a);
}
