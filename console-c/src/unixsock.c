/* SPDX-License-Identifier: GPL-2.0-only */
/* unixsock: see unixsock.h. The model is console/internal/unixsock/unixsock.go. */
#include "unixsock.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "safefile.h"

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	int saved = errno;
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	errno = saved;
	return -1;
}

static void close_keep_errno(int fd)
{
	int saved = errno;
	close(fd);
	errno = saved;
}

/* Whether a socket at sa takes connections (or would, its backlog full). */
static int live(const struct sockaddr_un *sa)
{
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return 0;
	int rc = connect(fd, (const struct sockaddr *)sa, sizeof *sa);
	int is = rc == 0 || errno == EAGAIN || errno == EINPROGRESS;
	close(fd);
	return is;
}

int unixsock_listen(const char *path, mode_t mode, char *err, size_t errlen)
{
	size_t n = strlen(path);
	if (n > UNIXSOCK_PATH_MAX) {
		errno = ENAMETOOLONG;
		return fail(err, errlen,
			    "the socket's path is too long (%zu bytes; a socket's name can have "
			    "107): %s", n, path);
	}
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	memcpy(sa.sun_path, path, n);
	struct stat st;
	if (lstat(path, &st) == 0) {
		if (!S_ISSOCK(st.st_mode)) {
			errno = EEXIST;
			return fail(err, errlen, "%s exists and is not a socket", path);
		}
		if (live(&sa)) {
			errno = EADDRINUSE;
			return fail(err, errlen, "%s is in use: is the service already running?",
				    path);
		}
		if (unlink(path) != 0)
			return fail(err, errlen, "remove %s: %s", path, safefile_errstr(errno));
	}
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return fail(err, errlen, "listen unix %s: socket: %s", path, safefile_errstr(errno));
	mode_t old = umask(~mode & 0777);
	int rc = bind(fd, (struct sockaddr *)&sa, sizeof sa);
	umask(old);
	if (rc != 0) {
		fail(err, errlen, "listen unix %s: bind: %s", path, safefile_errstr(errno));
		close_keep_errno(fd);
		return -1;
	}
	if (listen(fd, SOMAXCONN) != 0) {
		fail(err, errlen, "listen unix %s: listen: %s", path, safefile_errstr(errno));
		close_keep_errno(fd);
		unlink(path);
		return -1;
	}
	return fd;
}

void unixsock_close(int fd, const char *path)
{
	if (fd < 0)
		return;
	close(fd);
	unlink(path);
}

int unixsock_peer_uid(int fd, uid_t *uid)
{
	struct ucred cred;
	socklen_t len = sizeof cred;
	if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0)
		return -1;
	if (len != sizeof cred) {
		errno = EINVAL;
		return -1;
	}
	*uid = cred.uid;
	return 0;
}
