/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * log-ask [SOCKET]: does syslogd take lines? console-sync asks (usr/lib/con-ng/syslogd-watch).
 *
 * Sends an empty datagram to /dev/log, which BusyBox's syslogd passes over without a word, and
 * waits for room at most 2 s. It waits in the kernel's queue like any other writer, so its turn
 * comes with a syslogd that is slow, or flooded, but takes lines. Ends with 0: it was taken;
 * 1: no room in all that time; 2: nobody has the socket.
 */
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

int main(int argc, char **argv)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	const char *path = argc > 1 ? argv[1] : "/dev/log";
	struct timeval most = {.tv_sec = 2};
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || strlen(path) >= sizeof a.sun_path || setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &most, sizeof most) != 0)
		return 0; /* nothing is known: that ends no syslogd */
	strcpy(a.sun_path, path);
	if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0 && send(fd, "", 0, MSG_NOSIGNAL) == 0)
		return 0;
	switch (errno) {
	case EAGAIN: return 1;
	case ENOENT:
	case ECONNREFUSED: return 2;
	}
	return 0;
}
