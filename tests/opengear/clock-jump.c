/* SPDX-License-Identifier: GPL-2.0-only
 *
 * clock-jump.so: preloaded (LD_PRELOAD) into the image's programs under qemu-user by
 * test_clock_jump.sh. The wall clock they see is the machine's and the seconds in the file
 * CLOCK_JUMP names, read at every call: writing there makes their clock jump, and no other. Their
 * monotonic clock goes on as it was, as on a unit whose clock is set.
 *
 * Built with the image's own compiler (musl: the headers name the 64-bit functions).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_clock_gettime64 /* 64-bit machines (test_udhcpd_clock.sh) */
#define SYS_clock_gettime64 SYS_clock_gettime
#endif

static long long jump(void)
{
	char text[32];
	int was = errno;
	const char *name = getenv("CLOCK_JUMP");
	int fd = name != NULL ? open(name, O_RDONLY | O_CLOEXEC) : -1;
	ssize_t n = fd >= 0 ? read(fd, text, sizeof text - 1) : 0;
	if (fd >= 0)
		close(fd);
	errno = was;
	text[n > 0 ? n : 0] = '\0';
	return strtoll(text, NULL, 10);
}

int clock_gettime(clockid_t id, struct timespec *ts)
{
	long long t[2];
	if (syscall(SYS_clock_gettime64, id, t) != 0)
		return -1;
	ts->tv_sec = t[0] + (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE ? jump() : 0);
	ts->tv_nsec = (long)t[1];
	return 0;
}

time_t time(time_t *out)
{
	struct timespec ts = {0};
	clock_gettime(CLOCK_REALTIME, &ts);
	if (out != NULL)
		*out = ts.tv_sec;
	return ts.tv_sec;
}

int gettimeofday(struct timeval *restrict tv, void *restrict zone)
{
	struct timespec ts = {0};
	(void)zone;
	clock_gettime(CLOCK_REALTIME, &ts);
	tv->tv_sec = ts.tv_sec;
	tv->tv_usec = ts.tv_nsec / 1000;
	return 0;
}
