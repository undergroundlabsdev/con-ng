/* SPDX-License-Identifier: GPL-2.0-only
 *
 * qemu-break-log.so: preloaded (LD_PRELOAD, after qemu-no-vdso.so) into con-consoled by
 * test_e2e.sh, so that the test can see a break sent to a port. The ports are
 * pseudo-terminals there, and a break on a pseudo-terminal does nothing the other end can
 * see (the pty driver has no break_ctl): so each TIOCSBRK the program asks of the kernel is
 * written, as "TIOCSBRK DEVICE\n" (DEVICE the descriptor's file, /dev/pts/N), to the file
 * named by CON_NG_BREAK_LOG, and then made as it was asked. Nothing else changes.
 *
 * Built with the image's own compiler (musl: ioctl(int, int, ...)).
 */
#define _GNU_SOURCE
#include <asm/ioctls.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int (*real_ioctl)(int, int, ...);

__attribute__((constructor)) static void find_ioctl(void)
{
	real_ioctl = (int (*)(int, int, ...))dlsym(RTLD_NEXT, "ioctl");
}

int ioctl(int fd, int req, ...)
{
	va_list ap;
	va_start(ap, req);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	const char *log = getenv("CON_NG_BREAK_LOG");
	if (req == TIOCSBRK && log != NULL) {
		char link[64], dev[256], line[300];
		snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
		ssize_t n = readlink(link, dev, sizeof dev - 1);
		dev[n > 0 ? n : 0] = '\0';
		int len = snprintf(line, sizeof line, "TIOCSBRK %s\n", dev);
		int out = open(log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0666);
		if (out >= 0) {
			if (write(out, line, (size_t)len) != len) {
				/* the test then sees no break */
			}
			close(out);
		}
	}
	return real_ioctl(fd, req, arg);
}
