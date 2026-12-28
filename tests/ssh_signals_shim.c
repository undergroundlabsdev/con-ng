/* SPDX-License-Identifier: GPL-2.0-only */
/* For ssh_signals.py: preloaded into con-consoled (the C one), whose serial ports are
 * pseudo-terminals there, it writes down in $SIGNALS_LOG, one line each and in order, what a
 * device would see: "B" a break begins, "b" it ends, "D" DTR falls, "d" it rises, and "w HEX"
 * for the bytes written. A pseudo-terminal has neither line: they are answered as done. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <termios.h>
#include <unistd.h>

static void note(int fd, const char *what)
{
	char tty[64], line[8400];
	const char *log = getenv("SIGNALS_LOG");
	if (log == NULL || ttyname_r(fd, tty, sizeof tty) != 0)
		return;
	int n = snprintf(line, sizeof line, "%s %s\n", tty, what);
	int f = open(log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (f >= 0) {
		(void)!syscall(SYS_write, f, line, n);
		close(f);
	}
}

int ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	va_start(ap, req);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	const char *what = req == TIOCSBRK ? "B" : req == TIOCCBRK ? "b"
			 : req == TIOCMBIC && *(int *)arg == TIOCM_DTR ? "D"
			 : req == TIOCMBIS && *(int *)arg == TIOCM_DTR ? "d" : NULL;
	if (what == NULL)
		return (int)syscall(SYS_ioctl, fd, req, arg);
	note(fd, what);
	return 0;
}

ssize_t write(int fd, const void *data, size_t len)
{
	ssize_t n = syscall(SYS_write, fd, data, len);
	if (n > 0 && isatty(fd)) {
		char hex[8210] = "w ";
		for (ssize_t i = 0; i < n && i < 4096; i++)
			snprintf(hex + 2 + 2 * i, 3, "%02x", ((const unsigned char *)data)[i]);
		note(fd, hex);
	}
	return n;
}
