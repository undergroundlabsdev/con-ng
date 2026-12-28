/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tpty.h: the serial tests' helpers. Ports are pty pairs: the code under test opens the
 * slave by its path, as it would /dev/ttyM0, and the test plays the device on the master.
 * Include it first, before t.h (it renames libc's declaration of ioctl so that it can
 * define its own).
 *
 * The test binary's own ioctl(2) takes the place of libc's for the code linked into it (the
 * module objects are linked into each test binary): it makes the system call and records
 * the breaks (TIOCSBRK, TIOCCBRK), flushes (TCFLSH) and settings (TCSETS*) asked for, with
 * the time, in t_ioctls, and the settings of the last TCSETS in t_tcsets. Its close(2)
 * records closes in t_ioctls as T_CLOSE, and the close of t_slow_close_fd (once) takes
 * t_slow_close_ms first, as a serial port's close waiting for its output. Production code
 * has no hook. (The hub closes on a thread of its own: the records are taken atomically.)
 *
 * A pty's driver has no break, and Linux answers TIOCSBRK and TIOCCBRK on one with 0, doing
 * nothing; qemu-user does not know those two requests and answers ENOTTY. On a tty this
 * ioctl then answers as Linux does (0) and sets t_break_faked, so that the test of the
 * break's timing runs under qemu as well; see test_hub.c's break test.
 */
#ifndef CONSOLE_C_TESTS_TPTY_H
#define CONSOLE_C_TESTS_TPTY_H

#define ioctl t_libc_ioctl_declaration
#include <sys/ioctl.h>
#undef ioctl

#ifdef __SANITIZE_THREAD__
#include <dlfcn.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

struct t_ioctl {
	int fd;
	unsigned long req;
	unsigned long arg;
	int64_t at_ms; /* CLOCK_MONOTONIC */
};

#define T_CLOSE (~0UL)

static struct t_ioctl t_ioctls[256];
static atomic_int t_nioctls;
static atomic_int t_slow_close_fd = -1;
static int t_slow_close_ms;
static atomic_int t_slow_close_done;
/* The next request t_slow_req (once) takes t_slow_req_ms first, as a USB adapter's may. */
static atomic_ulong t_slow_req;
static int t_slow_req_ms;
/* Every request t_hold_req waits until that is another; t_holding: one does. For what must happen
 * while a call has not come back, however slow the machine is. */
static atomic_ulong t_hold_req;
static atomic_int t_holding;
static int t_break_faked;
/* What TIOCSERGETLSR says of the transmitter: 0 as Linux does on a pty (no such request), 1 it
 * still sends, 2 it is empty. */
static __attribute__((unused)) atomic_int t_lsr;
/* What the last TCSETS asked for: a pty keeps CS8 and no parity whatever it is given
 * (Linux's pty_set_termios), so the data bits and the parity are seen here. */
static struct termios t_tcsets;

static int64_t t_mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#ifdef __SANITIZE_THREAD__
__attribute__((no_sanitize("thread"))) /* a test looks at the records while others are made */
#endif
static void t_record(int fd, unsigned long req, unsigned long arg)
{
	int i = atomic_fetch_add(&t_nioctls, 1);
	if (i < (int)(sizeof t_ioctls / sizeof t_ioctls[0]))
		t_ioctls[i] = (struct t_ioctl){fd, req, arg, t_mono_ms()};
	else
		atomic_fetch_sub(&t_nioctls, 1);
}

/* The close itself. ThreadSanitizer must see it, by its own close: with the bare system call a
 * number stays open to it for ever, and the next thread that the kernel gives the number to is
 * reported as racing with the one that had it (seen with closedir, which it does see). */
static int t_real_close(int fd)
{
#ifdef __SANITIZE_THREAD__
	static _Atomic(void *) next;
	void *f = atomic_load(&next);
	if (f == NULL)
		atomic_store(&next, f = dlsym(RTLD_NEXT, "close"));
	int (*real)(int);
	memcpy(&real, &f, sizeof real);
	return real(fd);
#else
	return (int)syscall(SYS_close, fd);
#endif
}

int close(int fd)
{
	int want = fd; /* the exchange writes the value it found into want */
	int slow = fd >= 0 && atomic_compare_exchange_strong(&t_slow_close_fd, &want, -1);
	if (slow)
		usleep((useconds_t)t_slow_close_ms * 1000);
	t_record(fd, T_CLOSE, 0);
	int r = t_real_close(fd);
	if (slow)
		atomic_store(&t_slow_close_done, 1);
	return r;
}

#ifdef __GLIBC__
int ioctl(int fd, unsigned long req, ...)
#else
int ioctl(int fd, int req, ...)
#endif
{
	va_list ap;
	va_start(ap, req);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	unsigned long r = (unsigned long)(unsigned)req;
	int brk = r == TIOCSBRK || r == TIOCCBRK || r == TIOCMBIC || r == TIOCMBIS;
	if (brk || r == TCFLSH || r == TCSETS || r == TCSETSW || r == TCSETSF)
		t_record(fd, r, (unsigned long)arg);
	unsigned long want = r;
	if (r != 0 && atomic_compare_exchange_strong(&t_slow_req, &want, 0))
		usleep((useconds_t)t_slow_req_ms * 1000);
	while (r != 0 && atomic_load(&t_hold_req) == r) {
		atomic_store(&t_holding, 1);
		usleep(1000);
	}
	if (r == TCSETS && arg != NULL)
		memcpy(&t_tcsets, arg, sizeof t_tcsets);
	if (r == TIOCSERGETLSR && atomic_load(&t_lsr) != 0) {
		*(int *)arg = atomic_load(&t_lsr) == 2 ? TIOCSER_TEMT : 0;
		return 0;
	}
	long ret = syscall(SYS_ioctl, fd, r, arg);
	if (ret == -1 && errno == ENOTTY && brk && isatty(fd)) {
		t_break_faked = 1;
		ret = 0;
	}
	return (int)ret;
}

/* From now on requests req are held; 0: no more. */
static __attribute__((unused)) void t_hold(unsigned long req)
{
	atomic_store(&t_holding, 0);
	atomic_store(&t_hold_req, req);
}

/* The index of the first recorded request req on fd at or after index from, or -1. */
static __attribute__((unused)) int t_find_ioctl(int fd, unsigned long req, int from)
{
	for (int i = from; i < t_nioctls; i++)
		if (t_ioctls[i].fd == fd && t_ioctls[i].req == req)
			return i;
	return -1;
}

/* A pty pair: m the master (the device's side, not blocking), s the slave held open by
 * the test (for its settings; it is the same tty the code under test opens by path). */
struct tpty {
	int m, s;
	char path[64];
};

/* 0, or -1 with the reason on stderr. */
static __attribute__((unused)) int tpty_open(struct tpty *p)
{
	p->m = p->s = -1;
	p->m = posix_openpt(O_RDWR | O_NOCTTY);
	if (p->m < 0 || grantpt(p->m) != 0 || unlockpt(p->m) != 0 ||
	    ptsname_r(p->m, p->path, sizeof p->path) != 0) {
		perror("tpty_open: the master");
		return -1;
	}
	fcntl(p->m, F_SETFL, fcntl(p->m, F_GETFL) | O_NONBLOCK);
	fcntl(p->m, F_SETFD, FD_CLOEXEC);
	p->s = open(p->path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (p->s < 0) {
		perror("tpty_open: the slave");
		return -1;
	}
	return 0;
}

/* The slave stays open until the program ends. The code under test may go on opening the path;
 * with both ends closed the kernel gives the number to the next who asks, another test program or
 * a person's terminal, and that one's bytes would be read and flushed. So the path is no file any more,
 * and nobody else's. */
static __attribute__((unused)) void tpty_close(struct tpty *p)
{
	if (p->m >= 0)
		close(p->m);
	p->m = p->s = -1;
}

#endif
