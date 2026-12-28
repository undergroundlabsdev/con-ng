/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What the console services do with a USB serial adapter's tty, call for call, in qemu
 * (tests/usb_serial/run.sh). Each call's longest time is told at the end.
 *
 *   port echo TTY              send back what comes, for ever (the other end of a gadget)
 *   port data TTY KIB          KIB sent and compared as it comes back; exit 0 if all did
 *   port storm SEED            open any adapter there is, use it, close it, for ever: unplugs come
 *                              at any moment, a close comes up to 1 s after one; exit 0 if any
 *                              was opened and any went away while open
 *   port sysfs                 read the adapters' files in /sys, for ever
 *   port close TTY             pending output and a close; exit 0 if there was some and the
 *                              close took less than 2 s
 *   port modem TTY N           opens it, and N ms later tells the modem lines
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

enum { OPEN, SETS, GETS, FLUSH, POLL, READ, WRITE, MGET, BRK, CLOSE, SYSFS, OPS };
static const char *const names[OPS] = {"open", "TCSETS", "TCGETS", "TCFLSH", "poll", "read", "write", "TIOCMGET", "break", "close", "sysfs"};
static long most[OPS], count[OPS], failed[OPS], opens, hups;
static volatile sig_atomic_t stop;

static long now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}
static long timed(int op, long t0, long r)
{
	long t = now() - t0;
	int e = errno;
	if (t > most[op])
		most[op] = t;
	count[op]++;
	if (r < 0 && e != EAGAIN)
		failed[op]++;
	errno = e;
	return r;
}
#define T(op, call) timed(op, now(), (call))

static void on_term(int s)
{
	(void)s;
	stop = 1;
}

static int line(int fd, speed_t b, int flow)
{
	struct termios t;
	if (T(GETS, tcgetattr(fd, &t)) != 0)
		return -1;
	cfmakeraw(&t);
	t.c_cflag |= CLOCAL | CREAD;
	t.c_cflag &= ~(unsigned)CRTSCTS;
	if (flow)
		t.c_cflag |= CRTSCTS;
	cfsetspeed(&t, b);
	if (T(SETS, tcsetattr(fd, TCSANOW, &t)) != 0)
		return -1;
	return (int)T(GETS, tcgetattr(fd, &t));
}

static int start(const char *tty)
{
	int fd = (int)T(OPEN, open(tty, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC));
	if (fd < 0)
		return -1;
	opens++;
	line(fd, B9600, 0);
	T(FLUSH, tcflush(fd, TCIOFLUSH));
	return fd;
}
static void end(int fd)
{
	T(FLUSH, tcflush(fd, TCOFLUSH));
	T(CLOSE, close(fd));
}

/* One look at the port; -1 when it is gone. */
static int look(int fd, int ms)
{
	char b[4096];
	struct pollfd p = {fd, POLLIN, 0};
	T(POLL, poll(&p, 1, ms) * 0);
	if (p.revents & (POLLHUP | POLLERR))
		return -1;
	if (!(p.revents & POLLIN))
		return 0;
	long n = T(READ, read(fd, b, sizeof b));
	return n > 0 || (n < 0 && errno == EAGAIN) ? 0 : -1;
}

static void storm(void)
{
	static const speed_t speeds[] = {B9600, B115200, B19200, B1200};
	while (!stop) {
		char tty[300] = "";
		int seen = 0;
		DIR *d = opendir("/dev");
		for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;)
			if ((strncmp(e->d_name, "ttyUSB", 6) == 0 || strncmp(e->d_name, "ttyACM", 6) == 0) && rand() % ++seen == 0)
				snprintf(tty, sizeof tty, "/dev/%s", e->d_name);
		if (d != NULL)
			closedir(d);
		int fd = tty[0] != '\0' ? start(tty) : -1;
		if (fd < 0) {
			usleep(2000);
			continue;
		}
		{
			int gone = 0, brk = 0;
			char b[300];
			memset(b, 'x', sizeof b);
			for (int n = rand() % 60; n > 0 && !gone && !stop; n--) {
				switch (rand() % 8) {
				case 0: case 1: T(WRITE, write(fd, b, 1 + (size_t)rand() % (sizeof b - 1))); break;
				case 2: { int m; T(MGET, ioctl(fd, TIOCMGET, &m)); break; }
				case 3: line(fd, speeds[rand() % 4], rand() % 2); break;
				case 4: T(BRK, ioctl(fd, brk ? TIOCCBRK : TIOCSBRK)); brk = !brk; break;
				default: gone = look(fd, rand() % 20) < 0;
				}
			}
			hups += gone;
			if (gone && rand() % 2)
				usleep((useconds_t)(rand() % 1000) * 1000);
		}
		end(fd);
	}
}

static void read_file(const char *dir, const char *name)
{
	char p[PATH_MAX], b[300];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	long t0 = now();
	int fd = open(p, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		ssize_t n = read(fd, b, sizeof b);
		(void)n;
		close(fd);
	}
	timed(SYSFS, t0, 0);
}
static void sysfs(void)
{
	static const char *const files[] = {"idVendor", "idProduct", "devnum", "serial", "product"};
	while (!stop) {
		DIR *d = opendir("/sys/class/tty");
		for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
			char p[400], r[PATH_MAX], *s;
			if (strncmp(e->d_name, "ttyUSB", 6) != 0 && strncmp(e->d_name, "ttyACM", 6) != 0)
				continue;
			snprintf(p, sizeof p, "/sys/class/tty/%s/device", e->d_name);
			if (realpath(p, r) == NULL)
				continue;
			for (int up = 0; up < 3 && (s = strrchr(r, '/')) != NULL; up++, *s = '\0') {
				read_file(r, "bInterfaceNumber");
				for (size_t i = 0; i < sizeof files / sizeof *files; i++)
					read_file(r, files[i]);
				if ((s = strrchr(r, '/')) == NULL)
					break;
			}
		}
		if (d != NULL)
			closedir(d);
		usleep(5000);
	}
}

static int data(const char *tty, long kib)
{
	int fd = start(tty);
	if (fd < 0)
		return 1;
	line(fd, B115200, 0);
	long all = kib * 1024, out = 0, in = 0, last = now();
	while (in < all && now() - last < 10000) {
		unsigned char b[512];
		struct pollfd p = {fd, (short)(POLLIN | (out < all && out - in < 2048 ? POLLOUT : 0)), 0};
		poll(&p, 1, 1000);
		if (p.revents & POLLOUT) {
			long n = all - out < 512 ? all - out : 512;
			for (long i = 0; i < n; i++)
				b[i] = (unsigned char)((out + i) * 7 + (out + i) / 251);
			n = write(fd, b, (size_t)n);
			if (n > 0)
				out += n;
		}
		if (p.revents & POLLIN) {
			long n = read(fd, b, sizeof b);
			for (long i = 0; i < n; i++, in++)
				if (b[i] != (unsigned char)(in * 7 + in / 251)) {
					printf("byte %ld came back wrong\n", in);
					return 1;
				}
			last = now();
		}
		if (p.revents & (POLLHUP | POLLERR)) {
			hups++;
			break;
		}
	}
	end(fd);
	printf("%ld of %ld bytes sent, %ld back%s\n", out, all, in, hups ? ", hung up" : "");
	return in == all ? 0 : 1;
}

/* Write until the driver takes no more, for a second at most: what was written. */
static long fill(int fd, const char *b, size_t len)
{
	long all = 0;
	for (int i = 0; i < 100; i++) {
		long n = write(fd, b, len);
		if (n > 0)
			all += n;
		else
			usleep(10000);
	}
	return all;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	struct sigaction a = {.sa_handler = on_term};
	sigaction(SIGTERM, &a, NULL);
	const char *what = argc > 1 ? argv[1] : "";
	if (strcmp(what, "data") == 0 && argc == 4)
		return data(argv[2], atol(argv[3]));
	if (strcmp(what, "echo") == 0 && argc == 3) {
		char b[512];
		for (;;) { /* (an unplugging hangs the gadget's tty up: open it again) */
			int fd = open(argv[2], O_RDWR | O_NOCTTY);
			ssize_t n, w;
			if (fd < 0) {
				usleep(10000);
				continue;
			}
			line(fd, B115200, 0);
			while ((n = read(fd, b, sizeof b)) > 0)
				for (ssize_t at = 0; at < n; at += w)
					if ((w = write(fd, b + at, (size_t)(n - at))) <= 0)
						break;
			close(fd);
			usleep(10000);
		}
	}
	if (strcmp(what, "close") == 0 && argc == 3) {
		int fd = start(argv[2]);
		if (fd < 0)
			return 1;
		char b[2000];
		memset(b, 'y', sizeof b);
		long n = fill(fd, b, sizeof b);
		usleep(300000);
		int left = 0;
		ioctl(fd, TIOCOUTQ, &left);
		T(CLOSE, close(fd));
		printf("close with %d of %ld bytes pending: %ld ms\n", left, n, most[CLOSE]);
		return left == 0 || most[CLOSE] >= 2000;
	}
	if (strcmp(what, "modem") == 0 && argc == 4) {
		int m = 0, fd = start(argv[2]);
		if (fd < 0)
			return 1;
		usleep((useconds_t)atoi(argv[3]) * 1000);
		if (ioctl(fd, TIOCMGET, &m) != 0)
			return 1;
		printf("%s%s%s\n", m & TIOCM_CD ? "DCD " : "", m & TIOCM_DSR ? "DSR " : "", m & TIOCM_RI ? "RI " : "");
		end(fd);
		return 0;
	}
	if (strcmp(what, "storm") == 0 && argc == 3) {
		srand((unsigned)atoi(argv[2]));
		storm();
	} else if (strcmp(what, "sysfs") == 0) {
		sysfs();
	} else {
		return 2;
	}
	printf("%s: %ld opens, %ld gone while open;", what, opens, hups);
	for (int i = 0; i < OPS; i++)
		if (count[i] > 0)
			printf(" %s %ld (%ld failed) %ld ms;", names[i], count[i], failed[i], most[i]);
	printf("\n");
	return strcmp(what, "storm") == 0 && (opens == 0 || hups == 0);
}
