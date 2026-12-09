// SPDX-License-Identifier: GPL-2.0-only
/*
 * slc-porttest: send a known stream out of serial ports and check what comes back.
 *
 *   slc-porttest [-b BAUD] [-f FORMAT] [-F none|rtscts] [-l external|internal]
 *                  [-t SECONDS | -n BYTES] [-p PARTNER] DEVICE...
 *
 * Each DEVICE is tested by its own process, all at once. A port must return its own
 * stream: through a loopback plug (-l external, the default), or inside the FPGA
 * (-l internal, the TIOCM_LOOP modem bit), or, with -p and one DEVICE, by a cable to
 * PARTNER, where the stream is read instead. With -l external the modem lines are tried
 * first: CTS must follow RTS and DSR must follow DTR, as a loopback plug wires them.
 *
 * One line per device, then PASS or FAIL:
 *   ttyM0: sent=N received=N wrong=N missing=N extra=N lines=ok seconds=S
 * Exit status: 0 every device clean, 1 not, 2 wrong usage.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* The kernel's "loop the port back inside the chip" modem bit; the C library may not name it. */
#ifndef TIOCM_LOOP
#define TIOCM_LOOP	0x8000
#endif

#define QUIET_MS	3000	/* give up when nothing has come back for this long */
#define AHEAD		1024	/* most bytes sent and not yet seen back */

struct options {
	speed_t speed;
	int bits, parity /* 0 none, 1 odd, 2 even */, stop2, rtscts, internal;
	double seconds;
	unsigned long bytes;	/* 0: run for seconds */
	const char *partner;
};

static int usage(void)
{
	fputs("usage: slc-porttest [-b BAUD] [-f 8N1|7E1|7O1|8E1|8O1|8N2] [-F none|rtscts]\n"
	      "                      [-l external|internal] [-t SECONDS | -n BYTES] [-p PARTNER] DEVICE...\n",
	      stderr);
	return 2;
}

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Byte i of the stream for a device: any byte can be computed by itself. */
static unsigned char stream(uint64_t seed, uint64_t i)
{
	uint64_t x = seed + (i + 1) * 0x9e3779b97f4a7c15ull;

	x = (x ^ x >> 30) * 0xbf58476d1ce4e5b9ull;
	x = (x ^ x >> 27) * 0x94d049bb133111ebull;
	return (unsigned char)(x >> 56);
}

static uint64_t seed_of(const char *name)
{
	uint64_t h = 1469598103934665603ull;

	while (*name)
		h = (h ^ (unsigned char)*name++) * 1099511628211ull;
	return h;
}

static int open_port(const char *path, const struct options *o)
{
	struct termios t;
	int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);

	if (fd < 0)
		return -1;
	if (tcgetattr(fd, &t)) {
		close(fd);
		return -1;
	}
	cfmakeraw(&t);
	t.c_cflag &= ~(CSIZE | PARENB | PARODD | CSTOPB | CRTSCTS);
	t.c_cflag |= CLOCAL | CREAD | (o->bits == 7 ? CS7 : CS8);
	if (o->parity)
		t.c_cflag |= PARENB | (o->parity == 1 ? PARODD : 0);
	if (o->stop2)
		t.c_cflag |= CSTOPB;
	if (o->rtscts)
		t.c_cflag |= CRTSCTS;
	t.c_cc[VMIN] = 0;
	t.c_cc[VTIME] = 0;
	cfsetspeed(&t, o->speed);
	if (tcsetattr(fd, TCSANOW, &t)) {
		close(fd);
		return -1;
	}
	return fd;
}

static int modem_bit(int fd, int bit, int on)
{
	return ioctl(fd, on ? TIOCMBIS : TIOCMBIC, &bit);
}

static int line_is(int fd, int bit)
{
	int v = 0;

	usleep(50000);
	if (ioctl(fd, TIOCMGET, &v))
		return -1;
	return (v & bit) != 0;
}

/* CTS must follow RTS and DSR must follow DTR. Leaves both outputs on. */
static const char *check_lines(int fd)
{
	int v;

	if (ioctl(fd, TIOCMGET, &v))
		return "skipped";		/* not a port with modem lines */
	if (modem_bit(fd, TIOCM_RTS, 0) || line_is(fd, TIOCM_CTS) != 0 ||
	    modem_bit(fd, TIOCM_RTS, 1) || line_is(fd, TIOCM_CTS) != 1)
		return "cts-stuck";
	if (modem_bit(fd, TIOCM_DTR, 0) || line_is(fd, TIOCM_DSR) != 0 ||
	    modem_bit(fd, TIOCM_DTR, 1) || line_is(fd, TIOCM_DSR) != 1)
		return "dsr-stuck";
	return "ok";
}

/* Test one device; returns the process's exit status. */
static int test_device(const char *path, const struct options *o)
{
	const char *name = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
	const char *lines = "skipped", *note = "";
	unsigned char mask = o->bits == 7 ? 0x7f : 0xff;
	uint64_t seed = seed_of(name), sent = 0, next = 0, received = 0, wrong = 0, missing = 0, extra = 0;
	double start, last_rx, deadline;
	char line[256];
	int tx, rx, n, sending = 1, ok, complete = 0;

	tx = open_port(path, o);
	if (tx < 0) {
		n = snprintf(line, sizeof(line), "%s: cannot open (%s)\n", name, strerror(errno));
		if (write(1, line, (size_t)n) < 0)
			return 1;
		return 1;
	}
	rx = tx;
	if (o->partner) {
		rx = open_port(o->partner, o);
		if (rx < 0) {
			n = snprintf(line, sizeof(line), "%s: cannot open the partner %s (%s)\n", name,
				     o->partner, strerror(errno));
			if (write(1, line, (size_t)n) < 0)
				return 1;
			return 1;
		}
	}

	if (o->internal) {
		if (modem_bit(tx, TIOCM_LOOP, 1))
			note = " (no internal loopback on this device)";
	} else if (!o->partner) {
		lines = check_lines(tx);
	}
	modem_bit(tx, TIOCM_RTS | TIOCM_DTR, 1);
	usleep(100000);			/* let anything old arrive, then throw it away */
	tcflush(rx, TCIOFLUSH);
	if (rx != tx)
		tcflush(tx, TCIOFLUSH);

	start = last_rx = now();
	deadline = start + o->seconds;
	for (;;) {
		struct pollfd p[2] = { { rx, POLLIN, 0 }, { tx, 0, 0 } };
		unsigned char buf[512];
		double t = now();
		ssize_t k;

		if (sending && (o->bytes ? sent >= o->bytes : t >= deadline))
			sending = 0;
		if (!sending && next >= sent) {
			complete = 1;
			break;				/* all of it is back */
		}
		if (sent > next && (t - last_rx) * 1000 > QUIET_MS) {
			if (!received)
				note = " no data";
			break;				/* the rest is not coming */
		}
		if (sending && sent - next < AHEAD)
			p[1].events = POLLOUT;
		if (poll(p, 2, 100) < 0 && errno != EINTR)
			break;

		if (p[1].revents & POLLOUT) {
			size_t want = sizeof(buf) / 2;

			if (o->bytes && o->bytes - sent < want)
				want = (size_t)(o->bytes - sent);
			for (size_t i = 0; i < want; i++)
				buf[i] = stream(seed, sent + i) & mask;	/* 7 data bits carry 7 */
			k = write(tx, buf, want);
			if (k > 0) {
				if (sent == next)
					last_rx = now();	/* the quiet clock starts when something is owed */
				sent += (uint64_t)k;
			}
		}
		if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			k = read(rx, buf, sizeof(buf));
			/* A port that was hung up or taken away reads as an error, or as the end
			 * of a file, for ever after. */
			if ((k < 0 && errno != EAGAIN && errno != EINTR) ||
			    (k == 0 && (p[0].revents & (POLLHUP | POLLERR)))) {
				note = " (the port was closed under the test)";
				break;
			}
			for (ssize_t i = 0; i < k; i++) {
				unsigned char b = buf[i];

				received++;
				if (b == (stream(seed, next) & mask)) {
					next++;
				} else if (next + 1 < sent && b == (stream(seed, next + 1) & mask)) {
					missing++;		/* one byte never came */
					next += 2;
				} else if (next && b == (stream(seed, next - 1) & mask)) {
					extra++;		/* the last one came twice */
				} else {
					wrong++;
					next++;
				}
			}
			if (k > 0)
				last_rx = now();
		}
	}
	if (next < sent)
		missing += sent - next;
	/* Everything came back. Listen a moment longer: a byte too many at the very end
	 * (the last one repeated) would otherwise never be read. */
	if (complete) {
		struct pollfd p = { rx, POLLIN, 0 };
		unsigned char buf[64];
		ssize_t k;

		while (poll(&p, 1, 200) > 0 && (k = read(rx, buf, sizeof(buf))) > 0) {
			received += (uint64_t)k;
			extra += (uint64_t)k;
		}
	}
	if (o->internal)
		modem_bit(tx, TIOCM_LOOP, 0);

	ok = sent && received == sent && !wrong && !missing && !extra &&
	     (!strcmp(lines, "ok") || !strcmp(lines, "skipped"));
	n = snprintf(line, sizeof(line),
		     "%s: sent=%llu received=%llu wrong=%llu missing=%llu extra=%llu lines=%s seconds=%.1f%s\n",
		     name, (unsigned long long)sent, (unsigned long long)received,
		     (unsigned long long)wrong, (unsigned long long)missing, (unsigned long long)extra,
		     lines, now() - start, note);
	if (write(1, line, (size_t)n) < 0)
		return 1;
	return ok ? 0 : 1;
}

static int parse_speed(const char *s, speed_t *speed)
{
	static const struct { const char *name; speed_t speed; } t[] = {
		{ "300", B300 }, { "600", B600 }, { "1200", B1200 }, { "2400", B2400 },
		{ "4800", B4800 }, { "9600", B9600 }, { "19200", B19200 }, { "38400", B38400 },
		{ "57600", B57600 }, { "115200", B115200 }, { "230400", B230400 },
	};

	for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++)
		if (!strcmp(s, t[i].name)) {
			*speed = t[i].speed;
			return 0;
		}
	return -1;
}

static int parse_format(const char *s, struct options *o)
{
	if (strlen(s) != 3 || (s[0] != '7' && s[0] != '8') || !strchr("NEO", s[1]) ||
	    (s[2] != '1' && s[2] != '2'))
		return -1;
	o->bits = s[0] - '0';
	o->parity = s[1] == 'N' ? 0 : s[1] == 'O' ? 1 : 2;
	o->stop2 = s[2] == '2';
	return 0;
}

int main(int argc, char **argv)
{
	struct options o = { .speed = B9600, .bits = 8, .seconds = 10 };
	int c, have_t = 0, have_n = 0, failed = 0, ndev;
	char *end;

	while ((c = getopt(argc, argv, "b:f:F:l:t:n:p:")) != -1) {
		switch (c) {
		case 'b':
			if (parse_speed(optarg, &o.speed))
				return usage();
			break;
		case 'f':
			if (parse_format(optarg, &o))
				return usage();
			break;
		case 'F':
			if (!strcmp(optarg, "rtscts"))
				o.rtscts = 1;
			else if (strcmp(optarg, "none"))
				return usage();
			break;
		case 'l':
			if (!strcmp(optarg, "internal"))
				o.internal = 1;
			else if (strcmp(optarg, "external"))
				return usage();
			break;
		case 't':
			o.seconds = strtod(optarg, &end);
			if (*end || o.seconds <= 0)
				return usage();
			have_t = 1;
			break;
		case 'n':
			o.bytes = strtoul(optarg, &end, 10);
			if (*end || !o.bytes)
				return usage();
			have_n = 1;
			break;
		case 'p':
			o.partner = optarg;
			break;
		default:
			return usage();
		}
	}
	ndev = argc - optind;
	if (ndev < 1 || (have_t && have_n) || (o.partner && ndev != 1))
		return usage();
	if (have_n)
		o.seconds = 1e9;	/* as long as the bytes take */

	fflush(stdout);
	for (int i = optind; i < argc; i++) {
		pid_t pid = fork();

		if (pid < 0) {
			perror("slc-porttest: fork");
			failed = 1;
		} else if (pid == 0) {
			_exit(test_device(argv[i], &o));
		}
	}
	for (;;) {
		int status;

		if (wait(&status) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (!WIFEXITED(status) || WEXITSTATUS(status))
			failed = 1;
	}
	puts(failed ? "FAIL" : "PASS");
	return failed;
}
