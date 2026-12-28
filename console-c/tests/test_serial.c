/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * serial: opening a port and its line settings as console/internal/port/serial.go
 * (termiosFor, contracts §3), on pty pairs (tpty.h).
 */
#include "tpty.h"

#include "t.h"

#include "serial.h"

static const struct line l_7o2 = {.baud = 115200, .data_bits = 7, .parity = 'O', .stop_bits = 2,
				  .rtscts = true};

/* A closed one's path is nobody else's while this program runs: the hub may still try it. */
TEST(a_closed_ones_path_is_not_given_away)
{
	struct tpty p, more[8];
	REQUIRE(tpty_open(&p) == 0);
	char was[sizeof p.path];
	memcpy(was, p.path, sizeof was);
	tpty_close(&p);
	errno = 0;
	CHECK(open(was, O_RDWR | O_NOCTTY | O_NONBLOCK) < 0 && errno == ENOENT);
	for (int i = 0; i < 8; i++) {
		REQUIRE(tpty_open(&more[i]) == 0);
		CHECK(strcmp(more[i].path, was) != 0);
	}
	for (int i = 0; i < 8; i++)
		tpty_close(&more[i]);
}

/* The line is raw, with the settings asked for: the bits termiosFor clears are clear. They
 * are checked in what TCSETS was given, and in what the pty has (but for the data bits and
 * the parity: a pty keeps CS8 and no parity). */
static void check_raw(int fd, speed_t speed, tcflag_t want_c)
{
	struct termios got[2] = {t_tcsets};
	REQUIRE(tcgetattr(fd, &got[1]) == 0);
	for (int i = 0; i < 2; i++) {
		struct termios *t = &got[i];
		tcflag_t mask = CSIZE | PARENB | PARODD | CSTOPB | CRTSCTS | CREAD | CLOCAL;
		if (i == 1)
			mask &= ~(tcflag_t)(CSIZE | PARENB);
		CHECK_INT(t->c_iflag & (IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL |
					IXON | IXOFF | IXANY | INPCK), 0);
		CHECK_INT(t->c_oflag & OPOST, 0);
		CHECK_INT(t->c_lflag & (ECHO | ECHONL | ICANON | ISIG | IEXTEN), 0);
		CHECK_INT(t->c_cflag & CBAUD, speed);
		CHECK_INT(t->c_cflag & mask, (want_c | CREAD | CLOCAL) & mask);
		CHECK_INT(t->c_cc[VMIN], 1);
		CHECK_INT(t->c_cc[VTIME], 0);
	}
}

TEST(open_sets_the_line)
{
	struct tpty p;
	REQUIRE(tpty_open(&p) == 0);
	char err[256] = "";
	int fd = serial_open(p.path, &line_default, err, sizeof err);
	CHECK_STR(err, "");
	REQUIRE(fd >= 0);
	check_raw(p.s, B9600, CS8);
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
	CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	/* opened, set, then both queues thrown away */
	int set = t_find_ioctl(fd, TCSETS, 0);
	int flush = t_find_ioctl(fd, TCFLSH, 0);
	CHECK(set >= 0 && flush > set);
	CHECK(flush >= 0 && t_ioctls[flush].arg == TCIOFLUSH);
	serial_close(fd);

	fd = serial_open(p.path, &l_7o2, err, sizeof err);
	REQUIRE(fd >= 0);
	check_raw(p.s, B115200, CS7 | PARENB | PARODD | CSTOPB | CRTSCTS);
	serial_close(fd);

	struct line e = line_default;
	e.parity = 'E';
	e.baud = 230400;
	fd = serial_open(p.path, &e, err, sizeof err);
	REQUIRE(fd >= 0);
	check_raw(p.s, B230400, CS8 | PARENB);
	serial_close(fd);
	tpty_close(&p);
}

/* What the device sent before the open is not read after it. */
TEST(open_throws_away_what_waited)
{
	struct tpty p;
	REQUIRE(tpty_open(&p) == 0);
	struct termios t;
	REQUIRE(tcgetattr(p.s, &t) == 0);
	cfmakeraw(&t);
	REQUIRE(tcsetattr(p.s, TCSANOW, &t) == 0);
	REQUIRE(write(p.m, "stale", 5) == 5);
	usleep(50000);
	char err[256] = "";
	int fd = serial_open(p.path, &line_default, err, sizeof err);
	REQUIRE(fd >= 0);
	usleep(50000);
	char b[16];
	CHECK_INT(read(fd, b, sizeof b), -1);
	CHECK_INT(errno, EAGAIN);
	REQUIRE(write(p.m, "new", 3) == 3);
	struct pollfd pf = {fd, POLLIN, 0};
	CHECK_INT(poll(&pf, 1, 2000), 1);
	CHECK_INT(read(fd, b, sizeof b), 3);
	CHECK(memcmp(b, "new", 3) == 0);
	serial_close(fd);
	tpty_close(&p);
}

TEST(open_errors_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d != NULL);
	char path[4200], want[4400], err[4400] = "";
	snprintf(path, sizeof path, "%s/ttyM0", d);
	snprintf(want, sizeof want, "open %s: no such file or directory", path);
	CHECK_INT(serial_open(path, &line_default, err, sizeof err), -1);
	CHECK_STR(err, want);

	/* not a tty: the settings cannot be read */
	int f = open(path, O_CREAT | O_WRONLY, 0600);
	REQUIRE(f >= 0);
	close(f);
	snprintf(want, sizeof want, "%s: reading the line settings: inappropriate ioctl for device",
		 path);
	CHECK_INT(serial_open(path, &line_default, err, sizeof err), -1);
	CHECK_STR(err, want);

	/* settings the ports cannot have: refused before the open */
	struct line bad = line_default;
	bad.baud = 9601;
	CHECK_INT(serial_open("/nonexistent/ttyM0", &bad, err, sizeof err), -1);
	CHECK_STR(err, "speed 9601 is not one the ports have");
}

/* New settings reach the open port, the same descriptor, with TCSETS (no drain). */
TEST(apply_changes_the_line)
{
	struct tpty p;
	REQUIRE(tpty_open(&p) == 0);
	char err[256] = "";
	int fd = serial_open(p.path, &line_default, err, sizeof err);
	REQUIRE(fd >= 0);
	int from = t_nioctls;
	CHECK_INT(serial_apply(fd, p.path, &l_7o2, err, sizeof err), 0);
	check_raw(p.s, B115200, CS7 | PARENB | PARODD | CSTOPB | CRTSCTS);
	CHECK(t_find_ioctl(fd, TCSETS, from) >= 0);
	CHECK_INT(t_find_ioctl(fd, TCSETSW, from), -1);
	CHECK_INT(t_find_ioctl(fd, TCSETSF, from), -1);

	struct line bad = line_default;
	bad.data_bits = 6;
	CHECK_INT(serial_apply(fd, p.path, &bad, err, sizeof err), -1);
	CHECK_STR(err, "data bits must be 7 or 8");
	check_raw(p.s, B115200, CS7 | PARENB | PARODD | CSTOPB | CRTSCTS);

	/* a descriptor that is not a tty: Go's text */
	int pp[2];
	REQUIRE(pipe(pp) == 0);
	char want[256];
	CHECK_INT(serial_apply(pp[0], "/dev/ttyM3", &line_default, err, sizeof err), -1);
	snprintf(want, sizeof want, "/dev/ttyM3: reading the line settings: inappropriate ioctl for device");
	CHECK_STR(err, want);
	close(pp[0]);
	close(pp[1]);
	serial_close(fd);
	tpty_close(&p);
}

TEST(break_set_and_cleared)
{
	struct tpty p;
	REQUIRE(tpty_open(&p) == 0);
	char err[256] = "";
	int fd = serial_open(p.path, &line_default, err, sizeof err);
	REQUIRE(fd >= 0);
	int from = t_nioctls;
	CHECK_INT(serial_break(fd, true), 0);
	CHECK_INT(serial_break(fd, false), 0);
	int on = t_find_ioctl(fd, TIOCSBRK, from);
	int off = t_find_ioctl(fd, TIOCCBRK, from);
	CHECK(on >= 0 && off > on);
	CHECK_INT(serial_break(-1, true), -1);
	CHECK_INT(errno, EBADF);
	serial_close(fd);
	tpty_close(&p);
}

TEST(modem_lines)
{
	struct tpty p;
	REQUIRE(tpty_open(&p) == 0);
	char err[256] = "";
	int fd = serial_open(p.path, &line_default, err, sizeof err);
	REQUIRE(fd >= 0);
	bool cts = true, dsr = true;
	/* a pty has no modem lines */
	CHECK_INT(serial_modem(fd, &cts, &dsr), -1);
	CHECK_INT(errno, ENOTTY);
	CHECK(!cts && !dsr);
	serial_close(fd);
	tpty_close(&p);
}

/* Closing throws away what was still to be sent first, so that close does not wait. */
TEST(close_flushes_output_first)
{
	struct tpty p;
	REQUIRE(tpty_open(&p) == 0);
	char err[256] = "";
	int fd = serial_open(p.path, &line_default, err, sizeof err);
	REQUIRE(fd >= 0);
	int from = t_nioctls;
	serial_close(fd);
	int i = t_find_ioctl(fd, TCFLSH, from);
	CHECK(i >= 0 && t_ioctls[i].arg == TCOFLUSH);
	CHECK_INT(fcntl(fd, F_GETFD), -1);
	tpty_close(&p);
}
