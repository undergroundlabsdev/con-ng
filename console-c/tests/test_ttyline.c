/* SPDX-License-Identifier: GPL-2.0-only */
/* ttyline: a USB adapter's tty on its own thread, a pseudo-terminal in its place (tpty.h). */
#include "tpty.h"

#include "t.h"

#include "gojson.h"
#include "loop.h"
#include "serial.h"
#include "ttyline.h"
#include "tusb.h"
#include "usbdef.h"

struct rig {
	struct loop *l;
	struct tpty p;
	struct ttyline *t;
	char err[400];
	int errnum;
};

/* The descriptor the settings were given to last: the thread's. */
static int its_fd(void)
{
	for (int i = t_nioctls - 1; i >= 0; i--)
		if (t_ioctls[i].req == TCSETS)
			return t_ioctls[i].fd;
	return -1;
}

/* The next event, waited for at most ms. */
static enum ttyline_event next(struct rig *r, int ms)
{
	int64_t end = t_mono_ms() + ms;
	enum ttyline_event ev;
	while ((ev = ttyline_next(r->t, r->err, sizeof r->err, &r->errnum)) == TTYLINE_NONE && t_mono_ms() < end)
		loop_once(r->l, 10);
	return ev;
}

static bool up(struct rig *r, const struct line *line)
{
	memset(r, 0, sizeof *r);
	r->l = loop_new(NULL);
	if (r->l == NULL || tpty_open(&r->p) != 0)
		return false;
	r->t = ttyline_open(r->l, r->p.path, line, NULL, NULL);
	return r->t != NULL;
}

static bool closed(struct rig *r, int ms)
{
	int64_t end = t_mono_ms() + ms;
	while (!ttyline_closed(r->t)) {
		if (t_mono_ms() > end)
			return false;
		loop_once(r->l, 10);
	}
	r->t = NULL;
	return true;
}

static void down(struct rig *r)
{
	if (r->t != NULL) {
		ttyline_close(r->t);
		CHECK(closed(r, 3000));
	}
	loop_free(r->l);
	tpty_close(&r->p);
}

/* What the device gets, n bytes, waited for. */
static size_t device_got(struct rig *r, char *b, size_t n, int ms)
{
	size_t k = 0;
	int64_t end = t_mono_ms() + ms;
	while (k < n && t_mono_ms() < end) {
		struct pollfd p = {r->p.m, POLLIN, 0};
		if (poll(&p, 1, 10) > 0) {
			ssize_t g = read(r->p.m, b + k, n - k);
			if (g > 0)
				k += (size_t)g;
		}
	}
	return k;
}

TEST(opens_reads_writes_closes)
{
	static struct rig r;
	struct line l = line_default;
	l.baud = 115200;
	REQUIRE(up(&r, &l));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	/* raw, the settings, both queues emptied before anything is read */
	CHECK((t_tcsets.c_cflag & CBAUD) == B115200 && (t_tcsets.c_cflag & (CLOCAL | CREAD)) == (CLOCAL | CREAD));
	CHECK_INT(t_tcsets.c_lflag & (ICANON | ECHO | ISIG), 0);
	int f = t_find_ioctl(its_fd(), TCFLSH, 0);
	CHECK(f > 0 && t_ioctls[f].arg == TCIOFLUSH);
	REQUIRE(write(r.p.m, "hello", 5) == 5);
	char b[64] = "";
	int64_t end = t_mono_ms() + 3000;
	size_t n = 0;
	while (n < 5 && t_mono_ms() < end) {
		loop_once(r.l, 10);
		n += ttyline_take(r.t, b + n, sizeof b - n);
	}
	CHECK(n == 5 && memcmp(b, "hello", 5) == 0);
	CHECK_INT(ttyline_write(r.t, "to it\r", 6), 6);
	CHECK(device_got(&r, b, 6, 3000) == 6 && memcmp(b, "to it\r", 6) == 0);
	for (end = t_mono_ms() + 3000; !ttyline_sent(r.t) && t_mono_ms() < end;) /* counted a moment later */
		loop_once(r.l, 10);
	CHECK(ttyline_sent(r.t));
	int fd = its_fd();
	ttyline_close(r.t);
	REQUIRE(closed(&r, 3000));
	int c = t_find_ioctl(fd, T_CLOSE, 0);
	f = t_find_ioctl(fd, TCFLSH, f + 1);
	CHECK(f > 0 && c > f && t_ioctls[f].arg == TCOFLUSH);
	down(&r);
}

/* A driver that keeps its own settings has refused: the old ones are given again. (A pty keeps 8
 * bits and no parity.) */
TEST(settings_are_read_back)
{
	static struct rig r;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	struct line odd = {.baud = 19200, .data_bits = 7, .parity = 'E', .stop_bits = 1}, fast = line_default;
	fast.baud = 38400;
	CHECK(ttyline_set(r.t, &odd));
	CHECK(!ttyline_set(r.t, &fast)); /* one at a time */
	CHECK(next(&r, 3000) == TTYLINE_SET);
	CHECK_STR(r.err, "the adapter does not take 19200 7E1");
	CHECK((t_tcsets.c_cflag & CBAUD) == B9600);
	CHECK(ttyline_set(r.t, &fast));
	CHECK(next(&r, 3000) == TTYLINE_SET);
	CHECK_STR(r.err, "");
	CHECK((t_tcsets.c_cflag & CBAUD) == B38400);
	down(&r);
	/* the same at the open */
	REQUIRE(up(&r, &odd));
	CHECK(next(&r, 3000) == TTYLINE_FAILED);
	CHECK_STR(r.err, "settings 19200 7E1: the adapter does not take 19200 7E1");
	CHECK_INT(r.errnum, EINVAL);
	CHECK(closed(&r, 3000));
	down(&r);
}

TEST(failures)
{
	static struct rig r;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	/* the last bytes come before the end */
	REQUIRE(write(r.p.m, "bye", 3) == 3);
	usleep(100000);
	close(r.p.m);
	r.p.m = -1;
	int64_t end = t_mono_ms() + 3000;
	usleep(200000);
	CHECK(ttyline_next(r.t, r.err, sizeof r.err, &r.errnum) == TTYLINE_NONE);
	char b[16];
	CHECK_INT(ttyline_take(r.t, b, sizeof b), 3);
	CHECK(next(&r, (int)(end - t_mono_ms())) == TTYLINE_FAILED);
	CHECK_INT(r.errnum, EIO);
	CHECK(closed(&r, 3000)); /* by itself */
	r.t = ttyline_open(r.l, "/nonexistent/ttyUSB0", &line_default, NULL, NULL);
	REQUIRE(r.t != NULL);
	CHECK(next(&r, 3000) == TTYLINE_FAILED);
	CHECK_STR(r.err, "open /nonexistent/ttyUSB0: no such file or directory");
	CHECK_INT(r.errnum, ENOENT);
	CHECK(closed(&r, 3000));
	down(&r);
}

/* A device that talks while nobody takes it, and one that takes nothing: both rings are bounds,
 * nothing is lost and the owner never waits. */
TEST(rings)
{
	static struct rig r;
	static char big[60000], got[60000];
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	for (size_t i = 0; i < sizeof big; i++)
		big[i] = (char)('a' + i % 23);
	size_t sent = 0, had = 0;
	int64_t end = t_mono_ms() + 10000;
	for (int turn = 0; had < sizeof big && t_mono_ms() < end; turn++) {
		if (sent < sizeof big) {
			ssize_t w = write(r.p.m, big + sent, sizeof big - sent > 700 ? 700 : sizeof big - sent);
			sent += w > 0 ? (size_t)w : 0;
		}
		if (turn % 30 == 29 || sent == sizeof big)
			had += ttyline_take(r.t, got + had, sizeof got - had);
	}
	CHECK(had == sizeof big && memcmp(got, big, sizeof big) == 0);
	/* the other way */
	size_t put = 0;
	had = 0;
	while (had < sizeof big && t_mono_ms() < end) {
		put += ttyline_write(r.t, big + put, sizeof big - put);
		had += device_got(&r, got + had, 1, 20);
		ssize_t n = read(r.p.m, got + had, sizeof got - had);
		had += n > 0 ? (size_t)n : 0;
	}
	CHECK(had == sizeof big && memcmp(got, big, sizeof big) == 0);
	while (ttyline_next(r.t, r.err, sizeof r.err, &r.errnum) != TTYLINE_NONE)
		;
	put = 0;
	while (put < sizeof big && t_mono_ms() < end) { /* full, and told of the room */
		size_t n = ttyline_write(r.t, big + put, sizeof big - put);
		put += n;
		if (n == 0) {
			while (read(r.p.m, got, sizeof got) > 0) /* all of it: there is room then */
				;
			enum ttyline_event ev = next(&r, 1000);
			CHECK(ev == TTYLINE_ROOM);
			if (ev != TTYLINE_ROOM)
				break;
		}
	}
	CHECK_INT(put, sizeof big);
	down(&r);
}

/* A break lasts its time while what the device says still comes; typing waits. */
TEST(break_)
{
	static struct rig r;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	int fd = its_fd();
	ttyline_break(r.t);
	CHECK(next(&r, 3000) == TTYLINE_BROKE);
	CHECK_STR(r.err, "");
	ttyline_write(r.t, "x", 1);
	REQUIRE(write(r.p.m, "!", 1) == 1);
	usleep(100000);
	char c = 0;
	CHECK(ttyline_take(r.t, &c, 1) == 1 && c == '!');
	CHECK(!ttyline_sent(r.t));
	CHECK(device_got(&r, &c, 1, 3000) == 1 && c == 'x');
	int on = t_find_ioctl(fd, TIOCSBRK, 0), off = t_find_ioctl(fd, TIOCCBRK, 0);
	REQUIRE(on >= 0 && off > on);
	int64_t took = t_ioctls[off].at_ms - t_ioctls[on].at_ms;
	CHECK(took >= SERIAL_BREAK_MS && took < SERIAL_BREAK_MS + 200);
	/* closed during one: ended first */
	ttyline_break(r.t);
	CHECK(next(&r, 3000) == TTYLINE_BROKE);
	ttyline_close(r.t);
	CHECK(closed(&r, 3000));
	CHECK(t_find_ioctl(fd, TIOCCBRK, off + 1) > 0);
	down(&r);
}

/* DTR down for its time; typing waits; "quiet" once all has gone. */
TEST(dtr)
{
	static struct rig r;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	int fd = its_fd();
	ttyline_dtr(r.t);
	ttyline_write(r.t, "x", 1);
	CHECK(!ttyline_quiet(r.t));
	char c = 0;
	CHECK(device_got(&r, &c, 1, 3000) == 1 && c == 'x');
	int down_ = t_find_ioctl(fd, TIOCMBIC, 0), up_ = t_find_ioctl(fd, TIOCMBIS, 0);
	REQUIRE(down_ >= 0 && up_ > down_);
	int64_t took = t_ioctls[up_].at_ms - t_ioctls[down_].at_ms;
	CHECK(took >= SERIAL_DTR_MS && took < SERIAL_DTR_MS + 300);
	bool quiet = false;
	for (int i = 0; i < 500 && !quiet; i++) {
		quiet = ttyline_quiet(r.t);
		usleep(2000);
	}
	CHECK(quiet);
	ttyline_write(r.t, "y", 1);
	CHECK(!ttyline_quiet(r.t));
	CHECK(serial_has_dtr("/dev/ttyUSB0") && serial_has_dtr("/dev/ttyM3") && !serial_has_dtr("/dev/ttyACM0"));
	down(&r);
}

/* A letter given right after a break goes after it, also when both come while the thread waits for
 * the adapter (as hub_sysrq gives them). */
TEST(break_asked_for_during_a_call)
{
	static struct rig r;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	int fd = its_fd();
	bool cts, dsr;
	t_slow_req_ms = 60;
	atomic_store(&t_slow_req, TIOCMGET);
	ttyline_modem(r.t, &cts, &dsr);
	usleep(30000);
	ttyline_break(r.t);
	ttyline_write(r.t, "h", 1);
	char c = 0;
	CHECK(device_got(&r, &c, 1, 3000) == 1 && c == 'h');
	CHECK(t_find_ioctl(fd, TIOCCBRK, 0) >= 0);
	atomic_store(&t_slow_req, TIOCMGET);
	usleep((TTYLINE_MODEM_MS + 50) * 1000);
	ttyline_modem(r.t, &cts, &dsr);
	usleep(30000);
	ttyline_dtr(r.t);
	ttyline_write(r.t, "i", 1);
	CHECK(device_got(&r, &c, 1, 3000) == 1 && c == 'i');
	CHECK(t_find_ioctl(fd, TIOCMBIS, 0) >= 0);
	down(&r);
}

/* Not quiet while the UART itself still sends, where the driver can tell. */
TEST(quiet_with_the_uart_empty)
{
	static struct rig r;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	atomic_store(&t_lsr, 1);
	bool quiet = false;
	for (int i = 0; i < 100 && !quiet; i++) {
		quiet = ttyline_quiet(r.t);
		usleep(1000);
	}
	CHECK(!quiet);
	atomic_store(&t_lsr, 2);
	for (int i = 0; i < 500 && !quiet; i++) {
		quiet = ttyline_quiet(r.t);
		usleep(1000);
	}
	CHECK(quiet);
	atomic_store(&t_lsr, 0);
	down(&r);
}

/* A break does not wait behind output that the device does not take (its flow control). */
TEST(break_behind_held_output)
{
	static struct rig r;
	static char big[8192];
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	int fd = its_fd();
	int64_t end = t_mono_ms() + 5000;
	int full = 0;
	while (full < 50 && t_mono_ms() < end) { /* the pty's queue and the ring */
		full = ttyline_write(r.t, big, sizeof big) == 0 ? full + 1 : 0;
		usleep(2000);
	}
	CHECK(full == 50 && !ttyline_sent(r.t));
	int64_t t0 = t_mono_ms();
	ttyline_break(r.t);
	while (next(&r, 3000) == TTYLINE_ROOM)
		;
	CHECK(t_find_ioctl(fd, TIOCSBRK, 0) >= 0);
	CHECK(t_mono_ms() - t0 < 500);
	down(&r);
}

/* An adapter that does not answer: the owner's calls do not wait, it is seen to be stuck, and
 * whoever has given it up gets nothing more of it. */
TEST(no_answer)
{
	static struct rig r;
	ttyline_limit_ms = 200;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	CHECK(!ttyline_stuck(r.t));
	t_slow_req_ms = 900;
	atomic_store(&t_slow_req, TCSETS);
	struct line l = line_default;
	l.baud = 1200;
	int64_t was = t_mono_ms();
	bool cts, dsr;
	char c;
	ttyline_set(r.t, &l);
	usleep(50000);
	CHECK(!ttyline_stuck(r.t));
	ttyline_modem(r.t, &cts, &dsr);
	ttyline_write(r.t, "a", 1);
	ttyline_take(r.t, &c, 1);
	ttyline_break(r.t);
	ttyline_close(r.t);
	CHECK(t_mono_ms() - was < 400);
	usleep(250000);
	CHECK(ttyline_stuck(r.t));
	CHECK(!ttyline_closed(r.t));
	CHECK(closed(&r, 3000)); /* when the call has come back */
	/* abandoned while it is stuck; the loop may go */
	r.t = ttyline_open(r.l, r.p.path, &line_default, NULL, NULL);
	REQUIRE(r.t != NULL && next(&r, 3000) == TTYLINE_OPENED);
	t_slow_close_ms = 500;
	atomic_store(&t_slow_close_fd, its_fd());
	ttyline_close(r.t);
	usleep(100000);
	ttyline_abandon(r.t);
	r.t = NULL;
	down(&r);
	usleep(600000);
	CHECK_INT(atomic_load(&t_slow_close_done), 1);
}

/* A close that waits for output nobody takes is ended (the test's own waits as the kernel's does,
 * until a signal comes); a node that is another adapter's now is left alone. */
TEST(close_and_key)
{
	static struct rig r;
	REQUIRE(up(&r, &line_default));
	REQUIRE(next(&r, 3000) == TTYLINE_OPENED);
	t_slow_close_ms = 30000;
	atomic_store(&t_slow_close_fd, its_fd());
	int64_t was = t_mono_ms();
	ttyline_close(r.t);
	while (!ttyline_closed(r.t) && t_mono_ms() - was < 10000) {
		ttyline_hurry(r.t);
		loop_once(r.l, 100);
	}
	CHECK(t_mono_ms() - was >= TTYLINE_CLOSE_MS && t_mono_ms() - was < 5000);
	char sys[4096], key[48], dev[4200];
	struct usbadapter *a;
	int ignored;
	snprintf(sys, sizeof sys, "%s/sys", t_tmpdir());
	tusb_tree(sys);
	tusb_plug(sys, "ttyUSB0", ftdi);
	REQUIRE(usb_scan(sys, NULL, 0, &a, &ignored) == 1);
	snprintf(key, sizeof key, "%s", a[0].key);
	free(a);
	snprintf(dev, sizeof dev, "%s/ttyUSB0", t_tmpdir());
	REQUIRE(symlink(r.p.path, dev) == 0);
	r.t = ttyline_open(r.l, dev, &line_default, sys, key);
	CHECK(next(&r, 3000) == TTYLINE_OPENED);
	ttyline_close(r.t);
	CHECK(closed(&r, 3000));
	r.t = ttyline_open(r.l, dev, &line_default, sys, "1-1.4:00@0");
	CHECK(next(&r, 3000) == TTYLINE_FAILED);
	CHECK_INT(r.errnum, ENODEV);
	CHECK(closed(&r, 3000));
	down(&r);
}

