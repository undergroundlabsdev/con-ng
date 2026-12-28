/* SPDX-License-Identifier: GPL-2.0-only */
/* serial: see serial.h. The model is console/internal/port/serial.go. */
#include "serial.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/serial.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include "safefile.h"

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	int e = errno;
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	errno = e;
	return -1;
}

static tcflag_t speed_bits(int baud)
{
	switch (baud) {
	case 300: return B300;
	case 600: return B600;
	case 1200: return B1200;
	case 2400: return B2400;
	case 4800: return B4800;
	case 9600: return B9600;
	case 19200: return B19200;
	case 38400: return B38400;
	case 57600: return B57600;
	case 115200: return B115200;
	case 230400: return B230400;
	default: return 0; /* line_validate refuses it first */
	}
}

/* Go's termiosFor: base made raw, with the line settings l. */
void serial_termios(struct termios *t, const struct line *l)
{
	t->c_iflag &= ~(tcflag_t)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON |
				  IXOFF | IXANY | INPCK);
	t->c_oflag &= ~(tcflag_t)OPOST;
	t->c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
	t->c_cflag &= ~(tcflag_t)(CBAUD | CSIZE | PARENB | PARODD | CSTOPB | CRTSCTS);
	t->c_cflag |= CREAD | CLOCAL | speed_bits(l->baud);
	t->c_cflag |= l->data_bits == 7 ? CS7 : CS8;
	if (l->parity == 'E')
		t->c_cflag |= PARENB;
	else if (l->parity == 'O')
		t->c_cflag |= PARENB | PARODD;
	if (l->stop_bits == 2)
		t->c_cflag |= CSTOPB;
	if (l->rtscts)
		t->c_cflag |= CRTSCTS;
	t->c_cc[VMIN] = 1;
	t->c_cc[VTIME] = 0;
}

/* Go's apply: TCGETS, termiosFor, TCSETS (the request itself, not libc's tcsetattr, which
 * may rewrite the speed bits from fields of its own). */
static int apply(int fd, const char *dev, const struct line *l, char *err, size_t errlen)
{
	struct termios t;
	if (ioctl(fd, TCGETS, &t) != 0)
		return fail(err, errlen, "%s: reading the line settings: %s", dev,
			    safefile_errstr(errno));
	serial_termios(&t, l);
	if (ioctl(fd, TCSETS, &t) != 0) {
		char s[32];
		line_short(l, s);
		return fail(err, errlen, "%s: setting %s: %s", dev, s, safefile_errstr(errno));
	}
	return 0;
}

int serial_open(const char *dev, const struct line *l, char *err, size_t errlen)
{
	if (line_validate(l, err, errlen) != 0)
		return -1;
	int fd = open(dev, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return fail(err, errlen, "open %s: %s", dev, safefile_errstr(errno));
	if (apply(fd, dev, l, err, errlen) != 0) {
		int e = errno;
		close(fd);
		errno = e;
		return -1;
	}
	(void)ioctl(fd, TCFLSH, TCIOFLUSH); /* as Go: its error is not looked at */
	/* Not to wait for the output at close. Without CAP_SYS_ADMIN the kernel says EPERM, a
	 * pty ENOTTY: ignored, serial_close_bg is what keeps the loop from waiting. */
	struct serial_struct ss;
	if (ioctl(fd, TIOCGSERIAL, &ss) == 0 && ss.closing_wait != ASYNC_CLOSING_WAIT_NONE) {
		ss.closing_wait = ASYNC_CLOSING_WAIT_NONE;
		(void)ioctl(fd, TIOCSSERIAL, &ss);
	}
	return fd;
}

int serial_apply(int fd, const char *dev, const struct line *l, char *err, size_t errlen)
{
	if (line_validate(l, err, errlen) != 0)
		return -1;
	return apply(fd, dev, l, err, errlen);
}

int serial_break(int fd, bool on)
{
	return ioctl(fd, on ? TIOCSBRK : TIOCCBRK, 0);
}

int serial_dtr(int fd, bool up)
{
	int dtr = TIOCM_DTR;
	return ioctl(fd, up ? TIOCMBIS : TIOCMBIC, &dtr);
}

bool serial_has_dtr(const char *dev)
{
	const char *node = strrchr(dev, '/');
	return strncmp(node != NULL ? node + 1 : dev, "ttyACM", 6) != 0;
}

bool serial_sending(int fd)
{
	int n = 0, lsr = 0;
	if (ioctl(fd, TIOCOUTQ, &n) == 0 && n > 0)
		return true;
	return ioctl(fd, TIOCSERGETLSR, &lsr) == 0 && !(lsr & TIOCSER_TEMT);
}

int serial_modem(int fd, bool *cts, bool *dsr)
{
	int bits = 0;
	*cts = *dsr = false;
	if (ioctl(fd, TIOCMGET, &bits) != 0)
		return -1;
	*cts = (bits & TIOCM_CTS) != 0;
	*dsr = (bits & TIOCM_DSR) != 0;
	return 0;
}

void serial_close(int fd)
{
	if (fd < 0)
		return;
	(void)ioctl(fd, TCFLSH, TCOFLUSH);
	close(fd);
}

struct serial_closing {
	pthread_mutex_t mu;
	int fd;
	struct loop *l;
	bool done;      /* the close has returned */
	bool abandoned; /* nobody waits: the thread frees the handle */
};

static void *closer(void *arg)
{
	struct serial_closing *c = arg;
	serial_close(c->fd);
	pthread_mutex_lock(&c->mu);
	c->done = true;
	bool abandoned = c->abandoned;
	if (!abandoned)
		loop_wake(c->l); /* under the lock: serial_close_abandon waits for it */
	pthread_mutex_unlock(&c->mu);
	if (abandoned) {
		pthread_mutex_destroy(&c->mu);
		free(c);
	}
	return NULL;
}

struct serial_closing *serial_close_bg(int fd, struct loop *l)
{
	struct serial_closing *c = calloc(1, sizeof *c);
	pthread_attr_t attr;
	pthread_t t;
	bool started = false;
	if (c != NULL && pthread_mutex_init(&c->mu, NULL) == 0) {
		c->fd = fd;
		c->l = l;
		if (pthread_attr_init(&attr) == 0) {
			/* a small stack: the thread makes two system calls */
			(void)pthread_attr_setstacksize(&attr, 128 * 1024);
			pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
			started = pthread_create(&t, &attr, closer, c) == 0;
			pthread_attr_destroy(&attr);
		}
		if (!started)
			pthread_mutex_destroy(&c->mu);
	}
	if (!started) {
		free(c);
		serial_close(fd);
		return NULL;
	}
	return c;
}

bool serial_closed(struct serial_closing *c)
{
	pthread_mutex_lock(&c->mu);
	bool done = c->done;
	pthread_mutex_unlock(&c->mu);
	if (done) { /* the thread no longer looks at the handle */
		pthread_mutex_destroy(&c->mu);
		free(c);
	}
	return done;
}

void serial_close_abandon(struct serial_closing *c)
{
	if (c == NULL)
		return;
	pthread_mutex_lock(&c->mu);
	bool done = c->done;
	c->abandoned = true;
	pthread_mutex_unlock(&c->mu);
	if (done) {
		pthread_mutex_destroy(&c->mu);
		free(c);
	}
}
