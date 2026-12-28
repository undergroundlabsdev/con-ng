/* SPDX-License-Identifier: GPL-2.0-only */
/* ttyline: see ttyline.h. */
#include "ttyline.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "safefile.h"
#include "serial.h"
#include "usbdef.h"

#define ERR_LEN 400
#define HURRY SIGUSR2

long ttyline_limit_ms = TTYLINE_LIMIT_MS;

struct ttyline {
	pthread_mutex_t mu;
	struct loop *l; /* NULL: abandoned */
	int wake;       /* eventfd: something for the thread */
	char *dev, *sys, *key;
	pthread_t th;

	/* asked for (mu) */
	bool stop;
	bool set, breaking, dropping, modem, look;
	struct line want;
	/* told (mu) */
	bool opened, broke, room, failed, setting;
	bool set_done, room_wanted;
	char set_err[ERR_LEN], break_err[ERR_LEN], err[ERR_LEN];
	int errnum;
	bool cts, dsr;
	bool closing;    /* that call is the close */
	int64_t call_ms; /* a limited call has been running since then; 0: none */
	bool done;       /* the thread is over */
	/* rings (mu) */
	size_t in_at, in_n, out_at, out_n;
	bool quiet; /* nothing in out nor in the tty, since the last ttyline_write */
	unsigned char in[TTYLINE_IN], out[TTYLINE_OUT];

	/* the thread's */
	int fd;
	struct line line; /* what the tty has */
	int64_t break_end, dtr_end, modem_at;
	unsigned char piece[1024];
};

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- the thread ---- */

static void lock(struct ttyline *t)
{
	pthread_mutex_lock(&t->mu);
}

/* Unlock, the loop woken first if there is news. */
static void unlock(struct ttyline *t, bool news)
{
	if (news && t->l != NULL)
		loop_wake(t->l); /* under the lock: ttyline_abandon waits for it */
	pthread_mutex_unlock(&t->mu);
}

/* A call that must be over within the limit begins, or has ended. */
static void limited(struct ttyline *t, bool on)
{
	int e = errno;
	lock(t);
	t->call_ms = on ? mono_ms() : 0;
	unlock(t, false);
	errno = e;
}

static int ask(struct ttyline *t, unsigned long req, void *arg)
{
	limited(t, true);
	int r = ioctl(t->fd, (int)req, arg);
	limited(t, false);
	return r;
}

/* Give the tty the settings l and see that it has them. What it had is given back when not. */
static int give(struct ttyline *t, const struct line *l, char *err, size_t errlen)
{
	struct termios was, now, got;
	char s[32];
	if (ask(t, TCGETS, &was) != 0) {
		snprintf(err, errlen, "%s: reading the line settings: %s", t->dev, safefile_errstr(errno));
		return -1;
	}
	now = was;
	serial_termios(&now, l);
	line_short(l, s);
	int r = ask(t, TCSETS, &now);
	if (r == 0)
		r = ask(t, TCGETS, &got);
	int e = errno;
	if (r == 0) {
		const tcflag_t mask = CBAUD | CSIZE | PARENB | PARODD | CSTOPB | CRTSCTS;
		if ((got.c_cflag & mask) == (now.c_cflag & mask)) {
			t->line = *l;
			return 0;
		}
		snprintf(err, errlen, "the adapter does not take %s", s);
		e = EINVAL;
	} else {
		snprintf(err, errlen, "%s: setting %s: %s", t->dev, s, safefile_errstr(e));
	}
	(void)ask(t, TCSETS, &was);
	errno = e;
	return -1;
}

static bool same(const struct line *a, const struct line *b)
{
	return a->baud == b->baud && a->data_bits == b->data_bits && a->parity == b->parity &&
	       a->stop_bits == b->stop_bits && a->rtscts == b->rtscts;
}

/* Tell the failure (err NULL: none), then close the tty, which may take long. */
static void shut(struct ttyline *t, const char *err, int errnum)
{
	if (err != NULL) {
		lock(t);
		t->failed = true;
		t->errnum = errnum;
		snprintf(t->err, sizeof t->err, "%s", err);
		unlock(t, true);
	}
	if (t->fd < 0)
		return;
	if (t->break_end != 0)
		(void)ask(t, TIOCCBRK, NULL);
	(void)ask(t, TCFLSH, (void *)(intptr_t)TCOFLUSH);
	sigset_t hurry;
	sigemptyset(&hurry);
	sigaddset(&hurry, HURRY);
	lock(t);
	t->closing = true;
	t->call_ms = mono_ms();
	unlock(t, false);
	pthread_sigmask(SIG_UNBLOCK, &hurry, NULL);
	close(t->fd); /* interrupted: closed all the same */
	pthread_sigmask(SIG_BLOCK, &hurry, NULL);
	limited(t, false);
	t->fd = -1;
}

static bool open_it(struct ttyline *t, const struct line *line)
{
	char err[ERR_LEN], e2[ERR_LEN - 60], s[32];
	limited(t, true);
	t->fd = open(t->dev, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	limited(t, false);
	if (t->fd < 0) {
		int e = errno;
		snprintf(err, sizeof err, "open %s: %s", t->dev, safefile_errstr(e));
		shut(t, err, e);
		return false;
	}
	const char *node = strrchr(t->dev, '/');
	if (t->key != NULL && !usb_still(t->sys, node != NULL ? node + 1 : t->dev, t->key)) {
		snprintf(err, sizeof err, "open %s: another adapter is there now", t->dev);
		shut(t, err, ENODEV);
		return false;
	}
	if (give(t, &line_default, err, sizeof err) != 0) {
		shut(t, err, errno);
		return false;
	}
	(void)ask(t, TCFLSH, (void *)(intptr_t)TCIOFLUSH);
	if (!same(line, &line_default) && give(t, line, e2, sizeof e2) != 0) {
		int e = errno;
		line_short(line, s);
		snprintf(err, sizeof err, "settings %s: %s", s, e2);
		shut(t, err, e);
		return false;
	}
	lock(t);
	t->opened = true;
	unlock(t, true);
	return true;
}

/* What was asked for: settings, a break, the modem inputs. False: close. */
static bool wishes(struct ttyline *t)
{
	char err[ERR_LEN] = "";
	lock(t);
	bool stop = t->stop, set = t->set, brk = t->breaking, dtr = t->dropping, modem = t->modem;
	struct line want = t->want;
	bool look = t->look;
	t->set = t->breaking = t->dropping = t->look = false;
	unlock(t, false);
	if (stop)
		return false;
	int64_t now = mono_ms();
	if (t->break_end != 0 && now >= t->break_end && !brk) {
		(void)ask(t, TIOCCBRK, NULL);
		t->break_end = 0;
	}
	if (t->dtr_end != 0 && now >= t->dtr_end && !dtr) {
		int up = TIOCM_DTR;
		(void)ask(t, TIOCMBIS, &up);
		t->dtr_end = 0;
	}
	if (set) {
		if (!same(&want, &t->line))
			(void)give(t, &want, err, sizeof err);
		lock(t);
		snprintf(t->set_err, sizeof t->set_err, "%s", err);
		t->set_done = true;
		unlock(t, true);
	}
	if (brk) {
		err[0] = '\0';
		if (t->break_end == 0 && ask(t, TIOCSBRK, NULL) != 0)
			snprintf(err, sizeof err, "%s", safefile_errstr(errno));
		else
			t->break_end = mono_ms() + SERIAL_BREAK_MS;
		lock(t);
		snprintf(t->break_err, sizeof t->break_err, "%s", err);
		t->broke = true;
		unlock(t, true);
	}
	if (dtr) {
		int down = TIOCM_DTR;
		if (t->dtr_end != 0 || ask(t, TIOCMBIC, &down) == 0)
			t->dtr_end = mono_ms() + SERIAL_DTR_MS;
	}
	if (look) {
		limited(t, true); /* a USB adapter may have to be asked */
		bool sending = serial_sending(t->fd);
		limited(t, false);
		lock(t);
		t->quiet = !sending && t->out_n == 0 && t->break_end == 0 && t->dtr_end == 0;
		unlock(t, false);
	}
	if (modem && now >= t->modem_at) {
		int bits = 0;
		if (ask(t, TIOCMGET, &bits) != 0)
			bits = 0;
		t->modem_at = mono_ms() + TTYLINE_MODEM_MS;
		lock(t);
		t->modem = false;
		t->cts = (bits & TIOCM_CTS) != 0;
		t->dsr = (bits & TIOCM_DSR) != 0;
		unlock(t, false);
	}
	return true;
}

/* False: it failed, and has been told. */
static bool send_some(struct ttyline *t)
{
	lock(t);
	/* a break asked for since wishes: what is there may have come after it, and the wake is set */
	size_t n = t->breaking || t->dropping ? 0 : t->out_n;
	if (n > sizeof t->out - t->out_at)
		n = sizeof t->out - t->out_at;
	if (n > sizeof t->piece)
		n = sizeof t->piece;
	memcpy(t->piece, t->out + t->out_at, n);
	unlock(t, false);
	if (n == 0)
		return true;
	ssize_t w = write(t->fd, t->piece, n);
	if (w > 0) {
		lock(t);
		t->out_at = (t->out_at + (size_t)w) % sizeof t->out;
		t->out_n -= (size_t)w;
		bool news = t->room_wanted;
		t->room |= news;
		t->room_wanted = false;
		unlock(t, news);
		return true;
	}
	int e = w < 0 ? errno : EIO;
	if (e == EAGAIN || e == EINTR)
		return true;
	char err[ERR_LEN];
	snprintf(err, sizeof err, "write %s: %s", t->dev, safefile_errstr(e));
	shut(t, err, e);
	return false;
}

static bool read_some(struct ttyline *t, short re)
{
	lock(t);
	size_t room = sizeof t->in - t->in_n;
	unlock(t, false);
	if (room > sizeof t->piece)
		room = sizeof t->piece;
	if (room == 0)
		return true;
	ssize_t n = read(t->fd, t->piece, room);
	if (n > 0) {
		lock(t);
		size_t at = (t->in_at + t->in_n) % sizeof t->in, first = sizeof t->in - at;
		if (first > (size_t)n)
			first = (size_t)n;
		memcpy(t->in + at, t->piece, first);
		memcpy(t->in, t->piece + first, (size_t)n - first);
		bool news = t->in_n == 0;
		t->in_n += (size_t)n;
		unlock(t, news);
		return true;
	}
	int e = n == 0 ? 0 : errno;
	if (n < 0 && (e == EAGAIN || e == EINTR)) {
		if (!(re & (POLLHUP | POLLERR | POLLNVAL)))
			return true;
		e = EIO; /* a failure that read does not show: not to be polled for ever */
	}
	char err[ERR_LEN] = "EOF";
	if (n != 0)
		snprintf(err, sizeof err, "read %s: %s", t->dev, safefile_errstr(e));
	shut(t, err, n == 0 ? EIO : e);
	return false;
}

static void free_texts(struct ttyline *t)
{
	free(t->dev);
	free(t->sys);
	free(t->key);
}

static void free_it(struct ttyline *t)
{
	close(t->wake);
	pthread_mutex_destroy(&t->mu);
	free_texts(t);
	free(t);
}

static void *run(void *arg)
{
	struct ttyline *t = arg;
	struct line line = t->want;
	bool on = open_it(t, &line);
	while (on) {
		if (!wishes(t)) {
			shut(t, NULL, 0);
			break;
		}
		lock(t);
		bool in = t->in_n < sizeof t->in, out = t->out_n > 0 && t->break_end == 0 && t->dtr_end == 0;
		bool modem = t->modem;
		unlock(t, false);
		/* with the loop behind, the tty is left alone: one that hung up is always ready */
		struct pollfd p[2] = {{t->wake, POLLIN, 0},
				      {in || out ? t->fd : -1, (short)((in ? POLLIN : 0) | (out ? POLLOUT : 0)), 0}};
		int64_t wait = -1, now = mono_ms();
		if (t->break_end != 0)
			wait = t->break_end > now ? t->break_end - now : 0;
		if (t->dtr_end != 0) {
			int64_t w = t->dtr_end > now ? t->dtr_end - now : 0;
			wait = wait < 0 || w < wait ? w : wait;
		}
		if (modem) {
			int64_t w = t->modem_at > now ? t->modem_at - now : 0;
			wait = wait < 0 || w < wait ? w : wait;
		}
		if (poll(p, 2, (int)wait) < 0)
			continue;
		if (p[0].revents != 0) {
			uint64_t n;
			(void)!read(t->wake, &n, sizeof n);
		}
		if (p[1].revents & POLLOUT)
			on = send_some(t);
		if (on && (p[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))
			on = in ? read_some(t, p[1].revents) : on;
		if (on && !in && (p[1].revents & (POLLHUP | POLLERR | POLLNVAL)))
			(void)poll(p, 1, 20); /* until the loop has taken what came before */
	}
	lock(t);
	t->done = true;
	bool alone = t->l == NULL;
	unlock(t, true);
	if (alone)
		free_it(t);
	return NULL;
}

/* ---- the owner's side ---- */

static void on_hurry(int sig)
{
	(void)sig; /* it only ends the wait it comes in */
}

struct ttyline *ttyline_open(struct loop *l, const char *dev, const struct line *line, const char *sys,
			     const char *key)
{
	struct ttyline *t = calloc(1, sizeof *t);
	if (t == NULL)
		return NULL;
	t->fd = -1;
	t->l = l;
	t->want = *line;
	t->dev = strdup(dev);
	t->sys = key != NULL ? strdup(sys) : NULL;
	t->key = key != NULL ? strdup(key) : NULL;
	struct sigaction sa = {.sa_handler = on_hurry}; /* without SA_RESTART */
	sigaction(HURRY, &sa, NULL);
	t->wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	pthread_attr_t attr;
	int e = t->dev == NULL || (key != NULL && (t->sys == NULL || t->key == NULL)) ? ENOMEM : t->wake < 0 ? errno : 0;
	if (e == 0)
		e = pthread_mutex_init(&t->mu, NULL);
	if (e == 0 && (e = pthread_attr_init(&attr)) == 0) {
		sigset_t all, old;
		(void)pthread_attr_setstacksize(&attr, TTYLINE_STACK);
		pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
		sigfillset(&all); /* the signals are the loop's */
		pthread_sigmask(SIG_SETMASK, &all, &old);
		e = pthread_create(&t->th, &attr, run, t);
		pthread_sigmask(SIG_SETMASK, &old, NULL);
		pthread_attr_destroy(&attr);
	}
	if (e == 0)
		return t;
	if (t->wake >= 0)
		close(t->wake);
	free_texts(t);
	free(t);
	errno = e;
	return NULL;
}

static void poke(struct ttyline *t)
{
	uint64_t one = 1;
	(void)!write(t->wake, &one, sizeof one);
}

enum ttyline_event ttyline_next(struct ttyline *t, char *err, size_t errlen, int *errnum)
{
	enum ttyline_event ev = TTYLINE_NONE;
	err[0] = '\0';
	*errnum = 0;
	lock(t);
	if (t->opened) {
		t->opened = false;
		ev = TTYLINE_OPENED;
	} else if (t->set_done) {
		t->set_done = t->setting = false;
		snprintf(err, errlen, "%s", t->set_err);
		ev = TTYLINE_SET;
	} else if (t->broke) {
		t->broke = false;
		snprintf(err, errlen, "%s", t->break_err);
		ev = TTYLINE_BROKE;
	} else if (t->room) {
		t->room = false;
		ev = TTYLINE_ROOM;
	} else if (t->failed && t->in_n == 0) { /* the device's last bytes come first */
		t->failed = false;
		snprintf(err, errlen, "%s", t->err);
		*errnum = t->errnum;
		ev = TTYLINE_FAILED;
	}
	unlock(t, false);
	return ev;
}

size_t ttyline_take(struct ttyline *t, void *buf, size_t n)
{
	lock(t);
	bool full = t->in_n == sizeof t->in;
	if (n > t->in_n)
		n = t->in_n;
	size_t first = sizeof t->in - t->in_at;
	if (first > n)
		first = n;
	memcpy(buf, t->in + t->in_at, first);
	memcpy((unsigned char *)buf + first, t->in, n - first);
	t->in_at = (t->in_at + n) % sizeof t->in;
	t->in_n -= n;
	unlock(t, false);
	if (full && n > 0)
		poke(t);
	return n;
}

size_t ttyline_write(struct ttyline *t, const void *data, size_t len)
{
	lock(t);
	size_t n = sizeof t->out - t->out_n;
	if (n > len)
		n = len;
	size_t at = (t->out_at + t->out_n) % sizeof t->out, first = sizeof t->out - at;
	if (first > n)
		first = n;
	memcpy(t->out + at, data, first);
	memcpy(t->out, (const unsigned char *)data + first, n - first);
	bool was = t->out_n == 0;
	t->quiet = false;
	t->out_n += n;
	if (n < len)
		t->room_wanted = true;
	unlock(t, false);
	if (was && n > 0)
		poke(t);
	return n;
}

bool ttyline_sent(struct ttyline *t)
{
	lock(t);
	bool sent = t->out_n == 0;
	unlock(t, false);
	return sent;
}

bool ttyline_set(struct ttyline *t, const struct line *line)
{
	lock(t);
	bool ok = !t->setting;
	if (ok) {
		t->setting = t->set = true;
		t->want = *line;
	}
	unlock(t, false);
	if (ok)
		poke(t);
	return ok;
}

void ttyline_break(struct ttyline *t)
{
	lock(t);
	t->breaking = true;
	t->quiet = false;
	unlock(t, false);
	poke(t);
}

void ttyline_dtr(struct ttyline *t)
{
	lock(t);
	t->dropping = true;
	unlock(t, false);
	poke(t);
}

bool ttyline_quiet(struct ttyline *t)
{
	lock(t);
	bool quiet = t->quiet;
	t->look = !quiet;
	unlock(t, false);
	if (!quiet)
		poke(t);
	return quiet;
}

void ttyline_modem(struct ttyline *t, bool *cts, bool *dsr)
{
	lock(t);
	*cts = t->cts;
	*dsr = t->dsr;
	bool ask = !t->modem;
	t->modem = true;
	unlock(t, false);
	if (ask)
		poke(t);
}

bool ttyline_stuck(struct ttyline *t)
{
	lock(t);
	bool stuck = t->call_ms != 0 && mono_ms() - t->call_ms >= ttyline_limit_ms;
	unlock(t, false);
	return stuck;
}

void ttyline_close(struct ttyline *t)
{
	lock(t);
	t->stop = true;
	unlock(t, false);
	poke(t);
}

void ttyline_hurry(struct ttyline *t)
{
	lock(t); /* not done: the thread is there */
	if (!t->done && t->closing && mono_ms() - t->call_ms >= TTYLINE_CLOSE_MS)
		pthread_kill(t->th, HURRY);
	unlock(t, false);
}

bool ttyline_closed(struct ttyline *t)
{
	lock(t);
	bool done = t->done;
	unlock(t, false);
	if (done)
		free_it(t);
	return done;
}

void ttyline_abandon(struct ttyline *t)
{
	if (t == NULL)
		return;
	lock(t);
	bool done = t->done;
	t->stop = true;
	t->l = NULL;
	if (!done)
		poke(t); /* under the lock: it is not freed before */
	unlock(t, false);
	if (done)
		free_it(t);
}
