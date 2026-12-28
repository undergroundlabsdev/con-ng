/* SPDX-License-Identifier: GPL-2.0-only */
/* loop: see loop.h. A few dozen descriptors (the ports, the sessions, the sockets) and as
 * many timers: arrays scanned each round are simpler than heaps and fast enough. */
#include "loop.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "logq.h"

struct loop_fd {
	int fd;
	short events;
	bool dead; /* taken out this round; the slot goes at the round's end */
	uint64_t id;
	loop_fd_fn cb;
	void *arg;
};

struct loop_timer {
	int64_t id;
	bool dead;
	bool repeat;
	int64_t due; /* monotonic ms */
	long period;
	loop_timer_fn cb;
	void *arg;
};

struct loop {
	struct loop_clock clock;
	struct loop_fd *fds;
	int nfds, capfds;
	struct loop_timer *timers;
	int ntimers, captimers;
	uint64_t next_fd_id;
	int64_t next_timer_id;
	bool timer_ids_wrapped; /* a new id must be checked against the live ones */
	struct pollfd *pfds; /* this round's, with the slot ids beside them */
	uint64_t *pids;
	int cappfds;
	int wake[2];
	struct {
		loop_timer_fn cb;
		void *arg;
	} on_wake[LOOP_MAX_WAKE];
	int nwake;
	bool stop;
};

static int sys_now(void *arg, clockid_t id, struct timespec *ts)
{
	(void)arg;
	return clock_gettime(id, ts);
}

static void on_wake_fd(struct loop *l, int fd, short revents, void *arg)
{
	(void)revents;
	(void)arg;
	char b[64];
	while (read(fd, b, sizeof b) > 0)
		;
	for (int i = 0; i < l->nwake; i++)
		l->on_wake[i].cb(l, l->on_wake[i].arg);
}

struct loop *loop_new(const struct loop_clock *clock)
{
	struct loop *l = calloc(1, sizeof *l);
	if (l == NULL)
		return NULL;
	l->clock = clock != NULL ? *clock : (struct loop_clock){sys_now, NULL};
	if (pipe2(l->wake, O_NONBLOCK | O_CLOEXEC) != 0) {
		free(l);
		return NULL;
	}
	if (loop_add_fd(l, l->wake[0], POLLIN, on_wake_fd, NULL) != 0) {
		int e = errno;
		close(l->wake[0]);
		close(l->wake[1]);
		free(l);
		errno = e;
		return NULL;
	}
	return l;
}

void loop_free(struct loop *l)
{
	if (l == NULL)
		return;
	close(l->wake[0]);
	close(l->wake[1]);
	free(l->fds);
	free(l->timers);
	free(l->pfds);
	free(l->pids);
	free(l);
}

int64_t loop_now_ms(struct loop *l)
{
	struct timespec ts = {0};
	l->clock.now(l->clock.arg, CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void loop_wall(struct loop *l, struct timespec *ts)
{
	ts->tv_sec = 0;
	ts->tv_nsec = 0;
	l->clock.now(l->clock.arg, CLOCK_REALTIME, ts);
}

static struct loop_fd *find_fd(struct loop *l, int fd)
{
	for (int i = 0; i < l->nfds; i++)
		if (!l->fds[i].dead && l->fds[i].fd == fd)
			return &l->fds[i];
	return NULL;
}

/* Grow *p (of *cap elements of size) to hold one more than n. */
static int grow(void **p, int *cap, int n, size_t size)
{
	if (n < *cap)
		return 0;
	int ncap = *cap ? *cap * 2 : 16;
	void *q = realloc(*p, (size_t)ncap * size);
	if (q == NULL) {
		errno = ENOMEM;
		return -1;
	}
	*p = q;
	*cap = ncap;
	return 0;
}

int loop_add_fd(struct loop *l, int fd, short events, loop_fd_fn cb, void *arg)
{
	if (find_fd(l, fd) != NULL) {
		errno = EEXIST;
		return -1;
	}
	if (grow((void **)&l->fds, &l->capfds, l->nfds, sizeof *l->fds) != 0)
		return -1;
	l->fds[l->nfds++] = (struct loop_fd){.fd = fd, .events = events, .id = ++l->next_fd_id,
					     .cb = cb, .arg = arg};
	return 0;
}

int loop_mod_fd(struct loop *l, int fd, short events)
{
	struct loop_fd *f = find_fd(l, fd);
	if (f == NULL) {
		errno = ENOENT;
		return -1;
	}
	f->events = events;
	return 0;
}

int loop_del_fd(struct loop *l, int fd)
{
	struct loop_fd *f = find_fd(l, fd);
	if (f == NULL) {
		errno = ENOENT;
		return -1;
	}
	f->dead = true;
	return 0;
}

static bool timer_live(const struct loop *l, int64_t id)
{
	for (int i = 0; i < l->ntimers; i++)
		if (l->timers[i].id == id && !l->timers[i].dead)
			return true;
	return false;
}

void loop_set_next_timer_id(struct loop *l, int64_t id)
{
	l->next_timer_id = id;
}

int64_t loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg)
{
	if (ms < 0 || (repeat && ms == 0)) {
		errno = EINVAL;
		return -1;
	}
	if (grow((void **)&l->timers, &l->captimers, l->ntimers, sizeof *l->timers) != 0)
		return -1;
	/* 64 bits: a new timer every microsecond would take 292000 years to wrap them; should
	 * they wrap all the same, an id still in use is never given again (a cancel of the new
	 * timer would stop the old one too) */
	int64_t id;
	do {
		if (l->next_timer_id == INT64_MAX) {
			l->next_timer_id = 0;
			l->timer_ids_wrapped = true;
		}
		id = ++l->next_timer_id;
	} while (l->timer_ids_wrapped && timer_live(l, id));
	l->timers[l->ntimers++] = (struct loop_timer){.id = id, .repeat = repeat,
						      .due = loop_now_ms(l) + ms, .period = ms,
						      .cb = cb, .arg = arg};
	return id;
}

void loop_timer_in(struct loop *l, int64_t id, long ms)
{
	for (int i = 0; i < l->ntimers; i++)
		if (l->timers[i].id == id && !l->timers[i].dead)
			l->timers[i].due = loop_now_ms(l) + ms;
}

void loop_timer_cancel(struct loop *l, int64_t id)
{
	if (id <= 0)
		return;
	for (int i = 0; i < l->ntimers; i++)
		if (l->timers[i].id == id)
			l->timers[i].dead = true;
}

int loop_on_wake(struct loop *l, loop_timer_fn cb, void *arg)
{
	if (l->nwake == LOOP_MAX_WAKE) {
		errno = ENOSPC;
		return -1;
	}
	l->on_wake[l->nwake].cb = cb;
	l->on_wake[l->nwake].arg = arg;
	l->nwake++;
	return 0;
}

void loop_off_wake(struct loop *l, loop_timer_fn cb, void *arg)
{
	for (int i = 0; i < l->nwake; i++) {
		if (l->on_wake[i].cb == cb && l->on_wake[i].arg == arg) {
			memmove(&l->on_wake[i], &l->on_wake[i + 1],
				(size_t)(l->nwake - i - 1) * sizeof l->on_wake[0]);
			l->nwake--;
			return;
		}
	}
}

int loop_wake(struct loop *l)
{
	int e = errno;
	ssize_t w = write(l->wake[1], "", 1);
	if (w < 0 && errno != EAGAIN)
		return -1; /* a full pipe is a wake-up on its way */
	errno = e;
	return 0;
}

void loop_stop(struct loop *l)
{
	l->stop = true;
}

/* Drop the slots taken out during the round. */
static void compact(struct loop *l)
{
	int k = 0;
	for (int i = 0; i < l->nfds; i++)
		if (!l->fds[i].dead)
			l->fds[k++] = l->fds[i];
	l->nfds = k;
	k = 0;
	for (int i = 0; i < l->ntimers; i++)
		if (!l->timers[i].dead)
			l->timers[k++] = l->timers[i];
	l->ntimers = k;
}

/* The due timers, the earliest first (each round runs each due timer once). */
static void run_timers(struct loop *l)
{
	int64_t now = loop_now_ms(l);
	int n = l->ntimers; /* timers made by the callbacks wait for the next round */
	for (;;) {
		int best = -1;
		for (int i = 0; i < n; i++) {
			struct loop_timer *t = &l->timers[i];
			if (!t->dead && t->due <= now && (best < 0 || t->due < l->timers[best].due))
				best = i;
		}
		if (best < 0)
			return;
		struct loop_timer *t = &l->timers[best];
		loop_timer_fn cb = t->cb;
		void *arg = t->arg;
		if (t->repeat) {
			t->due += t->period;
			if (t->due <= now) /* late (a long round, or a clock moved on by hand) */
				t->due = now + t->period;
		} else {
			t->dead = true;
		}
		cb(l, arg);
	}
}

int loop_once(struct loop *l, long max_ms)
{
	/* this round's descriptors */
	if (l->nfds > l->cappfds) {
		int ncap = l->nfds * 2;
		struct pollfd *p = realloc(l->pfds, (size_t)ncap * sizeof *p);
		if (p == NULL)
			return -1;
		l->pfds = p;
		uint64_t *q = realloc(l->pids, (size_t)ncap * sizeof *q);
		if (q == NULL)
			return -1;
		l->pids = q;
		l->cappfds = ncap;
	}
	int n = 0;
	for (int i = 0; i < l->nfds; i++) {
		if (l->fds[i].dead)
			continue;
		l->pfds[n] = (struct pollfd){l->fds[i].events ? l->fds[i].fd : -1, l->fds[i].events, 0};
		l->pids[n] = l->fds[i].id;
		n++;
	}
	/* how long: until the first timer, at most max_ms */
	long timeout = max_ms;
	int64_t now = loop_now_ms(l);
	for (int i = 0; i < l->ntimers; i++) {
		if (l->timers[i].dead)
			continue;
		int64_t d = l->timers[i].due - now;
		if (d < 0)
			d = 0;
		if (timeout < 0 || d < timeout)
			timeout = (long)d;
	}
	timeout = logq_wait(timeout); /* the log takes nothing: tried again */
	int r = poll(l->pfds, (nfds_t)n, timeout > INT32_MAX ? INT32_MAX : (int)timeout);
	if (r < 0 && errno != EINTR)
		return -1;
	logq_tick();
	for (int i = 0; r > 0 && i < n; i++) {
		if (l->pfds[i].revents == 0)
			continue;
		/* still in, and the same one (a descriptor taken out and added again in this
		 * round is a new slot) */
		struct loop_fd *f = NULL;
		for (int k = 0; k < l->nfds; k++)
			if (l->fds[k].id == l->pids[i]) {
				f = &l->fds[k];
				break;
			}
		if (f == NULL || f->dead || f->events == 0)
			continue;
		f->cb(l, f->fd, l->pfds[i].revents, f->arg);
	}
	run_timers(l);
	compact(l);
	return 0;
}

int loop_run(struct loop *l)
{
	l->stop = false;
	while (!l->stop)
		if (loop_once(l, -1) != 0)
			return -1;
	return 0;
}
