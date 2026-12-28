/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * loop: the service's event loop. One thread runs it, on poll(2): descriptors with a
 * callback each, timers, and a wake-up other threads may send. No callback may block: a
 * callback that waited would stop every port and every session with it.
 *
 *   struct loop *l = loop_new(NULL);            (NULL: the system's clocks)
 *   loop_add_fd(l, fd, POLLIN, on_read, arg);
 *   int64_t t = loop_timer(l, 5000, false, retry, arg);
 *   loop_run(l);                                (until loop_stop)
 *
 * A callback may add, change and remove descriptors and timers, its own included: a
 * descriptor removed during a round gets no more callbacks in it, and one added in a round
 * (the same number as one removed in it, too) none until the next round.
 *
 * The clock can be replaced (struct loop_clock) so that tests move time on by hand: timers
 * run on the loop's monotonic clock, and loop_once lets a test run one round at a time.
 */
#ifndef CONSOLE_C_LOOP_H
#define CONSOLE_C_LOOP_H

#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

struct loop;

/* The loop's clocks: now gives the time on CLOCK_MONOTONIC (the timers' clock) or
 * CLOCK_REALTIME (times shown to people) into *ts, and returns 0. */
struct loop_clock {
	int (*now)(void *arg, clockid_t id, struct timespec *ts);
	void *arg;
};

typedef void (*loop_fd_fn)(struct loop *l, int fd, short revents, void *arg);
typedef void (*loop_timer_fn)(struct loop *l, void *arg);

/* A new loop with the clock given (copied; NULL: clock_gettime). NULL, with errno, if the
 * wake-up pipe cannot be made or memory runs out. */
struct loop *loop_new(const struct loop_clock *clock);

/* Free the loop (its descriptors are not closed: they are their owners'). */
void loop_free(struct loop *l);

/* Call cb when fd has any of events (POLLIN, POLLOUT; POLLERR, POLLHUP and POLLNVAL are
 * always reported while events is not 0). 0, or -1 with errno EEXIST if fd is in the loop
 * already, ENOMEM. */
int loop_add_fd(struct loop *l, int fd, short events, loop_fd_fn cb, void *arg);

/* Change the events fd is watched for; 0 stops watching it (nothing is reported, not even
 * a hangup) without taking it out. -1 with ENOENT if fd is not in the loop. */
int loop_mod_fd(struct loop *l, int fd, short events);

/* Take fd out of the loop (it is not closed). -1 with ENOENT if it is not in it. */
int loop_del_fd(struct loop *l, int fd);

/* Call cb in ms milliseconds (0: in the next round), and every ms after that if repeat.
 * Returns the timer's number (> 0) for loop_timer_cancel, or -1 (ENOMEM; EINVAL for ms < 0,
 * or 0 with repeat). The numbers are 64 bits and never given again while their timer is
 * still to run, so a cancel never stops another timer. */
int64_t loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg);

/* Let a timer that is still to run be due in ms from now instead. Needs no memory, so it cannot fail
 * for a timer that is there: for what must happen, make the timer beforehand. */
void loop_timer_in(struct loop *l, int64_t id, long ms);

/* Stop a timer; nothing if id is 0, or is not a timer that is still to run. */
void loop_timer_cancel(struct loop *l, int64_t id);

/* Tests only: the number the next timer's is counted from (the wrap of the numbers). */
void loop_set_next_timer_id(struct loop *l, int64_t id);

/* Call cb in the loop's thread after another thread (or a signal handler) has called
 * loop_wake: every function given runs on each wake-up, and looks for its own work (each
 * port's hub has one, for its device's close). At most LOOP_MAX_WAKE. 0, or -1 with
 * ENOSPC. */
#define LOOP_MAX_WAKE 96
int loop_on_wake(struct loop *l, loop_timer_fn cb, void *arg);

/* Stop calling cb with arg on wake-ups (from the loop's thread; not from a wake function). */
void loop_off_wake(struct loop *l, loop_timer_fn cb, void *arg);

/* Wake the loop from another thread or a signal handler (async-signal-safe). Wake-ups
 * that come before the loop gets to them run the functions once. 0, or -1 with errno. */
int loop_wake(struct loop *l);

/* One round: wait for a descriptor at most max_ms (-1: no limit) and less if a timer is
 * due sooner, call the callbacks of the descriptors that are ready, then those of the
 * timers that are due. Returns 0, or -1 with errno if poll fails (not for EINTR). */
int loop_once(struct loop *l, long max_ms);

/* Run rounds until loop_stop. 0, or -1 with errno if poll fails. */
int loop_run(struct loop *l);

/* Make loop_run return after the current round (from a callback). */
void loop_stop(struct loop *l);

/* The loop's monotonic time, in milliseconds, and its wall-clock time. */
int64_t loop_now_ms(struct loop *l);
void loop_wall(struct loop *l, struct timespec *ts);

#endif
