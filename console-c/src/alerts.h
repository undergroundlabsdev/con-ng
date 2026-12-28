/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * alerts: the ports' alerts, as the Go service's console/internal/alert (what raises one) and
 * portcfg.Manager (Alerts, Pending, Ack), with their texts:
 *
 *   - a line of the device's output (ended by CR or LF, its first ALERTS_LINE bytes) that
 *     holds one of the port's texts, whatever the case, is "the device sent: LINE" (LINE
 *     without the white space at its ends, cut to 200 bytes and "..."); one alert a line, the
 *     same text on the same port once a minute;
 *   - a line without an end (a prompt such as "rommon 1 >", a dying device's last words) alerts
 *     when nothing has followed for ALERTS_SILENCE_MS. A whole line always alerts, but for what
 *     its pause has told already. Only the look at a line that stands still is held back, and only
 *     so far: what somebody types and has not sent yet neither alerts nor is quoted; a prompt that
 *     was told is not told again until another line has come between; a text seen at a prompt before
 *     waits, at a prompt, until nobody has typed for ALERTS_AGAIN_MS; and a text told less than that
 *     ago waits until then. What still stands there then is told;
 *   - the port failing ("port error: ...") and coming back ("port reopened") are alerts too,
 *     whether the port has texts or not;
 *   - each alert but "port reopened" waits, counted, until someone acknowledges it;
 *   - each alert is told to fire, on a thread of its own, through a queue of ALERTS_QUEUE:
 *     past that they are counted but not told, as Go's (dropped hears of each).
 *
 * A defined system (101 to 116) is a port here, its texts its definition's (alerts_watch). Its
 * alerts are told as the others, but none waits to be acknowledged, as in Go, whose Manager
 * has the serial ports' alone.
 *
 * Cost. A port without texts costs one test a read. With texts each byte is copied into the
 * line and moves one search for all of the texts at once (Aho-Corasick) by one state. The
 * work is counted in steps, a state looked at or a byte compared: two states a byte at most
 * over any line, and up to 5 comparisons in each, so never more than ALERTS_STEPS a byte
 * whatever the texts, the data and the reads (tests: work_is_bounded; ordinary output takes
 * under one). A line that ends costs nothing more unless it holds a text; the clock is read
 * once a read at most. So one loop turn's work for a port is bounded by what it read.
 *
 * Memory. A port: about 50 bytes; with texts about 1.5 KiB more and 8 bytes for each byte of
 * the texts (8 KiB for the most and longest). The last alert's text is kept until it is
 * acknowledged (about 220 bytes).
 *
 * Differences from Go: only ASCII letters are folded; NUL bytes in a line told to fire are
 * spaces (alerts_pending gives the line as it was).
 *
 * Everything but fire is the event loop's (one thread).
 */
#ifndef CONSOLE_C_ALERTS_H
#define CONSOLE_C_ALERTS_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "hub.h"
#include "loop.h"
#include "portcfg.h"

#define ALERTS_LINE 1024      /* the most of a line looked at (Go's maxLine) */
#define ALERTS_AGAIN_MS 60000 /* the same text on a port alerts again after this (Go's Again) */
#define ALERTS_SILENCE_MS 2000 /* Go's silence */
#define ALERTS_QUOTE 200      /* the most of a line an alert quotes */
#define ALERTS_QUEUE 64       /* alerts waiting for fire */
#define ALERTS_TICK_MS 60000
#define ALERTS_STEPS 12       /* the most matching steps a byte, whatever the texts and data */

struct alerts;

struct alerts_opts {
	void *arg;
	/* An alert on port, labelled label (its name, or "port N"): the log, the activity
	 * record. On the alerts' own thread, one at a time; it may block. */
	void (*fire)(void *arg, int port, const char *label, const char *text);
	/* An alert on port that fire is not told: ALERTS_QUEUE were waiting, or no memory. The
	 * loop's thread; it must not block. */
	void (*dropped)(void *arg, int port);
	/* On fire's thread, when it has had nothing to do for tick_ms (0: ALERTS_TICK_MS). */
	void (*tick)(void *arg);
	long tick_ms;
	/* count alerts on port were acknowledged by by (Go's OnAck). The loop's thread. */
	void (*on_ack)(void *arg, int port, const char *by, int count);
	/* Go's Place: an alert by a text of port's, told before fire hears of it, and where in the output its
	 * line begins; pos gives where port's output is (hub_pos: in the data hook, where that piece begins).
	 * The loop's thread, within the hub's hooks. text: len bytes, may hold NUL. */
	uint64_t (*pos)(void *arg, int port);
	void (*found)(void *arg, int port, uint64_t line, const char *text, size_t len);
	/* The service log's line ("alerts on port 3 acknowledged by bob (2)"). */
	void (*say)(void *arg, const char *line);
};

/* What waits on a port to be acknowledged (Go's Pending); count 0: nothing. */
struct alerts_pending {
	int count;
	const char *last; /* the last one's text (len bytes, may hold NUL); good until the next
			     alert or acknowledgement */
	size_t len;
	struct timespec at; /* and when */
};

/* Watch nports serial ports and the systems (each without texts until alerts_set). NULL, with errno, if memory runs
 * out or the thread cannot be made. o is copied; any function in it may be NULL. */
struct alerts *alerts_start(struct loop *l, int nports, const struct alerts_opts *o);

/* Tell fire what is queued, end the thread, free a. No call may come during or after it (take
 * the hooks off the hubs first). NULL: nothing. */
void alerts_stop(struct alerts *a);

/* The hub's hooks: everything goes to next (the port log's hooks, copied; NULL: none) and
 * then to the alerts. One a, one next: for every port's hub. */
void alerts_hub_hooks(struct alerts *a, const struct hub_hooks *next, struct hub_hooks *out);

/* Port's name and texts from now on (c is not kept): a new watch, as Go's, with no line in
 * progress and every text ready to alert. 0, or -1 if memory runs out: the port then has no
 * texts. NULL a: nothing. */
int alerts_set(struct alerts *a, int port, const struct portcfg *c);

void alerts_data(struct alerts *a, int port, const void *data, size_t len);
void alerts_event(struct alerts *a, int port, const char *text);
/* What somebody types on port: before the device gets it. Of what is not sent yet only which texts
 * it holds is kept. */
void alerts_typed(struct alerts *a, int port, const void *data, size_t len);
/* The port has been opened anew: what comes now is no more of the old line, which is told if it
 * still has to be. */
void alerts_opened(struct alerts *a, int port);

/* An alert of the unit's own about port. */
void alerts_tell(struct alerts *a, int port, const char *text);

/* The same for any port, a defined system's (101 to 116) too: its name ("": "port 3", "NET-A")
 * and n texts. n 0: none, and so for a system removed. */
int alerts_watch(struct alerts *a, int port, const char *name, char *const *texts, int n);
/* The port is gone: its texts, and what waits on it. */
void alerts_forget(struct alerts *a, int port);

/* The service ends: found is told nothing more. */
void alerts_unplace(struct alerts *a);

/* The matching steps made since the start (the tests' bound on them). */
uint64_t alerts_work(const struct alerts *a);

/* What waits on port (NULL a, or no such port: nothing). */
void alerts_get(const struct alerts *a, int port, struct alerts_pending *out);

/* Acknowledge the first seen of port's alerts (those the person was shown; 0 or less, or
 * more than there are: all), on behalf of by. How many that was. */
int alerts_ack(struct alerts *a, int port, const char *by, int seen);

#endif
