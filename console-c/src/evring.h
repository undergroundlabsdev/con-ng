/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * evring: the unit's last events in a ring, for mothership, as console/internal/events. Each
 * event is numbered within a run (one start of the service, named by a random id), so a
 * reader can follow from a number and is told when it has missed some. Adding never waits for
 * a reader; one that falls a whole ring behind is cut.
 *
 * An event is kept as the JSON line a reader gets; one that is not for every mothership to see in
 * full, also as the line that the others get, if any. The ring has a lock: the activity log's
 * tap adds from the password-check threads too. After each event the function given to
 * evring_on_add is called, outside the lock, on the adding thread (the service gives
 * loop_wake).
 */
#ifndef CONSOLE_C_EVRING_H
#define CONSOLE_C_EVRING_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "audit.h" /* struct audit_mark */
#include "gojson.h"
#include "users.h" /* enum level */

/* The Go service keeps 2000; 512 here, for the memory (about 100 KB when full, 170 KB if every one is a
 * system's with a line of its own for those who see less). */
#define EVRING_SIZE 512
#define EVRING_TEXT_MAX 300

struct evring;

/* A ring of size events with a new run id; NULL if memory or random bytes run out. */
struct evring *evring_new(int size);
void evring_free(struct evring *r);
const char *evring_run(const struct evring *r); /* 16 hex digits */

void evring_on_add(struct evring *r, void (*fn)(void *arg), void *arg);

/* Add an event of kind at time at (0: now): port 0, and "" or NULL for user, from or text,
 * are left out of its JSON. The text is made one line of at most EVRING_TEXT_MAX bytes.
 * One of a USB console's (syslabel.h) is not kept without a mark that says it is safe, nor while the console has no
 * id (evring_usb); it goes, with the id, to a mothership that is shown them. One of a defined
 * system's goes only to a mothership that may manage the systems: nobody has looked at its text. */
void evring_add(struct evring *r, time_t at, const char *kind, int port, const char *user,
		const char *from, const char *text);

/* The same, for a text with a mark (audit.h). */
void evring_add_marked(struct evring *r, time_t at, const char *kind, int port, const char *user, const char *from,
		       const char *text, const struct audit_mark *m);

/* USB console n's id from now on (usbmid.h); "": there is no such port. */
void evring_usb(struct evring *r, int n, const char *id);

/* The event that user acknowledged count of port's alerts. */
void evring_ack(struct evring *r, int port, const char *user, int count);

/* Where a reader that last had run (NULL or "": none) and wants from next starts; *first
 * and *next are what the ring holds. */
uint64_t evring_follow(struct evring *r, const char *run, uint64_t from, uint64_t *first,
		       uint64_t *next);

/* The JSON line of event *pos, or of the next one there is that a mothership may see that sees the
 * unit's systems as far as seen (Go's forMothership), with its newline, appended to out, and *pos moved
 * on past it: 1; 0 when there is none yet; -1 when the reader fell behind the ring (or memory ran
 * out). With LEVEL_NONE nothing about a system is given, and lines that name some come without them;
 * below LEVEL_MANAGE, one about a system comes as its mark's safe, or not at all. usb: it is shown the USB
 * consoles; else nothing about one is given. */
int evring_next(struct evring *r, uint64_t *pos, struct buf *out, enum level seen, bool usb);

#endif
