/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ttyline: the tty of a USB serial adapter, open on a thread of its own. On USB a call may
 * take seconds or never come back in time (open, TCSETS, TIOCMGET, a break and close are
 * questions to the adapter; a read or a poll waits while another call holds the tty), so the
 * event loop makes none of them: one thread for each open adapter makes them all, one after
 * the other, and hands over to the loop through this structure. No other thread touches the
 * descriptor.
 *
 *   ttyline_open    the thread is started; it opens dev raw at 9600 8N1 (serial.h's rules and
 *                   texts, without TIOCSSERIAL), empties both queues, then gives it line
 *   on each wake-up of the loop (loop_on_wake) the owner calls
 *     ttyline_next    what has happened, in its order, until TTYLINE_NONE
 *     ttyline_take    the device's bytes
 *   ttyline_write   takes what there is room for; TTYLINE_ROOM comes when there is room again
 *   ttyline_set, ttyline_break   asked for; TTYLINE_SET or TTYLINE_BROKE is the answer
 *   ttyline_close   the thread throws away what was not sent, closes the tty and ends
 *   ttyline_closed  whether it has (it is freed then); ttyline_abandon: nobody waits for that
 *
 * A setting is read back: an adapter that took it otherwise refused it, and has the line it had
 * given again. A call that takes longer than TTYLINE_LIMIT_MS is stuck (ttyline_stuck; a write
 * excepted, as a serial port's): the owner takes the port as failed, and the thread ends when the
 * call does. After a failure the tty is closed at once. A close waits up to 30 s for output the
 * adapter does not take (flow control; none of the drivers can be told not to), and an unplugging
 * waits for it with the whole USB hub: ttyline_hurry ends that wait after TTYLINE_CLOSE_MS.
 *
 * Memory, for an open adapter only: TTYLINE_IN + TTYLINE_OUT bytes, the texts and the thread's
 * stack (TTYLINE_STACK of addresses, of which it uses some pages). The thread is the service's:
 * it has the service's score when memory runs out, and no process of its own.
 */
#ifndef CONSOLE_C_TTYLINE_H
#define CONSOLE_C_TTYLINE_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "loop.h"
#include "portcfg.h"

#define TTYLINE_IN 8192
#define TTYLINE_OUT 4096
#define TTYLINE_STACK (64 * 1024)
#define TTYLINE_LIMIT_MS 10000
#define TTYLINE_CLOSE_MS 1000
#define TTYLINE_MODEM_MS 2000 /* CTS and DSR are asked for no more often */
#define TTYLINE_NO_ANSWER "no answer from the adapter"

struct ttyline;

enum ttyline_event {
	TTYLINE_NONE,
	TTYLINE_OPENED,
	TTYLINE_SET,    /* err: refused, "" for taken */
	TTYLINE_BROKE,  /* the break has begun; err: refused */
	TTYLINE_ROOM,   /* after a ttyline_write that did not take all */
	TTYLINE_FAILED, /* it did not open, or a read or write failed: err, and errnum. The last. */
};

extern long ttyline_limit_ms; /* TTYLINE_LIMIT_MS (tests) */

/* sys, key: once dev is open, it must be the adapter key's (usbdef.h) in the sysfs at sys still:
 * another may have come to the node. Else TTYLINE_FAILED, ENODEV. NULL: not asked. NULL, with
 * errno, when there is no memory or no thread. */
struct ttyline *ttyline_open(struct loop *l, const char *dev, const struct line *line, const char *sys,
			     const char *key);

enum ttyline_event ttyline_next(struct ttyline *t, char *err, size_t errlen, int *errnum);
size_t ttyline_take(struct ttyline *t, void *buf, size_t n);
size_t ttyline_write(struct ttyline *t, const void *data, size_t len);
/* Whether everything ttyline_write took has been given to the tty. */
bool ttyline_sent(struct ttyline *t);
/* One at a time: false while one is not answered. */
bool ttyline_set(struct ttyline *t, const struct line *line);
/* Hold the line in break SERIAL_BREAK_MS from when it begins; what is typed waits. One asked for
 * during another lasts from then. */
void ttyline_break(struct ttyline *t);
/* Drop DTR for SERIAL_DTR_MS; what is typed waits. A refusal is told to nobody, as a break's. */
void ttyline_dtr(struct ttyline *t);
/* Whether everything written has left the tty, as last looked; asking has it looked at again. */
bool ttyline_quiet(struct ttyline *t);
/* The modem inputs as last read; asking has them read again soon. */
void ttyline_modem(struct ttyline *t, bool *cts, bool *dsr);
bool ttyline_stuck(struct ttyline *t);
void ttyline_close(struct ttyline *t);
/* To be called every second or so while it closes. */
void ttyline_hurry(struct ttyline *t);
bool ttyline_closed(struct ttyline *t);
void ttyline_abandon(struct ttyline *t);

#endif
