/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * logread: the web's reads of the port logs (portlog_read) and of the activity log
 * (audit_tail), off the event loop (rulings C-20, C-29): a search may read a whole day's file
 * (hundreds of MB at most), the activity view two files, which would stop every port if the
 * loop did it. Both kinds share the one thread, the places and the one answer alive, and so
 * does any other heavy job given with logread_job (the settings backup and restore, plan 3's
 * ruling R5: one heavy job at a time, its memory never beside a log read's).
 *
 * One reader thread, made by logread_new and kept. At most LOGREAD_RUNNING read runs and
 * LOGREAD_WAITING wait, taken in the order they came; one more is refused (the route answers
 * 429). The result comes back to the loop's thread through loop_wake: done always runs on
 * the loop's thread, from a wake-up, never inside the call that gave the job.
 *
 * One answer at a time (ruling C-25): after done, the job keeps its place until the caller
 * calls logread_release (when the answer has been taken whole, or its connection has ended),
 * and no other read starts before. So at most one result (up to 1 MiB, portlog_read's most;
 * the activity view's at most 512 KiB, four files of at most AUDIT_CAP)
 * is alive at a time, being read, waiting for done or on its way to lighttpd; the waiting
 * reads are neither read nor allocated meanwhile. While it is being read the reader holds
 * at most about 1.22 MiB (design spec §5.6, ruling C-31): a plain port-log read 1 MiB (read
 * straight into the answer), a search 1 MiB and a line of answer and its two 64 KiB pieces,
 * the activity view its four files (512 KiB as the writer keeps them), the lines found (8
 * bytes each, a line at least 25 bytes: about 165 KiB; twice that while the files are put
 * together, before the answer is), a 64 KiB line buffer and its answer
 * (at most 512 KiB).
 *
 * Shutdown, in this order (web_close does it, as for webauth):
 *   logread_stop   the thread is told to stop and joined: a read running is finished
 *                  first; a job not started is not started. Results not yet given stay.
 *   ...            the callers' state may go (webd_close: the deferred calls' gone hooks)
 *   logread_free   every done not yet run runs now, with rc -1 and err "the unit is
 *                  stopping" (each job's arg freed by its owner), a place still held is let
 *                  go, then the reader is freed.
 */
#ifndef CONSOLE_C_LOGREAD_H
#define CONSOLE_C_LOGREAD_H

#include "audit.h"
#include "gojson.h"
#include "loop.h"

#define LOGREAD_RUNNING 1
#define LOGREAD_WAITING 4
#define LOGREAD_STACK (64 * 1024)

struct logread;

/* rc: portlog_read's (0, or -1 with its text in err); text: the bytes read, which done may
 * take (move out and leave {0}); whatever is left is freed after done. */
typedef void (*logread_done_fn)(void *arg, int rc, struct buf *text, const char *err);

/* A reader on l, its thread started. NULL (errno) if the thread or the wake-up cannot be
 * had. */
struct logread *logread_new(struct loop *l);

/* portlog_read(dir, port, day, q) on the reader's thread (the strings are copied); done on
 * the loop's thread later. 0, or -1 when LOGREAD_RUNNING + LOGREAD_WAITING jobs are in hand
 * already (or the reader is stopped, or memory runs out). */
int logread_day(struct logread *r, const char *dir, int port, const char *day, const char *q,
		logread_done_fn done, void *arg);

/* The activity log's last n lines holding q (audit_tail), those still waiting to be written
 * included (audit_sync), on the reader's thread, as logread_day otherwise (rc always 0). */
int logread_audit(struct logread *r, struct audit *a, int n, const char *q,
		  logread_done_fn done, void *arg);

/* fn(arg) on the reader's thread, as logread_day otherwise: done gets fn's rc, the text fn
 * filled and its err (at most 640 bytes). */
typedef int (*logread_fn)(void *arg, struct buf *text, char *err, size_t errlen);
int logread_job(struct logread *r, logread_fn fn, logread_done_fn done, void *arg);

/* Let go of the place of the job whose result was last given to done (its answer has been
 * taken, or will never be): the next read may start. Every done (but those of
 * logread_free) must be followed by exactly one, at once or later: one too many would let go
 * of the next job's place. From the loop's thread. NULL: nothing. */
void logread_release(struct logread *r);

/* The jobs in hand, running, waiting, with a result not yet given or its place held
 * (tests). */
int logread_busy(const struct logread *r);

/* Tests: call hold(arg) on the reader's thread before each read (to slow or hold it), from
 * the next job on. NULL: none. */
void logread_set_hold(struct logread *r, void (*hold)(void *arg), void *arg);

/* Stop and join the thread (see above). From the loop's thread. NULL: nothing. */
void logread_stop(struct logread *r);

/* Free the reader (stopping it first if logread_stop was not called): the done of every job
 * not yet given runs now with rc -1. From the loop's thread. NULL: nothing. */
void logread_free(struct logread *r);

#endif
