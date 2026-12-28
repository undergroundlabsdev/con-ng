/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * webauth: the web's password checks, off the event loop (contracts W §2.3, Go's hashSlots):
 * at most WEBAUTH_SLOTS at once, for POST /login and POST /password together; a SHA-512
 * crypt check costs about a second of the unit's CPU (up to 40 s for a hash of
 * CRYPT6_MAX_ROUNDS), which would stop every port if the loop did it.
 *
 * One thread a slot, each with a WEBAUTH_STACK stack, made by webauth_new and kept; a job
 * is handed to a free slot's thread, which runs crypt6_check (and for webauth_change
 * crypt6_hash of the new password; webauth_hash only that), and the result comes back to the loop's thread through
 * loop_wake: done always runs on the loop's thread, from a wake-up, never inside the call
 * that gave the job.
 *
 * The passwords and the hash are copied into the slot (the caller may wipe its own at
 * once) and wiped from it when the job is over. A password over CRYPT6_MAX_PASSWORD bytes
 * is never right (crypt6_check's rule; nothing is cut).
 *
 * Shutdown, in this order (web_close does it):
 *   webauth_stop   the threads are told to stop and joined: a check running is finished
 *                  first (crypt cannot be cut short); a job not started is not started.
 *                  Results not yet given to their done stay.
 *   ...            the callers' state may go (webd_close: the deferred calls' gone hooks)
 *   webauth_free   every done not yet run runs now, with ok false (so that each job's arg
 *                  is freed by its owner), then the pool is freed.
 */
#ifndef CONSOLE_C_WEBAUTH_H
#define CONSOLE_C_WEBAUTH_H

#include <stdbool.h>

#include "loop.h"
#include "pwpolicy.h"

#define WEBAUTH_SLOTS 2
#define WEBAUTH_STACK (64 * 1024)

struct webauth;

typedef void (*webauth_done_fn)(void *arg, bool ok);
/* ok: the password was right. newhash: the new password's hash when ok and it could be
 * made, else ""; err: why it could not ("the password is too long", or the system's text),
 * else "". */
typedef void (*webauth_change_fn)(void *arg, bool ok, const char *newhash, const char *err);

/* A pool on l, its threads started. NULL (errno) if a thread or the wake-up cannot be had. */
struct webauth *webauth_new(struct loop *l);

/* Whether a slot is free now (Go's hashSlot, asked before the limiter). */
bool webauth_has_room(const struct webauth *w);

/* The slots in use (tests). */
int webauth_busy(const struct webauth *w);

/* Check pw against hash in a free slot; done(arg, ok) on the loop's thread later. 0, or -1
 * when every slot is busy (or the pool is stopped). */
int webauth_check(struct webauth *w, const char *pw, const char *hash, webauth_done_fn done,
		  void *arg);

/* The password page's job, in one slot: check pw against hash and, if it is right, make the
 * hash of newpw. done(arg, ok, newhash, err) on the loop's thread later. 0 or -1 as
 * webauth_check. look (NULL, or none in it: nothing): newpw is compared with those first; if it
 * is one of them look->used is set and err is pwlook_text's. It is the caller's, left alone until
 * done, and the caller wipes it. Up to ten hashes: one job with any at a time (-1 for another),
 * so that a slot is left for the logins (Go's lookingBack; webauth_may_look). */
int webauth_change(struct webauth *w, const char *pw, const char *hash, const char *newpw,
		   struct pwlook *look, webauth_change_fn done, void *arg);
bool webauth_may_look(const struct webauth *w);

/* Hash pw in a free slot, no check first (a password an administrator sets for someone,
 * contracts W §1.4): done(arg, true, newhash, err) on the loop's thread later, newhash and
 * err as webauth_change's once its check passed ("the password is too long", "the password
 * is empty"); ok is false only for a job the pool's end dropped (webauth_free). 0 or -1 as
 * webauth_check. look as webauth_change's. */
int webauth_hash(struct webauth *w, const char *pw, struct pwlook *look, webauth_change_fn done, void *arg);

/* Tests: check passwords with check (its arg too) in place of crypt6_check, from the next job
 * on (set it before giving any). NULL: crypt6_check. */
void webauth_set_check(struct webauth *w, int (*check)(void *arg, const char *pw, const char *hash),
		       void *arg);

/* Tests: call hold(arg) on a slot's thread before each job, hash or check (to hold it), from
 * the next job on. NULL: none. */
void webauth_set_hold(struct webauth *w, void (*hold)(void *arg), void *arg);

/* Stop and join the threads (see above). From the loop's thread. */
void webauth_stop(struct webauth *w);

/* Free the pool (stopping it first if webauth_stop was not called): the done of every job
 * not yet given runs now with ok false. From the loop's thread. NULL: nothing. */
void webauth_free(struct webauth *w);

#endif
