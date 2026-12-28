/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * saver: the service's writes to its state directory, off the event loop. The state lives on
 * JFFS2 on NOR flash, where a write, a rename, even making a file can wait for a block's
 * erase (about 1 s, 4 s at most) and for whoever else is writing (one lock for the whole file
 * system); on the loop each would stop every port. One thread for the whole service does them,
 * one save at a time.
 *
 * A save is a struct saver_job of the caller's (inside its own record: nothing is allocated
 * here, so giving one cannot fail), with up to three functions:
 *
 *   begin   on the loop, when every save before it is over: build what is to be written from
 *           the state as it is now, so that a change is always made on top of the one before
 *           it. -1 (the text in err): nothing is written, done is told. May be NULL. It may
 *           run again (see SAVER_AGAIN).
 *   write   on the thread: the file work, nothing else (nothing of the loop's is touched but
 *           what the job owns). 0, -1 with the text in err, or SAVER_AGAIN: the file is not
 *           the one begin built on (another process wrote it): begin and write run again,
 *           SAVER_TRIES times in all.
 *   done    on the loop: 0 once the data is on the flash (only now is the change taken into
 *           memory, recorded, answered), or -1 with the text (nothing changed). Runs once for
 *           every job given, whatever happens; the job may be freed in it.
 *
 * begin and done run from the loop's wake-up, never inside saver_put; at most one of each a
 * turn of the loop. Jobs run in the order given. Who gives one asks saver_has_room first (at
 * most SAVER_MAX in hand) and refuses its request without.
 *
 *   struct my { struct saver_job job; ... };
 *   if (!saver_has_room(s)) ... "busy"
 *   m->job = (struct saver_job){.begin = b, .write = w, .done = d, .arg = m};
 *   saver_put(s, &m->job);
 *
 * A web route uses web_save (web_save.h), which is this with the call's side done.
 *
 * Small appends that nobody waits for (the activity log): saver_on_poke names one function,
 * saver_poke, from any thread, has the saver's thread run it soon.
 *
 * A settings restore moves files of its own into the state (settings.h, on the reader's
 * thread): it holds saver_lock meanwhile, so no save is written between, and lets go with
 * sealed true when the files are replaced: the memory of this process is then out of date
 * and the service about to start again, so every save after it is refused (SAVER_SEALED_TEXT)
 * but one marked always.
 *
 * The end: saver_drain on the loop's thread finishes every save in hand, their done functions
 * included (and what those give), then saver_free joins the thread. Data on its way to the
 * flash cannot be called back, nor a process end before it is there: both wait for it.
 */
#ifndef CONSOLE_C_SAVER_H
#define CONSOLE_C_SAVER_H

#include <stdbool.h>
#include <stddef.h>

#include "loop.h"

#define SAVER_MAX 16
#define SAVER_TRIES 4
#define SAVER_AGAIN 1
#define SAVER_ERR 1024
#define SAVER_STACK (64 * 1024)
#define SAVER_SEALED_TEXT "the settings were restored: the service is starting again"
#define SAVER_AGAIN_TEXT "something else keeps changing the file: nothing was changed"

struct saver;

struct saver_job {
	int (*begin)(void *arg, char *err, size_t errlen);
	int (*write)(void *arg, char *err, size_t errlen);
	void (*done)(void *arg, int rc, const char *err);
	void *arg;
	bool always; /* also after a restore (the reason for the restart) */
	/* the saver's own */
	int rc, tries;
	char err[SAVER_ERR];
	struct saver_job *next;
};

/* A saver on l, its thread started. NULL (errno) if the thread or the wake-up cannot be had. */
struct saver *saver_new(struct loop *l);

/* Whether one more save may be given (from the loop's thread, as all but saver_poke,
 * saver_lock and saver_unlock). */
bool saver_has_room(const struct saver *s);

/* Give a save; j is the saver's until its done has been called. */
void saver_put(struct saver *s, struct saver_job *j);

/* The saves in hand, waiting or being written. */
int saver_busy(const struct saver *s);

/* Run fn(arg) on the thread after each saver_poke (pokes before it gets to run count once).
 * NULL: none (once this returns, fn is not running). */
void saver_on_poke(struct saver *s, void (*fn)(void *arg), void *arg);
void saver_poke(struct saver *s);

/* Keep saves from being written until saver_unlock (not from the loop's thread: it waits for
 * the one being written). s may be NULL. */
void saver_lock(struct saver *s);
void saver_unlock(struct saver *s, bool sealed);
/* Whether a restore has replaced the files. From any thread; NULL: no. */
bool saver_sealed(struct saver *s);

/* Finish every save in hand (waits for the flash). */
void saver_drain(struct saver *s);

/* Drain, end the thread, free. NULL: nothing. */
void saver_free(struct saver *s);

#endif
