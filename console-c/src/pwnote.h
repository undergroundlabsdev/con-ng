/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pwnote: password dates from a clock that was wrong, looked at each hour (store_note_ahead, Go's
 * NoteAhead; the Go service's main has the same timer). The first look is an hour after the
 * start, not at once: by then the clock has its time from the network, and a unit whose clock
 * starts in the past does not write its flash twice at every start. The file is written by the
 * saver, and only when there is something to note.
 */
#ifndef CONSOLE_C_PWNOTE_H
#define CONSOLE_C_PWNOTE_H

#include "loop.h"
#include "saver.h"
#include "users.h"

#define PWNOTE_MS 3600000L

struct pwnote;
/* say (NULL: none) is told what could not be saved. every: PWNOTE_MS (tests: less). */
struct pwnote *pwnote_new(struct loop *l, struct store *st, struct saver *sv, long every,
			  void (*say)(void *arg, const char *line));
/* After the saver is drained, before it and the store go. NULL: nothing. */
void pwnote_free(struct pwnote *n);

#endif
