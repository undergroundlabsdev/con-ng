/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * round: root's look at the recovery store, one of console-sync's rounds (every 2 s), as the
 * SLC's console-sync does it in shell (recovery_sweep, recovery_modes, recovery_changes,
 * recovery_record), in one short process:
 *
 *   - what is no plain file with a name the store takes is removed ("removed "NAME": why"):
 *     sftp checks no name. A folder only if it is empty; one that is not is told once.
 *     Nothing goes through a link or into a folder: the store's writers could swap them;
 *   - an upload's temporary file untouched for 30 minutes (of the uptime clock) goes;
 *   - every file gets mode 0664, the folder its owner and mode;
 *   - what appeared, changed or went since the last round is told ("device or TFTP: new file
 *     N (S bytes)"), once two rounds saw the same (all: at once, the store is being let go).
 *
 * What is told goes to rec, a line each, for the activity record: 10 lines a minute, those
 * past it counted ("N more changes in the store not listed"): the store's writers must not
 * push every other line out of the record. What only the log is told goes to log. What it
 * remembers is in the file state (root's folder); usage gets "USED FREE TOTAL\n" in bytes.
 */
#ifndef CON_RECOVERY_ROUND_H
#define CON_RECOVERY_ROUND_H

#include <stdbool.h>
#include <stdio.h>

#define ROUND_LINES 10     /* a minute */
#define ROUND_STALE 1800   /* seconds */
#define ROUND_STORE_ID 1990 /* the device account and its group */

/* now: seconds of the uptime clock. 0, or -1 with errno. */
int recovery_round(const char *dir, const char *state, const char *usage, bool all, long now,
		   FILE *rec, FILE *log);

#endif
