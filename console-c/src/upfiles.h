/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * upfiles: work in con-uplink's directory, for the program uplink-files.
 *
 * con-uplink's account (uplink) owns that directory and may have been taken over: while root
 * walks it by path, a directory in it can become a link to anywhere. So root never does.
 * uplink-files becomes that account for good and then uses these, which besides never follow a
 * link and never go by a path below the directory. What is in there may be of any shape: no
 * recursion, one descriptor however deep, and an end at a time given.
 */
#ifndef CONSOLE_C_UPFILES_H
#define CONSOLE_C_UPFILES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define UPFILES_NAMES 40       /* upfiles_look counts to one more */
#define UPFILES_MOST (256 << 10) /* the largest file kept (modest.h's limit) ... */
extern size_t upfiles_most;    /* ... unless this says otherwise (the SLC's databases are larger) */

/* An enrolment's files, ended by NULL; mothership.json last. */
extern const char *const upfiles_kept[];

/* The space taken in dir (KiB) and the names in it, of any kind, however deep; counting ends
 * at UPFILES_NAMES + 1 (also for what cannot be looked into). 0, or -1 with the text. */
int upfiles_look(const char *dir, unsigned long *kb, int *names, char *err, size_t errlen);

/* Everything in dir removed but, unless all, an enrolment's files (plain, at most
 * upfiles_most); dir itself stays. until: when to give up (t_mono's milliseconds). 0, or -1
 * with the text of the first thing that stayed. */
int upfiles_clear(const char *dir, bool all, int64_t until, char *err, size_t errlen);

/* What fd gives, to its end, as the enrolment's file name in dir; written, then named. */
int upfiles_put(const char *dir, const char *name, int fd, char *err, size_t errlen);

/* The enrolment's files in from (plain ones, no links) copied to dir. */
int upfiles_copy(const char *from, const char *dir, char *err, size_t errlen);

/* The enrolment in dir, whole, to fd: for each file "NAME BYTES\n" and its bytes, in the order
 * of upfiles_kept, then "end\n". Nothing is written if a file is missing without which it is
 * none (all but the databases). */
int upfiles_give(const char *dir, int fd, char *err, size_t errlen);

/* What upfiles_give wrote, read from fd to its end, in place of the enrolment in dir; nothing
 * is touched unless it came whole. mothership.json goes first and comes last. */
int upfiles_take(const char *dir, int fd, char *err, size_t errlen);

/* CLOCK_MONOTONIC in milliseconds. */
int64_t upfiles_now(void);

#endif
