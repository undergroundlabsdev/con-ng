/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * logaside: what becomes of the log of a port that is taken away, a defined system or a USB
 * console, as Go's sysport/logaside.go and usbport/aside.go: its folder is set aside under a name
 * no route reads. While it cannot be, the number is held: its log is neither shown nor written,
 * until the folder is set aside (tried again at each start, and when a port comes at the number) or
 * an administrator has moved or deleted it. The numbers held are in a file of the state directory.
 * The loop's thread only.
 */
#ifndef CONSOLE_C_LOGASIDE_H
#define CONSOLE_C_LOGASIDE_H

#include <stdbool.h>

#include "loop.h"
#include "portlog.h"
#include "saver.h"

struct logaside;

struct logaside_opts {
	struct loop *l;
	int first, count;      /* the numbers, 16 at most: the systems', or the USB consoles' */
	struct portlog *pl;
	const char *dir;       /* the log storage; NULL: none */
	const char *held_path; /* NULL: memory only */
	struct saver *saver;   /* NULL: at once (tests) */
	void *arg;
	void (*event)(void *arg, int n, const char *text); /* the activity record */
	void (*relog)(void *arg, int n); /* number n's log may be on again */
	void (*log)(const char *line);
};

/* The numbers held before, each folder tried again. NULL: no memory. The strings are copied. */
struct logaside *logaside_new(const struct logaside_opts *o);
void logaside_free(struct logaside *a);

/* A new port is at number n: what a former one left there is not its log. */
void logaside_new_port(struct logaside *a, int n);
/* Port n is gone, its log off: its folder is set aside once all that was queued is written. */
void logaside_gone(struct logaside *a, int n);
/* Whether number n's log is not to be written. */
bool logaside_blocked(const struct logaside *a, int n);
/* Whether it is not to be shown; one whose folder is gone meanwhile is let go (relog). */
bool logaside_held(struct logaside *a, int n);

/* A restore of settings is to change whose ports these are (bit i: number first + i): held from the
 * next start on, beside those the file path has. On the restore's thread, the saver locked. 0, or -1
 * with the text. */
int logaside_hold_file(const char *path, int first, unsigned more, char *err, size_t errlen);

#endif
